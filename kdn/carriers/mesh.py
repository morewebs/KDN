"""
KDN-Mesh Local & Off-Grid Multi-Hop Relay Carrier (`kdn.carriers.mesh`)
=======================================================================

Enables communication even during a **100% cellular/ISP local blackout** when your device
has zero direct internet or DNS path:

  [Node A: Isolated Phone/Laptop]
         |  (Local Wi-Fi / LAN / Wi-Fi Direct / Hotspot / BLE / ADB USB)
         v
  [Node B: Neighbor Relay with Domestic Intranet or Satellite Bridge]
         |  (KDN-FakeHTTP / KDN-DNS / FragmentTLS)
         v
  [Node C: External Free-Internet Exit Node]

Architecture (Reticulum + B.A.T.M.A.N.-adv inspired):
- Every Mesh node has an X25519 cryptographic identity (`mesh_id = sha256(pub)[:8].hex()`).
- Periodic signed Mesh Beacons announce link RTT, hop count, and Exit Capabilities
  (`EXIT_WAN_FULL`, `EXIT_DOMESTIC_BRIDGE`, `EXIT_DNS_SWARM`, `DTN_SPOOL`).
- Multi-hop forwarding: Intermediate relay nodes forward opaque encrypted KDN frames
  strictly by `circuit_id` / `dest_mesh_id` without ever seeing plaintext (zero-trust relay!).
- **DTN Store-and-Forward Spool**: Encrypted emergency messages/files can be queued in a
  persistent disk-backed spool (`DTNSpoolStore`), synced opportunistically via anti-entropy
  gossip (`dtn_sync`) to any passing mesh peer, and drained over the first surviving egress carrier!
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.carriers.dtn_spool import DTNSpoolStore, EncryptedDTNBundle
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake
from kdn.mux import KDNMux, MuxStream


MESH_PACKET_MAGIC = b"KM1"
# Packet kinds inside KDN-Mesh wire format:
MESH_BEACON = 0x01
MESH_DATA = 0x02
MESH_DTN_BUNDLE = 0x03


@dataclass
class MeshPeer:
    mesh_id: str
    host: str
    port: int
    capabilities: List[str] = field(default_factory=list)
    hop_count: int = 1
    rtt_ms: float = 5.0
    last_seen: float = field(default_factory=time.time)
    via_peer_id: Optional[str] = None  # If learned multi-hop via another neighbor

    @property
    def is_exit(self) -> bool:
        return any(c.startswith("EXIT_") for c in self.capabilities)

    def to_dict(self) -> dict:
        return {
            "mesh_id": self.mesh_id,
            "host": self.host,
            "port": self.port,
            "capabilities": self.capabilities,
            "hop_count": self.hop_count,
            "rtt_ms": round(self.rtt_ms, 2),
            "via_peer_id": self.via_peer_id,
            "age_sec": round(time.time() - self.last_seen, 1),
        }


@dataclass
class DTNBundle:
    bundle_id: str
    src_mesh_id: str
    dst_mesh_id: str
    created_at: float
    ttl_sec: int
    ciphertext_hex: str


class MeshNode:
    """
    Async multi-hop KDN Mesh router & relay node over TCP/UDP LAN, Wi-Fi Direct, or static peers.
    Can operate simultaneously as:
    - An **Origin Node** (opening end-to-end encrypted `KDNMux` tunnels through 1..N mesh hops),
    - A **Zero-Trust Intermediate Relay** (forwarding opaque circuits between neighbors),
    - An **Exit Gateway** (terminating end-to-end Noise handshakes and serving streams),
    - A **DTN Mule / Gossip Peer** (storing & syncing sealed encrypted bundles offline).
    """

    def __init__(
        self,
        keypair: Optional[KeyPair] = None,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        capabilities: Optional[List[str]] = None,
        stream_handler: Optional[Callable[[MuxStream], Awaitable[None]]] = None,
        psk: bytes = b"kdn-default-community-psk-v1",
        dtn_spool_dir: Optional[str | Path] = None,
    ) -> None:
        self.keypair = keypair or KeyPair.generate()
        self.mesh_id = hashlib.sha256(self.keypair.public_bytes).hexdigest()[:16]
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.capabilities = capabilities or ["RELAY"]
        self.stream_handler = stream_handler
        self.psk = psk

        self.peers: Dict[str, MeshPeer] = {}
        self.dtn_spool: Dict[str, DTNBundle] = {}
        self.spool_store = DTNSpoolStore(spool_dir=dtn_spool_dir)
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = listen_port
        self.circuits_relayed: int = 0
        self.dtn_bundles_synced: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_mesh_conn, host=self.listen_host, port=self.listen_port
        )
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def register_peer(
        self,
        mesh_id: str,
        host: str,
        port: int,
        capabilities: Optional[List[str]] = None,
        hop_count: int = 1,
        via_peer_id: Optional[str] = None,
    ) -> MeshPeer:
        peer = MeshPeer(
            mesh_id=mesh_id,
            host=host,
            port=port,
            capabilities=capabilities or ["RELAY"],
            hop_count=hop_count,
            via_peer_id=via_peer_id,
        )
        self.peers[mesh_id] = peer
        return peer

    def find_best_exit(self) -> Optional[MeshPeer]:
        exits = [p for p in self.peers.values() if p.is_exit]
        if not exits:
            return None
        return sorted(exits, key=lambda p: (p.hop_count, p.rtt_ms))[0]

    def store_dtn_bundle(self, dst_mesh_id: str, ciphertext: bytes, ttl_sec: int = 86400) -> DTNBundle:
        bundle = DTNBundle(
            bundle_id=secrets.token_hex(8),
            src_mesh_id=self.mesh_id,
            dst_mesh_id=dst_mesh_id,
            created_at=time.time(),
            ttl_sec=ttl_sec,
            ciphertext_hex=ciphertext.hex(),
        )
        self.dtn_spool[bundle.bundle_id] = bundle
        return bundle

    def enqueue_sealed_dtn(
        self,
        dst_mesh_id: str,
        recipient_pubkey: bytes,
        payload: bytes,
        priority: str = "normal",
        ttl_sec: int = 86400,
        max_hops: int = 8,
    ) -> EncryptedDTNBundle:
        """Seal plaintext to `recipient_pubkey` and enqueue into `self.spool_store`."""
        return self.spool_store.enqueue_sealed(
            src_mesh_id=self.mesh_id,
            dst_mesh_id=dst_mesh_id,
            recipient_pubkey=recipient_pubkey,
            payload=payload,
            priority=priority,
            ttl_sec=ttl_sec,
            max_hops=max_hops,
        )

    async def sync_dtn_with_peer(
        self,
        host: str,
        port: int,
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """
        Perform bidirectional anti-entropy DTN gossip sync with a LAN / Wi-Fi Direct / ADB peer:
        1. Sends local summary vector (`have_ids`, `delivered_ids`) and active bundles.
        2. Peer merges tombstones, ingests missing bundles, and returns its tombstones + any
           bundles this node is missing.
        3. Local node merges peer tombstones and ingests pulled bundles atomically.
        """
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        try:
            vec = self.spool_store.summary_vector()
            req = {
                "type": "dtn_sync",
                "mesh_id": self.mesh_id,
                "capabilities": self.capabilities,
                "have_ids": vec["bundle_ids"],
                "delivered_ids": vec["delivered_ids"],
                "push_bundles": [b.to_dict() for b in self.spool_store.ordered_bundles()],
            }
            writer.write(json.dumps(req).encode("utf-8") + b"\n")
            await writer.drain()

            resp_line = await asyncio.wait_for(reader.readline(), timeout=timeout)
            if not resp_line:
                raise RuntimeError("Empty DTN sync response from peer")
            resp = json.loads(resp_line.decode("utf-8"))

            tombstones_purged = self.spool_store.merge_tombstones(resp.get("delivered_ids") or [])
            pulled_accepted: List[str] = []
            pulled_skipped: Dict[str, str] = {}
            for raw_b in resp.get("pull_bundles") or []:
                b = EncryptedDTNBundle.from_dict(raw_b)
                st = self.spool_store.ingest_bundle(b, local_mesh_id=self.mesh_id)
                if st == "stored":
                    pulled_accepted.append(b.bundle_id)
                    self.dtn_bundles_synced += 1
                else:
                    pulled_skipped[b.bundle_id] = st

            return {
                "peer_mesh_id": resp.get("mesh_id"),
                "pushed_accepted": resp.get("accepted") or [],
                "pushed_skipped": resp.get("skipped") or {},
                "pulled_accepted": pulled_accepted,
                "pulled_skipped": pulled_skipped,
                "tombstones_purged_locally": tombstones_purged,
                "tombstones_purged_on_peer": int(resp.get("tombstones_purged", 0)),
                "local_active_after": len(self.spool_store.bundles),
            }
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def drain_dtn_to_exit(
        self,
        session: CarrierSession,
        target_subsys: str = "subsys:echo",
        recipient_keypair: Optional[KeyPair] = None,
    ) -> Dict[str, Any]:
        """
        Opportunistically drains queued encrypted DTN bundles over a live egress `CarrierSession`
        (e.g., `KDN-FakeHTTP`, `KDN-DNS`, or `AmneziaUDP`), marks successfully transferred bundles
        as delivered tombstones, and optionally decrypts them when `recipient_keypair` is supplied
        for end-to-end loopback verification.
        """
        bundles = self.spool_store.ordered_bundles()
        drained_ids: List[str] = []
        failed_ids: List[str] = []
        decrypted_payloads: Dict[str, bytes] = {}
        total_wire_bytes = 0

        for b in bundles:
            wire = json.dumps(b.to_dict(), separators=(",", ":")).encode("utf-8")
            stream = await session.open_stream(target_subsys)
            try:
                await stream.write(wire)
                echoed = await asyncio.wait_for(stream.readexactly(len(wire)), timeout=10.0)
                if echoed != wire:
                    failed_ids.append(b.bundle_id)
                    continue
                total_wire_bytes += len(wire)
                if recipient_keypair is not None:
                    rx_bundle = EncryptedDTNBundle.from_dict(json.loads(echoed.decode("utf-8")))
                    decrypted_payloads[b.bundle_id] = rx_bundle.decrypt(recipient_keypair)
                self.spool_store.mark_delivered(b.bundle_id)
                drained_ids.append(b.bundle_id)
            except Exception:
                failed_ids.append(b.bundle_id)
            finally:
                try:
                    await stream.close()
                except Exception:
                    pass

        return {
            "carrier_id": session.carrier_id,
            "carrier_type": session.carrier_type,
            "drained_count": len(drained_ids),
            "failed_count": len(failed_ids),
            "drained_ids": drained_ids,
            "failed_ids": failed_ids,
            "total_wire_bytes": total_wire_bytes,
            "remaining_active": len(self.spool_store.bundles),
            "decrypted_payloads": decrypted_payloads,
        }

    async def _handle_mesh_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """
        Handles an incoming Mesh Circuit:
        Header JSON line: {"route": ["hop1_host:port", ...], "target_mesh_id": "...", "type": "circuit"|"beacon"|"dtn"|"dtn_sync"}
        - If `route` is non-empty, pops the next hop and blindly splices TCP bytes (Zero-Trust Relay!).
        - If `route` is empty, terminates the end-to-end Noise handshake locally as the Exit Node.
        """
        try:
            header_line = await asyncio.wait_for(reader.readline(), timeout=10.0)
            if not header_line:
                writer.close()
                return
            meta = json.loads(header_line.decode("utf-8"))
        except Exception:
            writer.close()
            return

        msg_type = meta.get("type", "circuit")

        if msg_type == "beacon":
            peer_id = meta.get("mesh_id", "")
            if peer_id and peer_id != self.mesh_id:
                self.register_peer(
                    mesh_id=peer_id,
                    host=meta.get("host", "127.0.0.1"),
                    port=int(meta.get("port", 0)),
                    capabilities=meta.get("capabilities", []),
                    hop_count=1,
                )
            reply = json.dumps({
                "mesh_id": self.mesh_id,
                "capabilities": self.capabilities,
                "peers": [p.to_dict() for p in self.peers.values()],
            }).encode("utf-8") + b"\n"
            writer.write(reply)
            await writer.drain()
            writer.close()
            return

        if msg_type == "dtn":
            b = meta.get("bundle")
            if isinstance(b, dict) and "bundle_id" in b:
                self.dtn_spool[b["bundle_id"]] = DTNBundle(**b)
            writer.write(b'{"status":"stored"}\n')
            await writer.drain()
            writer.close()
            return

        if msg_type == "dtn_sync":
            peer_have = set(str(x) for x in (meta.get("have_ids") or []))
            peer_delivered = set(str(x) for x in (meta.get("delivered_ids") or []))
            tombstones_purged = self.spool_store.merge_tombstones(peer_delivered)

            accepted: List[str] = []
            skipped: Dict[str, str] = {}
            for raw_b in meta.get("push_bundles") or []:
                try:
                    bundle = EncryptedDTNBundle.from_dict(raw_b)
                except Exception:
                    continue
                st = self.spool_store.ingest_bundle(bundle, local_mesh_id=self.mesh_id)
                if st == "stored":
                    accepted.append(bundle.bundle_id)
                    self.dtn_bundles_synced += 1
                else:
                    skipped[bundle.bundle_id] = st

            pull_bundles = [
                b.to_dict()
                for b in self.spool_store.missing_for_peer(peer_have, peer_delivered)
                if b.bundle_id not in accepted
            ]
            vec = self.spool_store.summary_vector()
            reply = json.dumps({
                "mesh_id": self.mesh_id,
                "capabilities": self.capabilities,
                "accepted": accepted,
                "skipped": skipped,
                "tombstones_purged": tombstones_purged,
                "delivered_ids": vec["delivered_ids"],
                "pull_bundles": pull_bundles,
            }).encode("utf-8") + b"\n"
            writer.write(reply)
            await writer.drain()
            writer.close()
            return

        # Multi-hop circuit forwarding
        route: List[dict] = meta.get("route", [])
        if route:
            next_hop = route.pop(0)
            self.circuits_relayed += 1
            try:
                nh_reader, nh_writer = await asyncio.open_connection(next_hop["host"], int(next_hop["port"]))
                fwd_header = json.dumps({
                    "type": "circuit",
                    "route": route,
                    "target_mesh_id": meta.get("target_mesh_id"),
                }).encode("utf-8") + b"\n"
                nh_writer.write(fwd_header)
                await nh_writer.drain()

                async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
                    try:
                        while True:
                            data = await src.read(8192)
                            if not data:
                                break
                            dst.write(data)
                            await dst.drain()
                    except Exception:
                        pass
                    finally:
                        try:
                            dst.close()
                        except Exception:
                            pass

                await asyncio.gather(pipe(reader, nh_writer), pipe(nh_reader, writer))
            except Exception:
                writer.close()
            return

        # We are the final Exit Node: terminate end-to-end Noise handshake + KDNMux!
        if self.stream_handler is None:
            writer.close()
            return

        try:
            len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=10.0)
            ch_len = struct.unpack("!H", len_bytes)[0]
            ch_pkt = await asyncio.wait_for(reader.readexactly(ch_len), timeout=10.0)
            hs = NoiseHandshake(psk=self.psk)
            sh_pkt, cipher, _ = hs.process_client_hello(self.keypair, ch_pkt)
            writer.write(struct.pack("!H", len(sh_pkt)) + sh_pkt)
            await writer.drain()
        except Exception:
            writer.close()
            return

        write_lock = asyncio.Lock()

        async def send_encrypted(mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(mux_bytes)
            async with write_lock:
                writer.write(enc)
                await writer.drain()

        mux = KDNMux(
            send_raw_fn=send_encrypted,
            is_client=False,
            on_incoming_stream=self.stream_handler,
        )

        try:
            while True:
                hdr14 = await reader.readexactly(14)
                total_len = cipher.peek_frame_total_length(hdr14)
                rest = await reader.readexactly(total_len - 14)
                pt = cipher.decrypt_frame(hdr14 + rest)
                await mux.feed_data(pt)
        except Exception:
            pass
        finally:
            await mux.close()
            try:
                writer.close()
            except Exception:
                pass

    async def dial_multi_hop_circuit(
        self,
        hops: List[Tuple[str, int]],
        exit_public_key: bytes,
        carrier_id: Optional[str] = None,
    ) -> CarrierSession:
        """
        Dials a multi-hop zero-trust circuit through `hops = [(h1, p1), (h2, p2), ..., (exit_h, exit_p)]`
        and performs end-to-end X25519 Noise handshake directly with the final exit node.
        """
        if not hops:
            raise ValueError("Multi-hop mesh circuit requires at least 1 hop")

        first_host, first_port = hops[0]
        remaining = [{"host": h, "port": p} for h, p in hops[1:]]
        reader, writer = await asyncio.open_connection(first_host, first_port)

        hdr = json.dumps({"type": "circuit", "route": remaining}).encode("utf-8") + b"\n"
        writer.write(hdr)
        await writer.drain()

        hs = NoiseHandshake(psk=self.psk)
        ch_pkt, hs_state = hs.create_client_hello(exit_public_key, meta=b"KDN-MESH/1.0")
        writer.write(struct.pack("!H", len(ch_pkt)) + ch_pkt)
        await writer.drain()

        sh_len = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=10.0))[0]
        sh_pkt = await asyncio.wait_for(reader.readexactly(sh_len), timeout=10.0)
        cipher = hs.finalize_client_handshake(hs_state, sh_pkt)

        cid = carrier_id or f"mesh-{len(hops)}hop-{secrets.token_hex(3)}"
        metrics = CarrierMetrics(
            carrier_name=cid,
            extra={"hop_count": len(hops), "path": [f"{h}:{p}" for h, p in hops]},
        )
        write_lock = asyncio.Lock()

        async def send_encrypted(mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(mux_bytes)
            async with write_lock:
                writer.write(enc)
                await writer.drain()
            metrics.bytes_tx += len(enc)
            metrics.packets_tx += 1

        mux = KDNMux(send_raw_fn=send_encrypted, is_client=True)

        async def rx_loop() -> None:
            try:
                while True:
                    hdr14 = await reader.readexactly(14)
                    total_len = cipher.peek_frame_total_length(hdr14)
                    rest = await reader.readexactly(total_len - 14)
                    metrics.bytes_rx += total_len
                    metrics.packets_rx += 1
                    pt = cipher.decrypt_frame(hdr14 + rest)
                    await mux.feed_data(pt)
            except Exception:
                metrics.healthy = False
            finally:
                await mux.close()

        rx_task = asyncio.create_task(rx_loop())

        async def close_cb() -> None:
            rx_task.cancel()
            try:
                writer.close()
            except Exception:
                pass

        return CarrierSession(
            carrier_id=cid,
            carrier_type="mesh",
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=close_cb,
        )
