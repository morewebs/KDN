"""KDN-Mesh Local & Off-Grid Multi-Hop Relay Carrier (`kdn.carriers.mesh`)."""

from __future__ import annotations

import asyncio
import hashlib
import json
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

from kdn.carriers.base import CarrierMetrics, CarrierSession
from kdn.crypto import KeyPair, NoiseHandshake
from kdn.mux import KDNMux, MuxStream


@dataclass
class MeshPeer:
    mesh_id: str
    host: str
    port: int
    capabilities: List[str] = field(default_factory=list)
    hop_count: int = 1
    rtt_ms: float = 5.0
    last_seen: float = field(default_factory=time.time)
    via_peer_id: Optional[str] = None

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
    def __init__(
        self,
        keypair: Optional[KeyPair] = None,
        listen_host: str = "127.0.0.1",
        listen_port: int = 0,
        capabilities: Optional[List[str]] = None,
        stream_handler: Optional[Callable[[MuxStream], Awaitable[None]]] = None,
        psk: bytes = b"kdn-default-community-psk-v1",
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
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = listen_port
        self.circuits_relayed: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_mesh_conn, host=self.listen_host, port=self.listen_port)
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
        return sorted(exits, key=lambda p: (p.hop_count, p.rtt_ms))[0] if exits else None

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

    async def _handle_mesh_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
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

        if self.stream_handler is None:
            writer.close()
            return

        try:
            ch_len = struct.unpack("!H", await asyncio.wait_for(reader.readexactly(2), timeout=10.0))[0]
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

        mux = KDNMux(send_raw_fn=send_encrypted, is_client=False, on_incoming_stream=self.stream_handler)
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
        if not hops:
            raise ValueError("Multi-hop mesh circuit requires at least 1 hop")
        first_host, first_port = hops[0]
        remaining = [{"host": h, "port": p} for h, p in hops[1:]]
        reader, writer = await asyncio.open_connection(first_host, first_port)
        writer.write(json.dumps({"type": "circuit", "route": remaining}).encode("utf-8") + b"\n")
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
