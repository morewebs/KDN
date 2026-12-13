"""
Zero-Config LAN / Multicast Peer Discovery & Signed Mesh Beacons (`kdn.carriers.mesh_discovery`)
===============================================================================================

Enables Windows, Linux, and Rooted Android `MeshNode` instances to discover nearby relays,
DTN mules, and Exit Gateways during `TOTAL_RF_BLACKOUT` without pre-configured IP addresses:

1. **Cryptographically Authenticated Beacons (`SignedMeshBeacon`)**:
   - Carries `mesh_id`, `pubkey_hex`, `host`, `tcp_port`, `capabilities`, `dtn_active_count`,
     `hop_count`, `timestamp`, `nonce`, and an `HMAC-SHA256` community-PSK + identity-bound tag.
   - Rejects rogue beacons signed with the wrong PSK, tampered payloads, mismatched `mesh_id`
     vs `sha256(pubkey)`, and replayed/stale beacons outside `max_skew_sec`.
2. **Async UDP Discovery Engine (`MeshBeaconDiscovery`)**:
   - Supports UDP multicast (`239.255.73.37`) on LAN / Wi-Fi Direct / Android hotspots as well
     as explicit unicast/loopback target lists for headless VMs and deterministic CI testing.
   - Automatically registers verified peers into `MeshNode.peers`, propagates 2nd-hop Exit
     Gateway routes (`via_peer_id`), and optionally triggers automatic anti-entropy DTN gossip
     sync (`auto_sync_dtn=True`) when a peer advertises `DTN_SPOOL` or `EXIT_*`.
3. **Live 3-Node Zero-Config Loopback Test (`run_live_mesh_discovery_test`)**:
   - Verifies zero-config peer discovery across Origin A, Mule B, and Exit Gateway C,
     confirms cryptographic rejection of rogue & replayed beacons, and verifies automatic
     DTN bundle propagation + live `FailoverEventBus` events.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import secrets
import socket
import struct
import tempfile
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from kdn.crypto import KeyPair

BEACON_MAGIC = b"KDNBCN1"
DEFAULT_MULTICAST_GROUP = "239.255.73.37"
DEFAULT_BEACON_PORT = 49191


@dataclass
class SignedMeshBeacon:
    """Authenticated UDP discovery beacon advertised by a `MeshNode`."""

    mesh_id: str
    pubkey_hex: str
    host: str
    tcp_port: int
    capabilities: List[str] = field(default_factory=list)
    dtn_active_count: int = 0
    hop_count: int = 1
    advertised_exits: List[Dict[str, Any]] = field(default_factory=list)
    timestamp: float = field(default_factory=lambda: round(time.time(), 3))
    nonce: str = field(default_factory=lambda: secrets.token_hex(8))
    signature_hex: str = ""

    def canonical_payload(self) -> bytes:
        body = {
            "mesh_id": self.mesh_id,
            "pubkey_hex": self.pubkey_hex,
            "host": self.host,
            "tcp_port": int(self.tcp_port),
            "capabilities": list(self.capabilities),
            "dtn_active_count": int(self.dtn_active_count),
            "hop_count": int(self.hop_count),
            "advertised_exits": list(self.advertised_exits),
            "timestamp": float(self.timestamp),
            "nonce": self.nonce,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def to_wire(self) -> bytes:
        envelope = {
            "mesh_id": self.mesh_id,
            "pubkey_hex": self.pubkey_hex,
            "host": self.host,
            "tcp_port": int(self.tcp_port),
            "capabilities": list(self.capabilities),
            "dtn_active_count": int(self.dtn_active_count),
            "hop_count": int(self.hop_count),
            "advertised_exits": list(self.advertised_exits),
            "timestamp": float(self.timestamp),
            "nonce": self.nonce,
            "signature_hex": self.signature_hex,
        }
        return BEACON_MAGIC + json.dumps(envelope, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_wire(cls, raw: bytes) -> "SignedMeshBeacon":
        if not raw.startswith(BEACON_MAGIC):
            raise ValueError("Invalid KDN beacon magic header")
        data = json.loads(raw[len(BEACON_MAGIC) :].decode("utf-8"))
        return cls(
            mesh_id=str(data["mesh_id"]),
            pubkey_hex=str(data["pubkey_hex"]),
            host=str(data["host"]),
            tcp_port=int(data["tcp_port"]),
            capabilities=list(data.get("capabilities") or []),
            dtn_active_count=int(data.get("dtn_active_count", 0)),
            hop_count=int(data.get("hop_count", 1)),
            advertised_exits=list(data.get("advertised_exits") or []),
            timestamp=float(data["timestamp"]),
            nonce=str(data["nonce"]),
            signature_hex=str(data.get("signature_hex", "")),
        )


def sign_mesh_beacon(beacon: SignedMeshBeacon, psk: bytes) -> SignedMeshBeacon:
    """Sign a `SignedMeshBeacon` with community PSK-derived HMAC-SHA256."""
    mac = hmac.new(psk, BEACON_MAGIC + beacon.canonical_payload(), hashlib.sha256).hexdigest()
    beacon.signature_hex = mac
    return beacon


def verify_mesh_beacon(
    beacon: SignedMeshBeacon,
    psk: bytes,
    now: Optional[float] = None,
    max_skew_sec: float = 60.0,
) -> Tuple[bool, str]:
    """
    Verify beacon identity binding, HMAC-SHA256 signature, and timestamp freshness.
    Returns `(is_valid, reason)`.
    """
    try:
        pub_bytes = bytes.fromhex(beacon.pubkey_hex)
    except ValueError:
        return False, "invalid_pubkey_hex"
    if len(pub_bytes) != 32:
        return False, "invalid_pubkey_length"

    expected_mesh_id = hashlib.sha256(pub_bytes).hexdigest()[:16]
    if beacon.mesh_id != expected_mesh_id:
        return False, "mesh_id_pubkey_mismatch"

    expected_mac = hmac.new(
        psk, BEACON_MAGIC + beacon.canonical_payload(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(beacon.signature_hex, expected_mac):
        return False, "invalid_signature"

    ts = time.time() if now is None else now
    if abs(ts - beacon.timestamp) > max_skew_sec:
        return False, "timestamp_out_of_window"

    return True, "ok"


class _BeaconUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram) -> None:
        self._on_datagram = on_datagram
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self._on_datagram(data, addr)


class MeshBeaconDiscovery:
    """
    Async UDP zero-config peer discovery & signed beacon broadcaster for a `MeshNode`.
    Supports both LAN UDP multicast (`239.255.73.37`) and explicit unicast/loopback targets.
    """

    def __init__(
        self,
        node: Any,
        listen_host: str = "127.0.0.1",
        beacon_port: int = 0,
        multicast_group: Optional[str] = None,
        peer_targets: Optional[List[Tuple[str, int]]] = None,
        announce_interval_sec: float = 2.0,
        max_skew_sec: float = 60.0,
        auto_sync_dtn: bool = True,
        event_bus: Optional[Any] = None,
    ) -> None:
        self.node = node
        self.listen_host = listen_host
        self.beacon_port = beacon_port
        self.multicast_group = multicast_group
        self.peer_targets: List[Tuple[str, int]] = list(peer_targets or [])
        self.announce_interval_sec = announce_interval_sec
        self.max_skew_sec = max_skew_sec
        self.auto_sync_dtn = auto_sync_dtn
        self.event_bus = event_bus

        self._transport: Optional[asyncio.DatagramTransport] = None
        self._broadcast_task: Optional[asyncio.Task[None]] = None
        self._bg_tasks: Set[asyncio.Task[Any]] = set()
        self._seen_nonces: Set[str] = set()
        self._nonce_order: Deque[str] = deque(maxlen=1024)
        self._synced_peers: Set[str] = set()

        self.bound_udp_port: int = beacon_port
        self.beacons_sent: int = 0
        self.beacons_accepted: int = 0
        self.rejected_invalid_sig: int = 0
        self.rejected_replay: int = 0
        self.rejected_malformed: int = 0
        self.auto_dtn_syncs: int = 0
        self.events_published: int = 0

    def _publish(self, payload: Dict[str, Any]) -> None:
        if self.event_bus is not None:
            self.event_bus.publish(payload)
            self.events_published += 1

    async def start(self) -> int:
        loop = asyncio.get_running_loop()
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        bind_ip = "0.0.0.0" if self.multicast_group else self.listen_host
        sock.bind((bind_ip, self.beacon_port))
        sock.setblocking(False)

        if self.multicast_group:
            try:
                mreq = struct.pack("4s4s", socket.inet_aton(self.multicast_group), socket.inet_aton("0.0.0.0"))
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 1)
            except OSError:
                pass

        transport, _ = await loop.create_datagram_endpoint(
            lambda: _BeaconUDPProtocol(self._handle_datagram),
            sock=sock,
        )
        self._transport = transport  # type: ignore[assignment]
        self.bound_udp_port = sock.getsockname()[1]
        self._broadcast_task = asyncio.create_task(self._broadcast_loop())
        return self.bound_udp_port

    async def stop(self) -> None:
        if self._broadcast_task is not None:
            self._broadcast_task.cancel()
            try:
                await self._broadcast_task
            except asyncio.CancelledError:
                pass
            self._broadcast_task = None
        for t in list(self._bg_tasks):
            t.cancel()
        if self._bg_tasks:
            await asyncio.gather(*self._bg_tasks, return_exceptions=True)
            self._bg_tasks.clear()
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def build_local_beacon(self) -> SignedMeshBeacon:
        exits = [
            {
                "mesh_id": p.mesh_id,
                "host": p.host,
                "port": p.port,
                "capabilities": list(p.capabilities),
                "hop_count": p.hop_count,
            }
            for p in self.node.peers.values()
            if p.is_exit
        ]
        beacon = SignedMeshBeacon(
            mesh_id=self.node.mesh_id,
            pubkey_hex=self.node.keypair.public_hex,
            host=self.node.listen_host,
            tcp_port=self.node.bound_port,
            capabilities=list(self.node.capabilities),
            dtn_active_count=len(self.node.spool_store.bundles),
            hop_count=1,
            advertised_exits=exits,
        )
        return sign_mesh_beacon(beacon, self.node.psk)

    def send_beacon_now(self, targets: Optional[List[Tuple[str, int]]] = None) -> int:
        if self._transport is None:
            return 0
        wire = self.build_local_beacon().to_wire()
        dests = list(targets) if targets is not None else list(self.peer_targets)
        if self.multicast_group and targets is None:
            dests.append((self.multicast_group, self.bound_udp_port))
        sent = 0
        for host, port in dests:
            try:
                self._transport.sendto(wire, (host, port))
                sent += 1
            except OSError:
                pass
        self.beacons_sent += sent
        return sent

    async def _broadcast_loop(self) -> None:
        while True:
            self.send_beacon_now()
            await asyncio.sleep(self.announce_interval_sec)

    def _record_nonce(self, nonce: str) -> bool:
        if nonce in self._seen_nonces:
            return False
        if len(self._nonce_order) == self._nonce_order.maxlen:
            evicted = self._nonce_order.popleft()
            self._seen_nonces.discard(evicted)
        self._seen_nonces.add(nonce)
        self._nonce_order.append(nonce)
        return True

    def _handle_datagram(self, data: bytes, addr: Tuple[str, int]) -> None:
        try:
            beacon = SignedMeshBeacon.from_wire(data)
        except Exception:
            self.rejected_malformed += 1
            return

        if beacon.mesh_id == self.node.mesh_id:
            return

        ok, reason = verify_mesh_beacon(beacon, self.node.psk, max_skew_sec=self.max_skew_sec)
        if not ok:
            if reason == "timestamp_out_of_window":
                self.rejected_replay += 1
            else:
                self.rejected_invalid_sig += 1
            self._publish(
                {
                    "event_type": "MESH_BEACON_REJECTED",
                    "local_node": self.node.mesh_id,
                    "claimed_mesh_id": beacon.mesh_id,
                    "reason": reason,
                    "src_addr": f"{addr[0]}:{addr[1]}",
                }
            )
            return

        if not self._record_nonce(beacon.nonce):
            self.rejected_replay += 1
            self._publish(
                {
                    "event_type": "MESH_BEACON_REJECTED",
                    "local_node": self.node.mesh_id,
                    "claimed_mesh_id": beacon.mesh_id,
                    "reason": "duplicate_nonce_replay",
                    "src_addr": f"{addr[0]}:{addr[1]}",
                }
            )
            return

        self.beacons_accepted += 1
        peer_host = beacon.host if beacon.host not in ("0.0.0.0", "") else addr[0]
        is_new = beacon.mesh_id not in self.node.peers
        self.node.register_peer(
            mesh_id=beacon.mesh_id,
            host=peer_host,
            port=beacon.tcp_port,
            capabilities=beacon.capabilities,
            hop_count=1,
            via_peer_id=None,
        )

        # Learn 2nd-hop Exit Gateways advertised by this neighbor
        for ex in beacon.advertised_exits:
            ex_id = str(ex.get("mesh_id", ""))
            if not ex_id or ex_id == self.node.mesh_id:
                continue
            new_hops = int(ex.get("hop_count", 1)) + 1
            existing = self.node.peers.get(ex_id)
            if existing is None or new_hops < existing.hop_count:
                self.node.register_peer(
                    mesh_id=ex_id,
                    host=str(ex.get("host", peer_host)),
                    port=int(ex.get("port", beacon.tcp_port)),
                    capabilities=list(ex.get("capabilities") or []),
                    hop_count=new_hops,
                    via_peer_id=beacon.mesh_id,
                )

        if is_new:
            self._publish(
                {
                    "event_type": "MESH_PEER_DISCOVERED",
                    "local_node": self.node.mesh_id,
                    "peer_mesh_id": beacon.mesh_id,
                    "peer_endpoint": f"{peer_host}:{beacon.tcp_port}",
                    "capabilities": beacon.capabilities,
                    "dtn_active_count": beacon.dtn_active_count,
                }
            )

        # Opportunistic automatic DTN gossip sync when peer supports DTN_SPOOL
        if (
            self.auto_sync_dtn
            and "DTN_SPOOL" in beacon.capabilities
            and (len(self.node.spool_store.bundles) > 0 or beacon.dtn_active_count > 0)
            and beacon.mesh_id not in self._synced_peers
        ):
            self._synced_peers.add(beacon.mesh_id)
            task = asyncio.create_task(self._auto_sync_peer(beacon.mesh_id, peer_host, beacon.tcp_port))
            self._bg_tasks.add(task)
            task.add_done_callback(self._bg_tasks.discard)

    async def _auto_sync_peer(self, peer_mesh_id: str, host: str, port: int) -> None:
        try:
            res = await self.node.sync_dtn_with_peer(host, port)
            self.auto_dtn_syncs += 1
            self._publish(
                {
                    "event_type": "MESH_AUTO_DTN_SYNCED",
                    "local_node": self.node.mesh_id,
                    "peer_mesh_id": peer_mesh_id,
                    "pushed": len(res.get("pushed_accepted") or []),
                    "pulled": len(res.get("pulled_accepted") or []),
                }
            )
        except Exception:
            self._synced_peers.discard(peer_mesh_id)

    def stats(self) -> Dict[str, Any]:
        return {
            "mesh_id": self.node.mesh_id,
            "udp_port": self.bound_udp_port,
            "beacons_sent": self.beacons_sent,
            "beacons_accepted": self.beacons_accepted,
            "rejected_invalid_sig": self.rejected_invalid_sig,
            "rejected_replay": self.rejected_replay,
            "rejected_malformed": self.rejected_malformed,
            "auto_dtn_syncs": self.auto_dtn_syncs,
            "known_peers": len(self.node.peers),
        }


async def run_live_mesh_discovery_test(
    bundle_count: int = 2,
    payload_bytes: int = 160,
    psk: bytes = b"kdn-discovery-test-psk-v25",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Live 3-node zero-config UDP signed beacon discovery & automatic DTN gossip test:

      [Node A: Isolated Client (2 Sealed DTN Bundles, Zero Known Peers)]
            ^  v  (Signed UDP Beacons + Rogue/Replay Rejection)
      [Node B: Zero-Trust LAN Relay / Mule]
            ^  v  (Signed UDP Beacons -> Re-advertises Exit C as 2-hop)
      [Node C: Exit Gateway (`EXIT_DOMESTIC_BRIDGE`, `DTN_SPOOL`)]
    """
    from kdn.carriers.mesh import MeshNode

    t0 = time.monotonic()
    count = max(1, min(int(bundle_count), 8))
    pbytes = max(32, min(int(payload_bytes), 2048))

    exit_kp = KeyPair.generate()
    with tempfile.TemporaryDirectory(prefix="kdn_disc_") as td:
        base = Path(td)
        node_a = MeshNode(capabilities=["CLIENT", "DTN_SPOOL"], psk=psk, dtn_spool_dir=base / "a")
        node_b = MeshNode(capabilities=["RELAY", "DTN_SPOOL"], psk=psk, dtn_spool_dir=base / "b")
        node_c = MeshNode(
            keypair=exit_kp,
            capabilities=["EXIT_DOMESTIC_BRIDGE", "DTN_SPOOL"],
            psk=psk,
            dtn_spool_dir=base / "c",
        )
        await node_a.start()
        await node_b.start()
        await node_c.start()

        disc_a = MeshBeaconDiscovery(node_a, announce_interval_sec=5.0, auto_sync_dtn=True, event_bus=event_bus)
        disc_b = MeshBeaconDiscovery(node_b, announce_interval_sec=5.0, auto_sync_dtn=True, event_bus=event_bus)
        disc_c = MeshBeaconDiscovery(node_c, announce_interval_sec=5.0, auto_sync_dtn=True, event_bus=event_bus)

        try:
            port_a = await disc_a.start()
            port_b = await disc_b.start()
            port_c = await disc_c.start()

            # 1. Node A seals `count` DTN bundles for Exit C with ZERO pre-configured peers
            expected_plaintexts: Dict[str, bytes] = {}
            for i in range(count):
                pt = f"KDN-DISCOVERY-DTN-{i}:".encode("utf-8") + secrets.token_hex(pbytes // 2).encode("ascii")
                pt = pt[:pbytes]
                b = node_a.enqueue_sealed_dtn(
                    dst_mesh_id=node_c.mesh_id,
                    recipient_pubkey=exit_kp.public_bytes,
                    payload=pt,
                    priority="urgent" if i == 0 else "normal",
                )
                expected_plaintexts[b.bundle_id] = pt

            # 2. Inject a rogue wrong-PSK beacon & a stale replay beacon at Node B
            rogue_kp = KeyPair.generate()
            rogue_id = hashlib.sha256(rogue_kp.public_bytes).hexdigest()[:16]
            rogue_beacon = sign_mesh_beacon(
                SignedMeshBeacon(
                    mesh_id=rogue_id,
                    pubkey_hex=rogue_kp.public_hex,
                    host="127.0.0.1",
                    tcp_port=65500,
                    capabilities=["EXIT_WAN_FULL"],
                ),
                b"wrong-attacker-psk",
            )
            stale_beacon = sign_mesh_beacon(
                SignedMeshBeacon(
                    mesh_id=node_a.mesh_id,
                    pubkey_hex=node_a.keypair.public_hex,
                    host="127.0.0.1",
                    tcp_port=node_a.bound_port,
                    capabilities=["CLIENT"],
                    timestamp=time.time() - 3600.0,
                ),
                psk,
            )
            assert disc_a._transport is not None
            disc_a._transport.sendto(rogue_beacon.to_wire(), ("127.0.0.1", port_b))
            disc_a._transport.sendto(stale_beacon.to_wire(), ("127.0.0.1", port_b))
            await asyncio.sleep(0.05)

            # 3. Phase 1 LAN Discovery: C <-> B and A <-> B (no direct link A <-> C!)
            disc_c.send_beacon_now([("127.0.0.1", port_b)])
            disc_a.send_beacon_now([("127.0.0.1", port_b)])
            await asyncio.sleep(0.15)

            # 4. Phase 2 Multi-Hop Exit Advertisement & Auto-DTN Gossip: B -> A and B -> C
            disc_b.send_beacon_now([("127.0.0.1", port_a), ("127.0.0.1", port_c)])
            await asyncio.sleep(0.25)

            # Verify Exit C received and can decrypt every DTN bundle originally sealed on Node A
            decrypted_on_c = 0
            for bid, expected_pt in expected_plaintexts.items():
                rx = node_c.spool_store.bundles.get(bid)
                if rx is not None and rx.decrypt(exit_kp) == expected_pt:
                    decrypted_on_c += 1

            best_exit_for_a = node_a.find_best_exit()
            multi_hop_exit_learned = (
                best_exit_for_a is not None
                and best_exit_for_a.mesh_id == node_c.mesh_id
                and best_exit_for_a.hop_count == 2
                and best_exit_for_a.via_peer_id == node_b.mesh_id
            )
            rogue_blocked = (
                disc_b.rejected_invalid_sig >= 1
                and rogue_id not in node_b.peers
            )
            replay_blocked = disc_b.rejected_replay >= 1
            auto_dtn_delivered = decrypted_on_c == count

            passed = bool(
                rogue_blocked
                and replay_blocked
                and multi_hop_exit_learned
                and auto_dtn_delivered
            )

            return {
                "passed": passed,
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "bundle_count": count,
                "payload_bytes": pbytes,
                "rogue_beacon_rejected": rogue_blocked,
                "replay_beacon_rejected": replay_blocked,
                "multi_hop_exit_learned": multi_hop_exit_learned,
                "best_exit_for_origin": best_exit_for_a.to_dict() if best_exit_for_a else None,
                "auto_dtn_delivered_to_exit": auto_dtn_delivered,
                "decrypted_on_exit_count": decrypted_on_c,
                "events_published": disc_a.events_published + disc_b.events_published + disc_c.events_published,
                "discovery_stats": {
                    "origin_a": disc_a.stats(),
                    "relay_b": disc_b.stats(),
                    "exit_c": disc_c.stats(),
                },
                "cli_hint": "kdn --json mesh-discover-test --bundles 2 --payload-bytes 160",
            }
        finally:
            await disc_a.stop()
            await disc_b.stop()
            await disc_c.stop()
            await node_a.stop()
            await node_b.stop()
            await node_c.stop()
