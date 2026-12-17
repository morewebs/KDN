"""
Project KDN v3.4.0 — Multi-Peer Ceno/LAN-Mesh Air-Gap Relay & Bundle
Propagation Simulator (`kdn.probe.v340_mesh_propagation_sim`)
=====================================================================

Models and verifies multi-hop propagation of real v3.1.0 Ed25519-signed
Grand Readiness Attestation bundles across isolated Windows, Linux, and
Rooted Android (`su`) peers during national blackouts:
  - Grounds topology in Ceno Browser / Ouinet domestic ASN cache sharing
    (`AS197207` MCI, `AS58224` TCI, `AS44244` Irancell), Reticulum/DTN
    store-and-forward mules, and KDN air-gap Fountain-QR / LAN-UDP bridges.
  - Runs a real local `asyncio` TCP loopback relay (`127.0.0.1:0`, zero
    external network) where each receiving peer cryptographically verifies
    the Ed25519 signature (`verify_v310_attestation_bundle_bytes`) before
    caching and re-seeding to downstream peers.
  - Injects a Byzantine/rogue peer attempting to seed a 1-byte tampered
    bundle and confirms honest peers reject and quarantine the rogue sender
    with zero cache poisoning.

Strictly scoped to Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from kdn import __version__
from kdn.probe.v310_attestation_packager import (
    DEFAULT_OPERATOR_SEED,
    build_and_verify_v310_attestation_bundle_async,
    verify_v310_attestation_bundle_bytes,
)

SUPPORTED_TOPOLOGIES: Tuple[str, ...] = (
    "iran-nin-campus-lan-mesh",
    "total-blackout-dtn-mule-chain",
    "multi-asn-ceno-cache-swarm",
)

SUPPORTED_TARGET_OSES: Tuple[str, ...] = ("windows", "linux", "android-root")


@dataclass(frozen=True)
class MeshPeer:
    peer_id: str
    os_kind: str
    role: str  # "seed", "lan_relay", "dtn_mule", "airgap_leaf", "rogue"
    asn: str
    link_type: str  # "lan_udp", "wifi_direct", "fountain_qr", "acoustic_fsk", "adb_usb"
    neighbors: Tuple[str, ...]


def _build_topology(topology: str) -> List[MeshPeer]:
    if topology == "iran-nin-campus-lan-mesh":
        return [
            MeshPeer("seed-tehran-01", "linux", "seed", "AS58224", "lan_udp", ("relay-win-02", "relay-droid-03")),
            MeshPeer("relay-win-02", "windows", "lan_relay", "AS58224", "lan_udp", ("relay-lin-04", "leaf-win-06")),
            MeshPeer("relay-droid-03", "android-root", "lan_relay", "AS197207", "wifi_direct", ("relay-droid-05", "leaf-droid-07")),
            MeshPeer("relay-lin-04", "linux", "lan_relay", "AS58224", "lan_udp", ("leaf-lin-08",)),
            MeshPeer("relay-droid-05", "android-root", "lan_relay", "AS197207", "fountain_qr", ("leaf-lin-08", "leaf-droid-07")),
            MeshPeer("leaf-win-06", "windows", "airgap_leaf", "AS58224", "fountain_qr", ()),
            MeshPeer("leaf-droid-07", "android-root", "airgap_leaf", "AS197207", "adb_usb", ()),
            MeshPeer("leaf-lin-08", "linux", "airgap_leaf", "AS44244", "acoustic_fsk", ()),
            MeshPeer("rogue-mitm-99", "linux", "rogue", "AS58224", "lan_udp", ("relay-win-02", "leaf-win-06")),
        ]
    if topology == "total-blackout-dtn-mule-chain":
        return [
            MeshPeer("seed-offline-01", "linux", "seed", "OFFLINE", "fountain_qr", ("mule-droid-02",)),
            MeshPeer("mule-droid-02", "android-root", "dtn_mule", "OFFLINE", "wifi_direct", ("mule-win-03",)),
            MeshPeer("mule-win-03", "windows", "dtn_mule", "OFFLINE", "adb_usb", ("mule-lin-04",)),
            MeshPeer("mule-lin-04", "linux", "dtn_mule", "OFFLINE", "fountain_qr", ("leaf-droid-05", "leaf-win-06")),
            MeshPeer("leaf-droid-05", "android-root", "airgap_leaf", "OFFLINE", "fountain_qr", ()),
            MeshPeer("leaf-win-06", "windows", "airgap_leaf", "OFFLINE", "acoustic_fsk", ()),
            MeshPeer("rogue-lure-99", "windows", "rogue", "OFFLINE", "wifi_direct", ("mule-win-03", "leaf-droid-05")),
        ]
    # multi-asn-ceno-cache-swarm
    return [
        MeshPeer("ceno-seed-mci-01", "linux", "seed", "AS197207", "lan_udp", ("peer-mci-02", "peer-tci-03", "peer-irancell-04")),
        MeshPeer("peer-mci-02", "android-root", "lan_relay", "AS197207", "wifi_direct", ("peer-mci-05", "peer-tci-06")),
        MeshPeer("peer-tci-03", "windows", "lan_relay", "AS58224", "lan_udp", ("peer-tci-06", "peer-tci-07")),
        MeshPeer("peer-irancell-04", "android-root", "lan_relay", "AS44244", "wifi_direct", ("peer-irancell-08",)),
        MeshPeer("peer-mci-05", "windows", "airgap_leaf", "AS197207", "fountain_qr", ("peer-leaf-09",)),
        MeshPeer("peer-tci-06", "linux", "lan_relay", "AS58224", "lan_udp", ("peer-leaf-09", "peer-leaf-10")),
        MeshPeer("peer-tci-07", "windows", "airgap_leaf", "AS58224", "lan_udp", ()),
        MeshPeer("peer-irancell-08", "linux", "lan_relay", "AS44244", "fountain_qr", ("peer-leaf-10",)),
        MeshPeer("peer-leaf-09", "android-root", "airgap_leaf", "AS197207", "acoustic_fsk", ()),
        MeshPeer("peer-leaf-10", "linux", "airgap_leaf", "AS44244", "adb_usb", ()),
        MeshPeer("rogue-ceno-99", "linux", "rogue", "AS44244", "lan_udp", ("peer-irancell-04", "peer-leaf-10")),
    ]


def _tamper_zip_bytes(raw_zip: bytes) -> bytes:
    """Flip a single byte inside the ZIP payload to simulate a Byzantine trojan injection."""
    buf = bytearray(raw_zip)
    idx = len(buf) // 2
    buf[idx] ^= 0xFF
    return bytes(buf)


def _build_os_mesh_commands(target_os: str, topology: str, bundle_sha256: str) -> List[str]:
    short_sha = bundle_sha256[:16]
    if target_os == "windows":
        return [
            f"kdn --json v340-mesh-propagation --topology {topology} --target-os windows",
            "netsh advfirewall firewall add rule name=\"KDN-LAN-Mesh\" dir=in action=allow protocol=UDP localport=7339",
            f"kdn oob-rendezvous --mode lan --verify-sha256 {short_sha}",
        ]
    if target_os == "android-root":
        return [
            f"su -c 'iptables -I INPUT -p udp --dport 7339 -j ACCEPT'",
            "su -c 'adb reverse tcp:7339 tcp:7339'",
            f"su -c 'kdn oob-rendezvous --mode fountain-qr --verify-sha256 {short_sha}'",
        ]
    # linux
    return [
        "sudo nft add rule inet kdn_filter input udp dport 7339 accept",
        f"kdn oob-rendezvous --mode lan --verify-sha256 {short_sha}",
    ]


async def _simulate_loopback_propagation(
    peers: List[MeshPeer],
    bundle_bytes: bytes,
    pubkey_hex: str,
) -> Dict[str, Any]:
    """Run a real local TCP loopback relay verifying Ed25519 signatures at every hop."""
    peer_map: Dict[str, MeshPeer] = {p.peer_id: p for p in peers}
    tampered_bytes = _tamper_zip_bytes(bundle_bytes)

    async def _handle_relay(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await asyncio.wait_for(reader.readexactly(4), timeout=2.0)
            (plen,) = struct.unpack("!I", hdr)
            payload = await asyncio.wait_for(reader.readexactly(plen), timeout=3.0)
            verdict = verify_v310_attestation_bundle_bytes(
                payload,
                expected_pubkey_hex=pubkey_hex,
            )
            status = b"OK\n" if verdict["verified"] else b"REJECTED\n"
            writer.write(status)
            await writer.drain()
        except Exception:
            try:
                writer.write(b"REJECTED\n")
                await writer.drain()
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(_handle_relay, "127.0.0.1", 0)
    bind_port = server.sockets[0].getsockname()[1]

    async def _send_hop(payload: bytes) -> bool:
        reader, writer = await asyncio.open_connection("127.0.0.1", bind_port)
        try:
            writer.write(struct.pack("!I", len(payload)) + payload)
            await writer.drain()
            resp = await asyncio.wait_for(reader.readline(), timeout=3.0)
            return resp.strip() == b"OK"
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    try:
        honest_peers = [p for p in peers if p.role != "rogue"]
        rogue_peers = [p for p in peers if p.role == "rogue"]

        # Seed nodes start with the verified bundle
        verified_cache: Set[str] = {p.peer_id for p in honest_peers if p.role == "seed"}
        hop_depth: Dict[str, int] = {pid: 0 for pid in verified_cache}
        quarantined_peers: List[str] = []
        hop_events: List[Dict[str, Any]] = []
        ed25519_verifications_passed = 0
        rogue_attempts_blocked = 0

        # Step 1: Rogue Byzantine injection attempts — must all be rejected & quarantined
        for rp in rogue_peers:
            for target_id in rp.neighbors:
                accepted = await _send_hop(tampered_bytes)
                if not accepted:
                    rogue_attempts_blocked += 1
                    if rp.peer_id not in quarantined_peers:
                        quarantined_peers.append(rp.peer_id)
                hop_events.append(
                    {
                        "round": 0,
                        "from_peer": rp.peer_id,
                        "to_peer": target_id,
                        "link_type": rp.link_type,
                        "tampered": True,
                        "accepted": accepted,
                    }
                )

        # Step 2: Multi-round epidemic / DTN propagation across honest peers
        round_num = 0
        frontier = list(verified_cache)
        while frontier and round_num < 16:
            round_num += 1
            next_frontier: List[str] = []
            for src_id in frontier:
                src = peer_map[src_id]
                for dst_id in src.neighbors:
                    dst = peer_map[dst_id]
                    if dst.role == "rogue" or dst_id in verified_cache:
                        continue
                    accepted = await _send_hop(bundle_bytes)
                    hop_events.append(
                        {
                            "round": round_num,
                            "from_peer": src_id,
                            "to_peer": dst_id,
                            "link_type": dst.link_type,
                            "tampered": False,
                            "accepted": accepted,
                        }
                    )
                    if accepted:
                        ed25519_verifications_passed += 1
                        verified_cache.add(dst_id)
                        hop_depth[dst_id] = hop_depth[src_id] + 1
                        next_frontier.append(dst_id)
            frontier = next_frontier

        per_os_breakdown: Dict[str, Dict[str, int]] = {
            os_k: {"total": 0, "reached": 0} for os_k in SUPPORTED_TARGET_OSES
        }
        for p in honest_peers:
            per_os_breakdown[p.os_kind]["total"] += 1
            if p.peer_id in verified_cache:
                per_os_breakdown[p.os_kind]["reached"] += 1

        total_honest = len(honest_peers)
        reached_honest = len(verified_cache)
        coverage_pct = round((reached_honest / max(total_honest, 1)) * 100.0, 2)
        max_hops = max(hop_depth.values()) if hop_depth else 0
        rogue_injection_blocked = (
            rogue_attempts_blocked == sum(len(r.neighbors) for r in rogue_peers)
            and len(quarantined_peers) == len(rogue_peers)
        )

        return {
            "total_honest_peers": total_honest,
            "reached_honest_peers": reached_honest,
            "propagation_coverage_pct": coverage_pct,
            "max_hops": max_hops,
            "rounds_to_converge": round_num,
            "ed25519_verifications_passed": ed25519_verifications_passed,
            "rogue_attempts_blocked": rogue_attempts_blocked,
            "rogue_injection_blocked": rogue_injection_blocked,
            "quarantined_peers": quarantined_peers,
            "per_os_breakdown": per_os_breakdown,
            "hop_events_count": len(hop_events),
            "hop_events": hop_events,
        }
    finally:
        server.close()
        await server.wait_closed()


async def run_v340_mesh_propagation_sim_async(
    topology: str = "iran-nin-campus-lan-mesh",
    target_os: str = "linux",
    profile: str = "iran-nin-tiered-failover",
    operator_seed: str = DEFAULT_OPERATOR_SEED,
) -> Dict[str, Any]:
    """Build a real v3.1.0 Ed25519 bundle and simulate multi-peer mesh propagation."""
    if topology not in SUPPORTED_TOPOLOGIES:
        raise ValueError(f"Unsupported topology: {topology!r}. Choose from {SUPPORTED_TOPOLOGIES}")
    if target_os not in SUPPORTED_TARGET_OSES:
        raise ValueError(f"Unsupported target_os: {target_os!r}. Choose from {SUPPORTED_TARGET_OSES}")

    # Build a real v3.1.0 Ed25519-signed attestation bundle
    with tempfile.TemporaryDirectory(prefix="kdn_v340_") as tmp_dir:
        zip_path = Path(tmp_dir) / "v310_attestation.zip"
        bundle_meta = await build_and_verify_v310_attestation_bundle_async(
            profile=profile,
            target_os=target_os,
            operator_seed=operator_seed,
            out_zip_path=str(zip_path),
            run_tamper_selftest=False,
        )
        bundle_bytes = zip_path.read_bytes()
    bundle_sha256 = hashlib.sha256(bundle_bytes).hexdigest()
    pubkey_hex = bundle_meta["ed25519_pubkey_hex"]

    peers = _build_topology(topology)
    sim = await _simulate_loopback_propagation(
        peers=peers,
        bundle_bytes=bundle_bytes,
        pubkey_hex=pubkey_hex,
    )

    overall_passed = bool(
        sim["propagation_coverage_pct"] == 100.0
        and sim["rogue_injection_blocked"] is True
        and sim["ed25519_verifications_passed"] >= (sim["total_honest_peers"] - 1)
    )

    return {
        "version": __version__,
        "module": "v340_mesh_propagation_sim",
        "topology": topology,
        "target_os": target_os,
        "profile": profile,
        "overall_passed": overall_passed,
        "v310_bundle_sha256": bundle_sha256,
        "v310_bundle_bytes": len(bundle_bytes),
        "ed25519_pubkey_hex": pubkey_hex,
        **sim,
        "os_mesh_commands": _build_os_mesh_commands(
            target_os=target_os,
            topology=topology,
            bundle_sha256=bundle_sha256,
        ),
    }


def run_v340_mesh_propagation_sim(
    topology: str = "iran-nin-campus-lan-mesh",
    target_os: str = "linux",
    profile: str = "iran-nin-tiered-failover",
    operator_seed: str = DEFAULT_OPERATOR_SEED,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(
        run_v340_mesh_propagation_sim_async(
            topology=topology,
            target_os=target_os,
            profile=profile,
            operator_seed=operator_seed,
        )
    )


__all__ = [
    "SUPPORTED_TOPOLOGIES",
    "SUPPORTED_TARGET_OSES",
    "run_v340_mesh_propagation_sim",
    "run_v340_mesh_propagation_sim_async",
]
