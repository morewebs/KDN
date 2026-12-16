"""
Project KDN v2.77.0 — Offline Off-Grid DTN Mesh, Store-and-Forward Spool &
Zero-Fingerprint Crypto Handshake Auditor (`kdn.carriers.mesh_crypto_auditor`)
==============================================================================

Provides an offline, deterministic, 100% local security & transport auditor
that cross-validates Project KDN's off-grid blackout survival stack across
five weighted dimensions (0–100 score):

  1. Zero-Fingerprint Noise_NK+PSK Handshake, AEAD & Anti-Replay Window (25 pts)
     - Instantiates `NoiseHandshake(psk=...)` with a hardened ephemeral PSK,
       executes full 2-message handshake (`create_client_hello` ->
       `process_client_hello` -> `finalize_client_handshake`), verifies
       bidirectional `SessionCipher` AEAD framing, tampered-frame rejection
       (`CryptoError`), `ReplayWindow` duplicate/stale-sequence rejection, and
       zero plaintext/magic leakage on the wire.
  2. PSK Hardening & Per-Client Capability Authorization Hygiene (15 pts)
     - Verifies `reject_public_default_psk` rejects the community default PSK
       while accepting hardened keys, and verifies `ClientAuthRegistry`
       capability enforcement (`tcp`, `sftp`, `ssh_exec`), bad-token rejection,
       and immediate revocation (`revoke_client`).
  3. Encrypted DTN Store-and-Forward Spool & Zero-Knowledge Mule Hygiene (25 pts)
     - Runs live loopback `run_live_dtn_mesh_sync_test(...)` against a
       temporary spool directory and verifies disk persistence, zero-knowledge
       mule decryption blocking, end-to-end exit plaintext integrity, and
       delivery-receipt tombstone purging on the mule.
  4. Authenticated UDP Mesh Beacon Discovery & Multi-Hop Exit Routing (20 pts)
     - Runs live loopback `run_live_mesh_discovery_test(...)` and verifies
       rogue-beacon rejection, replay-beacon rejection, multi-hop exit route
       learning, and automatic DTN bundle delivery + decryption on the exit.
  5. Cross-OS Off-Grid Mesh & Transport Readiness Parity (15 pts)
     - Synthesizes and verifies off-grid / covert transport command plans across
       strictly supported platforms: Windows, Linux, and Rooted Android (`su`).

Zero external internet calls are made; all cryptography, DTN spooling, and
UDP mesh discovery execute locally over loopback / temporary storage.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import time
from typing import Any, Dict, List, Tuple

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")
SUPPORTED_MESH_TRANSPORTS: Tuple[str, ...] = (
    "udp-lan-beacon",
    "wifi-direct-p2p",
    "adb-usb-bridge",
)

MESH_CRYPTO_GRADE_THRESHOLDS: Tuple[Tuple[int, str], ...] = (
    (90, "A_MESH_CRYPTO_VERIFIED"),
    (80, "B_MESH_CRYPTO_SOLID"),
    (65, "C_MESH_CRYPTO_PARTIAL"),
    (45, "D_MESH_CRYPTO_DEGRADED"),
    (0, "F_MESH_CRYPTO_BROKEN"),
)

DEFAULT_COMMUNITY_PSK = b"kdn-default-community-psk-v1"


def _grade_for_score(score: int) -> str:
    for threshold, label in MESH_CRYPTO_GRADE_THRESHOLDS:
        if score >= threshold:
            return label
    return "F_MESH_CRYPTO_BROKEN"


def _audit_noise_handshake_aead_replay(
    audit_psk: bytes,
    replay_window_size: int,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    from kdn.crypto.engine import (
        CryptoError,
        KeyPair,
        NoiseHandshake,
        ReplayWindow,
    )

    findings: List[str] = []
    remediations: List[str] = []
    checks: Dict[str, bool] = {}

    server_kp = KeyPair.generate()
    hs = NoiseHandshake(psk=audit_psk)
    meta_marker = b"KDN/1.0-AUDIT-META"
    client_hello, client_state = hs.create_client_hello(
        server_kp.public_bytes,
        meta=meta_marker,
        min_pad=32,
        max_pad=32,
    )
    server_hello, server_cipher, recovered_meta = hs.process_client_hello(
        server_kp,
        client_hello,
    )
    client_cipher = hs.finalize_client_handshake(client_state, server_hello)

    checks["handshake_completed"] = bool(
        recovered_meta == meta_marker and len(client_hello) > 64 and len(server_hello) > 32
    )
    checks["zero_meta_leak_on_wire"] = meta_marker not in client_hello

    sentinel_c2s = b"kdn-mesh-audit-c2s-secret-payload-v277"
    sentinel_s2c = b"kdn-mesh-audit-s2c-reply-payload-v277"
    frame_c2s = client_cipher.encrypt_frame(sentinel_c2s)
    dec_c2s = server_cipher.decrypt_frame(frame_c2s)
    frame_s2c = server_cipher.encrypt_frame(sentinel_s2c)
    dec_s2c = client_cipher.decrypt_frame(frame_s2c)

    checks["aead_roundtrip_verified"] = (dec_c2s == sentinel_c2s) and (dec_s2c == sentinel_s2c)
    checks["zero_plaintext_leak_on_wire"] = (
        sentinel_c2s not in frame_c2s and sentinel_s2c not in frame_s2c
    )

    # Tampered-frame rejection
    tampered = bytearray(frame_c2s)
    tampered[-1] ^= 0xFF
    tamper_rejected = False
    try:
        server_cipher.decrypt_frame(bytes(tampered))
    except CryptoError:
        tamper_rejected = True
    checks["tampered_frame_rejected"] = tamper_rejected

    # Anti-replay sliding window verification
    rw = ReplayWindow(window_size=replay_window_size)
    accept_1 = rw.check_and_accept(1)
    reject_dup = not rw.check_and_accept(1)
    accept_ahead = rw.check_and_accept(replay_window_size + 10)
    reject_stale = not rw.check_and_accept(2)
    checks["replay_window_enforced"] = bool(
        accept_1 and reject_dup and accept_ahead and reject_stale
    )

    score = 0
    if checks["handshake_completed"]:
        score += 6
    else:
        findings.append("Noise_NK+PSK handshake failed to recover authenticated metadata.")
        remediations.append("Verify X25519 key derivation and NoiseHandshake PSK binding.")

    if checks["aead_roundtrip_verified"]:
        score += 5
    else:
        findings.append("Bidirectional SessionCipher AEAD frame round-trip mismatch.")
        remediations.append("Inspect SessionCipher ChaCha20-Poly1305 nonce counter alignment.")

    if checks["tampered_frame_rejected"]:
        score += 5
    else:
        findings.append("Tampered ciphertext frame was not rejected with CryptoError.")
        remediations.append("Enforce Poly1305 MAC authentication before releasing frame payloads.")

    if checks["replay_window_enforced"]:
        score += 5
    else:
        findings.append("ReplayWindow failed to reject duplicate or stale sequence numbers.")
        remediations.append("Verify ReplayWindow sliding bitmap shift and lower-bound check.")

    if checks["zero_meta_leak_on_wire"] and checks["zero_plaintext_leak_on_wire"]:
        score += 4
    else:
        findings.append("Plaintext metadata or payload bytes leaked into wire frame.")
        remediations.append("Ensure handshake metadata and frame payloads are AEAD-encrypted.")

    dim = {
        "score": score,
        "max_score": 25,
        "checks": checks,
        "client_hello_bytes": len(client_hello),
        "server_hello_bytes": len(server_hello),
        "replay_window_size": replay_window_size,
    }
    return dim, findings, remediations


def _audit_psk_and_client_auth(
    audit_psk: bytes,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    from kdn.crypto.auth import ClientAuthRegistry, reject_public_default_psk

    findings: List[str] = []
    remediations: List[str] = []
    checks: Dict[str, bool] = {}

    default_rejected = False
    try:
        reject_public_default_psk(DEFAULT_COMMUNITY_PSK)
    except Exception:
        default_rejected = True
    checks["default_psk_rejected"] = default_rejected

    hardened_accepted = True
    try:
        reject_public_default_psk(audit_psk)
    except Exception:
        hardened_accepted = False
    checks["hardened_psk_accepted"] = hardened_accepted

    registry = ClientAuthRegistry(require_explicit_auth=True)
    token = registry.authorize_client(
        "kdn-audit-node-01",
        allow_tcp_egress=True,
        allow_sftp=True,
        allow_ssh_exec=False,
    )
    tcp_ok = registry.verify("kdn-audit-node-01", token, capability="tcp")
    sftp_ok = registry.verify("kdn-audit-node-01", token, capability="sftp")
    ssh_denied = not registry.verify("kdn-audit-node-01", token, capability="ssh_exec")
    bad_tok_denied = not registry.verify("kdn-audit-node-01", "invalid-token-000", capability="tcp")
    checks["capability_scoping_enforced"] = bool(tcp_ok and sftp_ok and ssh_denied and bad_tok_denied)

    revoked = registry.revoke_client("kdn-audit-node-01")
    post_revoke_denied = not registry.verify("kdn-audit-node-01", token, capability="tcp")
    checks["client_revocation_enforced"] = bool(revoked and post_revoke_denied)

    score = 0
    if checks["default_psk_rejected"] and checks["hardened_psk_accepted"]:
        score += 5
    else:
        findings.append("PSK hardening guard failed to distinguish default vs. hardened PSK.")
        remediations.append("Enforce reject_public_default_psk() on all production servers.")

    if checks["capability_scoping_enforced"]:
        score += 5
    else:
        findings.append("ClientAuthRegistry failed per-capability authorization or bad-token checks.")
        remediations.append("Audit ClientAuthRegistry.verify capability flags and constant-time compare.")

    if checks["client_revocation_enforced"]:
        score += 5
    else:
        findings.append("Revoked client retained authorization in ClientAuthRegistry.")
        remediations.append("Ensure revoke_client removes credentials immediately from active lookup.")

    dim = {
        "score": score,
        "max_score": 15,
        "checks": checks,
    }
    return dim, findings, remediations


async def _audit_dtn_spool(
    bundle_count: int,
    payload_bytes: int,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    from kdn.carriers.dtn_spool import run_live_dtn_mesh_sync_test

    findings: List[str] = []
    remediations: List[str] = []

    with tempfile.TemporaryDirectory(prefix="kdn_v277_dtn_") as td:
        res = await run_live_dtn_mesh_sync_test(
            bundle_count=bundle_count,
            payload_bytes=payload_bytes,
            spool_dir=td,
        )

    checks = {
        "sync_passed": bool(res.get("passed")),
        "disk_persistence_verified": bool(res.get("disk_persistence_verified")),
        "mule_decryption_blocked": bool(res.get("mule_decryption_blocked")),
        "plaintext_verified": bool(res.get("plaintext_verified")),
        "tombstone_purged_on_mule": bool(res.get("tombstone_purged_on_mule")),
    }

    score = 0
    for key, pts, msg, rem in (
        (
            "sync_passed",
            5,
            "Live DTN store-and-forward sync test failed.",
            "Inspect DTN bundle exchange between origin, mule, and exit nodes.",
        ),
        (
            "disk_persistence_verified",
            5,
            "DTN spool failed disk persistence verification across reloads.",
            "Verify atomic JSON/binary spool flush in DTNSpool.",
        ),
        (
            "mule_decryption_blocked",
            5,
            "Intermediate DTN mule was not blocked from decrypting origin payloads.",
            "Enforce end-to-end exit-key AEAD encryption on DTN bundles.",
        ),
        (
            "plaintext_verified",
            5,
            "Exit gateway failed to recover original DTN bundle plaintexts.",
            "Verify exit decryption and bundle reassembly in DTNSpool.",
        ),
        (
            "tombstone_purged_on_mule",
            5,
            "Delivery receipt tombstone did not purge delivered bundle on mule.",
            "Verify tombstone propagation removes delivered ciphertext from relay spools.",
        ),
    ):
        if checks[key]:
            score += pts
        else:
            findings.append(msg)
            remediations.append(rem)

    dim = {
        "score": score,
        "max_score": 25,
        "checks": checks,
        "bundle_count": bundle_count,
        "payload_bytes": payload_bytes,
    }
    return dim, findings, remediations


async def _audit_mesh_beacon_discovery(
    bundle_count: int,
    payload_bytes: int,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    from kdn.carriers.mesh_discovery import run_live_mesh_discovery_test

    findings: List[str] = []
    remediations: List[str] = []

    discovery_bundles = max(1, min(bundle_count, 3))
    res = await run_live_mesh_discovery_test(
        bundle_count=discovery_bundles,
        payload_bytes=payload_bytes,
    )

    decrypted_cnt = int(res.get("decrypted_on_exit_count", 0))
    checks = {
        "discovery_passed": bool(res.get("passed")),
        "rogue_beacon_rejected": bool(res.get("rogue_beacon_rejected")),
        "replay_beacon_rejected": bool(res.get("replay_beacon_rejected")),
        "multi_hop_exit_learned": bool(res.get("multi_hop_exit_learned")),
        "auto_dtn_delivered_to_exit": bool(
            res.get("auto_dtn_delivered_to_exit") and decrypted_cnt >= discovery_bundles
        ),
    }

    score = 0
    for key, pts, msg, rem in (
        (
            "discovery_passed",
            4,
            "Live UDP mesh beacon discovery loopback test failed.",
            "Check MeshDiscoveryService UDP bind and HMAC-BLAKE2s beacon loop.",
        ),
        (
            "rogue_beacon_rejected",
            4,
            "Unauthenticated rogue mesh beacon was not rejected.",
            "Verify BLAKE2s-PSK MAC authentication on all incoming mesh beacons.",
        ),
        (
            "replay_beacon_rejected",
            4,
            "Replayed UDP mesh beacon was not rejected.",
            "Enforce beacon nonce/timestamp anti-replay cache.",
        ),
        (
            "multi_hop_exit_learned",
            4,
            "Origin node failed to learn multi-hop exit route via relay beacon.",
            "Check hop-count propagation and exit-advertisement forwarding.",
        ),
        (
            "auto_dtn_delivered_to_exit",
            4,
            "Automatic DTN handoff to discovered exit gateway failed.",
            "Verify mesh-triggered DTN sync pushes all queued bundles to best exit.",
        ),
    ):
        if checks[key]:
            score += pts
        else:
            findings.append(msg)
            remediations.append(rem)

    dim = {
        "score": score,
        "max_score": 20,
        "checks": checks,
        "discovery_bundle_count": discovery_bundles,
        "decrypted_on_exit_count": decrypted_cnt,
    }
    return dim, findings, remediations


def _audit_cross_os_offgrid_parity(
    target_os: str,
    mesh_transport: str,
) -> Tuple[Dict[str, Any], List[str], List[str]]:
    # Import kdn.evasion first to prevent circular import in kdn.platforms.__init__
    import kdn.evasion  # noqa: F401
    from kdn.platforms.drivers import (
        AndroidRootPlatformDriver,
        LinuxPlatformDriver,
        WindowsPlatformDriver,
    )

    findings: List[str] = []
    remediations: List[str] = []

    linux_plan = LinuxPlatformDriver.build_tproxy_plan()
    linux_bridge = LinuxPlatformDriver.build_chinvat_dns_bridge_plan()
    win_evasion = WindowsPlatformDriver.build_windivert_dpi_evasion_plan()
    win_nrpt = WindowsPlatformDriver.build_nrpt_dns_pin_plan()
    android_mesh = AndroidRootPlatformDriver.build_wifi_p2p_mesh_and_adb_plan()
    android_hotspot = AndroidRootPlatformDriver.build_hotspot_gateway_repeater_plan()

    checks = {
        "linux_plans_ready": bool(linux_plan.commands and linux_bridge.commands),
        "windows_plans_ready": bool(win_evasion.commands and win_nrpt.commands),
        "android_root_mesh_plans_ready": bool(
            android_mesh.commands and android_hotspot.commands
        ),
        "target_os_supported": target_os in SUPPORTED_TARGET_OS,
        "mesh_transport_supported": mesh_transport in SUPPORTED_MESH_TRANSPORTS,
    }

    score = 0
    if checks["linux_plans_ready"]:
        score += 4
    else:
        findings.append("Linux TPROXY / Chinvat bridge off-grid plans returned empty commands.")
        remediations.append("Verify LinuxPlatformDriver plan builders.")

    if checks["windows_plans_ready"]:
        score += 4
    else:
        findings.append("Windows WinDivert / NRPT plans returned empty commands.")
        remediations.append("Verify WindowsPlatformDriver plan builders.")

    if checks["android_root_mesh_plans_ready"]:
        score += 4
    else:
        findings.append("Rooted Android Wi-Fi P2P / ADB mesh & hotspot plans returned empty commands.")
        remediations.append("Verify AndroidRootPlatformDriver off-grid mesh plan builders.")

    if checks["target_os_supported"] and checks["mesh_transport_supported"]:
        score += 3
    else:
        findings.append(
            f"Unsupported target_os={target_os!r} or mesh_transport={mesh_transport!r}."
        )
        remediations.append(
            f"Use target_os in {SUPPORTED_TARGET_OS} and mesh_transport in {SUPPORTED_MESH_TRANSPORTS}."
        )

    dim = {
        "score": score,
        "max_score": 15,
        "checks": checks,
        "platform_plan_counts": {
            "linux": len(linux_plan.commands) + len(linux_bridge.commands),
            "windows": len(win_evasion.commands) + len(win_nrpt.commands),
            "android-root": len(android_mesh.commands) + len(android_hotspot.commands),
        },
        "supported_platforms": list(SUPPORTED_TARGET_OS),
    }
    return dim, findings, remediations


async def audit_mesh_crypto_suite_async(
    *,
    target_os: str = "linux",
    mesh_transport: str = "udp-lan-beacon",
    bundle_count: int = 3,
    payload_bytes: int = 512,
    replay_window_size: int = 64,
    psk_label: str = "kdn-audit-ephemeral-psk-v277",
) -> Dict[str, Any]:
    """Run the complete offline DTN mesh, spool & zero-fingerprint crypto audit."""
    t0 = time.perf_counter()

    norm_os = str(target_os or "linux").strip().lower()
    norm_transport = str(mesh_transport or "udp-lan-beacon").strip().lower()
    clamped_bundles = max(1, min(int(bundle_count), 8))
    clamped_payload = max(64, min(int(payload_bytes), 4096))
    clamped_window = max(16, min(int(replay_window_size), 256))
    audit_psk = hashlib.sha256(str(psk_label).encode("utf-8")).digest()

    d1, f1, r1 = _audit_noise_handshake_aead_replay(audit_psk, clamped_window)
    d2, f2, r2 = _audit_psk_and_client_auth(audit_psk)
    d3, f3, r3 = await _audit_dtn_spool(clamped_bundles, clamped_payload)
    d4, f4, r4 = await _audit_mesh_beacon_discovery(clamped_bundles, clamped_payload)
    d5, f5, r5 = _audit_cross_os_offgrid_parity(norm_os, norm_transport)

    dimensions = {
        "noise_handshake_aead_replay": d1,
        "psk_and_client_auth_hygiene": d2,
        "dtn_store_and_forward_spool": d3,
        "mesh_beacon_discovery_routing": d4,
        "cross_os_offgrid_parity": d5,
    }
    total_score = sum(int(d["score"]) for d in dimensions.values())
    grade = _grade_for_score(total_score)
    findings = f1 + f2 + f3 + f4 + f5
    remediations = r1 + r2 + r3 + r4 + r5

    digest_basis = {
        "version": "2.77.0",
        "evidence_type": "local_mesh_crypto_audit",
        "target_os": norm_os,
        "mesh_transport": norm_transport,
        "bundle_count": clamped_bundles,
        "payload_bytes": clamped_payload,
        "replay_window_size": clamped_window,
        "mesh_crypto_audit_score": total_score,
        "grade": grade,
        "dimensions": {
            k: {
                "score": v["score"],
                "max_score": v["max_score"],
                "checks": v["checks"],
            }
            for k, v in dimensions.items()
        },
    }
    audit_sha256 = hashlib.sha256(
        json.dumps(digest_basis, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "version": "2.77.0",
        "evidence_type": "local_mesh_crypto_audit",
        "target_os": norm_os,
        "mesh_transport": norm_transport,
        "bundle_count": clamped_bundles,
        "payload_bytes": clamped_payload,
        "replay_window_size": clamped_window,
        "mesh_crypto_audit_score": total_score,
        "max_score": 100,
        "grade": grade,
        "passed": total_score >= 80,
        "dimensions": dimensions,
        "findings": findings,
        "remediation_steps": remediations,
        "audit_sha256": audit_sha256,
        "elapsed_ms": elapsed_ms,
    }


def audit_mesh_crypto_suite(
    *,
    target_os: str = "linux",
    mesh_transport: str = "udp-lan-beacon",
    bundle_count: int = 3,
    payload_bytes: int = 512,
    replay_window_size: int = 64,
    psk_label: str = "kdn-audit-ephemeral-psk-v277",
) -> Dict[str, Any]:
    """Synchronous entry point for CLI and direct Python callers."""
    coro = audit_mesh_crypto_suite_async(
        target_os=target_os,
        mesh_transport=mesh_transport,
        bundle_count=bundle_count,
        payload_bytes=payload_bytes,
        replay_window_size=replay_window_size,
        psk_label=psk_label,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    # Fallback when called inside an active event loop
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


__all__ = [
    "SUPPORTED_TARGET_OS",
    "SUPPORTED_MESH_TRANSPORTS",
    "MESH_CRYPTO_GRADE_THRESHOLDS",
    "audit_mesh_crypto_suite_async",
    "audit_mesh_crypto_suite",
]
