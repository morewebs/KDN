"""
Project KDN v2.71.0 — Offline QUICstep / Stork Connection Migration &
Mid-Stream Stall Resumption Auditor (`kdn.router.session_migration_auditor`)
============================================================================

Cross-audits Project KDN's QUICstep / Stork connection migration, RFC 9000
PATH_CHALLENGE/PATH_RESPONSE DCID rotation, IRGFW 10-packet graylist stall
recovery, and HMAC-SHA256 resumption ticket security across Windows, Linux,
and Rooted Android (`su`) without requiring external internet access:

  1. QUIC Wire Classification & Frame Parsing (20 pts):
     - QUIC v2 Long-Header Initial classified as `contains_sni_risk=True`
       with `route_hint="proxy"`
     - 1-RTT Short-Header classified as `contains_sni_risk=False` with
       `route_hint="direct_migrated"`
     - Exact frame/DCID/payload round-trip via `parse_quic_frame`
  2. HMAC-SHA256 Resumption Ticket Fail-Closed Security (25 pts):
     - Valid ticket verification (exact `stream_offset` & `dcid`)
     - Fail-closed rejection on expiry, tampered HMAC, mutated payload,
       wrong signing key, and mismatched `session_id`
  3. Live Loopback Migration, Stall Recovery & Refusal Revert (30 pts):
     - Executes `run_live_session_migration_test` over loopback
     - Verifies stream integrity, `>= 2` distinct client paths,
       `PATH_CHALLENGE` answers, IRGFW stall recovery, ticket tamper/expiry
       rejection, and clean single-timeout refusal revert
  4. Multi-Core Config Parity (15 pts):
     - Validates `singbox` (`route`, `experimental`), `xray_xhttp`
       (`streamSettings`, `kdn_frontier_rotation`), and sinkhole-free frontiers
  5. Cross-OS Platform Hook Plans (10 pts):
     - Verifies Windows, Linux, and Rooted Android (`su`) hook plans.

Honest provenance: every report carries
`evidence_type: "local_session_migration_audit"` and a deterministic
SHA-256 digest (`audit_sha256`).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import copy
import hashlib
import json
from typing import Any, Dict, List

from .session_migration import (
    MIGRATION_PROFILES,
    build_quic_long_packet,
    build_quic_short_packet,
    classify_quic_packet,
    issue_resumption_ticket,
    parse_quic_frame,
    run_live_session_migration_test,
    synthesize_migration_configs,
    verify_resumption_ticket,
)

SUPPORTED_TARGET_OS = ("windows", "linux", "android-root")
SUPPORTED_MIGRATION_PROFILES = tuple(MIGRATION_PROFILES.keys())
IRAN_SINKHOLE_MARKERS = ("10.10.34.34", "10.10.34.35", "10.10.34.36")


def _run_coro_safely(coro: Any) -> Any:
    """Run an async coroutine cleanly whether or not an event loop is already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _grade_from_score(score: float) -> str:
    if score >= 95.0:
        return "A_MIGRATION_VERIFIED"
    if score >= 85.0:
        return "B_MIGRATION_HEALTHY"
    if score >= 70.0:
        return "C_MIGRATION_DEGRADED"
    if score >= 50.0:
        return "D_MIGRATION_WEAK"
    return "F_MIGRATION_BROKEN"


def audit_quic_wire_classification() -> Dict[str, Any]:
    """Audit QUIC v2 Long-Header vs 1-RTT Short-Header classification and frame parsing."""
    dcid = bytes.fromhex("a1b2c3d4e5f60718")
    challenge_token = b"KDN-CHAL"
    long_pkt = build_quic_long_packet(dcid, 0x06, b"client-hello-sni", packet_type="Initial")
    short_pkt = build_quic_short_packet(dcid, 0x1A, challenge_token)

    long_cls = classify_quic_packet(long_pkt)
    short_cls = classify_quic_packet(short_pkt)
    parsed_cls, frame_type, frame_payload = parse_quic_frame(short_pkt)

    long_ok = (
        bool(long_cls.get("is_quic"))
        and long_cls.get("header_form") == "long"
        and bool(long_cls.get("contains_sni_risk"))
        and long_cls.get("route_hint") == "proxy"
        and long_cls.get("dcid") == dcid.hex()
    )
    short_ok = (
        bool(short_cls.get("is_quic"))
        and short_cls.get("header_form") == "short_1rtt"
        and not bool(short_cls.get("contains_sni_risk"))
        and short_cls.get("route_hint") == "direct_migrated"
        and short_cls.get("dcid") == dcid.hex()
    )
    parse_ok = (
        parsed_cls.get("dcid") == dcid.hex()
        and frame_type == 0x1A
        and frame_payload == challenge_token
    )

    checks = [long_ok, short_ok, parse_ok]
    score = round(20.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 20.0,
        "long_header_proxy_routed": long_ok,
        "short_header_direct_migrated": short_ok,
        "frame_roundtrip_ok": parse_ok,
        "dcid_hex": dcid.hex(),
        "parsed_frame_type": frame_type,
    }


def audit_resumption_ticket_security() -> Dict[str, Any]:
    """Audit HMAC-SHA256 resumption ticket issuance and 5 fail-closed tamper/expiry checks."""
    signing_key = "kdn-v271-migration-audit-key"
    base_ts = 1700000000.0
    dcid_hex = "0102030405060708"
    ticket = issue_resumption_ticket(
        session_id="kdn-sess-v271",
        dcid_hex=dcid_hex,
        stream_offset=8192,
        frontier="fastly-anycast-edge",
        signing_key=signing_key,
        epoch=2,
        ttl_sec=120,
        now_ts=base_ts,
    )

    verified = verify_resumption_ticket(
        ticket,
        signing_key=signing_key,
        expected_session_id="kdn-sess-v271",
        now_ts=base_ts + 30.0,
    )
    valid_ok = (
        verified.get("session_id") == "kdn-sess-v271"
        and verified.get("dcid") == dcid_hex
        and int(verified.get("stream_offset", -1)) == 8192
    )

    def _rejects(fn: Any) -> bool:
        try:
            fn()
            return False
        except ValueError:
            return True

    expired_rejected = _rejects(
        lambda: verify_resumption_ticket(
            ticket,
            signing_key=signing_key,
            expected_session_id="kdn-sess-v271",
            now_ts=base_ts + 500.0,
        )
    )

    tampered_hmac = copy.deepcopy(ticket)
    sig = str(tampered_hmac["hmac_sha256"])
    tampered_hmac["hmac_sha256"] = ("0" if not sig.startswith("0") else "1") + sig[1:]
    tampered_hmac_rejected = _rejects(
        lambda: verify_resumption_ticket(
            tampered_hmac,
            signing_key=signing_key,
            expected_session_id="kdn-sess-v271",
            now_ts=base_ts + 30.0,
        )
    )

    tampered_offset = copy.deepcopy(ticket)
    tampered_offset["stream_offset"] = 999999
    tampered_offset_rejected = _rejects(
        lambda: verify_resumption_ticket(
            tampered_offset,
            signing_key=signing_key,
            expected_session_id="kdn-sess-v271",
            now_ts=base_ts + 30.0,
        )
    )

    wrong_key_rejected = _rejects(
        lambda: verify_resumption_ticket(
            ticket,
            signing_key="wrong-signing-key",
            expected_session_id="kdn-sess-v271",
            now_ts=base_ts + 30.0,
        )
    )

    wrong_session_rejected = _rejects(
        lambda: verify_resumption_ticket(
            ticket,
            signing_key=signing_key,
            expected_session_id="other-session-id",
            now_ts=base_ts + 30.0,
        )
    )

    checks = [
        valid_ok,
        expired_rejected,
        tampered_hmac_rejected,
        tampered_offset_rejected,
        wrong_key_rejected,
        wrong_session_rejected,
    ]
    score = round(25.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 25.0,
        "valid_ticket_verified": valid_ok,
        "expired_ticket_rejected": expired_rejected,
        "tampered_hmac_rejected": tampered_hmac_rejected,
        "tampered_offset_rejected": tampered_offset_rejected,
        "wrong_key_rejected": wrong_key_rejected,
        "wrong_session_rejected": wrong_session_rejected,
    }


def audit_live_migration_and_stall_recovery(
    *,
    profile: str = "stork-post-headers",
    target_os: str = "linux",
    payload_bytes: int = 4096,
) -> Dict[str, Any]:
    """Audit live loopback QUICstep/Stork migration, PATH_CHALLENGE, stall recovery, and refusal revert."""
    live = _run_coro_safely(
        run_live_session_migration_test(
            profile=profile,
            target_os=target_os,
            payload_bytes=payload_bytes,
            chunk_size=512,
            feed_policy_controller=False,
        )
    )

    passed = bool(live.get("passed"))
    stream_ok = bool(live.get("stream_integrity_ok"))
    bytes_ok = int(live.get("bytes_transferred", 0)) == payload_bytes
    multi_path_ok = int(live.get("distinct_client_paths_seen", 0)) >= 2
    path_chal_ok = int(live.get("path_challenges_answered", 0)) >= 1
    stall_ok = bool(live.get("stall_simulated_and_recovered"))
    tamper_ok = bool(live.get("tampered_ticket_rejected"))
    expiry_ok = bool(live.get("expired_ticket_rejected"))
    refusal_ok = bool(live.get("refusal_reverted_cleanly"))

    checks = [
        passed,
        stream_ok,
        bytes_ok,
        multi_path_ok,
        path_chal_ok,
        stall_ok,
        tamper_ok,
        expiry_ok,
        refusal_ok,
    ]
    score = round(30.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 30.0,
        "profile": profile,
        "stream_integrity_ok": stream_ok,
        "bytes_transferred": int(live.get("bytes_transferred", 0)),
        "distinct_client_paths_seen": int(live.get("distinct_client_paths_seen", 0)),
        "path_challenges_answered": int(live.get("path_challenges_answered", 0)),
        "resumptions_accepted": int(live.get("resumptions_accepted", 0)),
        "stall_simulated_and_recovered": stall_ok,
        "refusal_reverted_cleanly": refusal_ok,
        "elapsed_ms": float(live.get("elapsed_ms", 0.0)),
    }


def audit_migration_config_and_hooks(
    *,
    profile: str = "stork-post-headers",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Audit sing-box, Xray-core XHTTP, frontier sinkhole hygiene, and 3-OS platform hooks."""
    cfg = synthesize_migration_configs(profile=profile, target_os=target_os)
    frontiers: List[str] = list(cfg.get("frontiers", []))
    raw_cfg = json.dumps(cfg)

    frontiers_ok = len(frontiers) >= 2
    no_sinkholes = not any(ip in raw_cfg for ip in IRAN_SINKHOLE_MARKERS)
    sb = cfg.get("singbox", {})
    singbox_ok = isinstance(sb, dict) and "route" in sb and "experimental" in sb
    xr = cfg.get("xray_xhttp", {})
    xray_ok = isinstance(xr, dict) and "streamSettings" in xr and "kdn_frontier_rotation" in xr

    config_checks = [frontiers_ok, no_sinkholes, singbox_ok, xray_ok]
    config_score = round(15.0 * (sum(1 for c in config_checks if c) / len(config_checks)), 2)

    hooks = cfg.get("platform_hooks", {})
    win_hooks = hooks.get("windows", [])
    lin_hooks = hooks.get("linux", [])
    and_hooks = hooks.get("android_root", [])
    win_ok = isinstance(win_hooks, list) and len(win_hooks) >= 1
    lin_ok = isinstance(lin_hooks, list) and len(lin_hooks) >= 1
    and_ok = isinstance(and_hooks, list) and len(and_hooks) >= 1
    hook_checks = [win_ok, lin_ok, and_ok]
    hook_score = round(10.0 * (sum(1 for c in hook_checks if c) / len(hook_checks)), 2)

    return {
        "config_parity": {
            "passed": all(config_checks),
            "score": config_score,
            "max_score": 15.0,
            "frontier_count": len(frontiers),
            "frontiers": frontiers,
            "sinkhole_free": no_sinkholes,
            "singbox_valid": singbox_ok,
            "xray_xhttp_valid": xray_ok,
        },
        "platform_hooks": {
            "passed": all(hook_checks),
            "score": hook_score,
            "max_score": 10.0,
            "windows_steps": len(win_hooks),
            "linux_steps": len(lin_hooks),
            "android_root_steps": len(and_hooks),
            "hooks": {
                "windows": win_hooks,
                "linux": lin_hooks,
                "android_root": and_hooks,
            },
        },
    }


def audit_session_migration_suite(
    *,
    profile: str = "stork-post-headers",
    target_os: str = "linux",
    payload_bytes: int = 4096,
) -> Dict[str, Any]:
    """Run the complete Offline QUICstep / Stork Connection Migration & Stall Resumption Audit."""
    norm_os = target_os.strip().lower()
    if norm_os not in SUPPORTED_TARGET_OS:
        raise ValueError(
            f"Unsupported target_os '{target_os}'. Must be one of: {', '.join(SUPPORTED_TARGET_OS)}"
        )
    if profile not in SUPPORTED_MIGRATION_PROFILES:
        raise ValueError(
            f"Unsupported profile '{profile}'. Must be one of: {', '.join(SUPPORTED_MIGRATION_PROFILES)}"
        )
    if not (512 <= payload_bytes <= 65536):
        raise ValueError("payload_bytes must be between 512 and 65536")

    wire_audit = audit_quic_wire_classification()
    ticket_audit = audit_resumption_ticket_security()
    live_audit = audit_live_migration_and_stall_recovery(
        profile=profile,
        target_os=norm_os,
        payload_bytes=payload_bytes,
    )
    cfg_and_hooks = audit_migration_config_and_hooks(profile=profile, target_os=norm_os)
    config_audit = cfg_and_hooks["config_parity"]
    hooks_audit = cfg_and_hooks["platform_hooks"]

    migration_score = round(
        wire_audit["score"]
        + ticket_audit["score"]
        + live_audit["score"]
        + config_audit["score"]
        + hooks_audit["score"],
        2,
    )
    grade = _grade_from_score(migration_score)
    all_passed = all(
        sec["passed"]
        for sec in (wire_audit, ticket_audit, live_audit, config_audit, hooks_audit)
    )

    body = {
        "ok": all_passed,
        "evidence_type": "local_session_migration_audit",
        "profile": profile,
        "target_os": norm_os,
        "supported_platforms": list(SUPPORTED_TARGET_OS),
        "supported_profiles": list(SUPPORTED_MIGRATION_PROFILES),
        "payload_bytes": payload_bytes,
        "migration_score": migration_score,
        "grade": grade,
        "quic_wire_classification": wire_audit,
        "resumption_ticket_security": ticket_audit,
        "live_migration_stall_recovery": live_audit,
        "config_parity": config_audit,
        "platform_hooks": hooks_audit,
    }
    digest_input = json.dumps(
        {
            "profile": profile,
            "target_os": norm_os,
            "payload_bytes": payload_bytes,
            "migration_score": migration_score,
            "grade": grade,
            "wire_passed": wire_audit["passed"],
            "ticket_passed": ticket_audit["passed"],
            "live_passed": live_audit["passed"],
            "config_passed": config_audit["passed"],
            "hooks_passed": hooks_audit["passed"],
        },
        sort_keys=True,
    ).encode("utf-8")
    body["audit_sha256"] = hashlib.sha256(digest_input).hexdigest()
    return body


__all__ = [
    "SUPPORTED_TARGET_OS",
    "SUPPORTED_MIGRATION_PROFILES",
    "audit_quic_wire_classification",
    "audit_resumption_ticket_security",
    "audit_live_migration_and_stall_recovery",
    "audit_migration_config_and_hooks",
    "audit_session_migration_suite",
]
