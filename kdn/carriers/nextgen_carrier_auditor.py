"""
Project KDN v2.74.0 — Offline Next-Gen Covert Carrier Suite Auditor
(`kdn.carriers.nextgen_carrier_auditor`)
===================================================================

Cross-audits Project KDN's 4 next-generation covert carriers completely offline
(zero external internet calls) across 5 weighted dimensions (0–100
`nextgen_carrier_audit_score`):

  1. ShadowTLS v3 Handshake Hijack, Active-Probe Immunity & Anti-Splice (20 pts)
     - Runs `run_live_shadowtls_v3_test` verifying real TLS 1.3 handshake
       authentication, transparent active-probe decoy passthrough,
       `bad_record_mac` anti-splice enforcement, and stealth audit >= 85.

  2. AnyTLS TLS-in-TLS Padding, Idle Session Pool & Decoy Defense (20 pts)
     - Runs `run_live_anytls_test` verifying multi-stage `CMD_WASTE` padding,
       server-pushed padding updates, persistent idle session pooling,
       HTTP decoy defense on active probes, ClientHello masking >= 0.90,
       and PolicyController adaptation handoff.

  3. XHTTP v2 Dual-Path Asymmetric Separation, XMUX & X-Padding (20 pts)
     - Runs `run_live_xhttp_dual_test` verifying distinct uplink/downlink ports
       and SNIs, asymmetric POST uplink + SSE downlink echo integrity,
       randomized X-Padding entropy, XMUX connection reuse, active-probe decoy
       response, and PolicyController handoff.

  4. VayDNS v2 / NoizDNS + Soar 9-RR Rotation & TCP/53 Fallback (25 pts)
     - Runs `run_live_vaydns_noiz_self_test` verifying all 9 DNS RR codecs
       (`TXT`/`CAA`/`SRV`/`CNAME`/`AAAA`/`MX`/`NS`/`A`/`NULL`), live
       sinkhole-aware RR rotation (`TXT -> CAA -> SRV`), Soar UDP/53 ->
       RFC 1035 TCP/53 blackout fallback, NoizDNS cover queries, and stealth
       audit >= 85.

  5. Cross-OS & Multi-Core Synthesis Parity (15 pts)
     - Verifies Windows, Linux, and Rooted Android (`su`) synthesis parity
       plus sing-box, Xray-core (`vless://`), and Mihomo YAML outputs across
       all 4 next-gen carriers.

Strictly Windows, Linux, and Rooted Android (`su`) platform scope.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Dict, List


SUPPORTED_TARGET_OS = ("windows", "linux", "android-root")
SUPPORTED_SHADOWTLS_PRESETS = ("strict-icloud-tls13", "wildcard-cdn-edge", "stealth-azure-tls13")
SUPPORTED_ANYTLS_PRESETS = ("default", "aggressive-iran-dpi", "low-overhead-mobile")
SUPPORTED_XHTTP_PRESETS = ("cdn-asymmetric-iran", "stream-one-fastly", "packet-up-dual-cdn")
SUPPORTED_VAYDNS_PRESETS = ("iran-nin-survival", "aggressive-noiz-cover", "tcp53-soar-first")


def _carrier_platform(os_name: str) -> str:
    return "android" if os_name == "android-root" else os_name


def _grade_score(score: float) -> str:
    if score >= 95.0:
        return "A_NEXTGEN_CARRIERS_VERIFIED"
    if score >= 85.0:
        return "B_NEXTGEN_CARRIERS_STRONG"
    if score >= 70.0:
        return "C_NEXTGEN_CARRIERS_PARTIAL"
    if score >= 50.0:
        return "D_NEXTGEN_CARRIERS_DEGRADED"
    return "F_NEXTGEN_CARRIERS_BROKEN"


def _compute_audit_sha256(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def audit_nextgen_carriers_async(
    target_os: str = "linux",
    shadowtls_preset: str = "strict-icloud-tls13",
    anytls_preset: str = "default",
    xhttp_preset: str = "cdn-asymmetric-iran",
    vaydns_preset: str = "iran-nin-survival",
    payload_bytes: int = 512,
) -> Dict[str, Any]:
    """Run the 5-dimension offline Next-Gen Covert Carrier Suite audit."""
    t0 = time.perf_counter()

    target_os = str(target_os or "linux").strip().lower()
    if target_os not in SUPPORTED_TARGET_OS:
        target_os = "linux"
    payload_bytes = max(128, min(int(payload_bytes or 512), 4096))

    from .shadowtls_v3 import run_live_shadowtls_v3_test, synthesize_shadowtls_v3_bundle
    from .anytls import run_live_anytls_test, synthesize_anytls_bundle
    from .xhttp_dual import run_live_xhttp_dual_test, synthesize_xhttp_dual_bundle
    from .vaydns_noiz import run_live_vaydns_noiz_self_test, synthesize_vaydns_noiz_bundle

    findings: List[str] = []
    dimensions: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Dimension 1: ShadowTLS v3 (20 pts)
    # ------------------------------------------------------------------
    d1_pts = 0.0
    stls_res = await run_live_shadowtls_v3_test(
        preset=shadowtls_preset,
        strict_mode=True,
        platform=_carrier_platform(target_os),
    )
    stls_stealth = stls_res.get("stealth_audit", {})
    stls_core_ok = (
        bool(stls_res.get("ok"))
        and bool(stls_res.get("echo_ok"))
        and int(stls_res.get("authenticated_sessions", 0)) >= 1
    )
    stls_defense_ok = (
        bool(stls_res.get("active_probe_immune"))
        and bool(stls_res.get("bad_record_mac_enforced"))
        and int(stls_res.get("active_probes_proxied", 0)) >= 1
        and int(stls_res.get("bad_record_mac_alerts_sent", 0)) >= 1
        and float(stls_stealth.get("stealth_score", 0.0)) >= 85.0
    )
    if stls_core_ok:
        d1_pts += 10.0
    else:
        findings.append("ShadowTLS v3 loopback handshake/echo verification failed.")
    if stls_defense_ok:
        d1_pts += 10.0
    else:
        findings.append("ShadowTLS v3 active-probe immunity or bad_record_mac anti-splice failed.")

    dimensions["shadowtls_v3"] = {
        "score": round(d1_pts, 2),
        "max_score": 20.0,
        "passed": d1_pts == 20.0,
        "preset": stls_res.get("preset"),
        "sni": stls_res.get("sni"),
        "echo_ok": bool(stls_res.get("echo_ok")),
        "active_probe_immune": bool(stls_res.get("active_probe_immune")),
        "bad_record_mac_enforced": bool(stls_res.get("bad_record_mac_enforced")),
        "stealth_score": stls_stealth.get("stealth_score"),
        "stealth_grade": stls_stealth.get("grade"),
    }

    # ------------------------------------------------------------------
    # Dimension 2: AnyTLS (20 pts)
    # ------------------------------------------------------------------
    d2_pts = 0.0
    anytls_res = await run_live_anytls_test(
        padding_preset=anytls_preset,
        target_os=target_os,
        push_padding_update=True,
        feed_policy_controller=True,
    )
    anytls_pool = anytls_res.get("idle_session_pool", {})
    anytls_audit = anytls_res.get("tls_in_tls_audit", {})
    anytls_policy = anytls_res.get("policy_handoff", {})

    anytls_core_ok = (
        bool(anytls_res.get("passed"))
        and bool(anytls_res.get("echo_ok"))
        and bool(anytls_res.get("active_probe_decoy_ok"))
        and bool(anytls_res.get("server_padding_updated"))
    )
    anytls_stealth_ok = (
        int(anytls_res.get("waste_padding_bytes_sent", 0)) > 0
        and int(anytls_pool.get("idle_count", 0)) >= 1
        and float(anytls_audit.get("clienthello_mask_rate", 0.0)) >= 0.90
        and bool(anytls_policy.get("changed"))
    )
    if anytls_core_ok:
        d2_pts += 10.0
    else:
        findings.append("AnyTLS loopback echo, decoy defense, or server padding update failed.")
    if anytls_stealth_ok:
        d2_pts += 10.0
    else:
        findings.append("AnyTLS idle-session pool, ClientHello mask rate, or policy handoff failed.")

    dimensions["anytls"] = {
        "score": round(d2_pts, 2),
        "max_score": 20.0,
        "passed": d2_pts == 20.0,
        "padding_preset": anytls_res.get("padding_preset"),
        "echo_ok": bool(anytls_res.get("echo_ok")),
        "active_probe_decoy_ok": bool(anytls_res.get("active_probe_decoy_ok")),
        "waste_padding_bytes_sent": int(anytls_res.get("waste_padding_bytes_sent", 0)),
        "idle_pool_count": int(anytls_pool.get("idle_count", 0)),
        "clienthello_mask_rate": anytls_audit.get("clienthello_mask_rate"),
        "policy_handoff_changed": bool(anytls_policy.get("changed")),
    }

    # ------------------------------------------------------------------
    # Dimension 3: XHTTP v2 Dual-Path (20 pts)
    # ------------------------------------------------------------------
    d3_pts = 0.0
    xhttp_res = await run_live_xhttp_dual_test(
        preset=xhttp_preset,
        payload_bytes=payload_bytes,
        target_os=target_os,
        feed_policy_controller=True,
    )
    xhttp_pad = xhttp_res.get("padding_stats", {})
    xhttp_xmux = xhttp_res.get("xmux_pool", {})
    xhttp_stealth = xhttp_res.get("stealth_audit", {})
    xhttp_policy = xhttp_res.get("policy_handoff", {})

    xhttp_core_ok = (
        bool(xhttp_res.get("passed"))
        and bool(xhttp_res.get("echo_ok"))
        and bool(xhttp_res.get("distinct_uplink_downlink_ports"))
        and bool(xhttp_res.get("active_probe_decoy_ok"))
    )
    xhttp_asym_ok = (
        int(xhttp_res.get("uplink_posts_sent", 0)) >= 1
        and int(xhttp_res.get("downlink_sse_frames_pushed", 0)) >= 1
        and int(xhttp_pad.get("unique_lengths", 0)) >= 2
        and int(xhttp_xmux.get("total_reused", 0)) >= 1
        and bool(xhttp_stealth.get("distinct_uplink_downlink_sni"))
        and bool(xhttp_policy.get("changed"))
    )
    if xhttp_core_ok:
        d3_pts += 10.0
    else:
        findings.append("XHTTP v2 Dual-Path loopback echo, distinct ports, or decoy check failed.")
    if xhttp_asym_ok:
        d3_pts += 10.0
    else:
        findings.append("XHTTP v2 Dual-Path X-Padding entropy, XMUX reuse, or policy handoff failed.")

    dimensions["xhttp_dual"] = {
        "score": round(d3_pts, 2),
        "max_score": 20.0,
        "passed": d3_pts == 20.0,
        "preset": xhttp_res.get("preset"),
        "xhttp_mode": xhttp_res.get("xhttp_mode"),
        "distinct_uplink_downlink_ports": bool(xhttp_res.get("distinct_uplink_downlink_ports")),
        "uplink_sni": xhttp_res.get("uplink_sni"),
        "downlink_sni": xhttp_res.get("downlink_sni"),
        "padding_unique_lengths": int(xhttp_pad.get("unique_lengths", 0)),
        "xmux_reused": int(xhttp_xmux.get("total_reused", 0)),
        "active_probe_decoy_ok": bool(xhttp_res.get("active_probe_decoy_ok")),
        "policy_handoff_changed": bool(xhttp_policy.get("changed")),
    }

    # ------------------------------------------------------------------
    # Dimension 4: VayDNS v2 / NoizDNS + Soar (25 pts)
    # ------------------------------------------------------------------
    d4_pts = 0.0
    vay_res = await run_live_vaydns_noiz_self_test(
        preset=vaydns_preset,
        platform=_carrier_platform(target_os),
    )
    vay_stats = vay_res.get("server_stats", {})
    vay_stealth = vay_res.get("stealth_audit", {})
    vay_rotations = vay_res.get("rotations", [])

    vay_codecs_ok = bool(vay_res.get("ok")) and bool(vay_res.get("all_9_rr_types_verified"))
    vay_stages_ok = (
        bool(vay_res.get("stage1_udp_txt_ok"))
        and bool(vay_res.get("stage2_rr_rotation_ok"))
        and bool(vay_res.get("stage3_tcp53_fallback_ok"))
        and vay_res.get("final_transport") == "tcp"
        and int(vay_res.get("tcp_fallbacks", 0)) >= 1
        and len(vay_rotations) >= 2
    )
    vay_noiz_ok = (
        int(vay_stats.get("cover_queries", 0)) >= 1
        and float(vay_stealth.get("score", 0.0)) >= 85.0
    )
    if vay_codecs_ok:
        d4_pts += 8.0
    else:
        findings.append("VayDNS v2 did not verify all 9 DNS RR codecs cleanly.")
    if vay_stages_ok:
        d4_pts += 10.0
    else:
        findings.append("VayDNS v2 RR rotation or Soar UDP/53 -> TCP/53 fallback failed.")
    if vay_noiz_ok:
        d4_pts += 7.0
    else:
        findings.append("NoizDNS cover-query obfuscation or stealth score (<85) failed.")

    dimensions["vaydns_noiz_soar"] = {
        "score": round(d4_pts, 2),
        "max_score": 25.0,
        "passed": d4_pts == 25.0,
        "preset": vay_res.get("preset"),
        "all_9_rr_types_verified": bool(vay_res.get("all_9_rr_types_verified")),
        "stage1_udp_txt_ok": bool(vay_res.get("stage1_udp_txt_ok")),
        "stage2_rr_rotation_ok": bool(vay_res.get("stage2_rr_rotation_ok")),
        "stage3_tcp53_fallback_ok": bool(vay_res.get("stage3_tcp53_fallback_ok")),
        "final_active_rr": vay_res.get("final_active_rr"),
        "final_transport": vay_res.get("final_transport"),
        "rotations_count": len(vay_rotations),
        "cover_queries": int(vay_stats.get("cover_queries", 0)),
        "stealth_score": vay_stealth.get("score"),
    }

    # ------------------------------------------------------------------
    # Dimension 5: Cross-OS & Multi-Core Synthesis Parity (15 pts)
    # ------------------------------------------------------------------
    d5_pts = 0.0
    os_parity: Dict[str, Dict[str, bool]] = {}
    for os_name in SUPPORTED_TARGET_OS:
        b_stls = synthesize_shadowtls_v3_bundle(preset=shadowtls_preset, platform=_carrier_platform(os_name))
        b_any = synthesize_anytls_bundle(padding_preset=anytls_preset, target_os=os_name)
        b_xhttp = synthesize_xhttp_dual_bundle(preset=xhttp_preset, target_os=os_name)
        b_vay = synthesize_vaydns_noiz_bundle(preset=vaydns_preset, platform=_carrier_platform(os_name))

        os_parity[os_name] = {
            "shadowtls_singbox_and_plan": bool(b_stls.get("sing_box_server")) and bool(b_stls.get("sing_box_client")) and bool(b_stls.get("platform_plan")),
            "anytls_singbox_mihomo_and_plan": bool(b_any.get("singbox_outbound")) and bool(b_any.get("mihomo_yaml")) and bool(b_any.get("runtime_plan")),
            "xhttp_xray_vless_and_plan": bool(b_xhttp.get("xray_outbound")) and str(b_xhttp.get("vless_uri", "")).startswith("vless://") and bool(b_xhttp.get("runtime_plan")),
            "vaydns_apply_rollback_and_tcp": bool(b_vay.get("apply_commands")) and bool(b_vay.get("rollback_commands")) and bool(b_vay.get("enable_tcp_fallback")),
        }

    all_os_ok = all(all(checks.values()) for checks in os_parity.values())
    if all_os_ok:
        d5_pts = 15.0
    else:
        passed_checks = sum(1 for checks in os_parity.values() for ok in checks.values() if ok)
        total_checks = len(SUPPORTED_TARGET_OS) * 4
        d5_pts = round(15.0 * (passed_checks / max(total_checks, 1)), 2)
        findings.append("One or more next-gen carrier bundles failed Windows/Linux/Rooted Android synthesis parity.")

    dimensions["cross_os_and_core_parity"] = {
        "score": round(d5_pts, 2),
        "max_score": 15.0,
        "passed": all_os_ok,
        "os_parity": os_parity,
    }

    total_score = round(sum(float(d["score"]) for d in dimensions.values()), 2)
    grade = _grade_score(total_score)
    passed = total_score >= 90.0 and len(findings) == 0

    result_core: Dict[str, Any] = {
        "passed": passed,
        "evidence_type": "local_nextgen_carrier_audit",
        "nextgen_carrier_audit_score": total_score,
        "grade": grade,
        "target_os": target_os,
        "presets": {
            "shadowtls_v3": shadowtls_preset,
            "anytls": anytls_preset,
            "xhttp_dual": xhttp_preset,
            "vaydns_noiz": vaydns_preset,
        },
        "payload_bytes": payload_bytes,
        "dimensions": dimensions,
        "findings": findings,
    }
    audit_sha256 = _compute_audit_sha256(result_core)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        **result_core,
        "audit_sha256": audit_sha256,
        "elapsed_ms": elapsed_ms,
    }


def audit_nextgen_carriers(
    target_os: str = "linux",
    shadowtls_preset: str = "strict-icloud-tls13",
    anytls_preset: str = "default",
    xhttp_preset: str = "cdn-asymmetric-iran",
    vaydns_preset: str = "iran-nin-survival",
    payload_bytes: int = 512,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and synchronous callers."""
    return asyncio.run(
        audit_nextgen_carriers_async(
            target_os=target_os,
            shadowtls_preset=shadowtls_preset,
            anytls_preset=anytls_preset,
            xhttp_preset=xhttp_preset,
            vaydns_preset=vaydns_preset,
            payload_bytes=payload_bytes,
        )
    )


__all__ = [
    "SUPPORTED_TARGET_OS",
    "SUPPORTED_SHADOWTLS_PRESETS",
    "SUPPORTED_ANYTLS_PRESETS",
    "SUPPORTED_XHTTP_PRESETS",
    "SUPPORTED_VAYDNS_PRESETS",
    "audit_nextgen_carriers_async",
    "audit_nextgen_carriers",
]
