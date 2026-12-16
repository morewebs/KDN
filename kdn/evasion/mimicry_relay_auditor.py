"""
Project KDN v2.76.0 — Offline Adaptive Traffic Mimicry, JA4/SNI Desync &
Tor/Chinvat Relay Hygiene Auditor (`kdn.evasion.mimicry_relay_auditor`)
========================================================================

Cross-audits Project KDN's adaptive traffic mimicry, uTLS/SNI desync,
Tor pluggable transport (WebTunnel / obfs4 / Snowflake), and Chinvat
domestic relay chain engines completely offline across five weighted
dimensions (0–100 score, deterministic `audit_sha256`, strictly scoped to
Windows, Linux, and Rooted Android `su`):

  1. JA4 GREASE-Filtered Fingerprinting & ML-Evasion Traffic Mimicry (25 pts)
  2. uTLS ClientHello SNI Location, Record Fragmentation & Decoy Hygiene (15 pts)
  3. Tor Pluggable Transport Bundle & WebTunnel Active-Probe Decoy Hygiene (20 pts)
  4. Chinvat Domestic Relay Chain, Iran Sinkhole Failover & Zero-Trust Loopback (25 pts)
  5. Cross-OS Deployment & Rule Synthesis Parity (Windows / Linux / Rooted Android) (15 pts)
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
import time
from typing import Any, Dict, List


SUPPORTED_TARGET_OSES = ("windows", "linux", "android-root")
SUPPORTED_TRAFFIC_PROFILES = (
    "aparat_hls_video",
    "digikala_browsing",
    "shaparak_api",
    "voip_webrtc_media",
)
SUPPORTED_CHINVAT_SCENARIOS = (
    "dc-dns-sinkhole-failover",
    "port-hop-dpi-evasion",
    "tcp-rst-relay-cut",
)


def _normalize_target_os(target_os: str) -> str:
    norm = (target_os or "linux").strip().lower()
    if norm in ("android", "android_root", "rooted-android"):
        return "android-root"
    if norm not in SUPPORTED_TARGET_OSES:
        return "linux"
    return norm


def _chinvat_platform(target_os: str) -> str:
    return "android" if target_os == "android-root" else target_os


def _grade_score(score: float) -> str:
    if score >= 90.0:
        return "A_MIMICRY_RELAY_VERIFIED"
    if score >= 75.0:
        return "B_MIMICRY_RELAY_STRONG"
    if score >= 55.0:
        return "C_MIMICRY_RELAY_PARTIAL"
    if score >= 35.0:
        return "D_MIMICRY_RELAY_WEAK"
    return "F_MIMICRY_RELAY_BROKEN"


async def audit_mimicry_relay_suite_async(
    target_os: str = "linux",
    traffic_profile: str = "aparat_hls_video",
    decoy_sni: str = "cdn.aparat.com",
    tor_domain: str = "cdn.example.com",
    chinvat_scenario: str = "dc-dns-sinkhole-failover",
    payload_bytes: int = 8192,
    chaff_ratio: float = 0.15,
) -> Dict[str, Any]:
    """Run the 5-dimension offline audit for Traffic Mimicry, SNI Desync, Tor & Chinvat."""
    t0 = time.perf_counter()
    norm_os = _normalize_target_os(target_os)
    ch_plat = _chinvat_platform(norm_os)
    prof = traffic_profile if traffic_profile in SUPPORTED_TRAFFIC_PROFILES else "aparat_hls_video"
    sni = (decoy_sni or "cdn.aparat.com").strip()
    t_dom = (tor_domain or "cdn.example.com").strip()
    ch_scen = (chinvat_scenario or "dc-dns-sinkhole-failover").strip()
    pbytes = max(1024, min(int(payload_bytes), 32768))
    cratio = max(0.0, min(float(chaff_ratio), 0.5))

    from kdn.evasion.traffic_mimicry import (
        audit_kdn_ja4_profiles,
        run_live_traffic_mimicry_test,
    )
    from kdn.evasion.sni_spoof import build_utls_style_client_hello
    from kdn.evasion.engine import DecoyResponder, TLSFragmenter, locate_tls_sni
    from kdn.carriers.tor_bridge import (
        TorBridgeSpec,
        craft_webtunnel_upgrade_request,
        synthesize_tor_bundle,
        validate_bridge_line,
        verify_webtunnel_upgrade,
    )
    from kdn.carriers.chinvat_relay import (
        DomesticRelayNode,
        build_chinvat_deployment_plan,
        run_chinvat_scenario_async,
        run_live_chinvat_chain_test,
    )

    findings: List[str] = []
    dimensions: Dict[str, Dict[str, Any]] = {}

    # ── Dimension 1: JA4 Fingerprinting & ML-Evasion Traffic Mimicry (25 pts) ──
    ja4_audit = audit_kdn_ja4_profiles(sni=sni)
    mimicry_res = await run_live_traffic_mimicry_test(
        profile_name=prof,
        payload_bytes=max(pbytes, 8192),
        chaff_ratio=cratio,
        sni=sni,
    )
    ja4_distinct = int(ja4_audit.get("distinct_fingerprints", 0))
    grease_stripped = bool(ja4_audit.get("chrome_grease_stripped", False))
    mim_passed = bool(mimicry_res.get("passed", False))
    mim_integrity = bool(mimicry_res.get("integrity_ok", False))
    shaped_pkts = int(mimicry_res.get("shaped_packet_count", 0))
    mim_metrics = mimicry_res.get("mimicry_metrics") or {}

    d1_score = 0.0
    if ja4_distinct >= 2:
        d1_score += 5.0
    else:
        findings.append("JA4 profile audit yielded fewer than 2 distinct browser fingerprints.")
    if grease_stripped:
        d1_score += 5.0
    else:
        findings.append("Chrome GREASE values were not stripped in JA4 computation.")
    if mim_passed and mim_integrity:
        d1_score += 10.0
    else:
        findings.append("Live adaptive traffic mimicry loopback failed integrity or pass check.")
    if shaped_pkts >= 2 and isinstance(mim_metrics, dict) and len(mim_metrics) > 0:
        d1_score += 5.0
    else:
        findings.append("Traffic mimicry metrics or shaped packet stream incomplete.")

    dimensions["ja4_and_traffic_mimicry"] = {
        "score": round(d1_score, 2),
        "max_score": 25.0,
        "passed": d1_score >= 20.0,
        "profile": prof,
        "decoy_sni": sni,
        "distinct_ja4_fingerprints": ja4_distinct,
        "chrome_grease_stripped": grease_stripped,
        "integrity_ok": mim_integrity,
        "shaped_packet_count": shaped_pkts,
        "chaff_packet_count": int(mimicry_res.get("chaff_packet_count", 0)),
        "overhead_pct": mimicry_res.get("overhead_pct"),
        "mimicry_metrics_keys": sorted(mim_metrics.keys()) if isinstance(mim_metrics, dict) else [],
    }

    # ── Dimension 2: uTLS SNI Location, Record Fragmentation & Decoy Hygiene (15 pts) ──
    sni_checks: Dict[str, bool] = {}
    reassembly_ok = True
    min_frag_chunks = 999
    fragmenter = TLSFragmenter()
    for browser_prof in ("chrome", "firefox", "legacy"):
        ch_bytes = build_utls_style_client_hello(sni, profile=browser_prof)
        loc = locate_tls_sni(ch_bytes)
        sni_checks[browser_prof] = bool(loc.is_tls_client_hello and loc.sni_hostname == sni)
        plan = fragmenter.plan_fragments(ch_bytes)
        min_frag_chunks = min(min_frag_chunks, len(plan.chunks))
        if b"".join(plan.chunks) != ch_bytes:
            reassembly_ok = False

    decoy_resp = DecoyResponder().build_decoy_http_response()
    decoy_ok = isinstance(decoy_resp, (bytes, bytearray)) and decoy_resp.startswith(b"HTTP/1.1 ") and len(decoy_resp) >= 100

    d2_score = 0.0
    if all(sni_checks.values()):
        d2_score += 6.0
    else:
        findings.append(f"TLS SNI locator missed expected hostname on profiles: {sni_checks}.")
    if reassembly_ok and min_frag_chunks >= 2:
        d2_score += 5.0
    else:
        findings.append("TLS ClientHello fragmentation failed lossless reassembly or split threshold.")
    if decoy_ok:
        d2_score += 4.0
    else:
        findings.append("DecoyResponder failed to produce a valid HTTP/1.1 active-probe decoy.")

    dimensions["utls_sni_fragmentation_and_decoy"] = {
        "score": round(d2_score, 2),
        "max_score": 15.0,
        "passed": d2_score >= 12.0,
        "sni_profile_checks": sni_checks,
        "min_fragment_chunks": min_frag_chunks if min_frag_chunks < 999 else 0,
        "lossless_reassembly": reassembly_ok,
        "decoy_http_bytes": len(decoy_resp) if isinstance(decoy_resp, (bytes, bytearray)) else 0,
        "decoy_valid": decoy_ok,
    }

    # ── Dimension 3: Tor Pluggable Transport & WebTunnel Active-Probe Decoy Hygiene (20 pts) ──
    tor_results: Dict[str, Dict[str, Any]] = {}
    all_tor_valid = True
    wt_upgrade_ok = False
    wt_decoy_ok = False
    wt_reverse_proxies_ok = False
    wt_android_notes_ok = False
    wt_launch_cmds_ok = False

    with tempfile.TemporaryDirectory(prefix="kdn_v276_tor_") as tmpdir:
        for transport in ("webtunnel", "obfs4", "snowflake"):
            spec = TorBridgeSpec(
                transport=transport,
                domain=t_dom,
                server_ip="203.0.113.10",
                server_port=443,
                seed="kdn-v276-deterministic-seed",
            )
            bundle = synthesize_tor_bundle(spec, out_dir=f"{tmpdir}/{transport}")
            bline = str(bundle.get("bridge_line", ""))
            val = validate_bridge_line(bline)
            is_valid = bool(val.get("valid", False))
            if not is_valid:
                all_tor_valid = False
            tor_results[transport] = {
                "valid": is_valid,
                "censorship_resilience_score": val.get("censorship_resilience_score", 0),
                "written_files_count": len(bundle.get("written_files") or []),
            }
            if transport == "webtunnel":
                wt_probe = bundle.get("webtunnel_upgrade_probe") or {}
                secret_path = str(wt_probe.get("secret_path") or "/kdn-secret-v276")
                req = craft_webtunnel_upgrade_request(t_dom, secret_path)
                raw_req = str(req.get("request_raw", ""))
                ok_v = verify_webtunnel_upgrade(raw_req, secret_path, t_dom)
                bad_v = verify_webtunnel_upgrade(raw_req, "/wrong-probe-path", t_dom)
                wt_upgrade_ok = bool(ok_v.get("upgraded") and ok_v.get("status_code") == 101 and not ok_v.get("decoy_served"))
                wt_decoy_ok = bool((not bad_v.get("upgraded")) and bad_v.get("status_code") == 200 and bad_v.get("decoy_served"))
                wt_reverse_proxies_ok = bool(bundle.get("reverse_proxy_nginx") and bundle.get("reverse_proxy_caddy"))
                wt_android_notes_ok = bool(bundle.get("android_orbot_notes"))
                wt_launch_cmds_ok = bool(bundle.get("launch_commands"))

    d3_score = 0.0
    if all_tor_valid:
        d3_score += 8.0
    else:
        findings.append(f"One or more Tor pluggable transport bridge lines failed validation: {tor_results}.")
    if wt_upgrade_ok and wt_decoy_ok:
        d3_score += 8.0
    else:
        findings.append("WebTunnel RFC 6455 upgrade or active-probe 200 OK decoy resistance check failed.")
    if wt_reverse_proxies_ok:
        d3_score += 4.0
    else:
        findings.append("WebTunnel reverse proxy configs (nginx/caddy) missing.")

    dimensions["tor_pluggable_transport_hygiene"] = {
        "score": round(d3_score, 2),
        "max_score": 20.0,
        "passed": d3_score >= 16.0,
        "transports": tor_results,
        "webtunnel_rfc6455_upgrade_ok": wt_upgrade_ok,
        "webtunnel_active_probe_decoy_ok": wt_decoy_ok,
        "reverse_proxies_generated": wt_reverse_proxies_ok,
    }

    # ── Dimension 4: Chinvat Domestic Relay Chain, Iran Sinkhole Failover & Zero-Trust (25 pts) ──
    ch_scenario_res = await run_chinvat_scenario_async(
        scenario=ch_scen,
        platform_target=ch_plat,
    )
    ch_live_res = await run_live_chinvat_chain_test(
        payload_bytes=min(pbytes, 4096),
        platform_target=ch_plat,
    )
    ch_scen_passed = bool(ch_scenario_res.get("passed", False))
    ch_snap = ch_scenario_res.get("snapshot") or {}
    ch_live_passed = bool(ch_live_res.get("passed", False))
    ch_zero_trust = bool(ch_live_res.get("zero_trust_verified", False))
    ch_phases_ok = all(
        bool(ch_live_res.get(k, False))
        for k in (
            "phase1_primary_relay_ok",
            "phase2_sinkhole_failover_ok",
            "phase3_secondary_relay_ok",
            "secondary_udp_dns_relay_ok",
        )
    )

    d4_score = 0.0
    if ch_scen_passed:
        d4_score += 8.0
    else:
        findings.append(f"Chinvat scenario '{ch_scen}' failed.")
    if ch_live_passed and ch_phases_ok:
        d4_score += 12.0
    else:
        findings.append("Live Chinvat 3-phase loopback relay chain test failed.")
    if ch_zero_trust:
        d4_score += 5.0
    else:
        findings.append("Chinvat zero-trust end-to-end encryption verification failed.")

    dimensions["chinvat_relay_and_sinkhole_failover"] = {
        "score": round(d4_score, 2),
        "max_score": 25.0,
        "passed": d4_score >= 20.0,
        "scenario": ch_scen,
        "scenario_passed": ch_scen_passed,
        "failover_switches": int(ch_snap.get("failover_switches", 0)),
        "sinkholes_detected": int(ch_snap.get("sinkholes_detected", 0)),
        "live_chain_passed": ch_live_passed,
        "all_loopback_phases_ok": ch_phases_ok,
        "zero_trust_verified": ch_zero_trust,
    }

    # ── Dimension 5: Cross-OS Deployment & Rule Synthesis Parity (15 pts) ──
    sample_node = DomesticRelayNode(
        node_id="ir-tehran-audit-01",
        host="185.143.232.10",
        dns_relay_port=2053,
        tcp_bridge_port=8443,
    )
    os_parity: Dict[str, Dict[str, Any]] = {}
    for os_label, ch_p in (("windows", "windows"), ("linux", "linux"), ("android-root", "android")):
        plan = build_chinvat_deployment_plan(
            sample_node,
            exit_host="203.0.113.42",
            exit_port=443,
            tunnel_domain="t.kdn.local",
            platform_target=ch_p,
        )
        has_cmds = bool(plan.get("domestic_vps_setup_commands")) and bool(plan.get("client_commands"))
        has_hop = bool(plan.get("stealth_port_hop_rules"))
        has_zt = bool(plan.get("zero_trust_guarantee"))
        os_parity[os_label] = {
            "ready": has_cmds and has_hop and has_zt,
            "has_setup_and_client_cmds": has_cmds,
            "has_stealth_port_hop_rules": has_hop,
            "has_zero_trust_guarantee": has_zt,
        }

    d5_score = 0.0
    for os_label in SUPPORTED_TARGET_OSES:
        if os_parity[os_label]["ready"]:
            d5_score += 4.0
        else:
            findings.append(f"Cross-OS Chinvat deployment plan incomplete for {os_label}.")
    if wt_launch_cmds_ok and wt_android_notes_ok:
        d5_score += 3.0
    else:
        findings.append("Tor WebTunnel launch commands or Rooted Android Orbot notes missing.")

    dimensions["cross_os_deployment_parity"] = {
        "score": round(d5_score, 2),
        "max_score": 15.0,
        "passed": d5_score >= 12.0,
        "platforms": os_parity,
        "tor_launch_and_android_notes_ok": wt_launch_cmds_ok and wt_android_notes_ok,
    }

    total_score = round(sum(d["score"] for d in dimensions.values()), 2)
    grade = _grade_score(total_score)
    passed = total_score >= 85.0 and all(d["passed"] for d in dimensions.values())

    deterministic_basis = {
        "target_os": norm_os,
        "traffic_profile": prof,
        "decoy_sni": sni,
        "tor_domain": t_dom,
        "chinvat_scenario": ch_scen,
        "payload_bytes": pbytes,
        "chaff_ratio": cratio,
        "mimicry_relay_audit_score": total_score,
        "grade": grade,
        "dimension_scores": {k: v["score"] for k, v in dimensions.items()},
    }
    audit_sha256 = hashlib.sha256(
        json.dumps(deterministic_basis, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "evidence_type": "local_mimicry_relay_audit",
        "version": "2.76.0",
        "target_os": norm_os,
        "passed": passed,
        "mimicry_relay_audit_score": total_score,
        "grade": grade,
        "audit_sha256": audit_sha256,
        "elapsed_ms": elapsed_ms,
        "dimensions": dimensions,
        "findings": findings,
    }


def audit_mimicry_relay_suite(
    target_os: str = "linux",
    traffic_profile: str = "aparat_hls_video",
    decoy_sni: str = "cdn.aparat.com",
    tor_domain: str = "cdn.example.com",
    chinvat_scenario: str = "dc-dns-sinkhole-failover",
    payload_bytes: int = 8192,
    chaff_ratio: float = 0.15,
) -> Dict[str, Any]:
    """Synchronous wrapper around `audit_mimicry_relay_suite_async`."""
    return asyncio.run(
        audit_mimicry_relay_suite_async(
            target_os=target_os,
            traffic_profile=traffic_profile,
            decoy_sni=decoy_sni,
            tor_domain=tor_domain,
            chinvat_scenario=chinvat_scenario,
            payload_bytes=payload_bytes,
            chaff_ratio=chaff_ratio,
        )
    )


__all__ = [
    "SUPPORTED_CHINVAT_SCENARIOS",
    "SUPPORTED_TARGET_OSES",
    "SUPPORTED_TRAFFIC_PROFILES",
    "audit_mimicry_relay_suite",
    "audit_mimicry_relay_suite_async",
]
