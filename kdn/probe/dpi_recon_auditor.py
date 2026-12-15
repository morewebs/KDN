"""
Project KDN v2.75.0 — Offline Active DPI Recon, `blockcheck` Desync &
Multi-CDN Edge Hygiene Auditor (`kdn.probe.dpi_recon_auditor`)
=====================================================================

Cross-audits Project KDN's 4 active censorship reconnaissance and
intelligence modules completely offline (zero external internet calls) across
5 weighted dimensions (0–100 `dpi_recon_audit_score`):

  1. PCAP-Free DPI Signature Fingerprinting & Policy Handoff (20 pts)
     - Runs `run_dpi_classifier_scenario_async` verifying block-class
       detection, confidence >= 0.85, regime mapping, recommended carrier,
       and cross-platform remediation plans.

  2. `blockcheck` Desync Auto-Discovery & Minimal Winner Ranking (25 pts)
     - Runs `run_blockcheck_scenario_async` guided by the classified DPI
       block class, verifying candidate sweep coverage (>= 8 tactics),
       winning desync strategy verification, and Windows (`WinDivert`) /
       Linux (`nftables` NFQUEUE) / Rooted Android (`su` `iptables` + `netd`)
       rule compilation.

  3. Multi-CDN Clean Edge Scanning, Stall Filtering & Exports (20 pts)
     - Runs `run_cdn_scan_scenario_async` verifying 3-stage edge probing,
       stall/origin-only/clean separation, recommended provider selection,
       and carrier exports (`kdn_splithttp_tls`, `kdn_quic_masque`,
       `xray_vless_xhttp`, `sing_box_vless_ws`, `platform_apply`).

  4. OONI / Multi-Source Per-ASN Drift & Iran Sinkhole Correlation (20 pts)
     - Runs `run_ooni_bridge_selftest` verifying multi-source ingestion
       (OONI JSONL + CSV + KDN diagnostic bundles), per-ASN drift escalation,
       Iran `10.10.34.34-36` sinkhole detection, and per-ASN bypass profiles.

  5. Cross-OS Rule Synthesis Parity (`windows`, `linux`, `android-root`) (15 pts)
     - Verifies Windows, Linux, and Rooted Android (`su`) remediation/rule
       parity across all 4 recon engines.

Strictly Windows, Linux, and Rooted Android (`su`) platform scope.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Dict, List


SUPPORTED_TARGET_OS = ("windows", "linux", "android-root")
SUPPORTED_DPI_SCENARIOS = (
    "mci-rst-injection",
    "irancell-tls-frag-block",
    "filternet-graylist-throttle",
    "tci-dns-http-sinkhole",
    "nin-protocol-whitelist",
    "open-unfiltered",
)
SUPPORTED_BLOCKCHECK_SCENARIOS = (
    "stateless-sni-dpi",
    "stateful-reassembly-dpi",
    "mci-rst-hop-sensitive",
    "http-host-blockpage",
    "quic-initial-dpi",
    "open-unfiltered",
)
SUPPORTED_CDN_SCENARIOS = (
    "iran-nov2026-cf-throttle",
    "mixed-cloudflare-clean",
    "asiatech-cf-timeout",
    "multi-cdn-healthy",
    "total-cdn-blackout",
)
IRAN_SINKHOLE_IPS = ("10.10.34.34", "10.10.34.35", "10.10.34.36")


def _grade_score(score: float) -> str:
    if score >= 95.0:
        return "A_DPI_RECON_VERIFIED"
    if score >= 85.0:
        return "B_DPI_RECON_STRONG"
    if score >= 70.0:
        return "C_DPI_RECON_PARTIAL"
    if score >= 50.0:
        return "D_DPI_RECON_DEGRADED"
    return "F_DPI_RECON_BROKEN"


def _compute_audit_sha256(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _has_3os_keys(mapping: Any) -> bool:
    if not isinstance(mapping, dict):
        return False
    has_win = bool(mapping.get("windows"))
    has_lin = bool(mapping.get("linux"))
    has_and = bool(mapping.get("android_root") or mapping.get("android-root") or mapping.get("android"))
    return has_win and has_lin and has_and


async def audit_dpi_recon_pipeline_async(
    target_os: str = "linux",
    asn: str = "AS197207",
    dpi_scenario: str = "mci-rst-injection",
    blockcheck_scenario: str = "stateful-reassembly-dpi",
    cdn_scenario: str = "iran-nov2026-cf-throttle",
    ooni_scenario: str = "iran-multi-asn",
    target_sni: str = "blocked.example.com",
    cdn_sni: str = "speed.cloudflare.com",
) -> Dict[str, Any]:
    """Run the 5-dimension offline Active DPI Recon, blockcheck & CDN Edge audit."""
    t0 = time.perf_counter()

    target_os = str(target_os or "linux").strip().lower()
    if target_os not in SUPPORTED_TARGET_OS:
        target_os = "linux"
    if dpi_scenario not in SUPPORTED_DPI_SCENARIOS:
        dpi_scenario = "mci-rst-injection"
    if blockcheck_scenario not in SUPPORTED_BLOCKCHECK_SCENARIOS:
        blockcheck_scenario = "stateful-reassembly-dpi"
    if cdn_scenario not in SUPPORTED_CDN_SCENARIOS:
        cdn_scenario = "iran-nov2026-cf-throttle"

    from .dpi_classifier import run_dpi_classifier_scenario_async
    from .blockcheck import run_blockcheck_scenario_async
    from .cdn_scanner import run_cdn_scan_scenario_async
    from .ooni_bridge import run_ooni_bridge_selftest

    findings: List[str] = []
    dimensions: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Dimension 1: PCAP-Free DPI Signature Fingerprinting (20 pts)
    # ------------------------------------------------------------------
    d1_pts = 0.0
    dpi_res = await run_dpi_classifier_scenario_async(
        scenario=dpi_scenario,
        target_os=target_os,
        asn=asn,
        feed_policy_controller=True,
    )
    dpi_verdict = dpi_res.get("verdict", {})
    dpi_block_class = dpi_verdict.get("block_class")
    dpi_remediation = dpi_verdict.get("platform_remediation", {})

    dpi_core_ok = (
        bool(dpi_res.get("passed"))
        and bool(dpi_block_class)
        and float(dpi_verdict.get("confidence", 0.0)) >= 0.85
        and bool(dpi_verdict.get("mapped_regime"))
        and bool(dpi_verdict.get("recommended_carrier"))
    )
    dpi_handoff_ok = (
        _has_3os_keys(dpi_remediation)
        and isinstance(dpi_res.get("policy_handoff"), dict)
    )
    if dpi_core_ok:
        d1_pts += 12.0
    else:
        findings.append("PCAP-free DPI classifier did not produce a high-confidence verdict.")
    if dpi_handoff_ok:
        d1_pts += 8.0
    else:
        findings.append("DPI classifier missing 3-OS remediation or PolicyController handoff.")

    dimensions["dpi_classifier"] = {
        "score": round(d1_pts, 2),
        "max_score": 20.0,
        "passed": d1_pts == 20.0,
        "scenario": dpi_scenario,
        "block_class": dpi_block_class,
        "confidence": dpi_verdict.get("confidence"),
        "mapped_regime": dpi_verdict.get("mapped_regime"),
        "recommended_carrier": dpi_verdict.get("recommended_carrier"),
        "recommended_evasion": dpi_verdict.get("recommended_evasion"),
    }

    # ------------------------------------------------------------------
    # Dimension 2: blockcheck Desync Auto-Discovery & Ranking (25 pts)
    # ------------------------------------------------------------------
    d2_pts = 0.0
    bc_res = await run_blockcheck_scenario_async(
        scenario=blockcheck_scenario,
        target_sni=target_sni,
        target_os=target_os,
        asn=asn,
        dpi_block_class=dpi_block_class,
        feed_policy_controller=True,
    )
    bc_verdict = bc_res.get("verdict", {})
    bc_winner = bc_verdict.get("winning_strategy") or {}
    bc_rules = bc_verdict.get("platform_rules") or {}

    bc_sweep_ok = (
        bool(bc_res.get("passed"))
        and int(bc_verdict.get("total_candidates_tested", 0)) >= 8
        and int(bc_verdict.get("passed_count", 0)) >= 1
        and bool(bc_winner.get("passed"))
        and bool(bc_winner.get("strategy_id"))
    )
    bc_rules_ok = (
        _has_3os_keys(bc_rules)
        and isinstance(bc_res.get("policy_handoff"), dict)
    )
    if bc_sweep_ok:
        d2_pts += 15.0
    else:
        findings.append("blockcheck desync sweep failed to rank a passing minimal winner.")
    if bc_rules_ok:
        d2_pts += 10.0
    else:
        findings.append("blockcheck failed to synthesize Windows/Linux/Rooted Android desync rules.")

    dimensions["blockcheck_desync"] = {
        "score": round(d2_pts, 2),
        "max_score": 25.0,
        "passed": d2_pts == 25.0,
        "scenario": blockcheck_scenario,
        "total_candidates_tested": int(bc_verdict.get("total_candidates_tested", 0)),
        "passed_count": int(bc_verdict.get("passed_count", 0)),
        "winning_strategy_id": bc_winner.get("strategy_id"),
        "winning_desync_mode": bc_winner.get("desync_mode"),
        "winning_fooling": bc_winner.get("fooling"),
        "evades_stateful_reassembly": bool(bc_winner.get("evades_stateful_reassembly")),
    }

    # ------------------------------------------------------------------
    # Dimension 3: Multi-CDN Clean Edge Scanner & Hygiene (20 pts)
    # ------------------------------------------------------------------
    d3_pts = 0.0
    cdn_res = await run_cdn_scan_scenario_async(
        scenario=cdn_scenario,
        sni=cdn_sni,
        target_os=target_os,
        asn=asn,
        top_n=5,
        feed_policy_controller=True,
    )
    cdn_report = cdn_res.get("report", {})
    cdn_exports = cdn_report.get("carrier_exports") or {}
    is_total_blackout = cdn_scenario == "total-cdn-blackout"

    cdn_probe_ok = (
        bool(cdn_res.get("passed"))
        and int(cdn_report.get("total_probed", 0)) >= 4
        and (
            (int(cdn_report.get("clean_count", 0)) == 0 and int(cdn_report.get("blocked_count", 0)) >= 1)
            if is_total_blackout
            else (int(cdn_report.get("clean_count", 0)) >= 1 and len(cdn_report.get("top_edges", [])) >= 1)
        )
    )
    required_export_keys = (
        "kdn_splithttp_tls",
        "kdn_quic_masque",
        "xray_vless_xhttp",
        "sing_box_vless_ws",
        "platform_apply",
    )
    cdn_exports_ok = True if is_total_blackout else all(bool(cdn_exports.get(k)) for k in required_export_keys)
    if cdn_probe_ok:
        d3_pts += 12.0
    else:
        findings.append("Multi-CDN scanner failed clean/stalled/blocked edge classification.")
    if cdn_exports_ok:
        d3_pts += 8.0
    else:
        findings.append("Multi-CDN scanner missing KDN/Xray/sing-box/OS carrier exports.")

    dimensions["multi_cdn_hygiene"] = {
        "score": round(d3_pts, 2),
        "max_score": 20.0,
        "passed": d3_pts == 20.0,
        "scenario": cdn_scenario,
        "total_probed": int(cdn_report.get("total_probed", 0)),
        "clean_count": int(cdn_report.get("clean_count", 0)),
        "stalled_count": int(cdn_report.get("stalled_count", 0)),
        "origin_only_count": int(cdn_report.get("origin_only_count", 0)),
        "blocked_count": int(cdn_report.get("blocked_count", 0)),
        "cloudflare_throttled": bool(cdn_report.get("cloudflare_throttled")),
        "recommended_provider": cdn_report.get("recommended_provider"),
    }

    # ------------------------------------------------------------------
    # Dimension 4: OONI Per-ASN Drift & Iran Sinkhole Correlation (20 pts)
    # ------------------------------------------------------------------
    d4_pts = 0.0
    ooni_res = await run_ooni_bridge_selftest(scenario=ooni_scenario)
    sinkholes = set(ooni_res.get("global_sinkhole_ips") or [])
    asn_profiles = ooni_res.get("asn_profiles") or {}

    ooni_ingest_ok = (
        bool(ooni_res.get("passed"))
        and int(ooni_res.get("asns_analyzed", 0)) >= 3
        and len(ooni_res.get("escalating_asns") or []) >= 1
    )
    ooni_sinkhole_and_profiles_ok = (
        all(ip in sinkholes for ip in IRAN_SINKHOLE_IPS)
        and len(asn_profiles) >= 3
        and all(
            bool(p.get("detected_regime"))
            and bool(p.get("primary_carrier"))
            and bool(p.get("backup_carrier"))
            and _has_3os_keys(p.get("platform_hooks"))
            for p in asn_profiles.values()
        )
    )
    if ooni_ingest_ok:
        d4_pts += 10.0
    else:
        findings.append("OONI telemetry bridge failed multi-source ingestion or ASN escalation detection.")
    if ooni_sinkhole_and_profiles_ok:
        d4_pts += 10.0
    else:
        findings.append("OONI bridge missed Iran 10.10.34.34-36 sinkhole IPs or 3-OS ASN bypass hooks.")

    dimensions["ooni_asn_correlation"] = {
        "score": round(d4_pts, 2),
        "max_score": 20.0,
        "passed": d4_pts == 20.0,
        "scenario": ooni_scenario,
        "asns_analyzed": int(ooni_res.get("asns_analyzed", 0)),
        "escalating_asns": ooni_res.get("escalating_asns", []),
        "global_sinkhole_ips": sorted(sinkholes),
        "ingested_counts": ooni_res.get("ingested_counts", {}),
    }

    # ------------------------------------------------------------------
    # Dimension 5: Cross-OS Rule Synthesis Parity (15 pts)
    # ------------------------------------------------------------------
    d5_pts = 0.0
    os_parity: Dict[str, Dict[str, bool]] = {}
    for os_name in SUPPORTED_TARGET_OS:
        key_alias = "android_root" if os_name == "android-root" else os_name
        cdn_os_res = await run_cdn_scan_scenario_async(
            scenario="iran-nov2026-cf-throttle",
            sni=cdn_sni,
            target_os=os_name,
            asn=asn,
            top_n=3,
            feed_policy_controller=False,
        )
        cdn_os_apply = (cdn_os_res.get("report", {}).get("carrier_exports") or {}).get("platform_apply")
        os_parity[os_name] = {
            "dpi_remediation": bool(dpi_remediation.get(key_alias) or dpi_remediation.get(os_name) or (os_name == "android-root" and dpi_remediation.get("android"))),
            "blockcheck_rules": bool(bc_rules.get(key_alias) or bc_rules.get(os_name)),
            "cdn_platform_apply": bool(cdn_os_apply),
            "ooni_asn_hooks": all(bool((p.get("platform_hooks") or {}).get(key_alias)) for p in asn_profiles.values()) if asn_profiles else False,
        }

    all_os_ok = all(all(checks.values()) for checks in os_parity.values())
    if all_os_ok:
        d5_pts = 15.0
    else:
        passed_checks = sum(1 for checks in os_parity.values() for ok in checks.values() if ok)
        total_checks = len(SUPPORTED_TARGET_OS) * 4
        d5_pts = round(15.0 * (passed_checks / max(total_checks, 1)), 2)
        findings.append("One or more active DPI recon engines failed Windows/Linux/Rooted Android rule parity.")

    dimensions["cross_os_rule_parity"] = {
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
        "evidence_type": "local_dpi_recon_audit",
        "dpi_recon_audit_score": total_score,
        "grade": grade,
        "target_os": target_os,
        "asn": asn,
        "scenarios": {
            "dpi_classifier": dpi_scenario,
            "blockcheck": blockcheck_scenario,
            "cdn_scanner": cdn_scenario,
            "ooni_bridge": ooni_scenario,
        },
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


def audit_dpi_recon_pipeline(
    target_os: str = "linux",
    asn: str = "AS197207",
    dpi_scenario: str = "mci-rst-injection",
    blockcheck_scenario: str = "stateful-reassembly-dpi",
    cdn_scenario: str = "iran-nov2026-cf-throttle",
    ooni_scenario: str = "iran-multi-asn",
    target_sni: str = "blocked.example.com",
    cdn_sni: str = "speed.cloudflare.com",
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and synchronous callers."""
    return asyncio.run(
        audit_dpi_recon_pipeline_async(
            target_os=target_os,
            asn=asn,
            dpi_scenario=dpi_scenario,
            blockcheck_scenario=blockcheck_scenario,
            cdn_scenario=cdn_scenario,
            ooni_scenario=ooni_scenario,
            target_sni=target_sni,
            cdn_sni=cdn_sni,
        )
    )


__all__ = [
    "SUPPORTED_TARGET_OS",
    "SUPPORTED_DPI_SCENARIOS",
    "SUPPORTED_BLOCKCHECK_SCENARIOS",
    "SUPPORTED_CDN_SCENARIOS",
    "IRAN_SINKHOLE_IPS",
    "audit_dpi_recon_pipeline_async",
    "audit_dpi_recon_pipeline",
]
