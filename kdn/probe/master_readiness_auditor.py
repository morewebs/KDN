"""
Project KDN v2.78.0 — Offline Unified Blackout Readiness & Master Compliance
Rollup Auditor (`kdn.probe.master_readiness_auditor`)
============================================================================

Aggregates six specialized offline Project KDN auditors into a single
deterministic 0–100 pre-deployment Go/No-Go blackout readiness scorecard for
Windows, Linux, and Rooted Android (`su`) — with zero external network calls:

  1. Zero-Fingerprint Crypto, DTN Mesh & Off-Grid Survival (20 pts)
     - `kdn.carriers.mesh_crypto_auditor.audit_mesh_crypto_suite_async`
  2. Adaptive Traffic Mimicry, JA4/SNI Desync & Tor/Chinvat Relays (15 pts)
     - `kdn.evasion.mimicry_relay_auditor.audit_mimicry_relay_suite_async`
  3. Active DPI Recon, `blockcheck` Desync & Multi-CDN Edge Hygiene (15 pts)
     - `kdn.probe.dpi_recon_auditor.audit_dpi_recon_pipeline_async`
  4. `FakeIP` / Stub DNS & 6-Vector TUN Leak-Matrix Immunity (20 pts)
     - `kdn.apps.dns_tun_auditor.audit_dns_tun_suite`
  5. Next-Gen Covert Carrier Suite (ShadowTLS v3 / AnyTLS / XHTTP / VayDNS) (15 pts)
     - `kdn.carriers.nextgen_carrier_auditor.audit_nextgen_carriers_async`
  6. Target-OS Kernel & Packaging Readiness (15 pts)
     - `windows`      -> `kdn.evasion.windivert_auditor.audit_windivert_profile_suite`
     - `android-root` -> `kdn.platforms.android_module_auditor.audit_android_module_suite`
     - `linux`        -> `kdn.carriers.sidecar_auditor.audit_sidecar_parity_suite`
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Dict, List, Tuple

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

PILLAR_WEIGHTS: Dict[str, int] = {
    "mesh_crypto": 20,
    "mimicry_relay": 15,
    "dpi_recon": 15,
    "dns_tun_leak": 20,
    "nextgen_carriers": 15,
    "os_platform_packaging": 15,
}

READINESS_THRESHOLDS: Tuple[Tuple[float, str, str], ...] = (
    (92.0, "A_BLACKOUT_READY", "GO_BLACKOUT_READY"),
    (80.0, "B_DEPLOY_WITH_WATCH", "GO_WITH_WARNINGS"),
    (65.0, "C_REMEDIATION_NEEDED", "HOLD_REMEDIATION_REQUIRED"),
    (0.0, "F_NOT_READY", "NO_GO_CRITICAL_GAPS"),
)


def _classify_readiness(score: float) -> Tuple[str, str]:
    for threshold, grade, verdict in READINESS_THRESHOLDS:
        if score >= threshold:
            return grade, verdict
    return "F_NOT_READY", "NO_GO_CRITICAL_GAPS"


def _normalize_pillar(
    pillar_id: str,
    title: str,
    raw_score: float,
    grade: str,
    passed: bool,
    audit_sha256: str,
    findings: List[str],
    remediations: List[str],
) -> Dict[str, Any]:
    weight = PILLAR_WEIGHTS[pillar_id]
    clamped = max(0.0, min(100.0, float(raw_score)))
    weighted_score = round((clamped / 100.0) * weight, 2)
    return {
        "pillar_id": pillar_id,
        "title": title,
        "raw_score": round(clamped, 2),
        "weight": weight,
        "weighted_score": weighted_score,
        "grade": grade,
        "passed": bool(passed),
        "pillar_audit_sha256": audit_sha256,
        "findings": list(findings),
        "remediation_steps": list(remediations),
    }


def _render_markdown_report(
    target_os: str,
    score: float,
    grade: str,
    verdict: str,
    rollup_sha256: str,
    pillars: Dict[str, Dict[str, Any]],
    findings: List[str],
    remediations: List[str],
) -> str:
    lines = [
        f"# Project KDN v2.78.0 — Master Blackout Readiness Report (`{target_os}`)",
        "",
        f"- **Master Readiness Score**: `{score:.2f} / 100` (`{grade}`)",
        f"- **Deployment Verdict**: `{verdict}`",
        f"- **Rollup SHA-256**: `{rollup_sha256[:16]}...`",
        "",
        "| Pillar | Raw Score | Weight | Weighted | Grade | Status | Audit SHA-256 |",
        "| :--- | ---: | ---: | ---: | :--- | :--- | :--- |",
    ]
    for p in pillars.values():
        status = "PASS" if p["passed"] else "FAIL"
        sha_short = (p["pillar_audit_sha256"] or "n/a")[:12]
        lines.append(
            f"| {p['title']} | {p['raw_score']:.1f}/100 | {p['weight']} | "
            f"{p['weighted_score']:.2f} | `{p['grade']}` | **{status}** | `{sha_short}` |"
        )
    lines.append("")
    if findings:
        lines.append("## Findings & Prioritized Remediation")
        for f in findings:
            lines.append(f"- **Finding**: {f}")
        for r in remediations:
            lines.append(f"- **Action**: {r}")
    else:
        lines.append("All 6 blackout readiness pillars passed with zero findings.")
    return "\n".join(lines)


async def audit_master_readiness_async(
    *,
    target_os: str = "linux",
    traffic_profile: str = "aparat_hls_video",
    dpi_scenario: str = "mci-rst-injection",
    cdn_scenario: str = "iran-nov2026-cf-throttle",
    block_dot_853: bool = True,
    block_webrtc_stun: bool = True,
    min_go_score: float = 90.0,
) -> Dict[str, Any]:
    """Run all 6 offline blackout readiness auditors and roll up a Go/No-Go verdict."""
    t0 = time.perf_counter()

    norm_os = str(target_os or "linux").strip().lower()
    os_supported = norm_os in SUPPORTED_TARGET_OS
    audit_os = norm_os if os_supported else "linux"

    from kdn.apps.dns_tun_auditor import audit_dns_tun_suite
    from kdn.carriers.mesh_crypto_auditor import audit_mesh_crypto_suite_async
    from kdn.carriers.nextgen_carrier_auditor import audit_nextgen_carriers_async
    from kdn.evasion.mimicry_relay_auditor import audit_mimicry_relay_suite_async
    from kdn.probe.dpi_recon_auditor import audit_dpi_recon_pipeline_async

    # Run async pillars
    mesh_res = await audit_mesh_crypto_suite_async(
        target_os=audit_os,
        bundle_count=2,
        payload_bytes=256,
    )
    mimicry_res = await audit_mimicry_relay_suite_async(
        target_os=audit_os,
        traffic_profile=traffic_profile,
        payload_bytes=4096,
    )
    dpi_res = await audit_dpi_recon_pipeline_async(
        target_os=audit_os,
        dpi_scenario=dpi_scenario,
        cdn_scenario=cdn_scenario,
    )
    dns_tun_res = audit_dns_tun_suite(
        target_os=audit_os,
        block_dot_853=bool(block_dot_853),
        block_webrtc_stun=bool(block_webrtc_stun),
    )
    nextgen_res = await audit_nextgen_carriers_async(
        target_os=audit_os,
        payload_bytes=256,
    )

    # Pillar 6: OS-specific kernel & packaging deep audit
    os_findings: List[str] = []
    os_remediations: List[str] = []
    if not os_supported:
        os_score = 0.0
        os_grade = "F_UNSUPPORTED_PLATFORM"
        os_passed = False
        os_sha = hashlib.sha256(f"unsupported:{norm_os}".encode("utf-8")).hexdigest()
        os_title = f"Target-OS Kernel & Packaging ({norm_os})"
        os_findings.append(
            f"Unsupported target_os={norm_os!r}; Project KDN supports {SUPPORTED_TARGET_OS}."
        )
        os_remediations.append(
            f"Select a supported target_os from {SUPPORTED_TARGET_OS}."
        )
    elif norm_os == "windows":
        from kdn.evasion.windivert_auditor import audit_windivert_profile_suite

        wd = audit_windivert_profile_suite(target_os="windows")
        os_score = float(wd.get("recommended_score", 0.0))
        os_grade = "A_WINDIVERT_VERIFIED" if os_score >= 90.0 else "C_WINDIVERT_WARN"
        os_passed = bool(wd.get("ok") and os_score >= 80.0)
        os_sha = str(wd.get("audit_sha256", ""))
        os_title = "Windows WinDivert Desync & Packet-Split Integrity"
    elif norm_os == "android-root":
        from kdn.platforms.android_module_auditor import audit_android_module_suite

        am = audit_android_module_suite(target_os="android-root")
        pa = am.get("policy_audit", {}) or {}
        zip_ok = bool(am.get("zip_valid", False))
        os_score = float(pa.get("score", 0.0)) if zip_ok else 0.0
        os_grade = str(pa.get("grade", "A_ANDROID_MODULE_VERIFIED" if os_score >= 90 else "F_INVALID"))
        os_passed = bool(am.get("ok") and zip_ok and os_score >= 80.0)
        os_sha = str(am.get("audit_sha256", ""))
        os_findings = list(pa.get("findings", []) or [])
        os_title = "Rooted Android Magisk/KernelSU & netd/TPROXY Policy"
    else:
        from kdn.carriers.sidecar_auditor import audit_sidecar_parity_suite

        sc = audit_sidecar_parity_suite(target_os="linux")
        os_score = float(sc.get("overall_score", 0.0))
        os_grade = str(sc.get("grade", "A_PARITY_VERIFIED"))
        os_passed = bool(sc.get("ok") and os_score >= 80.0)
        os_sha = str(sc.get("audit_sha256", ""))
        os_title = "Linux TPROXY & Multi-Core Sidecar Parity"

    # Extract DNS/TUN leak findings if any leak vectors were left unblocked
    dns_findings: List[str] = []
    dns_rems: List[str] = []
    lm = dns_tun_res.get("leak_matrix", {}) or {}
    for vec in lm.get("vectors", []) or []:
        if not vec.get("blocked_safe", True):
            dns_findings.append(f"Leak vector exposed: {vec.get('title', vec.get('vector_id', 'unknown'))}")
            dns_rems.append(f"Enable strict blocking for {vec.get('title', 'exposed leak vector')}.")

    pillars: Dict[str, Dict[str, Any]] = {
        "mesh_crypto": _normalize_pillar(
            "mesh_crypto",
            "Zero-Fingerprint Crypto, DTN Mesh & Off-Grid",
            float(mesh_res.get("mesh_crypto_audit_score", 0.0)),
            str(mesh_res.get("grade", "")),
            bool(mesh_res.get("passed", False)),
            str(mesh_res.get("audit_sha256", "")),
            list(mesh_res.get("findings", []) or []),
            list(mesh_res.get("remediation_steps", []) or []),
        ),
        "mimicry_relay": _normalize_pillar(
            "mimicry_relay",
            "Traffic Mimicry, JA4/SNI Desync & Tor/Chinvat",
            float(mimicry_res.get("mimicry_relay_audit_score", 0.0)),
            str(mimicry_res.get("grade", "")),
            bool(mimicry_res.get("passed", False)),
            str(mimicry_res.get("audit_sha256", "")),
            list(mimicry_res.get("findings", []) or []),
            [],
        ),
        "dpi_recon": _normalize_pillar(
            "dpi_recon",
            "Active DPI Recon, blockcheck & Multi-CDN Hygiene",
            float(dpi_res.get("dpi_recon_audit_score", 0.0)),
            str(dpi_res.get("grade", "")),
            bool(dpi_res.get("passed", False)),
            str(dpi_res.get("audit_sha256", "")),
            list(dpi_res.get("findings", []) or []),
            [],
        ),
        "dns_tun_leak": _normalize_pillar(
            "dns_tun_leak",
            "FakeIP Stub DNS & 6-Vector TUN Leak Matrix",
            float(dns_tun_res.get("overall_score", 0.0)),
            str(dns_tun_res.get("grade", "")),
            bool(dns_tun_res.get("ok") and float(dns_tun_res.get("overall_score", 0.0)) >= 80.0),
            str(dns_tun_res.get("audit_sha256", "")),
            dns_findings,
            dns_rems,
        ),
        "nextgen_carriers": _normalize_pillar(
            "nextgen_carriers",
            "Next-Gen Covert Carriers (ShadowTLS/AnyTLS/XHTTP/VayDNS)",
            float(nextgen_res.get("nextgen_carrier_audit_score", 0.0)),
            str(nextgen_res.get("grade", "")),
            bool(nextgen_res.get("passed", False)),
            str(nextgen_res.get("audit_sha256", "")),
            list(nextgen_res.get("findings", []) or []),
            [],
        ),
        "os_platform_packaging": _normalize_pillar(
            "os_platform_packaging",
            os_title,
            os_score,
            os_grade,
            os_passed,
            os_sha,
            os_findings,
            os_remediations,
        ),
    }

    master_score = round(sum(float(p["weighted_score"]) for p in pillars.values()), 2)
    grade, verdict = _classify_readiness(master_score)
    all_pillars_passed = all(bool(p["passed"]) for p in pillars.values())
    passed = bool(master_score >= float(min_go_score) and all_pillars_passed)

    aggregated_findings: List[str] = []
    remediation_checklist: List[str] = []
    for p in pillars.values():
        for f in p["findings"]:
            if f not in aggregated_findings:
                aggregated_findings.append(f)
        for r in p["remediation_steps"]:
            if r not in remediation_checklist:
                remediation_checklist.append(r)

    digest_basis = {
        "version": "2.78.0",
        "evidence_type": "local_master_readiness_audit",
        "target_os": norm_os,
        "master_readiness_score": master_score,
        "grade": grade,
        "readiness_verdict": verdict,
        "pillars": {
            pid: {
                "raw_score": p["raw_score"],
                "weight": p["weight"],
                "weighted_score": p["weighted_score"],
                "passed": p["passed"],
                "pillar_audit_sha256": p["pillar_audit_sha256"],
            }
            for pid, p in pillars.items()
        },
    }
    rollup_sha256 = hashlib.sha256(
        json.dumps(digest_basis, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    markdown_report = _render_markdown_report(
        target_os=norm_os,
        score=master_score,
        grade=grade,
        verdict=verdict,
        rollup_sha256=rollup_sha256,
        pillars=pillars,
        findings=aggregated_findings,
        remediations=remediation_checklist,
    )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    return {
        "ok": True,
        "version": "2.78.0",
        "evidence_type": "local_master_readiness_audit",
        "target_os": norm_os,
        "supported_platforms": list(SUPPORTED_TARGET_OS),
        "master_readiness_score": master_score,
        "max_score": 100,
        "grade": grade,
        "readiness_verdict": verdict,
        "passed": passed,
        "all_pillars_passed": all_pillars_passed,
        "pillar_count": len(pillars),
        "pillars": pillars,
        "aggregated_findings": aggregated_findings,
        "prioritized_remediation_checklist": remediation_checklist,
        "markdown_report": markdown_report,
        "rollup_sha256": rollup_sha256,
        "elapsed_ms": elapsed_ms,
    }


def audit_master_readiness(
    *,
    target_os: str = "linux",
    traffic_profile: str = "aparat_hls_video",
    dpi_scenario: str = "mci-rst-injection",
    cdn_scenario: str = "iran-nov2026-cf-throttle",
    block_dot_853: bool = True,
    block_webrtc_stun: bool = True,
    min_go_score: float = 90.0,
) -> Dict[str, Any]:
    """Synchronous entry point for CLI and direct Python callers."""
    coro = audit_master_readiness_async(
        target_os=target_os,
        traffic_profile=traffic_profile,
        dpi_scenario=dpi_scenario,
        cdn_scenario=cdn_scenario,
        block_dot_853=block_dot_853,
        block_webrtc_stun=block_webrtc_stun,
        min_go_score=min_go_score,
    )
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    import concurrent.futures

    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


__all__ = [
    "SUPPORTED_TARGET_OS",
    "PILLAR_WEIGHTS",
    "READINESS_THRESHOLDS",
    "audit_master_readiness_async",
    "audit_master_readiness",
]
