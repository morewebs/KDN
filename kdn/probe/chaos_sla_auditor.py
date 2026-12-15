"""
Project KDN v2.72.0 — Offline Censorship Chaos & Multi-Fault Resilience SLA Auditor
(`kdn.probe.chaos_sla_auditor`)
===================================================================================

Cross-audits KDN's End-to-End Censorship Chaos Harness (`kdn/probe/chaos_harness.py`)
and Local AI Incident Triage & Recovery Playbook Compiler (`kdn/mcp/triage_playbook.py`)
completely offline across 5 weighted dimensions (0–100 `sla_audit_score`):

  1. Chaos Suite Execution & MTTR SLA (25 pts):
     Runs `run_live_chaos_suite`, verifying `passed`, `sla_passed`, `resilience_score >= sla_min_score`,
     `stages_passed == stages_total`, `critical_failures == 0`, `mttr_ms <= max_mttr_ms`, and policy handoff.
  2. Fail-Closed Fault-Injection Gate (20 pts):
     Injects a live failure into the suite's first stage (`inject_failure_stage`) and verifies
     that `resilience_score` drops strictly below baseline and `stages_passed < stages_total`.
  3. Alert-Storm Correlation & Triage Root-Cause Diagnosis (20 pts):
     Runs `run_triage_compile`, verifying alert-storm collapse (`alerts_collapsed >= 1`),
     non-empty `primary_root_cause`, confidence >= 0.70, and recommended primary carrier.
  4. HMAC-SHA256 Playbook Integrity & Graduated Autonomy Guardrails (25 pts):
     Verifies valid HMAC-SHA256 playbook signature plus 3 fail-closed rejections (tampered HMAC,
     mutated step action, wrong key) and graduated autonomy enforcement across `dry_run`,
     `supervised` (unapproved high-risk gating), and `supervised` (approved unlock).
  5. Cross-OS Remediation & Rollback Parity (10 pts):
     Verifies non-empty chaos remediation and OS rollback plans across Windows, Linux,
     and Rooted Android (`su`).

Strictly scoped to Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import json
from typing import Any, Coroutine, Dict, List, Optional, Tuple

from .chaos_harness import (
    CHAOS_SUITES,
    build_chaos_platform_remediation,
    run_live_chaos_suite,
)



CHAOS_SLA_AUDITOR_SCHEMA_VERSION = "2.72.0"
EVIDENCE_TYPE = "local_chaos_sla_audit"
SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")
DEFAULT_HMAC_KEY = b"kdn-v233-triage-default-key"


def _grade_for_score(score: float) -> str:
    if score >= 90.0:
        return "A_RESILIENCE_SLA_VERIFIED"
    if score >= 75.0:
        return "B_RESILIENCE_MOSTLY_VERIFIED"
    if score >= 55.0:
        return "C_RESILIENCE_PARTIAL"
    if score >= 35.0:
        return "D_RESILIENCE_DEGRADED"
    return "F_RESILIENCE_BROKEN"


def _run_coro_sync(coro: Coroutine[Any, Any, Any]) -> Any:
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


async def audit_chaos_sla_suite_async(
    *,
    suite: str = "iran-2026-stealth-blackout",
    triage_preset: str = "iran-nin-2026-escalation",
    target_os: str = "linux",
    sla_min_score: float = 90.0,
    max_mttr_ms: float = 15000.0,
) -> Dict[str, Any]:
    """Async offline cross-audit of Chaos Harness + Incident Triage Playbook SLA."""
    from ..mcp.triage_playbook import (
        TRIAGE_PRESETS,
        build_os_rollback_plan,
        run_live_triage_playbook_test,
        run_triage_compile,
        verify_playbook_signature,
    )
    selected_suite = suite if suite in CHAOS_SUITES else CHAOS_SUITES[0]
    selected_preset = triage_preset if triage_preset in TRIAGE_PRESETS else TRIAGE_PRESETS[0]
    selected_os = target_os.strip().lower() if target_os else "linux"
    if selected_os not in SUPPORTED_TARGET_OS:
        selected_os = "linux"

    sla_floor = max(10.0, min(100.0, float(sla_min_score)))
    mttr_budget_ms = max(50.0, float(max_mttr_ms))

    findings: List[str] = []

    # ------------------------------------------------------------------
    # 1. Chaos Suite Execution & MTTR SLA (25 pts)
    # ------------------------------------------------------------------
    chaos_res = await run_live_chaos_suite(
        suite=selected_suite,
        target_os=selected_os,
        sla_min_score=sla_floor,
        feed_policy_controller=True,
    )
    baseline_score = float(chaos_res.get("resilience_score", 0.0))
    stages_passed = int(chaos_res.get("stages_passed", 0))
    stages_total = int(chaos_res.get("stages_total", 0))
    critical_failures = int(chaos_res.get("critical_failures", 0))
    mttr_ms = float(chaos_res.get("mttr_ms", 0.0))
    sla_passed = bool(chaos_res.get("sla_passed", False))
    policy_handoff_ok = bool(chaos_res.get("policy_handoff"))

    dim1_checks = {
        "suite_passed": bool(chaos_res.get("passed", False)),
        "sla_passed": sla_passed and baseline_score >= sla_floor,
        "all_stages_passed": stages_total > 0 and stages_passed == stages_total,
        "zero_critical_failures": critical_failures == 0,
        "mttr_within_budget": mttr_ms <= mttr_budget_ms,
        "policy_handoff_present": policy_handoff_ok,
    }
    dim1_score = round(25.0 * sum(1 for ok in dim1_checks.values() if ok) / len(dim1_checks), 2)
    for k, ok in dim1_checks.items():
        if not ok:
            findings.append(f"chaos_execution:{k}_failed")

    # ------------------------------------------------------------------
    # 2. Fail-Closed Fault-Injection Gate (20 pts)
    # ------------------------------------------------------------------
    stages_list = chaos_res.get("stages") or []
    first_stage_id = str(stages_list[0].get("stage_id", "")) if stages_list else ""
    fault_res = await run_live_chaos_suite(
        suite=selected_suite,
        target_os=selected_os,
        sla_min_score=sla_floor,
        feed_policy_controller=False,
        inject_failure_stage=first_stage_id or None,
    )
    injected_score = float(fault_res.get("resilience_score", 100.0))
    injected_stages_passed = int(fault_res.get("stages_passed", stages_total))
    injected_critical = int(fault_res.get("critical_failures", 0))

    dim2_checks = {
        "fault_stage_selected": bool(first_stage_id),
        "score_dropped_on_fault": injected_score < baseline_score,
        "stage_pass_count_dropped": injected_stages_passed < stages_total,
        "failure_flagged": injected_critical >= 1 or not bool(fault_res.get("sla_passed", True)),
    }
    dim2_score = round(20.0 * sum(1 for ok in dim2_checks.values() if ok) / len(dim2_checks), 2)
    for k, ok in dim2_checks.items():
        if not ok:
            findings.append(f"fault_injection_gate:{k}_failed")

    # ------------------------------------------------------------------
    # 3. Alert-Storm Correlation & Triage Root-Cause Diagnosis (20 pts)
    # ------------------------------------------------------------------
    triage_compile = run_triage_compile(
        preset=selected_preset,
        target_os=selected_os,
        autonomy_level="dry_run",
        hmac_key=DEFAULT_HMAC_KEY,
    )
    diag = triage_compile.get("diagnosis") or {}
    playbook = triage_compile.get("playbook") or {}
    alerts_collapsed = int(triage_compile.get("alerts_collapsed", 0))
    step_count = int(triage_compile.get("step_count", 0))
    confidence = float(diag.get("confidence", 0.0))

    dim3_checks = {
        "triage_compile_passed": bool(triage_compile.get("passed", False)),
        "alerts_collapsed": alerts_collapsed >= 1,
        "root_cause_identified": bool(diag.get("primary_root_cause")),
        "high_confidence": confidence >= 0.70,
        "recovery_steps_compiled": step_count >= 1 and bool(diag.get("recommended_primary_carrier")),
    }
    dim3_score = round(20.0 * sum(1 for ok in dim3_checks.values() if ok) / len(dim3_checks), 2)
    for k, ok in dim3_checks.items():
        if not ok:
            findings.append(f"triage_correlation:{k}_failed")

    # ------------------------------------------------------------------
    # 4. HMAC-SHA256 Playbook Integrity & Graduated Autonomy Guardrails (25 pts)
    # ------------------------------------------------------------------
    sig_valid = bool(verify_playbook_signature(playbook, DEFAULT_HMAC_KEY))

    tampered_hmac = copy.deepcopy(playbook)
    orig_sig = str(tampered_hmac.get("hmac_sha256", ""))
    tampered_hmac["hmac_sha256"] = ("0" if not orig_sig.startswith("0") else "1") + orig_sig[1:]
    tampered_hmac_rejected = not bool(verify_playbook_signature(tampered_hmac, DEFAULT_HMAC_KEY))

    mutated_step = copy.deepcopy(playbook)
    if mutated_step.get("steps"):
        mutated_step["steps"][0]["action"] = "tampered_evil_action"
    mutated_step_rejected = not bool(verify_playbook_signature(mutated_step, DEFAULT_HMAC_KEY))

    wrong_key_rejected = not bool(verify_playbook_signature(playbook, b"kdn-wrong-signing-key"))

    dry_res = await run_live_triage_playbook_test(
        preset=selected_preset,
        target_os=selected_os,
        autonomy_level="dry_run",
        approve_high_risk=False,
        feed_policy_controller=False,
    )
    sup_locked = await run_live_triage_playbook_test(
        preset=selected_preset,
        target_os=selected_os,
        autonomy_level="supervised",
        approve_high_risk=False,
        feed_policy_controller=False,
    )
    sup_unlocked = await run_live_triage_playbook_test(
        preset=selected_preset,
        target_os=selected_os,
        autonomy_level="supervised",
        approve_high_risk=True,
        feed_policy_controller=True,
    )
    dry_exec = dry_res.get("execution") or {}
    locked_exec = sup_locked.get("execution") or {}
    unlocked_exec = sup_unlocked.get("execution") or {}

    dry_run_safe = int(dry_exec.get("simulated_count", 0)) >= 1 and int(dry_exec.get("executed_count", 0)) == 0
    high_risk_gated_ok = bool(locked_exec.get("high_risk_gated", False)) or int(locked_exec.get("gated_count", 0)) >= 1
    approval_unlocks_ok = (
        int(unlocked_exec.get("gated_count", 1)) == 0
        and int(unlocked_exec.get("executed_count", 0)) >= int(locked_exec.get("executed_count", 0))
    )

    dim4_checks = {
        "hmac_signature_valid": sig_valid,
        "tampered_hmac_rejected": tampered_hmac_rejected,
        "mutated_step_rejected": mutated_step_rejected,
        "wrong_key_rejected": wrong_key_rejected,
        "dry_run_simulates_only": dry_run_safe,
        "supervised_gates_high_risk": high_risk_gated_ok,
        "supervised_approval_unlocks": approval_unlocks_ok,
    }
    dim4_score = round(25.0 * sum(1 for ok in dim4_checks.values() if ok) / len(dim4_checks), 2)
    for k, ok in dim4_checks.items():
        if not ok:
            findings.append(f"playbook_security_autonomy:{k}_failed")

    # ------------------------------------------------------------------
    # 5. Cross-OS Remediation & Rollback Parity (10 pts)
    # ------------------------------------------------------------------
    chaos_rem = build_chaos_platform_remediation(selected_os, ["dns_sinkhole", "dpi_rst"])
    rollback = build_os_rollback_plan(selected_os)
    dim5_checks = {
        "windows_remediation_non_empty": bool(chaos_rem.get("windows")),
        "linux_remediation_non_empty": bool(chaos_rem.get("linux")),
        "android_root_remediation_non_empty": bool(chaos_rem.get("android_root")),
        "windows_rollback_non_empty": bool(rollback.get("windows")),
        "linux_rollback_non_empty": bool(rollback.get("linux")),
        "android_root_rollback_non_empty": bool(rollback.get("android_root")),
    }
    dim5_score = round(10.0 * sum(1 for ok in dim5_checks.values() if ok) / len(dim5_checks), 2)
    for k, ok in dim5_checks.items():
        if not ok:
            findings.append(f"cross_os_parity:{k}_failed")

    total_score = round(min(100.0, dim1_score + dim2_score + dim3_score + dim4_score + dim5_score), 2)
    grade = _grade_for_score(total_score)
    passed = total_score >= 90.0 and len(findings) == 0

    digest_payload = {
        "schema_version": CHAOS_SLA_AUDITOR_SCHEMA_VERSION,
        "suite": selected_suite,
        "triage_preset": selected_preset,
        "target_os": selected_os,
        "sla_audit_score": total_score,
        "grade": grade,
        "dimensions": {
            "chaos_execution_sla": dim1_checks,
            "fault_injection_gate": dim2_checks,
            "triage_correlation": dim3_checks,
            "playbook_security_autonomy": dim4_checks,
            "cross_os_parity": dim5_checks,
        },
    }
    audit_sha256 = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "schema_version": CHAOS_SLA_AUDITOR_SCHEMA_VERSION,
        "evidence_type": EVIDENCE_TYPE,
        "passed": passed,
        "suite": selected_suite,
        "triage_preset": selected_preset,
        "target_os": selected_os,
        "sla_min_score": sla_floor,
        "max_mttr_ms": mttr_budget_ms,
        "sla_audit_score": total_score,
        "grade": grade,
        "audit_sha256": audit_sha256,
        "findings": findings,
        "available_suites": list(CHAOS_SUITES),
        "available_triage_presets": list(TRIAGE_PRESETS),
        "dimensions": {
            "chaos_execution_sla": {
                "score": dim1_score,
                "max_score": 25.0,
                "baseline_resilience_score": baseline_score,
                "stages_passed": stages_passed,
                "stages_total": stages_total,
                "mttr_ms": mttr_ms,
                "checks": dim1_checks,
            },
            "fault_injection_gate": {
                "score": dim2_score,
                "max_score": 20.0,
                "injected_stage_id": first_stage_id,
                "injected_resilience_score": injected_score,
                "injected_stages_passed": injected_stages_passed,
                "checks": dim2_checks,
            },
            "triage_correlation": {
                "score": dim3_score,
                "max_score": 20.0,
                "primary_root_cause": diag.get("primary_root_cause", ""),
                "confidence": confidence,
                "alerts_collapsed": alerts_collapsed,
                "recommended_primary_carrier": diag.get("recommended_primary_carrier", ""),
                "checks": dim3_checks,
            },
            "playbook_security_autonomy": {
                "score": dim4_score,
                "max_score": 25.0,
                "dry_run_simulated": int(dry_exec.get("simulated_count", 0)),
                "supervised_locked_gated": int(locked_exec.get("gated_count", 0)),
                "supervised_unlocked_executed": int(unlocked_exec.get("executed_count", 0)),
                "checks": dim4_checks,
            },
            "cross_os_parity": {
                "score": dim5_score,
                "max_score": 10.0,
                "platforms_verified": ["windows", "linux", "android_root"],
                "checks": dim5_checks,
            },
        },
    }


def audit_chaos_sla_suite(
    *,
    suite: str = "iran-2026-stealth-blackout",
    triage_preset: str = "iran-nin-2026-escalation",
    target_os: str = "linux",
    sla_min_score: float = 90.0,
    max_mttr_ms: float = 15000.0,
) -> Dict[str, Any]:
    """Synchronous wrapper for `audit_chaos_sla_suite_async`."""
    return _run_coro_sync(
        audit_chaos_sla_suite_async(
            suite=suite,
            triage_preset=triage_preset,
            target_os=target_os,
            sla_min_score=sla_min_score,
            max_mttr_ms=max_mttr_ms,
        )
    )


__all__ = [
    "CHAOS_SLA_AUDITOR_SCHEMA_VERSION",
    "EVIDENCE_TYPE",
    "SUPPORTED_TARGET_OS",
    "audit_chaos_sla_suite",
    "audit_chaos_sla_suite_async",
]
