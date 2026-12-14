"""
Project KDN v2.39.0 — Asymmetric CDN & TLS-in-TLS Chaos Suite + AI Triage Playbook Tests.

Verifies:
1. New `asymmetric-cdn-and-tls-in-tls-dpi` chaos suite in `CensorshipChaosHarness`
   (`plan`, live 4-stage execution, SLA pass + Grade A+, `inject_failure_stage` SLA gate,
   Markdown scorecard, and Windows/Linux/Rooted-Android remediation).
2. New `asymmetric-cdn-upload-throttle-and-tls-dpi` triage preset in `kdn.mcp.triage_playbook`
   (`ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI` root-cause collapse, 4-step HMAC-SHA256 signed playbook,
   live `execute_mcp=True` execution across `kdn_xhttp_dual`, `kdn_anytls`, and `kdn_live_xhttp_failover`,
   and `approve_high_risk` gating).
3. MCP (`kdn_chaos_suite`, `kdn_triage_playbook`), CLI (`kdn chaos-test`, `kdn triage`),
   FastAPI (`POST /api/v2/runtime/chaos-suite`, `POST /api/v2/triage/compile`), and v2.39.0 version bump.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.triage_playbook import (
    TRIAGE_PRESETS,
    run_live_triage_playbook_test,
    run_triage_compile,
    verify_playbook_signature,
)
from kdn.probe.chaos_harness import (
    CHAOS_SUITES,
    run_chaos_plan_only,
    run_live_chaos_suite,
)
from kdn.router.live_runtime import FailoverEventBus


def test_v239_chaos_plan_asymmetric_cdn_and_tls_in_tls_dpi() -> None:
    assert "asymmetric-cdn-and-tls-in-tls-dpi" in CHAOS_SUITES
    plan = run_chaos_plan_only(
        suite="asymmetric-cdn-and-tls-in-tls-dpi",
        target_os="android-root",
    )
    assert plan["passed"] is True
    assert plan["stage_count"] == 4
    stage_ids = [s["stage_id"] for s in plan["stages"]]
    assert stage_ids == [
        "xhttp_dual_asymmetric_cdn",
        "anytls_anti_fingerprint",
        "xhttp_3tier_failover",
        "bandit_asymmetric_drift",
    ]


@pytest.mark.asyncio
async def test_v239_chaos_live_suite_and_injected_failure_sla_gate() -> None:
    bus = FailoverEventBus(maxlen=64)
    res = await run_live_chaos_suite(
        suite="asymmetric-cdn-and-tls-in-tls-dpi",
        target_os="linux",
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["sla_passed"] is True
    assert res["grade"] in ("A+", "A")
    assert res["stages_passed"] == 4
    assert res["stages_total"] == 4
    assert res["critical_failures"] == 0
    assert res["events_published"] >= 6
    assert "asymmetric-cdn-and-tls-in-tls-dpi" in res["markdown_summary"]

    # Verify SLA gate fails when a critical stage is injected as failed and remediation includes xhttp-failover-test
    failed = await run_live_chaos_suite(
        suite="asymmetric-cdn-and-tls-in-tls-dpi",
        target_os="windows",
        inject_failure_stage="xhttp_3tier_failover",
    )
    assert failed["sla_passed"] is False
    assert failed["critical_failures"] == 1
    assert any(
        "xhttp-failover-test" in cmd
        for cmd in failed["platform_remediation"]["windows"]
    )
    assert any(
        "anytls" in cmd
        for cmd in failed["platform_remediation"]["android_root"]
    )


@pytest.mark.asyncio
async def test_v239_triage_asymmetric_cdn_and_tls_dpi_compile_and_live_mcp_execute() -> None:
    assert "asymmetric-cdn-upload-throttle-and-tls-dpi" in TRIAGE_PRESETS

    compiled = run_triage_compile(
        preset="asymmetric-cdn-upload-throttle-and-tls-dpi",
        target_os="android-root",
        autonomy_level="supervised",
    )
    assert compiled["passed"] is True
    assert compiled["signature_verified"] is True
    assert compiled["diagnosis"]["primary_root_cause"] == "ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI"
    assert compiled["diagnosis"]["recommended_primary_carrier"] == "xhttp-dual"
    assert compiled["diagnosis"]["recommended_backup_carrier"] == "anytls"
    assert compiled["step_count"] == 4

    # Tampering invalidates HMAC signature
    tampered = dict(compiled["playbook"])
    tampered["expected_mttr_ms"] = 1
    assert verify_playbook_signature(tampered, b"kdn-v233-triage-default-key") is False

    # Live MCP execution under supervised autonomy (gates high-risk OS hook, executes 3 real MCP tools)
    bus = FailoverEventBus(maxlen=32)
    live = await run_live_triage_playbook_test(
        preset="asymmetric-cdn-upload-throttle-and-tls-dpi",
        target_os="linux",
        autonomy_level="supervised",
        approve_high_risk=False,
        execute_mcp=True,
        event_bus=bus,
    )
    assert live["passed"] is True
    assert live["signature_verified"] is True
    assert live["execution"]["executed_count"] == 3
    assert live["execution"]["gated_count"] == 1
    assert live["execution"]["high_risk_gated"] is True
    assert live["events_published"] == 1
    tools_run = [r["mcp_tool"] for r in live["execution"]["step_results"]]
    assert tools_run == [
        "kdn_xhttp_dual",
        "kdn_anytls",
        "kdn_os_hook_plan",
        "kdn_live_xhttp_failover",
    ]


@pytest.mark.asyncio
async def test_v239_mcp_cli_and_fastapi_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 39, 0)

    chaos_schema = next(t for t in TOOLS_SCHEMA if t["name"] == "kdn_chaos_suite")
    assert "asymmetric-cdn-and-tls-in-tls-dpi" in chaos_schema["inputSchema"]["properties"]["suite"]["enum"]

    triage_schema = next(t for t in TOOLS_SCHEMA if t["name"] == "kdn_triage_playbook")
    assert "asymmetric-cdn-upload-throttle-and-tls-dpi" in triage_schema["inputSchema"]["properties"]["preset"]["enum"]

    srv = KDNMCPServer()
    mcp_chaos = await srv.dispatch_tool(
        "kdn_chaos_suite",
        {"mode": "plan", "suite": "asymmetric-cdn-and-tls-in-tls-dpi", "target_os": "windows"},
    )
    assert mcp_chaos["passed"] is True
    assert mcp_chaos["stage_count"] == 4

    mcp_triage = await srv.dispatch_tool(
        "kdn_triage_playbook",
        {"mode": "compile", "preset": "asymmetric-cdn-upload-throttle-and-tls-dpi", "target_os": "windows"},
    )
    assert mcp_triage["diagnosis"]["primary_root_cause"] == "ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI"

    runner = CliRunner()
    cli_chaos = runner.invoke(
        cli, ["--json", "chaos-test", "--mode", "plan", "--suite", "asymmetric-cdn-and-tls-in-tls-dpi"]
    )
    assert cli_chaos.exit_code == 0, cli_chaos.output
    assert json.loads(cli_chaos.output)["stage_count"] == 4

    cli_triage = runner.invoke(
        cli, ["--json", "triage", "--mode", "compile", "--preset", "asymmetric-cdn-upload-throttle-and-tls-dpi"]
    )
    assert cli_triage.exit_code == 0, cli_triage.output
    assert json.loads(cli_triage.output)["diagnosis"]["primary_root_cause"] == "ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI"

    client = TestClient(app)
    api_chaos = client.post(
        "/api/v2/runtime/chaos-suite",
        json={"mode": "plan", "suite": "asymmetric-cdn-and-tls-in-tls-dpi", "target_os": "linux"},
    )
    assert api_chaos.status_code == 200
    assert api_chaos.json()["stage_count"] == 4

    api_triage = client.post(
        "/api/v2/triage/compile",
        json={"mode": "compile", "preset": "asymmetric-cdn-upload-throttle-and-tls-dpi", "target_os": "linux"},
    )
    assert api_triage.status_code == 200
    assert api_triage.json()["diagnosis"]["primary_root_cause"] == "ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI"

    assert f"v{kdn.__version__}" in client.get("/").text
