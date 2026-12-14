"""
Project KDN v2.30.0 — Automated End-to-End Censorship Chaos & Multi-Fault
Resilience Harness Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe import (
    CHAOS_HARNESS_SCHEMA_VERSION,
    CHAOS_SUITES,
    build_chaos_platform_remediation,
    compute_resilience_grade,
    render_chaos_scorecard_markdown,
    run_chaos_plan_only,
    run_live_chaos_suite,
)
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_resilience_grade_and_platform_remediation() -> None:
    assert CHAOS_HARNESS_SCHEMA_VERSION == "2.30.0"
    assert compute_resilience_grade(100.0) == "A+"
    assert compute_resilience_grade(94.0) == "A"
    assert compute_resilience_grade(88.0) == "B"
    assert compute_resilience_grade(78.0) == "C"
    assert compute_resilience_grade(65.0) == "D"
    assert compute_resilience_grade(40.0) == "F"

    rem = build_chaos_platform_remediation(
        target_os="android-root",
        failed_categories=["dns", "oob_sync"],
    )
    assert any("win_nrpt" in c for c in rem["windows"])
    assert any("dns-race" in c for c in rem["linux"])
    assert any("android-netd" in c for c in rem["android_root"])
    assert any("sub-sync" in c for c in rem["android_root"])


def test_chaos_plan_only_all_suites() -> None:
    for suite in CHAOS_SUITES:
        plan = run_chaos_plan_only(suite=suite, target_os="windows")
        assert plan["passed"] is True
        assert plan["mode"] == "plan"
        assert plan["suite"] == suite
        assert plan["stage_count"] >= 4
        assert "windows" in plan["platform_remediation"]
        assert "linux" in plan["platform_remediation"]
        assert "android_root" in plan["platform_remediation"]

    with pytest.raises(ValueError, match="Unknown chaos suite"):
        run_chaos_plan_only(suite="nonexistent-suite")


@pytest.mark.asyncio
async def test_live_chaos_suite_iran_2026_stealth_blackout_and_sse() -> None:
    bus = FailoverEventBus()
    res = await run_live_chaos_suite(
        suite="iran-2026-stealth-blackout",
        target_os="linux",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["sla_passed"] is True
    assert res["resilience_score"] >= 95.0
    assert res["grade"] in ("A+", "A")
    assert res["stages_passed"] == res["stages_total"] == 4
    assert res["critical_failures"] == 0
    assert res["mttr_ms"] > 0.0
    assert res["policy_handoff"]["changed"] is True
    assert res["events_published"] >= 6
    md = render_chaos_scorecard_markdown(res)
    assert "iran-2026-stealth-blackout" in md
    assert "dns_sinkhole_shield" in md
    assert "quic_stall_migration" in md


@pytest.mark.asyncio
async def test_live_chaos_suite_sla_failure_detection() -> None:
    res = await run_live_chaos_suite(
        suite="total-dpi-protocol-sabotage",
        target_os="windows",
        inject_failure_stage="blockcheck_desync",
        feed_policy_controller=True,
    )
    assert res["passed"] is False
    assert res["sla_passed"] is False
    assert res["critical_failures"] == 1
    assert res["stages_passed"] == res["stages_total"] - 1
    assert res["resilience_score"] < 90.0
    failed = [s for s in res["stages"] if not s["passed"]]
    assert len(failed) == 1
    assert failed[0]["stage_id"] == "blockcheck_desync"


@pytest.mark.asyncio
async def test_live_chaos_suite_mobile_android_root_blackout() -> None:
    res = await run_live_chaos_suite(
        suite="mobile-android-root-blackout",
        target_os="android-root",
        feed_policy_controller=True,
    )
    assert res["passed"] is True
    assert res["sla_passed"] is True
    assert res["stages_passed"] == 4
    stage_ids = {s["stage_id"] for s in res["stages"]}
    assert {"android_netd_heal", "split_tunnel_nin", "ruleset_signed_delta", "mobile_nat_rebind"} == stage_ids


def test_policy_controller_chaos_suite_evaluated_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="linux"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "chaos_suite_evaluated",
            source="chaos_harness",
            details={
                "suite": "full-stack-ci-regression",
                "resilience_score": 98.5,
                "grade": "A+",
                "sla_passed": True,
                "mttr_ms": 42.3,
            },
        ),
        now_ts=1765660000.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["chaos_last_suite"] == "full-stack-ci-regression"
    assert c["chaos_resilience_score"] == 98.5
    assert c["chaos_grade"] == "A+"
    assert c["chaos_sla_passed"] is True


@pytest.mark.asyncio
async def test_v230_mcp_sdk_telemetry_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 30, 0)
    assert len(TOOLS_SCHEMA) >= 50
    assert any(t["name"] == "kdn_chaos_suite" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_chaos_suite",
        {"mode": "plan", "suite": "full-stack-ci-regression", "target_os": "linux"},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["stage_count"] == 6

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_chaos_suite(
        mode="plan", suite="mobile-android-root-blackout", target_os="android-root"
    )
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/chaos-suite",
        json={"mode": "live_test", "suite": "iran-2026-stealth-blackout", "target_os": "linux"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    hist_resp = client.get("/api/v2/runtime/chaos-history?limit=5")
    assert hist_resp.status_code == 200
    assert hist_resp.json()["count"] >= 1

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runChaosSuiteBtn" in html


def test_v230_cli_chaos_test() -> None:
    runner = CliRunner()
    cli_plan = runner.invoke(
        cli,
        ["--json", "chaos-test", "--mode", "plan", "--suite", "full-stack-ci-regression", "--os", "windows"],
    )
    assert cli_plan.exit_code == 0, cli_plan.output
    assert json.loads(cli_plan.output)["passed"] is True

    cli_live = runner.invoke(
        cli,
        ["--json", "chaos-test", "--mode", "live-test", "--suite", "iran-2026-stealth-blackout"],
    )
    assert cli_live.exit_code == 0, cli_live.output
    data = json.loads(cli_live.output)
    assert data["passed"] is True
    assert data["resilience_score"] >= 90.0
