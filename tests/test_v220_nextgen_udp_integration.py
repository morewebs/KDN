"""
Project KDN v2.20.0 — Next-Gen UDP/QUIC Autonomous Failover, Benchmark & Policy Controller Integration Tests.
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
from kdn.probe import ALL_BENCH_CARRIERS, CarrierBenchmarkHarness
from kdn.router import (
    DRILL_SCENARIOS,
    NEXTGEN_FAILOVER_LADDER,
    POLICY_SCENARIOS,
    ActivePolicyState,
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
    run_failover_drill,
    run_live_udp_obfs_failover_test,
    run_policy_autotuner_scenario,
    score_evasion_candidates,
)


@pytest.mark.asyncio
async def test_v220_carrier_benchmark_includes_hysteria2_and_amneziawg_v2() -> None:
    assert "hysteria2" in ALL_BENCH_CARRIERS
    assert "amneziawg-v2" in ALL_BENCH_CARRIERS

    res = await CarrierBenchmarkHarness.run(
        carriers=["hysteria2", "amneziawg-v2"],
        payload_bytes=1024,
    )
    assert res["all_passed"] is True
    assert res["carriers_tested"] == 2
    by_name = {r["carrier"]: r for r in res["results"]}
    assert by_name["hysteria2"]["ok"] is True
    assert by_name["hysteria2"]["throughput_kbps"] > 0
    assert by_name["amneziawg-v2"]["ok"] is True
    assert by_name["amneziawg-v2"]["throughput_kbps"] > 0


def test_v220_failover_daemon_high_loss_cellular_blackout_drill() -> None:
    assert "hysteria2" in NEXTGEN_FAILOVER_LADDER
    assert "amneziawg-v2" in NEXTGEN_FAILOVER_LADDER
    assert "high-loss-cellular-blackout" in DRILL_SCENARIOS

    drill = run_failover_drill(scenario="high-loss-cellular-blackout")
    assert drill["final_carrier"] == "amneziawg-v2"
    assert drill["switch_count"] >= 2
    assert drill["evasion_escalations"] >= 1
    assert "kdn awg2" in drill["recommended_cli"]
    assert drill["circuits"]["hysteria2"]["state"] == "OPEN"
    assert drill["circuits"]["amneziawg-v2"]["routable"] is True


def test_v220_policy_controller_tcp_nat_reassembly_and_high_udp_loss() -> None:
    assert "cellular-loss-udp-escalation" in POLICY_SCENARIOS

    ranked = score_evasion_candidates(
        regime="SNI_DPI_FILTERED",
        constraints={"tcp_nat_reassembly": True, "high_udp_loss": True},
    )
    assert ranked[0]["carrier"] == "hysteria2"
    assert ranked[1]["carrier"] == "amneziawg-v2"

    ctrl = AutonomousPolicyController(
        config=PolicyControllerConfig(asn="AS197207", target_os="android-root"),
        initial_state=ActivePolicyState(regime="SNI_DPI_FILTERED", primary_carrier="splithttp"),
    )
    r1 = ctrl.evaluate_signal(CensorshipSignal("tcp_nat_reassembly", asn="AS197207"), now_ts=1000.0)
    assert r1["changed"] is True
    assert r1["state"]["primary_carrier"] in ("hysteria2", "amneziawg-v2")

    r2 = ctrl.evaluate_signal(CensorshipSignal("high_udp_loss", asn="AS197207"), now_ts=1010.0)
    assert r2["changed"] is True
    assert r2["state"]["primary_carrier"] == "hysteria2"
    hooks = r2["transition"]["platform_hooks"]
    assert any("kdn hy2" in cmd for cmd in hooks["linux"])
    assert any("kdn hy2" in cmd for cmd in hooks["windows"])
    assert any("kdn hy2" in cmd for cmd in hooks["android_root"])

    scen = run_policy_autotuner_scenario("cellular-loss-udp-escalation", target_os="windows")
    assert scen["passed"] is True
    assert scen["steps_executed"] == 3
    assert scen["snapshot"]["state"]["primary_carrier"] == "amneziawg-v2"


@pytest.mark.asyncio
async def test_v220_live_3tier_fakehttp_hysteria2_amneziawg_v2_failover() -> None:
    res = await run_live_udp_obfs_failover_test(payload_bytes=1024, simulated_loss_rate=0.15)
    assert res["passed"] is True
    assert res["tier1_carrier"] == "fakehttp"
    assert res["tier2_carrier"] == "hysteria2"
    assert res["tier3_carrier"] == "amneziawg-v2"
    assert res["tier1_fakehttp_ok"] is True
    assert res["tier2_hysteria2_gecko_brutal_ok"] is True
    assert res["tier3_amneziawg_v2_cps_ok"] is True
    assert res["switch_count"] >= 2
    assert res["events_published"] >= 2


@pytest.mark.asyncio
async def test_v220_mcp_sdk_cli_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 20, 0)
    assert len(TOOLS_SCHEMA) >= 40
    assert any(t["name"] == "kdn_live_udp_obfs_failover" for t in TOOLS_SCHEMA)

    # MCP direct dispatch
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool("kdn_live_udp_obfs_failover", {"mode": "policy_drill"})
    assert mcp_res["passed"] is True
    assert mcp_res["scenario"] == "cellular-loss-udp-escalation"

    # Agent SDK helper
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_live_udp_obfs_failover(mode="failover_drill")
    assert sdk_res["final_carrier"] == "amneziawg-v2"

    # CLI subcommand
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "udp-failover-test", "--mode", "policy_drill"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["scenario"] == "cellular-loss-udp-escalation"

    # FastAPI Telemetry v3 endpoint + GUI HTML check
    client = TestClient(app)
    api_resp = client.post("/api/v2/runtime/udp-obfs-failover", json={"mode": "failover_drill"})
    assert api_resp.status_code == 200
    assert api_resp.json()["final_carrier"] == "amneziawg-v2"

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runUdpObfsFailoverBtn" in html
