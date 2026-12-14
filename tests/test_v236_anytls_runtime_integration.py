"""
Project KDN v2.36.0 — KDN-AnyTLS Full Runtime Integration Tests.

Verifies:
1. Live `CarrierBenchmarkHarness` benchmarking of `anytls` (`ALL_BENCH_CARRIERS` -> 10 carriers).
2. `ContextualBanditRouter` `anytls:anytls-padding-aggressive` arm + `tls_in_tls_detected` fault
   penalty + `tls-in-tls-dpi-drift` 2-phase adaptation simulation.
3. `SelfHealingFailoverDaemon` `NEXTGEN_FAILOVER_LADDER` + `tls-in-tls-dpi-escalation` drill.
4. End-to-end live 3-tier encrypted loopback failover (`SplitHTTP -> KDN-AnyTLS -> Hysteria 2`).
5. 56th MCP tool (`kdn_live_tls_in_tls_failover`), Agent SDK wrapper, 60th CLI command
   (`kdn tls-failover-test`), FastAPI `POST /api/v2/runtime/tls-failover-test`, and GUI button.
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
    ARM_BY_ID,
    BANDIT_SCENARIOS,
    CARRIER_DEFAULTS,
    DPI_FAULT_PENALTIES,
    DRILL_SCENARIOS,
    EVASION_ESCALATION_PROFILES,
    NEXTGEN_FAILOVER_LADDER,
    run_failover_drill,
    run_live_bandit_simulation,
    run_live_tls_in_tls_failover_test,
)


@pytest.mark.asyncio
async def test_v236_carrier_benchmark_includes_anytls() -> None:
    assert "anytls" in ALL_BENCH_CARRIERS
    assert len(ALL_BENCH_CARRIERS) >= 10

    res = await CarrierBenchmarkHarness.run(carriers=["anytls"], payload_bytes=1024)
    assert res["all_passed"] is True
    assert res["carriers_tested"] == 1
    assert res["fastest_carrier"] == "anytls"
    row = res["results"][0]
    assert row["carrier"] == "anytls"
    assert row["ok"] is True
    assert row["throughput_kbps"] > 0


@pytest.mark.asyncio
async def test_v236_bandit_anytls_arm_and_tls_in_tls_drift_simulation() -> None:
    assert "anytls:anytls-padding-aggressive" in ARM_BY_ID
    assert "tls_in_tls_detected" in DPI_FAULT_PENALTIES
    assert "tls-in-tls-dpi-drift" in BANDIT_SCENARIOS

    sim = await run_live_bandit_simulation(
        scenario="tls-in-tls-dpi-drift",
        algorithm="discounted_thompson",
        rounds_per_phase=36,
        target_os="android-root",
    )
    assert sim["passed"] is True
    assert sim["final_winning_arm"] == "anytls:anytls-padding-aggressive"
    assert sim["final_carrier"] == "anytls"
    assert sim["drift_detected"] is True
    assert sim["signature_verified"] is True
    assert sim["tamper_rejected"] is True


def test_v236_failover_daemon_tls_in_tls_dpi_escalation_drill() -> None:
    assert "anytls" in NEXTGEN_FAILOVER_LADDER
    assert "anytls" in CARRIER_DEFAULTS
    assert "anytls" in EVASION_ESCALATION_PROFILES
    assert "tls-in-tls-dpi-escalation" in DRILL_SCENARIOS

    drill = run_failover_drill(scenario="tls-in-tls-dpi-escalation")
    assert drill["final_carrier"] == "hysteria2"
    assert drill["switch_count"] >= 2
    assert drill["evasion_escalations"] >= 1
    assert drill["circuits"]["splithttp"]["state"] == "OPEN"
    assert drill["circuits"]["anytls"]["state"] == "OPEN"
    assert drill["circuits"]["hysteria2"]["routable"] is True
    assert "kdn hy2" in drill["recommended_cli"]


@pytest.mark.asyncio
async def test_v236_live_3tier_splithttp_anytls_hysteria2_failover() -> None:
    res = await run_live_tls_in_tls_failover_test(
        payload_bytes=1024,
        padding_preset="aggressive-iran-dpi",
    )
    assert res["passed"] is True
    assert res["tier1_carrier"] == "splithttp"
    assert res["tier2_carrier"] == "anytls"
    assert res["tier3_carrier"] == "hysteria2"
    assert res["tier1_splithttp_ok"] is True
    assert res["tier2_anytls_ok"] is True
    assert res["tier3_hysteria2_ok"] is True
    assert res["anytls_waste_padding_bytes"] > 0
    assert res["anytls_server_padding_updated"] is True
    assert res["switch_count"] >= 2
    assert res["events_published"] >= 2


@pytest.mark.asyncio
async def test_v236_mcp_sdk_cli_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 36, 0)
    assert len(TOOLS_SCHEMA) >= 56
    assert any(t["name"] == "kdn_live_tls_in_tls_failover" for t in TOOLS_SCHEMA)

    # MCP direct dispatch
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool("kdn_live_tls_in_tls_failover", {"mode": "failover_drill"})
    assert mcp_res["final_carrier"] == "hysteria2"
    assert mcp_res["switch_count"] >= 2

    # Agent SDK wrapper
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_live_tls_in_tls_failover(mode="bandit_drill", target_os="windows")
    assert sdk_res["passed"] is True
    assert sdk_res["final_winning_arm"] == "anytls:anytls-padding-aggressive"

    # CLI 60th command
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "tls-failover-test", "--mode", "failover_drill"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["final_carrier"] == "hysteria2"

    # FastAPI endpoint + Workbench HTML
    client = TestClient(app)
    api_resp = client.post("/api/v2/runtime/tls-failover-test", json={"mode": "failover_drill"})
    assert api_resp.status_code == 200
    assert api_resp.json()["final_carrier"] == "hysteria2"

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runTlsFailoverBtn" in html
