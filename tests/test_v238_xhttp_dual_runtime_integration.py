"""
Project KDN v2.38.0 — KDN-XHTTP Dual-Path Full Runtime Integration Tests.

Verifies:
1. Live `CarrierBenchmarkHarness` benchmarking of `xhttp-dual` (`ALL_BENCH_CARRIERS` -> 11 carriers).
2. `ContextualBanditRouter` `xhttp-dual:xhttp-dual-cdn-asymmetric` arm +
   `asymmetric_upload_throttle` fault penalty + `asymmetric-upload-throttle-drift` 2-phase adaptation.
3. `SelfHealingFailoverDaemon` `NEXTGEN_FAILOVER_LADDER` + `asymmetric-cdn-dpi-escalation` drill.
4. End-to-end live 3-tier encrypted loopback failover (`XHTTP Dual-Path -> KDN-AnyTLS -> Hysteria 2`).
5. 58th MCP tool (`kdn_live_xhttp_failover`), Agent SDK wrapper, 62nd CLI command
   (`kdn xhttp-failover-test`), FastAPI `POST /api/v2/runtime/xhttp-failover-test`, and GUI button.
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
    run_live_xhttp_dual_failover_test,
)


@pytest.mark.asyncio
async def test_v238_carrier_benchmark_includes_xhttp_dual() -> None:
    assert "xhttp-dual" in ALL_BENCH_CARRIERS
    assert len(ALL_BENCH_CARRIERS) >= 11

    res = await CarrierBenchmarkHarness.run(carriers=["xhttp-dual"], payload_bytes=1024)
    assert res["all_passed"] is True
    assert res["carriers_tested"] == 1
    assert res["fastest_carrier"] == "xhttp-dual"
    row = res["results"][0]
    assert row["carrier"] == "xhttp-dual"
    assert row["ok"] is True
    assert row["throughput_kbps"] > 0


@pytest.mark.asyncio
async def test_v238_bandit_xhttp_dual_arm_and_upload_throttle_drift_simulation() -> None:
    assert "xhttp-dual:xhttp-dual-cdn-asymmetric" in ARM_BY_ID
    assert "asymmetric_upload_throttle" in DPI_FAULT_PENALTIES
    assert "asymmetric-upload-throttle-drift" in BANDIT_SCENARIOS

    sim = await run_live_bandit_simulation(
        scenario="asymmetric-upload-throttle-drift",
        algorithm="discounted_thompson",
        rounds_per_phase=36,
        target_os="android-root",
    )
    assert sim["passed"] is True
    assert sim["final_winning_arm"] == "xhttp-dual:xhttp-dual-cdn-asymmetric"
    assert sim["final_carrier"] == "xhttp-dual"
    assert sim["drift_detected"] is True
    assert sim["signature_verified"] is True
    assert sim["tamper_rejected"] is True


def test_v238_failover_daemon_asymmetric_cdn_dpi_escalation_drill() -> None:
    assert "xhttp-dual" in NEXTGEN_FAILOVER_LADDER
    assert "xhttp-dual" in CARRIER_DEFAULTS
    assert "xhttp-dual" in EVASION_ESCALATION_PROFILES
    assert "asymmetric-cdn-dpi-escalation" in DRILL_SCENARIOS

    drill = run_failover_drill(scenario="asymmetric-cdn-dpi-escalation")
    assert drill["final_carrier"] == "hysteria2"
    assert drill["switch_count"] >= 3
    assert drill["evasion_escalations"] >= 1
    assert drill["circuits"]["xhttp-dual"]["state"] == "OPEN"
    assert drill["circuits"]["anytls"]["state"] == "OPEN"
    assert drill["circuits"]["hysteria2"]["routable"] is True
    assert "kdn hy2" in drill["recommended_cli"]


@pytest.mark.asyncio
async def test_v238_live_3tier_xhttp_dual_anytls_hysteria2_failover() -> None:
    res = await run_live_xhttp_dual_failover_test(
        payload_bytes=1024,
        preset="cdn-asymmetric-iran",
    )
    assert res["passed"] is True
    assert res["distinct_uplink_downlink_ports"] is True
    assert res["xhttp_uplink_port"] != res["xhttp_downlink_port"]
    assert res["tier1_carrier"] == "xhttp-dual"
    assert res["tier2_carrier"] == "anytls"
    assert res["tier3_carrier"] == "hysteria2"
    assert res["tier1_xhttp_dual_ok"] is True
    assert res["tier2_anytls_ok"] is True
    assert res["tier3_hysteria2_ok"] is True
    assert res["anytls_waste_padding_bytes"] > 0
    assert res["switch_count"] >= 2
    assert res["events_published"] >= 2


@pytest.mark.asyncio
async def test_v238_mcp_sdk_cli_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 38, 0)
    assert len(TOOLS_SCHEMA) >= 58
    assert any(t["name"] == "kdn_live_xhttp_failover" for t in TOOLS_SCHEMA)

    # MCP direct dispatch
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool("kdn_live_xhttp_failover", {"mode": "failover_drill"})
    assert mcp_res["final_carrier"] == "hysteria2"
    assert mcp_res["switch_count"] >= 3

    # Agent SDK wrapper
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_live_xhttp_failover(mode="bandit_drill", target_os="windows")
    assert sdk_res["passed"] is True
    assert sdk_res["final_winning_arm"] == "xhttp-dual:xhttp-dual-cdn-asymmetric"

    # CLI 62nd command
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "xhttp-failover-test", "--mode", "failover_drill"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["final_carrier"] == "hysteria2"

    # FastAPI endpoint + Workbench HTML
    client = TestClient(app)
    api_resp = client.post("/api/v2/runtime/xhttp-failover-test", json={"mode": "failover_drill"})
    assert api_resp.status_code == 200
    assert api_resp.json()["final_carrier"] == "hysteria2"

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runXhttpFailoverBtn" in html
