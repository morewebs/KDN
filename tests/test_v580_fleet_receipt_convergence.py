"""
Project KDN v5.8.0 — Cross-Fleet Signed Edge Receipt Aggregator, Quorum
Convergence Verifier & Stalled-Epoch Drift Re-Planner Test Suite
(`tests/test_v580_fleet_receipt_convergence.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.router.v580_fleet_receipt_convergence import (
    run_v580_fleet_receipt_convergence,
)


def test_v580_fleet_receipt_convergence_and_five_gates() -> None:
    res = run_v580_fleet_receipt_convergence(
        cutover_epoch=7,
        revocation_epoch=3,
        target_asn="AS197207-MCI",
        simulate_rollback_node="edge-and-03",
        airgap_failover_node="edge-win-01",
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["edge_nodes_converged"] == 3
    assert res["edge_receipts_verified_total"] == 4  # 3 initial + 1 targeted replan convergence receipt
    assert res["airgap_capsules_decoded"] == 1
    assert res["stalled_epoch_nodes_detected"] == 1
    assert res["quarantined_receipts_total"] >= 3
    assert res["targeted_replans_issued_total"] == 1
    assert res["ledger_chain"]["ok"] is True

    replan = res["targeted_replans"][0]
    assert replan["affected_node_id"] == "edge-and-03"
    assert replan["next_cutover_epoch"] == 8
    assert replan["selected_fallback_plan"] != replan["penalized_carrier_plan"]
    assert replan["healthy_nodes_untouched"] is True

    gates = res["security_gates"]
    assert gates["forged_edge_receipt_quarantined"] is True
    assert gates["replayed_step_id_rejected"] is True
    assert gates["stalled_revocation_epoch_detected"] is True
    assert gates["revocation_gset_divergence_detected"] is True
    assert gates["rollback_triggered_bandit_replan_issued"] is True

    prom = res["prometheus_metrics"]
    assert "kdn_v580_fleet_convergence_ok 1" in prom
    assert "kdn_v580_edge_nodes_converged 3" in prom
    assert "kdn_v580_security_gates_blocked_total 5" in prom
    assert "kdn_v580_ledger_chain_valid 1" in prom


def test_v580_alternate_linux_rollback_and_android_airgap() -> None:
    res = run_v580_fleet_receipt_convergence(
        cutover_epoch=9,
        revocation_epoch=4,
        target_asn="AS44244-Irancell",
        simulate_rollback_node="edge-lin-02",
        airgap_failover_node="edge-and-03",
    )
    assert res["ok"] is True
    assert res["edge_nodes_converged"] == 3
    assert res["targeted_replans"][0]["affected_node_id"] == "edge-lin-02"
    assert res["airgap_failover_node"] == "edge-and-03"
    assert res["airgap_capsules_decoded"] == 1


def test_v580_mcp_cli_api_and_workbench_section77() -> None:
    # 1. MCP Tool #148 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v580_fleet_receipt_convergence" in tool_names
    assert len(TOOLS_SCHEMA) >= 148
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v580_fleet_receipt_convergence",
            {"cutover_epoch": 7, "revocation_epoch": 3},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v580_fleet_receipt_convergence")

    # 2. CLI Subcommand #152
    assert "v580-fleet-receipt-convergence" in cli.commands
    assert len(cli.commands) >= 152
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v580-fleet-receipt-convergence", "--cutover-epoch", "10", "--rollback-node", "edge-win-01"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["edge_nodes_converged"] == 3

    # 3. FastAPI JSON, Prometheus & Workbench Section 77
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v580-fleet-receipt-convergence",
        json={"cutover_epoch": 7, "revocation_epoch": 3},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v580-fleet-receipt-convergence/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v580_fleet_convergence_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v580-fleet-receipt-convergence" in r_ui.text
    assert "77. Cross-Fleet Signed Edge Receipt Aggregator" in r_ui.text
