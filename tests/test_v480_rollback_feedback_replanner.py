"""
Project KDN v4.8.0 — Fleet Receipt Ingestion & Automatic Rollback-Feedback
Bandit Re-Planner Test Suite (`tests/test_v480_rollback_feedback_replanner.py`)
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
from kdn.mcp.v430_multiturn_ledger_bundle import generate_ed25519_keypair
from kdn.mcp.v450_fleet_ledger_store_sse import FleetQuorumLedger
from kdn.router.v460_drift_bandit_cutover import recompile_bandit_policy_from_drift
from kdn.router.v470_edge_cutover_agent import sign_edge_cutover_receipt
from kdn.router.v480_rollback_feedback_replanner import (
    ingest_edge_receipts_into_ledger,
    replan_bandit_policy_from_rollbacks,
    run_v480_rollback_feedback_replanner,
)


def test_v480_receipt_ingestion_quarantine_and_carrier_penalty_replan() -> None:
    win_kp = generate_ed25519_keypair()
    and_kp = generate_ed25519_keypair()
    rogue_kp = generate_ed25519_keypair()

    drift = {
        "drift_status": "PERSISTENT_DEGRADATION_DRIFT",
        "rounds_analyzed": 3,
        "asn_drift": {
            "AS31549-Shatel": {"pass_rate_delta": -0.5, "latest_pass_rate": 0.5, "degraded_rounds": 1},
            "AS197207-MCI": {"pass_rate_delta": -0.75, "latest_pass_rate": 0.25, "degraded_rounds": 2},
        },
    }
    prior_policy = recompile_bandit_policy_from_drift(drift, policy_epoch=3)
    mci_initial_carrier = prior_policy["asn_policies"]["AS197207-MCI"]["selected_carrier"]

    rec_win = sign_edge_cutover_receipt(
        {
            "node_id": "win-shatel-01",
            "target_os": "windows",
            "asn": "AS31549-Shatel",
            "policy_epoch": 3,
            "selected_carrier": prior_policy["asn_policies"]["AS31549-Shatel"]["selected_carrier"],
            "cutover_outcome": "APPLIED_VERIFIED",
            "health_probe_ok": True,
        },
        node_private_key_pem=win_kp["private_key_pem"],
    )
    rec_and = sign_edge_cutover_receipt(
        {
            "node_id": "and-mci-01",
            "target_os": "android-root",
            "asn": "AS197207-MCI",
            "policy_epoch": 3,
            "selected_carrier": mci_initial_carrier,
            "cutover_outcome": "ROLLED_BACK_ON_HEALTH_FAILURE",
            "health_probe_ok": False,
        },
        node_private_key_pem=and_kp["private_key_pem"],
    )
    rec_rogue = sign_edge_cutover_receipt(
        {
            "node_id": "win-shatel-01",
            "target_os": "windows",
            "asn": "AS31549-Shatel",
            "policy_epoch": 3,
            "cutover_outcome": "APPLIED_VERIFIED",
            "health_probe_ok": True,
        },
        node_private_key_pem=rogue_kp["private_key_pem"],
    )

    ledger = FleetQuorumLedger(db_path=":memory:")
    try:
        ing = ingest_edge_receipts_into_ledger(
            receipts=[rec_win, rec_and, rec_rogue],
            trusted_node_pubkeys={
                "win-shatel-01": win_kp["public_key_pem"],
                "and-mci-01": and_kp["public_key_pem"],
            },
            ledger=ledger,
            round_id="unit-round-1",
            scenario="android_rollback_unit",
            operator_key_id="op-unit",
        )
        assert ing["ok"] is True
        assert ing["ledger_chain_ok"] is True
        assert ing["verified_count"] == 2
        assert ing["applied_count"] == 1
        assert ing["rolled_back_count"] == 1
        assert ing["quarantined_count"] == 1

        replan = replan_bandit_policy_from_rollbacks(
            prior_policy_doc=prior_policy,
            rolled_back_nodes=ing["rolled_back_nodes"],
            healthy_nodes=ing["healthy_nodes"],
            source_ledger_head_hash=str(ing["round_hash"]),
        )
        assert replan["policy_epoch"] == 4
        assert replan["cutover_required"] is True
        assert replan["affected_target_oses"] == ["android-root"]
        assert replan["affected_node_ids"] == ["and-mci-01"]
        assert replan["skipped_healthy_node_ids"] == ["win-shatel-01"]
        assert replan["penalized_carriers_count"] == 1
        new_mci_carrier = replan["asn_policies"]["AS197207-MCI"]["selected_carrier"]
        assert new_mci_carrier != mci_initial_carrier
        assert mci_initial_carrier in replan["asn_policies"]["AS197207-MCI"]["penalized_carriers"]
    finally:
        ledger.close()


def test_v480_closed_loop_targeted_remediation_spares_healthy_nodes() -> None:
    res = run_v480_rollback_feedback_replanner(
        initial_policy_epoch=3,
        simulate_health_failure_os="android-root",
        autonomy_mode="supervised",
        algorithm="discounted_ucb1",
        include_rogue_receipt=True,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["initial_policy_epoch"] == 3
    assert res["remediation_policy_epoch"] == 4
    assert res["round1_ingestion"]["rolled_back_count"] == 1
    assert res["round1_ingestion"]["quarantined_count"] == 1
    assert res["remediation_policy"]["affected_target_oses"] == ["android-root"]
    assert res["remediation_policy"]["affected_node_ids"] == ["and-mci-01"]
    assert sorted(res["remediation_policy"]["skipped_healthy_node_ids"]) == ["lin-tci-01", "win-shatel-01"]
    assert res["targeted_bundle"]["packaged"] is True
    assert res["targeted_bundle"]["affected_target_oses"] == ["android-root"]
    assert len(res["round2_nodes"]) == 1
    assert res["round2_nodes"][0]["node_id"] == "and-mci-01"
    assert res["round2_nodes"][0]["cutover_outcome"] == "APPLIED_VERIFIED"
    # Healthy Windows & Linux nodes stay pinned at epoch 3 (zero churn); Android advances to epoch 4
    assert res["node_epochs_after"]["win-shatel-01"] == 3
    assert res["node_epochs_after"]["lin-tci-01"] == 3
    assert res["node_epochs_after"]["and-mci-01"] == 4
    assert res["final_fleet_convergence_rate"] == 1.0
    assert res["ledger_rounds_recorded"] == 2
    assert res["ledger_chain_ok"] is True
    assert res["post_remediation_tuf_replay_blocked"] is True
    assert "kdn_v480_replan_final_convergence_rate 1.0000" in res["prometheus_metrics"]


def test_v480_mcp_cli_api_and_workbench_section67() -> None:
    # 1. MCP Tool #138 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v480_rollback_feedback_replanner" in tool_names
    assert len(TOOLS_SCHEMA) >= 138
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v480_rollback_feedback_replanner",
            {"initial_policy_epoch": 3, "simulate_health_failure_os": "windows"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["remediation_policy"]["affected_target_oses"] == ["windows"]
    assert hasattr(AutonomousBlackoutAgent, "v480_rollback_feedback_replanner")

    # 2. CLI Subcommand #142
    assert "v480-rollback-feedback-replanner" in cli.commands
    assert len(cli.commands) >= 142
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v480-rollback-feedback-replanner", "--initial-policy-epoch", "3", "--simulate-health-failure-os", "linux"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["remediation_policy"]["affected_target_oses"] == ["linux"]

    # 3. FastAPI JSON, Prometheus & Workbench Section 67
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v480-rollback-feedback-replanner",
        json={"initial_policy_epoch": 3, "simulate_health_failure_os": "android-root"},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v480-rollback-feedback-replanner/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v480_replan_final_convergence_rate" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v480-rollback-feedback-replanner" in r_ui.text
    assert "67. Fleet Receipt Ingestion" in r_ui.text
