"""Tests for Project KDN v6.3.0 — Air-Gapped Post-Cutover Receipt
Return-Channel Bridge & Closed-Loop Bandit Fleet Reconciler.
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
from kdn.router.v630_airgap_receipt_reconciler import (
    run_v630_airgap_receipt_reconciler_async,
)


def test_v630_rollback_reconciliation_and_targeted_remediation() -> None:
    res = asyncio.run(
        run_v630_airgap_receipt_reconciler_async(
            cutover_epoch=12,
            revocation_epoch=6,
            initial_device_epoch=11,
            target_asn="AS197207-MCI",
            carrier_plan="vaydns-tcp53-fallback+xhttp-dual",
            simulate_health_failure_os="linux",
            simulate_return_optical_jam=False,
            threshold=2,
            node_id="kdn-field-node-630",
        )
    )
    assert res["ok"] is True
    assert res["version"] == "6.3.0"
    assert res["upstream_v620_ok"] is True
    assert res["remediation_epoch"] == 13
    assert res["return_transport"]["channel_used"] == "fountain_qr_optical"
    assert res["return_transport"]["acoustic_failover"] is False

    store = res["reconciliation_store"]
    assert store["pragmas"]["journal_mode"] == "wal"
    assert store["pragmas"]["synchronous"] == 2
    assert store["chain_verified"] is True
    assert store["reconciled_count"] == 3
    assert store["quarantined_count"] == 0

    assert res["rolled_back_os_targets"] == ["linux"]
    assert set(res["healthy_os_targets"]) == {"android-root", "windows"}

    bandit = res["bandit_update"]
    assert bandit["missingness_aware"] is True
    assert "vaydns-tcp53-fallback+xhttp-dual" in bandit["penalized_arms"]
    assert bandit["recommended_carrier"] != "vaydns-tcp53-fallback+xhttp-dual"

    rem = res["targeted_remediation"]
    assert rem["verified_offline"] is True
    assert rem["manifest"]["remediation_needed"] is True
    assert rem["manifest"]["target_os_subset"] == ["linux"]
    assert set(rem["manifest"]["untouched_healthy_targets"]) == {"android-root", "windows"}

    expected_gates = {
        "FORGED_RETURN_RECEIPT_QUARANTINED",
        "RETURN_RECEIPT_REPLAY_BLOCKED",
        "UNEXPECTED_NODE_KEY_REJECTED",
        "HEALTHY_OS_NO_CHURN_ENFORCED",
        "RECONCILIATION_LEDGER_TAMPER_DETECTED",
    }
    assert set(res["security_gates"].keys()) == expected_gates
    assert res["security_gates_enforced"] == 5
    for gate_name, gate in res["security_gates"].items():
        assert gate["blocked"] is True, f"Gate {gate_name} was not enforced"

    prom = res["prometheus_metrics"]
    assert "kdn_v630_reconciliation_ok 1" in prom
    assert "kdn_v630_return_channel_acoustic_failover 0" in prom
    assert "kdn_v630_rolled_back_os_targets 1" in prom
    assert "kdn_v630_remediation_epoch 13" in prom
    assert "kdn_v630_security_gates_blocked_total 5" in prom


def test_v630_acoustic_failover_and_all_healthy_no_remediation() -> None:
    res = asyncio.run(
        run_v630_airgap_receipt_reconciler_async(
            cutover_epoch=14,
            revocation_epoch=6,
            initial_device_epoch=13,
            target_asn="AS44244-Irancell",
            simulate_health_failure_os="",
            simulate_return_optical_jam=True,
            threshold=2,
            node_id="kdn-field-node-acoustic",
        )
    )
    assert res["ok"] is True
    assert res["return_transport"]["channel_used"] == "acoustic_fsk_wav"
    assert res["return_transport"]["acoustic_failover"] is True
    assert res["remediation_epoch"] == 14  # No remediation needed
    assert res["rolled_back_os_targets"] == []
    assert len(res["healthy_os_targets"]) == 3
    assert res["targeted_remediation"]["manifest"]["remediation_needed"] is False
    assert "kdn_v630_return_channel_acoustic_failover 1" in res["prometheus_metrics"]


def test_v630_mcp_cli_api_and_workbench_integration() -> None:
    major_minor = tuple(int(x) for x in kdn.__version__.split(".")[:2])
    assert major_minor >= (6, 3)

    # MCP #153 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v630_airgap_receipt_reconciler" in tool_names
    assert len(TOOLS_SCHEMA) >= 153

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v630_airgap_receipt_reconciler",
            {"cutover_epoch": 12, "initial_device_epoch": 11, "simulate_health_failure_os": "linux"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["remediation_epoch"] == 13

    agent = AutonomousBlackoutAgent()
    assert hasattr(agent, "v630_airgap_receipt_reconciler")

    # CLI #157
    assert "v630-airgap-receipt-reconciler" in cli.commands
    assert len(cli.commands) >= 157
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v630-airgap-receipt-reconciler", "--cutover-epoch", "12", "--initial-device-epoch", "11"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True

    # FastAPI + Prometheus + Workbench Section 82
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v630-airgap-receipt-reconciler",
        json={"cutover_epoch": 12, "initial_device_epoch": 11, "simulate_health_failure_os": "linux"},
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    prom_resp = client.get("/api/v2/eval/v630-airgap-receipt-reconciler/prometheus")
    assert prom_resp.status_code == 200
    assert "kdn_v630_reconciliation_ok 1" in prom_resp.text

    wb_resp = client.get("/supervised")
    assert wb_resp.status_code == 200
    assert "sec-v630-airgap-receipt-reconciler" in wb_resp.text
    assert "82. Air-Gapped Post-Cutover Receipt Return-Channel Bridge" in wb_resp.text
