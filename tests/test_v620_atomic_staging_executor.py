"""Tests for Project KDN v6.2.0 — Offline Multi-OS Atomic Staging Applier,
Persistent SQLite EdgeEpochStore & Post-Cutover Self-Healing Rollback Executor.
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
from kdn.platforms.v620_atomic_staging_executor import (
    REQUIRED_OS_TARGETS,
    run_v620_atomic_staging_executor_async,
    validate_nftables_ruleset,
)


def test_v620_atomic_staging_executor_happy_path_and_gates() -> None:
    res = asyncio.run(
        run_v620_atomic_staging_executor_async(
            cutover_epoch=11,
            revocation_epoch=6,
            initial_device_epoch=10,
            target_asn="AS197207-MCI",
            carrier_plan="vaydns-tcp53-fallback+xhttp-dual",
            simulate_optical_jam=False,
            simulate_health_failure_os="",
            threshold=2,
            node_id="kdn-node-test-01",
        )
    )
    assert res["ok"] is True
    assert res["version"] == "6.2.0"
    assert res["upstream_v610_ok"] is True
    assert res["persisted_epoch_after"] == 11
    assert res["applied_os_targets"] == 3
    assert tuple(res["os_targets"]) == REQUIRED_OS_TARGETS
    assert res["sqlite_store"]["pragmas"]["journal_mode"] == "wal"
    assert res["sqlite_store"]["pragmas"]["synchronous"] == 2
    assert res["sqlite_store"]["chain_verified"] is True
    assert res["sqlite_store"]["receipt_count"] == 3

    for target_os in REQUIRED_OS_TARGETS:
        os_exec = res["os_executions"][target_os]
        assert os_exec["status"] == "APPLIED_HEALTHY"
        assert os_exec["receipt_verified_offline"] is True
        assert os_exec["health_probe"]["healthy"] is True

    expected_gates = {
        "SQLITE_EPOCH_ROLLBACK_ACROSS_REBOOT_BLOCKED",
        "SQLITE_LEDGER_TAMPER_DETECTED",
        "NFTABLES_PRECHECK_SYNTAX_GUARD_BLOCKED",
        "HEALTH_PROBE_FAILURE_AUTO_ROLLBACK_TRIGGERED",
        "FORGED_POST_CUTOVER_RECEIPT_REJECTED",
    }
    assert set(res["security_gates"].keys()) == expected_gates
    assert res["security_gates_enforced"] == 5
    for gate_name, gate in res["security_gates"].items():
        assert gate["blocked"] is True, f"Gate {gate_name} was not enforced"

    prom = res["prometheus_metrics"]
    assert "kdn_v620_atomic_cutover_ok 1" in prom
    assert "kdn_v620_sqlite_chain_verified 1" in prom
    assert "kdn_v620_security_gates_blocked_total 5" in prom
    assert "kdn_v620_applied_os_targets 3" in prom


def test_v620_health_failure_auto_rollback_preserves_epoch_and_nft_guard() -> None:
    res = asyncio.run(
        run_v620_atomic_staging_executor_async(
            cutover_epoch=12,
            revocation_epoch=6,
            initial_device_epoch=11,
            target_asn="AS44244-Irancell",
            simulate_optical_jam=True,
            simulate_health_failure_os="linux",
            threshold=2,
            node_id="kdn-node-rollback-02",
        )
    )
    assert res["ok"] is True
    assert res["upstream_transport_channel"] == "acoustic_fsk_wav"
    assert res["persisted_epoch_after"] == 11  # Fail-closed: epoch did NOT advance
    assert res["applied_os_targets"] == 2
    assert res["os_executions"]["linux"]["status"] == "ROLLED_BACK_ON_HEALTH_FAILURE"
    assert res["os_executions"]["linux"]["restored_matches_prior"] is True
    assert res["os_executions"]["linux"]["receipt_verified_offline"] is True

    bad_ok, _ = validate_nftables_ruleset("table inet kdn { chain output { }")
    assert bad_ok is False


def test_v620_mcp_cli_api_and_workbench_integration() -> None:
    major_minor = tuple(int(x) for x in kdn.__version__.split(".")[:2])
    assert major_minor >= (6, 2)

    # MCP #152 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v620_atomic_staging_executor" in tool_names
    assert len(TOOLS_SCHEMA) >= 152

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v620_atomic_staging_executor",
            {"cutover_epoch": 11, "initial_device_epoch": 10},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["applied_os_targets"] == 3

    agent = AutonomousBlackoutAgent()
    assert hasattr(agent, "v620_atomic_staging_executor")

    # CLI #156
    assert "v620-atomic-staging-executor" in cli.commands
    assert len(cli.commands) >= 156
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v620-atomic-staging-executor", "--cutover-epoch", "11", "--initial-device-epoch", "10"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True

    # FastAPI + Prometheus + Workbench Section 81
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v620-atomic-staging-executor",
        json={"cutover_epoch": 11, "initial_device_epoch": 10},
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    prom_resp = client.get("/api/v2/eval/v620-atomic-staging-executor/prometheus")
    assert prom_resp.status_code == 200
    assert "kdn_v620_atomic_cutover_ok 1" in prom_resp.text

    wb_resp = client.get("/supervised")
    assert wb_resp.status_code == 200
    assert "sec-v620-atomic-staging-executor" in wb_resp.text
    assert "81. Offline Multi-OS Atomic Staging Applier" in wb_resp.text
