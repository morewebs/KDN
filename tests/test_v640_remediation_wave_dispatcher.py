"""Tests for Project KDN v6.4.0 — Multi-Node Air-Gapped Remediation Wave
Dispatcher & Targeted OS Delta Re-Cutover Verifier.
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
from kdn.platforms.v640_remediation_wave_dispatcher import (
    run_v640_remediation_wave_dispatcher_async,
)


def test_v640_targeted_delta_wave_and_full_convergence() -> None:
    res = asyncio.run(
        run_v640_remediation_wave_dispatcher_async(
            cutover_epoch=12,
            revocation_epoch=6,
            initial_device_epoch=11,
            target_asn="AS197207-MCI",
            carrier_plan="vaydns-tcp53-fallback+xhttp-dual",
            simulate_health_failure_os="linux",
            simulate_wave_optical_jam=False,
            threshold=2,
            node_id="kdn-field-node-640",
        )
    )
    assert res["ok"] is True
    assert res["version"] == "6.4.0"
    assert res["upstream_v630_ok"] is True
    assert res["remediation_epoch"] == 13
    assert res["remediation_needed"] is True
    assert res["replacement_carrier"] != "vaydns-tcp53-fallback+xhttp-dual"

    bundle = res["delta_wave_bundle"]
    assert bundle["verified_offline"] is True
    assert bundle["delta_artifact_count"] == 1
    assert bundle["target_os_subset"] == ["linux"]
    assert set(bundle["untouched_healthy_targets"]) == {"android-root", "windows"}

    assert res["wave_transport"]["channel_used"] == "fountain_qr_optical"
    assert res["wave_transport"]["acoustic_failover"] is False

    store = res["convergence_store"]
    assert store["pragmas"]["journal_mode"] == "wal"
    assert store["pragmas"]["synchronous"] == 2
    assert store["chain_verified"] is True
    assert store["ledger_entries"] == 3

    assert res["remediated_os_targets"] == ["linux"]
    assert res["zero_touch_all_verified"] is True
    assert res["converged_os_count"] == 3
    assert res["converged_ratio"] == 1.0
    assert res["os_wave_results"]["linux"]["action"] == "DELTA_APPLIED_HEALTHY"
    assert res["os_wave_results"]["linux"]["probe_ok"] is True
    assert res["os_wave_results"]["android-root"]["action"] == "ZERO_TOUCH_PRESERVED"
    assert res["os_wave_results"]["windows"]["action"] == "ZERO_TOUCH_PRESERVED"

    expected_gates = {
        "EXPIRED_DELTA_WAVE_FREEZE_BLOCKED",
        "DELTA_ROLLBACK_EPOCH_BLOCKED",
        "HEALTHY_OS_SCOPE_CREEP_BLOCKED",
        "DELTA_SHA256_TAMPER_REJECTED",
        "CONVERGENCE_LEDGER_TAMPER_DETECTED",
    }
    assert set(res["security_gates"].keys()) == expected_gates
    assert res["security_gates_enforced"] == 5
    for gate_name, gate in res["security_gates"].items():
        assert gate["blocked"] is True, f"Gate {gate_name} was not enforced"

    prom = res["prometheus_metrics"]
    assert "kdn_v640_wave_converged 1" in prom
    assert "kdn_v640_remediated_os_count 1" in prom
    assert "kdn_v640_untouched_healthy_os_count 2" in prom
    assert "kdn_v640_converged_os_count 3" in prom
    assert "kdn_v640_wave_acoustic_failover 0" in prom
    assert "kdn_v640_security_gates_blocked_total 5" in prom


def test_v640_acoustic_failover_and_android_root_remediation() -> None:
    res = asyncio.run(
        run_v640_remediation_wave_dispatcher_async(
            cutover_epoch=15,
            revocation_epoch=6,
            initial_device_epoch=14,
            target_asn="AS44244-Irancell",
            simulate_health_failure_os="android-root",
            simulate_wave_optical_jam=True,
            threshold=2,
            node_id="kdn-field-node-640-acoustic",
        )
    )
    assert res["ok"] is True
    assert res["wave_transport"]["channel_used"] == "acoustic_fsk_wav"
    assert res["wave_transport"]["acoustic_failover"] is True
    assert res["remediated_os_targets"] == ["android-root"]
    assert set(res["untouched_healthy_targets"]) == {"linux", "windows"}
    assert res["converged_os_count"] == 3
    assert "kdn_v640_wave_acoustic_failover 1" in res["prometheus_metrics"]


def test_v640_mcp_cli_api_and_workbench_integration() -> None:
    major_minor = tuple(int(x) for x in kdn.__version__.split(".")[:2])
    assert major_minor >= (6, 4)

    # MCP #154 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v640_remediation_wave_dispatcher" in tool_names
    assert len(TOOLS_SCHEMA) >= 154

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v640_remediation_wave_dispatcher",
            {"cutover_epoch": 12, "initial_device_epoch": 11, "simulate_health_failure_os": "windows"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["remediated_os_targets"] == ["windows"]
    assert mcp_res["converged_os_count"] == 3

    agent = AutonomousBlackoutAgent()
    assert hasattr(agent, "v640_remediation_wave_dispatcher")

    # CLI #158
    assert "v640-remediation-wave-dispatcher" in cli.commands
    assert len(cli.commands) >= 158
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v640-remediation-wave-dispatcher", "--cutover-epoch", "12", "--initial-device-epoch", "11"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["converged_os_count"] == 3

    # FastAPI + Prometheus + Workbench Section 83
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v640-remediation-wave-dispatcher",
        json={"cutover_epoch": 12, "initial_device_epoch": 11, "simulate_health_failure_os": "linux"},
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    prom_resp = client.get("/api/v2/eval/v640-remediation-wave-dispatcher/prometheus")
    assert prom_resp.status_code == 200
    assert "kdn_v640_wave_converged 1" in prom_resp.text

    wb_resp = client.get("/supervised")
    assert wb_resp.status_code == 200
    assert "sec-v640-remediation-wave-dispatcher" in wb_resp.text
    assert "83. Multi-Node Air-Gapped Remediation Wave Dispatcher" in wb_resp.text
