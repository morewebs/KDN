"""
Project KDN v5.6.0 — Hardware-Attested Quorum-Signed Emergency Cutover &
Compromised-Device Revocation Synchronizer Test Suite
(`tests/test_v560_quorum_emergency_cutover.py`)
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
from kdn.router.v560_quorum_emergency_cutover import (
    run_v560_quorum_emergency_cutover,
)


def test_v560_quorum_revocation_emergency_cutover_and_five_gates() -> None:
    res = run_v560_quorum_emergency_cutover(
        cutover_epoch=5,
        target_asn="AS197207-MCI",
        simulate_optical_jam=False,
        threshold=2,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["active_hardware_signers"] == 2
    assert res["device_revocation"]["ok"] is True
    assert "YK5-29481022" in res["device_revocation"]["revoked_serials"]
    assert res["emergency_cutover"]["ok"] is True
    assert res["emergency_cutover"]["valid_count"] == 2
    assert res["airgap_sync"]["channel_used"] == "fountain_qr_optical"
    assert res["airgap_sync"]["failover_triggered"] is False
    assert res["ledger_chains"]["all_ok"] is True

    gates = res["security_gates"]
    assert gates["revoked_hardware_signer_blocked"] is True
    assert gates["unenrolled_rogue_signer_blocked"] is True
    assert gates["duplicate_serial_quorum_stuffing_blocked"] is True
    assert gates["cutover_epoch_rollback_blocked"] is True
    assert gates["expired_or_mismatched_txn_rejected"] is True

    assert "kdn_v560_quorum_cutover_ok 1" in res["prometheus_metrics"]
    assert "kdn_v560_active_hardware_signers 2" in res["prometheus_metrics"]
    assert "kdn_v560_revoked_hardware_devices 1" in res["prometheus_metrics"]
    assert "kdn_v560_security_gates_blocked_total 5" in res["prometheus_metrics"]
    assert "kdn_v560_ledger_chains_valid 1" in res["prometheus_metrics"]


def test_v560_optical_jam_acoustic_fsk_failover() -> None:
    res = run_v560_quorum_emergency_cutover(
        cutover_epoch=6,
        target_asn="AS44244-Irancell",
        simulate_optical_jam=True,
        acoustic_profile="audible",
        threshold=2,
    )
    assert res["ok"] is True
    assert res["airgap_sync"]["channel_used"] == "acoustic_fsk_audible"
    assert res["airgap_sync"]["failover_triggered"] is True
    assert res["airgap_sync"]["wav_bytes"] > 0
    assert "kdn_v560_airgap_failover_active 1" in res["prometheus_metrics"]


def test_v560_mcp_cli_api_and_workbench_section75() -> None:
    # 1. MCP Tool #146 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v560_quorum_emergency_cutover" in tool_names
    assert len(TOOLS_SCHEMA) >= 146
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v560_quorum_emergency_cutover",
            {"cutover_epoch": 5, "simulate_optical_jam": False},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v560_quorum_emergency_cutover")

    # 2. CLI Subcommand #150
    assert "v560-quorum-emergency-cutover" in cli.commands
    assert len(cli.commands) >= 150
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["v560-quorum-emergency-cutover", "--cutover-epoch", "7"])
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["active_hardware_signers"] == 2

    # 3. FastAPI JSON, Prometheus & Workbench Section 75
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v560-quorum-emergency-cutover",
        json={"cutover_epoch": 5, "simulate_optical_jam": False},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v560-quorum-emergency-cutover/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v560_quorum_cutover_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v560-quorum-emergency-cutover" in r_ui.text
    assert "75. Hardware-Attested Quorum-Signed Emergency Cutover" in r_ui.text
