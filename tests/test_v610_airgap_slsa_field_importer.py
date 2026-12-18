"""
Tests for Project KDN v6.1.0 — Air-Gapped SLSA Release Attestation Verifier &
Multi-OS Watchdog Field-Import Gate
==============================================================================
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms.v610_airgap_slsa_field_importer import (
    REQUIRED_OS_TARGETS,
    run_v610_airgap_slsa_field_importer_async,
)


def test_v610_airgap_slsa_field_importer_optical_and_gates():
    assert tuple(int(x) for x in __version__.split(".")[:2]) >= (6, 1)
    res = asyncio.run(
        run_v610_airgap_slsa_field_importer_async(
            cutover_epoch=10,
            revocation_epoch=6,
            initial_device_epoch=9,
            target_asn="AS197207-MCI",
            simulate_optical_jam=False,
        )
    )
    assert res["ok"] is True
    assert res["version"] == "6.1.0"
    assert res["import_verdict"] == "STAGED_FOR_CUTOVER"
    assert res["post_import_device_epoch"] == 10
    assert tuple(res["certified_os_targets"]) == REQUIRED_OS_TARGETS

    # Air-gap optical Fountain-QR transport succeeded with drop tolerance
    tr = res["airgap_transport"]
    assert tr["ok"] is True
    assert tr["channel_used"] == "fountain_qr_optical"
    assert tr["acoustic_failover"] is False
    assert tr["optical_droplets_emitted"] > tr["optical_droplets_received"] > 0

    # Multi-OS staging plans cover Windows, Linux, and Rooted Android
    fv = res["field_verification"]
    assert fv["ok"] is True
    assert set(fv["staging_plans"].keys()) == {"android-root", "linux", "windows"}
    assert "su -c" in fv["staging_plans"]["android-root"]["apply_command"]
    assert "systemctl" in fv["staging_plans"]["linux"]["apply_command"]
    assert "WinDivert" in fv["staging_plans"]["windows"]["apply_command"]

    # All 5 fail-closed adversarial security gates blocked
    gates = res["security_gates"]
    expected_gates = {
        "UNTRUSTED_CERTIFIER_KEY_REJECTED",
        "REVOKED_CERTIFIER_KEY_REJECTED",
        "SUBJECT_DIGEST_MISMATCH_BLOCKED",
        "LOCAL_EPOCH_ROLLBACK_BLOCKED",
        "OPTICAL_MIXED_SESSION_CORRUPTION_BLOCKED",
    }
    assert set(gates.keys()) == expected_gates
    for name in expected_gates:
        assert gates[name]["blocked"] is True, f"Gate {name} failed to block"

    prom = res["prometheus_metrics"]
    assert "kdn_v610_field_import_ok 1" in prom
    assert "kdn_v610_airgap_channel_acoustic_failover 0" in prom
    assert "kdn_v610_security_gates_blocked_total 5" in prom
    assert "kdn_v610_staged_os_targets 3" in prom


def test_v610_airgap_acoustic_fsk_failover():
    res = asyncio.run(
        run_v610_airgap_slsa_field_importer_async(
            cutover_epoch=12,
            revocation_epoch=7,
            initial_device_epoch=11,
            target_asn="AS44244-Irancell",
            simulate_optical_jam=True,
        )
    )
    assert res["ok"] is True
    tr = res["airgap_transport"]
    assert tr["channel_used"] == "acoustic_fsk_wav"
    assert tr["acoustic_failover"] is True
    assert tr["acoustic_frames"] > 0
    assert "kdn_v610_airgap_channel_acoustic_failover 1" in res["prometheus_metrics"]


def test_v610_mcp_cli_fastapi_and_workbench():
    # MCP tool #151 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v610_airgap_slsa_field_importer" in tool_names
    assert len(TOOLS_SCHEMA) >= 151

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v610_airgap_slsa_field_importer",
            {"cutover_epoch": 11, "initial_device_epoch": 10},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["import_verdict"] == "STAGED_FOR_CUTOVER"

    agent = AutonomousBlackoutAgent()
    assert hasattr(agent, "v610_airgap_slsa_field_importer")

    # CLI subcommand #155
    assert "v610-airgap-slsa-field-importer" in cli.commands
    assert len(cli.commands) >= 155
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v610-airgap-slsa-field-importer",
            "--cutover-epoch",
            "11",
            "--initial-device-epoch",
            "10",
        ],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True

    # FastAPI routes + Workbench Section 80
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v610-airgap-slsa-field-importer",
        json={"cutover_epoch": 11, "initial_device_epoch": 10},
    )
    assert resp.status_code == 200
    assert resp.json()["ok"] is True

    prom_resp = client.get("/api/v2/eval/v610-airgap-slsa-field-importer/prometheus")
    assert prom_resp.status_code == 200
    assert "kdn_v610_field_import_ok 1" in prom_resp.text

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-v610-airgap-slsa-field-importer" in wb.text
