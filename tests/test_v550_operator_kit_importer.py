"""
Project KDN v5.5.0 — Hardware-Attested Pre-Blackout Operator Kit Air-Gap
Field Importer & Multi-Device Enrollment Synchronizer Test Suite
(`tests/test_v550_operator_kit_importer.py`)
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
from kdn.router.v550_operator_kit_importer import (
    run_v550_operator_kit_importer,
)


def test_v550_airgap_fountain_qr_import_and_five_security_gates() -> None:
    res = run_v550_operator_kit_importer(
        kit_epoch=2,
        simulate_optical_jam=False,
        threshold=2,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["airgap_sync"]["channel_used"] == "fountain_qr_optical"
    assert res["airgap_sync"]["failover_triggered"] is False
    assert all(v["ok"] for v in res["os_kit_imports"].values())
    assert all(v["ok"] for v in res["device_enrollments"].values())

    roster = res["fleet_roster"]
    assert roster["enrolled_devices"] == 3
    assert roster["quorum_satisfied"] is True
    assert roster["chain_verified"] is True
    assert roster["dual_root_android_fallback_verified"] is True

    gates = res["security_gates"]
    assert gates["kit_epoch_rollback_blocked"] is True
    assert gates["active_rollout_wave_lock_blocked"] is True
    assert gates["duplicate_hardware_serial_clone_blocked"] is True
    assert gates["revoked_android_keybox_blocked"] is True
    assert gates["tampered_kit_manifest_rejected"] is True

    assert "kdn_v550_importer_ok 1" in res["prometheus_metrics"]
    assert "kdn_v550_enrolled_hardware_devices 3" in res["prometheus_metrics"]
    assert "kdn_v550_security_gates_blocked_total 5" in res["prometheus_metrics"]
    assert "kdn_v550_roster_chain_valid 1" in res["prometheus_metrics"]


def test_v550_optical_jam_acoustic_fsk_failover() -> None:
    res = run_v550_operator_kit_importer(
        kit_epoch=3,
        simulate_optical_jam=True,
        acoustic_profile="audible",
        threshold=2,
    )
    assert res["ok"] is True
    assert res["airgap_sync"]["channel_used"] == "acoustic_fsk_audible"
    assert res["airgap_sync"]["failover_triggered"] is True
    assert res["airgap_sync"]["wav_bytes"] > 0
    assert "kdn_v550_airgap_failover_active 1" in res["prometheus_metrics"]


def test_v550_mcp_cli_api_and_workbench_section74() -> None:
    # 1. MCP Tool #145 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v550_operator_kit_importer" in tool_names
    assert len(TOOLS_SCHEMA) >= 145
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v550_operator_kit_importer",
            {"kit_epoch": 2, "simulate_optical_jam": False},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v550_operator_kit_importer")

    # 2. CLI Subcommand #149
    assert "v550-operator-kit-importer" in cli.commands
    assert len(cli.commands) >= 149
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["v550-operator-kit-importer", "--kit-epoch", "4"])
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["fleet_roster"]["enrolled_devices"] == 3

    # 3. FastAPI JSON, Prometheus & Workbench Section 74
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v550-operator-kit-importer",
        json={"kit_epoch": 2, "simulate_optical_jam": False},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v550-operator-kit-importer/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v550_importer_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v550-operator-kit-importer" in r_ui.text
    assert "74. Hardware-Attested Operator Kit Air-Gap Field Importer" in r_ui.text
