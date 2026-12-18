"""
Project KDN v5.4.0 — Live Hardware Signer Driver Bridge & Pre-Blackout
Operator Kit Attestation Packager Test Suite
(`tests/test_v540_hardware_driver_bridge.py`)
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
from kdn.router.v540_hardware_driver_bridge import (
    WINDOWS_HARDWARE_KSP,
    WINDOWS_SOFTWARE_KSP,
    audit_hardware_driver_posture,
    build_operator_kit_driver_plan,
    probe_host_hardware_signers,
    run_v540_hardware_driver_bridge,
)


def test_v540_honest_host_probe_and_fail_closed_posture_auditor() -> None:
    # Live probe must never crash and must return an honest status
    live = probe_host_hardware_signers(target_os="auto", live_probe=True)
    assert live["hardware_status"] in {
        "HARDWARE_READY",
        "HARDWARE_DEGRADED",
        "NO_HARDWARE_DETECTED_OFFLINE_FALLBACK",
    }

    # Compliant 3-OS snapshots + synthesized enrollment plans must pass
    win_snap = probe_host_hardware_signers(
        "windows",
        simulated_host_snapshot={
            "host_os": "windows",
            "tpm_present": True,
            "tpm_ready": True,
            "ek_cert_present": True,
            "ksp_provider": WINDOWS_HARDWARE_KSP,
        },
    )
    assert win_snap["hardware_status"] == "HARDWARE_READY"
    win_plan = build_operator_kit_driver_plan("windows", operator_id="op-w1")
    assert audit_hardware_driver_posture(win_snap, win_plan["commands"])["ok"] is True

    # Software KSP fallback must fail closed
    sw_win = dict(win_snap, ksp_provider=WINDOWS_SOFTWARE_KSP)
    sw_chk = audit_hardware_driver_posture(sw_win, win_plan["commands"])
    assert sw_chk["ok"] is False
    assert "SOFTWARE_KSP_FALLBACK_BLOCKED" in sw_chk["error_codes"]

    # Export flag smuggling must fail closed
    exp_chk = audit_hardware_driver_posture(
        win_snap,
        win_plan["commands"] + ["certreq -new -flags NCRYPT_ALLOW_EXPORT_FLAG bad.inf"],
    )
    assert exp_chk["ok"] is False
    assert "PRIVATE_KEY_EXPORT_FLAG_BLOCKED" in exp_chk["error_codes"]


def test_v540_end_to_end_driver_bridge_and_signed_operator_kit() -> None:
    res = run_v540_hardware_driver_bridge(
        live_probe=True,
        simulate_optical_jam=False,
        threshold=2,
        total_operators=3,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert all(a["ok"] for a in res["compliant_os_audits"].values())
    gates = res["adversarial_gates"]
    assert gates["software_ksp_fallback_blocked"] is True
    assert gates["yubikey_firmware_too_old_blocked"] is True
    assert gates["yubikey_touch_policy_disabled_blocked"] is True
    assert gates["android_strongbox_and_tee_missing_blocked"] is True
    assert gates["private_key_export_flag_blocked"] is True
    assert res["operator_kit"]["verified_offline"] is True
    assert res["operator_kit"]["tamper_rejected"] is True
    assert res["operator_kit"]["manifest_file_count"] == 6
    assert "kdn_v540_driver_bridge_ok 1" in res["prometheus_metrics"]
    assert "kdn_v540_driver_posture_attacks_blocked_total 5" in res["prometheus_metrics"]
    assert "kdn_v540_operator_kit_tamper_rejected 1" in res["prometheus_metrics"]


def test_v540_mcp_cli_api_and_workbench_section73() -> None:
    # 1. MCP Tool #144 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v540_hardware_driver_bridge" in tool_names
    assert len(TOOLS_SCHEMA) >= 144
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v540_hardware_driver_bridge",
            {"live_probe": True, "simulate_optical_jam": False},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v540_hardware_driver_bridge")

    # 2. CLI Subcommand #148
    assert "v540-hardware-driver-bridge" in cli.commands
    assert len(cli.commands) >= 148
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["v540-hardware-driver-bridge", "--no-live-probe"])
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["operator_kit"]["verified_offline"] is True

    # 3. FastAPI JSON, Prometheus & Workbench Section 73
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v540-hardware-driver-bridge",
        json={"live_probe": False, "simulate_optical_jam": False},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v540-hardware-driver-bridge/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v540_driver_bridge_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v540-hardware-driver-bridge" in r_ui.text
    assert "73. Live Hardware Signer Driver Bridge" in r_ui.text
