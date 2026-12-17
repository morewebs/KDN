"""Tests for Project KDN v3.6.0 — Cross-Platform Pre-Blackout Canary Watchdog Packager."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms.v360_canary_watchdog_packager import (
    run_v360_canary_watchdog_pack,
)


def test_v360_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 6, 0)


def test_v360_android_magisk_ksu_bundle_and_red_mesh_handoff(tmp_path: Path) -> None:
    out_zip = tmp_path / "kdn-canary-magisk.zip"
    res = run_v360_canary_watchdog_pack(
        target_os="android-root",
        scenario="foci2026-pre-shutdown-cascade",
        poll_interval_sec=180,
        battery_floor_pct=25,
        mesh_handoff_enabled=True,
        run_escalation_drill=True,
        out_zip=str(out_zip),
    )
    assert res["version"] == __version__
    assert res["overall_passed"] is True
    assert res["package_kind"] == "magisk-kernelsu-flashable-zip"
    assert out_zip.exists() and out_zip.stat().st_size == res["package"]["zip_bytes"]
    assert res["audit"]["audit_passed"] is True
    assert res["audit"]["checks"]["no_deprecated_install_sh"] is True
    assert res["audit"]["checks"]["customize_sh_no_exit"] is True
    assert res["audit"]["checks"]["netd_fwmark_and_uid_guard"] is True
    assert res["escalation_drill"]["canary_alert_level"] == "RED_PRE_BLACKOUT_IMMINENT"
    assert res["escalation_drill"]["ed25519_verified"] is True
    assert res["escalation_drill"]["mesh_handoff"]["triggered"] is True
    assert res["escalation_drill"]["mesh_handoff"]["overall_passed"] is True


def test_v360_linux_systemd_bundle_and_orange_alert() -> None:
    res = run_v360_canary_watchdog_pack(
        target_os="linux",
        scenario="jan2026-ipv6-bgp-withdrawal-precursor",
        run_escalation_drill=True,
    )
    assert res["overall_passed"] is True
    assert res["package_kind"] == "linux-systemd-service-timer-zip"
    assert res["audit"]["checks"]["systemd_hardened"] is True
    assert res["audit"]["checks"]["systemd_timer_jitter"] is True
    assert res["escalation_drill"]["canary_alert_level"] == "ORANGE_PHASED_PREP_DETECTED"
    assert res["escalation_drill"]["mesh_handoff"]["triggered"] is False


def test_v360_windows_task_scheduler_bundle() -> None:
    res = run_v360_canary_watchdog_pack(
        target_os="windows",
        scenario="normal-baseline",
        run_escalation_drill=False,
    )
    assert res["overall_passed"] is True
    assert res["package_kind"] == "windows-task-scheduler-zip"
    assert res["audit"]["checks"]["windows_task_battery_safe"] is True
    assert res["audit"]["checks"]["windows_ps1_handoff_wired"] is True
    assert res["escalation_drill"]["executed"] is False


def test_v360_invalid_inputs() -> None:
    with pytest.raises(ValueError, match="Unsupported target_os"):
        run_v360_canary_watchdog_pack(target_os="ios")
    with pytest.raises(ValueError, match="poll_interval_sec"):
        run_v360_canary_watchdog_pack(poll_interval_sec=5)
    with pytest.raises(ValueError, match="battery_floor_pct"):
        run_v360_canary_watchdog_pack(battery_floor_pct=99)


def test_v360_fastapi_route_and_supervised_section_55() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v360-canary-watchdog-pack",
        json={
            "target_os": "android-root",
            "scenario": "foci2026-pre-shutdown-cascade",
            "run_escalation_drill": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["audit"]["audit_passed"] is True

    html = client.get("/supervised").text
    assert 'id="sec-v360-canary-watchdog-pack"' in html
    assert "runV360CanaryWatchdogPack()" in html
    assert "/api/v2/eval/v360-canary-watchdog-pack" in html


def test_v360_mcp_tool_126_and_cli_130() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v360_canary_watchdog_pack" in names
    assert len(names) >= 126

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v360_canary_watchdog_pack",
            {
                "target_os": "linux",
                "scenario": "post-shutdown-partial-recovery",
                "run_escalation_drill": False,
            },
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["audit"]["audit_passed"] is True

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v360-canary-watchdog-pack",
            "--target-os",
            "windows",
            "--no-drill",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["package_kind"] == "windows-task-scheduler-zip"
