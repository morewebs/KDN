"""Tests for Project KDN v3.5.0 — FOCI-2026 Pre-Blackout Canary Detector & Auto-Staging Engine."""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.v350_pre_blackout_canary import run_v350_pre_blackout_canary


def test_v350_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 5, 0)


def test_v350_foci2026_pre_shutdown_cascade_triggers_autostage_linux() -> None:
    res = run_v350_pre_blackout_canary(
        scenario="foci2026-pre-shutdown-cascade",
        target_os="linux",
        auto_stage=True,
    )
    assert res["version"] == __version__
    assert res["overall_passed"] is True
    assert res["alert_level"] == "RED_PRE_BLACKOUT_IMMINENT"
    assert res["canary_risk_score"] >= 90
    assert res["metrics"]["quic_initial_drop_pct"] == 100.0
    assert res["metrics"]["dns_over_tcp_block_pct"] == 100.0
    assert res["auto_staged_bundle"]["staged"] is True
    assert res["auto_staged_bundle"]["ed25519_verified"] is True
    assert any("nft add rule" in cmd for cmd in res["os_canary_commands"])


def test_v350_jan2026_ipv6_bgp_precursor_android_root() -> None:
    res = run_v350_pre_blackout_canary(
        scenario="jan2026-ipv6-bgp-withdrawal-precursor",
        target_os="android-root",
        auto_stage=True,
    )
    assert res["overall_passed"] is True
    assert res["alert_level"] == "ORANGE_PHASED_PREP_DETECTED"
    assert res["metrics"]["ipv6_bgp_withdrawn_pct"] >= 90.0
    assert res["auto_staged_bundle"]["ed25519_verified"] is True
    assert any("su -c" in cmd for cmd in res["os_canary_commands"])


def test_v350_post_recovery_and_normal_baseline_windows() -> None:
    rec = run_v350_pre_blackout_canary(
        scenario="post-shutdown-partial-recovery",
        target_os="windows",
        auto_stage=True,
    )
    assert rec["alert_level"] == "AMBER_POST_RECOVERY_DEGRADED"
    assert rec["metrics"]["dns_over_udp_drop_pct"] == 89.0
    assert "vaydns-v2-soar-tcp53-fallback" in rec["recommended_carriers"]
    assert any("netsh advfirewall" in cmd for cmd in rec["os_canary_commands"])

    norm = run_v350_pre_blackout_canary(
        scenario="normal-baseline",
        target_os="windows",
        auto_stage=True,
    )
    assert norm["alert_level"] == "GREEN_NORMAL"
    assert norm["auto_staged_bundle"]["staged"] is False


def test_v350_invalid_inputs() -> None:
    with pytest.raises(ValueError, match="Unsupported scenario"):
        run_v350_pre_blackout_canary(scenario="unknown-regime")
    with pytest.raises(ValueError, match="Unsupported target_os"):
        run_v350_pre_blackout_canary(target_os="ios")


def test_v350_fastapi_route_and_supervised_section_54() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v350-pre-blackout-canary",
        json={
            "scenario": "foci2026-pre-shutdown-cascade",
            "target_os": "linux",
            "auto_stage": True,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["alert_level"] == "RED_PRE_BLACKOUT_IMMINENT"
    assert data["auto_staged_bundle"]["ed25519_verified"] is True

    html = client.get("/supervised").text
    assert 'id="sec-v350-pre-blackout-canary"' in html
    assert "runV350PreBlackoutCanary()" in html
    assert "/api/v2/eval/v350-pre-blackout-canary" in html


def test_v350_mcp_tool_125_and_cli_129() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v350_pre_blackout_canary" in names
    assert len(names) >= 125

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v350_pre_blackout_canary",
            {
                "scenario": "jan2026-ipv6-bgp-withdrawal-precursor",
                "target_os": "android-root",
                "auto_stage": True,
            },
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["alert_level"] == "ORANGE_PHASED_PREP_DETECTED"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v350-pre-blackout-canary",
            "--scenario",
            "post-shutdown-partial-recovery",
            "--target-os",
            "windows",
            "--no-auto-stage",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["alert_level"] == "AMBER_POST_RECOVERY_DEGRADED"
