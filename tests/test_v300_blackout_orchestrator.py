"""Tests for Project KDN v3.0.0 — Grand Blackout Readiness Meta-Orchestrator & Multi-Tier Failover Matrix."""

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
from kdn.probe.v300_blackout_orchestrator import (
    SUPPORTED_V300_PROFILES,
    run_v300_blackout_orchestrator,
)


def test_v300_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 0, 0)


def test_v300_iran_nin_tiered_failover_linux() -> None:
    res = run_v300_blackout_orchestrator(
        profile="iran-nin-tiered-failover",
        target_os="linux",
    )
    assert res["version"] == __version__
    assert res["overall_passed"] is True
    assert res["all_tiers_passed"] is True
    assert res["all_gates_passed"] is True
    assert res["tier_count"] == 6
    assert res["grand_readiness_score"] >= 96.0
    assert res["grade"] == "S_V3_BLACKOUT_CERTIFIED"
    assert res["deployment_verdict"] == "GO_V3_MULTI_TIER_CERTIFIED"
    assert len(res["grand_digest_sha256"]) == 64
    assert "nft" in res["platform_remediation"]["commands"][1]


def test_v300_total_blackout_survival_stack_android_root() -> None:
    res = run_v300_blackout_orchestrator(
        profile="total-blackout-survival-stack",
        target_os="android-root",
    )
    assert res["overall_passed"] is True
    assert res["target_os"] == "android-root"
    assert all("su -c" in cmd for cmd in res["platform_remediation"]["commands"])
    assert "DNSTT/VayDNS" in res["failover_cascade_order"][0]
    assert "# Project KDN v" in res["markdown_scorecard"]


def test_v300_enterprise_multi_carrier_windows() -> None:
    res = run_v300_blackout_orchestrator(
        profile="enterprise-multi-carrier-go-nogo",
        target_os="windows",
    )
    assert res["overall_passed"] is True
    assert res["target_os"] == "windows"
    assert any("windivert" in cmd.lower() for cmd in res["platform_remediation"]["commands"])
    gate_names = {g["gate"] for g in res["loopback_gates"]}
    assert gate_names == {
        "v300_primary_to_secondary_failover_gate",
        "v300_whitelist_isolation_probe_gate",
        "v300_os_enforcement_parity_gate",
    }


def test_v300_invalid_inputs_raise_value_error() -> None:
    with pytest.raises(ValueError, match="Unsupported target_os"):
        run_v300_blackout_orchestrator(profile=SUPPORTED_V300_PROFILES[0], target_os="macos")
    with pytest.raises(ValueError, match="Unsupported profile"):
        run_v300_blackout_orchestrator(profile="nonexistent-profile", target_os="linux")


def test_v300_fastapi_route_and_supervised_section_49() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v300-blackout-orchestrator",
        json={"profile": "iran-nin-tiered-failover", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["tier_count"] == 6

    html = client.get("/supervised").text
    assert 'id="sec-v300-blackout-orchestrator"' in html
    assert "runV300BlackoutOrchestrator()" in html
    assert "/api/v2/eval/v300-blackout-orchestrator" in html


def test_v300_mcp_tool_120_and_cli_124() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v300_blackout_orchestrator" in names
    assert len(names) >= 120

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v300_blackout_orchestrator",
            {"profile": "total-blackout-survival-stack", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v300-blackout-orchestrator",
            "--profile",
            "enterprise-multi-carrier-go-nogo",
            "--target-os",
            "windows",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
