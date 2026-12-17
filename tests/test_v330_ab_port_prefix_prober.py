"""Tests for Project KDN v3.3.0 — BeePass-Style Live Adaptive Port & Obfuscation-Prefix A/B Censorship Prober."""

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
from kdn.probe.v330_ab_port_prefix_prober import (
    run_v330_ab_port_prefix_prober,
    validate_outline_prefix,
)


def test_v330_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 3, 0)


def test_v330_iran_protocol_whitelist_linux() -> None:
    res = run_v330_ab_port_prefix_prober(
        regime="iran-protocol-whitelist-2026",
        target_os="linux",
        trials_per_arm=4,
    )
    assert res["version"] == __version__
    assert res["overall_passed"] is True
    assert res["oversized_prefix_rejected"] is True
    assert res["winner"]["survival_rate"] == 1.0
    assert res["winner"]["outline_safe"] is True
    assert res["winner"]["delta_vs_control"] > 0.5
    assert res["synthesized_outline_uri"].startswith("ss://")
    assert any("nft add rule" in cmd for cmd in res["os_deployment_commands"])


def test_v330_iran_border_throttle_android_root() -> None:
    res = run_v330_ab_port_prefix_prober(
        regime="iran-border-node-port-throttle",
        target_os="android-root",
        trials_per_arm=4,
    )
    assert res["overall_passed"] is True
    # Port 443 is throttled under this regime, so winner should pivot away from 443
    assert res["winner"]["logical_port"] != 443
    assert res["winner"]["survival_rate"] == 1.0
    assert any("su -c" in cmd for cmd in res["os_deployment_commands"])


def test_v330_russia_tspu_windows() -> None:
    res = run_v330_ab_port_prefix_prober(
        regime="russia-tspu-entropy-prefix-filter",
        target_os="windows",
        trials_per_arm=4,
    )
    assert res["overall_passed"] is True
    assert res["winner"]["protocol_family"] in ("tls", "dns")
    assert any("netsh advfirewall" in cmd for cmd in res["os_deployment_commands"])


def test_v330_outline_prefix_safety_and_invalid_inputs() -> None:
    bad = validate_outline_prefix(b"X" * 20, 443)
    assert bad["valid"] is False
    assert bad["errors"]

    mismatch = validate_outline_prefix(b"\x17\x03\x03\x00\x20", 80)
    assert mismatch["valid"] is True
    assert mismatch["warnings"]

    with pytest.raises(ValueError, match="Unsupported regime"):
        run_v330_ab_port_prefix_prober(regime="unknown-regime")
    with pytest.raises(ValueError, match="Unsupported target_os"):
        run_v330_ab_port_prefix_prober(target_os="macos")
    with pytest.raises(ValueError, match="trials_per_arm"):
        run_v330_ab_port_prefix_prober(trials_per_arm=1)


def test_v330_fastapi_route_and_supervised_section_52() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v330-ab-port-prefix",
        json={
            "regime": "iran-protocol-whitelist-2026",
            "target_os": "linux",
            "trials_per_arm": 4,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["oversized_prefix_rejected"] is True

    html = client.get("/supervised").text
    assert 'id="sec-v330-ab-port-prefix"' in html
    assert "runV330AbPortPrefix()" in html
    assert "/api/v2/eval/v330-ab-port-prefix" in html


def test_v330_mcp_tool_123_and_cli_127() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v330_ab_port_prefix" in names
    assert len(names) >= 123

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v330_ab_port_prefix",
            {
                "regime": "iran-border-node-port-throttle",
                "target_os": "android-root",
                "trials_per_arm": 4,
            },
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v330-ab-port-prefix",
            "--regime",
            "russia-tspu-entropy-prefix-filter",
            "--target-os",
            "windows",
            "--trials",
            "4",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
