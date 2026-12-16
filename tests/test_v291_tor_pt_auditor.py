"""Tests for Project KDN v2.91.0 — Tor Pluggable Transport (WebTunnel, Snowflake AMP/Fronts, obfs4 IAT) & Active-Probe Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.tor_pt_auditor import (
    SUPPORTED_TOR_PT_SCENARIOS,
    audit_tor_pt_profile,
    get_tor_pt_scenario_profile,
    repair_tor_pt_profile,
    verify_tor_pt_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v291_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 91, 0)


def test_v291_webtunnel_audit_and_auto_repair() -> None:
    bad = get_tor_pt_scenario_profile("webtunnel-nginx-probe-resistance")
    before = audit_tor_pt_profile(bad, target_os="linux")
    assert not before["passed"]
    assert before["score"] < 40
    finding_ids = {f["id"] for f in before["findings"]}
    assert "WT-PUBLIC-BIND" in finding_ids
    assert "WT-WEAK-SECRET-PATH" in finding_ids
    assert "WT-MISSING-UPGRADE-GATE" in finding_ids
    assert "WT-NON-HTTPS-URL" in finding_ids

    repaired, bridge_line, snippet = repair_tor_pt_profile(bad, target_os="linux")
    after = audit_tor_pt_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert "Bridge webtunnel" in bridge_line
    assert "ver=0.0.2" in bridge_line
    assert 'if ($http_upgrade != "websocket") { return 404; }' in snippet


def test_v291_snowflake_ampcache_audit_and_auto_repair() -> None:
    bad = get_tor_pt_scenario_profile("snowflake-ampcache-front-hygiene")
    before = audit_tor_pt_profile(bad, target_os="windows")
    assert not before["passed"]
    finding_ids = {f["id"] for f in before["findings"]}
    assert "SF-BLOCKED-FRONTS" in finding_ids
    assert "SF-MISSING-AMPCACHE" in finding_ids
    assert "SF-MISSING-UTLS" in finding_ids
    assert "SF-NO-UDP-FALLBACK" in finding_ids

    repaired, bridge_line, _ = repair_tor_pt_profile(bad, target_os="windows")
    after = audit_tor_pt_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert "ampcache=https://cdn.ampproject.org/" in bridge_line
    assert "front=www.google.com" in bridge_line
    assert "utls-imitate=hellorandomizedalpn" in bridge_line


def test_v291_obfs4_iat_android_root_audit_and_repair() -> None:
    bad = get_tor_pt_scenario_profile("obfs4-iat-private-bridge-android")
    before = audit_tor_pt_profile(bad, target_os="android-root")
    assert not before["passed"]
    finding_ids = {f["id"] for f in before["findings"]}
    assert "OBFS4-BUILTIN-ENUMERATED" in finding_ids
    assert "OBFS4-INVALID-CERT" in finding_ids
    assert "OBFS4-IAT-DISABLED" in finding_ids
    assert "OBFS4-ANDROID-NO-SOCKS-CHAIN" in finding_ids

    repaired, bridge_line, snippet = repair_tor_pt_profile(bad, target_os="android-root")
    after = audit_tor_pt_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert "iat-mode=1" in bridge_line
    assert "PublishServerDescriptor 0" in snippet
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v291_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_TOR_PT_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_tor_pt_audit(scenario=scen, target_os=os_name)
        assert res["version"] == "2.91.0"
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "webtunnel_upgrade_decoy_gate",
            "snowflake_amp_to_webtunnel_fallback_gate",
            "obfs4_iat_split_timing_gate",
        }


def test_v291_fastapi_route_and_supervised_section_40() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/tor-pt-audit",
        json={
            "scenario": "webtunnel-nginx-probe-resistance",
            "target_os": "linux",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-tor-pt-audit"' in html
    assert "runTorPtAudit()" in html
    assert "/api/v2/eval/tor-pt-audit" in html


def test_v291_mcp_tool_111_and_cli_115() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_tor_pt_audit" in names
    assert len(names) >= 111

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_tor_pt_audit",
            {"scenario": "snowflake-ampcache-front-hygiene", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["tor-pt-audit", "--scenario", "obfs4-iat-private-bridge-android", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
