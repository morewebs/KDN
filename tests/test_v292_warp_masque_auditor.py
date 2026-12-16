"""Tests for Project KDN v2.92.0 — Cloudflare WARP/MASQUE-Plus & WireGuard-in-WireGuard (AmneziaWG) Endpoint Hygiene & Nested-MTU Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.warp_masque_auditor import (
    SUPPORTED_WARP_MASQUE_SCENARIOS,
    audit_warp_masque_profile,
    get_warp_masque_scenario_profile,
    repair_warp_masque_profile,
    verify_warp_masque_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v292_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 92, 0)


def test_v292_masque_h3_to_h2_audit_and_repair() -> None:
    bad = get_warp_masque_scenario_profile("warp-masque-h3-to-h2-fragment")
    before = audit_warp_masque_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "MASQUE-NO-ENROLLED-DEVICE" in ids
    assert "MASQUE-WRONG-SNI" in ids
    assert "MASQUE-INVALID-EDGE-IP" in ids
    assert "MASQUE-NO-H2-FALLBACK" in ids

    repaired, cfg = repair_warp_masque_profile(bad, target_os="linux")
    after = audit_warp_masque_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["sni"] == "consumer-masque.cloudflareclient.com"
    assert cfg["inner_mtu"] == 1280
    assert cfg["http2_fallback"] is True


def test_v292_wow_amneziawg_nested_mtu_audit_and_repair() -> None:
    bad = get_warp_masque_scenario_profile("wow-amneziawg-nested-mtu-clamp")
    before = audit_warp_masque_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "WARP-NESTED-MTU-EXCEEDED" in ids
    assert "WARP-INVALID-RESERVED" in ids
    assert "AWG-COLLIDING-HEADERS" in ids
    assert "WARP-NO-MSS-CLAMP" in ids

    repaired, cfg = repair_warp_masque_profile(bad, target_os="windows")
    after = audit_warp_masque_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["inner_mtu"] == 1280
    assert "netsh interface ipv4 set subinterface" in after["platform_remediation"]["commands"][0]


def test_v292_android_root_killswitch_audit_and_repair() -> None:
    bad = get_warp_masque_scenario_profile("android-root-warp-masque-killswitch")
    before = audit_warp_masque_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "ANDROID-NO-SYSTEM-KILLSWITCH" in ids
    assert "ANDROID-NO-SU-IPTABLES-GUARD" in ids

    repaired, _ = repair_warp_masque_profile(bad, target_os="android-root")
    after = audit_warp_masque_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v292_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_WARP_MASQUE_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_warp_masque_audit(scenario=scen, target_os=os_name)
        assert res["version"] == "2.92.0"
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "masque_h3_blackhole_to_h2_connect_ip_gate",
            "nested_wow_mtu_enforcement_gate",
            "awg_disjoint_header_and_reserved_gate",
        }


def test_v292_fastapi_route_and_supervised_section_41() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/warp-masque-audit",
        json={"scenario": "warp-masque-h3-to-h2-fragment", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-warp-masque-audit"' in html
    assert "runWarpMasqueAudit()" in html
    assert "/api/v2/eval/warp-masque-audit" in html


def test_v292_mcp_tool_112_and_cli_116() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_warp_masque_audit" in names
    assert len(names) >= 112

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_warp_masque_audit",
            {"scenario": "wow-amneziawg-nested-mtu-clamp", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["warp-masque-audit", "--scenario", "android-root-warp-masque-killswitch", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
