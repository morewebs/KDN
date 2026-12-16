"""Tests for Project KDN v2.96.0 — Trojan-GFW / Trojan-Go & WebSocket-Mux + CDN Fallback Active-Probe Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.trojan_cdn_auditor import (
    SUPPORTED_TROJAN_SCENARIOS,
    audit_trojan_profile,
    get_trojan_scenario_profile,
    repair_trojan_profile,
    verify_trojan_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v296_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 96, 0)


def test_v296_trojan_gfw_fallback_alpn_audit_and_repair() -> None:
    bad = get_trojan_scenario_profile("trojan-gfw-fallback-alpn-hardening")
    before = audit_trojan_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "TROJAN-TLS-DOWNGRADE-RISK" in ids
    assert "TROJAN-ALLOW-INSECURE-ENABLED" in ids
    assert "TROJAN-WEAK-PASSWORD" in ids
    assert "TROJAN-MISSING-UTLS-FINGERPRINT" in ids
    assert "TROJAN-FALLBACK-NOT-LOOPBACK" in ids
    assert "TROJAN-H2-ALPN-FALLBACK-MISSING" in ids
    assert "TROJAN-TLS-IN-TLS-UNMITIGATED" in ids

    repaired, cfg = repair_trojan_profile(bad, target_os="linux")
    after = audit_trojan_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["mux_protocol"] == "h2mux"
    assert cfg["mux_padding"] is True


def test_v296_trojan_go_ws_cdn_shadowsocks_audit_and_repair() -> None:
    bad = get_trojan_scenario_profile("trojan-go-ws-cdn-shadowsocks-stealth")
    before = audit_trojan_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "TROJAN-CDN-UNSUPPORTED-PORT" in ids
    assert "TROJAN-WS-DEFAULT-PATH" in ids
    assert "TROJAN-WS-HOST-SNI-MISMATCH" in ids
    assert "TROJAN-WS-EARLY-DATA-OVERFLOW" in ids
    assert "TROJAN-CDN-CLEARTEXT-HEADER" in ids
    assert "TROJAN-FALLBACK-NOT-LOOPBACK" in ids

    repaired, cfg = repair_trojan_profile(bad, target_os="windows")
    after = audit_trojan_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["port"] == 443
    assert cfg["ws_max_early_data"] == 2048
    assert cfg["shadowsocks_aead_enabled"] is True
    assert "windivert-live" in after["platform_remediation"]["commands"][0]


def test_v296_singbox_trojan_h2mux_padding_audit_and_repair() -> None:
    bad = get_trojan_scenario_profile("singbox-trojan-h2mux-padding-blackout")
    before = audit_trojan_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "TROJAN-DOUBLE-MUX-ANTIPATTERN" in ids
    assert "TROJAN-LEGACY-MUX-PROTOCOL" in ids
    assert "TROJAN-MUX-PADDING-DISABLED" in ids
    assert "TROJAN-MUX-EXCESSIVE-CONNECTIONS" in ids
    assert "TROJAN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_trojan_profile(bad, target_os="android-root")
    after = audit_trojan_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["transport"] == "tcp"
    assert cfg["mux_max_connections"] == 4
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v296_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_TROJAN_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_trojan_audit(scenario=scen, target_os=os_name)
        assert res["version"] == __version__
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "trojan_sha224_58byte_fallback_gate",
            "trojan_ws_cdn_path_and_early_data_gate",
            "trojan_h2mux_padding_record_gate",
        }


def test_v296_fastapi_route_and_supervised_section_45() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/trojan-cdn-audit",
        json={"scenario": "trojan-gfw-fallback-alpn-hardening", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-trojan-cdn-audit"' in html
    assert "runTrojanCdnAudit()" in html
    assert "/api/v2/eval/trojan-cdn-audit" in html


def test_v296_mcp_tool_116_and_cli_120() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_trojan_cdn_audit" in names
    assert len(names) >= 116

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_trojan_cdn_audit",
            {"scenario": "trojan-go-ws-cdn-shadowsocks-stealth", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["trojan-cdn-audit", "--scenario", "singbox-trojan-h2mux-padding-blackout", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
