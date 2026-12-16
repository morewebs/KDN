"""Tests for Project KDN v2.97.0 — SSH-over-TLS / SSLH / Chisel & Reverse-Tunnel Blackout Pivot Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.ssh_sslh_chisel_auditor import (
    SUPPORTED_SSH_CHISEL_SCENARIOS,
    audit_ssh_chisel_profile,
    get_ssh_chisel_scenario_profile,
    repair_ssh_chisel_profile,
    verify_ssh_chisel_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v297_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 97, 0)


def test_v297_sslh_port443_demux_audit_and_repair() -> None:
    bad = get_ssh_chisel_scenario_profile("sslh-port443-alpn-demux-hardening")
    before = audit_ssh_chisel_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "SSLH-PLAINTEXT-SSH-BANNER-ON-443" in ids
    assert "SSLH-ON-TIMEOUT-EXPOSES-SSH" in ids
    assert "SSLH-ANYPROT-NOT-LAST" in ids
    assert "SSLH-BACKEND-NOT-LOOPBACK" in ids
    assert "SSLH-PRIVILEGE-DROP-MISSING" in ids
    assert "SSLH-CONNECTION-LIMIT-MISSING" in ids
    assert "SSHTUN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_ssh_chisel_profile(bad, target_os="linux")
    after = audit_ssh_chisel_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["on_timeout"] == "tls"
    assert cfg["run_user"] == "sslh"


def test_v297_ssh_over_tls_haproxy_stunnel_audit_and_repair() -> None:
    bad = get_ssh_chisel_scenario_profile("ssh-over-tls-haproxy-stunnel-stealth")
    before = audit_ssh_chisel_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "SSHTLS-TLS-DOWNGRADE-RISK" in ids
    assert "SSHTLS-NONSTANDARD-ALPN-FINGERPRINT" in ids
    assert "SSHTLS-MISSING-DECOY-FALLBACK" in ids
    assert "SSHTLS-WEAK-OR-MISSING-KEEPALIVE" in ids
    assert "SSHTLS-PASSWORD-AUTH-ENABLED" in ids
    assert "SSHTLS-SSH-BANNER-VERSION-LEAK" in ids

    repaired, cfg = repair_ssh_chisel_profile(bad, target_os="windows")
    after = audit_ssh_chisel_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["tls_min_version"] == "1.3"
    assert cfg["alpn"] == ["h2", "http/1.1"]
    assert "windivert-live" in after["platform_remediation"]["commands"][0]


def test_v297_chisel_ws_tls_reverse_pivot_audit_and_repair() -> None:
    bad = get_ssh_chisel_scenario_profile("chisel-ws-tls-reverse-pivot-stealth")
    before = audit_ssh_chisel_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "CHISEL-NO-TLS-PLAINTEXT-HTTP" in ids
    assert "CHISEL-TLS-SKIP-VERIFY-ENABLED" in ids
    assert "CHISEL-MISSING-SERVER-FINGERPRINT" in ids
    assert "CHISEL-MISSING-AUTH" in ids
    assert "CHISEL-REVERSE-WILDCARD-BIND" in ids
    assert "CHISEL-DEFAULT-USER-AGENT" in ids
    assert "CHISEL-KEEPALIVE-DISABLED" in ids
    assert "SSHTUN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_ssh_chisel_profile(bad, target_os="android-root")
    after = audit_ssh_chisel_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["tls_enabled"] is True
    assert cfg["reverse_bind_addr"] == "127.0.0.1:1080"
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v297_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_SSH_CHISEL_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_ssh_chisel_audit(scenario=scen, target_os=os_name)
        assert res["version"] == __version__
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "sslh_alpn_timeout_decoy_gate",
            "ssh_over_tls_banner_and_keepalive_gate",
            "chisel_ws_auth_fingerprint_gate",
        }


def test_v297_fastapi_route_and_supervised_section_46() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/ssh-sslh-chisel-audit",
        json={"scenario": "sslh-port443-alpn-demux-hardening", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-ssh-sslh-chisel-audit"' in html
    assert "runSshSslhChiselAudit()" in html
    assert "/api/v2/eval/ssh-sslh-chisel-audit" in html


def test_v297_mcp_tool_117_and_cli_121() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_ssh_sslh_chisel_audit" in names
    assert len(names) >= 117

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_ssh_sslh_chisel_audit",
            {"scenario": "chisel-ws-tls-reverse-pivot-stealth", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["ssh-sslh-chisel-audit", "--scenario", "ssh-over-tls-haproxy-stunnel-stealth", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
