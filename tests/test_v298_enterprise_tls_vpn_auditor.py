"""Tests for Project KDN v2.98.0 — SoftEther / SSTP / OpenConnect (ocserv) Enterprise-TLS VPN Camouflage & Active-Probe Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.enterprise_tls_vpn_auditor import (
    SUPPORTED_ENTERPRISE_TLS_VPN_SCENARIOS,
    audit_enterprise_tls_vpn_profile,
    get_enterprise_tls_vpn_scenario_profile,
    repair_enterprise_tls_vpn_profile,
    verify_enterprise_tls_vpn_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v298_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 98, 0)


def test_v298_ocserv_camouflage_dtls_tcp_fallback_audit_and_repair() -> None:
    bad = get_enterprise_tls_vpn_scenario_profile("ocserv-camouflage-dtls-tcp-fallback")
    before = audit_enterprise_tls_vpn_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "OCSERV-CAMOUFLAGE-DISABLED" in ids
    assert "OCSERV-SWITCH-TO-TCP-TIMEOUT-MISSING" in ids
    assert "OCSERV-DTLS-LEGACY-ENABLED" in ids
    assert "OCSERV-NONSTANDARD-PORT-OR-SELF-SIGNED-CERT" in ids
    assert "OCSERV-CERT-HANDLER-EXPOSED" in ids
    assert "ENTVPN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_enterprise_tls_vpn_profile(bad, target_os="linux")
    after = audit_enterprise_tls_vpn_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["camouflage"] is True
    assert cfg["switch-to-tcp-timeout"] == 25
    assert cfg["dtls-legacy"] is False


def test_v298_softether_https_443_active_probe_hardening() -> None:
    bad = get_enterprise_tls_vpn_scenario_profile("softether-https-443-active-probe-hardening")
    before = audit_enterprise_tls_vpn_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "SOFTETHER-DEFAULT-PORTS-EXPOSED" in ids
    assert "SOFTETHER-NAT-TRAVERSAL-AND-DDNS-LEAK" in ids
    assert "SOFTETHER-DEFAULT-HUB-AND-SELF-SIGNED-CERT" in ids
    assert "SOFTETHER-SSL-ENCRYPTION-DISABLED-OR-WEAK-TLS" in ids
    assert "SOFTETHER-MISSING-DECOY-REVERSE-PROXY" in ids
    assert "SOFTETHER-ICMP-DNS-FALLBACK-UNSAFE" in ids
    assert "ENTVPN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_enterprise_tls_vpn_profile(bad, target_os="windows")
    after = audit_enterprise_tls_vpn_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["listener_ports"] == [443]
    assert cfg["DisableNatTraversal"] is True
    assert "windivert-live" in after["platform_remediation"]["commands"][0]


def test_v298_sstp_port443_tls13_meltdown_hardening() -> None:
    bad = get_enterprise_tls_vpn_scenario_profile("sstp-port443-tls13-meltdown-hardening")
    before = audit_enterprise_tls_vpn_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "SSTP-LEGACY-TLS-OR-WEAK-CIPHER" in ids
    assert "SSTP-DUPLEX-POST-DIRECT-EXPOSURE" in ids
    assert "SSTP-CERT-REVOCATION-AND-SELF-SIGNED" in ids
    assert "SSTP-TCP-MELTDOWN-UNMITIGATED" in ids
    assert "SSTP-AZURE-DEPRECATION-DEPENDENCY" in ids
    assert "ENTVPN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_enterprise_tls_vpn_profile(bad, target_os="android-root")
    after = audit_enterprise_tls_vpn_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["tls_min_version"] == "1.3"
    assert cfg["mss_clamp"] == 1360
    assert cfg["azure_vpn_gateway_sstp"] is False
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v298_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_ENTERPRISE_TLS_VPN_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_enterprise_tls_vpn_audit(scenario=scen, target_os=os_name)
        assert res["version"] == __version__
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "ocserv_camouflage_secret_and_tcp_fallback_gate",
            "softether_443_decoy_and_ddns_isolation_gate",
            "sstp_duplex_post_decoy_and_mss_gate",
        }


def test_v298_fastapi_route_and_supervised_section_47() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/enterprise-tls-vpn-audit",
        json={"scenario": "ocserv-camouflage-dtls-tcp-fallback", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-enterprise-tls-vpn-audit"' in html
    assert "runEnterpriseTlsVpnAudit()" in html
    assert "/api/v2/eval/enterprise-tls-vpn-audit" in html


def test_v298_mcp_tool_118_and_cli_122() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_enterprise_tls_vpn_audit" in names
    assert len(names) >= 118

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_enterprise_tls_vpn_audit",
            {"scenario": "sstp-port443-tls13-meltdown-hardening", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["enterprise-tls-vpn-audit", "--scenario", "softether-https-443-active-probe-hardening", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
