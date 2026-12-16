"""Tests for Project KDN v2.95.0 — WireGuard-over-TCP (wstunnel / udp2raw / phantun) & TCP-Only Blackout UDP-Encapsulation Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.wg_over_tcp_auditor import (
    SUPPORTED_WG_TCP_SCENARIOS,
    audit_wg_tcp_profile,
    get_wg_tcp_scenario_profile,
    repair_wg_tcp_profile,
    verify_wg_tcp_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v295_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 95, 0)


def test_v295_wstunnel_h2_sni_routing_loop_audit_and_repair() -> None:
    bad = get_wg_tcp_scenario_profile("wstunnel-h2-sni-routing-loop")
    before = audit_wg_tcp_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "WSTUNNEL-PLAINTEXT-TRANSPORT" in ids
    assert "WSTUNNEL-SELF-SIGNED-CERT" in ids
    assert "WSTUNNEL-WEAK-PATH-PREFIX" in ids
    assert "WSTUNNEL-UNRESTRICTED-FORWARD" in ids
    assert "WSTUNNEL-SNI-REVERSE-PROXY-CONFLICT" in ids
    assert "WSTUNNEL-ROUTING-LOOP-RISK" in ids
    assert "WSTUNNEL-WG-MTU-TOO-HIGH" in ids

    repaired, cfg = repair_wg_tcp_profile(bad, target_os="linux")
    after = audit_wg_tcp_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["wstunnel_transport"] == "https"
    assert cfg["wg_mtu"] == 1280


def test_v295_udp2raw_faketcp_rst_crypto_audit_and_repair() -> None:
    bad = get_wg_tcp_scenario_profile("udp2raw-faketcp-rst-crypto-hardening")
    before = audit_wg_tcp_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "UDP2RAW-KERNEL-RST-LEAK" in ids
    assert "UDP2RAW-WEAK-CIPHER" in ids
    assert "UDP2RAW-WEAK-AUTH-MODE" in ids
    assert "UDP2RAW-DEFAULT-OR-SHORT-KEY" in ids
    assert "UDP2RAW-ANTI-REPLAY-DISABLED" in ids
    assert "UDP2RAW-STATIC-SEQ-MODE" in ids
    assert "UDP2RAW-FIX-GRO-MISSING" in ids
    assert "UDP2RAW-WG-MTU-TOO-HIGH" in ids

    repaired, cfg = repair_wg_tcp_profile(bad, target_os="windows")
    after = audit_wg_tcp_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["udp2raw_cipher_mode"] == "aes128cbc"
    assert cfg["udp2raw_auth_mode"] == "hmac_sha1"
    assert cfg["udp2raw_seq_mode"] == 3
    assert "windivert-live" in after["platform_remediation"]["commands"][2]


def test_v295_phantun_faketcp_nat_mtu_audit_and_repair() -> None:
    bad = get_wg_tcp_scenario_profile("phantun-faketcp-nat-mtu-blackout")
    before = audit_wg_tcp_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "PHANTUN-IP-FORWARD-DISABLED" in ids
    assert "PHANTUN-IPV6-FORWARD-DISABLED" in ids
    assert "PHANTUN-CLIENT-MASQUERADE-MISSING" in ids
    assert "PHANTUN-SERVER-DNAT-MISSING" in ids
    assert "PHANTUN-MTU-OVERFLOW" in ids
    assert "PHANTUN-MTU-ASYMMETRY" in ids

    repaired, cfg = repair_wg_tcp_profile(bad, target_os="android-root")
    after = audit_wg_tcp_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["wg_mtu"] == 1408
    assert cfg["faketcp_overhead_bytes"] == 12
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v295_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_WG_TCP_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_wg_tcp_audit(scenario=scen, target_os=os_name)
        assert res["version"] == __version__
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "wstunnel_upgrade_prefix_and_restrict_gate",
            "udp2raw_faketcp_rst_suppression_and_hmac_gate",
            "phantun_tun_mtu_and_nat_parity_gate",
        }


def test_v295_fastapi_route_and_supervised_section_44() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/wg-over-tcp-audit",
        json={"scenario": "wstunnel-h2-sni-routing-loop", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-wg-over-tcp-audit"' in html
    assert "runWgOverTcpAudit()" in html
    assert "/api/v2/eval/wg-over-tcp-audit" in html


def test_v295_mcp_tool_115_and_cli_119() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_wg_over_tcp_audit" in names
    assert len(names) >= 115

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_wg_over_tcp_audit",
            {"scenario": "udp2raw-faketcp-rst-crypto-hardening", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["wg-over-tcp-audit", "--scenario", "phantun-faketcp-nat-mtu-blackout", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
