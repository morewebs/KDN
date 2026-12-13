"""
Project KDN v2.25.0 — Live Transparent Proxy / TUN-to-FakeIP Bridge
& Multi-Vector Leak Self-Audit Harness Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.apps import (
    LEAK_AUDIT_SCENARIOS,
    FakeIPPool,
    TUNBridgeConfig,
    TransparentFakeIPBridge,
    build_stun_binding_request,
    is_stun_packet,
    run_live_tun_leak_audit,
    run_tun_leak_audit_scenario,
    synthesize_tun_leak_remediation,
)
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_transparent_fakeip_bridge_and_stun_sniffing() -> None:
    pool = FakeIPPool(inet4_range="198.18.0.0/15", inet6_range="fc00::/18")
    fake_v4 = pool.allocate_v4("blocked-press.org")
    bridge = TransparentFakeIPBridge(fakeip_pool=pool, config=TUNBridgeConfig(target_os="android-root"))

    # FakeIP flow reverse-resolves to original hostname
    flow = bridge.evaluate_flow(protocol="tcp", dst_ip=fake_v4, dst_port=443, src_iface="kdn-tun0")
    assert flow["action"] == "BRIDGE_TO_TUNNEL"
    assert flow["resolution_source"] == "fakeip_pool"
    assert flow["resolved_host"] == "blocked-press.org"

    # Leak vectors blocked by kill-switch
    stun_pkt = build_stun_binding_request(b"abcdef123456")
    assert is_stun_packet(stun_pkt) is True
    assert bridge.evaluate_flow(protocol="udp", dst_ip="8.8.8.8", dst_port=53, bypass_stub=True)["action"] == "BLOCK_LEAK"
    assert bridge.evaluate_flow(protocol="tcp", dst_ip="8.8.8.8", dst_port=853)["action"] == "BLOCK_LEAK"
    assert bridge.evaluate_flow(protocol="udp", dst_ip="104.16.132.229", dst_port=443)["action"] == "BLOCK_LEAK"
    assert bridge.evaluate_flow(protocol="udp", dst_ip="74.125.250.129", dst_port=19302, payload=stun_pkt)["action"] == "BLOCK_LEAK"
    assert bridge.evaluate_flow(protocol="tcp", dst_ip="2606:4700:4700::1111", dst_port=443)["action"] == "BLOCK_LEAK"

    # Direct HTTP Host sniffing fallback
    http_req = b"GET / HTTP/1.1\r\nHost: cdn.aparat.com\r\n\r\n"
    sniffed = bridge.evaluate_flow(protocol="tcp", dst_ip="185.147.178.10", dst_port=80, payload=http_req)
    assert sniffed["resolution_source"] == "http_host_sniff"
    assert sniffed["resolved_host"] == "cdn.aparat.com"


@pytest.mark.asyncio
async def test_live_tun_leak_audit_hardened_and_exposed() -> None:
    bus = FailoverEventBus()
    hardened = await run_live_tun_leak_audit(
        domain="blocked-press.org",
        target_os="linux",
        simulate_exposed=False,
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert hardened["passed"] is True
    assert hardened["summary"]["immunity_score"] == 100.0
    assert hardened["summary"]["leaked_count"] == 0
    assert hardened["fakeip_v4"].startswith("198.18.")
    assert hardened["fakeip_v6"].startswith("fc00:")
    assert hardened["socks5_fakeip_reverse_resolved"] is True
    assert hardened["socks5_echo_ok"] is True
    assert hardened["events_published"] >= 1

    # Exposed simulation catches all leaks and triggers policy controller strict kill-switch
    exposed = await run_live_tun_leak_audit(
        domain="blocked-press.org",
        target_os="android-root",
        simulate_exposed=True,
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert exposed["passed"] is True
    assert exposed["summary"]["immunity_score"] < 50.0
    assert "dns_plaintext_udp53" in exposed["summary"]["leaked_vectors"]
    assert "android_private_dns_dot853" in exposed["summary"]["leaked_vectors"]
    assert "quic_udp443_bypass" in exposed["summary"]["leaked_vectors"]
    assert exposed["policy_state"]["state"]["active_constraints"]["strict_kill_switch"] is True
    assert exposed["policy_state"]["state"]["active_constraints"]["block_quic_udp443"] is True


def test_tun_leak_audit_scenarios_and_cross_platform_remediation() -> None:
    for scen in LEAK_AUDIT_SCENARIOS:
        out = run_tun_leak_audit_scenario(scenario=scen, domain="blocked-news.org")
        assert out["passed"] is True
        assert out["bridge_resolved_host"] == "blocked-news.org"
        rem = out["remediation"]
        assert any("Add-DnsClientNrptRule" in c for c in rem["windows"])
        assert any("teredo set state disabled" in c for c in rem["windows"])
        assert any("nft add table inet kdn_leak_guard" in c for c in rem["linux"])
        assert any("private_dns_mode off" in c for c in rem["android_root"])
        assert any("wlan1" in c for c in rem["android_root"])
        assert rem["singbox_tun_fakeip"]["inbounds"][0]["type"] == "tun"
        assert rem["xray_tproxy_fakedns"]["inbounds"][0]["protocol"] == "dokodemo-door"


def test_policy_controller_leak_audit_exposure_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="windows"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "leak_audit_exposure",
            source="tun_leak_audit",
            details={
                "leaked_vectors": [
                    "dns_plaintext_udp53",
                    "android_private_dns_dot853",
                    "quic_udp443_bypass",
                    "ipv6_dualstack_rdnss",
                    "webrtc_stun_ip_leak",
                ],
                "immunity_score": 10.0,
            },
        ),
        now_ts=1765620000.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["strict_kill_switch"] is True
    assert c["fakeip_shield_active"] is True
    assert c["block_quic_udp443"] is True
    assert c["block_dot_853"] is True
    assert c["block_ipv6_leaks"] is True
    assert c["block_webrtc_stun"] is True


@pytest.mark.asyncio
async def test_v225_mcp_sdk_telemetry_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 25, 0)
    assert len(TOOLS_SCHEMA) >= 45
    assert any(t["name"] == "kdn_tun_leak_audit" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_tun_leak_audit",
        {"mode": "combined", "scenario": "iran-android-tproxy-hardened", "domain": "blocked-press.org"},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["live_audit"]["summary"]["immunity_score"] == 100.0

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_tun_leak_audit(mode="scenario", scenario="windows-windivert-nrpt-strict")
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/leak-audit",
        json={"mode": "live_test", "domain": "blocked-press.org", "target_os": "linux"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True
    assert api_resp.json()["summary"]["immunity_score"] == 100.0

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runLeakAuditBtn" in html


def test_v225_cli_leak_audit_live_and_scenario() -> None:
    runner = CliRunner()
    res_scen = runner.invoke(
        cli,
        ["--json", "leak-audit", "--mode", "scenario", "--scenario", "linux-nftables-tun-strict-route", "--os", "linux"],
    )
    assert res_scen.exit_code == 0, res_scen.output
    parsed_scen = json.loads(res_scen.output)
    assert parsed_scen["passed"] is True
    assert parsed_scen["summary"]["immunity_score"] == 100.0

    res_live = runner.invoke(cli, ["--json", "leak-audit", "--mode", "live-test", "--simulate-exposed"])
    assert res_live.exit_code == 0, res_live.output
    parsed_live = json.loads(res_live.output)
    assert parsed_live["passed"] is True
    assert parsed_live["summary"]["leaked_count"] >= 5
