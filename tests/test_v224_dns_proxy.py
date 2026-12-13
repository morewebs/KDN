"""
Project KDN v2.24.0 — Live Censorship-Resistant Local Stub DNS Proxy
(FakeIP 198.18.0.0/15 + fc00::/18, SOCKS5/HTTP Reverse-Resolution,
Anti-Poisoning Sinkhole Shield & RFC 9460 Type 65 ECH Cache) Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.apps import (
    DNS_PROXY_SCENARIOS,
    FakeIPPool,
    SplitHorizonRouter,
    run_dns_proxy_scenario,
    run_live_dns_proxy_verification,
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


def test_fakeip_pool_and_split_horizon_router() -> None:
    pool = FakeIPPool(inet4_range="198.18.0.0/15", inet6_range="fc00::/18", max_entries=32)
    ip4_a = pool.allocate_v4("blocked-news.org")
    ip4_a_repeat = pool.allocate_v4("BLOCKED-NEWS.ORG.")
    assert ip4_a == ip4_a_repeat
    assert ip4_a.startswith("198.18.")
    assert pool.is_fake_ip(ip4_a) is True
    assert pool.reverse_lookup(ip4_a) == "blocked-news.org"

    ip6_a = pool.allocate_v6("blocked-news.org")
    assert ip6_a.startswith("fc00:")
    assert pool.is_fake_ip(ip6_a) is True
    assert pool.reverse_lookup(f"[{ip6_a}]") == "blocked-news.org"
    assert pool.is_fake_ip("8.8.8.8") is False

    router = SplitHorizonRouter()
    assert router.classify("cdn.aparat.com") == "domestic_direct"
    assert router.classify("bank.shaparak.ir") == "domestic_direct"
    assert router.classify("localhost") == "local_bypass"
    assert router.classify("api.github.com") == "proxy_protected"


@pytest.mark.asyncio
async def test_live_udp_tcp_dns_proxy_fakeip_socks5_ech_and_sinkhole_shield() -> None:
    bus = FailoverEventBus()
    res = await run_live_dns_proxy_verification(
        domain="blocked-press.org",
        domestic_domain="cdn.aparat.com",
        public_name="cloudflare-ech.com",
        target_os="linux",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["fakeip_zero_isp_leak"] is True
    assert res["fakeip_v4"].startswith("198.18.")
    assert res["fakeip_v6"].startswith("fc00:")
    assert res["socks5_fakeip_reverse_resolved"] is True
    assert "tcp:blocked-press.org:443" in res["socks5_dialed_targets"]
    assert res["socks5_echo_ok"] is True
    assert res["ech_type65_cached_ok"] is True
    assert res["poisoned_isp_sinkhole_blocked"] is True
    assert res["rescued_domestic_ips"] == ["93.184.216.34"]
    assert res["snapshot"]["metrics"]["poisoning_blocked"] >= 1
    assert res["snapshot"]["ech_cache"]["hits"] >= 1
    assert res["events_published"] >= 1
    assert res["policy_state"]["state"]["active_constraints"]["fakeip_shield_active"] is True


def test_dns_proxy_scenarios_and_cross_platform_configs() -> None:
    for scen in DNS_PROXY_SCENARIOS:
        out = run_dns_proxy_scenario(scenario=scen, domain="blocked-news.org", target_os="android-root")
        assert out["passed"] is True
        assert out["reverse_resolved_domain"] == "blocked-news.org"
        cfg = out["platform_configs"]
        assert any("Add-DnsClientNrptRule" in c for c in cfg["windows"])
        assert any("nft add table inet kdn_dns_stub" in c for c in cfg["linux"])
        assert any("private_dns_mode off" in c for c in cfg["android_root"])
        assert cfg["xray_fakedns"]["fakedns"][0]["ipPool"] == "198.18.0.0/15"
        assert cfg["singbox_fakeip"]["dns"]["servers"][0]["type"] == "fakeip"


def test_policy_controller_dns_proxy_poisoning_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="windows"))
    r = ctrl.evaluate_signal(
        CensorshipSignal(
            "dns_proxy_poisoning_blocked",
            source="dns_proxy",
            details={
                "domain": "cdn.aparat.com",
                "sinkhole_ips": ["10.10.34.35"],
                "fakeip_enabled": True,
            },
        ),
        now_ts=1765610000.0,
    )
    assert r["changed"] is True
    assert ctrl.state.active_constraints["dns_poisoning"] is True
    assert ctrl.state.active_constraints["fakeip_shield_active"] is True
    assert "10.10.34.35" in ctrl.state.active_constraints["blocked_sinkhole_ips"]


@pytest.mark.asyncio
async def test_v224_mcp_sdk_telemetry_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 24, 0)
    assert len(TOOLS_SCHEMA) >= 44
    assert any(t["name"] == "kdn_dns_proxy" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_dns_proxy",
        {"mode": "combined", "scenario": "iran-isp-sinkhole-shield", "domain": "blocked-news.org"},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["live_verification"]["poisoned_isp_sinkhole_blocked"] is True

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_dns_proxy_verification(mode="scenario", scenario="fakeip-socks5-zero-leak")
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/dns-proxy",
        json={"mode": "live_test", "domain": "blocked-news.org"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runDnsProxyBtn" in html


def test_v224_cli_dns_proxy_live_and_scenario() -> None:
    runner = CliRunner()
    res_scen = runner.invoke(
        cli,
        ["--json", "dns-proxy", "--mode", "scenario", "--scenario", "ech-type65-cache-and-racer-failover", "--os", "android-root"],
    )
    assert res_scen.exit_code == 0, res_scen.output
    parsed_scen = json.loads(res_scen.output)
    assert parsed_scen["passed"] is True

    res_live = runner.invoke(cli, ["--json", "dns-proxy", "--mode", "live-test"])
    assert res_live.exit_code == 0, res_live.output
    parsed_live = json.loads(res_live.output)
    assert parsed_live["passed"] is True
    assert parsed_live["socks5_fakeip_reverse_resolved"] is True
