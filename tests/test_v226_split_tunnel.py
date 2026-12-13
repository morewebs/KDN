"""
Project KDN v2.26.0 — Live Per-App Split-Tunnel Rule Compiler
& Real-Time Flow Inspector Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.apps import FakeIPPool, build_stun_binding_request
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import (
    SPLIT_TUNNEL_SCENARIOS,
    SplitTunnelFlowInspector,
    build_default_policy,
    compile_split_tunnel_rules,
    run_live_split_tunnel_test,
    run_split_tunnel_compile_only,
)
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_split_tunnel_flow_inspector_priority_and_fakeip() -> None:
    pool = FakeIPPool(inet4_range="198.18.0.0/15", inet6_range="fc00::/18")
    fake_v4 = pool.allocate_v4("api.github.com")
    policy = build_default_policy("iran-nin-banking-direct")
    bus = FailoverEventBus()
    inspector = SplitTunnelFlowInspector(policy=policy, fakeip_pool=pool, event_bus=bus)

    # 1. KDN self-UID exclusion prevents TPROXY/TUN routing loops
    d_self = inspector.inspect_flow(protocol="tcp", dst_ip="1.1.1.1", dst_port=443, uid=policy.kdn_uid)
    assert d_self.action == "DIRECT_SELF"

    # 2. Iran banking app bypasses tunnel (DIRECT)
    d_bank = inspector.inspect_flow(
        protocol="tcp",
        dst_ip="185.143.234.5",
        dst_port=443,
        domain="shaparak.ir",
        package_name="com.sib.shaparak",
        uid=10301,
    )
    assert d_bank.action == "DIRECT"

    # 3. FakeIP international flow reverse-resolves and routes via TUNNEL
    d_fake = inspector.inspect_flow(
        protocol="tcp",
        dst_ip=fake_v4,
        dst_port=443,
        process_name="chrome.exe",
    )
    assert d_fake.action == "TUNNEL"
    assert d_fake.fakeip_resolved is True
    assert d_fake.resolved_host == "api.github.com"

    # 4. Iran DNS sinkhole + WebRTC STUN + QUIC UDP:443 blocked
    assert inspector.inspect_flow(protocol="tcp", dst_ip="10.10.34.34", dst_port=443).action == "BLOCK"
    assert inspector.inspect_flow(protocol="udp", dst_ip="104.16.132.229", dst_port=443).action == "BLOCK"
    stun_pkt = build_stun_binding_request(b"123456789012")
    assert inspector.inspect_flow(protocol="udp", dst_ip="74.125.250.129", dst_port=19302, payload=stun_pkt).action == "BLOCK"

    # Ring buffer & counters
    assert len(inspector.recent_flows(limit=10)) == 6
    assert inspector.summary()["action_counts"]["BLOCK"] == 3


def test_cross_platform_split_tunnel_compilation() -> None:
    for scen in SPLIT_TUNNEL_SCENARIOS:
        res = run_split_tunnel_compile_only(scenario=scen)
        assert res["passed"] is True
        comp = res["compiled_rules"]
        # Windows
        assert any("Add-DnsClientNrptRule" in c for c in comp["windows"])
        assert any("KDN-Block-QUIC-443" in c for c in comp["windows"])
        # Linux nftables cgroupv2 + meta skuid
        assert any("socket cgroupv2 level 2" in c for c in comp["linux"])
        assert any("meta skuid" in c for c in comp["linux"])
        # Rooted Android per-UID iptables + AndroidTProxyShell applist.conf
        assert any("-m owner --uid-owner" in c for c in comp["android_root"])
        assert "BYPASS_PACKAGES=" in comp["android_applist_conf"]
        assert "PROXY_PACKAGES=" in comp["android_applist_conf"]
        # sing-box & Xray-core sidecars
        assert comp["singbox_route"]["route"]["find_process"] is True
        assert comp["xray_routing"]["routing"]["domainStrategy"] == "IPIfNonMatch"


@pytest.mark.asyncio
async def test_live_split_tunnel_loopback_and_sse_bus() -> None:
    bus = FailoverEventBus()
    res = await run_live_split_tunnel_test(
        scenario="android-root-per-uid-tproxy",
        target_os="android-root",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["fakeip_v4"].startswith("198.18.")
    assert res["events_published"] == 8  # 1 policy compiled + 7 flows
    assert res["summary"]["action_counts"]["DIRECT_SELF"] == 1
    assert res["summary"]["action_counts"]["DIRECT"] == 2
    assert res["summary"]["action_counts"]["TUNNEL"] == 2
    assert res["summary"]["action_counts"]["BLOCK"] == 2
    assert res["policy_handoff"]["changed"] is True


def test_policy_controller_split_tunnel_update_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="linux"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "split_tunnel_policy_update",
            source="split_tunnel_compiler",
            details={
                "profile_name": "iran-nin-banking-direct",
                "direct_app_count": 2,
                "tunnel_app_count": 3,
                "block_app_count": 1,
                "block_quic_udp443": True,
            },
        ),
        now_ts=1765630000.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["split_tunnel_active"] is True
    assert c["split_tunnel_profile"] == "iran-nin-banking-direct"
    assert c["direct_app_count"] == 2
    assert c["tunnel_app_count"] == 3


@pytest.mark.asyncio
async def test_v226_mcp_sdk_telemetry_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 26, 0)
    assert len(TOOLS_SCHEMA) >= 46
    assert any(t["name"] == "kdn_split_tunnel" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_split_tunnel",
        {"mode": "live_test", "scenario": "iran-nin-banking-direct", "target_os": "linux"},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["fakeip_v4"].startswith("198.18.")

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_split_tunnel(mode="compile", scenario="windows-process-strict-tunnel")
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/split-tunnel",
        json={"mode": "live_test", "scenario": "linux-cgroupv2-split", "target_os": "linux"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    flows_resp = client.get("/api/v2/runtime/flows?limit=10")
    assert flows_resp.status_code == 200
    assert flows_resp.json()["count"] >= 7

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runSplitTunnelBtn" in html


def test_v226_cli_split_tunnel_live_and_compile() -> None:
    runner = CliRunner()
    res_comp = runner.invoke(
        cli,
        ["--json", "split-tunnel", "--mode", "compile", "--scenario", "windows-process-strict-tunnel", "--os", "windows"],
    )
    assert res_comp.exit_code == 0, res_comp.output
    parsed_comp = json.loads(res_comp.output)
    assert parsed_comp["passed"] is True
    assert "windows" in parsed_comp["compiled_rules"]

    res_live = runner.invoke(cli, ["--json", "split-tunnel", "--mode", "live-test"])
    assert res_live.exit_code == 0, res_live.output
    parsed_live = json.loads(res_live.output)
    assert parsed_live["passed"] is True
    assert parsed_live["summary"]["total_flows_inspected"] == 7
