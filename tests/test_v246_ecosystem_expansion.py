"""
Tests for Project KDN v2.46.0 — Hyper-Scale Community Ecosystem Expansion:
1. Multi-Tunnel Port-53 QNAME Router + RFC 7766 Pipelined TCP/53->UDP/53 Bridge
   + DNS-Native 8-Byte ARQ + SlipNet URI (`kdn/carriers/dns_multiplex_router.py`)
2. Handshake-Verified WARP/MASQUE Endpoint Scanner + Zero-VPS Cloudflare Worker/Pages
   + WARP-in-WARP + L7 Domain Fronting (`kdn/carriers/warp_worker.py`)
3. NATProxy P2P WebRTC/UPnP Sharing + Telegram MTProto-over-WS Bridge + Linux `ip netns`
   / Windows Wintun / Rooted Android (`su`) Kill-Switch (`kdn/carriers/p2p_nat_and_tg_bridge.py`)
4. Modular MCP (65 tools), CLI (69 commands), Agent SDK & FastAPI Telemetry v3 wiring.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.carriers.dns_multiplex_router import run_live_dns_router_test, synthesize_slipnet_bundle
from kdn.carriers.p2p_nat_and_tg_bridge import (
    P2PShareDescriptor,
    build_isolation_and_killswitch_plan,
    run_live_p2p_and_tg_bridge_test,
)
from kdn.carriers.warp_worker import run_live_warp_worker_test, synthesize_warp_worker_bundle
from kdn.cli import cli
from kdn.gui import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA


def test_v246_version_roadmap_and_tool_counts() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 46, 0)
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert len(tool_names) >= 65
    assert "kdn_dns_multiplex_router" in tool_names
    assert "kdn_warp_worker" in tool_names
    assert "kdn_p2p_tg_bridge" in tool_names
    assert Path("docs/ECOSYSTEM_ROADMAP.md").exists()


@pytest.mark.asyncio
async def test_live_dns_multiplex_router_udp_and_rfc7766_tcp53() -> None:
    res = await run_live_dns_router_test(target_os="linux")
    assert res["ok"] is True
    assert res["udp_dispatch_ok"] is True
    assert res["rfc7766_tcp53_pipelined_ok"] is True
    assert res["router_stats"]["tcp_pipelined_batches"] >= 1
    assert res["arq_recovery"]["integrity_ok"] is True
    assert res["arq_recovery"]["retransmits"] >= 1
    assert res["slipnet_uri"].startswith("slipnet://")


@pytest.mark.asyncio
async def test_live_warp_worker_handshake_scanner_and_bundle() -> None:
    res = await run_live_warp_worker_test(target_os="windows")
    assert res["ok"] is True
    assert res["winner"]["handshake_ok"] is True
    assert res["ranked_endpoints"][-1]["handshake_ok"] is False
    assert res["vless_uri"].startswith("vless://")
    assert res["warp_in_warp"] is True
    assert res["serverless_fragment"] is True

    cf_front = synthesize_warp_worker_bundle(cdn_provider="cloudfront", target_os="android-root")
    assert cf_front["ok"] is True
    assert cf_front["cdn_provider"] == "cloudfront"
    assert "cloudfront.net" in json.dumps(cf_front["xray_config"])


@pytest.mark.asyncio
async def test_live_p2p_nat_relay_and_telegram_ws_bridge() -> None:
    res = await run_live_p2p_and_tg_bridge_test(target_os="android-root")
    assert res["ok"] is True
    assert res["p2p_relay_ok"] is True
    assert res["tg_bridge_ok"] is True
    assert res["tg_selected_route"] == "cf-worker-ws"
    assert res["p2p_share_code"].startswith("kdn-p2p://")
    assert res["p2p_vless_uri"].startswith("vless://")
    assert res["tg_proxy_link"].startswith("tg://proxy?")

    decoded = P2PShareDescriptor.decode_share_code(res["p2p_share_code"])
    assert decoded.nat_method == "webrtc-holepunch"

    plan = build_isolation_and_killswitch_plan(target_os="windows", namespace="kdn_test")
    assert plan["linux_netns"]["namespace"] == "kdn_test"
    assert plan["windows_wintun_killswitch"]["singbox_tun_inbound"]["auto_route"] is True
    assert any("su -c" in cmd for cmd in plan["android_root_killswitch"]["setup_commands"])


@pytest.mark.asyncio
async def test_mcp_and_agent_sdk_v246_dispatch() -> None:
    srv = KDNMCPServer()
    r1 = await srv.dispatch_tool("kdn_dns_multiplex_router", {"mode": "synth", "target_os": "windows"})
    assert r1["ok"] is True and r1["slipnet_uri"].startswith("slipnet://")

    r2 = await srv.dispatch_tool("kdn_warp_worker", {"mode": "synth", "cdn_provider": "cloudflare"})
    assert r2["ok"] is True and "KDN_UUID" in r2["worker_js"]

    agent = AutonomousBlackoutAgent()
    r3 = await agent.run_p2p_tg_bridge(mode="plan", target_os="linux", namespace="agent_ns")
    assert r3["ok"] is True and r3["isolation_plan"]["linux_netns"]["namespace"] == "agent_ns"


def test_cli_v246_commands() -> None:
    runner = CliRunner()
    for args in (
        ["dns-router", "--mode", "synth", "--target-os", "linux"],
        ["warp-worker", "--mode", "synth", "--cdn-provider", "cloudfront"],
        ["p2p-bridge", "--mode", "plan", "--target-os", "windows"],
    ):
        res = runner.invoke(cli, args)
        assert res.exit_code == 0, res.output
        data = json.loads(res.output)
        assert data["ok"] is True


def test_fastapi_v246_ecosystem_routes() -> None:
    client = TestClient(app)
    for path, payload in (
        ("/api/v2/ecosystem/dns-router", {"mode": "synth"}),
        ("/api/v2/ecosystem/warp-worker", {"mode": "synth"}),
        ("/api/v2/ecosystem/p2p-bridge", {"mode": "plan"}),
    ):
        resp = client.post(path, json=payload)
        assert resp.status_code == 200
        assert resp.json()["ok"] is True
