"""
Tests for Project KDN v2.3.0:
Live Multi-Resolver DNS Striping + Auto-Chinvat & Polymorphic AAAA Fallback
in `LiveFailoverRuntime`, CLI, MCP, Agent SDK, and Telemetry v3.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.dns_carrier import (
    DNSCarrierClient,
    DNSCarrierConfig,
    DNSResolverPool,
    ResolverNode,
)
from kdn.cli.main import cli
from kdn.crypto import KeyPair
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer
from kdn.router import FailoverEventBus, run_live_dns_striping_failover_test


def test_version_is_2_3_0() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 3, 0)


def test_dns_resolver_pool_chinvat_promotion() -> None:
    pool = DNSResolverPool(
        [
            ResolverNode(ip="178.22.122.100", port=53, ewma_rtt_ms=65.0),
            ResolverNode(ip="217.218.127.127", port=53, ewma_rtt_ms=80.0),
        ]
    )
    added = pool.activate_chinvat_relays([("185.51.200.99", 2053)])
    assert added == 1
    chosen = pool.next_resolver()
    assert chosen.ip == "185.51.200.99"
    assert chosen.port == 2053
    assert chosen.is_chinvat is True

    summary = pool.summary()
    chv_entries = [row for row in summary if row["is_chinvat"]]
    assert len(chv_entries) == 1
    assert chv_entries[0]["port"] == 2053


def test_dns_client_auto_txt_to_aaaa_polymorphic_fallback() -> None:
    kp = KeyPair.generate()
    events = []
    client = DNSCarrierClient(
        DNSCarrierConfig(
            tunnel_domain="t.kdn.local",
            resolvers=[("127.0.0.1", 5353)],
            chinvat_resolvers=[("127.0.0.1", 2053)],
            record_type="TXT",
            auto_aaaa_fallback=True,
            txt_fallback_threshold=2,
        ),
        kp.public_bytes,
    )
    client._on_dns_event = lambda ev_type, details: events.append((ev_type, details))

    assert client.active_record_type == "TXT"
    client._record_txt_failure_and_maybe_fallback()
    assert client.active_record_type == "TXT"
    client._record_txt_failure_and_maybe_fallback()
    assert client.active_record_type == "AAAA"
    assert client.aaaa_fallback_count == 1
    assert any(ev[0] == "DNS_RECORD_FALLBACK" for ev in events)

    chv = client.activate_chinvat_fallback(reason="test_isp_poisoning")
    assert chv["activated"] is True
    assert client.chinvat_active is True
    assert any(ev[0] == "CHINVAT_BRIDGE_ACTIVATED" for ev in events)


@pytest.mark.asyncio
async def test_live_dns_striping_and_chinvat_failover_loopback() -> None:
    bus = FailoverEventBus()
    res = await run_live_dns_striping_failover_test(payload_bytes=256, event_bus=bus)

    assert res["passed"] is True
    assert res["initial_carrier"] == "fakehttp"
    assert res["failover_carrier"] == "dns"
    assert res["tier1_fakehttp_ok"] is True
    assert res["tier2_dns_txt_striped_ok"] is True
    assert res["tier3_dns_aaaa_chinvat_ok"] is True
    assert res["striped_resolvers_used"] >= 2
    assert res["relay_queries"]["isp_resolver_a"] > 0
    assert res["relay_queries"]["isp_resolver_b"] > 0
    assert res["relay_queries"]["chinvat_stealth_relay"] > 0
    assert res["active_dns_record_type"] == "AAAA"
    assert res["chinvat_fallback"]["activated"] is True
    assert res["switch_count"] >= 1
    assert bus.published_count >= 3

    event_types = {ev.get("event_type") for ev in res["events"]}
    assert "FAILOVER_SWITCH" in event_types
    assert "DNS_RECORD_FALLBACK" in event_types
    assert "CHINVAT_BRIDGE_ACTIVATED" in event_types


@pytest.mark.asyncio
async def test_mcp_23rd_tool_live_dns_striping_failover() -> None:
    mcp = KDNMCPServer()
    list_resp = await mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tools = [t["name"] for t in list_resp["result"]["tools"]]
    assert len(tools) >= 23
    assert "kdn_live_dns_striping_failover" in tools

    out = await mcp.dispatch_tool("kdn_live_dns_striping_failover", {"payload_bytes": 192})
    assert out["passed"] is True
    assert out["tier2_dns_txt_striped_ok"] is True
    assert out["tier3_dns_aaaa_chinvat_ok"] is True
    assert out["active_dns_record_type"] == "AAAA"


@pytest.mark.asyncio
async def test_agent_sdk_verify_dns_striping_failover() -> None:
    agent = AutonomousBlackoutAgent()
    res = await agent.verify_dns_striping_failover(payload_bytes=192)
    assert res["passed"] is True
    assert res["striped_resolvers_used"] >= 2
    assert res["active_dns_record_type"] == "AAAA"


def test_cli_dns_failover_test_and_up_flags() -> None:
    runner = CliRunner()
    help_up = runner.invoke(cli, ["up", "--help"])
    assert help_up.exit_code == 0
    assert "--dns-resolver" in help_up.output
    assert "--chinvat-relay" in help_up.output
    assert "--dns-record-type" in help_up.output
    assert "--auto-aaaa-fallback" in help_up.output

    res = runner.invoke(cli, ["--json", "dns-failover-test", "--payload-bytes", "192"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["passed"] is True
    assert data["tier3_dns_aaaa_chinvat_ok"] is True
    assert data["active_dns_record_type"] == "AAAA"


def test_telemetry_v3_dns_failover_endpoint() -> None:
    with TestClient(app) as client:
        resp = client.post("/api/v2/runtime/dns-failover-test", json={"payload_bytes": 192})
        assert resp.status_code == 200
        data = resp.json()
        assert data["passed"] is True
        assert data["active_dns_record_type"] == "AAAA"
        assert data["chinvat_fallback"]["activated"] is True

        status = client.get("/api/v2/status").json()
        assert tuple(int(x) for x in status["version"].split(".")) >= (2, 3, 0)
        assert status["mcp_tool_count"] >= 23
        assert status["failover_events_count"] >= 3
