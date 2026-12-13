"""Tests for Project KDN v2.13.0 — Live Chinvat Domestic Relay Orchestrator & Multi-Hop Chain Health Monitor."""

from __future__ import annotations

import asyncio
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers import (
    DEFAULT_STEALTH_PORT_POOL,
    IRAN_SINKHOLE_IPS,
    VALID_CHINVAT_SCENARIOS,
    ChinvatRelayConfig,
    ChinvatRelayOrchestrator,
    DomesticRelayNode,
    RelayProbeResult,
    build_chinvat_deployment_plan,
    build_dns_query_packet,
    build_synthetic_dns_a_response,
    parse_dns_response_ips,
    run_chinvat_scenario,
    run_live_chinvat_chain_test,
)
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import FailoverEventBus


def test_v213_version_and_exports() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (2, 13, 0)
    assert "10.10.34.34" in IRAN_SINKHOLE_IPS
    assert 2053 in DEFAULT_STEALTH_PORT_POOL
    assert len(VALID_CHINVAT_SCENARIOS) == 3
    assert len(TOOLS_SCHEMA) >= 33
    assert any(t["name"] == "kdn_chinvat_orchestrate" for t in TOOLS_SCHEMA)


def test_dns_probe_packet_and_sinkhole_parser() -> None:
    tid, q = build_dns_query_packet("probe.t.kdn.local", qtype=1)
    assert len(q) > 12
    resp = build_synthetic_dns_a_response(q, "10.10.34.34")
    parsed = parse_dns_response_ips(resp)
    assert parsed["valid"] is True
    assert parsed["txid"] == tid
    assert "10.10.34.34" in parsed["ips"]


def test_cross_platform_deployment_plans() -> None:
    relay = DomesticRelayNode(
        node_id="ir-tehran-01",
        host="185.143.232.10",
        dns_relay_port=2053,
        tcp_bridge_port=8080,
        datacenter_resolver="2.188.21.20",
    )
    for target in ("linux", "windows", "android"):
        plan = build_chinvat_deployment_plan(
            relay, exit_host="198.51.100.42", exit_port=8080, platform_target=target
        )
        assert plan["platform_target"] == target
        assert any("nf_conntrack_max=262144" in c for c in plan["domestic_vps_setup_commands"])
        assert any("2053" in c for c in plan["domestic_vps_setup_commands"])
        assert len(plan["stealth_port_hop_rules"]) >= 3
        assert len(plan["client_commands"]) >= 1
        if target == "windows":
            assert any("windivert-live" in c for c in plan["client_commands"])
        if target == "android":
            assert any("ip rule add pref 8900" in c for c in plan["client_commands"])


def test_chinvat_scenarios_port_hop_and_sinkhole_failover() -> None:
    s1 = run_chinvat_scenario("nin-domestic-port-block")
    assert s1["passed"] is True
    assert s1["snapshot"]["port_hops"] >= 1
    assert "RELAY_PORT_HOPPED" in s1["snapshot"]["event_types"]

    s2 = run_chinvat_scenario("dc-dns-sinkhole-failover")
    assert s2["passed"] is True
    assert s2["snapshot"]["sinkholes_detected"] == 1
    assert s2["snapshot"]["failover_switches"] == 1
    assert s2["snapshot"]["active_node_id"] == "ir-shiraz-pars-02"
    assert "RELAY_POISONED_DETECTED" in s2["snapshot"]["event_types"]

    s3 = run_chinvat_scenario("multi-hop-nin-escalation", platform_target="android")
    assert s3["passed"] is True
    assert s3["snapshot"]["failover_switches"] == 1


def test_live_chinvat_multi_hop_encrypted_chain_and_sinkhole_failover() -> None:
    bus = FailoverEventBus()
    res = asyncio.run(run_live_chinvat_chain_test(payload_bytes=512, event_bus=bus))
    assert res["passed"] is True
    assert res["phase1_primary_relay_ok"] is True
    assert res["phase2_sinkhole_failover_ok"] is True
    assert res["phase3_secondary_relay_ok"] is True
    assert res["secondary_udp_dns_relay_ok"] is True
    assert res["zero_trust_verified"] is True
    assert res["snapshot"]["active_node_id"] == "domestic-relay-secondary"
    assert res["snapshot"]["sinkholes_detected"] >= 1
    assert bus.published_count >= 3


def test_mcp_and_agent_sdk_chinvat_orchestrate() -> None:
    server = KDNMCPServer()
    res_plan = asyncio.run(
        server.dispatch_tool(
            "kdn_chinvat_orchestrate",
            {"action": "deploy_plan", "platform_target": "windows"},
        )
    )
    assert res_plan["platform_target"] == "windows"
    assert len(res_plan["domestic_vps_setup_commands"]) >= 5

    agent = AutonomousBlackoutAgent()
    res_live = asyncio.run(
        agent.orchestrate_chinvat(action="live_test", payload_bytes=256)
    )
    assert res_live["passed"] is True
    assert res_live["phase3_secondary_relay_ok"] is True


def test_cli_chinvat_relay_command() -> None:
    runner = CliRunner()
    res_scen = runner.invoke(
        cli, ["--json", "chinvat-relay", "--mode", "scenario", "--scenario", "nin-domestic-port-block"]
    )
    assert res_scen.exit_code == 0, res_scen.output
    assert '"RELAY_PORT_HOPPED"' in res_scen.output

    res_live = runner.invoke(
        cli, ["--json", "chinvat-relay", "--mode", "live", "--payload-bytes", "256"]
    )
    assert res_live.exit_code == 0, res_live.output
    assert '"passed": true' in res_live.output


def test_telemetry_v3_chinvat_relay_endpoint() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/runtime/chinvat-relay",
        json={"mode": "live_test", "payload_bytes": 256, "platform_target": "linux"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["phase2_sinkhole_failover_ok"] is True

    resp_scen = client.post(
        "/api/v2/runtime/chinvat-relay",
        json={"mode": "scenario", "scenario": "dc-dns-sinkhole-failover"},
    )
    assert resp_scen.status_code == 200
    assert resp_scen.json()["snapshot"]["sinkholes_detected"] == 1
