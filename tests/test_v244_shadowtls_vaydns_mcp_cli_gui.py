"""
Tests for Project KDN v2.44.0 — MCP, Local AI SDK, CLI & Telemetry v3 GUI
integration for KDN-ShadowTLS v3 and KDN-VayDNS v2 / NoizDNS + Soar carriers
and autonomous failover orchestrators.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import (
    AutonomousBlackoutAgent,
    export_ollama_tool_schemas,
    export_openai_tool_schemas,
)
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


def test_v244_version_and_mcp_tool_registration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 44, 0)
    assert len(TOOLS_SCHEMA) >= 62
    names = {t["name"] for t in TOOLS_SCHEMA}
    for expected in (
        "kdn_shadowtls_v3",
        "kdn_live_shadowtls_failover",
        "kdn_vaydns_noiz",
        "kdn_live_vaydns_failover",
    ):
        assert expected in names

    # OpenAI & Ollama Local AI SDK tool exports stay in 1:1 parity
    assert len(export_openai_tool_schemas()) == len(TOOLS_SCHEMA)
    assert len(export_ollama_tool_schemas()) == len(TOOLS_SCHEMA)


@pytest.mark.asyncio
async def test_mcp_kdn_shadowtls_v3_test_and_synth() -> None:
    server = KDNMCPServer()
    live = await server.dispatch_tool(
        "kdn_shadowtls_v3",
        {"mode": "test", "preset": "strict-icloud-tls13", "target_os": "linux"},
    )
    assert live["ok"] is True
    assert live["active_probe_immune"] is True
    assert live["bad_record_mac_enforced"] is True

    synth = await server.dispatch_tool(
        "kdn_shadowtls_v3",
        {
            "mode": "synth",
            "preset": "iran-nin-microsoft-edge",
            "target_os": "android-root",
        },
    )
    assert synth["platform"] == "android"
    assert synth["platform_plan"]["requires_root_su"] is True
    assert "sing_box_client" in synth
    assert "sing_box_server" in synth


@pytest.mark.asyncio
async def test_mcp_kdn_live_shadowtls_failover_all_modes() -> None:
    server = KDNMCPServer()
    live = await server.dispatch_tool(
        "kdn_live_shadowtls_failover",
        {"mode": "live_test", "primary_carrier": "fakehttp", "target_os": "windows"},
    )
    assert live["ok"] is True
    assert live["active_carrier"] == "shadowtls-v3"
    assert live["platform"] == "windows"

    drill = await server.dispatch_tool(
        "kdn_live_shadowtls_failover",
        {"mode": "failover_drill"},
    )
    assert drill["scenario"] == "active-probe-tls-downgrade-escalation"
    assert drill["final_carrier"] == "hysteria2"
    assert "shadowtls-v3" in drill["circuits"]

    bandit = await server.dispatch_tool(
        "kdn_live_shadowtls_failover",
        {"mode": "bandit_drill", "target_os": "linux"},
    )
    assert bandit["scenario"] == "active-probe-tls-downgrade-drift"
    assert bandit["passed"] is True
    assert bandit["final_carrier"] == "shadowtls-v3"


@pytest.mark.asyncio
async def test_mcp_kdn_vaydns_noiz_test_and_synth() -> None:
    server = KDNMCPServer()
    live = await server.dispatch_tool(
        "kdn_vaydns_noiz",
        {"mode": "test", "preset": "iran-nin-survival", "target_os": "linux"},
    )
    assert live["ok"] is True
    assert live["all_9_rr_types_verified"] is True
    assert live["stage3_tcp53_fallback_ok"] is True

    synth = await server.dispatch_tool(
        "kdn_vaydns_noiz",
        {
            "mode": "synth",
            "preset": "noiz-max-stealth",
            "tunnel_domain": "t.kdn.local",
            "target_os": "android-root",
        },
    )
    assert synth["platform"] == "android"
    assert synth["requires_root_su"] is True
    assert any("su -c" in c for c in synth["apply_commands"])


@pytest.mark.asyncio
async def test_mcp_kdn_live_vaydns_failover_all_modes() -> None:
    server = KDNMCPServer()
    live = await server.dispatch_tool(
        "kdn_live_vaydns_failover",
        {
            "mode": "live_test",
            "primary_carrier": "fakehttp",
            "inject_udp53_blackout": True,
            "target_os": "android-root",
        },
    )
    assert live["ok"] is True
    assert live["active_carrier"] == "vaydns-noiz"
    assert live["stage3_vaydns_noiz"]["final_transport"] == "tcp"
    assert live["platform_plan"]["requires_root_su"] is True

    drill = await server.dispatch_tool(
        "kdn_live_vaydns_failover",
        {"mode": "failover_drill"},
    )
    assert drill["scenario"] == "dns-only-rr-block-and-udp53-blackout"
    assert drill["final_carrier"] == "vaydns-noiz"

    bandit = await server.dispatch_tool(
        "kdn_live_vaydns_failover",
        {"mode": "bandit_drill", "target_os": "windows"},
    )
    assert bandit["scenario"] == "dns-only-rr-block-udp53-drift"
    assert bandit["passed"] is True
    assert bandit["final_carrier"] == "vaydns-noiz"


@pytest.mark.asyncio
async def test_agent_sdk_shadowtls_and_vaydns_methods() -> None:
    agent = AutonomousBlackoutAgent()
    stls_synth = await agent.run_shadowtls_v3(mode="synth", target_os="windows")
    assert stls_synth["platform"] == "windows"

    stls_drill = await agent.run_live_shadowtls_failover(mode="failover_drill")
    assert stls_drill["final_carrier"] == "hysteria2"
    assert "shadowtls-v3" in stls_drill["circuits"]

    vdns_synth = await agent.run_vaydns_noiz(mode="synth", target_os="linux")
    assert vdns_synth["platform"] == "linux"

    vdns_drill = await agent.run_live_vaydns_failover(mode="failover_drill")
    assert vdns_drill["final_carrier"] == "vaydns-noiz"


def test_cli_shadowtls_and_vaydns_commands() -> None:
    runner = CliRunner()

    r1 = runner.invoke(
        cli,
        ["--json", "shadowtls-v3", "--mode", "synth", "--target-os", "android-root"],
    )
    assert r1.exit_code == 0, r1.output
    d1 = json.loads(r1.output)
    assert d1["platform"] == "android"
    assert d1["platform_plan"]["requires_root_su"] is True

    r2 = runner.invoke(
        cli,
        ["--json", "shadowtls-failover-test", "--mode", "failover_drill"],
    )
    assert r2.exit_code == 0, r2.output
    d2 = json.loads(r2.output)
    assert d2["final_carrier"] == "hysteria2"
    assert "shadowtls-v3" in d2["circuits"]

    r3 = runner.invoke(
        cli,
        ["--json", "vaydns-noiz", "--mode", "synth", "--target-os", "windows"],
    )
    assert r3.exit_code == 0, r3.output
    d3 = json.loads(r3.output)
    assert d3["platform"] == "windows"
    assert d3["apply_commands"]

    r4 = runner.invoke(
        cli,
        ["--json", "vaydns-failover-test", "--mode", "failover_drill"],
    )
    assert r4.exit_code == 0, r4.output
    d4 = json.loads(r4.output)
    assert d4["final_carrier"] == "vaydns-noiz"


def test_gui_telemetry_v3_shadowtls_and_vaydns_endpoints() -> None:
    client = TestClient(app)

    # ShadowTLS v3 carrier test + history
    r_stls = client.post(
        "/api/v2/shadowtls-v3/test",
        json={"mode": "synth", "preset": "strict-icloud-tls13", "target_os": "linux"},
    )
    assert r_stls.status_code == 200
    assert r_stls.json()["platform"] == "linux"

    r_stls_hist = client.get("/api/v2/shadowtls-v3/history")
    assert r_stls_hist.status_code == 200
    assert r_stls_hist.json()["count"] >= 1

    # ShadowTLS v3 autonomous failover endpoint (live SSE bus wired)
    r_stls_fo = client.post(
        "/api/v2/runtime/shadowtls-failover-test",
        json={"mode": "live_test", "primary_carrier": "fakehttp", "target_os": "linux"},
    )
    assert r_stls_fo.status_code == 200
    stls_fo_body = r_stls_fo.json()
    assert stls_fo_body["ok"] is True
    assert stls_fo_body["active_carrier"] == "shadowtls-v3"
    assert "SHADOWTLS_FAILOVER_ACTIVATED" in stls_fo_body["events_published"]

    # VayDNS v2 / NoizDNS carrier test + history
    r_vdns = client.post(
        "/api/v2/vaydns-noiz/test",
        json={"mode": "synth", "preset": "iran-nin-survival", "target_os": "android-root"},
    )
    assert r_vdns.status_code == 200
    assert r_vdns.json()["requires_root_su"] is True

    r_vdns_hist = client.get("/api/v2/vaydns-noiz/history")
    assert r_vdns_hist.status_code == 200
    assert r_vdns_hist.json()["count"] >= 1

    # VayDNS v2 / NoizDNS autonomous failover endpoint (live SSE bus wired)
    r_vdns_fo = client.post(
        "/api/v2/runtime/vaydns-failover-test",
        json={
            "mode": "live_test",
            "primary_carrier": "fakehttp",
            "inject_udp53_blackout": True,
            "target_os": "linux",
        },
    )
    assert r_vdns_fo.status_code == 200
    vdns_fo_body = r_vdns_fo.json()
    assert vdns_fo_body["ok"] is True
    assert vdns_fo_body["active_carrier"] == "vaydns-noiz"
    assert "VAYDNS_FAILOVER_ACTIVATED" in vdns_fo_body["events_published"]
