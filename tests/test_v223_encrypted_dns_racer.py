"""
Project KDN v2.23.0 — Multi-Provider Encrypted DNS Racer (DoH / DoT / DoQ / Chinvat)
& Selective-ISP Block Classifier Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.encrypted_dns_racer import (
    BUILTIN_ENCRYPTED_DNS_PROVIDERS,
    ENCRYPTED_DNS_SCENARIOS,
    run_encrypted_dns_race_scenario,
    run_live_encrypted_dns_race_test,
)
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


@pytest.mark.asyncio
async def test_live_five_server_encrypted_dns_race_and_ech_splithttp_handoff() -> None:
    bus = FailoverEventBus()
    res = await run_live_encrypted_dns_race_test(
        domain="blocked-press.ir-bypass.org",
        public_name="cloudflare-ech.com",
        verify_splithttp=True,
        payload_bytes=768,
        target_os="linux",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["traps_classified_ok"] is True
    rep = res["report"]
    assert rep["ech_rescued"] is True
    assert rep["winner"] is not None
    assert rep["winner"]["protocol"] in ("doq", "chinvat_doh")
    assert "dot" in rep["blocked_protocols"]
    assert "doh" in rep["blocked_protocols"]
    assert "doq" in rep["surviving_protocols"]
    assert "chinvat_doh" in rep["surviving_protocols"]

    # Verify live SplitHTTP ECH handoff using the rescued ECHConfigList
    sh = res["splithttp_ech_handoff"]
    assert sh["echo_ok"] is True
    assert sh["dpi_blind_to_inner_sni"] is True
    assert sh["server_recovered_inner_sni"] == "blocked-press.ir-bypass.org"
    assert res["events_published"] == 1
    assert res["policy_handoff"]["changed"] is True
    assert res["policy_handoff"]["state"]["evasion_strategy"] == "ech-rfc9849-doh-type65"


def test_selective_isp_scenarios_and_cross_platform_configs() -> None:
    assert len(BUILTIN_ENCRYPTED_DNS_PROVIDERS) >= 10
    for scen in ENCRYPTED_DNS_SCENARIOS:
        out = run_encrypted_dns_race_scenario(
            scenario=scen,
            domain="blocked-news.org",
            target_os="android-root",
            feed_policy_controller=True,
        )
        assert out["passed"] is True
        rep = out["report"]
        assert rep["ech_rescued"] is True
        cfg = rep["platform_configs"]
        assert any("Add-DnsClientDohServerAddress" in c for c in cfg["windows"])
        assert any("nft add rule" in c for c in cfg["linux"])
        assert any("private_dns_mode off" in c for c in cfg["android_root"])
        assert len(cfg["xray_dns"]["servers"]) >= 1
        assert len(cfg["singbox_dns"]["servers"]) >= 1

    ru = run_encrypted_dns_race_scenario("russia-aug2026-doh-dot-block")
    assert ru["report"]["winner"]["provider_id"] == "quad9-doq"
    assert ru["report"]["dpi_block_breakdown"].get("TCP_RST", 0) == 2
    assert ru["report"]["dpi_block_breakdown"].get("SNI_SILENT_DROP", 0) == 2

    ir = run_encrypted_dns_race_scenario("iran-filternet-isp-selective")
    assert ir["report"]["winner"]["provider_id"] == "chinvat-domestic-doh"
    assert ir["report"]["dpi_block_breakdown"].get("DNS_SINKHOLE", 0) == 1


def test_policy_controller_encrypted_dns_raced_upgrade_and_total_block() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="windows"))
    r1 = ctrl.evaluate_signal(
        CensorshipSignal(
            "encrypted_dns_raced",
            source="encrypted_dns_racer",
            details={
                "ech_rescued": True,
                "winner_provider_id": "quad9-doq",
                "winner_protocol": "doq",
                "public_name": "cloudflare-ech.com",
                "surviving_protocols": ["doq"],
            },
        ),
        now_ts=1765600000.0,
    )
    assert r1["changed"] is True
    assert ctrl.state.primary_carrier == "splithttp"
    assert ctrl.state.evasion_strategy == "ech-rfc9849-doh-type65"
    assert ctrl.state.active_constraints["encrypted_dns_blocked"] is False

    # Now simulate total encrypted DNS blackout
    r2 = ctrl.evaluate_signal(
        CensorshipSignal(
            "encrypted_dns_raced",
            source="encrypted_dns_racer",
            details={
                "ech_rescued": False,
                "winner_provider_id": "",
                "winner_protocol": "",
                "surviving_protocols": [],
            },
        ),
        now_ts=1765600010.0,
    )
    assert r2["changed"] is True
    assert ctrl.state.active_constraints["encrypted_dns_blocked"] is True
    assert ctrl.state.dns_record_type == "AAAA"


@pytest.mark.asyncio
async def test_v223_mcp_sdk_telemetry_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 23, 0)
    assert len(TOOLS_SCHEMA) >= 43
    assert any(t["name"] == "kdn_encrypted_dns_race" for t in TOOLS_SCHEMA)

    # MCP direct dispatch
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_encrypted_dns_race",
        {"mode": "combined", "scenario": "iran-filternet-isp-selective", "payload_bytes": 256},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["live_race"]["traps_classified_ok"] is True

    # Agent SDK
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_encrypted_dns_race(mode="scenario", scenario="russia-aug2026-doh-dot-block")
    assert sdk_res["passed"] is True

    # FastAPI Telemetry v3 endpoint + GUI HTML check
    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/probe/dns-race",
        json={"mode": "live_test", "domain": "blocked-news.org", "verify_splithttp": True, "payload_bytes": 256},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runDnsRaceBtn" in html


def test_v223_cli_dns_race_live_and_scenario() -> None:
    runner = CliRunner()
    res_scen = runner.invoke(
        cli,
        ["--json", "dns-race", "--mode", "scenario", "--scenario", "total-doh-dot-block-chinvat-only", "--os", "android-root"],
    )
    assert res_scen.exit_code == 0, res_scen.output
    parsed_scen = json.loads(res_scen.output)
    assert parsed_scen["passed"] is True
    assert parsed_scen["report"]["winner"]["provider_id"] == "chinvat-domestic-doh"

    res_live = runner.invoke(cli, ["--json", "dns-race", "--mode", "live-test", "--payload-bytes", "256"])
    assert res_live.exit_code == 0, res_live.output
    parsed_live = json.loads(res_live.output)
    assert parsed_live["passed"] is True
    assert parsed_live["traps_classified_ok"] is True
