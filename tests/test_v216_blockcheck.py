"""Tests for v2.16.0 Automated blockcheck-Style Live DPI Desync Auto-Discovery & Rule Synthesizer."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.blockcheck import (
    BLOCKCHECK_SCENARIOS,
    BLOCKCHECK_SCHEMA_VERSION,
    DEFAULT_DESYNC_CATALOG,
    BlockcheckRunner,
    compile_cross_platform_rules,
    craft_candidate_wire_probe,
    prioritize_candidates_for_block_class,
    run_blockcheck_scenario_async,
    run_live_blockcheck_test,
)


@pytest.mark.asyncio
async def test_blockcheck_all_six_scenarios_and_minimal_winner():
    # 1. open-unfiltered -> baseline-direct (overhead 0) wins
    r_open = await run_blockcheck_scenario_async(scenario="open-unfiltered")
    assert r_open["passed"] is True
    assert r_open["verdict"]["schema_version"] == BLOCKCHECK_SCHEMA_VERSION
    assert r_open["verdict"]["winning_strategy"]["strategy_id"] == "baseline-direct"

    # 2. stateless-sni-dpi -> lightweight multisplit beats heavier fake+fooling
    r_stateless = await run_blockcheck_scenario_async(scenario="stateless-sni-dpi")
    assert r_stateless["passed"] is True
    assert r_stateless["verdict"]["winning_strategy"]["strategy_id"] == "tls-multisplit-midsld"

    # 3. stateful-reassembly-dpi (Iran 2026 NGFW model) -> rejects plain split/tlsrec, picks stateful-desync winner
    r_stateful = await run_blockcheck_scenario_async(scenario="stateful-reassembly-dpi")
    assert r_stateful["passed"] is True
    winner = r_stateful["verdict"]["winning_strategy"]
    assert winner["evades_stateful_reassembly"] is True
    assert winner["protocol"] == "tls13"
    assert r_stateful["policy_handoff"]["signal_fed"] is True

    # 4. mci-rst-hop-sensitive -> rejects md5sig & plain split, picks low_ttl or badseq
    r_mci = await run_blockcheck_scenario_async(scenario="mci-rst-hop-sensitive")
    assert r_mci["passed"] is True
    assert r_mci["verdict"]["winning_strategy"]["fooling"] in ("low_ttl", "badseq", "autottl")

    # 5. http-host-blockpage -> picks http-methodeol-crlf
    r_http = await run_blockcheck_scenario_async(scenario="http-host-blockpage")
    assert r_http["passed"] is True
    assert r_http["verdict"]["winning_strategy"]["strategy_id"] == "http-methodeol-crlf"

    # 6. quic-initial-dpi -> picks quic-fake-initial-v2
    r_quic = await run_blockcheck_scenario_async(scenario="quic-initial-dpi")
    assert r_quic["passed"] is True
    assert r_quic["verdict"]["winning_strategy"]["strategy_id"] == "quic-fake-initial-v2"


def test_wire_probe_crafting_and_cross_platform_rules():
    for cand in DEFAULT_DESYNC_CATALOG:
        pkts, wire_b, meta = craft_candidate_wire_probe(cand, target_sni="api.github.com")
        assert pkts >= 1
        assert wire_b > 20
        assert isinstance(meta, dict)

        rules = compile_cross_platform_rules(cand).to_dict()
        assert "windivert_filter" in rules["windows"]
        assert "kdn_cli" in rules["windows"]
        assert len(rules["linux"]["nftables_commands"]) == 3
        assert "nfqws" in rules["linux"]["nfqws_equivalent"]
        assert any("NFQUEUE" in c for c in rules["android_root"]["su_commands"])
        assert "KDN_DESYNC_STRATEGY=" in rules["android_root"]["magisk_boot_conf"]


def test_prioritize_candidates_from_v215_dpi_block_class():
    ordered = prioritize_candidates_for_block_class("TLS_FRAGMENTATION_BLOCKED")
    assert ordered[0].evades_stateful_reassembly is True
    assert ordered[0].protocol == "tls13"

    ordered_http = prioritize_candidates_for_block_class("HTTP_HOST_BLOCKPAGE_INJECTION")
    assert ordered_http[0].protocol == "http"

    ordered_udp = prioritize_candidates_for_block_class("PROTOCOL_WHITELIST_UDP_DROP")
    assert ordered_udp[0].protocol == "quic"


@pytest.mark.asyncio
async def test_blockcheck_mcp_and_agent_sdk():
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_blockcheck" in tool_names

    server = KDNMCPServer()
    resp = await server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 916,
            "method": "tools/call",
            "params": {
                "name": "kdn_blockcheck",
                "arguments": {
                    "mode": "scenario",
                    "scenario": "mci-rst-hop-sensitive",
                    "dpi_block_class": "TCP_RST_INJECTION_POST_CLIENTHELLO",
                    "target_os": "windows",
                },
            },
        }
    )
    assert resp is not None
    assert resp["result"]["isError"] is False
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["passed"] is True
    assert data["verdict"]["platform_rules"]["windows"]["kdn_cli"].startswith("kdn windivert-live")

    agent = AutonomousBlackoutAgent()
    sdk_out = await agent.blockcheck(scenario="stateful-reassembly-dpi", target_os="android-root")
    assert sdk_out["passed"] is True
    assert sdk_out["verdict"]["winning_strategy"]["evades_stateful_reassembly"] is True


def test_blockcheck_cli_telemetry_and_gui():
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["--json", "blockcheck", "--mode", "scenario", "--scenario", "stateful-reassembly-dpi", "--target-os", "linux"],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["passed"] is True
    assert payload["verdict"]["winning_strategy"]["evades_stateful_reassembly"] is True

    client = TestClient(app)
    r = client.post(
        "/api/v2/probe/blockcheck",
        json={"mode": "scenario", "scenario": "quic-initial-dpi", "target_os": "linux"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["passed"] is True
    assert body["verdict"]["winning_strategy"]["strategy_id"] == "quic-fake-initial-v2"

    html = client.get("/").text
    assert f"v{__version__}" in html
    assert "runBlockcheckBtn" in html
