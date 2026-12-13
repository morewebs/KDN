"""Tests for Project KDN v2.11.0 Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller."""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import (
    ActivePolicyState,
    AutonomousPolicyController,
    CensorshipSignal,
    FailoverEventBus,
    PolicyControllerConfig,
    run_live_policy_autotuner_test,
    run_policy_autotuner_scenario,
    score_evasion_candidates,
)


def test_v211_version_and_candidate_scoring():
    assert tuple(int(p) for p in __version__.split(".")) >= (2, 11, 0)
    # When TLS fragmentation is blocked + 10-pkt graylist throttle active, wrong-seq/fakehttp should outrank tls-record-split
    ranked = score_evasion_candidates(
        regime="SNI_DPI_FILTERED",
        constraints={"tls_frag_blocked": True, "packet_count_throttle": True, "dns_txt_blocked": False},
    )
    assert ranked[0]["id"] in ("wrong-seq-firefox-fakehttp", "amnezia-udp-junk-burst")
    tls_split = next(r for r in ranked if r["id"] == "tls-record-split-splithttp")
    assert "tls_frag_blocked" in tls_split["penalties"]
    assert ranked[0]["score"] > tls_split["score"]

    # In DNS_ONLY_SURVIVAL with TXT blocked, polymorphic AAAA + Chinvat must win
    dns_ranked = score_evasion_candidates(
        regime="DNS_ONLY_SURVIVAL",
        constraints={"dns_txt_blocked": True},
    )
    assert dns_ranked[0]["id"] == "dns-aaaa-chinvat-stealth"


def test_v211_irancell_nov2026_escalation_scenario():
    bus = FailoverEventBus(maxlen=50)
    res = run_policy_autotuner_scenario(
        scenario="irancell-nov2026-escalation",
        target_os="android-root",
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["steps_executed"] == 5
    state = res["snapshot"]["state"]
    assert state["regime"] == "DNS_ONLY_SURVIVAL"
    assert state["dns_record_type"] == "AAAA"
    assert state["active_constraints"]["tls_frag_blocked"] is True
    assert state["max_flow_packets_before_rotate"] == 8
    assert "185.51.200.2" not in state["dns_resolvers"]
    # Verify platform hooks cover Windows, Linux, and Rooted Android
    hooks = res["snapshot"]["platform_hooks"]
    assert set(hooks.keys()) == {"windows", "linux", "android_root"}
    assert any("windivert-live" in c for c in hooks["windows"])
    assert any("su -c" in c for c in hooks["android_root"])
    assert len(bus.recent(20)) == 5


def test_v211_ooni_asn_drift_sync_scenario():
    res = run_policy_autotuner_scenario(scenario="ooni-asn-drift-sync")
    assert res["passed"] is True
    assert res["steps_executed"] >= 2
    assert any(t["action"] == "OONI_SYNC" for t in res["transitions"])


def test_v211_hysteresis_flap_suppression_and_rollback():
    bus = FailoverEventBus(maxlen=20)
    res = run_policy_autotuner_scenario(scenario="flap-resistance-recovery", event_bus=bus)
    assert res["passed"] is True
    assert res["snapshot"]["flaps_suppressed"] >= 2
    actions = [t["action"] for t in res["transitions"]]
    assert actions[0] == "ESCALATE"
    assert actions[-1] == "ROLLBACK"
    assert res["snapshot"]["state"]["regime"] == "SNI_DPI_FILTERED"
    assert any(ev.get("event_type") == "POLICY_ROLLBACK" for ev in bus.recent(10))


def test_v211_live_dual_carrier_policy_autotuner_loopback():
    out = asyncio.run(run_live_policy_autotuner_test(payload_bytes=512))
    assert out["passed"] is True
    assert out["phase1_echo_ok"] is True
    assert out["phase2_echo_ok"] is True
    assert out["initial_carrier"] in ("fakehttp", "amnezia-udp")
    assert out["final_carrier"] != out["initial_carrier"]
    assert out["autotune_events_published"] >= 1


def test_v211_cli_mcp_and_agent_sdk():
    tool_names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_policy_autotune" in tool_names
    assert len(TOOLS_SCHEMA) >= 31

    runner = CliRunner()
    res = runner.invoke(cli, ["--json", "policy-tune", "--scenario", "irancell-nov2026-escalation"])
    assert res.exit_code == 0, res.output
    parsed = json.loads(res.output)
    assert parsed["passed"] is True
    assert parsed["snapshot"]["state"]["dns_record_type"] == "AAAA"

    async def _run_mcp_sdk():
        mcp = KDNMCPServer()
        scored = await mcp.dispatch_tool(
            "kdn_policy_autotune",
            {"action": "score_candidates", "regime": "NIN_INTRANET_ONLY", "tls_frag_blocked": True},
        )
        assert scored["ranked_candidates"][0]["carrier"] in ("fakehttp", "amnezia-udp")

        agent = AutonomousBlackoutAgent(mcp_server=mcp)
        sdk_res = await agent.autotune_evasion_policy(action="scenario", scenario="flap-resistance-recovery")
        assert sdk_res["passed"] is True
        assert sdk_res["snapshot"]["flaps_suppressed"] >= 2

    asyncio.run(_run_mcp_sdk())


def test_v211_telemetry_api_policy_autotune():
    client = TestClient(app)
    resp = client.post("/api/v2/runtime/policy-autotune", json={"mode": "live_test", "payload_bytes": 256})
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["final_carrier"] != body["initial_carrier"]

    resp2 = client.post(
        "/api/v2/runtime/policy-autotune",
        json={"mode": "scenario", "scenario": "irancell-nov2026-escalation"},
    )
    assert resp2.status_code == 200
    assert resp2.json()["snapshot"]["state"]["regime"] == "DNS_ONLY_SURVIVAL"
