"""
Tests for Project KDN v2.0.0 — Self-Healing Multi-Route Failover Daemon & Circuit-Breaker Watchdog
"""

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
    DRILL_SCENARIOS,
    CircuitState,
    FailoverDaemonConfig,
    ProbeObservation,
    SelfHealingFailoverDaemon,
    run_failover_drill,
)


def test_version_is_2_0_0() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 0, 0)


def test_circuit_breaker_full_lifecycle_and_evasion_escalation() -> None:
    now = 1000.0
    cfg = FailoverDaemonConfig(
        failure_threshold=2,
        recovery_threshold=2,
        cooldown_sec=20.0,
        degraded_rtt_ms=300.0,
        hysteresis_min_dwell_sec=5.0,
    )
    events = []
    daemon = SelfHealingFailoverDaemon(
        config=cfg,
        on_event=lambda e: events.append(e),
        now_fn=lambda: now,
    )
    assert daemon.active_carrier == "quic-masque"

    # High RTT degrades and escalates evasion
    daemon.ingest_observation(ProbeObservation("quic-masque", ok=True, rtt_ms=420.0), now=now)
    assert daemon.circuits["quic-masque"].state == CircuitState.DEGRADED
    assert daemon.evasion_escalations >= 1
    # Because quic-masque is degraded, healthier splithttp takes over
    assert daemon.active_carrier == "splithttp"

    # Consecutive failures trip quic-masque to OPEN
    now += 2.0
    daemon.ingest_observation(ProbeObservation("quic-masque", ok=False, error="timeout 1"), now=now)
    daemon.ingest_observation(ProbeObservation("quic-masque", ok=False, error="timeout 2"), now=now + 1.0)
    assert daemon.circuits["quic-masque"].state == CircuitState.OPEN
    assert daemon.circuits["quic-masque"].trip_count == 1

    # Advance past cooldown -> HALF_OPEN -> 2 canary successes -> CLOSED
    now += cfg.cooldown_sec + 5.0
    transitioned = daemon.advance_cooldowns(now=now)
    assert "quic-masque" in transitioned
    assert daemon.circuits["quic-masque"].state == CircuitState.HALF_OPEN

    daemon.ingest_observation(ProbeObservation("quic-masque", ok=True, rtt_ms=25.0), now=now)
    assert daemon.circuits["quic-masque"].state == CircuitState.HALF_OPEN
    daemon.ingest_observation(ProbeObservation("quic-masque", ok=True, rtt_ms=22.0), now=now + 1.0)
    assert daemon.circuits["quic-masque"].state == CircuitState.CLOSED
    assert daemon.recovery_events >= 1
    assert daemon.active_carrier == "quic-masque"
    assert any(e.event_type == "CIRCUIT_RECOVERED" for e in events)


def test_hysteresis_prevents_flapping_on_brief_canary_blip() -> None:
    report = run_failover_drill("recovery-flap-guard")
    assert report["final_carrier"] == "splithttp"
    assert report["circuits"]["quic-masque"]["state"] == "OPEN"
    assert report["circuits"]["quic-masque"]["trip_count"] == 2


@pytest.mark.parametrize("scenario", DRILL_SCENARIOS)
def test_all_failover_drill_scenarios(scenario: str) -> None:
    report = run_failover_drill(scenario)
    assert report["scenario"] == scenario
    assert report["initial_carrier"] == "quic-masque"
    assert report["final_carrier"] is not None
    assert report["switch_count"] >= 1
    assert len(report["timeline"]) >= 2

    if scenario == "iran-nin-escalation":
        assert report["final_carrier"] == "fakehttp"
        assert report["recovery_events"] >= 1
    elif scenario == "udp-quic-throttle":
        assert report["final_carrier"] == "splithttp"
    elif scenario == "dns-txt-block":
        assert report["final_carrier"] == "dns-aaaa"
    elif scenario == "total-blackout":
        assert report["final_carrier"] == "mesh-3hop"


@pytest.mark.asyncio
async def test_async_probe_once_and_start_stop() -> None:
    daemon = SelfHealingFailoverDaemon(
        config=FailoverDaemonConfig(
            probe_interval_sec=0.05,
            ladder=("quic-masque", "fakehttp"),
            failure_threshold=1,
        )
    )

    async def fake_probe(carrier: str) -> ProbeObservation:
        if carrier == "quic-masque":
            return ProbeObservation(carrier, ok=False, dpi_rst_detected=True)
        return ProbeObservation(carrier, ok=True, rtt_ms=41.0)

    snap = await daemon.probe_once(fake_probe)
    assert snap["active_carrier"] == "fakehttp"
    assert snap["circuits"]["quic-masque"]["state"] == "OPEN"

    daemon.start(fake_probe)
    await asyncio.sleep(0.08)
    await daemon.stop()
    assert daemon.active_carrier == "fakehttp"


def test_cli_daemon_json() -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["--json", "daemon", "--scenario", "iran-nin-escalation"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["scenario"] == "iran-nin-escalation"
    assert data["final_carrier"] == "fakehttp"
    assert data["switch_count"] >= 2


@pytest.mark.asyncio
async def test_mcp_tool_and_agent_sdk_failover_drill() -> None:
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_failover_drill" in tool_names
    assert len(TOOLS_SCHEMA) >= 20

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_failover_drill",
        {"scenario": "dns-txt-block", "policy": "failover"},
    )
    assert res["final_carrier"] == "dns-aaaa"

    agent = AutonomousBlackoutAgent(mcp_server=server)
    sdk_res = await agent.run_failover_drill(scenario="total-blackout")
    assert sdk_res["final_carrier"] == "mesh-3hop"


def test_gui_telemetry_daemon_endpoints() -> None:
    client = TestClient(app)

    resp = client.post(
        "/api/v2/daemon/drill",
        json={"scenario": "iran-nin-escalation", "policy": "failover"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["final_carrier"] == "fakehttp"
    assert data["recovery_events"] >= 1

    state_resp = client.get("/api/v2/daemon/state")
    assert state_resp.status_code == 200
    state = state_resp.json()
    assert state["last_drill_scenario"] == "iran-nin-escalation"
    assert state["last_final_carrier"] == "fakehttp"

    status_resp = client.get("/api/v2/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["mcp_tool_count"] >= 20
