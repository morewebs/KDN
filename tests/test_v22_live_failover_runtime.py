"""
Project KDN v2.2.0 Test Suite — Live Auto-Failover Runtime & SSE Failover Stream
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
from kdn.gui.telemetry import failover_event_bus
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import (
    BackupCarrierSpec,
    FailoverEventBus,
    LiveFailoverRuntime,
    run_live_failover_loopback_test,
)


def test_version_and_mcp_tool_count_v22():
    major, minor, _ = (int(x) for x in __version__.split("."))
    assert (major, minor) >= (2, 2)
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_live_failover_test" in names
    assert len(TOOLS_SCHEMA) >= 22


def test_backup_carrier_spec_parsing():
    s1 = BackupCarrierSpec.parse("amnezia-udp:198.51.100.5:8443")
    assert (s1.carrier, s1.host, s1.port) == ("amnezia-udp", "198.51.100.5", 8443)
    s2 = BackupCarrierSpec.parse("quic-masque:443", default_host="10.0.0.1")
    assert (s2.carrier, s2.host, s2.port) == ("quic-masque", "10.0.0.1", 443)
    with pytest.raises(ValueError):
        BackupCarrierSpec.parse("invalid-spec")


def test_failover_event_bus_pubsub_and_replay():
    async def _run():
        bus = FailoverEventBus(maxlen=10)
        bus.publish({"event_type": "circuit_open", "carrier": "fakehttp", "reason": "dpi_rst"})
        bus.publish({"event_type": "carrier_switch", "carrier": "amnezia-udp", "reason": "failover"})

        received = []

        async def _consumer():
            async for ev in bus.subscribe(replay=2, max_events=3, timeout_sec=2.0):
                received.append(ev)

        task = asyncio.create_task(_consumer())
        await asyncio.sleep(0.05)
        bus.publish({"event_type": "circuit_recovered", "carrier": "fakehttp", "reason": "probe_ok"})
        await task
        assert len(received) == 3
        assert received[0]["event_type"] == "circuit_open"
        assert received[1]["event_type"] == "carrier_switch"
        assert received[2]["event_type"] == "circuit_recovered"
        assert bus.subscriber_count == 0

    asyncio.run(_run())


def test_live_dual_carrier_encrypted_failover_loopback():
    res = asyncio.run(run_live_failover_loopback_test(payload_bytes=512))
    assert res["passed"] is True
    assert res["initial_carrier"] == "fakehttp"
    assert res["failover_carrier"] == "amnezia-udp"
    assert res["primary_echo_ok"] is True
    assert res["backup_echo_ok"] is True
    assert res["switch_count"] >= 1
    assert res["events_published"] >= 2
    ev_types = {e["event_type"] for e in res["events"]}
    assert "FAILOVER_SWITCH" in ev_types
    assert "CIRCUIT_OPEN" in ev_types


def test_mcp_and_agent_sdk_live_failover():
    async def _run():
        srv = KDNMCPServer()
        resp = await srv.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "tools/call",
                "params": {"name": "kdn_live_failover_test", "arguments": {"payload_bytes": 256}},
            }
        )
        assert resp["result"]["isError"] is False
        data = json.loads(resp["result"]["content"][0]["text"])
        assert data["passed"] is True
        assert data["failover_carrier"] == "amnezia-udp"

        agent = AutonomousBlackoutAgent(mcp_server=srv)
        sdk_res = await agent.verify_live_failover(payload_bytes=128)
        assert sdk_res["passed"] is True

    asyncio.run(_run())


def test_telemetry_v3_live_failover_and_sse_stream():
    failover_event_bus.clear()
    client = TestClient(app)

    r_run = client.post("/api/v2/runtime/failover-test", json={"payload_bytes": 256})
    assert r_run.status_code == 200
    body = r_run.json()
    assert body["passed"] is True
    assert body["failover_carrier"] == "amnezia-udp"

    r_status = client.get("/api/v2/status")
    assert r_status.status_code == 200
    st = r_status.json()
    assert st["failover_events_count"] >= 2
    assert st["last_failover_event"] is not None

    with client.stream(
        "GET",
        "/api/v2/telemetry/failover-stream?replay=5&max_events=2&timeout_sec=1.0",
    ) as resp:
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers["content-type"]
        raw = "".join(resp.iter_text())
        assert "event: failover" in raw
        assert "FAILOVER_SWITCH" in raw or "CIRCUIT_OPEN" in raw


def test_cli_live_failover_test_and_up_auto_failover_flags():
    runner = CliRunner()
    res_help = runner.invoke(cli, ["up", "--help"])
    assert res_help.exit_code == 0
    assert "--auto-failover" in res_help.output
    assert "--backup-carrier" in res_help.output
    assert "--failover-policy" in res_help.output

    res_test = runner.invoke(cli, ["--json", "live-failover-test", "--payload-bytes", "256"])
    assert res_test.exit_code == 0
    payload = json.loads(res_test.output)
    assert payload["passed"] is True
    assert payload["initial_carrier"] == "fakehttp"
    assert payload["failover_carrier"] == "amnezia-udp"
