"""
Tests for Project KDN v2.7.0:
Active Multi-Route Packet Bonding & Weighted Bandwidth Striping (`kdn.router.bonder`).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.gui.app import app as gui_app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import (
    MultiRouteBonder,
    RouteEntry,
    StripedTransferResult,
    run_live_bonded_striping_test,
)


@dataclass
class _StubMetrics:
    ewma_rtt_ms: float = 25.0
    healthy: bool = True
    bytes_tx: int = 0
    bytes_rx: int = 0
    packets_tx: int = 0
    packets_rx: int = 0
    extra: Dict[str, Any] = field(default_factory=dict)


class _StubSession:
    def __init__(self, carrier_id: str, carrier_type: str, rtt_ms: float = 25.0) -> None:
        self.carrier_id = carrier_id
        self.carrier_type = carrier_type
        self.metrics = _StubMetrics(ewma_rtt_ms=rtt_ms)
        self.closed = False

    async def close(self) -> None:
        self.closed = True


def test_version_and_tool_count_v27() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 7, 0)
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert len(tool_names) >= 27
    assert "kdn_live_bonded_striping" in tool_names


def test_smooth_weighted_round_robin_proportions() -> None:
    bonder = MultiRouteBonder(policy="weighted-bond")
    s_fast = _StubSession("c-fast", "fakehttp", rtt_ms=50.0)
    s_med = _StubSession("c-med", "amnezia-udp", rtt_ms=50.0)
    s_slow = _StubSession("c-slow", "quic-masque", rtt_ms=50.0)

    bonder.add_route(s_fast, weight=3)
    bonder.add_route(s_med, weight=2)
    bonder.add_route(s_slow, weight=1)

    counts: Dict[str, int] = {}
    for _ in range(12):
        chosen = bonder.select_route()
        counts[chosen.session.carrier_id] = counts.get(chosen.session.carrier_id, 0) + 1

    assert counts["c-fast"] == 6
    assert counts["c-med"] == 4
    assert counts["c-slow"] == 2


def test_anti_dpi_volume_cap_rotates_and_resets_window() -> None:
    bonder = MultiRouteBonder(policy="weighted-bond")
    s1 = _StubSession("c1", "fakehttp", rtt_ms=50.0)
    s2 = _StubSession("c2", "amnezia-udp", rtt_ms=50.0)
    bonder.add_route(s1, weight=5, max_volume_bytes=1000)
    bonder.add_route(s2, weight=1, max_volume_bytes=1000)

    # Simulate c1 hitting its anti-DPI per-carrier volume cap
    bonder._routes["c1"].dispatched_bytes = 1000
    chosen = bonder.select_route()
    assert chosen.session.carrier_id == "c2"

    # Once all healthy routes hit cap, window softly resets
    bonder._routes["c2"].dispatched_bytes = 1000
    chosen_after_reset = bonder.select_route()
    assert chosen_after_reset.session.carrier_id in ("c1", "c2")
    assert bonder._routes["c1"].dispatched_bytes == 0
    assert bonder._routes["c2"].dispatched_bytes == 0


def test_rtt_adaptive_effective_weight_penalizes_slow_or_failing_route() -> None:
    fast_entry = RouteEntry(session=_StubSession("fast", "fakehttp", rtt_ms=20.0), weight=2)
    slow_entry = RouteEntry(session=_StubSession("slow", "dns", rtt_ms=200.0), weight=2)
    assert fast_entry.effective_weight > slow_entry.effective_weight

    before_fail = fast_entry.effective_weight
    fast_entry.failures = 2
    assert fast_entry.effective_weight < before_fail


@pytest.mark.asyncio
async def test_live_three_carrier_bonded_striping_and_cut_resilience() -> None:
    report = await run_live_bonded_striping_test(payload_bytes=3072, chunk_size=512, max_concurrency=4)
    assert report["passed"] is True

    p1 = report["phase1_three_carrier_stripe"]
    assert p1["payload_verified"] is True
    assert p1["total_bytes"] == 3072
    assert len(p1["carriers_used"]) == 3
    assert set(p1["carriers_used"]) == {"fakehttp", "amnezia-udp", "quic-masque"}

    p2 = report["phase2_post_cut_redistribution"]
    assert p2["payload_verified"] is True
    assert len(p2["carriers_used"]) == 2
    assert "amnezia-udp" not in p2["carriers_used"]

    tel = report["bonder_telemetry"]
    assert tel["total_striped_chunks"] >= 9
    assert tel["total_striped_bytes"] == 3072 + 1536


@pytest.mark.asyncio
async def test_mcp_and_agent_sdk_bonded_striping() -> None:
    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_live_bonded_striping", {"payload_bytes": 2048, "chunk_size": 512}
    )
    assert res["passed"] is True
    assert len(res["phase1_three_carrier_stripe"]["carriers_used"]) == 3

    agent = AutonomousBlackoutAgent(mcp_server=server)
    sdk_res = await agent.verify_bonded_striping(payload_bytes=2048, chunk_size=512)
    assert sdk_res["passed"] is True


def test_cli_bond_test_json_output() -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["--json", "bond-test", "--payload-bytes", "2048", "--chunk-size", "512"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["passed"] is True
    assert len(data["phase1_three_carrier_stripe"]["carriers_used"]) == 3


def test_gui_telemetry_v3_bond_test_route() -> None:
    client = TestClient(gui_app)
    resp = client.post(
        "/api/v2/runtime/bond-test",
        json={"payload_bytes": 2048, "chunk_size": 512, "max_concurrency": 4},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["events_published"] == 1

    hist = client.get("/api/v2/telemetry/history").json()
    kinds = [e["kind"] for e in hist["events"]]
    assert "bonded_striping" in kinds
