"""
Project KDN v2.53.0 — End-to-End Tests for Live Drift-Aware Bandit Scheduler & SSE Stream
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.bandit_scheduler import (
    compute_outcome_reward,
    run_live_bandit_scheduler_test,
)


def test_outcome_reward_scoring() -> None:
    assert compute_outcome_reward({"stalled": True, "transfer_completed": True}) == 0.0
    assert compute_outcome_reward({"stalled": False, "transfer_completed": False}) == 0.0
    r_fast = compute_outcome_reward(
        {"stalled": False, "transfer_completed": True, "goodput_mbps": 25.0, "ttfb_ms": 50.0}
    )
    r_slow = compute_outcome_reward(
        {"stalled": False, "transfer_completed": True, "goodput_mbps": 2.0, "ttfb_ms": 1500.0}
    )
    assert 0.9 <= r_fast <= 1.0
    assert 0.65 <= r_slow < r_fast


def test_live_bandit_scheduler_detects_drift_shock_and_reorders() -> None:
    for algo in ("discounted_ucb", "discounted_thompson"):
        res = run_live_bandit_scheduler_test(algorithm=algo, target_os="android-root")
        assert res["ok"] is True
        assert res["passed"] is True
        assert res["phase1_tick"]["recommended_endpoint"] == "ep-xray-reality"
        assert "ep-xray-reality" in res["phase2_tick"]["drift_shocks"]
        assert res["phase2_tick"]["reordered"] is True
        assert res["phase2_tick"]["current_order"][0] == "ep-singbox-shadowtls"
        assert res["os_plan"]["selected_os"] == "android-root"


@pytest.mark.asyncio
async def test_v253_mcp_and_cli_integration() -> None:
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_bandit_scheduler" in names
    assert len(TOOLS_SCHEMA) >= 73

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_bandit_scheduler",
        {"mode": "live_test", "algorithm": "discounted_ucb", "target_os": "windows"},
    )
    assert res["ok"] is True
    assert res["passed"] is True

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["bandit-scheduler", "--mode", "live_test", "--target-os", "linux"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["passed"] is True


def test_v253_fastapi_bandit_scheduler_and_sse_stream() -> None:
    client = TestClient(app)

    r_run = client.post(
        "/api/v2/runtime/bandit-scheduler",
        json={"mode": "live_test", "algorithm": "discounted_ucb", "target_os": "linux"},
    )
    assert r_run.status_code == 200
    data = r_run.json()
    assert data["ok"] is True
    assert data["passed"] is True

    # Stream replayed events from GLOBAL_BANDIT_EVENT_BUS
    r_sse = client.get("/api/v2/runtime/bandit-stream?replay=3&max_events=3&timeout_sec=0.2")
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert "event: bandit_tick" in r_sse.text or "event: drift_shock" in r_sse.text

    # Verify /supervised page displays current version and SSE Bandit Scheduler controls
    r_page = client.get("/supervised")
    assert r_page.status_code == 200
    assert "bandit-stream" in r_page.text
    assert f"v{__version__}" in r_page.text
