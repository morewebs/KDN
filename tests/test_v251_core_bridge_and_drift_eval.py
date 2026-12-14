"""
Tests for Project KDN v2.51.0 — Real-Core Subprocess Bridge (upstream SOCKS5 chaining
+ live core-crash failover) and 4-Phase Non-Stationary Censorship Drift Baseline Evaluator.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.bandit_drift_eval import run_bandit_drift_eval
from kdn.router.core_process_bridge import (
    CoreProcessSpec,
    ManagedCoreProcess,
    build_core_bridge_os_plan,
    run_core_process_bridge_test,
)


@pytest.mark.asyncio
async def test_v251_core_process_bridge_live_socks5_chaining_and_crash_failover() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 51, 0)
    res = await run_core_process_bridge_test(payload_bytes=8192, target_os="android-root")
    assert res["ok"] is True
    assert res["passed"] is True
    assert res["phase1_socks5_chain_ok"] is True
    assert res["phase2_crash_failover_ok"] is True
    assert res["initial_active_core"] != res["final_active_core"]
    assert res["failover_retries"] >= 1
    assert res["runtime_owner"]["storage_backend"] == "sqlite_wal"
    assert res["os_plan"]["selected_os"] == "android-root"
    assert "su -c" in res["os_plan"]["plan"]["start_bridge"]


@pytest.mark.asyncio
async def test_v251_managed_core_process_honest_missing_binary_and_os_plans() -> None:
    proc = ManagedCoreProcess(
        CoreProcessSpec(endpoint_id="ep-missing", core_type="nonexistent-core-binary-xyz")
    )
    start_res = await proc.start(ready_timeout_sec=0.2)
    assert start_res["started"] is False
    assert start_res["verdict"] == "binary_not_installed"
    await proc.stop()

    for os_name in ("linux", "windows", "android-root"):
        plan = build_core_bridge_os_plan(target_os=os_name, listen_port=1080)
        assert plan["selected_os"] == os_name


def test_v251_bandit_drift_eval_non_stationary_beats_baselines_and_emits_latex() -> None:
    res = run_bandit_drift_eval(steps_per_phase=50, gamma=0.92, seed=2026)
    assert res["ok"] is True
    assert res["evidence_type"] == "controlled_drift_benchmark"
    assert res["total_steps"] == 200
    policies = res["policies"]

    # Non-stationary Discounted UCB & Discounted Thompson MUST beat Static, Round-Robin, and Stationary UCB1
    ducb_regret = policies["kdn_discounted_ucb"]["regret_vs_oracle"]
    dts_regret = policies["kdn_discounted_thompson"]["regret_vs_oracle"]
    static_regret = policies["static_best_initial"]["regret_vs_oracle"]
    rr_regret = policies["round_robin"]["regret_vs_oracle"]
    ucb1_regret = policies["stationary_ucb1"]["regret_vs_oracle"]

    assert ducb_regret < static_regret
    assert ducb_regret < rr_regret
    assert ducb_regret < ucb1_regret
    assert dts_regret < static_regret
    assert dts_regret < rr_regret
    assert dts_regret < ucb1_regret
    assert res["best_policy"] in ("kdn_discounted_ucb", "kdn_discounted_thompson")

    assert "\\begin{table}" in res["latex_table"]
    assert "kdn\\_discounted\\_ucb" in res["latex_table"]


@pytest.mark.asyncio
async def test_v251_mcp_cli_and_fastapi_integration() -> None:
    tool_names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_core_process_bridge" in tool_names
    assert "kdn_bandit_drift_eval" in tool_names
    assert len(tool_names) >= 71

    srv = KDNMCPServer()
    mcp_plan = await srv.dispatch_tool("kdn_core_process_bridge", {"mode": "plan", "target_os": "windows"})
    assert mcp_plan["ok"] is True
    assert mcp_plan["os_plan"]["selected_os"] == "windows"

    mcp_drift = await srv.dispatch_tool("kdn_bandit_drift_eval", {"steps_per_phase": 30})
    assert mcp_drift["ok"] is True
    assert mcp_drift["total_steps"] == 120

    # CLI commands
    runner = CliRunner()
    r_plan = runner.invoke(cli, ["core-bridge", "--mode", "plan", "--target-os", "linux"])
    assert r_plan.exit_code == 0, r_plan.output
    assert json.loads(r_plan.output)["ok"] is True

    r_drift = runner.invoke(cli, ["bandit-drift-eval", "--steps-per-phase", "25"])
    assert r_drift.exit_code == 0, r_drift.output
    assert json.loads(r_drift.output)["total_steps"] == 100

    # FastAPI routes
    client = TestClient(app)
    r_api_drift = client.get("/api/v2/eval/bandit-drift?steps_per_phase=25")
    assert r_api_drift.status_code == 200
    assert r_api_drift.json()["total_steps"] == 100

    r_api_bridge = client.post(
        "/api/v2/runtime/core-bridge",
        json={"mode": "live_test", "payload_bytes": 4096, "target_os": "linux"},
    )
    assert r_api_bridge.status_code == 200
    assert r_api_bridge.json()["passed"] is True
