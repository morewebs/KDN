"""
Project KDN v4.9.0 — Canary-Staged Multi-Wave Fleet Rollout, Persistent WAL
Bandit Penalty Store & MCP 2026-07-28 Wave-Progress SSE Test Suite
(`tests/test_v490_canary_wave_rollout.py`)
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v420_live_llm_sse_ledger import MCP_STREAMABLE_PROTOCOL_VERSION
from kdn.router.v490_canary_wave_rollout import (
    BanditPenaltyStore,
    partition_fleet_into_waves,
    run_v490_canary_wave_rollout,
)


def test_v490_wal_bandit_penalty_store_persists_across_reopen(tmp_path: Path) -> None:
    db_file = str(tmp_path / "bandit_penalties.sqlite3")
    store1 = BanditPenaltyStore(db_path=db_file)
    try:
        r1 = store1.record_penalty(
            asn="AS197207-MCI",
            target_os="android-root",
            carrier="xhttp-dual",
            epoch=5,
            reason="CANARY_POST_CUTOVER_HEALTH_ROLLBACK",
        )
        assert r1["penalty_count"] == 1
        r2 = store1.record_penalty(
            asn="AS197207-MCI",
            target_os="android-root",
            carrier="xhttp-dual",
            epoch=6,
        )
        assert r2["penalty_count"] == 2
        assert r2["last_epoch"] == 6
    finally:
        store1.close()

    # Reopen from disk to verify WAL persistence
    store2 = BanditPenaltyStore(db_path=db_file)
    try:
        assert store2.get_penalized_carriers("AS197207-MCI", "android-root") == ["xhttp-dual"]
        all_rows = store2.list_penalties()
        assert len(all_rows) == 1
        assert all_rows[0]["penalty_count"] == 2
        store2.clear_penalty("AS197207-MCI", "android-root", "xhttp-dual")
        assert store2.get_penalized_carriers("AS197207-MCI", "android-root") == []
    finally:
        store2.close()


def test_v490_canary_pause_blast_radius_containment_and_3wave_convergence() -> None:
    waves = partition_fleet_into_waves(canary_os="android-root")
    assert [w[0] for w in waves] == ["canary", "half_fleet", "full_fleet"]
    assert [len(w[1]) for w in waves] == [1, 2, 3]
    assert waves[0][1][0][1] == "android-root"

    res = run_v490_canary_wave_rollout(
        initial_policy_epoch=5,
        canary_os="android-root",
        simulate_canary_failure=True,
        min_wave_quorum=1.0,
        autonomy_mode="supervised",
        algorithm="discounted_thompson",
        include_rogue_receipt=True,
        progress_token="tok-v490-test",
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["initial_policy_epoch"] == 5
    assert res["final_policy_epoch"] == 6
    assert res["canary_paused_on_quorum_regression"] is True
    assert res["blast_radius_contained"] is True
    assert res["post_remediation_tuf_replay_blocked"] is True
    assert res["waves_completed"] == 3
    assert len(res["persisted_penalties"]) == 1
    assert res["persisted_penalties"][0]["asn"] == "AS197207-MCI"
    assert res["persisted_penalties"][0]["target_os"] == "android-root"
    # Every single node in the 6-node fleet converged cleanly at epoch 6
    assert len(res["node_epochs_after"]) == 6
    assert all(ep == 6 for ep in res["node_epochs_after"].values())
    assert res["final_fleet_convergence_rate"] == 1.0
    assert res["total_quarantined_receipts"] == 1
    assert res["ledger_rounds_recorded"] == 4
    assert res["ledger_chain_ok"] is True
    assert res["sse_monotonic_ok"] is True
    assert res["sse_frame_count"] == 6
    assert "kdn_v490_rollout_final_convergence_rate 1.0000" in res["prometheus_metrics"]
    assert "kdn_v490_rollout_blast_radius_contained 1" in res["prometheus_metrics"]


def test_v490_mcp_cli_api_sse_and_workbench_section68() -> None:
    # 1. MCP Tool #139 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v490_canary_wave_rollout" in tool_names
    assert len(TOOLS_SCHEMA) >= 139
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v490_canary_wave_rollout",
            {"initial_policy_epoch": 5, "canary_os": "windows", "simulate_canary_failure": True},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["canary_os"] == "windows"
    assert mcp_res["canary_paused_on_quorum_regression"] is True
    assert hasattr(AutonomousBlackoutAgent, "v490_canary_wave_rollout")

    # 2. CLI Subcommand #143
    assert "v490-canary-wave-rollout" in cli.commands
    assert len(cli.commands) >= 143
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v490-canary-wave-rollout", "--initial-policy-epoch", "5", "--canary-os", "linux", "--no-canary-failure"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["final_policy_epoch"] == 5
    assert cli_json["canary_paused_on_quorum_regression"] is False

    # 3. FastAPI JSON, MCP 2026-07-28 SSE, Prometheus & Workbench Section 68
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v490-canary-wave-rollout",
        json={"initial_policy_epoch": 5, "canary_os": "android-root", "simulate_canary_failure": True},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_sse = client.post(
        "/api/v2/mcp/v490-wave-progress-stream",
        json={"initial_policy_epoch": 5, "canary_os": "android-root", "progress_token": "tok-sse-68"},
    )
    assert r_sse.status_code == 200
    assert r_sse.headers.get("mcp-protocol-version") == MCP_STREAMABLE_PROTOCOL_VERSION
    assert "notifications/progress" in r_sse.text
    assert "tok-sse-68" in r_sse.text

    r_prom = client.get("/api/v2/eval/v490-canary-wave-rollout/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v490_rollout_final_convergence_rate" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v490-canary-wave-rollout" in r_ui.text
    assert "68. Canary-Staged Multi-Wave Fleet Rollout" in r_ui.text
