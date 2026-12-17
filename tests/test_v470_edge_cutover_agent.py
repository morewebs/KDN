"""
Project KDN v4.7.0 — Edge-Node Offline Cutover Applier, Dual-Channel
(Fountain-QR + Acoustic-FSK) Bundle Sync & Auto-Rollback Receipt Engine
Test Suite (`tests/test_v470_edge_cutover_agent.py`)
"""

from __future__ import annotations

import asyncio
import base64
import json
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v430_multiturn_ledger_bundle import generate_ed25519_keypair
from kdn.router.v460_drift_bandit_cutover import (
    package_signed_cutover_bundle,
    recompile_bandit_policy_from_drift,
    synthesize_os_cutover_artifacts,
)
from kdn.router.v470_edge_cutover_agent import (
    EdgeEpochStore,
    aggregate_edge_cutover_receipts,
    apply_cutover_bundle_on_edge_async,
    ingest_airgap_cutover_dual_channel,
    run_v470_edge_cutover_agent,
    sign_edge_cutover_receipt,
    verify_edge_cutover_receipt,
)


def _build_signed_bundle(epoch: int, op_priv_pem: str):
    drift = {
        "drift_status": "PERSISTENT_DEGRADATION_DRIFT",
        "rounds_analyzed": 3,
        "asn_drift": {
            "AS31549-Shatel": {"pass_rate_delta": -0.5, "latest_pass_rate": 0.5, "degraded_rounds": 1},
            "AS58224-TCI": {"pass_rate_delta": 0.0, "latest_pass_rate": 1.0, "degraded_rounds": 0},
            "AS197207-MCI": {"pass_rate_delta": -0.75, "latest_pass_rate": 0.25, "degraded_rounds": 2},
        },
    }
    policy = recompile_bandit_policy_from_drift(drift, policy_epoch=epoch)
    artifacts = synthesize_os_cutover_artifacts(policy)
    return package_signed_cutover_bundle(policy, artifacts, operator_private_key_pem=op_priv_pem)


def test_v470_dual_channel_sync_and_optical_jam_acoustic_failover() -> None:
    op_kp = generate_ed25519_keypair()
    bundle = _build_signed_bundle(epoch=4, op_priv_pem=op_kp["private_key_pem"])

    # Both channels healthy -> selects fountain-qr, acoustic also verified
    res_both = ingest_airgap_cutover_dual_channel(
        bundle,
        operator_private_key_pem=op_kp["private_key_pem"],
        pinned_pubkey_pem=op_kp["public_key_pem"],
        optical_drop_rate=0.20,
        acoustic_noise_stddev=0.015,
        simulate_optical_jam=False,
    )
    assert res_both["ok"] is True
    assert res_both["selected_channel"] == "fountain-qr"
    assert res_both["failover_used"] is False
    assert res_both["optical"]["ok"] is True
    assert res_both["acoustic"]["ok"] is True

    # Optical channel jammed -> automatic failover to Acoustic-FSK WAV
    res_jam = ingest_airgap_cutover_dual_channel(
        bundle,
        operator_private_key_pem=op_kp["private_key_pem"],
        pinned_pubkey_pem=op_kp["public_key_pem"],
        acoustic_noise_stddev=0.015,
        simulate_optical_jam=True,
    )
    assert res_jam["ok"] is True
    assert res_jam["selected_channel"] == "acoustic-fsk"
    assert res_jam["failover_used"] is True
    assert res_jam["optical"]["ok"] is False
    assert res_jam["acoustic"]["ok"] is True


def test_v470_persistent_epoch_store_auto_rollback_and_receipt_quarantine(tmp_path: Path) -> None:
    op_kp = generate_ed25519_keypair()
    node_win_kp = generate_ed25519_keypair()
    node_and_kp = generate_ed25519_keypair()
    rogue_kp = generate_ed25519_keypair()

    b_epoch3 = _build_signed_bundle(epoch=3, op_priv_pem=op_kp["private_key_pem"])
    b_epoch2 = _build_signed_bundle(epoch=2, op_priv_pem=op_kp["private_key_pem"])
    zip_e3 = base64.b64decode(b_epoch3["zip_bytes_b64"])
    zip_e2 = base64.b64decode(b_epoch2["zip_bytes_b64"])

    db_file = str(tmp_path / "edge_epoch.sqlite3")
    store = EdgeEpochStore(db_path=db_file)
    try:
        # 1. Windows node applies epoch 3 cleanly
        res_win = asyncio.run(
            apply_cutover_bundle_on_edge_async(
                node_id="win-shatel-01",
                target_os="windows",
                asn="AS31549-Shatel",
                zip_bytes=zip_e3,
                pinned_pubkey_pem=op_kp["public_key_pem"],
                epoch_store=store,
                node_private_key_pem=node_win_kp["private_key_pem"],
                autonomy_mode="supervised",
            )
        )
        assert res_win["ok"] is True
        assert res_win["cutover_outcome"] == "APPLIED_VERIFIED"
        assert res_win["rollback_executed"] is False
        assert store.get_min_epoch("win-shatel-01") == 3

        # 2. Replaying stale epoch 2 bundle MUST be rejected by persistent TUF store
        res_stale = asyncio.run(
            apply_cutover_bundle_on_edge_async(
                node_id="win-shatel-01",
                target_os="windows",
                asn="AS31549-Shatel",
                zip_bytes=zip_e2,
                pinned_pubkey_pem=op_kp["public_key_pem"],
                epoch_store=store,
                node_private_key_pem=node_win_kp["private_key_pem"],
                autonomy_mode="supervised",
            )
        )
        assert res_stale["ok"] is False
        assert res_stale["cutover_outcome"] == "REJECTED"
        assert res_stale["verification"]["rollback_guard_ok"] is False

        # 3. Rooted Android node with post-cutover health failure MUST auto-rollback
        res_and = asyncio.run(
            apply_cutover_bundle_on_edge_async(
                node_id="and-mci-01",
                target_os="android-root",
                asn="AS197207-MCI",
                zip_bytes=zip_e3,
                pinned_pubkey_pem=op_kp["public_key_pem"],
                epoch_store=store,
                node_private_key_pem=node_and_kp["private_key_pem"],
                autonomy_mode="supervised",
                simulate_post_cutover_failure=True,
            )
        )
        assert res_and["ok"] is False
        assert res_and["cutover_outcome"] == "ROLLED_BACK_ON_HEALTH_FAILURE"
        assert res_and["rollback_executed"] is True
        assert res_and["rollback_script_path"] == "android-root/rollback_cutover_su.sh"
        # Failed cutover must NOT advance min_policy_epoch
        assert store.get_min_epoch("and-mci-01") == 1

        # 4. Receipt verification & fleet aggregator quarantine rogue receipt
        ver_win = verify_edge_cutover_receipt(
            res_win["receipt"], expected_node_pubkey_pem=node_win_kp["public_key_pem"]
        )
        assert ver_win["ok"] is True

        rogue_receipt = sign_edge_cutover_receipt(
            {"node_id": "win-shatel-01", "target_os": "windows", "cutover_outcome": "APPLIED_VERIFIED"},
            node_private_key_pem=rogue_kp["private_key_pem"],
        )
        agg = aggregate_edge_cutover_receipts(
            [res_win["receipt"], res_and["receipt"], rogue_receipt],
            trusted_node_pubkeys={
                "win-shatel-01": node_win_kp["public_key_pem"],
                "and-mci-01": node_and_kp["public_key_pem"],
            },
        )
        assert agg["verified_count"] == 2
        assert agg["applied_count"] == 1
        assert agg["rolled_back_count"] == 1
        assert agg["quarantined_count"] == 1
    finally:
        store.close()


def test_v470_end_to_end_orchestrator_mcp_cli_api_and_workbench() -> None:
    # 1. End-to-end orchestrator with optical jam failover + Android health-failure rollback
    res = run_v470_edge_cutover_agent(
        policy_epoch=3,
        autonomy_mode="supervised",
        simulate_optical_jam=True,
        simulate_health_failure_os="android-root",
        include_rogue_receipt=True,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["dual_channel_sync"]["selected_channel"] == "acoustic-fsk"
    assert res["dual_channel_sync"]["failover_used"] is True
    assert res["tuf_replay_blocked"] is True
    assert res["fleet_convergence"]["applied_count"] == 2
    assert res["fleet_convergence"]["rolled_back_count"] == 1
    assert res["fleet_convergence"]["quarantined_count"] == 1
    assert "kdn_v470_edge_tuf_rollback_blocked 1" in res["prometheus_metrics"]

    # 2. MCP Tool #137 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v470_edge_cutover_agent" in tool_names
    assert len(TOOLS_SCHEMA) >= 137
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v470_edge_cutover_agent",
            {"policy_epoch": 3, "autonomy_mode": "supervised"},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v470_edge_cutover_agent")

    # 3. CLI Subcommand #141
    assert "v470-edge-cutover-agent" in cli.commands
    assert len(cli.commands) >= 141
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["v470-edge-cutover-agent", "--policy-epoch", "3"])
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True

    # 4. FastAPI JSON, Prometheus & Workbench Section 66
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v470-edge-cutover-agent",
        json={"policy_epoch": 3, "autonomy_mode": "supervised", "simulate_optical_jam": False},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v470-edge-cutover-agent/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v470_edge_cutover_convergence_rate" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v470-edge-cutover-agent" in r_ui.text
    assert "66. Edge-Node Offline Cutover Applier" in r_ui.text
