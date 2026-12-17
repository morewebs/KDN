"""
Project KDN v5.0.0 — Ed25519-Signed Control-Plane State Snapshot Exporter,
Air-Gapped Standby Cold-Boot Recovery & Anti-Rollback Replay Verifier Test Suite
(`tests/test_v500_control_plane_recovery.py`)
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
from kdn.mcp.v430_multiturn_ledger_bundle import generate_ed25519_keypair
from kdn.mcp.v450_fleet_ledger_store_sse import FleetQuorumLedger
from kdn.router.v490_canary_wave_rollout import BanditPenaltyStore
from kdn.router.v500_control_plane_recovery import (
    export_control_plane_snapshot_zip,
    run_v500_control_plane_recovery,
    sqlite_wal_hot_backup,
    verify_and_restore_control_plane_snapshot,
)


def test_v500_wal_hot_backup_and_cve_2025_2888_cache_poisoning_guard(tmp_path: Path) -> None:
    keys = generate_ed25519_keypair()
    pen_db = str(tmp_path / "penalties.sqlite3")
    led_db = str(tmp_path / "ledger.sqlite3")
    pen_store = BanditPenaltyStore(db_path=pen_db)
    ledger = FleetQuorumLedger(db_path=led_db)
    try:
        pen_store.record_penalty(
            asn="AS197207-MCI",
            target_os="android-root",
            carrier="xhttp-dual",
            epoch=6,
            reason="CANARY_POST_CUTOVER_HEALTH_ROLLBACK",
        )
        ledger.record_fleet_round(
            round_id="v500-unit-round",
            scenario="unit_snapshot_test",
            operator_key_id=keys.get("key_id", "kdn-v500-test"),
            fleet_agg={
                "quorum_ok": True,
                "quorum_required": 1,
                "verified_peers": 6,
                "quarantined_peers": 0,
                "hosts": [
                    {
                        "host_id": "android-1",
                        "os": "android-root",
                        "asn": "AS197207-MCI",
                        "ok": True,
                        "pass_rate": 1.0,
                    }
                ],
            },
        )

        hot_bak = sqlite_wal_hot_backup(pen_store._conn, str(tmp_path / "hot_bak.sqlite3"))
        assert hot_bak["ok"] is True
        assert hot_bak["quick_check"] == "ok"
        assert len(hot_bak["sha256"]) == 64

        snap6 = str(tmp_path / "snap_epoch6.zip")
        snap5 = str(tmp_path / "snap_epoch5.zip")
        exp6 = export_control_plane_snapshot_zip(
            penalty_store=pen_store,
            ledger=ledger,
            rollout_summary={"canary_os": "android-root", "node_epochs_after": {"n1": 6}},
            operator_private_key_pem=keys["private_key_pem"],
            snapshot_epoch=6,
            output_zip_path=snap6,
        )
        assert exp6["ok"] is True
        assert exp6["penalty_count"] == 1
        assert exp6["ledger_round_count"] == 1

        # Also sign an older epoch=5 snapshot
        exp5 = export_control_plane_snapshot_zip(
            penalty_store=pen_store,
            ledger=ledger,
            rollout_summary={"canary_os": "android-root", "node_epochs_after": {"n1": 5}},
            operator_private_key_pem=keys["private_key_pem"],
            snapshot_epoch=5,
            output_zip_path=snap5,
        )
        assert exp5["ok"] is True
    finally:
        pen_store.close()
        ledger.close()

    standby_dir = tmp_path / "standby"
    restored = verify_and_restore_control_plane_snapshot(
        zip_path=snap6,
        pinned_pubkey_pem=keys["public_key_pem"],
        standby_dir=str(standby_dir),
        standby_min_epoch=1,
    )
    assert restored["ok"] is True
    assert restored["quick_check_ok"] is True
    assert restored["penalties_reconciled"] is True
    assert restored["ledger_chain_ok"] is True
    assert restored["ledger_reconciled"] is True
    assert restored["restored_penalty_count"] == 1

    # CVE-2025-2888 guard: replay epoch=5 against standby_min_epoch=6 must fail in memory
    stale = verify_and_restore_control_plane_snapshot(
        zip_path=snap5,
        pinned_pubkey_pem=keys["public_key_pem"],
        standby_dir=str(standby_dir),
        standby_min_epoch=6,
    )
    assert stale["ok"] is False
    assert stale["error_code"] == "TUF_SNAPSHOT_ROLLBACK_REJECTED"
    assert stale["cache_poisoning_prevented"] is True


def test_v500_end_to_end_standby_cold_boot_and_acoustic_failover() -> None:
    res = run_v500_control_plane_recovery(
        initial_policy_epoch=5,
        canary_os="android-root",
        simulate_canary_failure=True,
        simulate_optical_jam=False,
        optical_drop_rate=0.2,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["snapshot_epoch"] == 6
    assert res["cold_boot_ok"] is True
    assert res["airgap_sync_ok"] is True
    assert res["cold_boot_restore"]["quick_check_ok"] is True
    assert res["cold_boot_restore"]["penalties_reconciled"] is True
    assert res["cold_boot_restore"]["ledger_chain_ok"] is True
    assert res["cold_boot_restore"]["ledger_reconciled"] is True
    assert len(res["cold_boot_restore"]["os_scripts_restored"]) == 3
    assert res["tamper_rejected"] is True
    assert res["stale_rollback_rejected"] is True
    assert res["cache_poisoning_prevented"] is True
    assert res["standby_state_unmodified_after_rollback_attack"] is True
    assert "kdn_v500_recovery_cold_boot_ok 1" in res["prometheus_metrics"]

    # Optical jam forces failover to Acoustic-FSK WAV channel
    res_jam = run_v500_control_plane_recovery(
        initial_policy_epoch=5,
        canary_os="windows",
        simulate_canary_failure=True,
        simulate_optical_jam=True,
        acoustic_profile="audible",
    )
    assert res_jam["ok"] is True
    assert res_jam["airgap_sync"]["optical_jam_simulated"] is True
    assert "acoustic" in str(res_jam["airgap_sync"]["channel_used"]).lower()


def test_v500_mcp_cli_api_and_workbench_section69() -> None:
    # 1. MCP Tool #140 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v500_control_plane_recovery" in tool_names
    assert len(TOOLS_SCHEMA) >= 140
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v500_control_plane_recovery",
            {"initial_policy_epoch": 5, "canary_os": "linux", "simulate_canary_failure": True},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["canary_os"] == "linux"
    assert hasattr(AutonomousBlackoutAgent, "v500_control_plane_recovery")

    # 2. CLI Subcommand #144
    assert "v500-control-plane-recovery" in cli.commands
    assert len(cli.commands) >= 144
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v500-control-plane-recovery", "--initial-policy-epoch", "5", "--canary-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["cold_boot_ok"] is True

    # 3. FastAPI JSON, Prometheus & Workbench Section 69
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v500-control-plane-recovery",
        json={"initial_policy_epoch": 5, "canary_os": "android-root", "simulate_canary_failure": True},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v500-control-plane-recovery/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v500_recovery_cold_boot_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v500-control-plane-recovery" in r_ui.text
    assert "69. Ed25519 Control-Plane Snapshot" in r_ui.text
