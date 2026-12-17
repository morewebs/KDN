"""
Project KDN v4.5.0 — Persistent Cross-Host Ed25519 Fleet Ledger SQLite Store,
Longitudinal Per-ASN / Per-OS Drift Detector & Live Multi-Node Remediation
MCP 2026-07-28 SSE Stream Test Suite (`tests/test_v450_fleet_ledger_store.py`)
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import sqlite3
import zipfile
from pathlib import Path
from typing import Any, Dict

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v400_blackout_drill_runner import run_v400_blackout_drill
from kdn.mcp.v420_live_llm_sse_ledger import MCP_STREAMABLE_PROTOCOL_VERSION
from kdn.mcp.v430_multiturn_ledger_bundle import generate_ed25519_keypair
from kdn.mcp.v450_fleet_ledger_store_sse import (
    FleetQuorumLedger,
    detect_fleet_longitudinal_drift,
    export_signed_fleet_ledger_bundle,
    render_v450_fleet_drift_prometheus,
    run_v450_fleet_ledger_store,
    run_v450_fleet_ledger_store_async,
    stream_fleet_remediation_sse_async,
    verify_signed_fleet_ledger_bundle,
)


@pytest.fixture(scope="module")
def cached_base_drill() -> Dict[str, Any]:
    return run_v400_blackout_drill(
        scenario="iran-phased-nin-blackout-drill",
        target_os="linux",
    )


def _sample_agg(
    *,
    win_rate: float = 1.0,
    android_rate: float = 1.0,
    include_rogue: bool = True,
    quorum_met: bool = True,
) -> Dict[str, Any]:
    nodes = [
        {
            "host_id": "kdn-linux-tehran-01",
            "target_os": "linux",
            "asn": "AS58224-TCI",
            "transport_channel": "fountain-qr",
            "latest_verdict": "DRILL_PASSED",
            "latest_pass_rate": 1.0,
            "degraded": False,
            "head_chain_hash": "a" * 64,
        },
        {
            "host_id": "kdn-win11-isfahan-02",
            "target_os": "windows",
            "asn": "AS31549-Shatel",
            "transport_channel": "lan-mesh-zip",
            "latest_verdict": "DRILL_PASSED" if win_rate >= 0.85 else "DRILL_FAILED",
            "latest_pass_rate": win_rate,
            "degraded": win_rate < 0.85,
            "head_chain_hash": "b" * 64,
        },
        {
            "host_id": "kdn-android-mci-03",
            "target_os": "android-root",
            "asn": "AS197207-MCI",
            "transport_channel": "dtn-mule-zip",
            "latest_verdict": "DRILL_PASSED" if android_rate >= 0.85 else "DRILL_FAILED",
            "latest_pass_rate": android_rate,
            "degraded": android_rate < 0.85,
            "head_chain_hash": "c" * 64,
        },
    ]
    quarantined = (
        [
            {
                "host_id": "kdn-rogue-impostor-99",
                "asn": "AS44244-Irancell",
                "transport_channel": "untrusted-relay",
                "reasons": ["Pinned operator Ed25519 public key mismatch"],
            }
        ]
        if include_rogue
        else []
    )
    degraded = [n for n in nodes if n["degraded"]]
    return {
        "ok": quorum_met,
        "fleet_verdict": "DEGRADED_NODES_REMEDIATION_REQUIRED" if degraded else "FLEET_HEALTHY",
        "nodes_total": len(nodes) + len(quarantined),
        "nodes_verified": len(nodes),
        "nodes_quarantined": len(quarantined),
        "nodes_degraded": len(degraded),
        "quorum_required": 3,
        "quorum_met": quorum_met,
        "verified_nodes": nodes,
        "quarantined_nodes": quarantined,
        "degraded_nodes": degraded,
        "os_matrix": {},
        "asn_matrix": {},
    }


def test_v450_wal_sqlite_ledger_persistence_and_tamper_detection(tmp_path: Path) -> None:
    db_file = tmp_path / "fleet_ledger.sqlite3"
    ledger = FleetQuorumLedger(db_file)
    try:
        r1 = ledger.record_fleet_round(
            round_id="r-01",
            scenario="iran-phased-nin-blackout-drill",
            operator_key_id="op-key-1",
            fleet_agg=_sample_agg(win_rate=1.0, android_rate=1.0, include_rogue=True),
        )
        r2 = ledger.record_fleet_round(
            round_id="r-02",
            scenario="iran-phased-nin-blackout-drill",
            operator_key_id="op-key-1",
            fleet_agg=_sample_agg(win_rate=1.0, android_rate=0.25, include_rogue=False),
        )
        r3 = ledger.record_fleet_round(
            round_id="r-03",
            scenario="iran-phased-nin-blackout-drill",
            operator_key_id="op-key-1",
            fleet_agg=_sample_agg(win_rate=0.5, android_rate=0.25, include_rogue=True),
        )
        assert r1["seq"] == 1 and r2["seq"] == 2 and r3["seq"] == 3
        assert r2["prev_hash"] == r1["entry_hash"]
        assert r3["prev_hash"] == r2["entry_hash"]
    finally:
        ledger.close()

    # Reopen from disk to prove WAL persistence
    reopened = FleetQuorumLedger(db_file)
    try:
        ver = reopened.verify_chain()
        assert ver["ok"] is True
        assert ver["rounds_checked"] == 3
        assert ver["head_seq"] == 3
    finally:
        reopened.close()

    # Silent SQL tampering on seq 2 must trigger hash_mismatch_at_seq:2
    conn = sqlite3.connect(str(db_file))
    conn.execute("UPDATE fleet_rounds SET avg_pass_rate = 0.9999 WHERE seq = 2")
    conn.commit()
    conn.close()

    tampered_ledger = FleetQuorumLedger(db_file)
    try:
        ver_tampered = tampered_ledger.verify_chain()
        assert ver_tampered["ok"] is False
        assert any("hash_mismatch_at_seq:2" in e for e in ver_tampered["errors"])
    finally:
        tampered_ledger.close()

    # Deleting seq 2 must trigger seq_gap_at:3
    conn = sqlite3.connect(str(db_file))
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("DELETE FROM fleet_rounds WHERE seq = 2")
    conn.commit()
    conn.close()

    gap_ledger = FleetQuorumLedger(db_file)
    try:
        ver_gap = gap_ledger.verify_chain()
        assert ver_gap["ok"] is False
        assert any("seq_gap_at:3" in e for e in ver_gap["errors"])
    finally:
        gap_ledger.close()


def test_v450_longitudinal_drift_and_ed25519_bundle_verification() -> None:
    kp_op = generate_ed25519_keypair()
    kp_other = generate_ed25519_keypair()

    ledger = FleetQuorumLedger(":memory:")
    try:
        ledger.record_fleet_round(
            round_id="r-01",
            scenario="iran-phased-nin-blackout-drill",
            operator_key_id=kp_op["key_id"],
            fleet_agg=_sample_agg(win_rate=1.0, android_rate=1.0, include_rogue=True),
        )
        ledger.record_fleet_round(
            round_id="r-02",
            scenario="iran-phased-nin-blackout-drill",
            operator_key_id=kp_op["key_id"],
            fleet_agg=_sample_agg(win_rate=1.0, android_rate=0.25, include_rogue=False),
        )
        ledger.record_fleet_round(
            round_id="r-03",
            scenario="iran-phased-nin-blackout-drill",
            operator_key_id=kp_op["key_id"],
            fleet_agg=_sample_agg(win_rate=0.5, android_rate=0.25, include_rogue=True),
        )

        drift = detect_fleet_longitudinal_drift(ledger)
        assert drift["rounds_analyzed"] == 3
        assert drift["drift_status"] == "PERSISTENT_DEGRADATION_DRIFT"
        assert "AS197207-MCI" in drift["flagged_asns"]
        assert "AS31549-Shatel" in drift["flagged_asns"]
        assert drift["asn_drift"]["AS58224-TCI"]["pass_rate_delta"] == 0.0
        assert drift["asn_drift"]["AS197207-MCI"]["pass_rate_delta"] == -0.75
        assert len(drift["persistent_degraded_hosts"]) == 1
        assert drift["persistent_degraded_hosts"][0]["host_id"] == "kdn-android-mci-03"
        assert drift["quarantine_events_total"] == 2

        bundle = export_signed_fleet_ledger_bundle(
            ledger,
            operator_private_key_pem=kp_op["private_key_pem"],
            fleet_id="test-fleet",
        )
        zip_bytes = base64.b64decode(bundle["zip_bytes_b64"])
        ver_ok = verify_signed_fleet_ledger_bundle(
            zip_bytes, pinned_pubkey_pem=kp_op["public_key_pem"]
        )
        assert ver_ok["ok"] is True
        assert ver_ok["rounds_verified"] == 3

        # Wrong pinned key fails closed
        ver_wrong_key = verify_signed_fleet_ledger_bundle(
            zip_bytes, pinned_pubkey_pem=kp_other["public_key_pem"]
        )
        assert ver_wrong_key["ok"] is False
        assert ver_wrong_key["pinned_key_matched"] is False

        # Tampering with fleet_ledger_dump.json inside the zip fails closed
        buf = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(
            buf, "w", compression=zipfile.ZIP_DEFLATED
        ) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename == "fleet_ledger_dump.json":
                    data = data.replace(b"test-fleet", b"evil-fleet")
                zout.writestr(item, data)
        ver_tampered = verify_signed_fleet_ledger_bundle(
            buf.getvalue(), pinned_pubkey_pem=kp_op["public_key_pem"]
        )
        assert ver_tampered["ok"] is False
        assert ver_tampered["dump_digest_valid"] is False

        prom = render_v450_fleet_drift_prometheus(drift, ledger.verify_chain())
        assert "kdn_v450_fleet_ledger_rounds_total 3" in prom
        assert 'kdn_v450_asn_pass_rate_delta{asn="AS197207-MCI"} -0.7500' in prom
    finally:
        ledger.close()


def test_v450_mcp_2026_07_28_sse_remediation_stream() -> None:
    degraded = [
        {
            "host_id": "kdn-win11-isfahan-02",
            "target_os": "windows",
            "latest_scenario": "iran-phased-nin-blackout-drill",
            "latest_verdict": "DRILL_FAILED",
            "latest_pass_rate": 0.5,
        },
        {
            "host_id": "kdn-android-mci-03",
            "target_os": "android-root",
            "latest_scenario": "iran-phased-nin-blackout-drill",
            "latest_verdict": "DRILL_FAILED",
            "latest_pass_rate": 0.25,
        },
    ]
    res = asyncio.run(
        stream_fleet_remediation_sse_async(
            degraded,
            backend="ollama",
            progress_token="tok-v450-test",
        )
    )
    assert res["ok"] is True
    assert res["protocol_version"] == MCP_STREAMABLE_PROTOCOL_VERSION
    assert res["hosts_remediated"] == 2
    assert res["stream_closed"] is True
    frames = res["sse_frames"]
    assert len(frames) == 6  # 1 init + 2*2 per host + 1 final JSON-RPC response

    progress_vals = []
    for frame in frames[:-1]:
        assert frame.startswith("event: message\ndata: ")
        payload = json.loads(frame.split("data: ", 1)[1].strip())
        assert payload["method"] == "notifications/progress"
        assert payload["params"]["progressToken"] == "tok-v450-test"
        progress_vals.append(payload["params"]["progress"])
    assert progress_vals == sorted(progress_vals) and len(set(progress_vals)) == len(progress_vals)

    final_rpc = json.loads(frames[-1].split("data: ", 1)[1].strip())
    assert "result" in final_rpc
    assert final_rpc["result"]["hosts_remediated"] == 2


def test_v450_end_to_end_orchestrator_mcp_cli_api_and_workbench(
    cached_base_drill: Dict[str, Any],
) -> None:
    # 1. Orchestrator
    res = run_v450_fleet_ledger_store(
        rounds=3,
        simulate_asn_drift=True,
        include_rogue_node=True,
        auto_remediate=True,
        base_drill_override=cached_base_drill,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["rounds_recorded"] == 3
    assert res["chain_verification"]["ok"] is True
    assert res["signed_bundle"]["verification"]["ok"] is True
    assert res["longitudinal_drift"]["drift_status"] == "PERSISTENT_DEGRADATION_DRIFT"
    assert res["remediation_sse"]["hosts_remediated"] == 2

    # 2. MCP Tool #135 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v450_fleet_ledger_store" in tool_names
    assert len(TOOLS_SCHEMA) >= 135
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v450_fleet_ledger_store",
            {"rounds": 2, "auto_remediate": False},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["rounds_recorded"] == 2
    assert hasattr(AutonomousBlackoutAgent, "v450_fleet_ledger_store")

    # 3. CLI Subcommand #139
    assert "v450-fleet-ledger-store" in cli.commands
    assert len(cli.commands) >= 139
    runner = CliRunner()
    cli_res = runner.invoke(
        cli, ["v450-fleet-ledger-store", "--rounds", "2", "--no-auto-remediate"]
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True

    # 4. FastAPI JSON, SSE Stream, Prometheus & Workbench Section 64
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v450-fleet-ledger-store",
        json={"rounds": 2, "auto_remediate": False},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_sse = client.post(
        "/api/v2/mcp/v450-fleet-remediate-stream",
        json={"rounds": 2, "progress_token": "tok-http-sse"},
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert r_sse.headers.get("mcp-protocol-version") == MCP_STREAMABLE_PROTOCOL_VERSION
    assert "notifications/progress" in r_sse.text
    assert "tok-http-sse" in r_sse.text

    r_prom = client.get("/api/v2/eval/v450-fleet-ledger-store/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v450_fleet_ledger_rounds_total" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v450-fleet-ledger-store" in r_ui.text
    assert "64. Persistent Fleet Ledger SQLite Store" in r_ui.text
