"""
Project KDN v4.4.0 Tests — Multi-Host Ed25519-Signed Drill-Ledger Fleet
Aggregator, Air-Gapped Fountain-QR / Acoustic-FSK Sync & Autonomous Remediation
"""

from __future__ import annotations

import asyncio
import base64
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v420_live_llm_sse_ledger import SignedDrillLedger
from kdn.mcp.v430_multiturn_ledger_bundle import (
    export_signed_ledger_snapshot,
    generate_ed25519_keypair,
)
from kdn.mcp.v440_fleet_ledger_airgap_remediator import (
    AIRGAP_LEDGER_RECEIPT_SCHEMA,
    aggregate_signed_ledger_fleet,
    build_airgap_ledger_receipt_capsule,
    remediate_degraded_fleet_nodes_async,
    render_fleet_ledger_prometheus,
    run_v440_fleet_ledger_airgap,
    sync_snapshot_over_airgap,
    verify_airgap_ledger_receipt_capsule,
)
from kdn.mcp.v400_blackout_drill_runner import run_v400_blackout_drill


_BASE_DRILL_CACHE: dict = {}


def _make_signed_snapshot(
    *,
    host_id: str,
    target_os: str,
    private_key_pem: str,
    verdict: str = "DRILL_PASSED",
    steps_passed: int = 5,
    steps_total: int = 5,
) -> tuple[bytes, dict]:
    if "base" not in _BASE_DRILL_CACHE:
        _BASE_DRILL_CACHE["base"] = run_v400_blackout_drill(
            scenario="iran-phased-nin-blackout-drill", target_os="linux"
        )
    base = _BASE_DRILL_CACHE["base"]
    transcript = base["audit_transcript"]
    ledger = SignedDrillLedger(":memory:")
    try:
        ledger.record_drill(
            run_id=f"{host_id}-run-1",
            scenario="iran-phased-nin-blackout-drill",
            target_os=target_os,
            backend="ollama",
            model="qwen3:8b",
            verdict=verdict,
            steps_passed=steps_passed,
            steps_total=steps_total,
            transcript_jsonl=str(transcript["jsonl"]),
            transcript_hmac=str(transcript["hmac_sha256"]),
        )
        snap = export_signed_ledger_snapshot(
            ledger,
            host_id=host_id,
            target_os=target_os,
            private_key_pem=private_key_pem,
        )
    finally:
        ledger.close()
    return base64.b64decode(snap["zip_bytes_b64"]), snap


def test_airgap_receipt_capsule_verify_and_rejects_tamper_or_wrong_key() -> None:
    kp_op = generate_ed25519_keypair()
    kp_rogue = generate_ed25519_keypair()
    _, snap = _make_signed_snapshot(
        host_id="kdn-linux-01",
        target_os="linux",
        private_key_pem=kp_op["private_key_pem"],
    )

    capsule = build_airgap_ledger_receipt_capsule(
        snap,
        private_key_pem=kp_op["private_key_pem"],
        latest_verdict="DRILL_PASSED",
        latest_pass_rate=1.0,
    )
    ok_res = verify_airgap_ledger_receipt_capsule(
        capsule,
        pinned_pubkey_pem=kp_op["public_key_pem"],
        expected_zip_sha256=snap["zip_sha256"],
    )
    assert ok_res["ok"] is True
    assert ok_res["signature_valid"] is True
    assert ok_res["payload"]["s"] == AIRGAP_LEDGER_RECEIPT_SCHEMA
    assert ok_res["payload"]["h"] == "kdn-linux-01"

    # Wrong pinned public key must fail closed
    wrong_key = verify_airgap_ledger_receipt_capsule(
        capsule,
        pinned_pubkey_pem=kp_rogue["public_key_pem"],
        expected_zip_sha256=snap["zip_sha256"],
    )
    assert wrong_key["ok"] is False
    assert wrong_key["signature_valid"] is False

    # Zip SHA-256 mismatch must fail closed
    wrong_hash = verify_airgap_ledger_receipt_capsule(
        capsule,
        pinned_pubkey_pem=kp_op["public_key_pem"],
        expected_zip_sha256="0" * 64,
    )
    assert wrong_hash["ok"] is False

    # 1-byte tamper must fail closed
    tampered = bytearray(capsule)
    tampered[-1] ^= 0xFF
    bad_res = verify_airgap_ledger_receipt_capsule(
        bytes(tampered),
        pinned_pubkey_pem=kp_op["public_key_pem"],
        expected_zip_sha256=snap["zip_sha256"],
    )
    assert bad_res["ok"] is False


def test_sync_snapshot_over_airgap_fountain_qr_and_acoustic_profiles() -> None:
    kp_op = generate_ed25519_keypair()
    raw_zip, snap = _make_signed_snapshot(
        host_id="kdn-linux-airgap",
        target_os="linux",
        private_key_pem=kp_op["private_key_pem"],
    )

    # Fountain-QR with 25% drop rate + rogue mixed-session droplet rejection
    fq = sync_snapshot_over_airgap(
        raw_zip,
        snap,
        private_key_pem=kp_op["private_key_pem"],
        pinned_pubkey_pem=kp_op["public_key_pem"],
        channel="fountain-qr",
        drop_rate=0.25,
    )
    assert fq["ok"] is True
    assert fq["reconstructed_zip_bytes"] == raw_zip
    assert fq["fountain_qr"]["rogue_droplet_rejected"] is True
    assert fq["fountain_qr"]["ed25519_snapshot_verified"] is True
    assert fq["fountain_qr"]["sample_droplet_svg_bytes"] > 100
    assert fq["acoustic_fsk"] is None

    # Acoustic-FSK audible + ultrasound profiles
    for profile in ("audible", "ultrasound"):
        ac = sync_snapshot_over_airgap(
            raw_zip,
            snap,
            private_key_pem=kp_op["private_key_pem"],
            pinned_pubkey_pem=kp_op["public_key_pem"],
            channel="acoustic-fsk",
            acoustic_profile=profile,
            noise_stddev=0.03,
        )
        assert ac["ok"] is True
        assert ac["fountain_qr"] is None
        assert ac["acoustic_fsk"]["profile"] == profile
        assert ac["acoustic_fsk"]["ed25519_receipt_verified"] is True
        assert ac["acoustic_fsk"]["tamper_rejected"] is True
        assert ac["acoustic_fsk"]["total_wav_bytes"] > 1000


def test_aggregate_signed_ledger_fleet_quorum_quarantine_and_byzantine_alert() -> None:
    kp_op = generate_ed25519_keypair()
    kp_rogue = generate_ed25519_keypair()

    z_linux, _ = _make_signed_snapshot(
        host_id="node-linux", target_os="linux", private_key_pem=kp_op["private_key_pem"]
    )
    z_win, _ = _make_signed_snapshot(
        host_id="node-win", target_os="windows", private_key_pem=kp_op["private_key_pem"]
    )
    z_android, _ = _make_signed_snapshot(
        host_id="node-android",
        target_os="android-root",
        private_key_pem=kp_op["private_key_pem"],
        verdict="DRILL_FAILED",
        steps_passed=1,
        steps_total=5,
    )
    z_rogue, _ = _make_signed_snapshot(
        host_id="node-rogue", target_os="linux", private_key_pem=kp_rogue["private_key_pem"]
    )

    # 4 nodes, 1 rogue -> q = ceil((4 + 1 + 1) / 2) = 3; verified = 3 -> quorum met
    agg = aggregate_signed_ledger_fleet(
        [
            {"host_id": "node-linux", "asn": "AS58224", "zip_bytes": z_linux},
            {"host_id": "node-win", "asn": "AS31549", "zip_bytes": z_win},
            {"host_id": "node-android", "asn": "AS197207", "zip_bytes": z_android},
            {"host_id": "node-rogue", "asn": "AS44244", "zip_bytes": z_rogue},
        ],
        pinned_pubkey_pem=kp_op["public_key_pem"],
    )
    assert agg["ok"] is True
    assert agg["quorum_met"] is True
    assert agg["quorum_required"] == 3
    assert agg["nodes_verified"] == 3
    assert agg["nodes_quarantined"] == 1
    assert agg["nodes_degraded"] == 1
    assert agg["fleet_verdict"] == "DEGRADED_NODES_REMEDIATION_REQUIRED"
    assert set(agg["os_matrix"].keys()) == {"linux", "windows", "android-root"}
    assert "AS197207" in agg["asn_matrix"]

    prom = render_fleet_ledger_prometheus(agg)
    assert "kdn_v440_fleet_quorum_met 1" in prom
    assert 'kdn_v440_host_pass_rate{host="node-android",os="android-root",asn="AS197207"}' in prom

    # Byzantine alert: 2 bad nodes out of 3 -> q = ceil((3 + 2 + 1)/2) = 3; verified = 1 -> fail
    bad_agg = aggregate_signed_ledger_fleet(
        [
            {"host_id": "node-linux", "asn": "AS58224", "zip_bytes": z_linux},
            {"host_id": "node-rogue", "asn": "AS44244", "zip_bytes": z_rogue},
            {"host_id": "node-missing", "asn": "AS0"},
        ],
        pinned_pubkey_pem=kp_op["public_key_pem"],
    )
    assert bad_agg["ok"] is False
    assert bad_agg["quorum_met"] is False
    assert bad_agg["fleet_verdict"] == "QUORUM_FAILED_BYZANTINE_ALERT"


def test_remediate_degraded_fleet_nodes_async() -> None:
    rems = asyncio.run(
        remediate_degraded_fleet_nodes_async(
            [
                {
                    "host_id": "kdn-android-mci-03",
                    "target_os": "android-root",
                    "latest_scenario": "iran-phased-nin-blackout-drill",
                    "latest_verdict": "DRILL_FAILED",
                    "latest_pass_rate": 0.2,
                }
            ],
            backend="ollama",
            max_turns=4,
        )
    )
    assert len(rems) == 1
    assert rems[0]["host_id"] == "kdn-android-mci-03"
    assert rems[0]["target_os"] == "android-root"
    assert rems[0]["remediation_ok"] is True
    assert rems[0]["sse_frames_count"] >= 2
    assert rems[0]["rollback_plan"]["target_os"] == "android-root"


def test_end_to_end_v440_orchestrator_mcp_cli_routes_and_workbench() -> None:
    # 1. End-to-end orchestrator
    res = run_v440_fleet_ledger_airgap(
        backend="ollama",
        airgap_channel="both",
        acoustic_profile="audible",
        include_rogue_node=True,
        include_degraded_node=True,
        auto_remediate=True,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["airgap_sync"]["ok"] is True
    assert res["fleet_aggregation"]["nodes_verified"] == 3
    assert res["fleet_aggregation"]["nodes_quarantined"] == 1
    assert res["fleet_aggregation"]["nodes_degraded"] == 1
    assert len(res["remediations"]) == 1
    assert res["remediations"][0]["remediation_ok"] is True
    assert "kdn_v440_fleet_nodes_total 4" in res["prometheus_metrics"]
    assert len(res["references"]) >= 4

    # 2. MCP Tool #134 & Agent SDK
    assert len(TOOLS_SCHEMA) == 134
    assert any(t["name"] == "kdn_v440_fleet_ledger_airgap" for t in TOOLS_SCHEMA)
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v440_fleet_ledger_airgap",
            {"airgap_channel": "fountain-qr", "auto_remediate": True},
        )
    )
    assert mcp_res["ok"] is True
    agent = AutonomousBlackoutAgent()
    sdk_res = asyncio.run(
        agent.v440_fleet_ledger_airgap(airgap_channel="acoustic-fsk", auto_remediate=False)
    )
    assert sdk_res["ok"] is True
    assert sdk_res["remediations"] == []

    # 3. CLI Subcommand #138
    assert len(cli.commands) == 138
    assert "v440-fleet-ledger-airgap" in cli.commands
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v440-fleet-ledger-airgap", "--airgap-channel", "fountain-qr", "--no-auto-remediate"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_data = json.loads(cli_res.output)
    assert cli_data["ok"] is True
    assert cli_data["version"] == kdn.__version__

    # 4. FastAPI JSON + Prometheus routes + Workbench Section 63
    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/eval/v440-fleet-ledger-airgap",
        json={"airgap_channel": "both", "acoustic_profile": "audible", "auto_remediate": True},
    )
    assert api_resp.status_code == 200
    body = api_resp.json()
    assert body["ok"] is True
    assert body["version"] == kdn.__version__

    prom_resp = client.get("/api/v2/eval/v440-fleet-ledger-airgap/prometheus")
    assert prom_resp.status_code == 200
    assert "kdn_v440_fleet_nodes_total 4" in prom_resp.text

    wb_resp = client.get("/supervised")
    assert wb_resp.status_code == 200
    assert "sec-v440-fleet-ledger-airgap" in wb_resp.text
    assert "fleet_ledger_airgap_v440" in wb_resp.text
