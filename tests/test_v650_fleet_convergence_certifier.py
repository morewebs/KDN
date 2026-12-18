"""
Tests for Project KDN v6.5.0 — Air-Gapped Convergence Proof Aggregator &
Cross-Node Fleet Certification Packager.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3

from click.testing import CliRunner
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import TOOLS_SCHEMA, AutonomousBlackoutAgent, KDNMCPServer
from kdn.probe.v650_fleet_convergence_certifier import (
    DEFAULT_WITNESS_IDS,
    FleetCertificationLedgerStore,
    _pubkey_b64,
    compute_fleet_merkle_root,
    mint_c2sp_witnessed_checkpoint,
    run_v650_fleet_convergence_certifier,
    verify_c2sp_witnessed_checkpoint,
)


def test_v650_end_to_end_three_node_fleet_certification_and_acoustic_failover() -> None:
    res = run_v650_fleet_convergence_certifier(
        fleet_id="kdn-iran-nin-fleet-alpha",
        cutover_epoch=12,
        revocation_epoch=6,
        initial_device_epoch=11,
        node_count=3,
        witness_quorum=2,
        simulate_return_optical_jam=True,
    )
    assert res["ok"] is True
    assert res["version"] == "6.5.0"
    assert res["certified_node_count"] == 3
    assert res["certified_os_targets_total"] == 9
    assert res["return_acoustic_failover_nodes"] == 1
    assert res["c2sp_checkpoint"]["verified_offline"] is True
    assert res["c2sp_checkpoint"]["witness_cosignatures_valid"] == 3
    assert res["slsa_dsse_certificate"]["verified_offline"] is True
    assert res["slsa_dsse_certificate"]["subject_count"] == 12  # 3 nodes + 9 OS targets
    assert res["certification_ledger"]["pragmas"]["journal_mode"] == "wal"
    assert res["certification_ledger"]["chain_verified"] is True
    assert res["security_gates_enforced"] == 5
    assert res["security_gates_total"] == 5
    for gate in res["security_gates"].values():
        assert gate["blocked"] is True
    assert "kdn_v650_fleet_certified 1" in res["prometheus_metrics"]
    assert "kdn_v650_certified_os_targets_total 9" in res["prometheus_metrics"]


def test_v650_ledger_tamper_and_checkpoint_monotonic_consistency(tmp_path) -> None:
    db_path = tmp_path / "fleet_cert.sqlite3"
    store = FleetCertificationLedgerStore(db_path)
    root_v1 = compute_fleet_merkle_root(["a" * 64, "b" * 64])
    store.record_certified_fleet(
        fleet_id="fleet-test",
        origin="kdn.dev/fleet-log/fleet-test",
        fleet_epoch=13,
        tree_size=2,
        root_hash=root_v1,
        cert_sha256="c" * 64,
        witness_count=2,
    )
    ok, msg, count = store.verify_chain()
    assert ok is True
    assert count == 1
    assert msg == "FLEET_LEDGER_CHAIN_VERIFIED"

    # Verify monotonic regression is rejected against persisted view
    log_priv = Ed25519PrivateKey.generate()
    w1, w2 = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    trusted_w = {DEFAULT_WITNESS_IDS[0]: _pubkey_b64(w1), DEFAULT_WITNESS_IDS[1]: _pubkey_b64(w2)}
    regressed_ckpt = mint_c2sp_witnessed_checkpoint(
        origin="kdn.dev/fleet-log/fleet-test",
        tree_size=1,
        fleet_epoch=12,
        root_hash=root_v1,
        log_priv=log_priv,
        witness_signers=[(DEFAULT_WITNESS_IDS[0], w1, None), (DEFAULT_WITNESS_IDS[1], w2, None)],
    )
    v_ok, v_msg, _ = verify_c2sp_witnessed_checkpoint(
        checkpoint=regressed_ckpt,
        trusted_log_pubkey_b64=_pubkey_b64(log_priv),
        trusted_witness_pubkeys=trusted_w,
        witness_quorum=2,
        last_verified_view=store.get_last_checkpoint_view("kdn.dev/fleet-log/fleet-test"),
    )
    assert v_ok is False
    assert "SPLIT_VIEW_CHECKPOINT_ROLLBACK_BLOCKED" in v_msg

    # Tamper SQLite row directly and ensure verify_chain catches it
    conn = sqlite3.connect(str(db_path))
    conn.execute("UPDATE fleet_certification_ledger SET fleet_epoch = 999 WHERE seq = 1;")
    conn.commit()
    conn.close()
    t_ok, t_msg, _ = store.verify_chain()
    assert t_ok is False
    assert "ROW_HASH_TAMPERED" in t_msg


def test_v650_surfaces_mcp_cli_fastapi_prometheus_and_workbench() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (6, 5, 0)

    # MCP #155
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v650_fleet_convergence_certifier" in tool_names
    assert len(TOOLS_SCHEMA) >= 155
    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v650_fleet_convergence_certifier",
            {"node_count": 2, "witness_quorum": 2},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["certified_node_count"] == 2
    assert hasattr(AutonomousBlackoutAgent, "v650_fleet_convergence_certifier")

    # CLI #159
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v650-fleet-convergence-certifier", "--node-count", "1", "--witness-quorum", "2"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_data = json.loads(cli_res.output)
    assert cli_data["ok"] is True
    assert cli_data["certified_node_count"] == 1

    # FastAPI & Prometheus & Workbench Section 84
    client = TestClient(app)
    post_resp = client.post(
        "/api/v2/eval/v650-fleet-convergence-certifier",
        json={"node_count": 2, "witness_quorum": 2},
    )
    assert post_resp.status_code == 200
    assert post_resp.json()["ok"] is True

    prom_resp = client.get("/api/v2/eval/v650-fleet-convergence-certifier/prometheus")
    assert prom_resp.status_code == 200
    assert "kdn_v650_fleet_certified 1" in prom_resp.text

    wb_resp = client.get("/supervised")
    assert wb_resp.status_code == 200
    assert "sec-v650-fleet-convergence-certifier" in wb_resp.text
