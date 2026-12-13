"""
Tests for Project KDN v2.4.0:
Encrypted Offline DTN Store-and-Forward Spool + Multi-Peer Gossip Sync & Opportunistic Egress Drain.
"""

from __future__ import annotations

import time
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers import (
    DTNSpoolStore,
    EncryptedDTNBundle,
    MeshNode,
    open_dtn_payload,
    run_live_dtn_mesh_sync_test,
    seal_dtn_payload,
)
from kdn.cli.main import cli
from kdn.crypto import CryptoError, KeyPair
from kdn.gui.app import app as gui_app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


def test_version_and_tool_count_v24() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 4, 0)
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert len(tool_names) >= 24
    assert "kdn_live_dtn_mesh_sync" in tool_names


def test_sealed_dtn_aead_roundtrip_and_tamper_rejection() -> None:
    recipient = KeyPair.generate()
    wrong_mule = KeyPair.generate()
    aad = b"bid123|nodeA|exit|1700000000|86400|urgent"
    plaintext = b"SOS: NIN blackout active in Tehran; routing via mesh mule."

    eph_hex, nonce_hex, ct_hex = seal_dtn_payload(recipient.public_bytes, plaintext, aad)
    recovered = open_dtn_payload(recipient, eph_hex, nonce_hex, ct_hex, aad)
    assert recovered == plaintext

    # Wrong recipient key must fail
    with pytest.raises(CryptoError):
        open_dtn_payload(wrong_mule, eph_hex, nonce_hex, ct_hex, aad)

    # Tampered AAD (header modification) must fail
    with pytest.raises(CryptoError):
        open_dtn_payload(recipient, eph_hex, nonce_hex, ct_hex, b"tampered|aad")


def test_dtn_spool_disk_persistence_and_dedup_guards(tmp_path: Path) -> None:
    recipient = KeyPair.generate()
    spool_dir = tmp_path / "spool_a"
    store = DTNSpoolStore(spool_dir=spool_dir)

    b_bulk = store.enqueue_sealed("nodeA", "exit", recipient.public_bytes, b"bulk-msg", priority="bulk")
    b_urgent = store.enqueue_sealed("nodeA", "exit", recipient.public_bytes, b"urgent-msg", priority="urgent")
    assert (spool_dir / "spool.json").exists()

    # Priority ordering: urgent before bulk
    ordered = store.ordered_bundles()
    assert [b.bundle_id for b in ordered] == [b_urgent.bundle_id, b_bulk.bundle_id]

    # Reload from disk into a fresh instance
    reloaded = DTNSpoolStore(spool_dir=spool_dir)
    assert len(reloaded.bundles) == 2
    assert reloaded.bundles[b_urgent.bundle_id].decrypt(recipient) == b"urgent-msg"

    # Guard checks: duplicate, loop, hop limit, expired, tombstone
    assert reloaded.ingest_bundle(b_urgent, local_mesh_id="nodeB") == "duplicate"

    loop_bundle = EncryptedDTNBundle.from_dict(b_bulk.to_dict())
    loop_bundle.bundle_id = "loop9999"
    assert reloaded.ingest_bundle(loop_bundle, local_mesh_id="nodeA") == "loop_detected"

    hop_bundle = EncryptedDTNBundle.from_dict(b_bulk.to_dict())
    hop_bundle.bundle_id = "hop99999"
    hop_bundle.hop_count = hop_bundle.max_hops
    assert reloaded.ingest_bundle(hop_bundle, local_mesh_id="nodeB") == "hop_limit_exceeded"

    exp_bundle = EncryptedDTNBundle.from_dict(b_bulk.to_dict())
    exp_bundle.bundle_id = "exp99999"
    exp_bundle.created_at = time.time() - 500
    exp_bundle.ttl_sec = 10
    assert reloaded.ingest_bundle(exp_bundle, local_mesh_id="nodeB") == "expired"

    # Mark delivered -> tombstone blocks re-ingestion
    assert reloaded.mark_delivered(b_urgent.bundle_id) is True
    assert reloaded.ingest_bundle(b_urgent, local_mesh_id="nodeB") == "delivered_tombstone"


@pytest.mark.asyncio
async def test_live_dtn_mesh_sync_and_fakehttp_drain() -> None:
    report = await run_live_dtn_mesh_sync_test(bundle_count=2, payload_bytes=160)
    assert report["passed"] is True
    assert report["disk_persistence_verified"] is True
    assert report["mule_decryption_blocked"] is True
    assert report["plaintext_verified"] is True
    assert report["tombstone_purged_on_mule"] is True
    assert report["drain_result"]["drained_count"] == 2
    assert report["drain_result"]["remaining_active"] == 0


@pytest.mark.asyncio
async def test_mesh_bidirectional_gossip_pull_and_tombstone_sync(tmp_path: Path) -> None:
    exit_kp = KeyPair.generate()
    node1 = MeshNode(dtn_spool_dir=tmp_path / "n1")
    node2 = MeshNode(dtn_spool_dir=tmp_path / "n2")
    await node1.start()
    await node2.start()
    try:
        b1 = node1.enqueue_sealed_dtn("exit", exit_kp.public_bytes, b"from-node-1", priority="urgent")
        b2 = node2.enqueue_sealed_dtn("exit", exit_kp.public_bytes, b"from-node-2", priority="normal")

        # Bidirectional sync: node1 pushes b1 to node2 AND pulls b2 from node2
        res = await node1.sync_dtn_with_peer("127.0.0.1", node2.bound_port)
        assert b1.bundle_id in res["pushed_accepted"]
        assert b2.bundle_id in res["pulled_accepted"]
        assert len(node1.spool_store.bundles) == 2
        assert len(node2.spool_store.bundles) == 2

        # Mark b1 delivered on node2, then re-sync -> node1 purges b1 via tombstone
        node2.spool_store.mark_delivered(b1.bundle_id)
        res2 = await node1.sync_dtn_with_peer("127.0.0.1", node2.bound_port)
        assert res2["tombstones_purged_locally"] == 1
        assert b1.bundle_id not in node1.spool_store.bundles
        assert b2.bundle_id in node1.spool_store.bundles
    finally:
        await node1.stop()
        await node2.stop()


@pytest.mark.asyncio
async def test_mcp_and_agent_sdk_dtn_mesh_sync() -> None:
    server = KDNMCPServer()
    res = await server.dispatch_tool("kdn_live_dtn_mesh_sync", {"bundle_count": 2, "payload_bytes": 128})
    assert res["passed"] is True
    assert res["plaintext_verified"] is True

    agent = AutonomousBlackoutAgent(mcp_server=server)
    sdk_res = await agent.verify_dtn_mesh_sync(bundle_count=1, payload_bytes=96)
    assert sdk_res["passed"] is True
    assert sdk_res["bundle_count"] == 1


def test_cli_dtn_sync_test_command() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["--json", "dtn-sync-test", "--bundles", "2", "--payload-bytes", "128"])
    assert result.exit_code == 0, result.output
    assert '"passed": true' in result.output.lower()
    assert '"tombstone_purged_on_mule": true' in result.output.lower()


def test_gui_telemetry_v3_dtn_sync_route() -> None:
    client = TestClient(gui_app)
    resp = client.post("/api/v2/runtime/dtn-sync-test", json={"bundle_count": 2, "payload_bytes": 128})
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["events_published"] >= 3
    assert data["tombstone_purged_on_mule"] is True

    hist = client.get("/api/v2/telemetry/history").json()
    kinds = [e["kind"] for e in hist["events"]]
    assert "live_dtn_mesh_sync" in kinds
