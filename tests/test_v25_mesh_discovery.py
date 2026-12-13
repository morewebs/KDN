"""
Tests for Project KDN v2.5.0:
Zero-Config LAN / Multicast Peer Discovery & Signed Mesh Beacons.
"""

from __future__ import annotations

import hashlib
import time

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers import (
    MeshBeaconDiscovery,
    MeshNode,
    SignedMeshBeacon,
    run_live_mesh_discovery_test,
    sign_mesh_beacon,
    verify_mesh_beacon,
)
from kdn.cli.main import cli
from kdn.crypto import KeyPair
from kdn.gui.app import app as gui_app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


def test_version_and_tool_count_v25() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 5, 0)
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert len(tool_names) >= 25
    assert "kdn_live_mesh_discovery" in tool_names


def test_signed_mesh_beacon_auth_and_tamper_rejection() -> None:
    kp = KeyPair.generate()
    mesh_id = hashlib.sha256(kp.public_bytes).hexdigest()[:16]
    psk = b"community-blackout-psk"

    b = sign_mesh_beacon(
        SignedMeshBeacon(
            mesh_id=mesh_id,
            pubkey_hex=kp.public_hex,
            host="192.168.43.10",
            tcp_port=49190,
            capabilities=["EXIT_DOMESTIC_BRIDGE", "DTN_SPOOL"],
            dtn_active_count=3,
        ),
        psk,
    )
    wire = b.to_wire()
    parsed = SignedMeshBeacon.from_wire(wire)

    ok, reason = verify_mesh_beacon(parsed, psk)
    assert ok is True
    assert reason == "ok"

    # Wrong PSK must fail
    ok_psk, reason_psk = verify_mesh_beacon(parsed, b"wrong-psk")
    assert ok_psk is False
    assert reason_psk == "invalid_signature"

    # Tampered capability must fail
    parsed.capabilities.append("EXIT_WAN_FULL")
    ok_tamper, reason_tamper = verify_mesh_beacon(parsed, psk)
    assert ok_tamper is False
    assert reason_tamper == "invalid_signature"


def test_signed_mesh_beacon_identity_and_skew_checks() -> None:
    kp = KeyPair.generate()
    psk = b"community-blackout-psk"

    # Mismatched mesh_id vs pubkey
    bad_id = sign_mesh_beacon(
        SignedMeshBeacon(
            mesh_id="0000000000000000",
            pubkey_hex=kp.public_hex,
            host="127.0.0.1",
            tcp_port=49190,
        ),
        psk,
    )
    ok_id, reason_id = verify_mesh_beacon(bad_id, psk)
    assert ok_id is False
    assert reason_id == "mesh_id_pubkey_mismatch"

    # Stale timestamp outside replay window
    mesh_id = hashlib.sha256(kp.public_bytes).hexdigest()[:16]
    stale = sign_mesh_beacon(
        SignedMeshBeacon(
            mesh_id=mesh_id,
            pubkey_hex=kp.public_hex,
            host="127.0.0.1",
            tcp_port=49190,
            timestamp=time.time() - 500.0,
        ),
        psk,
    )
    ok_ts, reason_ts = verify_mesh_beacon(stale, psk, max_skew_sec=60.0)
    assert ok_ts is False
    assert reason_ts == "timestamp_out_of_window"


@pytest.mark.asyncio
async def test_duplicate_nonce_replay_rejection_on_discovery() -> None:
    psk = b"replay-test-psk"
    n1 = MeshNode(capabilities=["CLIENT"], psk=psk)
    n2 = MeshNode(capabilities=["RELAY"], psk=psk)
    await n1.start()
    await n2.start()
    d1 = MeshBeaconDiscovery(n1, announce_interval_sec=30.0, auto_sync_dtn=False)
    d2 = MeshBeaconDiscovery(n2, announce_interval_sec=30.0, auto_sync_dtn=False)
    try:
        await d1.start()
        p2 = await d2.start()
        wire = d1.build_local_beacon().to_wire()
        assert d1._transport is not None
        # Send identical beacon twice -> second must be rejected as replay
        d1._transport.sendto(wire, ("127.0.0.1", p2))
        d1._transport.sendto(wire, ("127.0.0.1", p2))
        import asyncio
        await asyncio.sleep(0.08)

        assert d2.beacons_accepted == 1
        assert d2.rejected_replay == 1
        assert n1.mesh_id in n2.peers
    finally:
        await d1.stop()
        await d2.stop()
        await n1.stop()
        await n2.stop()


@pytest.mark.asyncio
async def test_live_3node_mesh_discovery_and_auto_dtn_sync() -> None:
    report = await run_live_mesh_discovery_test(bundle_count=2, payload_bytes=160)
    assert report["passed"] is True
    assert report["rogue_beacon_rejected"] is True
    assert report["replay_beacon_rejected"] is True
    assert report["multi_hop_exit_learned"] is True
    assert report["auto_dtn_delivered_to_exit"] is True
    assert report["decrypted_on_exit_count"] == 2
    assert report["best_exit_for_origin"]["hop_count"] == 2


@pytest.mark.asyncio
async def test_mcp_and_agent_sdk_mesh_discovery() -> None:
    server = KDNMCPServer()
    res = await server.dispatch_tool("kdn_live_mesh_discovery", {"bundle_count": 2, "payload_bytes": 128})
    assert res["passed"] is True
    assert res["multi_hop_exit_learned"] is True

    agent = AutonomousBlackoutAgent(mcp_server=server)
    sdk_res = await agent.verify_mesh_discovery(bundle_count=1, payload_bytes=96)
    assert sdk_res["passed"] is True
    assert sdk_res["decrypted_on_exit_count"] == 1


def test_cli_mesh_discover_test_command() -> None:
    runner = CliRunner()
    result = runner.invoke(cli, ["--json", "mesh-discover-test", "--bundles", "2", "--payload-bytes", "128"])
    assert result.exit_code == 0, result.output
    assert '"passed": true' in result.output.lower()
    assert '"multi_hop_exit_learned": true' in result.output.lower()


def test_gui_telemetry_v3_mesh_discovery_route() -> None:
    client = TestClient(gui_app)
    resp = client.post("/api/v2/runtime/mesh-discovery-test", json={"bundle_count": 2, "payload_bytes": 128})
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["rogue_beacon_rejected"] is True
    assert data["events_published"] >= 4

    hist = client.get("/api/v2/telemetry/history").json()
    kinds = [e["kind"] for e in hist["events"]]
    assert "live_mesh_discovery" in kinds
