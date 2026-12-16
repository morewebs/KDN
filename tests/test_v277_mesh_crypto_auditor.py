"""
Project KDN v2.77.0 — Tests for Offline Off-Grid DTN Mesh, Store-and-Forward
Spool & Zero-Fingerprint Crypto Handshake Auditor
(`tests/test_v277_mesh_crypto_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.mesh_crypto_auditor import (
    SUPPORTED_MESH_TRANSPORTS,
    SUPPORTED_TARGET_OS,
    audit_mesh_crypto_suite,
    audit_mesh_crypto_suite_async,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v277_version_and_supported_constants() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 77, 0)
    assert SUPPORTED_TARGET_OS == ("windows", "linux", "android-root")
    assert "udp-lan-beacon" in SUPPORTED_MESH_TRANSPORTS
    assert "wifi-direct-p2p" in SUPPORTED_MESH_TRANSPORTS
    assert "adb-usb-bridge" in SUPPORTED_MESH_TRANSPORTS


def test_v277_mesh_crypto_audit_full_score_and_dimensions() -> None:
    res = asyncio.run(
        audit_mesh_crypto_suite_async(
            target_os="linux",
            mesh_transport="udp-lan-beacon",
            bundle_count=3,
            payload_bytes=512,
            replay_window_size=64,
        )
    )
    assert res["ok"] is True
    assert res["version"] == "2.77.0"
    assert res["evidence_type"] == "local_mesh_crypto_audit"
    assert res["mesh_crypto_audit_score"] == 100
    assert res["grade"] == "A_MESH_CRYPTO_VERIFIED"
    assert res["passed"] is True
    assert res["findings"] == []

    dims = res["dimensions"]
    assert dims["noise_handshake_aead_replay"]["score"] == 25
    assert dims["psk_and_client_auth_hygiene"]["score"] == 15
    assert dims["dtn_store_and_forward_spool"]["score"] == 25
    assert dims["mesh_beacon_discovery_routing"]["score"] == 20
    assert dims["cross_os_offgrid_parity"]["score"] == 15
    assert len(res["audit_sha256"]) == 64


def test_v277_mesh_crypto_audit_deterministic_digest_and_platforms() -> None:
    r1 = audit_mesh_crypto_suite(
        target_os="android-root",
        mesh_transport="wifi-direct-p2p",
        bundle_count=2,
        payload_bytes=256,
        replay_window_size=32,
    )
    r2 = audit_mesh_crypto_suite(
        target_os="android-root",
        mesh_transport="wifi-direct-p2p",
        bundle_count=2,
        payload_bytes=256,
        replay_window_size=32,
    )
    assert r1["mesh_crypto_audit_score"] == 100
    assert r1["audit_sha256"] == r2["audit_sha256"]

    r_win = audit_mesh_crypto_suite(
        target_os="windows",
        mesh_transport="adb-usb-bridge",
        bundle_count=2,
        payload_bytes=256,
    )
    assert r_win["mesh_crypto_audit_score"] == 100
    assert r_win["dimensions"]["cross_os_offgrid_parity"]["platform_plan_counts"]["windows"] > 0


def test_v277_mesh_crypto_audit_unsupported_target_penalty() -> None:
    res = audit_mesh_crypto_suite(
        target_os="solaris-unsupported",
        mesh_transport="carrier-pigeon",
        bundle_count=2,
    )
    assert res["ok"] is True
    assert res["dimensions"]["cross_os_offgrid_parity"]["score"] == 12
    assert res["mesh_crypto_audit_score"] == 97
    assert any("Unsupported target_os" in f for f in res["findings"])


def test_v277_mcp_tool_97_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_mesh_crypto_audit" in names
    assert len(TOOLS_SCHEMA) >= 97

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool(
            "kdn_mesh_crypto_audit",
            {
                "target_os": "android-root",
                "mesh_transport": "wifi-direct-p2p",
                "bundle_count": 2,
            },
        )
    )
    assert res["ok"] is True
    assert res["evidence_type"] == "local_mesh_crypto_audit"
    assert res["mesh_crypto_audit_score"] == 100


def test_v277_cli_subcommand_101_mesh_crypto_audit() -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "mesh-crypto-audit",
            "--target-os",
            "windows",
            "--mesh-transport",
            "udp-lan-beacon",
            "--bundle-count",
            "2",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["ok"] is True
    assert data["mesh_crypto_audit_score"] == 100
    assert data["grade"] == "A_MESH_CRYPTO_VERIFIED"


def test_v277_fastapi_route_and_workbench_section_26() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/mesh-crypto-audit",
        json={
            "target_os": "linux",
            "mesh_transport": "udp-lan-beacon",
            "bundle_count": 2,
            "payload_bytes": 256,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["mesh_crypto_audit_score"] == 100
    assert body["evidence_type"] == "local_mesh_crypto_audit"

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-mesh-crypto-audit" in wb.text
    assert "runMeshCryptoAudit" in wb.text
