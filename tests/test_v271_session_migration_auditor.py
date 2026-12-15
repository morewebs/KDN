"""
Tests for Project KDN v2.71.0 — Offline QUICstep / Stork Connection Migration &
Mid-Stream Stall Resumption Auditor (`kdn.router.session_migration_auditor`)
"""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import TOOLS_SCHEMA, KDNMCPServer
from kdn.router.session_migration_auditor import (
    audit_live_migration_and_stall_recovery,
    audit_migration_config_and_hooks,
    audit_quic_wire_classification,
    audit_resumption_ticket_security,
    audit_session_migration_suite,
)


def test_v271_quic_wire_classification_and_parsing() -> None:
    res = audit_quic_wire_classification()
    assert res["passed"] is True
    assert res["score"] == 20.0
    assert res["long_header_proxy_routed"] is True
    assert res["short_header_direct_migrated"] is True
    assert res["frame_roundtrip_ok"] is True


def test_v271_resumption_ticket_fail_closed_security() -> None:
    res = audit_resumption_ticket_security()
    assert res["passed"] is True
    assert res["score"] == 25.0
    assert res["valid_ticket_verified"] is True
    assert res["expired_ticket_rejected"] is True
    assert res["tampered_hmac_rejected"] is True
    assert res["tampered_offset_rejected"] is True
    assert res["wrong_key_rejected"] is True
    assert res["wrong_session_rejected"] is True


def test_v271_live_migration_and_stall_recovery() -> None:
    for profile in ("quicstep-post-handshake", "stork-post-headers", "iran-graylist-resumption"):
        res = audit_live_migration_and_stall_recovery(
            profile=profile,
            target_os="linux",
            payload_bytes=4096,
        )
        assert res["passed"] is True
        assert res["score"] == 30.0
        assert res["stream_integrity_ok"] is True
        assert res["distinct_client_paths_seen"] >= 2
        assert res["path_challenges_answered"] >= 1
        assert res["stall_simulated_and_recovered"] is True
        assert res["refusal_reverted_cleanly"] is True


def test_v271_config_parity_and_3os_hooks() -> None:
    res = audit_migration_config_and_hooks(profile="mobile-nat-rebind", target_os="android-root")
    assert res["config_parity"]["passed"] is True
    assert res["config_parity"]["score"] == 15.0
    assert res["config_parity"]["sinkhole_free"] is True
    assert res["config_parity"]["singbox_valid"] is True
    assert res["config_parity"]["xray_xhttp_valid"] is True
    assert res["platform_hooks"]["passed"] is True
    assert res["platform_hooks"]["score"] == 10.0


def test_v271_full_suite_cross_os_and_validation() -> None:
    for os_name in ("windows", "linux", "android-root"):
        res = audit_session_migration_suite(
            profile="iran-graylist-resumption",
            target_os=os_name,
            payload_bytes=4096,
        )
        assert res["ok"] is True
        assert res["evidence_type"] == "local_session_migration_audit"
        assert res["migration_score"] == 100.0
        assert res["grade"] == "A_MIGRATION_VERIFIED"
        assert len(res["audit_sha256"]) == 64
        assert res["supported_platforms"] == ["windows", "linux", "android-root"]

    with pytest.raises(ValueError):
        audit_session_migration_suite(target_os="macos")

    with pytest.raises(ValueError):
        audit_session_migration_suite(profile="unknown-profile")


def test_v271_fastapi_route_and_workbench() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/session-migration-audit",
        json={
            "profile": "stork-post-headers",
            "target_os": "windows",
            "payload_bytes": 4096,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["migration_score"] == 100.0
    assert data["grade"] == "A_MIGRATION_VERIFIED"

    bad = client.post("/api/v2/eval/session-migration-audit", json={"target_os": "invalid"})
    assert bad.status_code == 400

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-session-migration-audit" in wb.text
    assert "runSessionMigrationAudit" in wb.text


def test_v271_mcp_tool_cli_and_version() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 71, 0)

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_session_migration_audit" in tool_names

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_session_migration_audit",
            {"profile": "iran-graylist-resumption", "target_os": "linux", "payload_bytes": 4096},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["migration_score"] == 100.0

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "session-migration-audit",
            "--profile",
            "mobile-nat-rebind",
            "--target-os",
            "android-root",
            "--payload-bytes",
            "2048",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["grade"] == "A_MIGRATION_VERIFIED"
