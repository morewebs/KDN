"""Tests for Project KDN v2.64.0 Windows WinDivert Desync Profile Validator & Packet-Split Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.evasion.windivert_auditor import (
    WINDIVERT_AUDIT_SCHEMA_VERSION,
    audit_packet_split_integrity,
    audit_windivert_filter_expression,
    audit_windivert_profile_suite,
)
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_version_and_mcp_cli_registration() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 64, 0)
    tool_names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_windivert_audit" in tool_names
    assert len(tool_names) >= 84
    assert "windivert-audit" in cli.commands
    assert len(cli.commands) >= 88


def test_filter_expression_validation() -> None:
    good = audit_windivert_filter_expression(
        "outbound and !loopback and tcp and tcp.PayloadLength > 0 and (tcp.DstPort == 443 or tcp.DstPort == 8443)"
    )
    assert good["valid"] is True
    assert good["score"] == 100

    bad = audit_windivert_filter_expression("tcp and (tcp.DstPort == 443")
    assert bad["valid"] is False
    assert bad["score"] < 100
    assert len(bad["issues"]) >= 3


def test_packet_split_integrity_checksums_and_sni_fragmentation() -> None:
    res = audit_packet_split_integrity(
        target_sni="www.youtube.com",
        decoy_sni="cdn.aparat.com",
        fake_ttl=4,
        emit_fake_decoy=True,
    )
    assert res["passed"] is True
    assert res["decoy_verified"] is True
    assert res["decoy_summary"]["ttl"] == 4
    assert res["decoy_summary"]["tcp_checksum_intentionally_bad"] is True
    assert res["real_segments_checksums_ok"] is True
    assert res["tcp_seq_contiguous"] is True
    assert res["lossless_reassembly"] is True
    assert res["sni_split_verified"] is True


def test_windivert_profile_suite_ranking_and_parity() -> None:
    res = audit_windivert_profile_suite(
        target_sni="api.github.com",
        decoy_sni="cdn.aparat.com",
        target_ports=(443, 8443, 2053),
        fake_ttl=3,
        target_os="windows",
    )
    assert res["ok"] is True
    assert res["schema_version"] == WINDIVERT_AUDIT_SCHEMA_VERSION
    assert res["evidence_type"] == "local_packet_split_audit"
    assert res["recommended_mode"] == "hybrid"
    assert res["recommended_score"] == 100
    assert len(res["ranked_modes"]) == 4
    assert len(res["audit_sha256"]) == 64
    assert set(res["cross_os_parity"].keys()) == {"windows", "linux", "android-root"}
    assert "android-root" in res["os_commands"]["all_platforms"]


def test_cli_windivert_audit() -> None:
    runner = CliRunner()
    out = runner.invoke(
        cli,
        ["windivert-audit", "--target-sni", "api.github.com", "--fake-ttl", "3", "--target-os", "windows"],
    )
    assert out.exit_code == 0, out.output
    data = json.loads(out.output)
    assert data["ok"] is True
    assert data["recommended_mode"] == "hybrid"
    assert data["packet_split_integrity"]["passed"] is True


def test_mcp_tool_dispatch() -> None:
    server = KDNMCPServer()
    res = asyncio.run(
        server.dispatch_tool(
            "kdn_windivert_audit",
            {"target_sni": "www.youtube.com", "fake_ttl": 4, "target_os": "linux"},
        )
    )
    assert res["ok"] is True
    assert res["os_commands"]["target_os"] == "linux"
    assert res["packet_split_integrity"]["sni_split_verified"] is True


def test_fastapi_route_and_supervised_section_13() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/windivert-audit",
        json={"target_sni": "api.github.com", "decoy_sni": "cdn.aparat.com", "fake_ttl": 3, "target_os": "windows"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["recommended_mode"] == "hybrid"

    page = client.get("/supervised")
    assert page.status_code == 200
    assert "13. Windows WinDivert Desync Profile &amp; Packet-Split Integrity Auditor" in page.text
    assert "/api/v2/eval/windivert-audit" in page.text
