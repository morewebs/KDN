"""
Project KDN v2.76.0 — Tests for Offline Adaptive Traffic Mimicry, JA4/SNI
Desync & Tor/Chinvat Relay Hygiene Auditor (`tests/test_v276_mimicry_relay_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.cli import cli
from kdn.evasion.mimicry_relay_auditor import (
    audit_mimicry_relay_suite,
    audit_mimicry_relay_suite_async,
)
from kdn.gui.app import app
from kdn.mcp import TOOLS_SCHEMA, KDNMCPServer


def test_mimicry_relay_audit_default_passes_all_five_dimensions() -> None:
    res = audit_mimicry_relay_suite(target_os="linux")
    assert res["evidence_type"] == "local_mimicry_relay_audit"
    assert res["version"] == "2.76.0"
    assert res["passed"] is True
    assert res["mimicry_relay_audit_score"] == 100.0
    assert res["grade"] == "A_MIMICRY_RELAY_VERIFIED"
    assert len(res["audit_sha256"]) == 64
    assert res["findings"] == []

    dims = res["dimensions"]
    assert set(dims.keys()) == {
        "ja4_and_traffic_mimicry",
        "utls_sni_fragmentation_and_decoy",
        "tor_pluggable_transport_hygiene",
        "chinvat_relay_and_sinkhole_failover",
        "cross_os_deployment_parity",
    }
    for dim in dims.values():
        assert dim["passed"] is True
        assert dim["score"] == dim["max_score"]


def test_mimicry_relay_audit_deterministic_sha256_and_profiles() -> None:
    r1 = audit_mimicry_relay_suite(
        target_os="windows",
        traffic_profile="digikala_browsing",
        decoy_sni="www.digikala.com",
    )
    r2 = audit_mimicry_relay_suite(
        target_os="windows",
        traffic_profile="digikala_browsing",
        decoy_sni="www.digikala.com",
    )
    assert r1["passed"] is True
    assert r1["audit_sha256"] == r2["audit_sha256"]
    assert r1["dimensions"]["ja4_and_traffic_mimicry"]["profile"] == "digikala_browsing"


def test_mimicry_relay_audit_android_root_and_tor_webtunnel_decoy() -> None:
    res = audit_mimicry_relay_suite(
        target_os="android-root",
        traffic_profile="voip_webrtc_media",
        chinvat_scenario="dc-dns-sinkhole-failover",
    )
    assert res["target_os"] == "android-root"
    assert res["passed"] is True
    tor_dim = res["dimensions"]["tor_pluggable_transport_hygiene"]
    assert tor_dim["webtunnel_rfc6455_upgrade_ok"] is True
    assert tor_dim["webtunnel_active_probe_decoy_ok"] is True
    assert tor_dim["reverse_proxies_generated"] is True
    assert all(tor_dim["transports"][t]["valid"] for t in ("webtunnel", "obfs4", "snowflake"))


def test_mimicry_relay_audit_cross_os_parity_details() -> None:
    res = asyncio.run(audit_mimicry_relay_suite_async(target_os="linux"))
    os_dim = res["dimensions"]["cross_os_deployment_parity"]
    assert os_dim["passed"] is True
    assert set(os_dim["platforms"].keys()) == {"windows", "linux", "android-root"}
    for plat_info in os_dim["platforms"].values():
        assert plat_info["ready"] is True


def test_v276_fastapi_endpoint_and_workbench_section_25() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/mimicry-relay-audit",
        json={"target_os": "linux", "traffic_profile": "shaparak_api"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["evidence_type"] == "local_mimicry_relay_audit"
    assert data["passed"] is True
    assert data["mimicry_relay_audit_score"] == 100.0

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-mimicry-relay-audit" in wb.text
    assert "runMimicryRelayAudit" in wb.text


def test_v276_mcp_tool_registered_and_dispatches() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_mimicry_relay_audit" in names
    assert len(names) >= 96

    server = KDNMCPServer()
    res = asyncio.run(
        server.dispatch_tool(
            "kdn_mimicry_relay_audit",
            {"target_os": "windows", "traffic_profile": "aparat_hls_video"},
        )
    )
    assert res["evidence_type"] == "local_mimicry_relay_audit"
    assert res["passed"] is True


def test_v276_cli_subcommand_100_runs_cleanly() -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["mimicry-relay-audit", "--target-os", "android-root", "--traffic-profile", "aparat_hls_video"],
    )
    assert result.exit_code == 0, result.output
    parsed = json.loads(result.output)
    assert parsed["evidence_type"] == "local_mimicry_relay_audit"
    assert parsed["passed"] is True
    assert parsed["target_os"] == "android-root"
