"""
Tests for Project KDN v2.74.0 — Offline Next-Gen Covert Carrier Suite Auditor
(`kdn/carriers/nextgen_carrier_auditor.py`).
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.nextgen_carrier_auditor import (
    audit_nextgen_carriers,
    audit_nextgen_carriers_async,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


@pytest.mark.asyncio
async def test_v274_nextgen_carrier_audit_all_dimensions_pass() -> None:
    res = await audit_nextgen_carriers_async(
        target_os="linux",
        shadowtls_preset="strict-icloud-tls13",
        anytls_preset="default",
        xhttp_preset="cdn-asymmetric-iran",
        vaydns_preset="iran-nin-survival",
        payload_bytes=256,
    )
    assert res["passed"] is True
    assert res["evidence_type"] == "local_nextgen_carrier_audit"
    assert res["nextgen_carrier_audit_score"] == 100.0
    assert res["grade"] == "A_NEXTGEN_CARRIERS_VERIFIED"
    assert res["findings"] == []
    assert len(res["audit_sha256"]) == 64

    dims = res["dimensions"]
    assert dims["shadowtls_v3"]["passed"] is True
    assert dims["shadowtls_v3"]["active_probe_immune"] is True
    assert dims["shadowtls_v3"]["bad_record_mac_enforced"] is True

    assert dims["anytls"]["passed"] is True
    assert dims["anytls"]["active_probe_decoy_ok"] is True
    assert dims["anytls"]["idle_pool_count"] >= 1

    assert dims["xhttp_dual"]["passed"] is True
    assert dims["xhttp_dual"]["distinct_uplink_downlink_ports"] is True
    assert dims["xhttp_dual"]["padding_unique_lengths"] >= 2

    assert dims["vaydns_noiz_soar"]["passed"] is True
    assert dims["vaydns_noiz_soar"]["all_9_rr_types_verified"] is True
    assert dims["vaydns_noiz_soar"]["stage3_tcp53_fallback_ok"] is True
    assert dims["vaydns_noiz_soar"]["final_transport"] == "tcp"

    assert dims["cross_os_and_core_parity"]["passed"] is True


@pytest.mark.asyncio
async def test_v274_nextgen_carrier_audit_android_root_and_aggressive_anytls() -> None:
    res = await audit_nextgen_carriers_async(
        target_os="android-root",
        anytls_preset="aggressive-iran-dpi",
        payload_bytes=512,
    )
    assert res["passed"] is True
    assert res["target_os"] == "android-root"
    assert res["nextgen_carrier_audit_score"] == 100.0
    assert res["dimensions"]["anytls"]["padding_preset"] == "aggressive-iran-dpi"


def test_v274_sync_wrapper_and_windows_target() -> None:
    res = audit_nextgen_carriers(
        target_os="windows",
        anytls_preset="low-overhead-mobile",
        payload_bytes=256,
    )
    assert res["passed"] is True
    assert res["target_os"] == "windows"
    assert res["grade"] == "A_NEXTGEN_CARRIERS_VERIFIED"


@pytest.mark.asyncio
async def test_v274_mcp_tool_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_nextgen_carrier_audit" in names
    assert len(names) >= 94

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_nextgen_carrier_audit",
        {
            "target_os": "linux",
            "anytls_preset": "default",
            "payload_bytes": 256,
        },
    )
    assert res["passed"] is True
    assert res["evidence_type"] == "local_nextgen_carrier_audit"
    assert res["nextgen_carrier_audit_score"] == 100.0


def test_v274_cli_nextgen_carrier_audit_command() -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "nextgen-carrier-audit",
            "--target-os",
            "linux",
            "--anytls-preset",
            "default",
            "--payload-bytes",
            "256",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["passed"] is True
    assert data["grade"] == "A_NEXTGEN_CARRIERS_VERIFIED"
    assert len(cli.commands) >= 98


def test_v274_fastapi_route_and_workbench_section23() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/nextgen-carrier-audit",
        json={
            "target_os": "linux",
            "anytls_preset": "default",
            "payload_bytes": 256,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["nextgen_carrier_audit_score"] == 100.0

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-nextgen-carrier-audit" in wb.text
    assert "runNextgenCarrierAudit" in wb.text


def test_v274_version_bump() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 74, 0)
