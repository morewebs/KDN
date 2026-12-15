"""
Tests for Project KDN v2.70.0 — Offline OOB Bootstrap & Air-Gapped Rendezvous
Integrity Auditor (`kdn.carriers.oob_bootstrap_auditor`)
"""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.carriers.oob_bootstrap_auditor import (
    audit_acoustic_fsk_modem,
    audit_fountain_qr_resilience,
    audit_lan_udp_rendezvous,
    audit_oob_bootstrap_suite,
    audit_oob_platform_plans,
    audit_subscription_sync_hygiene,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import TOOLS_SCHEMA, KDNMCPServer


def test_v270_fountain_qr_resilience_and_tamper() -> None:
    res = audit_fountain_qr_resilience(qr_drop_rate=0.25)
    assert res["passed"] is True
    assert res["score"] == 25.0
    assert res["svg_valid"] is True
    assert res["recovery_exact_match"] is True
    assert res["tamper_rejected"] is True
    assert res["droplets_dropped"] > 0


def test_v270_acoustic_fsk_audible_and_ultrasonic() -> None:
    for profile in ("audible", "ultrasound"):
        res = audit_acoustic_fsk_modem(acoustic_profile=profile)
        assert res["passed"] is True
        assert res["score"] == 25.0
        assert res["riff_wave_valid"] is True
        assert res["roundtrip_exact_match"] is True
        assert res["crc_failures"] == 0
        assert res["crc8_tamper_detected"] is True


def test_v270_lan_udp_x25519_sas_rendezvous() -> None:
    res = audit_lan_udp_rendezvous()
    assert res["passed"] is True
    assert res["score"] == 20.0
    assert res["sas_verified"] is True
    assert res["sha256_verified"] is True
    assert len(res["sas_code"]) == 4 and res["sas_code"].isdigit()


def test_v270_subscription_sync_hygiene_and_hmac() -> None:
    res = audit_subscription_sync_hygiene(
        profile="iran-blackout-resilient",
        target_os="android-root",
    )
    assert res["passed"] is True
    assert res["score"] == 20.0
    assert res["sinkholes_and_ssrf_blocked"] is True
    assert res["sms_chunk_limit_ok"] is True
    assert res["sms_chunk_max_len"] <= 140
    assert res["hmac_uri_and_txt_verified"] is True
    assert res["wrong_key_rejected"] is True
    assert res["tamper_rejected"] is True


def test_v270_full_suite_cross_os_and_validation() -> None:
    for os_name in ("windows", "linux", "android-root"):
        res = audit_oob_bootstrap_suite(target_os=os_name)
        assert res["ok"] is True
        assert res["evidence_type"] == "local_oob_bootstrap_audit"
        assert res["integrity_score"] == 100.0
        assert res["grade"] == "A_OOB_VERIFIED"
        assert len(res["audit_sha256"]) == 64
        assert res["supported_platforms"] == ["windows", "linux", "android-root"]

    with pytest.raises(ValueError):
        audit_oob_bootstrap_suite(target_os="macos")

    with pytest.raises(ValueError):
        audit_fountain_qr_resilience(qr_drop_rate=0.9)


def test_v270_fastapi_route_and_workbench() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/oob-bootstrap-audit",
        json={
            "target_os": "windows",
            "acoustic_profile": "audible",
            "qr_drop_rate": 0.25,
            "subscription_profile": "iran-blackout-resilient",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["integrity_score"] == 100.0
    assert data["grade"] == "A_OOB_VERIFIED"

    bad = client.post("/api/v2/eval/oob-bootstrap-audit", json={"target_os": "invalid-os"})
    assert bad.status_code == 400

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-oob-bootstrap-audit" in wb.text
    assert "runOobBootstrapAudit" in wb.text


def test_v270_mcp_tool_cli_and_version() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 70, 0)

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_oob_bootstrap_audit" in tool_names

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_oob_bootstrap_audit",
            {"target_os": "linux", "acoustic_profile": "audible", "qr_drop_rate": 0.2},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["integrity_score"] == 100.0

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["oob-bootstrap-audit", "--target-os", "android-root", "--qr-drop-rate", "0.2"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["grade"] == "A_OOB_VERIFIED"
