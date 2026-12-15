"""
Tests for Project KDN v2.73.0 — Offline ECH / DoH Type-65 & Encrypted DNS Racer
Anti-Blocking Auditor (`kdn/evasion/ech_dns_auditor.py`).
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.evasion.ech_dns_auditor import (
    audit_ech_dns_pipeline,
    audit_ech_dns_pipeline_async,
)
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


@pytest.mark.asyncio
async def test_v273_ech_dns_audit_core_all_dimensions_pass() -> None:
    res = await audit_ech_dns_pipeline_async(
        inner_sni="blocked-news.org",
        public_name="cloudflare-ech.com",
        ech_scenario="iran-dns-type65-stripped",
        dns_scenario="russia-aug2026-doh-dot-block",
        target_os="linux",
        payload_bytes=256,
    )
    assert res["passed"] is True
    assert res["evidence_type"] == "local_ech_dns_audit"
    assert res["ech_dns_audit_score"] == 100.0
    assert res["grade"] == "A_ECH_DNS_VERIFIED"
    assert res["findings"] == []
    assert len(res["audit_sha256"]) == 64

    dims = res["dimensions"]
    assert dims["ech_bootstrap_and_wire_blindness"]["passed"] is True
    assert dims["ech_bootstrap_and_wire_blindness"]["wire_sni_blind"] is True
    assert dims["ech_bootstrap_and_wire_blindness"]["wrong_key_rejected"] is True
    assert dims["ech_bootstrap_and_wire_blindness"]["ciphertext_tamper_rejected"] is True

    assert dims["encrypted_dns_trap_race"]["passed"] is True
    assert dims["encrypted_dns_trap_race"]["traps_classified_ok"] is True
    assert dims["encrypted_dns_trap_race"]["ech_rescued"] is True

    assert dims["splithttp_ech_e2e_transport"]["passed"] is True
    assert dims["splithttp_ech_e2e_transport"]["dpi_blind_to_inner_sni"] is True
    assert dims["splithttp_ech_e2e_transport"]["server_recovered_inner_sni"] == "blocked-news.org"

    assert dims["adversarial_scenario_matrix"]["passed"] is True
    assert dims["adversarial_scenario_matrix"]["ech_scenarios_verified"] == 3

    assert dims["cross_os_and_core_parity"]["passed"] is True
    assert dims["cross_os_and_core_parity"]["ech_xray_and_singbox_ok"] is True


@pytest.mark.asyncio
async def test_v273_ech_dns_audit_alternate_scenarios_and_android_root() -> None:
    res = await audit_ech_dns_pipeline_async(
        inner_sni="independent-media.ir",
        public_name="cloudflare-ech.com",
        ech_scenario="russia-tspu-ech-dropped",
        dns_scenario="iran-filternet-isp-selective",
        target_os="android-root",
        payload_bytes=512,
    )
    assert res["passed"] is True
    assert res["target_os"] == "android-root"
    assert res["ech_dns_audit_score"] == 100.0
    assert res["dimensions"]["splithttp_ech_e2e_transport"]["server_recovered_inner_sni"] == "independent-media.ir"
    assert res["dimensions"]["adversarial_scenario_matrix"]["selected_ech_scenario"] == "russia-tspu-ech-dropped"
    assert res["dimensions"]["adversarial_scenario_matrix"]["selected_dns_scenario"] == "iran-filternet-isp-selective"


def test_v273_sync_wrapper_and_windows_target() -> None:
    res = audit_ech_dns_pipeline(
        ech_scenario="doh-blocked-chinvat-rescue",
        dns_scenario="russia-aug2026-doh-dot-block",
        target_os="windows",
        payload_bytes=128,
    )
    assert res["passed"] is True
    assert res["target_os"] == "windows"
    assert res["grade"] == "A_ECH_DNS_VERIFIED"


@pytest.mark.asyncio
async def test_v273_mcp_tool_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_ech_dns_audit" in names
    assert len(names) >= 93

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_ech_dns_audit",
        {
            "ech_scenario": "iran-dns-type65-stripped",
            "dns_scenario": "iran-filternet-isp-selective",
            "target_os": "linux",
            "payload_bytes": 256,
        },
    )
    assert res["passed"] is True
    assert res["evidence_type"] == "local_ech_dns_audit"
    assert res["ech_dns_audit_score"] == 100.0


def test_v273_cli_ech_dns_audit_command() -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "ech-dns-audit",
            "--ech-scenario",
            "iran-dns-type65-stripped",
            "--dns-scenario",
            "russia-aug2026-doh-dot-block",
            "--target-os",
            "linux",
            "--payload-bytes",
            "256",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["passed"] is True
    assert data["grade"] == "A_ECH_DNS_VERIFIED"
    assert len(cli.commands) >= 97


def test_v273_fastapi_route_and_workbench_section22() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/ech-dns-audit",
        json={
            "inner_sni": "blocked-news.org",
            "public_name": "cloudflare-ech.com",
            "ech_scenario": "iran-dns-type65-stripped",
            "dns_scenario": "russia-aug2026-doh-dot-block",
            "target_os": "linux",
            "payload_bytes": 256,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["ech_dns_audit_score"] == 100.0

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-ech-dns-audit" in wb.text
    assert "runEchDnsAudit" in wb.text


def test_v273_version_bump() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 73, 0)
