"""
Tests for Project KDN v2.75.0 — Offline Active DPI Recon, `blockcheck` Desync &
Multi-CDN Edge Hygiene Auditor (`kdn/probe/dpi_recon_auditor.py`).
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.dpi_recon_auditor import (
    audit_dpi_recon_pipeline,
    audit_dpi_recon_pipeline_async,
)


@pytest.mark.asyncio
async def test_v275_dpi_recon_audit_all_dimensions_pass() -> None:
    res = await audit_dpi_recon_pipeline_async(
        target_os="linux",
        asn="AS197207",
        dpi_scenario="mci-rst-injection",
        blockcheck_scenario="stateful-reassembly-dpi",
        cdn_scenario="iran-nov2026-cf-throttle",
        ooni_scenario="iran-multi-asn",
    )
    assert res["passed"] is True
    assert res["evidence_type"] == "local_dpi_recon_audit"
    assert res["dpi_recon_audit_score"] == 100.0
    assert res["grade"] == "A_DPI_RECON_VERIFIED"
    assert res["findings"] == []
    assert len(res["audit_sha256"]) == 64

    dims = res["dimensions"]
    assert dims["dpi_classifier"]["passed"] is True
    assert dims["dpi_classifier"]["block_class"] == "TCP_RST_INJECTION_POST_CLIENTHELLO"

    assert dims["blockcheck_desync"]["passed"] is True
    assert dims["blockcheck_desync"]["total_candidates_tested"] >= 8
    assert dims["blockcheck_desync"]["winning_strategy_id"]

    assert dims["multi_cdn_hygiene"]["passed"] is True
    assert dims["multi_cdn_hygiene"]["clean_count"] >= 1
    assert dims["multi_cdn_hygiene"]["cloudflare_throttled"] is True

    assert dims["ooni_asn_correlation"]["passed"] is True
    assert dims["ooni_asn_correlation"]["asns_analyzed"] >= 3
    assert "10.10.34.34" in dims["ooni_asn_correlation"]["global_sinkhole_ips"]

    assert dims["cross_os_rule_parity"]["passed"] is True


@pytest.mark.asyncio
async def test_v275_dpi_recon_audit_android_root_and_alternate_scenarios() -> None:
    res = await audit_dpi_recon_pipeline_async(
        target_os="android-root",
        asn="AS44244",
        dpi_scenario="irancell-tls-frag-block",
        blockcheck_scenario="mci-rst-hop-sensitive",
        cdn_scenario="mixed-cloudflare-clean",
    )
    assert res["passed"] is True
    assert res["target_os"] == "android-root"
    assert res["dpi_recon_audit_score"] == 100.0
    assert res["dimensions"]["dpi_classifier"]["scenario"] == "irancell-tls-frag-block"
    assert res["dimensions"]["blockcheck_desync"]["scenario"] == "mci-rst-hop-sensitive"


def test_v275_sync_wrapper_windows_and_total_cdn_blackout() -> None:
    res = audit_dpi_recon_pipeline(
        target_os="windows",
        dpi_scenario="filternet-graylist-throttle",
        blockcheck_scenario="stateless-sni-dpi",
        cdn_scenario="total-cdn-blackout",
    )
    assert res["passed"] is True
    assert res["target_os"] == "windows"
    assert res["grade"] == "A_DPI_RECON_VERIFIED"
    assert res["dimensions"]["multi_cdn_hygiene"]["clean_count"] == 0
    assert res["dimensions"]["multi_cdn_hygiene"]["blocked_count"] >= 1


@pytest.mark.asyncio
async def test_v275_mcp_tool_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_dpi_recon_audit" in names
    assert len(names) >= 95

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_dpi_recon_audit",
        {
            "target_os": "linux",
            "dpi_scenario": "mci-rst-injection",
            "blockcheck_scenario": "stateful-reassembly-dpi",
            "cdn_scenario": "iran-nov2026-cf-throttle",
        },
    )
    assert res["passed"] is True
    assert res["evidence_type"] == "local_dpi_recon_audit"
    assert res["dpi_recon_audit_score"] == 100.0


def test_v275_cli_dpi_recon_audit_command() -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "dpi-recon-audit",
            "--target-os",
            "linux",
            "--dpi-scenario",
            "mci-rst-injection",
            "--blockcheck-scenario",
            "stateful-reassembly-dpi",
            "--cdn-scenario",
            "iran-nov2026-cf-throttle",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["passed"] is True
    assert data["grade"] == "A_DPI_RECON_VERIFIED"
    assert len(cli.commands) >= 99


def test_v275_fastapi_route_and_workbench_section24() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/dpi-recon-audit",
        json={
            "target_os": "linux",
            "dpi_scenario": "mci-rst-injection",
            "blockcheck_scenario": "stateful-reassembly-dpi",
            "cdn_scenario": "iran-nov2026-cf-throttle",
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["dpi_recon_audit_score"] == 100.0

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-dpi-recon-audit" in wb.text
    assert "runDpiReconAudit" in wb.text


def test_v275_version_bump() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 75, 0)
