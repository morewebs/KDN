"""Tests for Project KDN v2.99.0 — Domain-Fronting / CDN-Worker / WebSocket-Tunnel & Host-SNI Parity Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.cdn_fronting_worker_auditor import (
    SUPPORTED_CDN_FRONTING_SCENARIOS,
    audit_cdn_fronting_profile,
    get_cdn_fronting_scenario_profile,
    repair_cdn_fronting_profile,
    verify_cdn_fronting_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v299_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 99, 0)


def test_v299_cloudflare_worker_ws_audit_and_repair() -> None:
    bad = get_cdn_fronting_scenario_profile("cloudflare-worker-ws-custom-domain-hardening")
    before = audit_cdn_fronting_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "CFW-WORKERS-DEV-BLOCKED-DOMAIN" in ids
    assert "CFW-SNI-HOST-MISMATCH" in ids
    assert "CFW-EARLY-DATA-OR-SUBREQUEST-EXCEEDED" in ids
    assert "CFW-MISSING-PROXYIP-OR-ADMIN-KEY" in ids
    assert "CFW-PLAINTEXT-OR-NONSTANDARD-PORT" in ids
    assert "CDN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_cdn_fronting_profile(bad, target_os="linux")
    after = audit_cdn_fronting_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["tls_sni"] == cfg["host_header"] == "edge.example.com"
    assert cfg["port"] == 443


def test_v299_azure_front_door_sni_parity_audit_and_repair() -> None:
    bad = get_cdn_fronting_scenario_profile("azure-front-door-sni-parity-hardening")
    before = audit_cdn_fronting_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "AFD-CROSS-SUBSCRIPTION-SNI-MISMATCH" in ids
    assert "AFD-DEFAULT-AZUREFD-HOSTNAME" in ids
    assert "AFD-LEGACY-TLS-OR-MISSING-DECOY" in ids
    assert "AFD-MISSING-DIAGNOSTIC-PARITY-CHECK" in ids
    assert "CDN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_cdn_fronting_profile(bad, target_os="windows")
    after = audit_cdn_fronting_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["same_azure_subscription"] is True
    assert "windivert-live" in after["platform_remediation"]["commands"][0]


def test_v299_fastly_domain_fronting_audit_and_repair() -> None:
    bad = get_cdn_fronting_scenario_profile("fastly-domain-fronting-ws-stealth")
    before = audit_cdn_fronting_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "FASTLY-FRONT-DOMAIN-UNVERIFIED-OR-BLOCKED" in ids
    assert "FASTLY-HOST-NOT-FASTLY-SERVICE" in ids
    assert "FASTLY-EDGE-IP-NOT-FASTLY-ANYCAST" in ids
    assert "FASTLY-WS-SECRET-PATH-OR-TLS-WEAK" in ids
    assert "FASTLY-TCP-REASSEMBLY-DPI-UNMITIGATED" in ids
    assert "CDN-IRAN-DNS-SINKHOLE" in ids

    repaired, cfg = repair_cdn_fronting_profile(bad, target_os="android-root")
    after = audit_cdn_fronting_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["edge_ip"].startswith("151.101.")
    assert cfg["desync_mode"] == "wrong-seq"
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v299_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_CDN_FRONTING_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_cdn_fronting_audit(scenario=scen, target_os=os_name)
        assert res["version"] == __version__
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "cf_worker_custom_domain_ed2048_gate",
            "afd_sni_host_parity_gate",
            "fastly_domain_front_decoy_gate",
        }


def test_v299_fastapi_route_and_supervised_section_48() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/cdn-fronting-worker-audit",
        json={"scenario": "cloudflare-worker-ws-custom-domain-hardening", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-cdn-fronting-worker-audit"' in html
    assert "runCdnFrontingWorkerAudit()" in html
    assert "/api/v2/eval/cdn-fronting-worker-audit" in html


def test_v299_mcp_tool_119_and_cli_123() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_cdn_fronting_worker_audit" in names
    assert len(names) >= 119

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_cdn_fronting_worker_audit",
            {"scenario": "fastly-domain-fronting-ws-stealth", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["cdn-fronting-worker-audit", "--scenario", "azure-front-door-sni-parity-hardening", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
