"""Tests for v2.17.0 Multi-CDN Clean Anycast Edge IP Scanner & Stall-Resistant Validator."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.cdn_scanner import (
    CDN_CIDR_CATALOG,
    CDN_SCANNER_SCHEMA_VERSION,
    CDN_SCAN_SCENARIOS,
    EdgeHealthStatus,
    compute_edge_score,
    parse_cdn_trace_and_headers,
    run_cdn_scan_scenario_async,
    run_live_cdn_scan_test,
    sample_cidr_candidates,
)


@pytest.mark.asyncio
async def test_cdn_scanner_all_five_scenarios_and_stall_detection():
    # 1. iran-nov2026-cf-throttle -> detects CF mid-stream stall & recommends Fastly/Gcore
    r_cf = await run_cdn_scan_scenario_async(scenario="iran-nov2026-cf-throttle")
    assert r_cf["passed"] is True
    rep = r_cf["report"]
    assert rep["schema_version"] == CDN_SCANNER_SCHEMA_VERSION
    assert rep["cloudflare_throttled"] is True
    assert rep["stalled_count"] == 2
    assert rep["origin_only_count"] == 1
    assert rep["clean_count"] == 3
    assert rep["recommended_provider"] in ("fastly", "gcore")
    assert r_cf["policy_handoff"]["signal_fed"] is True
    assert r_cf["events_published"] >= 1

    # 2. mixed-cloudflare-clean -> ranks clean CF edges ahead of degraded/origin_only/blocked
    r_mix = await run_cdn_scan_scenario_async(scenario="mixed-cloudflare-clean")
    assert r_mix["passed"] is True
    rep_mix = r_mix["report"]
    assert rep_mix["cloudflare_throttled"] is False
    assert rep_mix["clean_count"] == 2
    assert rep_mix["degraded_count"] == 1
    assert rep_mix["origin_only_count"] == 1
    assert rep_mix["blocked_count"] == 1
    assert rep_mix["top_edges"][0]["status"] == EdgeHealthStatus.CLEAN.value
    assert rep_mix["top_edges"][0]["score"] >= 80.0

    # 3. asiatech-cf-timeout -> port 443 CF times out, port 8443 CF + Fastly/Gcore succeed
    r_asia = await run_cdn_scan_scenario_async(scenario="asiatech-cf-timeout")
    assert r_asia["passed"] is True
    rep_asia = r_asia["report"]
    assert rep_asia["blocked_count"] == 2
    assert rep_asia["clean_count"] == 3
    assert any(e["provider"] == "cloudflare" and e["port"] == 8443 for e in rep_asia["top_edges"])

    # 4. multi-cdn-healthy -> all 4 providers return clean edges
    r_ok = await run_cdn_scan_scenario_async(scenario="multi-cdn-healthy")
    assert r_ok["passed"] is True
    assert r_ok["report"]["clean_count"] == 4
    assert r_ok["report"]["cloudflare_throttled"] is False

    # 5. total-cdn-blackout -> 0 clean edges, triggers TOTAL_BLACKOUT_CONFIRMED policy signal
    r_blk = await run_cdn_scan_scenario_async(scenario="total-cdn-blackout")
    assert r_blk["passed"] is True
    assert r_blk["report"]["clean_count"] == 0
    assert r_blk["policy_handoff"]["signal_type"] == "TOTAL_BLACKOUT_CONFIRMED"


def test_cidr_sampling_exclusions_and_header_parsing():
    cands = sample_cidr_candidates(
        providers=("cloudflare", "fastly", "gcore"),
        ports=(443, 8443),
        max_per_provider=4,
        exclude_cidrs=("173.245.48.0/20",),
        seed=42,
    )
    assert len(cands) == 24  # 3 providers * 4 IPs * 2 ports
    assert all(not c.ip.startswith("173.245.") for c in cands)
    assert len(CDN_CIDR_CATALOG["cloudflare"]["ipv4_cidrs"]) >= 14

    cf_raw = (
        b"HTTP/1.1 200 OK\r\n"
        b"Server: cloudflare\r\n"
        b"CF-Ray: 91234abcd-FRA\r\n\r\n"
        b"fl=21f104\ncolo=FRA\ntls=TLSv1.3\n"
    )
    ok, colo, hdr = parse_cdn_trace_and_headers(cf_raw, "cloudflare")
    assert ok is True
    assert colo == "FRA"
    assert hdr == "91234abcd-FRA"

    fastly_raw = b"HTTP/1.1 200 OK\r\nX-Served-By: cache-ams21044-AMS\r\n\r\nok"
    ok_f, colo_f, hdr_f = parse_cdn_trace_and_headers(fastly_raw, "fastly")
    assert ok_f is True
    assert colo_f == "AMS"
    assert "cache-ams" in (hdr_f or "")

    clean_score = compute_edge_score(
        status=EdgeHealthStatus.CLEAN,
        tcp_rtt_ms=18.0,
        tls_rtt_ms=32.0,
        jitter_ms=3.0,
        reliability_pct=100.0,
        throughput_mbps=20.0,
        stall_detected=False,
    )
    stalled_score = compute_edge_score(
        status=EdgeHealthStatus.STALLED,
        tcp_rtt_ms=18.0,
        tls_rtt_ms=32.0,
        jitter_ms=3.0,
        reliability_pct=100.0,
        throughput_mbps=1.0,
        stall_detected=True,
    )
    assert clean_score > 90.0
    assert stalled_score < 20.0


@pytest.mark.asyncio
async def test_cdn_scanner_exports_and_selftest():
    res = await run_live_cdn_scan_test(target_os="android-root")
    assert res["passed"] is True
    exports = res["report"]["carrier_exports"]
    assert len(exports["kdn_splithttp_tls"]) >= 1
    assert len(exports["kdn_quic_masque"]) >= 1
    assert exports["xray_vless_xhttp"]["protocol"] == "vless"
    assert exports["xray_vless_xhttp"]["streamSettings"]["network"] == "xhttp"
    assert exports["sing_box_vless_ws"]["type"] == "vless"
    assert "su -c" in exports["platform_apply"]["android_root"]["su_command"]
    assert "KDN_CDN_EDGE=" in exports["platform_apply"]["android_root"]["magisk_conf_line"]
    assert "powershell" in exports["platform_apply"]["windows"]


@pytest.mark.asyncio
async def test_cdn_scanner_mcp_and_agent_sdk():
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_cdn_scan" in tool_names

    server = KDNMCPServer()
    resp = await server.handle_jsonrpc(
        {
            "jsonrpc": "2.0",
            "id": 917,
            "method": "tools/call",
            "params": {
                "name": "kdn_cdn_scan",
                "arguments": {
                    "mode": "scenario",
                    "scenario": "iran-nov2026-cf-throttle",
                    "target_os": "windows",
                },
            },
        }
    )
    assert resp is not None
    assert resp["result"]["isError"] is False
    data = json.loads(resp["result"]["content"][0]["text"])
    assert data["passed"] is True
    assert data["report"]["cloudflare_throttled"] is True

    agent = AutonomousBlackoutAgent()
    sdk_out = await agent.cdn_scan(scenario="asiatech-cf-timeout", target_os="linux")
    assert sdk_out["passed"] is True
    assert sdk_out["report"]["clean_count"] == 3


def test_cdn_scanner_cli_telemetry_and_gui():
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["--json", "cdn-scan", "--mode", "scenario", "--scenario", "iran-nov2026-cf-throttle", "--target-os", "linux"],
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(res.output)
    assert payload["passed"] is True
    assert payload["report"]["cloudflare_throttled"] is True

    client = TestClient(app)
    r = client.post(
        "/api/v2/probe/cdn-scan",
        json={"mode": "scenario", "scenario": "mixed-cloudflare-clean", "target_os": "linux"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["passed"] is True
    assert body["report"]["clean_count"] == 2

    html = client.get("/").text
    assert f"v{__version__}" in html
    assert "runCdnScanBtn" in html
