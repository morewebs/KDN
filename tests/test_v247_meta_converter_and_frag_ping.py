"""
Tests for Project KDN v2.47.0 — Unified Share-Link Meta-Converter,
Real-Core Subprocess Fragment Ping & IP-Security / Clean-IP Analyzer:
1. Unified 10-scheme Share-Link & Multi-Core Config Meta-Converter (`kdn/router/meta_converter.py`)
2. Real-Core Fragment Ping (/generate_204 + Grid Sweep) & IP-Security Analyzer (`kdn/probe/fragment_ping.py`)
3. Modular MCP (67 tools), CLI (71 commands), Agent SDK & FastAPI Telemetry v3 wiring.
"""

from __future__ import annotations

import base64
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.fragment_ping import (
    IPSecurityAnalyzer,
    run_live_fragment_ping_and_ip_audit,
)
from kdn.router.meta_converter import (
    convert_proxy_bundle,
    parse_structured_or_text_bundle,
    run_live_meta_converter_test,
)


def test_v247_version_and_tool_counts() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 47, 0)
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert len(tool_names) >= 67
    assert "kdn_meta_converter" in tool_names
    assert "kdn_fragment_ping_ip_audit" in tool_names


def test_meta_converter_all_schemes_and_sinkhole_filter() -> None:
    res = run_live_meta_converter_test(target_os="linux")
    assert res["ok"] is True
    assert res["stats"]["deduplicated_count"] == 9
    assert res["stats"]["sinkhole_dropped"] == 1
    assert res["xray_fragment_injected"] is True
    assert res["singbox_roundtrip_count"] == 5
    assert res["clash_roundtrip_count"] == 5
    assert res["singbox_roundtrip_format"] == "sing-box_json"
    assert res["clash_roundtrip_format"] == "clash_mihomo_yaml"


def test_meta_converter_base64_subscription_blob() -> None:
    raw = (
        "vless://11111111-1111-1111-1111-111111111111@104.16.10.5:443?security=tls&type=ws&sni=edge.example.com#cf1\n"
        "trojan://pass123@198.51.100.20:443?security=tls&sni=tr.example.com#tr1\n"
    )
    b64_blob = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    nodes, stats = parse_structured_or_text_bundle(b64_blob)
    assert stats["detected_format"] == "base64_subscription"
    assert len(nodes) == 2

    bundle = convert_proxy_bundle(b64_blob, target_format="all", inject_fragment=True, target_os="windows")
    assert bundle["ok"] is True
    assert len(bundle["xray_json"]["outbounds"]) >= 4
    assert "KDN-AUTO" in bundle["clash_mihomo_yaml"]


@pytest.mark.asyncio
async def test_live_fragment_ping_and_ip_security_analyzer() -> None:
    res = await run_live_fragment_ping_and_ip_audit(target_os="android-root")
    assert res["ok"] is True
    assert res["winning_edge"]["target_label"] == "cf-clean-fast"
    assert res["winning_edge"]["http_status"] == 204
    assert res["winning_edge"]["sustained_ok"] is True
    assert res["ranked_edges"][-1]["target_label"] == "irgfw-stalled"
    assert res["ranked_edges"][-1]["ok"] is False
    assert res["best_fragment_profile"]["score"] > 0

    analyzer = IPSecurityAnalyzer()
    mitm = analyzer.analyze_ip("104.16.10.5", tls_mitm_detected=True)
    assert mitm.classification == "SINKHOLE_OR_BLOCKED"
    assert "TLS_MITM_OR_CERT_MISMATCH" in mitm.risk_flags

    sink = analyzer.analyze_ip("10.10.34.36")
    assert sink.is_sinkhole is True
    assert sink.cleanliness_score == 0
    assert "CF-Connecting-IP" in analyzer.synthesize_ip_security_worker_js()


@pytest.mark.asyncio
async def test_mcp_and_agent_sdk_v247_dispatch() -> None:
    srv = KDNMCPServer()
    r1 = await srv.dispatch_tool("kdn_meta_converter", {"mode": "live_test", "target_os": "windows"})
    assert r1["ok"] is True and r1["xray_fragment_injected"] is True

    r2 = await srv.dispatch_tool("kdn_fragment_ping_ip_audit", {"mode": "analyze_ip", "ip": "185.143.233.10"})
    assert r2["ok"] is True and r2["report"]["classification"] == "DOMESTIC_NIN_RELAY"

    agent = AutonomousBlackoutAgent()
    r3 = await agent.run_fragment_ping_ip_audit(mode="worker_js")
    assert r3["ok"] is True and "CF-Connecting-IP" in r3["worker_js"]


def test_cli_v247_commands() -> None:
    runner = CliRunner()
    for args in (
        ["meta-convert", "--mode", "live_test", "--target-os", "linux"],
        ["frag-ping", "--mode", "analyze_ip", "--ip", "104.16.10.5"],
        ["frag-ping", "--mode", "worker_js"],
    ):
        res = runner.invoke(cli, args)
        assert res.exit_code == 0, res.output
        data = json.loads(res.output)
        assert data["ok"] is True


def test_fastapi_v247_routes() -> None:
    client = TestClient(app)
    for path, payload in (
        ("/api/v2/ecosystem/meta-convert", {"mode": "live_test"}),
        ("/api/v2/ecosystem/frag-ping", {"mode": "analyze_ip", "ip": "10.10.34.35"}),
    ):
        resp = client.post(path, json=payload)
        assert resp.status_code == 200
        assert resp.json()["ok"] is True
