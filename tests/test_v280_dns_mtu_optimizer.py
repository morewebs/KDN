"""
Project KDN v2.80.0 — Tests for Adaptive Short-MTU DNS Tunnel & Multi-Domain
Rotation Optimizer (`tests/test_v280_dns_mtu_optimizer.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.dns_mtu_optimizer import (
    DNS_MTU_OPTIMIZER_VERSION,
    DNS_MTU_SCENARIOS,
    DNSTunnelDomainPool,
    SUPPORTED_TARGET_OS,
    build_dns_tunnel_query,
    encode_dns_qname,
    optimize_dns_mtu,
    optimize_dns_mtu_async,
    synthesize_dns_mtu_profile,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v280_version_and_constants() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 80, 0)
    assert DNS_MTU_OPTIMIZER_VERSION == "2.80.0"
    assert SUPPORTED_TARGET_OS == ("windows", "linux", "android-root")
    assert len(DNS_MTU_SCENARIOS) == 3


def test_v280_rfc1035_qname_and_query_wire_builder() -> None:
    wire = encode_dns_qname("t2.static-sync.example")
    assert wire.endswith(b"\x00")
    pkt, qname, qlen = build_dns_tunnel_query("t2.static-sync.example", 68)
    assert qname.endswith("t2.static-sync.example")
    assert qlen <= 68
    assert len(pkt) > qlen + 12


def test_v280_strict_short_mtu_68b_and_sinkhole_quarantine() -> None:
    res = asyncio.run(
        optimize_dns_mtu_async(
            scenario="iran-strict-short-mtu-68b",
            target_os="android-root",
        )
    )
    assert res["ok"] is True
    assert res["discovered_safe_qname_wire_bytes"] <= 68
    assert res["discovered_safe_edns0_bytes"] == 320
    assert "t1.cdn-metrics.example" in res["domain_pool"]["quarantined_domains"]
    assert "t2.static-sync.example" in res["domain_pool"]["active_domains"]
    prof = res["recommended_profile"]
    assert prof["profile_tier"] == "xdns-ultra-short-mtu"
    assert prof["vaydns_config"]["tcp_fallback_soar"] is True
    assert prof["os_deployment_plan"]["target_os"] == "android-root"


def test_v280_moderate_and_open_scenarios_and_domain_pool() -> None:
    mod = optimize_dns_mtu(scenario="iran-moderate-101b-edns512", target_os="windows")
    assert mod["ok"] is True
    assert mod["discovered_safe_qname_wire_bytes"] <= 101
    assert mod["discovered_safe_edns0_bytes"] == 512
    assert "t1.cdn-metrics.example" in mod["domain_pool"]["quarantined_domains"]
    assert mod["recommended_profile"]["profile_tier"] == "vaydns-short-mtu"
    assert mod["recommended_profile"]["os_deployment_plan"]["target_os"] == "windows"

    open_res = optimize_dns_mtu(scenario="open-edns-1232b", target_os="linux")
    assert open_res["ok"] is True
    assert open_res["discovered_safe_qname_wire_bytes"] >= 180
    assert open_res["discovered_safe_edns0_bytes"] == 1232
    assert open_res["recommended_profile"]["profile_tier"] == "vaydns-standard-edns"

    pool = DNSTunnelDomainPool(["a.example", "b.example"])
    pool.record_sinkhole("a.example", "10.10.34.36")
    assert pool.next_active_domain() == "b.example"
    pool.record_nxdomain("b.example")
    assert pool.next_active_domain() is None


def test_v280_mcp_tool_100_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_dns_mtu_optimize" in names
    assert len(TOOLS_SCHEMA) >= 100

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool(
            "kdn_dns_mtu_optimize",
            {"scenario": "iran-strict-short-mtu-68b", "target_os": "linux"},
        )
    )
    assert res["ok"] is True
    assert res["recommended_profile"]["profile_tier"] == "xdns-ultra-short-mtu"


def test_v280_cli_subcommand_104() -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["dns-mtu-optimize", "--scenario", "iran-moderate-101b-edns512", "--target-os", "windows"],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["ok"] is True
    assert data["discovered_safe_edns0_bytes"] == 512


def test_v280_fastapi_route_and_workbench_section_29() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/dns-mtu-optimize",
        json={"scenario": "iran-strict-short-mtu-68b", "target_os": "android-root"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["recommended_profile"]["profile_tier"] == "xdns-ultra-short-mtu"

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-dns-mtu-optimizer" in wb.text
    assert "runDnsMtuOptimize" in wb.text
