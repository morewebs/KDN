"""
Project KDN v2.89.0 — Tests for DNSTT / VayDNS / Slipstream Authoritative
NS Delegation, Port-53 DNS-Router & Multi-Resolver Bandwidth-Bottleneck Auditor
(`test_v289_dns_tunnel_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.carriers.dns_tunnel_auditor import (
    audit_multi_resolver_bottleneck,
    audit_ns_delegation_and_glue,
    audit_port53_dns_router,
    build_dns_tunnel_scenario_profile,
    harden_dns_tunnel_profile,
    verify_dns_tunnel_audit,
    verify_dns_tunnel_audit_async,
)


def test_ns_delegation_auditor_catches_circular_glue_proxy_sinkhole_and_bad_key() -> None:
    prof = build_dns_tunnel_scenario_profile("iran-dns-only-blackout-multitunnel")
    pre = audit_ns_delegation_and_glue(prof["ns_delegation"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "DNS_CIRCULAR_GLUE_DEPENDENCY" in codes
    assert "DNS_GLUE_PROXIED_ORANGE_CLOUD" in codes
    assert "DNS_INVALID_OR_SINKHOLE_GLUE_IP" in codes
    assert "DNS_INVALID_CURVE25519_PUBKEY" in codes


def test_port53_dns_router_auditor_catches_collisions_mtu_and_missing_tcp53() -> None:
    prof = build_dns_tunnel_scenario_profile("iran-dns-only-blackout-multitunnel")
    pre = audit_port53_dns_router(prof["dns_router"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "DNS_ROUTER_SUBDOMAIN_COLLISION" in codes
    assert "DNS_ROUTER_BACKEND_PORT_COLLISION" in codes
    assert "DNS_MISSING_TCP53_RFC7766_BRIDGE" in codes
    assert "DNS_UNSAFE_UPLOAD_MTU" in codes


def test_multi_resolver_bottleneck_auditor_catches_icmp_gate_sinkhole_and_spof() -> None:
    prof = build_dns_tunnel_scenario_profile("iran-dns-only-blackout-multitunnel")
    pre = audit_multi_resolver_bottleneck(prof["resolver_pool"], upload_mtu_bytes=80)
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "DNS_ICMP_PING_GATE_BROKEN" in codes
    assert "DNS_POOL_CONTAINS_SINKHOLE" in codes
    assert "DNS_SINGLE_RESOLVER_SPOF" in codes
    assert "DNS_BANDWIDTH_BOTTLENECK" in codes


def test_hardener_repairs_all_three_dns_tunnel_scenarios_to_100() -> None:
    for scen in (
        "iran-dns-only-blackout-multitunnel",
        "slipstream-quic-vs-vaydns-edns-bottleneck",
        "android-root-soar-tcp53-fallback",
    ):
        prof = build_dns_tunnel_scenario_profile(scen)
        hardened, changes = harden_dns_tunnel_profile(prof)
        assert len(changes) >= 3
        ns = audit_ns_delegation_and_glue(hardened["ns_delegation"])
        rt = audit_port53_dns_router(hardened["dns_router"])
        pl = audit_multi_resolver_bottleneck(hardened["resolver_pool"], hardened["dns_router"]["upload_mtu_bytes"])
        assert ns["passed"] is True and ns["score"] == 100
        assert rt["passed"] is True and rt["score"] == 100
        assert pl["passed"] is True and pl["score"] == 100


def test_live_udp_and_tcp53_loopback_gates_and_3os_plans() -> None:
    res_lin = verify_dns_tunnel_audit(scenario="iran-dns-only-blackout-multitunnel", target_os="linux")
    assert res_lin["status"] == "ok"
    assert res_lin["passed"] is True
    assert res_lin["score"] == 100
    gates = res_lin["loopback_gates"]
    assert gates["dns_router_subdomain_dispatch_gate"]["passed"] is True
    assert gates["tcp53_rfc7766_fallback_gate"]["passed"] is True
    assert gates["tcp53_rfc7766_fallback_gate"]["pipelined_frames_verified"] == 2
    assert gates["multi_resolver_striping_gate"]["passed"] is True
    assert gates["multi_resolver_striping_gate"]["sinkhole_quarantined"] is True

    res_win = asyncio.run(
        verify_dns_tunnel_audit_async(scenario="slipstream-quic-vs-vaydns-edns-bottleneck", target_os="windows")
    )
    assert res_win["passed"] is True
    assert "slipstream-client-windows-amd64.exe" in " ".join(res_win["synthesized_bundle"]["selected_os_plan"]["commands"])

    res_and = verify_dns_tunnel_audit(scenario="android-root-soar-tcp53-fallback", target_os="android-root")
    assert res_and["passed"] is True
    assert "pref 9000" in " ".join(res_and["synthesized_bundle"]["selected_os_plan"]["commands"])
    assert set(res_and["synthesized_bundle"]["os_deployment_plans"].keys()) == {"windows", "linux", "android-root"}


def test_mcp_tool_109_and_cli_113_wired() -> None:
    from kdn.cli import cli
    from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_dns_tunnel_audit" in tool_names
    assert len(tool_names) >= 109

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_dns_tunnel_audit",
            {"scenario": "slipstream-quic-vs-vaydns-edns-bottleneck", "target_os": "linux"},
        )
    )
    assert mcp_res["passed"] is True
    from kdn import __version__
    assert mcp_res["version"] == __version__

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["dns-tunnel-audit", "--scenario", "android-root-soar-tcp53-fallback", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["target_os"] == "windows"


def test_fastapi_route_and_supervised_workbench_section_38() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/dns-tunnel-audit",
        json={"scenario": "iran-dns-only-blackout-multitunnel", "target_os": "android-root"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["score"] == 100

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-dns-tunnel-audit" in wb.text
    assert "runDnsTunnelAudit" in wb.text
