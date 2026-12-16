"""
Project KDN v2.88.0 — Tests for Hysteria 2 Brutal Congestion, Salamander/Gecko
Obfuscation & UDP Port-Hopping Firewall/NAT Resilience Auditor
(`test_v288_hysteria2_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.carriers.hysteria2_auditor import (
    audit_hysteria2_brutal_congestion,
    audit_hysteria2_obfs_and_masquerade,
    audit_hysteria2_port_hopping_firewall,
    build_hysteria2_scenario_profile,
    harden_hysteria2_profile,
    parse_port_hop_spec,
    verify_hysteria2_audit,
    verify_hysteria2_audit_async,
)


def test_brutal_congestion_auditor_catches_excessive_rate_and_missing_fallback() -> None:
    prof = build_hysteria2_scenario_profile("iran-cellular-udp-port-hop")
    pre = audit_hysteria2_brutal_congestion(prof["brutal"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "HY2_BRUTAL_EXCESSIVE_RATE" in codes
    assert "HY2_UNSAFE_LOSS_COMPENSATION" in codes
    assert "HY2_NO_TCP_FALLBACK_COMPANION" in codes


def test_obfs_and_masquerade_auditor_catches_weak_keys_gecko_bounds_and_leaks() -> None:
    prof = build_hysteria2_scenario_profile("salamander-gecko-and-masquerade-probe")
    pre = audit_hysteria2_obfs_and_masquerade(prof["obfs_masquerade"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "HY2_WEAK_AUTH_PASSWORD" in codes
    assert "HY2_WEAK_SALAMANDER_KEY" in codes
    assert "HY2_INVALID_GECKO_BOUNDS" in codes
    assert "HY2_MISSING_AUTH_PADDING" in codes
    assert "HY2_WEAK_MASQUERADE_MODE" in codes
    assert "HY2_MASQUERADE_SINKHOLE_URL" in codes
    assert "HY2_MASQUERADE_BANNER_LEAK" in codes
    assert "HY2_MISSING_HTTPS_PARITY" in codes


def test_port_hopping_auditor_catches_conflicts_mimic_and_dnat_mismatch() -> None:
    total, ranges, errs = parse_port_hop_spec("443,8443,20000-20099")
    assert errs == []
    assert total == 102
    assert len(ranges) == 3

    prof = build_hysteria2_scenario_profile("iran-cellular-udp-port-hop")
    pre = audit_hysteria2_port_hopping_firewall(prof["port_hopping"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "HY2_NARROW_PORT_HOP_RANGE" in codes
    assert "HY2_CONFLICTING_HOP_INTERVALS" in codes
    assert "HY2_INVALID_HOP_INTERVAL_BOUNDS" in codes
    assert "HY2_FIREWALL_DNAT_MISMATCH" in codes
    assert "HY2_MISSING_TUN_LOOP_EXCLUDE" in codes


def test_hardener_repairs_all_three_hysteria2_scenarios_to_100() -> None:
    for scen in (
        "iran-cellular-udp-port-hop",
        "salamander-gecko-and-masquerade-probe",
        "brutal-vs-bbr-nat-rebind-android-root",
    ):
        prof = build_hysteria2_scenario_profile(scen)
        hardened, changes = harden_hysteria2_profile(prof)
        assert len(changes) >= 4
        b = audit_hysteria2_brutal_congestion(hardened["brutal"])
        o = audit_hysteria2_obfs_and_masquerade(hardened["obfs_masquerade"])
        p = audit_hysteria2_port_hopping_firewall(hardened["port_hopping"])
        assert b["passed"] is True and b["score"] == 100
        assert o["passed"] is True and o["score"] == 100
        assert p["passed"] is True and p["score"] == 100


def test_live_udp_loopback_gates_and_3os_deployment_plans() -> None:
    res_lin = verify_hysteria2_audit(scenario="iran-cellular-udp-port-hop", target_os="linux")
    assert res_lin["status"] == "ok"
    assert res_lin["passed"] is True
    assert res_lin["score"] == 100
    gates = res_lin["loopback_gates"]
    assert gates["salamander_gecko_wire_gate"]["passed"] is True
    assert gates["salamander_gecko_wire_gate"]["no_plaintext_quic_leak"] is True
    assert gates["http3_masquerade_active_probe_gate"]["passed"] is True
    assert gates["http3_masquerade_active_probe_gate"]["valid_auth_233_hyok"] is True
    assert gates["udp_port_hopping_continuity_gate"]["passed"] is True
    assert gates["udp_port_hopping_continuity_gate"]["distinct_hop_ports_verified"] == 3

    res_win = asyncio.run(
        verify_hysteria2_audit_async(scenario="salamander-gecko-and-masquerade-probe", target_os="windows")
    )
    assert res_win["passed"] is True
    assert "hysteria-windows-amd64.exe" in " ".join(res_win["synthesized_bundle"]["selected_os_plan"]["commands"])

    res_and = verify_hysteria2_audit(scenario="brutal-vs-bbr-nat-rebind-android-root", target_os="android-root")
    assert res_and["passed"] is True
    assert "pref 9000" in " ".join(res_and["synthesized_bundle"]["selected_os_plan"]["commands"])
    assert set(res_and["synthesized_bundle"]["os_deployment_plans"].keys()) == {"windows", "linux", "android-root"}


def test_mcp_tool_108_and_cli_112_wired() -> None:
    from kdn.cli import cli
    from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_hysteria2_audit" in tool_names
    assert len(tool_names) >= 108

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_hysteria2_audit",
            {"scenario": "salamander-gecko-and-masquerade-probe", "target_os": "linux"},
        )
    )
    assert mcp_res["passed"] is True
    from kdn import __version__
    assert mcp_res["version"] == __version__

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["hysteria2-audit", "--scenario", "brutal-vs-bbr-nat-rebind-android-root", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["target_os"] == "windows"


def test_fastapi_route_and_supervised_workbench_section_37() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/hysteria2-audit",
        json={"scenario": "iran-cellular-udp-port-hop", "target_os": "android-root"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["score"] == 100

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-hysteria2-audit" in wb.text
    assert "runHysteria2Audit" in wb.text
