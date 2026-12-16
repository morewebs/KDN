"""
Project KDN v2.90.0 — Tests for NaiveProxy (Chrome-Stack HTTPS ForwardProxy)
& Caddy Decoy Active-Probe Auditor (`test_v290_naiveproxy_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.naiveproxy_auditor import (
    audit_caddy_forwardproxy_decoy,
    audit_chrome_stack_padding_and_tls,
    audit_http2_http3_transport_parity,
    build_naiveproxy_scenario_profile,
    harden_naiveproxy_profile,
    verify_naiveproxy_audit,
    verify_naiveproxy_audit_async,
)


def test_caddy_forwardproxy_auditor_catches_missing_fork_probe_resistance_and_weak_auth() -> None:
    prof = build_naiveproxy_scenario_profile("caddy-forwardproxy-active-probe-decoy")
    pre = audit_caddy_forwardproxy_decoy(prof["caddy_frontend"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "NAIVE_MISSING_PADDING_FORK" in codes
    assert "NAIVE_BAD_DIRECTIVE_ORDER" in codes
    assert "NAIVE_BAD_SITE_ADDRESS_ORDER" in codes
    assert "NAIVE_MISSING_HIDE_IP" in codes
    assert "NAIVE_MISSING_HIDE_VIA" in codes
    assert "NAIVE_MISSING_PROBE_RESISTANCE" in codes
    assert "NAIVE_WEAK_BASIC_AUTH" in codes
    assert "NAIVE_ACTIVITY_LOG_LEAK" in codes
    assert "NAIVE_MISSING_DECOY_SITE" in codes


def test_chrome_stack_auditor_catches_concurrency_self_signed_padding_and_stale_stack() -> None:
    prof = build_naiveproxy_scenario_profile("singbox-cronet-h3-quic-padding-audit")
    pre = audit_chrome_stack_padding_and_tls(prof["chrome_stack"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "NAIVE_PADDING_DISABLED" in codes
    assert "NAIVE_INSECURE_CONCURRENCY_HIGH" in codes
    assert "NAIVE_SELF_SIGNED_CERT" in codes
    assert "NAIVE_STALE_CHROME_STACK" in codes
    assert "NAIVE_NON_CHROME_ALPN" in codes


def test_http2_http3_transport_auditor_catches_quiche_cc_window_and_missing_h2_fallback() -> None:
    prof = build_naiveproxy_scenario_profile("singbox-cronet-h3-quic-padding-audit")
    pre = audit_http2_http3_transport_parity(prof["transport"])
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "NAIVE_INVALID_QUIC_CC" in codes
    assert "NAIVE_UNSAFE_RECEIVE_WINDOW" in codes
    assert "NAIVE_NO_H2_FALLBACK" in codes
    assert "NAIVE_INVALID_UOT_CONFIG" in codes


def test_hardener_repairs_all_three_naiveproxy_scenarios_to_100() -> None:
    for scen in (
        "caddy-forwardproxy-active-probe-decoy",
        "singbox-cronet-h3-quic-padding-audit",
        "android-root-naive-h2-fallback",
    ):
        prof = build_naiveproxy_scenario_profile(scen)
        hardened, changes = harden_naiveproxy_profile(prof)
        assert len(changes) >= 4
        c = audit_caddy_forwardproxy_decoy(hardened["caddy_frontend"])
        s = audit_chrome_stack_padding_and_tls(hardened["chrome_stack"])
        t = audit_http2_http3_transport_parity(hardened["transport"])
        assert c["passed"] is True and c["score"] == 100
        assert s["passed"] is True and s["score"] == 100
        assert t["passed"] is True and t["score"] == 100


def test_live_loopback_active_probe_padding_and_quic_fallback_gates_and_3os_plans() -> None:
    res_lin = verify_naiveproxy_audit(scenario="caddy-forwardproxy-active-probe-decoy", target_os="linux")
    assert res_lin["status"] == "ok"
    assert res_lin["passed"] is True
    assert res_lin["score"] == 100
    gates = res_lin["loopback_gates"]
    assert gates["caddy_active_probe_decoy_gate"]["passed"] is True
    assert gates["caddy_active_probe_decoy_gate"]["bad_connect_no_407_leak"] is True
    assert gates["naive_padding_frame_variance_gate"]["passed"] is True
    assert gates["naive_padding_frame_variance_gate"]["distinct_wire_lengths"] >= 6
    assert gates["quic_to_h2_fallback_gate"]["passed"] is True
    assert "probe_resistance" in res_lin["synthesized_bundle"]["caddyfile"]

    res_win = asyncio.run(
        verify_naiveproxy_audit_async(scenario="singbox-cronet-h3-quic-padding-audit", target_os="windows")
    )
    assert res_win["passed"] is True
    assert "libcronet.dll" in " ".join(res_win["synthesized_bundle"]["selected_os_plan"]["commands"])

    res_and = verify_naiveproxy_audit(scenario="android-root-naive-h2-fallback", target_os="android-root")
    assert res_and["passed"] is True
    assert "pref 9000" in " ".join(res_and["synthesized_bundle"]["selected_os_plan"]["commands"])
    assert set(res_and["synthesized_bundle"]["os_deployment_plans"].keys()) == {"windows", "linux", "android-root"}


def test_mcp_tool_110_and_cli_114_wired() -> None:
    from kdn.cli import cli
    from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_naiveproxy_audit" in tool_names
    assert len(tool_names) >= 110

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_naiveproxy_audit",
            {"scenario": "singbox-cronet-h3-quic-padding-audit", "target_os": "linux"},
        )
    )
    assert mcp_res["passed"] is True
    assert mcp_res["version"] == __version__

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["naiveproxy-audit", "--scenario", "android-root-naive-h2-fallback", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["target_os"] == "windows"


def test_fastapi_route_and_supervised_workbench_section_39() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/naiveproxy-audit",
        json={"scenario": "caddy-forwardproxy-active-probe-decoy", "target_os": "android-root"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["score"] == 100

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-naiveproxy-audit" in wb.text
    assert "runNaiveproxyAudit" in wb.text
