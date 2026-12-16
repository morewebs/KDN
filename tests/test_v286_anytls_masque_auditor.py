"""
Project KDN v2.86.0 — Tests for sing-box 1.14+ AnyTLS & HTTP/3 CONNECT-UDP
MASQUE Metadata-Leak & Fingerprint Auditor (`test_v286_anytls_masque_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.carriers.anytls_masque_auditor import (
    audit_anytls_config,
    audit_masque_config,
    build_scenario_profiles,
    harden_anytls_and_masque_config,
    parse_anytls_padding_scheme,
    verify_anytls_masque,
    verify_anytls_masque_async,
)


def test_anytls_auditor_catches_metadata_leak_and_static_padding() -> None:
    anytls_cfg, _ = build_scenario_profiles("anytls-1.14-metadata-leak-hardening")
    pre = audit_anytls_config(anytls_cfg)
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "ANYTLS_CLIENT_METADATA_LEAK" in codes
    assert "ANYTLS_WEAK_PADDING_STOP" in codes
    assert "ANYTLS_INVALID_PADDING_GRAMMAR" in codes
    assert "ANYTLS_STATIC_PADDING_FINGERPRINT" in codes
    assert "ANYTLS_INVALID_SESSION_POOL_TIMERS" in codes
    assert "ANYTLS_NO_UTLS_FINGERPRINT" in codes

    xray_err = audit_anytls_config({"core": "xray", "protocol": "anytls"})
    assert any(f["code"] == "XRAY_ANYTLS_UNSUPPORTED" for f in xray_err["findings"])


def test_masque_auditor_catches_rfc9298_and_mtu_violations() -> None:
    _, masque_cfg = build_scenario_profiles("masque-h3-connect-udp-iran-throttle")
    pre = audit_masque_config(masque_cfg)
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "MASQUE_INVALID_EXTENDED_CONNECT" in codes
    assert "MASQUE_INVALID_URI_TEMPLATE_PATH" in codes
    assert "MASQUE_INVALID_ALPN" in codes
    assert "MASQUE_H3_DATAGRAM_DISABLED" in codes
    assert "MASQUE_EXTENDED_CONNECT_DISABLED" in codes
    assert "MASQUE_QUIC_INITIAL_UNDERSIZED" in codes
    assert "MASQUE_UDP_MTU_FRAGMENTATION_RISK" in codes
    assert "MASQUE_NO_H2_FALLBACK" in codes


def test_hardener_produces_clean_100_score_profiles() -> None:
    a_in, m_in = build_scenario_profiles("dual-anytls-masque-android-root-blackout")
    a_out, m_out, changes = harden_anytls_and_masque_config(a_in, m_in)
    assert len(changes) >= 8
    post_a = audit_anytls_config(a_out)
    post_m = audit_masque_config(m_out)
    assert post_a["passed"] is True and post_a["clean"] is True and post_a["score"] == 100
    assert post_m["passed"] is True and post_m["clean"] is True and post_m["score"] == 100
    assert a_out["client_metadata"] == ""
    assert m_out["h2_fallback_enabled"] is True
    assert parse_anytls_padding_scheme(a_out["padding_scheme"])["stop"] == 8


def test_live_loopback_anytls_1_14_metadata_leak_hardening() -> None:
    res = verify_anytls_masque(
        scenario="anytls-1.14-metadata-leak-hardening",
        target_os="linux",
    )
    assert res["status"] == "ok"
    assert res["passed"] is True
    assert res["score"] == 100
    a_gate = res["loopback_gates"]["anytls_tcp_gate"]
    m_gate = res["loopback_gates"]["masque_udp_h2_gate"]
    assert a_gate["passed"] is True
    assert a_gate["client_metadata_empty"] is True
    assert a_gate["sha256_match"] is True
    assert m_gate["passed"] is True
    assert m_gate["context_id_0x00_verified"] is True
    assert m_gate["sha256_match"] is True


def test_live_loopback_masque_iran_throttle_and_android_root_plans() -> None:
    res_win = asyncio.run(
        verify_anytls_masque_async(
            scenario="masque-h3-connect-udp-iran-throttle",
            target_os="windows",
        )
    )
    assert res_win["passed"] is True
    assert "sing-box.exe check" in " ".join(res_win["synthesized_bundle"]["selected_os_plan"]["commands"])

    res_and = verify_anytls_masque(
        scenario="dual-anytls-masque-android-root-blackout",
        target_os="android-root",
    )
    assert res_and["passed"] is True
    assert "pref 9000" in " ".join(res_and["synthesized_bundle"]["selected_os_plan"]["commands"])
    assert set(res_and["synthesized_bundle"]["os_deployment_plans"].keys()) == {"windows", "linux", "android-root"}


def test_mcp_tool_106_and_cli_110_wired() -> None:
    from kdn.cli import cli
    from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_anytls_masque_audit" in tool_names
    assert len(tool_names) >= 106

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_anytls_masque_audit",
            {"scenario": "anytls-1.14-metadata-leak-hardening", "target_os": "linux"},
        )
    )
    assert mcp_res["passed"] is True
    assert mcp_res["version"] == "2.86.0"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["anytls-masque-audit", "--scenario", "masque-h3-connect-udp-iran-throttle", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["target_os"] == "windows"


def test_fastapi_route_and_supervised_workbench_section_35() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/anytls-masque-audit",
        json={"scenario": "dual-anytls-masque-android-root-blackout", "target_os": "android-root"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["score"] == 100

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-anytls-masque-audit" in wb.text
    assert "runAnytlsMasqueAudit" in wb.text
