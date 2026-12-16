"""
Project KDN v2.87.0 — Tests for Active-Probe & Decoy-Certificate Fallback
Auditor for ShadowTLS v3, Xray REALITY & Tor WebTunnel
(`test_v287_active_probe_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.carriers.active_probe_auditor import (
    audit_reality_active_probe,
    audit_shadowtls_active_probe,
    audit_webtunnel_active_probe,
    build_scenario_profiles,
    harden_active_probe_profiles,
    verify_active_probe,
    verify_active_probe_async,
)


def test_shadowtls_v3_auditor_catches_downgrade_and_wildcard_risk() -> None:
    st, _, _ = build_scenario_profiles("shadowtls-v3-strict-active-probe")
    pre = audit_shadowtls_active_probe(st)
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "SHADOWTLS_NOT_V3" in codes
    assert "SHADOWTLS_STRICT_MODE_DISABLED" in codes
    assert "SHADOWTLS_WILDCARD_SNI_ALL_RISK" in codes
    assert "SHADOWTLS_IRAN_SINKHOLE_DONOR" in codes
    assert "SHADOWTLS_DONOR_NOT_TLS13" in codes
    assert "SHADOWTLS_WEAK_PASSWORD" in codes
    assert "SHADOWTLS_ANTISPLICE_HMAC_DISABLED" in codes


def test_reality_auditor_catches_dest_sni_shortid_and_replay_gaps() -> None:
    _, rl, _ = build_scenario_profiles("reality-dest-cert-and-shortid-probe")
    pre = audit_reality_active_probe(rl)
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "REALITY_IRAN_SINKHOLE_DEST" in codes
    assert "REALITY_DEST_SNI_MISMATCH" in codes
    assert "REALITY_DONOR_CAPABILITY_GAP" in codes
    assert "REALITY_EMPTY_SHORT_ID_ALLOWED" in codes
    assert "REALITY_INVALID_SHORT_ID" in codes
    assert "REALITY_INVALID_X25519_KEY" in codes
    assert "REALITY_UNBOUNDED_MAX_TIME_DIFF" in codes
    assert "REALITY_NON_BROWSER_UTLS_FP" in codes


def test_webtunnel_auditor_catches_nov2026_nginx_http2_cve_and_leaks() -> None:
    _, _, wt = build_scenario_profiles("webtunnel-nginx-http2-cve-hardening")
    pre = audit_webtunnel_active_probe(wt)
    codes = {f["code"] for f in pre["findings"]}
    assert pre["passed"] is False
    assert "WEBTUNNEL_WEAK_SECRET_PATH" in codes
    assert "WEBTUNNEL_NGINX_HTTP2_CVE_2026" in codes
    assert "WEBTUNNEL_SERVER_VERSION_LEAK" in codes
    assert "WEBTUNNEL_NO_ROOT_DECOY" in codes
    assert "WEBTUNNEL_WRONG_PATH_ORACLE" in codes
    assert "WEBTUNNEL_DECOY_HEADER_LEAK" in codes
    assert "WEBTUNNEL_MISSING_WS_UPGRADE_GATE" in codes


def test_hardener_clears_all_three_stacks_to_100_score() -> None:
    st_in, _, _ = build_scenario_profiles("shadowtls-v3-strict-active-probe")
    _, rl_in, _ = build_scenario_profiles("reality-dest-cert-and-shortid-probe")
    _, _, wt_in = build_scenario_profiles("webtunnel-nginx-http2-cve-hardening")

    st_out, rl_out, wt_out, changes = harden_active_probe_profiles(st_in, rl_in, wt_in)
    assert len(changes) >= 15
    p_st = audit_shadowtls_active_probe(st_out)
    p_rl = audit_reality_active_probe(rl_out)
    p_wt = audit_webtunnel_active_probe(wt_out)
    assert p_st["passed"] is True and p_st["clean"] is True and p_st["score"] == 100
    assert p_rl["passed"] is True and p_rl["clean"] is True and p_rl["score"] == 100
    assert p_wt["passed"] is True and p_wt["clean"] is True and p_wt["score"] == 100
    assert wt_out["http2_enabled"] is False
    assert st_out["strict_mode"] is True


def test_live_loopback_gates_and_3os_deployment_plans() -> None:
    res_lin = verify_active_probe(
        scenario="shadowtls-v3-strict-active-probe",
        target_os="linux",
    )
    assert res_lin["status"] == "ok"
    assert res_lin["passed"] is True
    assert res_lin["score"] == 100
    gates = res_lin["loopback_gates"]
    assert gates["shadowtls_v3_gate"]["passed"] is True
    assert gates["shadowtls_v3_gate"]["splice_bad_record_mac_ok"] is True
    assert gates["xray_reality_gate"]["passed"] is True
    assert gates["xray_reality_gate"]["replay_probe_rejected_ok"] is True
    assert gates["tor_webtunnel_gate"]["passed"] is True
    assert gates["tor_webtunnel_gate"]["secret_ws_101_sha256_match"] is True

    res_win = asyncio.run(
        verify_active_probe_async(
            scenario="reality-dest-cert-and-shortid-probe",
            target_os="windows",
        )
    )
    assert res_win["passed"] is True
    assert "xray.exe run -test" in " ".join(res_win["synthesized_bundle"]["selected_os_plan"]["commands"])

    res_and = verify_active_probe(
        scenario="webtunnel-nginx-http2-cve-hardening",
        target_os="android-root",
    )
    assert res_and["passed"] is True
    assert "pref 9000" in " ".join(res_and["synthesized_bundle"]["selected_os_plan"]["commands"])
    assert set(res_and["synthesized_bundle"]["os_deployment_plans"].keys()) == {"windows", "linux", "android-root"}


def test_mcp_tool_107_and_cli_111_wired() -> None:
    from kdn.cli import cli
    from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_active_probe_audit" in tool_names
    assert len(tool_names) >= 107

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_active_probe_audit",
            {"scenario": "webtunnel-nginx-http2-cve-hardening", "target_os": "linux"},
        )
    )
    assert mcp_res["passed"] is True
    assert mcp_res["version"] == "2.87.0"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["active-probe-audit", "--scenario", "reality-dest-cert-and-shortid-probe", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["target_os"] == "windows"


def test_fastapi_route_and_supervised_workbench_section_36() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/active-probe-audit",
        json={"scenario": "shadowtls-v3-strict-active-probe", "target_os": "android-root"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["score"] == 100

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-active-probe-audit" in wb.text
    assert "runActiveProbeAudit" in wb.text
