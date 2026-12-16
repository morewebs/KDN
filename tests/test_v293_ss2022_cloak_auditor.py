"""Tests for Project KDN v2.93.0 — Shadowsocks-2022 (SIP022/SIP023) + ShadowQUIC / Cloak Active-Probe & Replay-Protection Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.ss2022_cloak_auditor import (
    SUPPORTED_SS2022_CLOAK_SCENARIOS,
    audit_ss2022_cloak_profile,
    get_ss2022_cloak_scenario_profile,
    repair_ss2022_cloak_profile,
    verify_ss2022_cloak_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v293_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 93, 0)


def test_v293_ss2022_multiuser_eih_replay_audit_and_repair() -> None:
    bad = get_ss2022_cloak_scenario_profile("ss2022-multiuser-eih-replay")
    before = audit_ss2022_cloak_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "SS2022-BAD-PSK-LENGTH" in ids
    assert "SS2022-EIH-CHACHA-UNSUPPORTED" in ids
    assert "SS2022-EIH-KEY-MISMATCH" in ids
    assert "SS2022-CLOCK-SKEW-EXCEEDED" in ids
    assert "SS2022-SALT-WINDOW-SHORT" in ids
    assert "SS2022-PROBE-BYTE-LEAK" in ids

    repaired, cfg = repair_ss2022_cloak_profile(bad, target_os="linux")
    after = audit_ss2022_cloak_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["cipher"] == "2022-blake3-aes-256-gcm"
    assert cfg["key_bytes"] == 32
    assert cfg["salt_cache_ttl_s"] >= 60
    assert cfg["tcp_multiplex_padding"] is True
    assert cfg["udp_over_tcp"] is True


def test_v293_cloak_active_probe_decoy_audit_and_repair() -> None:
    bad = get_ss2022_cloak_scenario_profile("cloak-ss2022-active-probe-decoy")
    before = audit_ss2022_cloak_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "SS2022-LEGACY-CIPHER" in ids
    assert "CLOAK-INVALID-REDIR-ADDR" in ids
    assert "CLOAK-PROXYBOOK-MISMATCH" in ids
    assert "CLOAK-EXCESSIVE-NUMCONN" in ids
    assert "CLOAK-INVALID-BROWSER-SIG" in ids
    assert "CLOAK-WEAK-UID" in ids

    repaired, cfg = repair_ss2022_cloak_profile(bad, target_os="windows")
    after = audit_ss2022_cloak_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["cloak_redir_addr"] == "www.bing.com:443"
    assert cfg["cloak_num_conn"] == 4
    assert "w32tm /resync /force" in after["platform_remediation"]["commands"][0]


def test_v293_shadowquic_jls_0rtt_android_root_audit_and_repair() -> None:
    bad = get_ss2022_cloak_scenario_profile("shadowquic-jls-0rtt-android-root")
    before = audit_ss2022_cloak_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "SHADOWQUIC-MISSING-JLS-SNI" in ids
    assert "SHADOWQUIC-NO-0RTT" in ids
    assert "SHADOWQUIC-WEAK-PASSWORD" in ids
    assert "SHADOWQUIC-OVERSIZED-MTU" in ids
    assert "SHADOWQUIC-ANDROID-SU-GUARD-MISSING" in ids

    repaired, cfg = repair_ss2022_cloak_profile(bad, target_os="android-root")
    after = audit_ss2022_cloak_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["shadowquic_max_udp_bytes"] == 1280
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v293_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_SS2022_CLOAK_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_ss2022_cloak_audit(scenario=scen, target_os=os_name)
        assert res["version"] == __version__
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "ss2022_replay_and_timestamp_gate",
            "cloak_active_probe_redir_gate",
            "shadowquic_jls_0rtt_udp_gate",
        }


def test_v293_fastapi_route_and_supervised_section_42() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/ss2022-cloak-audit",
        json={"scenario": "ss2022-multiuser-eih-replay", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-ss2022-cloak-audit"' in html
    assert "runSS2022CloakAudit()" in html
    assert "/api/v2/eval/ss2022-cloak-audit" in html


def test_v293_mcp_tool_113_and_cli_117() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_ss2022_cloak_audit" in names
    assert len(names) >= 113

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_ss2022_cloak_audit",
            {"scenario": "cloak-ss2022-active-probe-decoy", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["ss2022-cloak-audit", "--scenario", "shadowquic-jls-0rtt-android-root", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
