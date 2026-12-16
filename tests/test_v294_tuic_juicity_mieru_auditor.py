"""Tests for Project KDN v2.94.0 — TUIC v5 + Juicity + Mieru Multiplexed TCP/UDP & Congestion-Control Active-Probe Hygiene Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.tuic_juicity_mieru_auditor import (
    SUPPORTED_TJM_SCENARIOS,
    audit_tjm_profile,
    get_tjm_scenario_profile,
    repair_tjm_profile,
    verify_tjm_audit,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v294_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 94, 0)


def test_v294_tuic_v5_bbr_replay_audit_and_repair() -> None:
    bad = get_tjm_scenario_profile("tuic-v5-bbr-replay-hardening")
    before = audit_tjm_profile(bad, target_os="linux")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "TUIC-LEGACY-V4-UNSUPPORTED" in ids
    assert "TUIC-UDP-MODE-CONFLICT" in ids
    assert "TUIC-ZERO-RTT-REPLAY-RISK" in ids
    assert "TUIC-TLS-H3-MISSING" in ids

    repaired, cfg = repair_tjm_profile(bad, target_os="linux")
    after = audit_tjm_profile(repaired, target_os="linux")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["tuic_congestion_control"] == "bbr"
    assert cfg["tuic_zero_rtt_handshake"] is False


def test_v294_juicity_cert_pin_uos_audit_and_repair() -> None:
    bad = get_tjm_scenario_profile("juicity-cert-pin-uos-blackout")
    before = audit_tjm_profile(bad, target_os="windows")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "JUICITY-INVALID-UUID" in ids
    assert "JUICITY-INSECURE-CERT-PIN" in ids
    assert "JUICITY-NO-UDP-OVER-STREAM" in ids

    repaired, cfg = repair_tjm_profile(bad, target_os="windows")
    after = audit_tjm_profile(repaired, target_os="windows")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["juicity_pinned_sha256_len"] == 64
    assert cfg["juicity_udp_over_stream"] is True
    assert "w32tm /resync /force" in after["platform_remediation"]["commands"][0]


def test_v294_mieru_multiplex_low_entropy_audit_and_repair() -> None:
    bad = get_tjm_scenario_profile("mieru-multiplex-low-entropy-dpi")
    before = audit_tjm_profile(bad, target_os="android-root")
    assert not before["passed"]
    ids = {f["id"] for f in before["findings"]}
    assert "MIERU-PORT-AND-RANGE-CONFLICT" in ids
    assert "MIERU-MTU-OUT-OF-RANGE" in ids
    assert "MIERU-CLOCK-SKEW-EXCEEDED" in ids
    assert "MIERU-SSRF-PRIVATE-IP-EXPOSED" in ids
    assert "MIERU-TRAFFIC-PATTERN-BOUNDS" in ids
    assert "MIERU-LOW-ENTROPY-DISABLED" in ids

    repaired, cfg = repair_tjm_profile(bad, target_os="android-root")
    after = audit_tjm_profile(repaired, target_os="android-root")
    assert after["passed"]
    assert after["score"] == 100
    assert cfg["mieru_mtu"] == 1280
    assert cfg["mieru_multiplexing"] == "MULTIPLEXING_HIGH"
    assert cfg["mieru_low_entropy_mode"] == "LOW_ENTROPY_MODE_48"
    assert "su -c" in after["platform_remediation"]["commands"][0]


def test_v294_live_loopback_gates_all_scenarios() -> None:
    for scen, os_name in zip(SUPPORTED_TJM_SCENARIOS, ("linux", "windows", "android-root")):
        res = verify_tjm_audit(scenario=scen, target_os=os_name)
        assert res["version"] == __version__
        assert res["overall_passed"] is True
        assert res["all_gates_passed"] is True
        assert res["after_audit"]["score"] == 100
        gate_names = {g["gate"] for g in res["loopback_gates"]}
        assert gate_names == {
            "tuic_v5_auth_timeout_and_replay_gate",
            "juicity_cert_pin_and_uos_gate",
            "mieru_portrange_and_time_window_gate",
        }


def test_v294_fastapi_route_and_supervised_section_43() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/tuic-juicity-mieru-audit",
        json={"scenario": "tuic-v5-bbr-replay-hardening", "target_os": "linux"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["after_audit"]["score"] == 100

    html = client.get("/supervised").text
    assert 'id="sec-tuic-juicity-mieru-audit"' in html
    assert "runTJMAudit()" in html
    assert "/api/v2/eval/tuic-juicity-mieru-audit" in html


def test_v294_mcp_tool_114_and_cli_118() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_tuic_juicity_mieru_audit" in names
    assert len(names) >= 114

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_tuic_juicity_mieru_audit",
            {"scenario": "juicity-cert-pin-uos-blackout", "target_os": "android-root"},
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["tuic-juicity-mieru-audit", "--scenario", "mieru-multiplex-low-entropy-dpi", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
