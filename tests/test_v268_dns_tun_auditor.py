"""
Tests for Project KDN v2.68.0 — Offline `FakeIP` / Stub DNS & Multi-Vector TUN
Leak-Matrix Auditor (`kdn.apps.dns_tun_auditor`).
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.apps.dns_tun_auditor import (
    DNS_TUN_AUDIT_SCHEMA_VERSION,
    audit_dns_tun_suite,
    audit_fakeip_and_split_horizon,
    audit_sinkhole_interception,
    audit_tun_leak_matrix,
    build_dns_tun_audit_os_commands,
)
from kdn.apps.tun_leak_audit import TUNBridgeConfig
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v268_version_and_mcp_registration() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 68, 0)
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_dns_tun_audit" in names
    assert len(TOOLS_SCHEMA) >= 88


def test_clean_dns_tun_audit_suite_passes() -> None:
    res = audit_dns_tun_suite(target_os="linux")
    assert res["ok"] is True
    assert res["schema_version"] == DNS_TUN_AUDIT_SCHEMA_VERSION
    assert res["evidence_type"] == "local_dns_tun_audit"
    assert res["overall_valid"] is True
    assert res["overall_score"] == 100
    assert res["grade"] == "A_ZERO_LEAK_VERIFIED"
    assert res["fakeip_audit"]["valid"] is True
    assert res["sinkhole_audit"]["valid"] is True
    assert res["leak_matrix"]["blocked_vectors"] == 6
    assert res["leak_matrix"]["total_vectors"] == 6
    assert res["leak_matrix"]["clean_fakeip_flow_passed"] is True
    assert len(res["audit_sha256"]) == 64


def test_fakeip_outside_rfc2544_flagged() -> None:
    res = audit_fakeip_and_split_horizon(inet4_range="8.8.8.0/24", inet6_range="2001:db8::/32")
    assert res["valid"] is False
    assert res["checks"]["fakeip_v4_rfc2544_safe"] is False
    assert res["checks"]["fakeip_v6_ula_safe"] is False


def test_sinkhole_interception_catches_all_iran_ips() -> None:
    res = audit_sinkhole_interception()
    assert res["valid"] is True
    assert res["all_iran_sinkholes_caught"] is True
    assert res["clean_ip_passed"] is True
    assert len(res["tested_sinkholes"]) == 4


def test_exposed_leak_vectors_drop_score() -> None:
    exposed_cfg = TUNBridgeConfig(
        target_os="android-root",
        block_plaintext_dns53=False,
        block_dot_853=False,
        block_ipv6_leaks=False,
        block_quic_udp443=False,
        block_webrtc_stun=False,
        protect_hotspot=False,
    )
    res = audit_tun_leak_matrix(config=exposed_cfg)
    assert res["valid"] is False
    assert res["blocked_vectors"] < 6
    assert res["leak_immunity_score"] < 80


def test_dns_tun_audit_os_plans_and_mcp_cli() -> None:
    for os_name in ("windows", "linux", "android-root"):
        plan = build_dns_tun_audit_os_commands(target_os=os_name)
        assert plan["target_os"] == os_name
        assert len(plan["commands"]) >= 3

    try:
        build_dns_tun_audit_os_commands(target_os="freebsd")
        assert False, "Expected ValueError for unsupported OS"
    except ValueError:
        pass

    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool("kdn_dns_tun_audit", {"target_os": "windows", "block_dot_853": True})
    )
    assert mcp_res["ok"] is True
    assert mcp_res["os_plan"]["target_os"] == "windows"
    assert mcp_res["overall_valid"] is True

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "dns-tun-audit", "--target-os", "android-root"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["os_plan"]["target_os"] == "android-root"
    assert parsed["grade"] == "A_ZERO_LEAK_VERIFIED"


def test_fastapi_dns_tun_audit_and_supervised_section_17() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/dns-tun-audit",
        json={"target_os": "linux", "inet4_range": "198.18.0.0/15"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["evidence_type"] == "local_dns_tun_audit"
    assert data["overall_valid"] is True

    bad_resp = client.post("/api/v2/eval/dns-tun-audit", json={"target_os": "macos"})
    assert bad_resp.status_code == 400

    html_resp = client.get("/supervised")
    assert html_resp.status_code == 200
    assert "sec-dns-tun-audit" in html_resp.text
    assert "/api/v2/eval/dns-tun-audit" in html_resp.text
