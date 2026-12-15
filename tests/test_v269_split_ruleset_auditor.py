"""
Tests for Project KDN v2.69.0 — Offline Per-App Split-Tunnel & GeoIP/GeoSite
Rule-Set Parity Auditor (`kdn.router.split_ruleset_auditor`).
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.split_ruleset_auditor import (
    SPLIT_RULESET_AUDIT_SCHEMA_VERSION,
    audit_ruleset_bundle_and_delta,
    audit_split_flow_matrix,
    audit_split_ruleset_suite,
    audit_split_tunnel_compilation,
    build_split_ruleset_audit_os_commands,
)
from kdn.router.split_tunnel import build_default_policy


def test_v269_version_and_mcp_registration() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 69, 0)
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_split_ruleset_audit" in names
    assert len(TOOLS_SCHEMA) >= 89


def test_clean_split_ruleset_audit_suite_passes() -> None:
    res = audit_split_ruleset_suite(target_os="linux")
    assert res["ok"] is True
    assert res["schema_version"] == SPLIT_RULESET_AUDIT_SCHEMA_VERSION
    assert res["evidence_type"] == "local_split_ruleset_audit"
    assert res["overall_valid"] is True
    assert res["parity_score"] == 100
    assert res["grade"] == "A_PARITY_VERIFIED"
    assert res["compilation_audit"]["valid"] is True
    assert res["flow_matrix_audit"]["passed_flows"] == 6
    assert res["flow_matrix_audit"]["total_flows"] == 6
    assert res["ruleset_audit"]["valid"] is True
    assert res["ruleset_audit"]["checks"]["sinkhole_cidr_sanitized"] is True
    assert res["ruleset_audit"]["checks"]["oob_delta_tamper_rejected"] is True
    assert len(res["audit_sha256"]) == 64


def test_split_tunnel_compilation_all_scenarios() -> None:
    for sc in (
        "iran-nin-banking-direct",
        "android-root-per-uid-tproxy",
        "linux-cgroupv2-split",
        "windows-process-strict-tunnel",
    ):
        res = audit_split_tunnel_compilation(scenario=sc)
        assert res["valid"] is True
        assert res["score"] == 100
        assert res["targets_verified"] == 5


def test_flow_matrix_catches_disabled_leak_blocks() -> None:
    pol = build_default_policy("iran-nin-banking-direct")
    pol.block_dot_853 = False
    pol.block_quic_udp443 = False
    res = audit_split_flow_matrix(policy=pol)
    assert res["valid"] is False
    assert res["passed_flows"] == 4
    assert res["score"] < 80


def test_ruleset_bundle_and_oob_delta_sms_chunking() -> None:
    res = audit_ruleset_bundle_and_delta(profile="iran-nin-full", target_os="android-root")
    assert res["valid"] is True
    assert res["score"] == 100
    assert res["sms_chunk_count"] >= 1
    assert res["max_sms_chunk_len"] <= 140
    assert res["checks"]["singbox_source_v3_ok"] is True
    assert res["checks"]["oob_delta_roundtrip_hash_ok"] is True


def test_split_ruleset_os_plans_and_mcp_cli() -> None:
    for os_name in ("windows", "linux", "android-root"):
        plan = build_split_ruleset_audit_os_commands(target_os=os_name)
        assert plan["target_os"] == os_name
        assert len(plan["commands"]) >= 3

    try:
        build_split_ruleset_audit_os_commands(target_os="darwin")
        assert False, "Expected ValueError for unsupported OS"
    except ValueError:
        pass

    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_split_ruleset_audit",
            {"target_os": "windows", "scenario": "windows-process-strict-tunnel"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["os_plan"]["target_os"] == "windows"
    assert mcp_res["overall_valid"] is True

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["--json", "split-ruleset-audit", "--target-os", "android-root", "--scenario", "android-root-per-uid-tproxy"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["os_plan"]["target_os"] == "android-root"
    assert parsed["grade"] == "A_PARITY_VERIFIED"


def test_fastapi_split_ruleset_audit_and_supervised_section_18() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/split-ruleset-audit",
        json={"target_os": "linux", "scenario": "iran-nin-banking-direct"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["evidence_type"] == "local_split_ruleset_audit"
    assert data["overall_valid"] is True

    bad_resp = client.post("/api/v2/eval/split-ruleset-audit", json={"target_os": "solaris"})
    assert bad_resp.status_code == 400

    html_resp = client.get("/supervised")
    assert html_resp.status_code == 200
    assert "sec-split-ruleset-audit" in html_resp.text
    assert "/api/v2/eval/split-ruleset-audit" in html_resp.text
