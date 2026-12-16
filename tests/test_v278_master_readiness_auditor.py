"""
Project KDN v2.78.0 — Tests for Offline Unified Blackout Readiness & Master
Compliance Rollup Auditor (`tests/test_v278_master_readiness_auditor.py`)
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
from kdn.probe.master_readiness_auditor import (
    PILLAR_WEIGHTS,
    SUPPORTED_TARGET_OS,
    audit_master_readiness,
    audit_master_readiness_async,
)


def test_v278_version_and_pillar_weights() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 78, 0)
    assert SUPPORTED_TARGET_OS == ("windows", "linux", "android-root")
    assert sum(PILLAR_WEIGHTS.values()) == 100
    assert len(PILLAR_WEIGHTS) == 6


def test_v278_master_readiness_linux_go_verdict() -> None:
    res = asyncio.run(audit_master_readiness_async(target_os="linux"))
    assert res["ok"] is True
    assert res["version"] == "2.78.0"
    assert res["evidence_type"] == "local_master_readiness_audit"
    assert res["master_readiness_score"] == 100.0
    assert res["grade"] == "A_BLACKOUT_READY"
    assert res["readiness_verdict"] == "GO_BLACKOUT_READY"
    assert res["passed"] is True
    assert res["all_pillars_passed"] is True
    assert res["pillar_count"] == 6
    assert res["aggregated_findings"] == []
    assert len(res["rollup_sha256"]) == 64
    assert "GO_BLACKOUT_READY" in res["markdown_report"]


def test_v278_master_readiness_windows_and_android_root_parity() -> None:
    r_win = audit_master_readiness(target_os="windows")
    assert r_win["master_readiness_score"] == 100.0
    assert r_win["readiness_verdict"] == "GO_BLACKOUT_READY"
    assert "WinDivert" in r_win["pillars"]["os_platform_packaging"]["title"]

    r_and = audit_master_readiness(target_os="android-root")
    assert r_and["master_readiness_score"] == 100.0
    assert r_and["readiness_verdict"] == "GO_BLACKOUT_READY"
    assert "Magisk/KernelSU" in r_and["pillars"]["os_platform_packaging"]["title"]


def test_v278_master_readiness_leak_penalty_and_unsupported_os() -> None:
    r_leak = audit_master_readiness(
        target_os="linux",
        block_dot_853=False,
        block_webrtc_stun=False,
    )
    assert r_leak["master_readiness_score"] < 100.0
    assert len(r_leak["aggregated_findings"]) >= 2

    r_bad = audit_master_readiness(target_os="freebsd-unsupported")
    assert r_bad["pillars"]["os_platform_packaging"]["passed"] is False
    assert r_bad["all_pillars_passed"] is False
    assert r_bad["passed"] is False
    assert any("Unsupported target_os" in f for f in r_bad["aggregated_findings"])


def test_v278_mcp_tool_98_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_master_readiness_audit" in names
    assert len(TOOLS_SCHEMA) >= 98

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool("kdn_master_readiness_audit", {"target_os": "windows"})
    )
    assert res["ok"] is True
    assert res["evidence_type"] == "local_master_readiness_audit"
    assert res["master_readiness_score"] == 100.0


def test_v278_cli_subcommand_102_json_and_markdown() -> None:
    runner = CliRunner()
    res_json = runner.invoke(cli, ["master-readiness-audit", "--target-os", "linux"])
    assert res_json.exit_code == 0, res_json.output
    data = json.loads(res_json.output)
    assert data["ok"] is True
    assert data["readiness_verdict"] == "GO_BLACKOUT_READY"

    res_md = runner.invoke(
        cli, ["master-readiness-audit", "--target-os", "android-root", "--markdown"]
    )
    assert res_md.exit_code == 0, res_md.output
    assert "# Project KDN v2.78.0" in res_md.output
    assert "GO_BLACKOUT_READY" in res_md.output


def test_v278_fastapi_route_and_workbench_section_27() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/master-readiness-audit",
        json={"target_os": "linux"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["master_readiness_score"] == 100.0
    assert body["readiness_verdict"] == "GO_BLACKOUT_READY"

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-master-readiness-audit" in wb.text
    assert "runMasterReadinessAudit" in wb.text
