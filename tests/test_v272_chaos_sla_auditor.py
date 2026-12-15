"""Tests for Project KDN v2.72.0 — Offline Censorship Chaos & Multi-Fault Resilience SLA Auditor."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.chaos_sla_auditor import (
    CHAOS_SLA_AUDITOR_SCHEMA_VERSION,
    EVIDENCE_TYPE,
    audit_chaos_sla_suite,
)


def test_v272_chaos_sla_audit_default_passes_100():
    res = audit_chaos_sla_suite(
        suite="iran-2026-stealth-blackout",
        triage_preset="iran-nin-2026-escalation",
        target_os="linux",
    )
    assert res["schema_version"] == CHAOS_SLA_AUDITOR_SCHEMA_VERSION
    assert res["evidence_type"] == EVIDENCE_TYPE
    assert res["passed"] is True
    assert res["sla_audit_score"] == 100.0
    assert res["grade"] == "A_RESILIENCE_SLA_VERIFIED"
    assert len(res["audit_sha256"]) == 64
    assert res["findings"] == []


def test_v272_fault_injection_gate_and_triage_security_checks():
    res = audit_chaos_sla_suite(
        suite="dns-only-rr-block-and-udp53-blackout",
        triage_preset="dns-only-rr-block-and-udp53-blackout",
        target_os="android-root",
    )
    assert res["passed"] is True
    d2 = res["dimensions"]["fault_injection_gate"]
    assert d2["score"] == 20.0
    assert d2["injected_stage_id"]
    assert d2["injected_resilience_score"] < res["dimensions"]["chaos_execution_sla"]["baseline_resilience_score"]

    d4 = res["dimensions"]["playbook_security_autonomy"]
    assert d4["score"] == 25.0
    assert d4["checks"]["hmac_signature_valid"] is True
    assert d4["checks"]["tampered_hmac_rejected"] is True
    assert d4["checks"]["mutated_step_rejected"] is True
    assert d4["checks"]["wrong_key_rejected"] is True
    assert d4["checks"]["dry_run_simulates_only"] is True
    assert d4["checks"]["supervised_gates_high_risk"] is True
    assert d4["checks"]["supervised_approval_unlocks"] is True


def test_v272_cross_os_parity_windows_linux_android_root():
    for target_os in ("windows", "linux", "android-root"):
        res = audit_chaos_sla_suite(
            suite="active-probe-and-tls-downgrade-shadowtls",
            triage_preset="active-probe-tls-downgrade-mitm",
            target_os=target_os,
        )
        assert res["target_os"] == target_os
        assert res["dimensions"]["cross_os_parity"]["score"] == 10.0
        assert all(res["dimensions"]["cross_os_parity"]["checks"].values())


def test_v272_fastapi_endpoint_and_workbench_section():
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/chaos-sla-audit",
        json={
            "suite": "iran-2026-stealth-blackout",
            "triage_preset": "iran-nin-2026-escalation",
            "target_os": "windows",
            "sla_min_score": 90.0,
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["sla_audit_score"] == 100.0
    assert body["evidence_type"] == EVIDENCE_TYPE

    html = client.get("/supervised").text
    assert "sec-chaos-sla-audit" in html
    assert "runChaosSlaAudit" in html
    assert "2.72.0" in html


@pytest.mark.asyncio
async def test_v272_mcp_tool_registered_and_dispatches():
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_chaos_sla_audit" in names
    assert len(names) >= 92

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_chaos_sla_audit",
        {
            "suite": "asymmetric-cdn-and-tls-in-tls-dpi",
            "triage_preset": "asymmetric-cdn-upload-throttle-and-tls-dpi",
            "target_os": "linux",
        },
    )
    assert res["passed"] is True
    assert res["sla_audit_score"] == 100.0


def test_v272_cli_command_executes_and_returns_json():
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "chaos-sla-audit",
            "--suite",
            "iran-2026-stealth-blackout",
            "--triage-preset",
            "iran-nin-2026-escalation",
            "--target-os",
            "linux",
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["passed"] is True
    assert data["sla_audit_score"] == 100.0
    assert len(cli.commands) >= 96


def test_v272_version_bump():
    parts = tuple(int(x) for x in kdn.__version__.split("."))
    assert parts >= (2, 72, 0)
