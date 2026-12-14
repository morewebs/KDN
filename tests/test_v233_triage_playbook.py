"""Tests for Project KDN v2.33.0 Local AI Incident Triage & Autonomous Recovery Playbook Compiler."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.cli.main import cli
from kdn.gui import app
from kdn.gui.observability import generate_preset_incident_timeline
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.triage_playbook import (
    TRIAGE_PRESETS,
    AlertStormCorrelator,
    PlaybookCompiler,
    PlaybookExecutor,
    build_os_rollback_plan,
    generate_triage_timeline,
    run_live_triage_playbook_test,
    run_triage_compile,
    seal_playbook,
    verify_playbook_signature,
)
from kdn.router.policy_controller import AutonomousPolicyController, CensorshipSignal


def test_alert_storm_correlator_all_presets() -> None:
    """Every triage preset collapses raw alerts into the expected single root-cause diagnosis."""
    expected = {
        "iran-nin-2026-escalation": "IRAN_NIN_INTL_BLACKOUT",
        "cellular-udp-throttle-storm": "CELLULAR_UDP_LOSS_THROTTLE",
        "multi-vector-dpi-middlebox": "STATEFUL_DPI_RST_AND_STALL",
        "regional-isp-sni-whitelist-lockdown": "REGIONAL_SNI_WHITELIST_LOCKDOWN",
        "asymmetric-cdn-upload-throttle-and-tls-dpi": "ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI",
        "active-probe-tls-downgrade-mitm": "ACTIVE_PROBE_AND_TLS_DOWNGRADE_MITM",
        "dns-only-rr-block-and-udp53-blackout": "DNS_ONLY_RR_FILTER_AND_UDP53_BLACKOUT",
    }
    correlator = AlertStormCorrelator()
    for preset in TRIAGE_PRESETS:
        rec = generate_triage_timeline(preset)
        switches = sum(1 for e in rec.events if e.event_type == "carrier_switch")
        diag, alerts = correlator.correlate(rec.events, carrier_switches=switches)
        assert diag.primary_root_cause == expected[preset]
        assert diag.alerts_collapsed == len(alerts)
        assert diag.alerts_collapsed >= 1
        assert diag.evidence_count == len(rec.events)
        assert 0.8 <= diag.confidence <= 1.0


def test_playbook_hmac_signing_and_tamper_rejection() -> None:
    """Compiled playbooks are HMAC-SHA256 sealed and fail verification on any payload tamper."""
    key = b"kdn-unit-test-hmac-key"
    out = run_triage_compile(
        preset="iran-nin-2026-escalation",
        target_os="windows",
        autonomy_level="dry_run",
        hmac_key=key,
    )
    assert out["signature_verified"] is True
    pb_dict = out["playbook"]
    assert pb_dict["hmac_sha256"]
    assert verify_playbook_signature(pb_dict, key) is True

    # Tamper with a gated step's approval flag -> signature must fail
    tampered = json.loads(json.dumps(pb_dict))
    tampered["steps"][1]["requires_approval"] = not tampered["steps"][1]["requires_approval"]
    assert verify_playbook_signature(tampered, key) is False

    # Re-seal via PlaybookCompiler + seal_playbook round-trip
    rec = generate_triage_timeline("regional-isp-sni-whitelist-lockdown")
    diag, _ = AlertStormCorrelator().correlate(rec.events)
    pb = PlaybookCompiler().compile(diag, target_os="android-root", autonomy_level="supervised")
    seal_playbook(pb, key)
    assert verify_playbook_signature(pb.to_dict(), key) is True
    assert verify_playbook_signature(pb.to_dict(), b"wrong-key") is False


@pytest.mark.asyncio
async def test_graduated_autonomy_guardrails() -> None:
    """read_only proposes only, dry_run simulates, supervised gates high-risk steps unless approved."""
    rec = generate_triage_timeline("iran-nin-2026-escalation")
    diag, _ = AlertStormCorrelator().correlate(rec.events)
    compiler = PlaybookCompiler()
    executor = PlaybookExecutor()

    # 1. read_only: only low-risk read-only diagnostics run; all mutating steps are gated
    pb_ro = compiler.compile(diag, target_os="linux", autonomy_level="read_only")
    res_ro = await executor.execute(pb_ro)
    assert res_ro["gated_count"] >= 2
    assert all(
        r["risk_level"] == "low"
        for r in res_ro["step_results"]
        if r["status"] == "EXECUTED"
    )
    assert len(res_ro["step_results"]) == len(pb_ro.steps)

    # 2. dry_run: all simulated, none executed
    pb_dr = compiler.compile(diag, target_os="windows", autonomy_level="dry_run")
    res_dr = await executor.execute(pb_dr)
    assert res_dr["simulated_count"] == len(pb_dr.steps)
    assert res_dr["executed_count"] == 0
    assert res_dr["gated_count"] == 0

    # 3. supervised without approve_high_risk: low/medium executed, high-risk OS hook gated
    pb_sup = compiler.compile(diag, target_os="android-root", autonomy_level="supervised")
    res_sup = await executor.execute(pb_sup, approve_high_risk=False)
    assert res_sup["executed_count"] >= 2
    assert res_sup["gated_count"] >= 1
    assert res_sup["high_risk_gated"] is True

    # 4. supervised with approve_high_risk=True: all steps execute cleanly
    res_sup_ok = await executor.execute(pb_sup, approve_high_risk=True)
    assert res_sup_ok["gated_count"] == 0
    assert res_sup_ok["executed_count"] == len(pb_sup.steps)
    assert res_sup_ok["recovery_score"] == 100.0


@pytest.mark.asyncio
async def test_live_triage_playbook_with_mcp_dispatch_and_custom_jsonl() -> None:
    """Custom signed JSONL input compiles and executes real KDN MCP tools when execute_mcp=True."""
    rec = generate_preset_incident_timeline("cellular-udp-throttle-storm")
    jsonl_str = rec.export_jsonl()

    out = await run_live_triage_playbook_test(
        preset="cellular-udp-throttle-storm",
        target_os="linux",
        autonomy_level="supervised",
        approve_high_risk=True,
        execute_mcp=True,
        jsonl_input=jsonl_str,
        feed_policy_controller=True,
    )
    assert out["passed"] is True
    assert out["preset"] == "custom-jsonl"
    assert out["signature_verified"] is True
    assert out["diagnosis"]["primary_root_cause"] == "CELLULAR_UDP_LOSS_THROTTLE"
    assert out["execution"]["executed_count"] == len(out["playbook"]["steps"])
    assert all(r["ok"] is True for r in out["execution"]["step_results"])
    assert out["policy_handoff"]["changed"] is True


def test_os_rollback_plans_windows_linux_android() -> None:
    """Explicit rollback commands exist for Windows, Linux, and Rooted Android (su)."""
    plan = build_os_rollback_plan("windows")
    win = plan["windows"]
    lin = plan["linux"]
    and_r = plan["android_root"]

    assert any("WinDivert" in cmd or "netsh" in cmd for cmd in win)
    assert any("nft" in cmd or "sysctl" in cmd for cmd in lin)
    assert any("su -c" in cmd for cmd in and_r)
    assert len(win) >= 3 and len(lin) >= 3 and len(and_r) >= 3


def test_policy_controller_handles_triage_playbook_compiled_signal() -> None:
    """AutonomousPolicyController records triage_playbook_compiled telemetry constraints."""
    ctrl = AutonomousPolicyController()
    tr = ctrl.evaluate_signal(
        CensorshipSignal(
            signal_type="triage_playbook_compiled",
            details={
                "playbook_id": "pb-abc123456789",
                "root_cause": "REGIONAL_SNI_WHITELIST_LOCKDOWN",
                "autonomy_level": "supervised",
                "recovery_score": 0.95,
                "passed": True,
            },
        )
    )
    assert tr["changed"] is True
    constraints = tr["state"]["active_constraints"]
    assert constraints["triage_playbook_id"] == "pb-abc123456789"
    assert constraints["triage_root_cause"] == "REGIONAL_SNI_WHITELIST_LOCKDOWN"
    assert constraints["triage_autonomy_level"] == "supervised"
    assert constraints["triage_recovery_score"] == 0.95
    assert constraints["triage_passed"] is True


@pytest.mark.asyncio
async def test_mcp_sdk_fastapi_and_gui_workbench_integration() -> None:
    """53rd MCP tool, Agent SDK wrapper, FastAPI /api/v2/triage/*, and GUI button are wired."""
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_triage_playbook" in tool_names
    assert len(tool_names) >= 53

    # Direct MCP server call
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_triage_playbook",
        {
            "mode": "execute",
            "preset": "multi-vector-dpi-middlebox",
            "target_os": "windows",
            "autonomy_level": "supervised",
            "approve_high_risk": False,
        },
    )
    assert mcp_res["passed"] is True
    assert mcp_res["diagnosis"]["primary_root_cause"] == "STATEFUL_DPI_RST_AND_STALL"

    # Agent SDK wrapper
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_triage_playbook(
        mode="compile",
        preset="regional-isp-sni-whitelist-lockdown",
        target_os="android-root",
        autonomy_level="dry_run",
    )
    assert sdk_res["signature_verified"] is True
    assert sdk_res["target_os"] == "android-root"

    # FastAPI endpoints & GUI HTML
    client = TestClient(app)

    post_resp = client.post(
        "/api/v2/triage/compile",
        json={
            "mode": "execute",
            "preset": "iran-nin-2026-escalation",
            "target_os": "linux",
            "autonomy_level": "supervised",
            "approve_high_risk": True,
        },
    )
    assert post_resp.status_code == 200
    body = post_resp.json()
    assert body["passed"] is True
    assert body["signature_verified"] is True

    hist_resp = client.get("/api/v2/triage/history?limit=8")
    assert hist_resp.status_code == 200
    hist = hist_resp.json()
    assert hist["count"] >= 1
    assert hist["runs"][-1]["root_cause"] == "IRAN_NIN_INTL_BLACKOUT"

    gui_resp = client.get("/")
    assert gui_resp.status_code == 200
    assert "runTriagePlaybookBtn" in gui_resp.text
    assert "v2." in gui_resp.text


def test_cli_triage_command() -> None:
    """57th CLI command `kdn triage` runs in compile and execute modes with JSON output."""
    runner = CliRunner()
    res = runner.invoke(
        cli,
        [
            "--json",
            "triage",
            "--mode",
            "execute",
            "--preset",
            "regional-isp-sni-whitelist-lockdown",
            "--autonomy",
            "supervised",
            "--os",
            "android-root",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["passed"] is True
    assert data["signature_verified"] is True
    assert data["diagnosis"]["primary_root_cause"] == "REGIONAL_SNI_WHITELIST_LOCKDOWN"
    assert data["execution"]["gated_count"] >= 1
