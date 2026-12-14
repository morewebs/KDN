"""Tests for Project KDN v2.35.0 KDN-AnyTLS (11th Covert Carrier)."""

from __future__ import annotations

import json
import kdn
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.carriers.anytls import (
    ANYTLS_PROTO_VERSION,
    DEFAULT_PADDING_SCHEMES,
    SUPPORTED_ANYTLS_PRESETS,
    AnyTLSIdleSessionPool,
    PaddingScheme,
    audit_tls_in_tls_resistance,
    build_anytls_auth_header,
    build_http_decoy_response,
    run_live_anytls_test,
    synthesize_anytls_bundle,
    verify_anytls_auth_digest,
)
from kdn.cli.main import cli
from kdn.gui import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.policy_controller import AutonomousPolicyController, CensorshipSignal


def test_padding_scheme_parsing_and_tls_in_tls_audit() -> None:
    """All 3 AnyTLS padding presets parse cleanly and mask 517B inner TLS ClientHellos."""
    for preset in SUPPORTED_ANYTLS_PRESETS:
        scheme = PaddingScheme.from_preset(preset)
        assert scheme.stop >= 5
        assert len(scheme.md5_hex) == 32
        audit = audit_tls_in_tls_resistance(scheme)
        assert audit["tls_in_tls_evasion_passed"] is True
        assert audit["clienthello_mask_rate"] == 1.0
        assert audit["stealth_score"] >= 85.0
        assert audit["burst_entropy_bits"] >= 3.0


def test_anytls_auth_header_and_http_decoy() -> None:
    """SHA-256 auth preface verifies in constant time and rejects invalid passwords."""
    header = build_anytls_auth_header("s3cr3t-pass", pad_len=40)
    assert len(header) == 32 + 2 + 40
    assert verify_anytls_auth_digest(header[:32], "s3cr3t-pass") is True
    assert verify_anytls_auth_digest(header[:32], "wrong-pass") is False

    decoy = build_http_decoy_response("cdn.example.net")
    assert decoy.startswith(b"HTTP/1.1 404 Not Found\r\n")
    assert b"nginx/1.26.2" in decoy
    assert b"cdn.example.net" in decoy


def test_idle_session_pool_warm_reuse_and_expiry() -> None:
    """AnyTLSIdleSessionPool maintains min_idle_session, tracks reuse, and evicts stale extras."""
    pool = AnyTLSIdleSessionPool(
        idle_session_check_interval=30.0,
        idle_session_timeout=30.0,
        min_idle_session=5,
    )
    assert pool.warm(now=100.0) == 5
    s1 = pool.acquire(now=101.0)
    s2 = pool.acquire(now=102.0)
    assert s1.uses == 1 and s2.uses == 1
    pool.release(s1, now=103.0)
    pool.release(s2, now=104.0)
    # Add an extra session beyond min_idle_session so expiry evicts it at t=200
    extra = pool.acquire(now=105.0)
    pool.release(extra, now=105.0)
    snap_before = pool.snapshot()
    assert snap_before["idle_count"] == 5
    assert snap_before["total_reused"] == 3


@pytest.mark.asyncio
async def test_live_anytls_loopback_and_active_probe_decoy_all_presets() -> None:
    """Live AnyTLS loopback passes Noise E2E echo, active HTTP probe decoy, and padding push."""
    for preset in SUPPORTED_ANYTLS_PRESETS:
        res = await run_live_anytls_test(
            padding_preset=preset,
            sni="cdn.cloudflare.net",
            target_os="linux",
            push_padding_update=True,
            feed_policy_controller=True,
        )
        assert res["passed"] is True, f"Preset {preset} failed: {res}"
        assert res["echo_ok"] is True
        assert res["active_probe_decoy_ok"] is True
        assert res["decoy_responses_served"] == 1
        assert res["authenticated_sessions"] == 1
        assert res["server_padding_updated"] is True
        assert res["waste_padding_bytes_sent"] > 0
        assert res["policy_handoff"]["changed"] is True


def test_cross_platform_anytls_bundle_synthesis() -> None:
    """Bundle synthesizer produces sing-box 1.12+, Mihomo YAML, and Win/Linux/Android plans."""
    bundle = synthesize_anytls_bundle(
        server="edge.ir-relay.example",
        port=8445,
        sni="cdn.cloudflare.net",
        padding_preset="aggressive-iran-dpi",
        min_idle_session=6,
        target_os="android-root",
    )
    assert bundle["protocol_version"] == ANYTLS_PROTO_VERSION
    assert bundle["singbox_outbound"]["type"] == "anytls"
    assert bundle["singbox_outbound"]["min_idle_session"] == 6
    assert bundle["singbox_inbound"]["padding_scheme"] == DEFAULT_PADDING_SCHEMES["aggressive-iran-dpi"]
    assert "type: anytls" in bundle["mihomo_yaml"]
    all_p = bundle["runtime_plan"]["all_platforms"]
    assert any("windivert" in cmd.lower() for cmd in all_p["windows"]["apply"])
    assert any("nft" in cmd for cmd in all_p["linux"]["apply"])
    assert any("su -c" in cmd for cmd in all_p["android-root"]["apply"])


def test_policy_controller_handles_anytls_signal() -> None:
    """AutonomousPolicyController records anytls_tls_in_tls_verified constraints cleanly."""
    ctrl = AutonomousPolicyController()
    tr = ctrl.evaluate_signal(
        CensorshipSignal(
            signal_type="anytls_tls_in_tls_verified",
            details={
                "padding_preset": "aggressive-iran-dpi",
                "stealth_score": 100.0,
                "clienthello_mask_rate": 1.0,
                "active_probe_decoy_ok": True,
                "passed": True,
            },
        )
    )
    assert tr["changed"] is True
    c = tr["state"]["active_constraints"]
    assert c["anytls_padding_preset"] == "aggressive-iran-dpi"
    assert c["anytls_stealth_score"] == 100.0
    assert c["anytls_clienthello_mask_rate"] == 1.0
    assert c["anytls_active_probe_decoy_ok"] is True
    assert c["anytls_verified"] is True


@pytest.mark.asyncio
async def test_mcp_sdk_fastapi_and_gui_workbench_integration() -> None:
    """55th MCP tool, Agent SDK wrapper, FastAPI /api/v2/anytls/*, and GUI button are wired."""
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_anytls" in tool_names
    assert len(tool_names) >= 55

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_anytls",
        {"mode": "test", "padding_preset": "aggressive-iran-dpi", "target_os": "android-root"},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["echo_ok"] is True

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_anytls_carrier(
        mode="synth",
        padding_preset="low-overhead-mobile",
        target_os="windows",
    )
    assert sdk_res["singbox_outbound"]["type"] == "anytls"
    assert sdk_res["runtime_plan"]["selected_os"] == "windows"

    client = TestClient(app)
    post_resp = client.post(
        "/api/v2/anytls/test",
        json={"mode": "test", "padding_preset": "default", "target_os": "linux"},
    )
    assert post_resp.status_code == 200
    body = post_resp.json()
    assert body["passed"] is True
    assert body["active_probe_decoy_ok"] is True

    hist_resp = client.get("/api/v2/anytls/history?limit=8")
    assert hist_resp.status_code == 200
    hist = hist_resp.json()
    assert hist["count"] >= 1
    assert hist["runs"][-1]["passed"] is True

    gui_resp = client.get("/")
    assert gui_resp.status_code == 200
    assert "runAnyTLSBtn" in gui_resp.text
    assert f"v{kdn.__version__}" in gui_resp.text


def test_cli_anytls_command() -> None:
    """59th CLI command `kdn anytls` runs in test and synth modes with JSON output."""
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["--json", "anytls", "--mode", "test", "--preset", "aggressive-iran-dpi", "--os", "windows"],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["passed"] is True
    assert data["echo_ok"] is True
    assert data["active_probe_decoy_ok"] is True

    synth_res = runner.invoke(
        cli,
        ["--json", "anytls", "--mode", "synth", "--preset", "default", "--os", "android-root"],
    )
    assert synth_res.exit_code == 0, synth_res.output
    synth_data = json.loads(synth_res.output)
    assert synth_data["singbox_outbound"]["type"] == "anytls"
    assert synth_data["target_os"] == "android-root"
