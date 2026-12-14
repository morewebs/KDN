"""Tests for Project KDN v2.37.0 KDN-XHTTP v2 Dual-Path Asymmetric CDN Transport (12th Covert Carrier)."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.carriers.xhttp_dual import (
    SUPPORTED_XHTTP_DUAL_PRESETS,
    XHTTP_DUAL_PROTO_VERSION,
    XMuxPool,
    XPaddingEngine,
    build_xhttp_decoy_response,
    parse_int_range,
    run_live_xhttp_dual_test,
    synthesize_xhttp_dual_bundle,
)
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.policy_controller import AutonomousPolicyController, CensorshipSignal


def test_xpadding_engine_and_xmux_pool_rotation() -> None:
    """XPaddingEngine randomizes lengths across placements and XMuxPool enforces reuse & rotation."""
    assert parse_int_range("120-960") == (120, 960)
    assert parse_int_range("960-120") == (120, 960)

    for mode in ("header", "query", "cookie", "referer"):
        eng = XPaddingEngine(x_padding_bytes="100-400", obfs_mode=mode, seed=42)
        lens = []
        for _ in range(8):
            key, val, plen = eng.generate()
            assert 100 <= plen <= 400
            assert len(val) >= plen
            assert key
            lens.append(plen)
        assert len(set(lens)) >= 4

    pool = XMuxPool(
        max_concurrency="4-8",
        c_max_reuse_times="2-2",
        h_max_request_times="10-10",
        h_max_reusable_secs="60-60",
        seed=7,
    )
    c1 = pool.acquire(now=100.0)
    pool.release(c1, now=101.0)
    c2 = pool.acquire(now=102.0)
    assert c2.conn_id == c1.conn_id  # reused before max_reuse_times=2
    pool.release(c2, now=103.0)
    snap = pool.snapshot()
    assert snap["total_reused"] >= 1
    assert snap["total_rotated"] >= 1

    decoy = build_xhttp_decoy_response("cdn.cloudflare-edge.net")
    assert decoy.startswith(b"HTTP/1.1 404 Not Found\r\n")
    assert b"cloudflare" in decoy


@pytest.mark.asyncio
async def test_live_xhttp_dual_port_asymmetric_loopback_all_presets() -> None:
    """All 3 XHTTP Dual-Path presets pass separated 2-port loopback Noise echo + decoy + stealth audit."""
    for preset in SUPPORTED_XHTTP_DUAL_PRESETS:
        res = await run_live_xhttp_dual_test(
            preset=preset,
            payload_bytes=1536,
            target_os="linux",
            feed_policy_controller=True,
        )
        assert res["passed"] is True, f"Preset {preset} failed: {res}"
        assert res["echo_ok"] is True
        assert res["distinct_uplink_downlink_ports"] is True
        assert res["uplink_bound_port"] != res["downlink_bound_port"]
        assert res["active_probe_decoy_ok"] is True
        assert res["decoy_responses_served"] >= 1
        assert res["uplink_posts_sent"] >= 3
        assert res["downlink_sse_frames_pushed"] >= 3
        assert res["padding_stats"]["unique_lengths"] >= 2
        assert res["xmux_pool"]["total_reused"] >= 2
        assert res["stealth_audit"]["asymmetric_evasion_passed"] is True
        assert res["stealth_audit"]["stealth_score"] >= 85.0
        assert res["policy_handoff"]["changed"] is True


def test_cross_platform_xhttp_dual_bundle_synthesis() -> None:
    """Synthesizer outputs Xray-core XHTTP downloadSettings + XMUX + X-Padding + Win/Linux/Android plans."""
    bundle = synthesize_xhttp_dual_bundle(
        preset="reality-dual-path",
        uplink_host="203.0.113.20",
        uplink_port=443,
        downlink_host="104.18.22.44",
        downlink_port=443,
        target_os="android-root",
        seed="kdn-v237-seed",
    )
    assert bundle["protocol_version"] == XHTTP_DUAL_PROTO_VERSION
    stream_cfg = bundle["xray_outbound"]["streamSettings"]
    assert stream_cfg["network"] == "xhttp"
    extra = stream_cfg["xhttpSettings"]["extra"]
    assert extra["downloadSettings"]["address"] == "104.18.22.44"
    assert extra["downloadSettings"]["xhttpSettings"]["mode"] == "stream-down"
    assert extra["xPaddingObfsMode"] is True
    assert "maxConcurrency" in extra["xmux"]
    assert bundle["vless_uri"].startswith("vless://")

    all_p = bundle["runtime_plan"]["all_platforms"]
    assert any("windivert" in c.lower() for c in all_p["windows"]["apply"])
    assert any("nft" in c for c in all_p["linux"]["apply"])
    assert any("su -c" in c for c in all_p["android-root"]["apply"])


def test_policy_controller_handles_xhttp_dual_signal() -> None:
    """AutonomousPolicyController records xhttp_dual_verified constraints cleanly."""
    ctrl = AutonomousPolicyController()
    tr = ctrl.evaluate_signal(
        CensorshipSignal(
            signal_type="xhttp_dual_verified",
            details={
                "preset": "cdn-asymmetric-iran",
                "xhttp_mode": "packet-up",
                "stealth_score": 100.0,
                "distinct_endpoints": True,
                "x_padding_obfs_mode": "header",
                "active_probe_decoy_ok": True,
                "passed": True,
            },
        )
    )
    assert tr["changed"] is True
    c = tr["state"]["active_constraints"]
    assert c["xhttp_dual_preset"] == "cdn-asymmetric-iran"
    assert c["xhttp_dual_mode"] == "packet-up"
    assert c["xhttp_dual_stealth_score"] == 100.0
    assert c["xhttp_dual_distinct_endpoints"] is True
    assert c["xhttp_dual_verified"] is True


@pytest.mark.asyncio
async def test_v237_mcp_sdk_cli_fastapi_and_gui_integration() -> None:
    """57th MCP tool, Agent SDK wrapper, 61st CLI command, FastAPI routes, and GUI button are wired."""
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 37, 0)
    assert len(TOOLS_SCHEMA) >= 57
    assert any(t["name"] == "kdn_xhttp_dual" for t in TOOLS_SCHEMA)

    # MCP direct dispatch
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_xhttp_dual",
        {"mode": "test", "preset": "cdn-asymmetric-iran", "target_os": "windows"},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["distinct_uplink_downlink_ports"] is True

    # Agent SDK wrapper
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_xhttp_dual_carrier(
        mode="synth",
        preset="mobile-low-overhead",
        target_os="android-root",
    )
    assert sdk_res["xray_outbound"]["streamSettings"]["network"] == "xhttp"
    assert sdk_res["target_os"] == "android-root"

    # FastAPI endpoints + Workbench HTML
    client = TestClient(app)
    post_resp = client.post(
        "/api/v2/xhttp-dual/test",
        json={"mode": "test", "preset": "cdn-asymmetric-iran", "target_os": "linux"},
    )
    assert post_resp.status_code == 200
    assert post_resp.json()["passed"] is True

    hist_resp = client.get("/api/v2/xhttp-dual/history?limit=8")
    assert hist_resp.status_code == 200
    assert hist_resp.json()["count"] >= 1

    html = client.get("/").text
    assert "runXhttpDualBtn" in html
    assert f"v{kdn.__version__}" in html


def test_v237_cli_xhttp_dual_command() -> None:
    """61st CLI command `kdn xhttp-dual` runs in live test and synth modes with JSON output."""
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["--json", "xhttp-dual", "--mode", "test", "--preset", "cdn-asymmetric-iran", "--os", "linux"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["echo_ok"] is True
    assert parsed["distinct_uplink_downlink_ports"] is True

    synth_res = runner.invoke(
        cli,
        ["--json", "xhttp-dual", "--mode", "synth", "--preset", "reality-dual-path", "--os", "windows"],
    )
    assert synth_res.exit_code == 0, synth_res.output
    synth_parsed = json.loads(synth_res.output)
    assert synth_parsed["xray_outbound"]["streamSettings"]["network"] == "xhttp"
    assert synth_parsed["target_os"] == "windows"
