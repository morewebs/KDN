"""
Project KDN v2.29.0 — Live QUICstep / Stork Connection Migration & Mid-Stream
Stall Session Resumption Engine Test Suite.
"""

from __future__ import annotations

import json
import os
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import (
    FRAME_NEW_CONNECTION_ID,
    FRAME_STREAM_DATA,
    MIGRATION_PROFILES,
    PATH_STATE_MIGRATED,
    PATH_STATE_REVERTED,
    QUIC_V1_VERSION,
    QUIC_V2_VERSION,
    MigrationSessionState,
    build_quic_long_packet,
    build_quic_short_packet,
    classify_quic_packet,
    issue_resumption_ticket,
    run_live_session_migration_test,
    run_session_migration_compile_only,
    synthesize_migration_configs,
    verify_resumption_ticket,
)
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_quic_wire_header_classifier_v1_v2_and_1rtt() -> None:
    dcid = os.urandom(8)
    v1_init = build_quic_long_packet(dcid, FRAME_NEW_CONNECTION_ID, b"hello", packet_type="Initial", version=QUIC_V1_VERSION)
    c1 = classify_quic_packet(v1_init)
    assert c1["is_quic"] is True
    assert c1["header_form"] == "long"
    assert c1["packet_type"] == "Initial"
    assert c1["contains_sni_risk"] is True
    assert c1["route_hint"] == "proxy"

    v2_hs = build_quic_long_packet(dcid, FRAME_NEW_CONNECTION_ID, b"hs", packet_type="Handshake", version=QUIC_V2_VERSION)
    c2 = classify_quic_packet(v2_hs)
    assert c2["is_quic"] is True
    assert c2["packet_type"] == "Handshake"
    assert c2["version"] == f"0x{QUIC_V2_VERSION:08x}"
    assert c2["route_hint"] == "proxy"

    short_1rtt = build_quic_short_packet(dcid, FRAME_STREAM_DATA, b"\x00\x00\x00\x00data")
    cs = classify_quic_packet(short_1rtt)
    assert cs["is_quic"] is True
    assert cs["header_form"] == "short_1rtt"
    assert cs["contains_sni_risk"] is False
    assert cs["route_hint"] == "direct_migrated"
    assert cs["dcid"] == dcid.hex()


def test_resumption_ticket_hmac_expiry_and_session_binding() -> None:
    key = "kdn-resumption-secret"
    ticket = issue_resumption_ticket(
        session_id="sess-42",
        dcid_hex="0102030405060708",
        stream_offset=8192,
        frontier="fastly-anycast-edge",
        signing_key=key,
        epoch=2,
        ttl_sec=120,
        now_ts=1765650000.0,
    )
    verified = verify_resumption_ticket(
        ticket, signing_key=key, expected_session_id="sess-42", now_ts=1765650050.0
    )
    assert verified["stream_offset"] == 8192
    assert verified["frontier"] == "fastly-anycast-edge"

    # Wrong key rejected
    with pytest.raises(ValueError, match="HMAC-SHA256"):
        verify_resumption_ticket(ticket, signing_key="wrong-key", now_ts=1765650050.0)

    # Tampered offset rejected
    tampered = dict(ticket)
    tampered["stream_offset"] = 16384
    with pytest.raises(ValueError, match="HMAC-SHA256"):
        verify_resumption_ticket(tampered, signing_key=key, now_ts=1765650050.0)

    # Expired ticket rejected
    with pytest.raises(ValueError, match="expired"):
        verify_resumption_ticket(ticket, signing_key=key, now_ts=1765650500.0)

    # Session mismatch rejected
    with pytest.raises(ValueError, match="session_id"):
        verify_resumption_ticket(
            ticket, signing_key=key, expected_session_id="sess-other", now_ts=1765650050.0
        )


def test_stork_vs_quicstep_timing_and_permanent_revert() -> None:
    stork = MigrationSessionState(
        session_id="s-stork",
        profile="stork-post-headers",
        timing="post_headers",
        active_dcid=os.urandom(8),
    )
    assert stork.should_trigger_migration() is False
    stork.headers_received = True
    assert stork.should_trigger_migration() is True

    old_dcid = stork.active_dcid.hex()
    new_dcid = stork.rotate_dcid()
    assert new_dcid.hex() != old_dcid
    assert old_dcid in stork.retired_dcids

    # Permanent revert stops flapping
    stork.reverted_permanently = True
    stork.record_transition(PATH_STATE_REVERTED, "server_refused")
    assert stork.should_trigger_migration() is False


def test_compile_all_migration_profiles_and_platform_hooks() -> None:
    for prof in MIGRATION_PROFILES:
        res = run_session_migration_compile_only(profile=prof, target_os="linux")
        assert res["passed"] is True
        assert res["ticket_verified"] is True
        cfg = res["configs"]
        assert "windows" in cfg["platform_hooks"]
        assert "linux" in cfg["platform_hooks"]
        assert "android_root" in cfg["platform_hooks"]
        assert cfg["singbox"]["route"]["rules"][0]["kdn_post_1rtt_bypass"] is True
        assert cfg["xray_xhttp"]["streamSettings"]["network"] == "xhttp"

    synth = synthesize_migration_configs(profile="mobile-nat-rebind", target_os="android-root")
    assert synth["target_os"] == "android-root"


@pytest.mark.asyncio
async def test_live_session_migration_loopback_stall_recovery_and_sse() -> None:
    bus = FailoverEventBus()
    res = await run_live_session_migration_test(
        profile="stork-post-headers",
        target_os="linux",
        payload_bytes=8192,
        chunk_size=512,
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["stream_integrity_ok"] is True
    assert res["bytes_transferred"] == 8192
    assert res["distinct_client_paths_seen"] >= 3
    assert res["path_challenges_answered"] >= 1
    assert res["resumptions_accepted"] >= 1
    assert res["stall_simulated_and_recovered"] is True
    assert res["tampered_ticket_rejected"] is True
    assert res["expired_ticket_rejected"] is True
    assert res["refusal_reverted_cleanly"] is True
    assert res["session"]["path_state"] == PATH_STATE_MIGRATED
    assert res["session"]["direct_offload_pct"] >= 85.0
    assert res["policy_handoff"]["changed"] is True
    assert res["events_published"] >= 3


def test_policy_controller_session_migrated_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="android-root"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "session_migrated",
            source="session_migration",
            details={
                "profile": "iran-graylist-resumption",
                "timing": "post_headers",
                "active_frontier": "fastly-anycast-edge",
                "direct_offload_pct": 94.5,
                "stalls_recovered": 2,
                "migrations_completed": 3,
            },
        ),
        now_ts=1765650000.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["session_migration_active"] is True
    assert c["session_migration_frontier"] == "fastly-anycast-edge"
    assert c["session_direct_offload_pct"] == 94.5
    assert c["session_stalls_recovered"] == 2


@pytest.mark.asyncio
async def test_v229_mcp_sdk_telemetry_gui_and_cli_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 29, 0)
    assert len(TOOLS_SCHEMA) >= 49
    assert any(t["name"] == "kdn_session_migration" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_session_migration",
        {"mode": "live_test", "profile": "stork-post-headers", "target_os": "linux"},
    )
    assert mcp_res["passed"] is True

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_session_migration(
        mode="compile", profile="iran-graylist-resumption", target_os="windows"
    )
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/session-migration",
        json={"mode": "live_test", "profile": "stork-post-headers", "target_os": "linux"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    list_resp = client.get("/api/v2/runtime/migrations?limit=5")
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] >= 1

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runSessionMigrateBtn" in html


def test_v229_cli_migrate_session() -> None:
    runner = CliRunner()
    cli_comp = runner.invoke(
        cli,
        ["--json", "migrate-session", "--mode", "compile", "--profile", "mobile-nat-rebind", "--os", "android-root"],
    )
    assert cli_comp.exit_code == 0, cli_comp.output
    assert json.loads(cli_comp.output)["passed"] is True

    cli_live = runner.invoke(cli, ["--json", "migrate-session", "--mode", "live-test"])
    assert cli_live.exit_code == 0, cli_live.output
    assert json.loads(cli_live.output)["passed"] is True
