"""
Project KDN v2.28.0 — Autonomous Out-of-Band (OOB) Bridge & Carrier
Subscription Sync Engine Test Suite.
"""

from __future__ import annotations

import base64
import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import (
    NODE_STATE_ACTIVE,
    NODE_STATE_DEGRADED,
    NODE_STATE_QUARANTINED,
    NODE_STATE_RETIRED,
    SUBSCRIPTION_PROFILES,
    SUBSCRIPTION_URI_PREFIX,
    SubscriptionNodeRegistry,
    open_and_verify_oob_envelope,
    parse_subscription_payload,
    run_live_subscription_sync_test,
    run_subscription_compile_only,
    score_subscription_node,
    seal_subscription_oob_envelope,
)
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_multi_format_parser_dedup_compatibility_and_sinkhole_sanitizer() -> None:
    raw_links = "\n".join(
        [
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=reality&sni=www.microsoft.com&pbk=PBK1&sid=01#Node-A",
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=reality&sni=www.microsoft.com&pbk=PBK1&sid=01#Node-A-Renamed",
            "hysteria2://pass@203.0.113.20:8443?obfs=gecko&sni=cdn.cloudflare.net#Hy2-Gecko",
            "vless://bad@10.10.34.36:443?security=tls&sni=blocked.ir#Sinkhole",
            "kdn://boot/v1/abcdef1234567890",
        ]
    )
    b64_feed = base64.b64encode(raw_links.encode("utf-8")).decode("ascii")
    parsed = parse_subscription_payload(b64_feed, source_channel="cdn_mirror")
    assert parsed["detected_format"] == "base64_share_links"
    assert parsed["duplicates_removed"] == 1
    assert len(parsed["nodes"]) == 3
    assert any("sinkhole_contamination_blocked:10.10.34.36" in w for w in parsed["warnings"])
    hy2_node = next(n for n in parsed["nodes"] if n.protocol == "hysteria2-gecko")
    assert "requires_singbox>=1.14_or_hysteria>=2.9.2" in hy2_node.compatibility_notes

    # SIP008 JSON
    sip008 = json.dumps(
        {
            "version": 1,
            "servers": [
                {"server": "198.51.100.5", "server_port": 8388, "password": "pw", "method": "2022-blake3-aes-256-gcm", "remarks": "SS-1"},
                {"server": "10.10.34.34", "server_port": 443, "password": "pw"},
            ],
        }
    )
    p_sip = parse_subscription_payload(sip008)
    assert p_sip["detected_format"] == "sip008_json"
    assert len(p_sip["nodes"]) == 1
    assert any("sinkhole_contamination_blocked:10.10.34.34" in w for w in p_sip["warnings"])

    # sing-box JSON
    sb_json = json.dumps(
        {
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "sb-reality",
                    "server": "198.51.100.9",
                    "server_port": 443,
                    "uuid": "abc",
                    "tls": {"enabled": True, "server_name": "www.microsoft.com", "reality": {"enabled": True}},
                    "transport": {"type": "xhttp"},
                },
                {"type": "direct", "tag": "direct"},
            ]
        }
    )
    p_sb = parse_subscription_payload(sb_json)
    assert p_sb["detected_format"] == "singbox_json"
    assert len(p_sb["nodes"]) == 1
    assert p_sb["nodes"][0].protocol == "vless-reality-xhttp"

    # Clash YAML
    clash_yaml = (
        "proxies:\n"
        "  - name: Clash-Hy2\n"
        "    type: hysteria2\n"
        "    server: 198.51.100.12\n"
        "    port: 8443\n"
        "    password: secret\n"
        "    obfs: gecko\n"
    )
    p_cl = parse_subscription_payload(clash_yaml)
    assert p_cl["detected_format"] == "clash_yaml"
    assert len(p_cl["nodes"]) == 1
    assert p_cl["nodes"][0].protocol == "hysteria2-gecko"


def test_oob_envelope_dns_txt_sms_chunks_and_tamper_rejection() -> None:
    key = "oob-signing-secret"
    uris = [
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=reality&sni=www.microsoft.com#R1",
        "hysteria2://pass@203.0.113.20:8443?obfs=gecko&sni=cdn.cloudflare.net#H2",
    ]
    sealed = seal_subscription_oob_envelope(uris, signing_key=key, revision="2026.12.13-r1", channel="doh_txt")
    assert sealed["uri"].startswith(SUBSCRIPTION_URI_PREFIX)
    assert all(len(r["value"]) <= 220 for r in sealed["dns_txt_records"])
    assert all(len(c) <= 140 for c in sealed["sms_chunks"])

    # Verify round-trip from URI, DNS TXT records, and SMS chunks
    from_uri = open_and_verify_oob_envelope(sealed["uri"], signing_key=key)
    from_txt = open_and_verify_oob_envelope(sealed["dns_txt_records"], signing_key=key)
    from_sms = open_and_verify_oob_envelope(sealed["sms_chunks"], signing_key=key)
    assert from_uri["uris"] == uris
    assert from_txt["uris"] == uris
    assert from_sms["uris"] == uris

    # Wrong key rejected
    with pytest.raises(ValueError, match="HMAC-SHA256"):
        open_and_verify_oob_envelope(sealed["uri"], signing_key="wrong-key")

    # Tampered payload rejected
    tampered = sealed["uri"][:-3] + ("XYZ" if not sealed["uri"].endswith("XYZ") else "ABC")
    with pytest.raises(ValueError):
        open_and_verify_oob_envelope(tampered, signing_key=key)


def test_anti_false_positive_scoring_and_retirement_state_machine() -> None:
    parsed = parse_subscription_payload(
        "\n".join(
            [
                "vless://u1@203.0.113.10:443?type=xhttp&security=reality&sni=www.microsoft.com#R1",
                "ss://YWVz@203.0.113.11:8388#SS1",
            ]
        )
    )
    reg = SubscriptionNodeRegistry(retire_after_failures=4)
    reg.upsert_nodes(parsed["nodes"])
    r1 = next(n for n in parsed["nodes"] if n.protocol == "vless-reality-xhttp")
    ss1 = next(n for n in parsed["nodes"] if n.protocol == "shadowsocks")

    # Failed handshake ALWAYS scores 0 even with 10ms TCP ping
    assert score_subscription_node(r1, handshake_ok=False, latency_ms=10.0) == 0.0
    # Reality+XHTTP outscores plain Shadowsocks even at higher latency
    assert score_subscription_node(r1, True, 350.0) > score_subscription_node(ss1, True, 40.0)

    # Drive retirement state machine: ACTIVE -> DEGRADED -> QUARANTINED -> RETIRED
    reg.record_probe_result(r1.canonical_id, True, 120.0)
    assert reg.nodes[r1.canonical_id].state == NODE_STATE_ACTIVE

    reg.record_probe_result(ss1.canonical_id, False, None)
    assert reg.nodes[ss1.canonical_id].state == NODE_STATE_DEGRADED
    reg.record_probe_result(ss1.canonical_id, False, None)
    assert reg.nodes[ss1.canonical_id].state == NODE_STATE_QUARANTINED
    reg.record_probe_result(ss1.canonical_id, False, None)
    assert reg.nodes[ss1.canonical_id].state == NODE_STATE_QUARANTINED
    reg.record_probe_result(ss1.canonical_id, False, None)
    assert reg.nodes[ss1.canonical_id].state == NODE_STATE_RETIRED
    assert ss1.canonical_id in reg.pruned_ids


def test_compile_all_subscription_profiles() -> None:
    for prof in SUBSCRIPTION_PROFILES:
        res = run_subscription_compile_only(profile=prof, target_os="linux")
        assert res["passed"] is True
        assert res["oob_envelope"]["dns_txt_chunk_count"] >= 2
        assert res["exported"]["singbox"]["outbounds"]
        assert "windows" in res["exported"]["platform_hooks"]
        assert "linux" in res["exported"]["platform_hooks"]
        assert "android_root" in res["exported"]["platform_hooks"]


@pytest.mark.asyncio
async def test_live_subscription_sync_loopback_and_sse_bus() -> None:
    bus = FailoverEventBus()
    res = await run_live_subscription_sync_test(
        profile="iran-blackout-resilient",
        target_os="linux",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["oob_envelope_verified"] is True
    assert res["tampered_envelope_rejected"] is True
    assert res["sinkhole_contamination_sanitized"] is True
    assert res["duplicates_removed"] == 1
    assert res["registry"]["pruned_count"] == 1
    assert res["registry"]["state_counts"][NODE_STATE_ACTIVE] == 2
    assert res["registry"]["state_counts"][NODE_STATE_RETIRED] == 1
    assert res["policy_handoff"]["changed"] is True
    assert res["events_published"] >= 3


def test_policy_controller_subscription_synced_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="android-root"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "subscription_synced",
            source="subscription_sync",
            details={
                "profile": "iran-blackout-resilient",
                "channel": "doh_txt",
                "sha256": "deadbeef12345678",
                "active_node_count": 4,
                "pruned_node_count": 2,
                "top_protocol": "vless-reality-xhttp",
            },
        ),
        now_ts=1765650000.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["subscription_synced"] is True
    assert c["subscription_channel"] == "doh_txt"
    assert c["subscription_active_nodes"] == 4
    assert c["subscription_pruned_nodes"] == 2
    assert c["subscription_top_protocol"] == "vless-reality-xhttp"


@pytest.mark.asyncio
async def test_v228_mcp_sdk_telemetry_gui_and_cli_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 28, 0)
    assert len(TOOLS_SCHEMA) >= 48
    assert any(t["name"] == "kdn_subscription_sync" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_subscription_sync",
        {"mode": "live_test", "profile": "iran-blackout-resilient", "target_os": "linux"},
    )
    assert mcp_res["passed"] is True

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_subscription_sync(
        mode="compile", profile="reality-hysteria2-core", target_os="windows"
    )
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/subscription-sync",
        json={"mode": "live_test", "profile": "iran-blackout-resilient", "target_os": "linux"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    list_resp = client.get("/api/v2/runtime/subscriptions?limit=5")
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] >= 1

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runSubSyncBtn" in html


def test_v228_cli_sub_sync() -> None:
    runner = CliRunner()
    cli_comp = runner.invoke(
        cli,
        ["--json", "sub-sync", "--mode", "compile", "--profile", "tor-oob-bridges", "--os", "android-root"],
    )
    assert cli_comp.exit_code == 0, cli_comp.output
    assert json.loads(cli_comp.output)["passed"] is True

    cli_live = runner.invoke(cli, ["--json", "sub-sync", "--mode", "live-test"])
    assert cli_live.exit_code == 0, cli_live.output
    assert json.loads(cli_live.output)["passed"] is True
