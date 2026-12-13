"""
Project KDN v2.19.0 — Hysteria 2 (Salamander & Gecko Obfuscation, HTTP/3 233 HyOK Masquerade,
Brutal Congestion Control, UDP Port Hopping & Cross-Platform Config Synthesizer) Test Suite.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

import kdn
from kdn.carriers.hysteria2 import (
    BrutalCongestionController,
    GeckoObfuscator,
    GeckoReassembler,
    Hysteria2Config,
    PortHopper,
    SalamanderObfuscator,
    build_h3_auth_request,
    build_hysteria2_uri,
    parse_port_spec,
    run_live_hysteria2_test,
    synthesize_hysteria2_bundle,
    validate_hysteria2_config,
    verify_h3_auth_request,
)
from kdn.cli.main import cli
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.live_runtime import FailoverEventBus


def test_salamander_and_gecko_wire_roundtrip_and_tamper_resistance() -> None:
    sal = SalamanderObfuscator("kdn-salamander-test-key")
    plain = b"\x83KDN-QUIC-LONG-HEADER-PAYLOAD-1234567890"
    obfs1 = sal.obfuscate(plain)
    obfs2 = sal.obfuscate(plain)
    assert obfs1 != obfs2  # fresh 8-byte salt per packet
    assert plain not in obfs1
    assert sal.deobfuscate(obfs1) == plain
    assert sal.deobfuscate(obfs2) == plain
    assert sal.deobfuscate(b"short") is None

    # Gecko splits long-header (0x80 set) into 2..8 padded frames, passes short-header through
    gecko_tx = GeckoObfuscator("kdn-gecko-key", min_fragments=3, max_fragments=5, seed=42)
    gecko_rx = GeckoReassembler("kdn-gecko-key")

    short_pkt = b"\x41short-header-data-packet"
    short_frames = gecko_tx.encode_datagrams(short_pkt)
    assert len(short_frames) == 1
    assert gecko_rx.decode_datagram(short_frames[0], "peer1") == short_pkt

    long_pkt = b"\x81" + bytes(range(120))
    long_frames = gecko_tx.encode_datagrams(long_pkt)
    assert 3 <= len(long_frames) <= 5
    # Deliver out of order to prove ordered reassembly by chunkIdx
    reassembled = None
    for frame in reversed(long_frames):
        res = gecko_rx.decode_datagram(frame, "peer1")
        if res is not None:
            reassembled = res
    assert reassembled == long_pkt
    assert gecko_rx.packets_reassembled == 1


def test_http3_masquerade_auth_brutal_cc_and_port_hopping() -> None:
    req = build_h3_auth_request("secret-pass", cc_rx_bps=12_500_000)
    ok, resp, rx = verify_h3_auth_request(req, expected_password="secret-pass")
    assert ok is True
    assert resp[":status"] == "233"
    assert resp["Hysteria-UDP"] == "true"
    assert rx == 12_500_000

    # Active DPI probe with wrong password receives innocent decoy (never 233)
    bad_req = build_h3_auth_request("wrong-pass")
    bad_ok, bad_resp, _ = verify_h3_auth_request(bad_req, expected_password="secret-pass", masquerade_mode="proxy")
    assert bad_ok is False
    assert bad_resp[":status"] != "233"
    assert "Hysteria-UDP" not in bad_resp

    # Brutal congestion controller compensates for 25% UDP loss
    brutal = BrutalCongestionController(target_tx_bps=10_000_000)
    assert brutal.negotiate(10_000_000) == "brutal"
    brutal.record_outcome(acked=75, lost=25, rtt_ms=55.0)
    assert brutal.effective_send_rate_bps() > 10_000_000

    # "auto" falls back to BBR mode
    bbr = BrutalCongestionController(target_tx_bps=10_000_000)
    assert bbr.negotiate("auto") == "bbr"

    # Port hopping enforces >= 5s interval and parses multi-port ranges
    ports = parse_port_spec("443,8443,20000-20003")
    assert ports == [443, 8443, 20000, 20001, 20002, 20003]
    hopper = PortHopper("443,8443,20000-20003", min_hop_interval_sec=10.0, max_hop_interval_sec=20.0, seed=7)
    p1, iv1 = hopper.next_hop()
    assert p1 in ports
    assert 10.0 <= iv1 <= 20.0
    with pytest.raises(ValueError):
        PortHopper("443,8443", min_hop_interval_sec=2.0, max_hop_interval_sec=10.0)


@pytest.mark.asyncio
async def test_live_hysteria2_gecko_salamander_and_loss_recovery() -> None:
    bus = FailoverEventBus()

    # 1. Gecko mode (fragmented handshakes + Salamander + active probe rejection)
    res_gecko = await run_live_hysteria2_test(
        obfs_mode="gecko",
        payload_bytes=2048,
        simulated_loss_rate=0.0,
        event_bus=bus,
    )
    assert res_gecko["passed"] is True
    assert res_gecko["integrity_ok"] is True
    assert res_gecko["http3_auth_status"] == "233"
    assert res_gecko["probe_rejected"] is True
    assert res_gecko["gecko_fragments_sent"] >= 4
    assert res_gecko["gecko_packets_reassembled_server"] >= 2
    assert res_gecko["events_published"] == 1
    assert res_gecko["hysteria2_uri"].startswith("hysteria2://")

    # 2. Salamander mode under 15% simulated UDP packet loss (verifies ARQ + Brutal resilience)
    res_loss = await run_live_hysteria2_test(
        obfs_mode="salamander",
        payload_bytes=1024,
        simulated_loss_rate=0.15,
    )
    assert res_loss["passed"] is True
    assert res_loss["integrity_ok"] is True
    assert res_loss["probe_rejected"] is True


def test_hysteria2_synth_validation_and_cross_platform_bundle() -> None:
    bundle = synthesize_hysteria2_bundle(
        server_host="198.51.100.25",
        server_port=443,
        sni="cdn.aparat.com",
        obfs_mode="gecko",
        port_hopping_spec="20000-20050",
        target_os="android-root",
        seed="test-hy2-seed",
    )
    assert bundle["validation"]["valid"] is True
    assert bundle["hysteria2_uri"].startswith("hysteria2://")
    assert "obfs=gecko" in bundle["hysteria2_uri"]
    assert "mport=20000-20050" in bundle["hysteria2_uri"]
    assert "masquerade:" in bundle["server_yaml"]
    assert "minHopInterval:" in bundle["client_yaml"]
    assert set(bundle["all_platform_commands"].keys()) == {"linux", "windows", "android-root"}
    assert any("su -c" in cmd for cmd in bundle["platform_commands"])

    bad_cfg = Hysteria2Config(obfs_mode="salamander", obfs_password="", min_hop_interval_sec=2.0)
    bad_val = validate_hysteria2_config(bad_cfg)
    assert bad_val["valid"] is False
    assert len(bad_val["errors"]) >= 2


@pytest.mark.asyncio
async def test_hysteria2_cli_mcp_sdk_and_telemetry_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 19, 0)
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_hysteria2" in tool_names
    assert len(TOOLS_SCHEMA) >= 39

    # MCP dispatch
    server = KDNMCPServer()
    mcp_res = await server.dispatch_tool(
        "kdn_hysteria2",
        {"mode": "live_test", "obfs_mode": "gecko", "payload_bytes": 1024},
    )
    assert mcp_res["passed"] is True

    # Agent SDK
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_hysteria2(mode="synth", obfs_mode="salamander", target_os="windows")
    assert sdk_res["validation"]["valid"] is True
    assert sdk_res["target_os"] == "windows"

    # CLI subcommand `kdn --json hy2`
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "hy2", "--mode", "synth", "--obfs", "gecko", "--os", "linux"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["validation"]["valid"] is True
    assert parsed["hysteria2_uri"].startswith("hysteria2://")

    # Telemetry v3 endpoint & GUI badge
    from fastapi.testclient import TestClient
    from kdn.gui.app import app

    client = TestClient(app)
    r = client.post(
        "/api/v2/runtime/hysteria2",
        json={"mode": "live_test", "obfs_mode": "gecko", "payload_bytes": 512},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["passed"] is True
    assert body["carrier"] == "hysteria2"
    html = client.get("/").text
    assert "runHy2Btn" in html
    assert f"v{kdn.__version__}" in html
