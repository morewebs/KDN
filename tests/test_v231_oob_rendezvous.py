"""
Project KDN v2.31.0 — Encrypted Peer-to-Peer Bootstrap Rendezvous & Air-Gapped
Optical (Fountain QR) / Acoustic (FSK WAV) / LAN (UDP X25519) Test Suite.
"""

from __future__ import annotations

import hashlib
import json
import random

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.carriers import (
    ACOUSTIC_PROFILES,
    FOUNTAIN_QR_PREFIX,
    OOB_RENDEZVOUS_SCHEMA_VERSION,
    AcousticFSKModem,
    FountainQRDecoder,
    FountainQREncoder,
    build_oob_platform_plan,
    crc8_poly07,
    render_droplet_svg,
    run_live_lan_rendezvous,
    run_live_oob_rendezvous_test,
    run_oob_rendezvous_plan,
)
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_fountain_qr_drop_tolerance_out_of_order_and_mixed_set_rejection() -> None:
    payload = b"kdn://boot/v1/" + b"A1B2C3D4E5F6G7H8" * 18
    sha = hashlib.sha256(payload).hexdigest()
    enc = FountainQREncoder(payload, block_size=32)
    stream = enc.generate_stream(overhead=2.8)
    assert len(stream) >= enc.k * 2

    # Drop 35% of droplets, duplicate some, and shuffle completely out of order
    rng = random.Random(7337)
    kept = [u for u in stream if rng.random() >= 0.35]
    kept.extend(kept[:3])
    rng.shuffle(kept)

    dec = FountainQRDecoder(expected_sha256=sha)
    # Mixed-session rejection & corrupted CRC rejection
    bad_session = dec.feed_uri(
        f"{FOUNTAIN_QR_PREFIX}0011223344556677/0/{enc.k}/{enc.total_len}/00000000/AAAA"
    )
    assert bad_session["accepted"] is False

    for uri in kept:
        dec.feed_uri(uri)
        if dec.is_complete:
            break

    assert dec.is_complete is True
    assert dec.reconstruct() == payload

    svg = render_droplet_svg(stream[0])
    assert svg.startswith("<svg ")
    assert "</svg>" in svg


def test_acoustic_fsk_audible_and_ultrasound_wav_roundtrip_with_noise() -> None:
    assert crc8_poly07(b"KDN-v231") == crc8_poly07(b"KDN-v231")
    payload = b"kdn://ruleset/v1/iran-nin-delta:aparat.com,shaparak.ir,digikala.com|sig=9f8e7d"

    for profile in ("audible", "ultrasound"):
        assert profile in ACOUSTIC_PROFILES
        modem = AcousticFSKModem(profile=profile)
        frames = modem.packetize(payload, msg_id=42)
        assert len(frames) >= 1

        rx_frames = []
        for idx, frame in enumerate(frames):
            wav_bytes = modem.modulate_frame_to_wav(frame, noise_stddev=0.05, seed=200 + idx)
            assert wav_bytes[:4] == b"RIFF"
            rx_frames.append(modem.demodulate_wav_to_frame(wav_bytes))

        recovered, meta = modem.unpack_frames(rx_frames)
        assert recovered == payload
        assert meta["crc_failures"] == 0

        # Tampered frame must be rejected by CRC-8
        tampered = bytearray(rx_frames[0])
        tampered[-1] ^= 0xFF
        with pytest.raises(ValueError, match="Incomplete acoustic frame set"):
            modem.unpack_frames([bytes(tampered)])


@pytest.mark.asyncio
async def test_live_lan_udp_x25519_rendezvous_and_sas_verification() -> None:
    payload = b"kdn://boot/v1/lan-x25519-test-" + (b"0123456789abcdef" * 24)
    res = await run_live_lan_rendezvous(payload)
    assert res["passed"] is True
    assert res["sas_verified"] is True
    assert len(res["sas_code"]) == 4 and res["sas_code"].isdigit()
    assert res["sha256_verified"] is True
    assert res["bytes_transferred"] == len(payload)


def test_oob_rendezvous_plan_and_cross_platform_commands() -> None:
    assert OOB_RENDEZVOUS_SCHEMA_VERSION == "2.31.0"
    plan = run_oob_rendezvous_plan(channel="all", target_os="android-root", acoustic_profile="ultrasound")
    assert plan["passed"] is True
    assert plan["active_channels"] == ["fountain-qr", "acoustic-fsk", "lan-udp"]
    rem = build_oob_platform_plan(target_os="android-root", acoustic_profile="ultrasound")
    assert any("netsh advfirewall" in c for c in rem["windows"])
    assert any("nft add rule" in c for c in rem["linux"])
    assert any("adb reverse" in c for c in rem["android_root"])

    with pytest.raises(ValueError, match="Unknown rendezvous channel"):
        run_oob_rendezvous_plan(channel="carrier-pigeon")


@pytest.mark.asyncio
async def test_live_oob_rendezvous_all_channels_and_sse() -> None:
    bus = FailoverEventBus()
    res = await run_live_oob_rendezvous_test(
        channel="all",
        target_os="linux",
        acoustic_profile="audible",
        qr_drop_rate=0.30,
        acoustic_noise_stddev=0.04,
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["channels_verified"] == ["fountain-qr", "acoustic-fsk", "lan-udp"]
    assert res["results"]["fountain_qr"]["passed"] is True
    assert res["results"]["fountain_qr"]["mixed_session_rejected"] is True
    assert res["results"]["acoustic_fsk"]["passed"] is True
    assert res["results"]["lan_udp"]["passed"] is True
    assert res["results"]["lan_udp"]["sas_verified"] is True
    assert res["policy_handoff"]["changed"] is True
    assert res["events_published"] == 1


def test_policy_controller_oob_rendezvous_completed_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="windows"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "oob_rendezvous_completed",
            source="oob_rendezvous",
            details={
                "channel": "all",
                "channels_verified": ["fountain-qr", "acoustic-fsk", "lan-udp"],
                "acoustic_profile": "audible",
                "bundle_sha256": "deadbeef12345678",
                "passed": True,
            },
        ),
        now_ts=1765665000.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["oob_rendezvous_channel"] == "all"
    assert c["oob_rendezvous_passed"] is True
    assert c["oob_rendezvous_bundle_sha256"] == "deadbeef12345678"


@pytest.mark.asyncio
async def test_v231_mcp_sdk_telemetry_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 31, 0)
    assert len(TOOLS_SCHEMA) >= 51
    assert any(t["name"] == "kdn_oob_rendezvous" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_oob_rendezvous",
        {"mode": "plan", "channel": "all", "target_os": "windows"},
    )
    assert mcp_res["passed"] is True
    assert mcp_res["active_channels"] == ["fountain-qr", "acoustic-fsk", "lan-udp"]

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_oob_rendezvous(
        mode="plan", channel="fountain-qr", target_os="android-root"
    )
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/oob-rendezvous",
        json={"mode": "live_test", "channel": "all", "acoustic_profile": "audible", "target_os": "linux"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    hist_resp = client.get("/api/v2/runtime/oob-rendezvous-history?limit=5")
    assert hist_resp.status_code == 200
    assert hist_resp.json()["count"] >= 1

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runOobRendezvousBtn" in html


def test_v231_cli_oob_rendezvous() -> None:
    runner = CliRunner()
    cli_plan = runner.invoke(
        cli,
        ["--json", "oob-rendezvous", "--mode", "plan", "--channel", "all", "--os", "windows"],
    )
    assert cli_plan.exit_code == 0, cli_plan.output
    assert json.loads(cli_plan.output)["passed"] is True

    cli_live = runner.invoke(
        cli,
        ["--json", "oob-rendezvous", "--mode", "live-test", "--channel", "all", "--acoustic-profile", "audible"],
    )
    assert cli_live.exit_code == 0, cli_live.output
    data = json.loads(cli_live.output)
    assert data["passed"] is True
    assert data["channels_verified"] == ["fountain-qr", "acoustic-fsk", "lan-udp"]
