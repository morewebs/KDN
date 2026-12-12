"""
Project KDN v1.5.0 Test Suite — QUIC v1/v2 & RFC 9298 MASQUE CONNECT-UDP Carrier,
DCID Rotation, Benchmark Harness, CLI, MCP, and Local AI Agent SDK Integration.
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest
from click.testing import CliRunner

from kdn import __version__
from kdn.apps import KDNExitDispatcher
from kdn.carriers import (
    CAPSULE_DATAGRAM,
    QUIC_VERSION_1,
    QUIC_VERSION_2,
    RFC9000_MIN_INITIAL_BYTES,
    QUICMasqueCarrierClient,
    QUICMasqueCarrierServer,
    QUICMasqueConfig,
    build_masque_connect_udp_headers,
    build_quic_long_header_packet,
    build_quic_short_header_packet,
    decode_h3_datagram,
    decode_masque_capsules,
    decode_quic_varint,
    derive_rotated_dcid,
    encode_h3_datagram,
    encode_masque_capsule,
    encode_quic_varint,
    inspect_quic_masque_packet,
    parse_quic_long_header_packet,
    parse_quic_short_header_packet,
    unwrap_payload_from_masque_capsules,
    wrap_payload_with_masque_capsules,
)
from kdn.cli.main import cli
from kdn.crypto import KeyPair
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer
from kdn.probe import ALL_BENCH_CARRIERS, CarrierBenchmarkHarness


def test_version_is_1_5_0() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 5, 0)
    assert "quic-masque" in ALL_BENCH_CARRIERS


def test_rfc9000_varint_boundaries() -> None:
    values = [0, 1, 63, 64, 16383, 16384, (1 << 30) - 1, 1 << 30, (1 << 62) - 1]
    expected_lens = [1, 1, 1, 2, 2, 4, 4, 8, 8]
    for val, exp_len in zip(values, expected_lens):
        enc = encode_quic_varint(val)
        assert len(enc) == exp_len
        dec, next_off = decode_quic_varint(enc, 0)
        assert dec == val
        assert next_off == exp_len


def test_quic_v1_and_v2_long_headers_and_initial_padding() -> None:
    dcid = os.urandom(8)
    scid = os.urandom(8)
    payload = b"KDN-QUIC-INITIAL-HELLO"

    # QUIC v1 (RFC 9000): Initial type bits = 0b00 -> first_byte & 0xF0 == 0xC0
    pkt_v1 = build_quic_long_header_packet(
        version=QUIC_VERSION_1,
        packet_type="initial",
        dcid=dcid,
        scid=scid,
        payload=payload,
        packet_number=7,
        min_datagram_size=RFC9000_MIN_INITIAL_BYTES,
    )
    assert len(pkt_v1) >= RFC9000_MIN_INITIAL_BYTES
    assert (pkt_v1[0] & 0xF0) == 0xC0
    parsed_v1 = parse_quic_long_header_packet(pkt_v1)
    assert parsed_v1["version"] == QUIC_VERSION_1
    assert parsed_v1["version_name"] == "v1"
    assert parsed_v1["packet_type"] == "initial"
    assert parsed_v1["dcid"] == dcid
    assert parsed_v1["scid"] == scid
    assert parsed_v1["packet_number"] == 7
    assert parsed_v1["payload"] == payload

    # QUIC v2 (RFC 9369): Initial type bits = 0b01 -> first_byte & 0xF0 == 0xD0
    pkt_v2 = build_quic_long_header_packet(
        version=QUIC_VERSION_2,
        packet_type="initial",
        dcid=dcid,
        scid=scid,
        payload=payload,
        packet_number=42,
        min_datagram_size=RFC9000_MIN_INITIAL_BYTES,
    )
    assert len(pkt_v2) >= RFC9000_MIN_INITIAL_BYTES
    assert (pkt_v2[0] & 0xF0) == 0xD0
    info_v2 = inspect_quic_masque_packet(pkt_v2)
    assert info_v2["valid"] is True
    assert info_v2["quic_version"] == "v2"
    assert info_v2["quic_version_hex"] == "0x6b3343cf"
    assert info_v2["packet_type"] == "initial"
    assert info_v2["meets_rfc9000_initial_min"] is True


def test_quic_short_header_and_masque_capsules() -> None:
    dcid = derive_rotated_dcid(b"session-seed-1234", epoch=3, dcid_len=8)
    raw = b"encrypted-arq-payload-bytes"
    wrapped = wrap_payload_with_masque_capsules(raw, add_grease=True)
    capsules = decode_masque_capsules(wrapped)
    assert len(capsules) == 2
    assert capsules[0][0] != CAPSULE_DATAGRAM  # GREASE capsule
    assert capsules[1][0] == CAPSULE_DATAGRAM
    assert unwrap_payload_from_masque_capsules(wrapped) == raw

    h3 = encode_h3_datagram(quarter_stream_id=4, payload=wrapped, context_id=0)
    qsid, ctx_id, body = decode_h3_datagram(h3)
    assert qsid == 4
    assert ctx_id == 0
    assert unwrap_payload_from_masque_capsules(body) == raw

    short_pkt = build_quic_short_header_packet(
        dcid=dcid, packet_number=515, payload=h3, spin_bit=1, key_phase=1
    )
    parsed = parse_quic_short_header_packet(short_pkt, dcid_len=8)
    assert parsed["dcid"] == dcid
    assert parsed["spin_bit"] == 1
    assert parsed["key_phase"] == 1
    assert parsed["packet_number"] == 515
    assert parsed["payload"] == h3

    headers = build_masque_connect_udp_headers("edge.cloudflare.com", "1.1.1.1", 443)
    assert headers[":method"] == "CONNECT"
    assert headers[":protocol"] == "connect-udp"
    assert headers[":path"] == "/.well-known/masque/udp/1.1.1.1/443/"


@pytest.mark.parametrize("quic_version", ["v1", "v2"])
def test_live_quic_masque_loopback_with_dcid_rotation_and_probe_drop(quic_version: str) -> None:
    async def _run() -> None:
        kp = KeyPair.generate()
        dispatcher = KDNExitDispatcher()
        srv = QUICMasqueCarrierServer(
            QUICMasqueConfig(
                host="127.0.0.1",
                port=0,
                quic_version=quic_version,
                dcid_rotate_every=4,
            ),
            kp,
            dispatcher.handle_stream,
        )
        await srv.start()
        try:
            # Fire unauthenticated junk + wrong-version probes -> silently dropped
            loop = asyncio.get_running_loop()
            probe_t, _ = await loop.create_datagram_endpoint(
                asyncio.DatagramProtocol, remote_addr=("127.0.0.1", srv.bound_port)
            )
            probe_t.sendto(b"\x00\x01short")
            probe_t.sendto(b"\xc0\xde\xad\xbe\xef" + os.urandom(30))
            probe_t.sendto(b"\x40" + os.urandom(30))
            await asyncio.sleep(0.05)
            probe_t.close()
            assert srv.dropped_probes >= 3

            cli = QUICMasqueCarrierClient(
                QUICMasqueConfig(
                    host="127.0.0.1",
                    port=srv.bound_port,
                    quic_version=quic_version,
                    dcid_rotate_every=4,
                    mtu_payload=256,
                ),
                kp.public_bytes,
            )
            sess = await cli.connect(timeout=5.0)
            try:
                assert sess.metrics.extra["initial_datagram_bytes"] >= RFC9000_MIN_INITIAL_BYTES
                st = await sess.open_stream("subsys:echo", timeout=5.0)
                # Send > 4KB with 256B MTU so >16 packets flow and trigger multiple DCID rotations
                payload = os.urandom(4096)
                await st.write(payload)
                echoed = await asyncio.wait_for(st.readexactly(len(payload)), timeout=8.0)
                assert echoed == payload
                await st.close()
                assert sess.metrics.extra["dcid_rotations"] >= 1
                assert srv.dcid_rotations_seen >= 1
            finally:
                await sess.close()
        finally:
            await srv.stop()

    asyncio.run(_run())


def test_benchmark_harness_quic_masque() -> None:
    report = asyncio.run(CarrierBenchmarkHarness.run(carriers=["quic-masque"], payload_bytes=2048))
    assert report["all_passed"] is True
    assert report["carriers_tested"] == 1
    assert report["fastest_carrier"] == "quic-masque"
    assert report["results"][0]["ok"] is True


def test_mcp_cli_and_agent_sdk_v15_integration() -> None:
    # 1. MCP kdn_craft_quic_masque
    mcp = KDNMCPServer()
    res = asyncio.run(
        mcp.dispatch_tool(
            "kdn_craft_quic_masque",
            {"quic_version": "v2", "authority": "cloudflare-dns.com", "grease_capsules": True},
        )
    )
    assert res["quic_version"] == "v2"
    assert res["initial_inspection"]["meets_rfc9000_initial_min"] is True
    assert res["masque_headers"][":protocol"] == "connect-udp"

    # 2. CLI masque-craft --json
    runner = CliRunner()
    out = runner.invoke(cli, ["--json", "masque-craft", "--version", "v1", "--authority", "quic.example.org"])
    assert out.exit_code == 0, out.output
    parsed = json.loads(out.output)
    assert parsed["quic_version"] == "v1"
    assert parsed["initial_inspection"]["quic_version_hex"] == "0x00000001"
    assert parsed["masque_headers"][":authority"] == "quic.example.org"

    # 3. Local AI Agent SDK v1.5 typed helpers
    agent = AutonomousBlackoutAgent(mcp_server=mcp)
    masque_res = asyncio.run(agent.craft_quic_masque(quic_version="v2"))
    assert masque_res["initial_inspection"]["quic_version"] == "v2"

    matrix_res = asyncio.run(agent.run_evasion_matrix())
    assert matrix_res["passed_count"] >= 1

    spoof_res = asyncio.run(agent.craft_sni_spoof(real_sni="api.github.com", fake_sni="cdn.aparat.com"))
    assert spoof_res["packet_count"] >= 2

    netd_res = asyncio.run(agent.android_netd_bypass(active_table="rmnet_data0"))
    assert netd_res["active_table"] == "rmnet_data0"
    assert len(netd_res["commands"]) >= 2
