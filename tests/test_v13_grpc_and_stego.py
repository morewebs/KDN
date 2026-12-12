"""
Project KDN v1.3.0 — KDN-gRPC & KDN-StegoICMP Live Carrier Verification Suite
"""

from __future__ import annotations

import asyncio

import pytest

from kdn.apps import KDNExitDispatcher, KDNSSHClient
from kdn.carriers.grpc_h2 import GRPCCarrierClient, GRPCCarrierConfig, GRPCCarrierServer
from kdn.carriers.stego_icmp import (
    ICMP_ECHO_REQUEST,
    StegoDatagramCarrierClient,
    StegoDatagramCarrierServer,
    StegoICMPConfig,
    decode_icmp_echo_frame,
    encode_icmp_echo_frame,
)
from kdn.crypto import KeyPair
from kdn.router import MultiRouteBonder


@pytest.mark.asyncio
async def test_grpc_carrier_decoy_echo_and_ssh() -> None:
    kp = KeyPair.generate()
    disp = KDNExitDispatcher(allow_ssh_exec=True)
    srv = GRPCCarrierServer(GRPCCarrierConfig(host="127.0.0.1", port=0), kp, disp.handle_stream)
    await srv.start()
    try:
        # 1. Active probe without handshake trace header -> grpc-status: 12 decoy
        pr, pw = await asyncio.open_connection("127.0.0.1", srv.bound_port)
        pw.write(b"POST /grpc.health.v1.Health/Watch HTTP/1.1\r\nHost: api.arvancloud.ir\r\n\r\n")
        await pw.drain()
        decoy = await asyncio.wait_for(pr.read(1024), timeout=3.0)
        pw.close()
        assert b"grpc-status: 12" in decoy
        assert srv.decoy_hits == 1

        # 2. Authenticated gRPC carrier session
        cli = GRPCCarrierClient(GRPCCarrierConfig(host="127.0.0.1", port=srv.bound_port), kp.public_bytes)
        sess = await cli.connect(timeout=5.0)
        try:
            st = await sess.open_stream("subsys:echo", timeout=5.0)
            msg = b"KDN-GRPC-STREAM-PAYLOAD-" * 20
            await st.write(msg)
            assert await asyncio.wait_for(st.readexactly(len(msg)), timeout=5.0) == msg
            await st.close()

            bonder = MultiRouteBonder(policy="fastest")
            bonder.add_route(sess)
            ssh = KDNSSHClient(bonder)
            res = await ssh.exec_command("echo GRPC_SSH_LIVE")
            assert res["exit_code"] == 0
            assert "GRPC_SSH_LIVE" in res["stdout"]
        finally:
            await sess.close()
    finally:
        await srv.stop()


def test_stego_icmp_checksum_and_corruption_detection() -> None:
    pkt = encode_icmp_echo_frame(b"KDN-ICMP-SECRET", icmp_type=ICMP_ECHO_REQUEST, ident=0x1234, seq=7)
    itype, ident, seq, payload = decode_icmp_echo_frame(pkt)
    assert itype == ICMP_ECHO_REQUEST
    assert ident == 0x1234
    assert seq == 7
    assert payload == b"KDN-ICMP-SECRET"

    # Flip one bit in payload -> checksum verification MUST reject it
    corrupted = bytearray(pkt)
    corrupted[-1] ^= 0x01
    with pytest.raises(ValueError, match="checksum"):
        decode_icmp_echo_frame(bytes(corrupted))


@pytest.mark.asyncio
async def test_stego_icmp_live_tunnel() -> None:
    kp = KeyPair.generate()
    disp = KDNExitDispatcher()
    srv = StegoDatagramCarrierServer(StegoICMPConfig(host="127.0.0.1", port=0), kp, disp.handle_stream)
    await srv.start()
    try:
        cli = StegoDatagramCarrierClient(StegoICMPConfig(host="127.0.0.1", port=srv.bound_port), kp.public_bytes)
        sess = await cli.connect(timeout=5.0)
        try:
            st = await sess.open_stream("subsys:echo", timeout=5.0)
            data = b"STEGO_ICMP_BLACKOUT_ALIVE_" * 25
            await st.write(data)
            assert await asyncio.wait_for(st.readexactly(len(data)), timeout=5.0) == data
            await st.close()
        finally:
            await sess.close()
    finally:
        await srv.stop()
