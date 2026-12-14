"""
Project KDN — Live End-to-End Integration & Protocol Verification Suite
=======================================================================

Tests every critical layer of KDN over real loopback TCP/UDP sockets:
1. Cryptographic Handshake (Noise_NK+PSK), AEAD framing, obfuscated length, replay rejection
2. Active-Probe Immunity (FakeHTTP serves realistic Persian CDN HTML decoy to invalid probes)
3. FakeHTTP full-duplex encrypted tunnel + SOCKS5 + HTTP CONNECT + SSH-exec + SHA-256 SFTP!
4. KDN-DNS (DNSTT+VayDNS) live UDP DNS server/client over BOTH `TXT` and polymorphic `AAAA`!
5. KDN-SplitHTTP asymmetric SSE downlink + fragmented POST uplink!
6. KDN-Mesh 3-Node Zero-Trust Multi-Hop Relay (Origin -> Intermediate Relay -> Exit) + DTN spool!
7. MultiRouteBonder automatic hot-failover when primary carrier dies!
8. TLS ClientHello SNI parser & byte-boundary / TLS-record (`mirage`) fragmentation!
9. Linux, Windows, and Rooted Android OS hook plan generation!
10. MCP JSON-RPC 2.0 server (`initialize`, `tools/list`, `tools/call`)!
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import struct
from pathlib import Path

import pytest

from kdn.apps import (
    HTTPConnectProxyServer,
    KDNExitDispatcher,
    KDNSFTPClient,
    KDNSSHClient,
    SOCKS5ProxyServer,
)
from kdn.carriers import (
    DNSCarrierClient,
    DNSCarrierConfig,
    DNSCarrierServer,
    FakeHTTPCarrierClient,
    FakeHTTPCarrierServer,
    FakeHTTPConfig,
    MeshNode,
    SplitHTTPCarrierClient,
    SplitHTTPCarrierServer,
    SplitHTTPConfig,
    decode_qname,
    encode_qname,
    pack_aaaa_payload,
    unpack_aaaa_payload,
)
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake
from kdn.evasion import TLSFragmenter, locate_tls_sni
from kdn.mcp.server import KDNMCPServer, _build_synthetic_client_hello
from kdn.mux import PacketARQSession
from kdn.platforms import AndroidRootPlatformDriver, LinuxPlatformDriver, WindowsPlatformDriver
from kdn.probe import BlackoutAutopsyProbe
from kdn.router import MultiRouteBonder


def test_crypto_handshake_and_replay_protection() -> None:
    kp = KeyPair.generate()
    hs = NoiseHandshake(psk=b"test-psk-iran-blackout")
    ch, state = hs.create_client_hello(kp.public_bytes, meta=b"KDN-TEST")
    sh, srv_cipher, meta = hs.process_client_hello(kp, ch)
    assert meta == b"KDN-TEST"
    cli_cipher = hs.finalize_client_handshake(state, sh)

    frame = cli_cipher.encrypt_frame(b"secret-payload-12345", pad_bytes=12)
    assert srv_cipher.peek_frame_total_length(frame[:14]) == len(frame)
    assert srv_cipher.decrypt_frame(frame) == b"secret-payload-12345"

    # Replaying the exact same frame MUST fail!
    with pytest.raises(CryptoError):
        srv_cipher.decrypt_frame(frame)

    # Wrong PSK MUST fail (triggers decoy fallback)
    bad_hs = NoiseHandshake(psk=b"wrong-psk")
    bad_ch, _ = bad_hs.create_client_hello(kp.public_bytes)
    with pytest.raises(CryptoError):
        hs.process_client_hello(kp, bad_ch)


def test_tls_sni_parser_and_fragmenters() -> None:
    ch = _build_synthetic_client_hello("api.github.com")
    info = locate_tls_sni(ch)
    assert info.is_tls_client_hello is True
    assert info.sni_hostname == "api.github.com"
    assert ch[info.sni_start_offset : info.sni_end_offset] == b"api.github.com"

    # Strategy 1: sni-split reassembles byte-for-byte identically to original TCP stream
    plan_sni = TLSFragmenter(strategy="sni-split").plan_fragments(ch)
    assert len(plan_sni.chunks) >= 5
    assert b"".join(plan_sni.chunks) == ch
    # No single chunk contains the full unbroken SNI hostname!
    assert all(b"api.github.com" not in c for c in plan_sni.chunks)

    # Strategy 2: tls-record-split (mirage) wraps slices into valid 0x16 TLS records
    plan_rec = TLSFragmenter(strategy="tls-record-split").plan_fragments(ch)
    assert len(plan_rec.chunks) >= 4
    assert all(c[0] == 0x16 for c in plan_rec.chunks)


def test_dns_qname_and_aaaa_polymorphic_packing() -> None:
    raw = b"\x00\x01\x02hello-kdn-blackout-payload\xff\xfe"
    qname = encode_qname(raw, "t.kdn.local", msg_type="d")
    assert qname.endswith(".t.kdn.local")
    assert len(qname) <= 253
    mtype, decoded = decode_qname(qname, "t.kdn.local")
    assert mtype == "d"
    assert decoded == raw

    # Polymorphic AAAA IPv6 packing/unpacking
    blob = bytes(range(100))
    addrs = pack_aaaa_payload(blob)
    assert len(addrs) == 8  # ceil(100 / 14) = 8 IPv6 addresses
    assert unpack_aaaa_payload(addrs) == blob


def test_packet_arq_out_of_order_and_loss() -> None:
    tag = b"ABCD"
    tx = PacketARQSession(tag, mtu_payload=24, rto_sec=0.05)
    rx = PacketARQSession(tag, mtu_payload=24, rto_sec=0.05)

    message = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()"
    tx.enqueue_send(message)

    p0 = tx.pop_next_outbound_packet()
    p1 = tx.pop_next_outbound_packet()
    p2 = tx.pop_next_outbound_packet()
    p3 = tx.pop_next_outbound_packet()
    assert all(p is not None for p in (p0, p1, p2, p3))

    # Deliver wildly out of order (p2, p3, p1, then p0) simulating multi-resolver DNS!
    assert rx.receive_packet(p2) == b""
    assert rx.receive_packet(p3) == b""
    assert rx.receive_packet(p1) == b""
    reassembled = rx.receive_packet(p0)
    assert reassembled == message


@pytest.mark.asyncio
async def test_fakehttp_decoy_and_full_apps_socks5_ssh_sftp(tmp_path: Path) -> None:
    kp = KeyPair.generate()
    sftp_dir = tmp_path / "remote_fs"
    sftp_dir.mkdir()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True, allow_ssh_exec=True, allow_sftp=True, sftp_root=str(sftp_dir))

    srv = FakeHTTPCarrierServer(FakeHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    await srv.start()
    try:
        # 1. Active DPI Probe sends plain GET / -> Server MUST return realistic Persian CDN HTML Decoy!
        pr, pw = await asyncio.open_connection("127.0.0.1", srv.bound_port)
        pw.write(b"GET / HTTP/1.1\r\nHost: cdn.aparat.com\r\n\r\n")
        await pw.drain()
        decoy_raw = await asyncio.wait_for(pr.read(4096), timeout=3.0)
        pw.close()
        assert b"HTTP/1.1 200 OK" in decoy_raw
        assert b"ArvanCloud" in decoy_raw
        assert srv.decoy_hits == 1

        # 2. Authenticated KDN-FakeHTTP client connects
        cli = FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=srv.bound_port, spoof_host="shaparak.ir"),
            kp.public_bytes,
        )
        sess = await cli.connect()
        bonder = MultiRouteBonder(policy="fastest")
        bonder.add_route(sess)

        # 3. Native KDN-SSH remote command execution over FakeHTTP!
        ssh = KDNSSHClient(bonder)
        exec_res = await ssh.exec_command("echo KDN_ENGINE_LIVE")
        assert exec_res["exit_code"] == 0
        assert "KDN_ENGINE_LIVE" in exec_res["stdout"]

        # 4. Native KDN-SFTP Merkle/SHA-256 resumable upload & download over FakeHTTP!
        local_src = tmp_path / "payload.bin"
        local_src.write_bytes(b"KDN-BLACKOUT-FILE-" * 400)
        sftp = KDNSFTPClient(bonder, chunk_size=1024)
        up = await sftp.upload_file(local_src, "drops/payload.bin")
        assert up["ok"] is True
        assert up["local_sha256"] == up["remote_sha256"]

        local_dst = tmp_path / "downloaded.bin"
        down = await sftp.download_file("drops/payload.bin", local_dst)
        assert down["ok"] is True
        assert local_dst.read_bytes() == local_src.read_bytes()

        # 5. Live SOCKS5 Proxy -> Local TCP Echo Target through FakeHTTP!
        async def tcp_echo_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
            data = await r.read(1024)
            w.write(b"ECHO:" + data)
            await w.drain()
            w.close()

        echo_srv = await asyncio.start_server(tcp_echo_handler, "127.0.0.1", 0)
        echo_port = echo_srv.sockets[0].getsockname()[1]

        socks = SOCKS5ProxyServer(bonder, host="127.0.0.1", port=0)
        http_p = HTTPConnectProxyServer(bonder, host="127.0.0.1", port=0)
        await socks.start()
        await http_p.start()
        try:
            # SOCKS5 RFC 1928 handshake & CONNECT
            sr, sw = await asyncio.open_connection("127.0.0.1", socks.bound_port)
            sw.write(b"\x05\x01\x00")
            await sw.drain()
            assert await sr.readexactly(2) == b"\x05\x00"
            sw.write(b"\x05\x01\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", echo_port))
            await sw.drain()
            rep = await sr.readexactly(10)
            assert rep[1] == 0x00
            sw.write(b"HTTPS_OVER_FAKEHTTP")
            await sw.drain()
            assert await sr.readexactly(24) == b"ECHO:HTTPS_OVER_FAKEHTTP"
            sw.close()

            # HTTP CONNECT proxy test
            hr, hw = await asyncio.open_connection("127.0.0.1", http_p.bound_port)
            hw.write(f"CONNECT 127.0.0.1:{echo_port} HTTP/1.1\r\nHost: 127.0.0.1:{echo_port}\r\n\r\n".encode())
            await hw.drain()
            hdr_resp = await hr.readuntil(b"\r\n\r\n")
            assert b"200 Connection Established" in hdr_resp
            hw.write(b"SSH_OVER_FAKEHTTP")
            await hw.drain()
            assert await hr.readexactly(22) == b"ECHO:SSH_OVER_FAKEHTTP"
            hw.close()
        finally:
            await socks.stop()
            await http_p.stop()
            echo_srv.close()
            await echo_srv.wait_closed()
            await bonder.close_all()
    finally:
        await srv.stop()


@pytest.mark.asyncio
@pytest.mark.parametrize("record_type", ["TXT", "AAAA"])
async def test_kdn_dns_tunnel_live_udp(record_type: str) -> None:
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher()
    dns_srv = DNSCarrierServer("127.0.0.1", 0, "t.kdn.local", kp, dispatcher.handle_stream)
    await dns_srv.start()
    try:
        cfg = DNSCarrierConfig(
            tunnel_domain="t.kdn.local",
            resolvers=[("127.0.0.1", dns_srv.bound_port)],
            record_type=record_type,
            poll_interval_ms=15,
        )
        cli = DNSCarrierClient(cfg, kp.public_bytes)
        sess = await cli.connect()
        try:
            st = await sess.open_stream("subsys:echo", timeout=8.0)
            msg = f"DNSTT+VAYDNS_{record_type}_SURVIVAL_PAYLOAD".encode("ascii")
            await st.write(msg)
            reply = await asyncio.wait_for(st.readexactly(len(msg)), timeout=8.0)
            assert reply == msg
            await st.close()
        finally:
            await sess.close()
    finally:
        await dns_srv.stop()


@pytest.mark.asyncio
async def test_splithttp_asymmetric_carrier() -> None:
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher()
    srv = SplitHTTPCarrierServer(SplitHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    await srv.start()
    try:
        cli = SplitHTTPCarrierClient(
            SplitHTTPConfig(host="127.0.0.1", port=srv.bound_port, frag_delay_ms=1.0),
            kp.public_bytes,
        )
        sess = await cli.connect()
        try:
            st = await sess.open_stream("subsys:echo")
            await st.write(b"SPLITHTTP-ASYMMETRIC-OK")
            assert await st.readexactly(23) == b"SPLITHTTP-ASYMMETRIC-OK"
            await st.close()
        finally:
            await sess.close()
    finally:
        await srv.stop()


@pytest.mark.asyncio
async def test_mesh_3hop_zero_trust_and_bonder_failover() -> None:
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher()

    exit_node = MeshNode(keypair=kp, capabilities=["EXIT_WAN_FULL"], stream_handler=dispatcher.handle_stream)
    relay_a = MeshNode(capabilities=["RELAY"])
    relay_b = MeshNode(capabilities=["RELAY"])
    origin = MeshNode(capabilities=["CLIENT"])

    await exit_node.start()
    await relay_a.start()
    await relay_b.start()
    try:
        # 3-hop zero-trust circuit: Origin -> Relay A -> Relay B -> Exit
        sess1 = await origin.dial_multi_hop_circuit(
            [
                ("127.0.0.1", relay_a.bound_port),
                ("127.0.0.1", relay_b.bound_port),
                ("127.0.0.1", exit_node.bound_port),
            ],
            exit_public_key=kp.public_bytes,
            carrier_id="mesh-primary",
        )
        sess2 = await origin.dial_multi_hop_circuit(
            [("127.0.0.1", exit_node.bound_port)],
            exit_public_key=kp.public_bytes,
            carrier_id="mesh-backup",
        )

        bonder = MultiRouteBonder(policy="failover")
        bonder.add_route(sess1, priority=100)
        bonder.add_route(sess2, priority=50)

        # Simulate primary carrier dying -> bonder MUST automatically fail over to backup!
        sess1.metrics.healthy = False
        st = await bonder.open_stream("subsys:echo")
        await st.write(b"FAILOVER-SURVIVED")
        assert await st.readexactly(17) == b"FAILOVER-SURVIVED"
        await st.close()
        assert relay_a.circuits_relayed == 1
        assert relay_b.circuits_relayed == 1
        await bonder.close_all()
    finally:
        await relay_a.stop()
        await relay_b.stop()
        await exit_node.stop()


@pytest.mark.asyncio
async def test_mcp_jsonrpc_and_os_drivers() -> None:
    mcp = KDNMCPServer()

    init_resp = await mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init_resp["result"]["serverInfo"]["name"] == "kdn-engine-mcp"

    tools_resp = await mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    names = {t["name"] for t in tools_resp["result"]["tools"]}
    assert {"kdn_blackout_probe", "kdn_os_hook_plan", "kdn_craft_tls_fragment", "kdn_self_test_loopback"} <= names

    # Simulated NIN blackout autopsy via MCP
    probe_resp = await mcp.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "kdn_blackout_probe", "arguments": {"offline_simulation": "nin-blackout"}},
    })
    probe_data = json.loads(probe_resp["result"]["content"][0]["text"])
    assert probe_data["regime"] == "NIN_INTRANET_ONLY"
    assert probe_data["recommended_plan"]["primary_carrier"] == "fakehttp"

    # Rooted Android hotspot repeater plan via MCP
    android_resp = await mcp.handle_jsonrpc({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "kdn_os_hook_plan",
            "arguments": {"target_os": "android-root", "operation": "android_hotspot_gateway", "dry_run": True},
        },
    })
    android_data = json.loads(android_resp["result"]["content"][0]["text"])
    assert android_data["dry_run"] is True
    assert any("KDN_HOTSPOT" in c for c in android_data["plan"]["commands"])

    # Verify Linux & Windows driver plans
    assert any("KDN_CHINVAT" in c for c in LinuxPlatformDriver.build_chinvat_dns_bridge_plan().commands)
    assert any("Add-DnsClientNrptRule" in c for c in WindowsPlatformDriver.build_nrpt_dns_pin_plan().commands)
    assert any("pref 9000" in c for c in AndroidRootPlatformDriver.build_per_uid_tproxy_plan().commands)
