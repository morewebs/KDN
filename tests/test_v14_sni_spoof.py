"""
Project KDN v1.4.0 — Wrong-SEQ SNI Spoofing & MTU/MSS ClientHello Chunking Test Suite
"""

from __future__ import annotations

import socket
import struct
from typing import Dict, List

import pytest

from kdn.evasion import locate_tls_sni
from kdn.evasion.sni_spoof import (
    SNISpoofConfig,
    build_utls_style_client_hello,
    chunk_tcp_payload_by_mss,
    compute_ack_wraparound_delta,
    inject_wrong_seq_client_hello,
)
from kdn.platforms.windows_windivert import (
    TCP_ACK,
    TCP_PSH,
    build_ipv4_tcp_packet,
    ipv4_checksum,
    tcp_checksum,
)


def _rfc1071_verify(data: bytes) -> int:
    """Raw RFC 1071 checksum over data including its checksum field; valid packets sum to 0."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _parse_ipv4_tcp(pkt: bytes) -> Dict[str, object]:
    ihl = (pkt[0] & 0x0F) * 4
    total_len, ip_id, _flags_frag, ttl, proto, ip_cksum = struct.unpack("!HHHBBH", pkt[2:12])
    src_ip = pkt[12:16]
    dst_ip = pkt[16:20]
    src_port, dst_port, seq, ack, data_off_res, tcp_flags, window, tcp_cksum, _urg = (
        struct.unpack("!HHIIBBHHH", pkt[ihl : ihl + 20])
    )
    tcp_hdr_len = (data_off_res >> 4) * 4
    tcp_segment = pkt[ihl:total_len]
    payload = pkt[ihl + tcp_hdr_len : total_len]
    return {
        "ip_hdr": pkt[:ihl],
        "total_len": total_len,
        "ip_id": ip_id,
        "ttl": ttl,
        "proto": proto,
        "ip_cksum": ip_cksum,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": tcp_flags,
        "window": window,
        "tcp_cksum": tcp_cksum,
        "tcp_segment": tcp_segment,
        "payload": payload,
    }


def _extract_tls_extensions(raw: bytes) -> List[int]:
    """Parses a TLS ClientHello record and returns the list of extension type IDs."""
    assert raw[0] == 0x16
    assert raw[5] == 0x01
    pos = 5 + 4 + 2 + 32  # record(5) + handshake(4) + version(2) + random(32)
    sid_len = raw[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack("!H", raw[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = raw[pos]
    pos += 1 + comp_len
    ext_total_len = struct.unpack("!H", raw[pos : pos + 2])[0]
    pos += 2
    ext_end = pos + ext_total_len

    ext_types: List[int] = []
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", raw[pos : pos + 4])
        ext_types.append(ext_type)
        pos += 4 + ext_len
    return ext_types


@pytest.mark.parametrize("profile", ["firefox", "chrome", "legacy"])
def test_build_utls_style_client_hello_sni_extraction(profile: str) -> None:
    target_sni = "cdn.aparat.com"
    raw = build_utls_style_client_hello(target_sni, profile=profile)

    loc = locate_tls_sni(raw)
    assert loc.is_tls_client_hello is True
    assert loc.sni_hostname == target_sni
    assert loc.sni_start_offset > 0
    assert raw[loc.sni_start_offset : loc.sni_end_offset] == target_sni.encode("ascii")

    ext_types = _extract_tls_extensions(raw)
    assert 0x0000 in ext_types  # SNI
    assert 0x0010 in ext_types  # ALPN

    if profile in ("firefox", "chrome"):
        assert 0x002B in ext_types  # supported_versions (TLS 1.3)
        assert 0x0033 in ext_types  # key_share (TLS 1.3)
    if profile == "chrome":
        # Verify RFC 8701 GREASE extensions (0x?a?a where high byte == low byte and low nibble == 0xa)
        grease_exts = [e for e in ext_types if (e & 0x0F0F) == 0x0A0A and (e >> 8) == (e & 0xFF)]
        assert len(grease_exts) >= 2
    if profile == "legacy":
        assert 0x002B not in ext_types
        assert 0x0033 not in ext_types


def test_wrong_seq_uint32_wraparound_and_valid_checksums() -> None:
    real_sni = "blocked.example.org"
    real_hello = build_utls_style_client_hello(real_sni, profile="firefox")
    raw_pkt = build_ipv4_tcp_packet(
        src_ip="10.0.0.10",
        dst_ip="93.184.216.34",
        src_port=51234,
        dst_port=443,
        seq=100,
        ack=500,
        flags=TCP_PSH | TCP_ACK,
        payload=real_hello,
        ttl=64,
    )

    cfg = SNISpoofConfig(
        fake_sni="cdn.aparat.com",
        seq_offset=65536,
        fake_delay_ms=15,
        mode="wrong-seq",
        profile="firefox",
    )
    emitted = inject_wrong_seq_client_hello(raw_pkt, cfg)
    assert len(emitted) == 2

    (delay_fake, pkt_fake), (delay_real, pkt_real) = emitted
    assert delay_fake == 0
    assert delay_real == 15

    fake = _parse_ipv4_tcp(pkt_fake)
    real = _parse_ipv4_tcp(pkt_real)

    # Check uint32 wraparound: (100 - 65536) & 0xFFFFFFFF == 0xFFFF0064
    expected_fake_seq = (100 - 65536) & 0xFFFFFFFF
    assert fake["seq"] == expected_fake_seq == 0xFFFF0064
    assert fake["ttl"] == 64

    # Wrong-SEQ decoy MUST have valid IPv4 and TCP checksums
    assert ipv4_checksum(fake["ip_hdr"]) == fake["ip_cksum"]
    assert _rfc1071_verify(fake["ip_hdr"]) == 0
    assert tcp_checksum(fake["src_ip"], fake["dst_ip"], fake["tcp_segment"]) == fake["tcp_cksum"]
    pseudo_fake = struct.pack(
        "!4s4sBBH", fake["src_ip"], fake["dst_ip"], 0, socket.IPPROTO_TCP, len(fake["tcp_segment"])
    )
    assert _rfc1071_verify(pseudo_fake + fake["tcp_segment"]) == 0

    fake_sni_loc = locate_tls_sni(fake["payload"])
    assert fake_sni_loc.is_tls_client_hello is True
    assert fake_sni_loc.sni_hostname == "cdn.aparat.com"

    # Real packet preserves original seq, ttl, payload, and valid checksums
    assert real["seq"] == 100
    assert real["ttl"] == 64
    assert real["payload"] == real_hello
    assert ipv4_checksum(real["ip_hdr"]) == real["ip_cksum"]
    assert tcp_checksum(real["src_ip"], real["dst_ip"], real["tcp_segment"]) == real["tcp_cksum"]


@pytest.mark.parametrize("mode", ["low-ttl", "hybrid"])
def test_low_ttl_and_hybrid_decoy_modes(mode: str) -> None:
    real_hello = build_utls_style_client_hello("blocked.example.org", profile="chrome")
    raw_pkt = build_ipv4_tcp_packet(
        src_ip="192.168.1.20",
        dst_ip="1.1.1.1",
        src_port=44444,
        dst_port=443,
        seq=100,
        ack=1,
        flags=TCP_PSH | TCP_ACK,
        payload=real_hello,
        ttl=64,
    )

    cfg = SNISpoofConfig(
        fake_sni="cdn.aparat.com",
        seq_offset=65536,
        fake_delay_ms=20,
        mode=mode,
        fake_ttl=3,
        profile="chrome",
    )
    emitted = inject_wrong_seq_client_hello(raw_pkt, cfg)

    if mode == "low-ttl":
        assert len(emitted) == 2
        (d_low, pkt_low), (d_real, pkt_real) = emitted
        assert d_low == 0
        assert d_real == 20
    else:
        assert len(emitted) == 3
        (d_wseq, pkt_wseq), (d_low, pkt_low), (d_real, pkt_real) = emitted
        assert d_wseq == 0
        assert d_low == 0
        assert d_real == 20

        wseq = _parse_ipv4_tcp(pkt_wseq)
        assert wseq["seq"] == (100 - 65536) & 0xFFFFFFFF
        assert wseq["ttl"] == 64
        assert tcp_checksum(wseq["src_ip"], wseq["dst_ip"], wseq["tcp_segment"]) == wseq["tcp_cksum"]

    low = _parse_ipv4_tcp(pkt_low)
    assert low["ttl"] == 3
    assert low["seq"] == 100
    assert ipv4_checksum(low["ip_hdr"]) == low["ip_cksum"]
    assert low["tcp_cksum"] != tcp_checksum(low["src_ip"], low["dst_ip"], low["tcp_segment"])
    assert locate_tls_sni(low["payload"]).sni_hostname == "cdn.aparat.com"

    real = _parse_ipv4_tcp(pkt_real)
    assert real["seq"] == 100
    assert real["ttl"] == 64
    assert real["payload"] == real_hello


def test_mss_chunking_3000_byte_payload() -> None:
    payload = bytes((i % 251) for i in range(3000))
    chunks = chunk_tcp_payload_by_mss(payload, mss=1360)
    assert [len(c) for c in chunks] == [1360, 1360, 280]
    assert b"".join(chunks) == payload

    raw_pkt = build_ipv4_tcp_packet(
        src_ip="10.1.2.3",
        dst_ip="8.8.8.8",
        src_port=60000,
        dst_port=443,
        seq=0xFFFFFF00,
        ack=42,
        flags=TCP_PSH | TCP_ACK,
        payload=payload,
        ttl=64,
    )
    cfg = SNISpoofConfig(mss=1360, mode="wrong-seq", fake_delay_ms=10, enable_fragment=False)
    emitted = inject_wrong_seq_client_hello(raw_pkt, cfg)
    # 1 decoy + 3 MSS chunks
    assert len(emitted) == 4
    assert emitted[0][0] == 0

    real_packets = emitted[1:]
    expected_seq = 0xFFFFFF00
    reassembled = bytearray()
    for delay_ms, pkt in real_packets:
        assert delay_ms == 10
        parsed = _parse_ipv4_tcp(pkt)
        assert len(parsed["payload"]) <= 1360
        assert parsed["seq"] == expected_seq
        assert ipv4_checksum(parsed["ip_hdr"]) == parsed["ip_cksum"]
        assert tcp_checksum(parsed["src_ip"], parsed["dst_ip"], parsed["tcp_segment"]) == parsed["tcp_cksum"]
        reassembled.extend(parsed["payload"])
        expected_seq = (expected_seq + len(parsed["payload"])) & 0xFFFFFFFF

    assert bytes(reassembled) == payload


def test_mid_sni_fragmentation() -> None:
    target_sni = "restricted.service.example"
    real_hello = build_utls_style_client_hello(target_sni, profile="firefox")
    raw_pkt = build_ipv4_tcp_packet(
        src_ip="10.0.0.5",
        dst_ip="93.184.216.34",
        src_port=49152,
        dst_port=443,
        seq=5000,
        ack=1,
        flags=TCP_PSH | TCP_ACK,
        payload=real_hello,
        ttl=64,
    )

    cfg = SNISpoofConfig(
        mode="wrong-seq",
        enable_fragment=True,
        fragment_split_offset=2,
        fake_delay_ms=15,
        mss=1360,
    )
    emitted = inject_wrong_seq_client_hello(raw_pkt, cfg)
    assert len(emitted) == 3  # 1 decoy + 2 fragmented real segments

    seg1 = _parse_ipv4_tcp(emitted[1][1])
    seg2 = _parse_ipv4_tcp(emitted[2][1])

    assert emitted[1][0] == 15
    assert emitted[2][0] == 15
    assert seg1["seq"] == 5000
    assert seg2["seq"] == 5000 + len(seg1["payload"])
    # Neither fragment should expose the intact target SNI
    assert target_sni.encode("ascii") not in seg1["payload"]
    assert target_sni.encode("ascii") not in seg2["payload"]
    assert seg1["payload"] + seg2["payload"] == real_hello

    for seg in (seg1, seg2):
        assert ipv4_checksum(seg["ip_hdr"]) == seg["ip_cksum"]
        assert tcp_checksum(seg["src_ip"], seg["dst_ip"], seg["tcp_segment"]) == seg["tcp_cksum"]


def test_compute_ack_wraparound_delta() -> None:
    # Forward wraparound across 2^32 boundary: 0xFFFFFFF0 -> 0x00000020 == +48
    assert compute_ack_wraparound_delta(0xFFFFFFF0, 0x00000020) == 48
    # Backward wraparound across 2^32 boundary: 0x00000020 -> 0xFFFFFFF0 == -48
    assert compute_ack_wraparound_delta(0x00000020, 0xFFFFFFF0) == -48
    # Identical values
    assert compute_ack_wraparound_delta(0x12345678, 0x12345678) == 0
    # Signed 32-bit extrema
    assert compute_ack_wraparound_delta(0, 0x7FFFFFFF) == (2**31) - 1
    assert compute_ack_wraparound_delta(0, 0x80000000) == -(2**31)


def test_validation_errors() -> None:
    with pytest.raises(ValueError):
        build_utls_style_client_hello("cdn.aparat.com", profile="unknown")
    with pytest.raises(ValueError):
        chunk_tcp_payload_by_mss(b"abc", mss=0)
    with pytest.raises(ValueError):
        inject_wrong_seq_client_hello(b"\x45" * 20, SNISpoofConfig())
    raw_pkt = build_ipv4_tcp_packet("10.0.0.1", "10.0.0.2", 1234, 443, 1, 1, TCP_ACK, b"hello")
    with pytest.raises(ValueError):
        inject_wrong_seq_client_hello(raw_pkt, SNISpoofConfig(mode="invalid-mode"))
