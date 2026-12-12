"""
Project KDN v1.3.0 — Windows WinDivert & Rooted Android Termux Evasion Helpers Test Suite
"""

from __future__ import annotations

import socket
import struct

from kdn.evasion import locate_tls_sni
from kdn.platforms.android_termux import (
    AndroidTermuxConfig,
    generate_ipv6_leak_guard_commands,
    generate_termux_bootstrap_script,
    parse_hotspot_arp_neighbors,
)
from kdn.platforms.windows_windivert import (
    TCP_ACK,
    TCP_PSH,
    build_ipv4_tcp_packet,
    build_minimal_tls_client_hello,
    generate_windivert_ps1_script,
    ipv4_checksum,
    slice_ipv4_tcp_client_hello,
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


def _parse_ipv4_tcp(pkt: bytes) -> dict:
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


def test_ipv4_tcp_packet_construction_and_checksums() -> None:
    # Use odd-length payload to exercise checksum padding
    payload = b"HELLO_KDN_WINDIVERT_ODD"
    assert len(payload) % 2 == 1

    pkt = build_ipv4_tcp_packet(
        src_ip="192.168.1.42",
        dst_ip="1.1.1.1",
        src_port=54321,
        dst_port=443,
        seq=100000,
        ack=200000,
        flags=TCP_PSH | TCP_ACK,
        payload=payload,
        ttl=64,
    )
    parsed = _parse_ipv4_tcp(pkt)

    assert parsed["total_len"] == len(pkt) == 40 + len(payload)
    assert parsed["ttl"] == 64
    assert parsed["proto"] == socket.IPPROTO_TCP
    assert parsed["src_ip"] == socket.inet_aton("192.168.1.42")
    assert parsed["dst_ip"] == socket.inet_aton("1.1.1.1")
    assert parsed["src_port"] == 54321
    assert parsed["dst_port"] == 443
    assert parsed["seq"] == 100000
    assert parsed["ack"] == 200000
    assert parsed["flags"] == (TCP_PSH | TCP_ACK)
    assert parsed["payload"] == payload

    # Verify IPv4 & TCP checksums both by recomputation and raw RFC 1071 zero-sum check
    assert ipv4_checksum(parsed["ip_hdr"]) == parsed["ip_cksum"]
    assert _rfc1071_verify(parsed["ip_hdr"]) == 0

    assert tcp_checksum(parsed["src_ip"], parsed["dst_ip"], parsed["tcp_segment"]) == parsed["tcp_cksum"]
    pseudo = struct.pack("!4s4sBBH", parsed["src_ip"], parsed["dst_ip"], 0, 6, len(parsed["tcp_segment"]))
    assert _rfc1071_verify(pseudo + parsed["tcp_segment"]) == 0


def test_slice_ipv4_tcp_client_hello_with_low_ttl_decoy_and_mid_sni_split() -> None:
    target_sni = "blocked.example.org"
    client_hello = build_minimal_tls_client_hello(target_sni)
    sni_loc = locate_tls_sni(client_hello)
    assert sni_loc.is_tls_client_hello
    assert sni_loc.sni_hostname == target_sni

    raw_pkt = build_ipv4_tcp_packet(
        src_ip=socket.inet_aton("10.0.0.5"),
        dst_ip=socket.inet_aton("93.184.216.34"),
        src_port=49152,
        dst_port=443,
        seq=5000,
        ack=1,
        flags=TCP_PSH | TCP_ACK,
        payload=client_hello,
        ttl=64,
    )

    pkts = slice_ipv4_tcp_client_hello(raw_pkt, split_offset=2, emit_fake_decoy=True, fake_ttl=3)
    assert len(pkts) == 3

    decoy, seg1, seg2 = (_parse_ipv4_tcp(p) for p in pkts)

    # 1. Low-TTL decoy packet checks
    assert decoy["ttl"] == 3
    assert decoy["seq"] == 5000
    assert decoy["src_ip"] == socket.inet_aton("10.0.0.5")
    assert decoy["dst_ip"] == socket.inet_aton("93.184.216.34")
    assert ipv4_checksum(decoy["ip_hdr"]) == decoy["ip_cksum"]
    assert decoy["tcp_cksum"] != tcp_checksum(decoy["src_ip"], decoy["dst_ip"], decoy["tcp_segment"])
    decoy_sni_loc = locate_tls_sni(decoy["payload"])
    assert decoy_sni_loc.is_tls_client_hello
    assert decoy_sni_loc.sni_hostname == "cdn.aparat.com"

    # 2. Split real segments checks
    for seg in (seg1, seg2):
        assert seg["ttl"] == 64
        assert seg["total_len"] == 40 + len(seg["payload"])
        assert ipv4_checksum(seg["ip_hdr"]) == seg["ip_cksum"]
        assert _rfc1071_verify(seg["ip_hdr"]) == 0
        assert tcp_checksum(seg["src_ip"], seg["dst_ip"], seg["tcp_segment"]) == seg["tcp_cksum"]
        pseudo = struct.pack("!4s4sBBH", seg["src_ip"], seg["dst_ip"], 0, 6, len(seg["tcp_segment"]))
        assert _rfc1071_verify(pseudo + seg["tcp_segment"]) == 0

    assert seg1["seq"] == 5000
    assert seg2["seq"] == 5000 + len(seg1["payload"])
    # Neither individual segment should expose the intact blocked SNI
    assert target_sni.encode("ascii") not in seg1["payload"]
    assert target_sni.encode("ascii") not in seg2["payload"]
    # Exact byte-for-byte reassembly
    assert seg1["payload"] + seg2["payload"] == client_hello


def test_slice_ipv4_tcp_non_tls_uses_split_offset_without_decoy() -> None:
    payload = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
    raw_pkt = build_ipv4_tcp_packet(
        src_ip="192.168.0.10",
        dst_ip="8.8.8.8",
        src_port=40000,
        dst_port=80,
        seq=100,
        ack=50,
        flags=TCP_PSH | TCP_ACK,
        payload=payload,
        ttl=128,
    )

    pkts = slice_ipv4_tcp_client_hello(raw_pkt, split_offset=4, emit_fake_decoy=False)
    assert len(pkts) == 2

    seg1, seg2 = (_parse_ipv4_tcp(p) for p in pkts)
    assert seg1["payload"] == payload[:4]
    assert seg2["payload"] == payload[4:]
    assert seg1["seq"] == 100
    assert seg2["seq"] == 104
    assert seg1["ttl"] == 128
    assert seg2["ttl"] == 128
    assert tcp_checksum(seg1["src_ip"], seg1["dst_ip"], seg1["tcp_segment"]) == seg1["tcp_cksum"]
    assert tcp_checksum(seg2["src_ip"], seg2["dst_ip"], seg2["tcp_segment"]) == seg2["tcp_cksum"]


def test_generate_windivert_ps1_script() -> None:
    ps1 = generate_windivert_ps1_script(target_port=8443, fake_ttl=5)
    assert "#Requires -RunAsAdministrator" in ps1
    assert "$TargetPort = 8443" in ps1
    assert "$FakeTTL = 5" in ps1
    assert "WinDivert" in ps1
    assert "tcp.DstPort == $TargetPort" in ps1
    assert "cdn.aparat.com" in ps1


def test_android_ipv6_leak_guard_commands() -> None:
    cmds = generate_ipv6_leak_guard_commands(kdn_uid=10444)
    joined = "\n".join(cmds)
    assert "ip6tables -N KDN_IPV6_GUARD" in joined
    assert "--uid-owner 10444 -j RETURN" in joined
    assert "-p udp --dport 53 -j DROP" in joined
    assert "-p tcp --dport 53 -j DROP" in joined
    assert "-p tcp --dport 853 -j DROP" in joined
    assert "-p tcp --dport 443 -j DROP" in joined
    assert "OUTPUT -j KDN_IPV6_GUARD" in joined
    assert "FORWARD -j KDN_IPV6_GUARD" in joined


def test_android_termux_bootstrap_script() -> None:
    cfg = AndroidTermuxConfig(
        termux_package="com.termux",
        kdn_uid=10555,
        socks_port=1081,
        tproxy_port=12346,
        dns_port=5354,
        acquire_wakelock=True,
        block_ipv6_leaks=True,
        use_tsu=True,
    )
    script = generate_termux_bootstrap_script(cfg)
    assert "#!/data/data/com.termux/files/usr/bin/bash" in script
    assert "dumpsys deviceidle whitelist +com.termux" in script
    assert "termux-wake-lock" in script
    assert "tsu -c" in script
    assert "ip6tables -N KDN_IPV6_GUARD" in script
    assert "--uid-owner 10555" in script
    assert "KDN_TPROXY_PORT=12346" in script
    assert "kdn start" in script

    # Verify disabling wakelock & IPv6 guard omits those commands
    minimal_script = generate_termux_bootstrap_script(
        AndroidTermuxConfig(acquire_wakelock=False, block_ipv6_leaks=False, use_tsu=False)
    )
    assert "termux-wake-lock" not in minimal_script
    assert "ip6tables" not in minimal_script
    assert "tsu -c" not in minimal_script
    assert "su -c" in minimal_script


def test_parse_hotspot_arp_neighbors_proc_net_arp_and_ip_neigh() -> None:
    proc_arp = (
        "IP address       HW type     Flags       HW address            Mask     Device\n"
        "192.168.43.101   0x1         0x2         aa:bb:cc:dd:ee:01     *        wlan1\n"
        "192.168.43.102   0x1         0x0         00:00:00:00:00:00     *        wlan1\n"
        "192.168.43.103   0x1         0x2         AA:BB:CC:DD:EE:03     *        ap0\n"
    )
    parsed_arp = parse_hotspot_arp_neighbors(proc_arp)
    assert len(parsed_arp) == 2
    assert parsed_arp[0] == {
        "ip": "192.168.43.101",
        "mac": "aa:bb:cc:dd:ee:01",
        "interface": "wlan1",
        "state": "REACHABLE",
    }
    assert parsed_arp[1] == {
        "ip": "192.168.43.103",
        "mac": "aa:bb:cc:dd:ee:03",
        "interface": "ap0",
        "state": "REACHABLE",
    }

    ip_neigh = (
        "192.168.43.50 dev wlan1 lladdr 12:34:56:78:9a:bc REACHABLE\n"
        "192.168.43.51 dev ap0 lladdr de:ad:be:ef:00:01 STALE\n"
        "192.168.43.52 dev wlan1 FAILED\n"
        "192.168.43.53 dev wlan1 lladdr 00:00:00:00:00:00 INCOMPLETE\n"
    )
    parsed_neigh = parse_hotspot_arp_neighbors(ip_neigh)
    assert len(parsed_neigh) == 2
    assert parsed_neigh[0] == {
        "ip": "192.168.43.50",
        "mac": "12:34:56:78:9a:bc",
        "interface": "wlan1",
        "state": "REACHABLE",
    }
    assert parsed_neigh[1] == {
        "ip": "192.168.43.51",
        "mac": "de:ad:be:ef:00:01",
        "interface": "ap0",
        "state": "STALE",
    }
