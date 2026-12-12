"""
Windows WinDivert L3/L4 Packet Manipulation & DPI Evasion (`kdn.platforms.windows_windivert`)
=============================================================================================

Pure-Python raw IPv4 + TCP packet construction, RFC 1071 checksums, GoodbyeDPI / Zapret-style
TLS ClientHello SNI slicing with low-TTL decoy injection, and Administrator PowerShell launcher
generation for Windows WinDivert L3/L4 packet filtering.
"""

from __future__ import annotations

import os
import socket
import struct
from typing import List, Union

from kdn.evasion import locate_tls_sni

IPAddress = Union[bytes, str]

# Standard TCP flag bitmasks
TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20


def _to_ipv4_bytes(ip: IPAddress) -> bytes:
    """Converts a dotted-quad IPv4 string or 4-byte buffer into 4 raw bytes."""
    if isinstance(ip, (bytes, bytearray)):
        if len(ip) != 4:
            raise ValueError(f"IPv4 address bytes must be length 4, got {len(ip)}")
        return bytes(ip)
    if isinstance(ip, str):
        return socket.inet_aton(ip)
    raise TypeError(f"Unsupported IPv4 address type: {type(ip).__name__}")


def _ones_complement_checksum(data: bytes) -> int:
    """Computes the RFC 1071 16-bit ones'-complement internet checksum."""
    if len(data) % 2 == 1:
        data = data + b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_checksum(header: bytes) -> int:
    """
    Computes the IPv4 header checksum over `header` (bytes 10..12 are zeroed before summing
    so this function works identically on both unchecksummed and already-checksummed headers).
    """
    if len(header) < 20 or len(header) % 4 != 0:
        raise ValueError(f"Invalid IPv4 header length: {len(header)}")
    zeroed = header[:10] + b"\x00\x00" + header[12:]
    return _ones_complement_checksum(zeroed)


def tcp_checksum(src_ip: IPAddress, dst_ip: IPAddress, tcp_segment: bytes) -> int:
    """
    Computes the TCP checksum over the IPv4 pseudo-header and `tcp_segment`
    (bytes 16..18 of `tcp_segment` are zeroed before summing).
    """
    if len(tcp_segment) < 20:
        raise ValueError(f"Invalid TCP segment length: {len(tcp_segment)}")
    src_b = _to_ipv4_bytes(src_ip)
    dst_b = _to_ipv4_bytes(dst_ip)
    zeroed_tcp = tcp_segment[:16] + b"\x00\x00" + tcp_segment[18:]
    pseudo_header = struct.pack("!4s4sBBH", src_b, dst_b, 0, socket.IPPROTO_TCP, len(zeroed_tcp))
    return _ones_complement_checksum(pseudo_header + zeroed_tcp)


def build_ipv4_tcp_packet(
    src_ip: IPAddress,
    dst_ip: IPAddress,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    ttl: int = 64,
    *,
    window: int = 65535,
    ip_id: int = 0x1337,
    df: bool = True,
    corrupt_tcp_checksum: bool = False,
) -> bytes:
    """
    Constructs a complete raw IPv4 + TCP packet (20B IPv4 header + 20B TCP header + payload)
    with valid IPv4 and TCP checksums (or an intentionally corrupted TCP checksum for DPI decoys).
    """
    src_b = _to_ipv4_bytes(src_ip)
    dst_b = _to_ipv4_bytes(dst_ip)

    data_offset = 5 << 4  # 20-byte TCP header
    tcp_hdr_zero = struct.pack(
        "!HHIIBBHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset,
        flags & 0xFF,
        window & 0xFFFF,
        0,  # checksum placeholder
        0,  # urgent pointer
    )
    tcp_cksum = tcp_checksum(src_b, dst_b, tcp_hdr_zero + payload)
    if corrupt_tcp_checksum:
        tcp_cksum = (tcp_cksum ^ 0xBEEF) & 0xFFFF
        if tcp_cksum == 0:
            tcp_cksum = 0xFFFF

    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port & 0xFFFF,
        dst_port & 0xFFFF,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        data_offset,
        flags & 0xFF,
        window & 0xFFFF,
        tcp_cksum,
        0,
    )
    tcp_segment = tcp_hdr + payload

    total_length = 20 + len(tcp_segment)
    flags_frag = 0x4000 if df else 0x0000
    ip_hdr_zero = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,  # Version 4, IHL 5 (20 bytes)
        0,  # DSCP/ECN
        total_length,
        ip_id & 0xFFFF,
        flags_frag,
        ttl & 0xFF,
        socket.IPPROTO_TCP,
        0,  # header checksum placeholder
        src_b,
        dst_b,
    )
    ip_cksum = ipv4_checksum(ip_hdr_zero)
    ip_hdr = ip_hdr_zero[:10] + struct.pack("!H", ip_cksum) + ip_hdr_zero[12:]
    return ip_hdr + tcp_segment


def build_minimal_tls_client_hello(sni: str = "cdn.aparat.com") -> bytes:
    """Builds a syntactically valid TLS 1.2/1.3 ClientHello containing `sni` for decoy packets."""
    sni_bytes = sni.encode("ascii")
    # SNI extension (type 0x0000)
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    sni_ext = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext

    client_version = b"\x03\x03"
    client_random = os.urandom(32)
    session_id = b"\x00"
    cipher_suites = struct.pack("!HH", 2, 0x1301)  # TLS_AES_128_GCM_SHA256
    compression = b"\x01\x00"

    body = client_version + client_random + session_id + cipher_suites + compression + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def slice_ipv4_tcp_client_hello(
    raw_pkt: bytes,
    split_offset: int = 2,
    emit_fake_decoy: bool = True,
    fake_ttl: int = 3,
    decoy_sni: str = "cdn.aparat.com",
) -> List[bytes]:
    """
    Parses a raw IPv4+TCP packet and applies GoodbyeDPI / Zapret-inspired L3/L4 evasion:

    1. Optionally crafts a low-TTL (`fake_ttl`) decoy TCP segment with an intentionally
       corrupted TCP checksum and benign domestic SNI (`cdn.aparat.com`) to poison
       stateless/mid-path DPI trackers before expiring in transit.
    2. Splits the real TCP payload into two valid IPv4+TCP segments — cutting right through
       the middle of the TLS SNI hostname via `locate_tls_sni` when a ClientHello SNI is
       detected (or at `split_offset` otherwise) — with updated `seq`, `total_length`,
       IPv4 checksum, and TCP checksum.
    """
    if len(raw_pkt) < 40:
        raise ValueError(f"Packet too short for IPv4+TCP: {len(raw_pkt)} bytes")

    version = raw_pkt[0] >> 4
    ihl = (raw_pkt[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(raw_pkt) < ihl + 20:
        raise ValueError("Packet is not a valid IPv4+TCP frame")

    total_len, ip_id, flags_frag, orig_ttl, proto, _ip_cksum = struct.unpack(
        "!HHHBBH", raw_pkt[2:12]
    )
    if proto != socket.IPPROTO_TCP:
        raise ValueError(f"Expected TCP protocol (6), got {proto}")

    src_ip = raw_pkt[12:16]
    dst_ip = raw_pkt[16:20]
    df = bool(flags_frag & 0x4000)

    src_port, dst_port, seq, ack, data_off_res, tcp_flags, window, _tcp_cksum, _urg = (
        struct.unpack("!HHIIBBHHH", raw_pkt[ihl : ihl + 20])
    )
    tcp_hdr_len = (data_off_res >> 4) * 4
    if tcp_hdr_len < 20 or len(raw_pkt) < ihl + tcp_hdr_len:
        raise ValueError("Invalid TCP header length")

    pkt_end = min(len(raw_pkt), total_len) if total_len > 0 else len(raw_pkt)
    payload = raw_pkt[ihl + tcp_hdr_len : pkt_end]
    if len(payload) < 2:
        return [raw_pkt]

    # Determine split cut point: mid-SNI when TLS ClientHello SNI is found, else split_offset
    sni_info = locate_tls_sni(payload)
    if (
        sni_info.is_tls_client_hello
        and sni_info.sni_start_offset > 0
        and sni_info.sni_end_offset > sni_info.sni_start_offset
    ):
        cut = (sni_info.sni_start_offset + sni_info.sni_end_offset) // 2
    else:
        cut = split_offset

    cut = max(1, min(cut, len(payload) - 1))
    part1 = payload[:cut]
    part2 = payload[cut:]

    output: List[bytes] = []

    if emit_fake_decoy:
        decoy_payload = build_minimal_tls_client_hello(decoy_sni)
        fake_pkt = build_ipv4_tcp_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            seq=seq,
            ack=ack,
            flags=tcp_flags,
            payload=decoy_payload,
            ttl=fake_ttl,
            window=window,
            ip_id=(ip_id - 1) & 0xFFFF,
            df=df,
            corrupt_tcp_checksum=True,
        )
        output.append(fake_pkt)

    seg1 = build_ipv4_tcp_packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=seq,
        ack=ack,
        flags=tcp_flags,
        payload=part1,
        ttl=orig_ttl,
        window=window,
        ip_id=ip_id,
        df=df,
        corrupt_tcp_checksum=False,
    )
    seg2 = build_ipv4_tcp_packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=(seq + len(part1)) & 0xFFFFFFFF,
        ack=ack,
        flags=tcp_flags,
        payload=part2,
        ttl=orig_ttl,
        window=window,
        ip_id=(ip_id + 1) & 0xFFFF,
        df=df,
        corrupt_tcp_checksum=False,
    )

    output.append(seg1)
    output.append(seg2)
    return output


def generate_windivert_ps1_script(target_port: int = 443, fake_ttl: int = 4) -> str:
    """
    Generates an Administrator PowerShell launcher & configuration script for Windows
    WinDivert L3/L4 DPI bypass (GoodbyeDPI / Zapret-style SNI split + low-TTL decoy).
    """
    return f"""#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Project KDN Windows WinDivert L3/L4 DPI Bypass Launcher
.DESCRIPTION
    Configures and launches WinDivert packet filtering to split outbound TLS ClientHello
    SNI payloads and emit low-TTL decoy packets (cdn.aparat.com) on TCP port {target_port}.
#>

param(
    [int]$TargetPort = {target_port},
    [int]$FakeTTL = {fake_ttl},
    [string]$DecoySni = "cdn.aparat.com",
    [string]$WinDivertDir = "$PSScriptRoot\\windivert",
    [string]$PythonExe = "python"
)

$ErrorActionPreference = "Stop"

# 1. Verify Administrator privileges
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent()
)
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {{
    Write-Error "Project KDN WinDivert bypass requires an elevated Administrator PowerShell session."
    exit 1
}}

# 2. Construct WinDivert L3/L4 packet filter expression
$WinDivertFilter = "outbound and ip and tcp.DstPort == $TargetPort and tcp.PayloadLength > 0"

Write-Host "[KDN-WinDivert] Filter     : $WinDivertFilter" -ForegroundColor Cyan
Write-Host "[KDN-WinDivert] Fake TTL   : $FakeTTL" -ForegroundColor Cyan
Write-Host "[KDN-WinDivert] Decoy SNI  : $DecoySni" -ForegroundColor Cyan

# 3. Verify WinDivert driver files if local directory exists
$WinDivertDll = Join-Path $WinDivertDir "WinDivert.dll"
$WinDivertSys = Join-Path $WinDivertDir "WinDivert64.sys"
if ((Test-Path $WinDivertDll) -and (Test-Path $WinDivertSys)) {{
    $env:PATH = "$WinDivertDir;$env:PATH"
    Write-Host "[KDN-WinDivert] Loaded local WinDivert driver from $WinDivertDir" -ForegroundColor Green
}} else {{
    Write-Warning "WinDivert.dll / WinDivert64.sys not found in $WinDivertDir; relying on system PATH / pydivert."
}}

# 4. Disable Windows TCP Chimney / LSO offload interference if needed (best-effort)
try {{
    netsh int tcp set global chimney=disabled | Out-Null
}} catch {{
    Write-Verbose "Skipped chimney setting (not applicable on this Windows build)."
}}

# 5. Export runtime configuration for Project KDN
$env:KDN_WINDIVERT_FILTER = $WinDivertFilter
$env:KDN_WINDIVERT_PORT = "$TargetPort"
$env:KDN_WINDIVERT_FAKE_TTL = "$FakeTTL"
$env:KDN_WINDIVERT_DECOY_SNI = $DecoySni

Write-Host "[KDN-WinDivert] Starting KDN Windows DPI bypass engine (Press Ctrl+C to stop)..." -ForegroundColor Green
& $PythonExe -m kdn.cli start --platform windows-windivert --target-port $TargetPort --fake-ttl $FakeTTL --decoy-sni $DecoySni
"""
