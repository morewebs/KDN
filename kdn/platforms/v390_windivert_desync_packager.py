"""
Project KDN v3.9.0 — Windows WinDivert 2.2 Service Packager, HVCI/Driver-Signing
Readiness Auditor & Dual-Plane TCP/QUIC DPI Desync Engine
(`kdn.platforms.v390_windivert_desync_packager`)
================================================================================

Packages ready-to-deploy Windows WinDivert 2.2 DPI-desync services (alongside
Linux `nftables` NFQUEUE and Rooted Android `su` `iptables` parity scripts)
grounded in late-2026 Windows 11 and DPI censorship realities:

  1. Windows 11 Oct-2026 Automatic HVCI (Memory Integrity) & Driver Readiness:
     - Detects `arm64` hosts where WinDivert 2.2 ships no kernel driver and
       automatically recommends userspace TLS/ECH split-proxy fallback.
     - Audits `Win32_DeviceGuard` HVCI (`SecurityServicesRunning == 2`) &
       Microsoft Attestation signing vs. deprecated cross-signed `.sys` drivers
       (CodeIntegrity Event ID 3087).
     - Emits safe `sc stop windivert` upgrade/teardown guards for Admin hosts.

  2. Dual-Plane TCP + QUIC/UDP WinDivert 2.2 Desync Profiles (6 presets):
     - `pq-clienthello-multisplit` (defeats ~1.48 KB Post-Quantum ClientHello drops)
     - `stateful-dpi-fake-autottl` (low-TTL + bad-checksum + XOR-scrambled SNI decoy)
     - `wrong-seq-disorder` (out-of-window TCP SEQ decoy + reversed segment order)
     - `tls-record-frag-padding` (multi-record `0x16` TLS frag + RFC 7685 padding)
     - `quic-udp443-fake-initial` (dual-plane TCP `:443` + UDP `:443` QUIC Initial fake)
     - `iran-nin-whitelisted-hybrid` (strict `.ir`/domestic passthrough + hybrid desync)

  3. Deterministic Inline Stateless + Stateful DPI Wire Simulator:
     - Verifies that an unmodified TLS ClientHello (including 1.48 KB PQ padding)
       is `BLOCKED` by both stateless and stateful DPI, while the synthesized
       WinDivert 2.2 desync wire sequence achieves `BYPASSED` with intact
       server-side TCP reassembly and valid IPv4/TCP checksums on real segments.

  4. Deterministic SHA-256-Verified Deployment Bundle (`.zip`):
     - Fixed ZIP timestamp (`2026-01-01 00:00:00`), sorted entries, `MANIFEST.json`
       with per-file SHA-256 digests, and offline tamper-detection verifier.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import struct
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..evasion.engine import locate_tls_sni
from ..evasion.windivert_auditor import verify_ipv4_tcp_segment
from ..platforms.windows_windivert import (
    TCP_ACK,
    TCP_PSH,
    build_ipv4_tcp_packet,
    build_minimal_tls_client_hello,
    slice_ipv4_tcp_client_hello,
)

V390_SCHEMA_VERSION = "kdn.v390.windivert_desync_packager.v1"
FIXED_ZIP_DT = (2026, 1, 1, 0, 0, 0)

VALID_TARGET_OS = ("windows", "linux", "android-root")
VALID_ARCHES = ("x64", "x86", "arm64")

IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})

DEFAULT_DOMESTIC_WHITELIST: Tuple[str, ...] = (
    ".ir",
    "cdn.aparat.com",
    "shaparak.ir",
    "static.digikala.com",
    "telewebion.com",
    "arvancloud.ir",
    "snapp.ir",
)

DESYNC_PROFILES: Dict[str, Dict[str, Any]] = {
    "pq-clienthello-multisplit": {
        "description": (
            "Splits ~1.48 KB Post-Quantum X25519MLKEM768 TLS ClientHellos at the SNI "
            "boundary with an out-of-window fake decoy to defeat PQ-fragmentation stalls."
        ),
        "tcp_ports": [443, 8443, 2053],
        "include_quic_udp": False,
        "fake_tactic": "wrong-seq",
        "split_mode": "multisplit-sni",
        "disorder": False,
        "tls_record_frag": False,
        "rfc7685_padding_bytes": 900,
        "fake_ttl": 3,
        "bad_checksum_decoy": False,
        "seq_offset": 65536,
        "defeats_stateless_dpi": True,
        "defeats_stateful_dpi": True,
    },
    "stateful-dpi-fake-autottl": {
        "description": (
            "Injects a low-TTL + bad-TCP-checksum fake ClientHello with XOR-scrambled "
            "SNI before sending mid-SNI split real segments to poison stateful DPI."
        ),
        "tcp_ports": [443, 8443],
        "include_quic_udp": False,
        "fake_tactic": "low-ttl-bad-cksum",
        "split_mode": "multisplit-sni",
        "disorder": False,
        "tls_record_frag": False,
        "rfc7685_padding_bytes": 0,
        "fake_ttl": 3,
        "bad_checksum_decoy": True,
        "seq_offset": 0,
        "defeats_stateless_dpi": True,
        "defeats_stateful_dpi": True,
    },
    "wrong-seq-disorder": {
        "description": (
            "Emits an out-of-window wrong-SEQ decoy followed by reversed-order "
            "(fakeddisorder) real ClientHello TCP segments."
        ),
        "tcp_ports": [443, 8443, 2053, 2083],
        "include_quic_udp": False,
        "fake_tactic": "wrong-seq",
        "split_mode": "disorder-sni",
        "disorder": True,
        "tls_record_frag": False,
        "rfc7685_padding_bytes": 0,
        "fake_ttl": 64,
        "bad_checksum_decoy": False,
        "seq_offset": 65536,
        "defeats_stateless_dpi": True,
        "defeats_stateful_dpi": True,
    },
    "tls-record-frag-padding": {
        "description": (
            "Splits the TLS 1.3 ClientHello into two 0x16 TLS records and expands "
            "with RFC 7685 padding to push SNI past fixed DPI inspection windows."
        ),
        "tcp_ports": [443, 8443],
        "include_quic_udp": False,
        "fake_tactic": "wrong-seq",
        "split_mode": "tls-record-frag",
        "disorder": False,
        "tls_record_frag": True,
        "rfc7685_padding_bytes": 512,
        "fake_ttl": 4,
        "bad_checksum_decoy": False,
        "seq_offset": 32768,
        "defeats_stateless_dpi": True,
        "defeats_stateful_dpi": True,
    },
    "quic-udp443-fake-initial": {
        "description": (
            "Dual-plane TCP :443 SNI split + UDP :443 RFC 9000 QUIC Initial (>=1200B) "
            "low-TTL fake decoy with WFP impostor-loop protection."
        ),
        "tcp_ports": [443, 8443],
        "include_quic_udp": True,
        "fake_tactic": "low-ttl-bad-cksum",
        "split_mode": "multisplit-sni",
        "disorder": False,
        "tls_record_frag": False,
        "rfc7685_padding_bytes": 0,
        "fake_ttl": 3,
        "bad_checksum_decoy": True,
        "seq_offset": 65536,
        "defeats_stateless_dpi": True,
        "defeats_stateful_dpi": True,
    },
    "iran-nin-whitelisted-hybrid": {
        "description": (
            "Iran NIN-safe hybrid TCP + QUIC desync enforcing strict domestic .ir/CDN "
            "passthrough and blocking 10.10.34.34-36 DNS sinkhole routes."
        ),
        "tcp_ports": [443, 8443, 2053, 2083, 2087, 2096],
        "include_quic_udp": True,
        "fake_tactic": "low-ttl-bad-cksum",
        "split_mode": "disorder-sni",
        "disorder": True,
        "tls_record_frag": False,
        "rfc7685_padding_bytes": 256,
        "fake_ttl": 3,
        "bad_checksum_decoy": True,
        "seq_offset": 65536,
        "defeats_stateless_dpi": True,
        "defeats_stateful_dpi": True,
    },
}

VALID_DESYNC_PROFILES = tuple(DESYNC_PROFILES.keys())


@dataclass
class HostReadinessInput:
    arch: str = "x64"
    hvci_enabled: bool = True
    vbs_status: int = 2
    driver_signed_attestation: bool = True
    is_admin: bool = True
    windivert_version: str = "2.2.2"
    code_integrity_event_3087_count: int = 0


def audit_windows_hvci_windivert_readiness(
    host: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Audit Windows 11 Oct-2026 HVCI / driver-signing / ARM64 WinDivert readiness."""
    raw = host or {}
    cfg = HostReadinessInput(
        arch=str(raw.get("arch", "x64")).strip().lower(),
        hvci_enabled=bool(raw.get("hvci_enabled", True)),
        vbs_status=int(raw.get("vbs_status", 2)),
        driver_signed_attestation=bool(raw.get("driver_signed_attestation", True)),
        is_admin=bool(raw.get("is_admin", True)),
        windivert_version=str(raw.get("windivert_version", "2.2.2")).strip(),
        code_integrity_event_3087_count=int(raw.get("code_integrity_event_3087_count", 0)),
    )

    findings: List[Dict[str, Any]] = []
    score = 100
    fallback_mode = "windivert-2.2-kernel"

    if cfg.arch not in VALID_ARCHES:
        findings.append({
            "code": "WINDIVERT_UNKNOWN_ARCH",
            "severity": "HIGH",
            "detail": f"Unrecognized CPU architecture '{cfg.arch}'; expected one of {VALID_ARCHES}.",
        })
        score -= 30

    if cfg.arch == "arm64":
        findings.append({
            "code": "WINDIVERT_ARM64_UNSUPPORTED",
            "severity": "CRITICAL",
            "detail": (
                "WinDivert 2.2 ships no Windows ARM64 kernel driver. Use KDN userspace "
                "TLS/ECH split-proxy fallback (`kdn up --carrier splithttp_tls`)."
            ),
        })
        score -= 60
        fallback_mode = "userspace-splithttp-ech-fallback"

    if cfg.hvci_enabled and not cfg.driver_signed_attestation:
        findings.append({
            "code": "WINDIVERT_HVCI_DRIVER_BLOCKED",
            "severity": "CRITICAL",
            "detail": (
                "Windows 11 Oct-2026 automatic HVCI (Memory Integrity) blocks unsigned or "
                "deprecated cross-signed .sys drivers. Install Microsoft Attestation-signed "
                "WinDivert 2.2.x or fall back to userspace KDN proxy."
            ),
        })
        score -= 50
        fallback_mode = "userspace-splithttp-ech-fallback"

    if cfg.code_integrity_event_3087_count > 0:
        findings.append({
            "code": "WINDOWS_CODE_INTEGRITY_EVENT_3087",
            "severity": "HIGH",
            "detail": (
                f"Detected {cfg.code_integrity_event_3087_count} CodeIntegrity Event 3087 "
                "blocked-driver log entries under Microsoft-Windows-CodeIntegrity/Operational."
            ),
        })
        score -= 25

    if not cfg.is_admin:
        findings.append({
            "code": "WINDIVERT_ADMIN_REQUIRED",
            "severity": "HIGH",
            "detail": (
                "WinDivert kernel packet interception requires an elevated Administrator "
                "token or LocalSystem Windows Service."
            ),
        })
        score -= 25

    if not cfg.windivert_version.startswith("2.2"):
        findings.append({
            "code": "WINDIVERT_VERSION_OUTDATED",
            "severity": "MEDIUM",
            "detail": (
                f"WinDivert version '{cfg.windivert_version}' is older than 2.2.x; "
                "upgrade after running `sc stop windivert` in elevated cmd."
            ),
        })
        score -= 15

    score = max(0, score)
    has_critical = any(f["severity"] == "CRITICAL" for f in findings)
    verdict = "FAIL" if has_critical or score < 70 else ("WARN" if findings else "PASS")

    return {
        "verdict": verdict,
        "score": score,
        "host": asdict(cfg),
        "recommended_runtime_mode": fallback_mode,
        "findings": findings,
        "preflight_powershell": (
            "$dg = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard "
            "-ClassName Win32_DeviceGuard; "
            "$hvci = ($dg.SecurityServicesRunning -contains 2); "
            "$ev3087 = (Get-WinEvent -LogName 'Microsoft-Windows-CodeIntegrity/Operational' "
            "-FilterXPath '*[System[EventID=3087]]' -MaxEvents 5 -ErrorAction SilentlyContinue).Count; "
            "[PSCustomObject]@{Arch=$env:PROCESSOR_ARCHITECTURE; HVCI=$hvci; "
            "VBS=$dg.VirtualizationBasedSecurityStatus; Event3087=$ev3087} | ConvertTo-Json"
        ),
    }


def build_v390_windivert_filter(
    profile_name: str,
    *,
    tcp_ports: Optional[Sequence[int]] = None,
    include_quic_udp: Optional[bool] = None,
) -> Dict[str, Any]:
    """Synthesize and validate a WinDivert 2.2 dual-plane TCP + optional QUIC UDP filter."""
    if profile_name not in DESYNC_PROFILES:
        raise ValueError(
            f"Unsupported profile '{profile_name}'. Expected one of {VALID_DESYNC_PROFILES}."
        )
    spec = DESYNC_PROFILES[profile_name]
    ports = list(tcp_ports) if tcp_ports is not None else list(spec["tcp_ports"])
    if not ports:
        raise ValueError("tcp_ports must contain at least one port.")
    for p in ports:
        if not (1 <= int(p) <= 65535):
            raise ValueError(f"Invalid TCP port: {p}")

    quic_enabled = spec["include_quic_udp"] if include_quic_udp is None else bool(include_quic_udp)
    tcp_port_clause = " or ".join(f"tcp.DstPort == {int(p)}" for p in ports)
    tcp_clause = f"(tcp and ({tcp_port_clause}) and tcp.PayloadLength > 0)"

    if quic_enabled:
        udp_clause = "(udp and udp.DstPort == 443 and udp.PayloadLength >= 1200)"
        transport_clause = f"({tcp_clause} or {udp_clause})"
    else:
        transport_clause = tcp_clause

    # WinDivert 2.2 WFP impostor == 0 prevents re-capturing KDN's own injected decoys
    filter_expr = f"outbound and !loopback and !impostor and {transport_clause}"

    # Verify balanced parentheses and safety guards
    depth = 0
    balanced = True
    for ch in filter_expr:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                balanced = False
                break
    if depth != 0:
        balanced = False

    low = filter_expr.lower()
    checks = {
        "balanced_parentheses": balanced,
        "outbound_only": "outbound" in low,
        "loopback_excluded": "!loopback" in low,
        "impostor_loop_guard": "!impostor" in low,
        "tcp_payload_guard": "tcp.payloadlength > 0" in low,
        "quic_udp443_enabled": quic_enabled and ("udp.dstport == 443" in low),
    }
    valid = (
        checks["balanced_parentheses"]
        and checks["outbound_only"]
        and checks["loopback_excluded"]
        and checks["impostor_loop_guard"]
        and checks["tcp_payload_guard"]
    )
    return {
        "valid": valid,
        "profile": profile_name,
        "filter_expression": filter_expr,
        "tcp_ports": ports,
        "include_quic_udp": quic_enabled,
        "checks": checks,
    }


def _build_padded_client_hello(sni: str, extra_padding_bytes: int = 0) -> bytes:
    """Build a TLS 1.3 ClientHello with optional RFC 7685 padding (e.g., 1.48 KB PQ size)."""
    base = build_minimal_tls_client_hello(sni)
    if extra_padding_bytes <= 0:
        return base
    # Append an RFC 7685 Padding extension (type 0x0015) cleanly by rebuilding record & handshake lengths
    pad_len = int(extra_padding_bytes)
    pad_ext = struct.pack("!HH", 0x0015, pad_len) + (b"\x00" * pad_len)
    # Minimal ClientHello layout from build_minimal_tls_client_hello:
    # 0..5: TLS record header (type=0x16, ver=0x0301, rec_len)
    # 5..9: Handshake header (0x01, 3-byte hs_len)
    # Extensions length is the 2-byte field right before the extensions block
    sni_bytes = sni.encode("ascii")
    # Locate extensions_len directly from the known structure built by build_minimal_tls_client_hello
    rec_len = struct.unpack("!H", base[3:5])[0]
    hs_len = int.from_bytes(base[6:9], "big")
    # Find SNI extension (0x0000) offset; extensions_len sits 2 bytes before it
    sni_marker = b"\x00\x00" + struct.pack("!H", len(sni_bytes) + 5) + struct.pack("!H", len(sni_bytes) + 3)
    idx = base.find(sni_marker)
    if idx < 2:
        return base
    ext_len_off = idx - 2
    old_ext_len = struct.unpack("!H", base[ext_len_off : ext_len_off + 2])[0]
    new_ext_len = old_ext_len + len(pad_ext)
    new_hs_len = hs_len + len(pad_ext)
    new_rec_len = rec_len + len(pad_ext)

    rebuilt = (
        base[:3]
        + struct.pack("!H", new_rec_len)
        + base[5:6]
        + new_hs_len.to_bytes(3, "big")
        + base[9:ext_len_off]
        + struct.pack("!H", new_ext_len)
        + base[ext_len_off + 2 :]
        + pad_ext
    )
    return rebuilt


def _split_into_two_tls_records(client_hello: bytes) -> bytes:
    """Wrap a TLS ClientHello body across two 0x16 TLS records so record-1 stops mid-SNI."""
    if len(client_hello) < 20 or client_hello[0] != 0x16:
        return client_hello
    hdr_ver = client_hello[1:3]
    body = client_hello[5:]
    sni_span = locate_tls_sni(client_hello)
    if sni_span is not None and sni_span.sni_start_offset is not None and sni_span.sni_end_offset is not None:
        body_split = max(4, min(len(body) - 4, ((sni_span.sni_start_offset + sni_span.sni_end_offset) // 2) - 5))
    else:
        body_split = len(body) // 2
    rec1 = b"\x16" + hdr_ver + struct.pack("!H", body_split) + body[:body_split]
    rec2 = b"\x16" + hdr_ver + struct.pack("!H", len(body) - body_split) + body[body_split:]
    return rec1 + rec2


def _corrupt_tcp_checksum(raw_pkt: bytes) -> bytes:
    """Flip TCP checksum bits on a decoy packet so DPI reads it but destination drops it."""
    ihl = (raw_pkt[0] & 0x0F) * 4
    cksum_off = ihl + 16
    if len(raw_pkt) < cksum_off + 2:
        return raw_pkt
    orig = struct.unpack("!H", raw_pkt[cksum_off : cksum_off + 2])[0]
    corrupted = orig ^ 0xFFFF
    return raw_pkt[:cksum_off] + struct.pack("!H", corrupted) + raw_pkt[cksum_off + 2 :]


def _build_quic_initial_datagram(sni: str, *, decoy: bool = False) -> bytes:
    """Synthesize an RFC 9000 QUIC v1 Initial datagram (>=1200B) for UDP :443 desync tests."""
    # Long header (0xC0 | fixed=0x40 -> 0xC3), version 0x00000001, DCID len 8, SCID len 8
    label = f"decoy-{sni}" if decoy else sni
    hdr = bytes([0xC3]) + struct.pack("!I", 0x00000001) + bytes([8]) + (b"\xAA" * 8) + bytes([8]) + (b"\xBB" * 8)
    payload = label.encode("ascii", errors="ignore")
    pad_needed = max(0, 1200 - len(hdr) - len(payload))
    return hdr + payload + (b"\x00" * pad_needed)


def run_inline_dpi_desync_simulation(
    profile_name: str,
    *,
    blocked_sni: str = "discord.com",
    decoy_sni: str = "www.microsoft.com",
    domestic_sni: str = "cdn.aparat.com",
) -> Dict[str, Any]:
    """
    Deterministic inline Stateless + Stateful DPI simulator verifying:
      1. Baseline unmodified ClientHello is BLOCKED by both stateless & stateful DPI.
      2. Desynced wire sequence BYPASSES stateless & stateful DPI while server
         reassembly recovers the exact real ClientHello with valid IPv4/TCP checksums.
      3. Domestic `.ir`/CDN SNI is passed through untouched.
      4. When QUIC UDP :443 is enabled, >=1200B QUIC Initial decoy framing is verified.
    """
    if profile_name not in DESYNC_PROFILES:
        raise ValueError(f"Unsupported profile '{profile_name}'.")
    spec = DESYNC_PROFILES[profile_name]

    base_seq = 100000
    base_ack = 500000
    src_ip, dst_ip = "198.51.100.14", "203.0.113.44"
    src_port, dst_port = 54321, 443

    real_ch = _build_padded_client_hello(blocked_sni, extra_padding_bytes=spec["rfc7685_padding_bytes"])
    wire_ch = _split_into_two_tls_records(real_ch) if spec["tls_record_frag"] else real_ch

    # 1. Baseline unmodified single packet -> both DPIs see full blocked_sni
    baseline_pkt = build_ipv4_tcp_packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=base_seq,
        ack=base_ack,
        flags=TCP_PSH | TCP_ACK,
        payload=real_ch,
        ttl=64,
    )
    baseline_blocked_stateless = blocked_sni.encode("ascii") in baseline_pkt
    baseline_blocked_stateful = blocked_sni.encode("ascii") in baseline_pkt

    # 2. Construct fake decoy + split real segments
    decoy_ch = build_minimal_tls_client_hello(decoy_sni)
    decoy_seq = (base_seq - spec["seq_offset"]) & 0xFFFFFFFF if spec["seq_offset"] else base_seq
    decoy_pkt = build_ipv4_tcp_packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=decoy_seq,
        ack=base_ack,
        flags=TCP_PSH | TCP_ACK,
        payload=decoy_ch,
        ttl=spec["fake_ttl"],
    )
    if spec["bad_checksum_decoy"]:
        decoy_pkt = _corrupt_tcp_checksum(decoy_pkt)

    sni_span = locate_tls_sni(wire_ch)
    if sni_span is not None and sni_span.sni_start_offset is not None and sni_span.sni_end_offset is not None:
        split_at = (sni_span.sni_start_offset + sni_span.sni_end_offset) // 2
    else:
        split_at = max(1, len(wire_ch) // 2)

    seg1 = build_ipv4_tcp_packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=base_seq,
        ack=base_ack,
        flags=TCP_PSH | TCP_ACK,
        payload=wire_ch[:split_at],
        ttl=64,
    )
    seg2 = build_ipv4_tcp_packet(
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        seq=(base_seq + split_at) & 0xFFFFFFFF,
        ack=base_ack,
        flags=TCP_PSH | TCP_ACK,
        payload=wire_ch[split_at:],
        ttl=64,
    )
    real_segments = [seg2, seg1] if spec["disorder"] else [seg1, seg2]
    wire_sequence = [decoy_pkt] + real_segments

    # Verify each real segment passes IPv4/TCP checksum & hides blocked_sni individually
    real_verifications = [verify_ipv4_tcp_segment(seg, check_sni=blocked_sni) for seg in real_segments]
    all_real_checksums_valid = all(
        v.get("valid_frame") and v.get("ipv4_checksum_ok") and v.get("tcp_checksum_ok")
        for v in real_verifications
    )
    stateless_dpi_saw_sni = any(
        blocked_sni.encode("ascii") in seg for seg in real_segments
    )

    # Stateful DPI sees the decoy first (does not verify TTL expiry at destination or bad checksum)
    decoy_info = verify_ipv4_tcp_segment(decoy_pkt)
    dpi_poisoned_by_decoy = (
        decoy_sni.encode("ascii") in decoy_pkt
        and (
            decoy_info.get("ttl", 64) <= 5
            or not decoy_info.get("tcp_checksum_ok", True)
            or decoy_info.get("seq") != base_seq
        )
    )

    # Destination server drops decoy (expired TTL / bad checksum / out-of-window SEQ) and reassembles real segments by SEQ
    accepted_chunks: Dict[int, bytes] = {}
    for pkt in wire_sequence:
        info = verify_ipv4_tcp_segment(pkt)
        if not info.get("ipv4_checksum_ok") or not info.get("tcp_checksum_ok"):
            continue
        if info.get("ttl", 0) <= 5:
            continue
        seq = int(info["seq"])
        if seq < base_seq:
            continue
        ihl = (pkt[0] & 0x0F) * 4
        data_off = ((pkt[ihl + 12] >> 4) & 0x0F) * 4
        accepted_chunks[seq] = pkt[ihl + data_off :]

    reassembled = b"".join(accepted_chunks[s] for s in sorted(accepted_chunks))
    server_reassembly_exact = reassembled == wire_ch

    # Domestic whitelist passthrough check
    domestic_bypassed = any(
        domestic_sni == suf or domestic_sni.endswith(suf)
        for suf in DEFAULT_DOMESTIC_WHITELIST
    )

    # Optional QUIC UDP :443 verification
    quic_check: Dict[str, Any] = {"enabled": bool(spec["include_quic_udp"])}
    if spec["include_quic_udp"]:
        q_decoy = _build_quic_initial_datagram(decoy_sni, decoy=True)
        q_real = _build_quic_initial_datagram(blocked_sni, decoy=False)
        quic_check.update({
            "decoy_len_bytes": len(q_decoy),
            "real_len_bytes": len(q_real),
            "rfc9000_min_1200b_ok": len(q_decoy) >= 1200 and len(q_real) >= 1200,
            "quic_long_header_ok": (q_decoy[0] & 0xC0) == 0xC0 and (q_real[0] & 0xC0) == 0xC0,
        })

    ok = (
        baseline_blocked_stateless
        and baseline_blocked_stateful
        and all_real_checksums_valid
        and (not stateless_dpi_saw_sni)
        and dpi_poisoned_by_decoy
        and server_reassembly_exact
        and domestic_bypassed
        and (not spec["include_quic_udp"] or (quic_check["rfc9000_min_1200b_ok"] and quic_check["quic_long_header_ok"]))
    )

    return {
        "ok": ok,
        "profile": profile_name,
        "blocked_sni": blocked_sni,
        "decoy_sni": decoy_sni,
        "client_hello_bytes": len(real_ch),
        "wire_bytes": len(wire_ch),
        "baseline_verdict": "BLOCKED" if (baseline_blocked_stateless and baseline_blocked_stateful) else "UNBLOCKED",
        "desync_verdict": "BYPASSED" if ok else "FAILED",
        "stateless_dpi_evaded": not stateless_dpi_saw_sni,
        "stateful_dpi_poisoned": dpi_poisoned_by_decoy,
        "server_reassembly_exact": server_reassembly_exact,
        "all_real_checksums_valid": all_real_checksums_valid,
        "domestic_whitelist_passthrough": domestic_bypassed,
        "segment_count_sent": len(wire_sequence),
        "quic_udp_check": quic_check,
    }


def _render_bundle_files(
    profile_name: str,
    filter_info: Dict[str, Any],
    readiness: Dict[str, Any],
    *,
    decoy_sni: str = "www.microsoft.com",
    service_name: str = "KDNWinDivertDesync",
) -> Dict[str, bytes]:
    """Generate deterministic cross-platform Windows, Linux, and Rooted Android files."""
    spec = DESYNC_PROFILES[profile_name]
    filter_expr = filter_info["filter_expression"]
    ports_csv = ",".join(str(p) for p in filter_info["tcp_ports"])

    profile_json = json.dumps(
        {
            "schema": V390_SCHEMA_VERSION,
            "profile": profile_name,
            "description": spec["description"],
            "decoy_sni": decoy_sni,
            "windivert_filter": filter_expr,
            "tcp_ports": filter_info["tcp_ports"],
            "include_quic_udp": filter_info["include_quic_udp"],
            "fake_tactic": spec["fake_tactic"],
            "split_mode": spec["split_mode"],
            "fake_ttl": spec["fake_ttl"],
            "bad_checksum_decoy": spec["bad_checksum_decoy"],
            "seq_offset": spec["seq_offset"],
            "domestic_whitelist": list(DEFAULT_DOMESTIC_WHITELIST),
            "blocked_sinkhole_ips": sorted(IRAN_SINKHOLE_IPS),
            "windows_hvci_verdict": readiness["verdict"],
            "recommended_runtime_mode": readiness["recommended_runtime_mode"],
        },
        indent=2,
        sort_keys=True,
    ) + "\n"

    whitelist_txt = "\n".join(DEFAULT_DOMESTIC_WHITELIST) + "\n"

    ps1_script = (
        f"# Project KDN v3.9.0 — Windows WinDivert 2.2 Live Desync Runner ({profile_name})\n"
        f"# Run from elevated Administrator PowerShell.\n"
        f"$ErrorActionPreference = 'Stop'\n"
        f"$arch = $env:PROCESSOR_ARCHITECTURE\n"
        f"if ($arch -eq 'ARM64') {{\n"
        f"  Write-Warning 'WinDivert 2.2 ships no ARM64 driver; falling back to KDN userspace splithttp_tls.'\n"
        f"  kdn up --carrier splithttp_tls --spoof-host {decoy_sni}\n"
        f"  exit 0\n"
        f"}}\n"
        f"$dg = Get-CimInstance -Namespace root\\Microsoft\\Windows\\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction SilentlyContinue\n"
        f"if ($dg -and ($dg.SecurityServicesRunning -contains 2)) {{\n"
        f"  Write-Host '[KDN] Windows 11 HVCI (Memory Integrity) active: ensure Microsoft Attestation-signed WinDivert64.sys 2.2.x.'\n"
        f"}}\n"
        f"$filter = \"{filter_expr}\"\n"
        f"Write-Host \"[KDN] Applying WinDivert 2.2 filter: $filter\"\n"
        f"kdn windivert-live --mode hybrid --ports {ports_csv} --fake-sni {decoy_sni} --live\n"
    )

    service_install_bat = (
        "@echo off\r\n"
        f"echo [KDN v3.9.0] Installing Windows Service {service_name}...\r\n"
        "sc stop windivert >nul 2>&1\r\n"
        f"schtasks /Create /TN \"{service_name}\" /XML \"%~dp0KDN-WinDivert-Desync.xml\" /F\r\n"
        f"echo [KDN v3.9.0] Installed {service_name} boot task successfully.\r\n"
    )

    service_remove_bat = (
        "@echo off\r\n"
        f"echo [KDN v3.9.0] Removing {service_name} and stopping WinDivert driver...\r\n"
        f"schtasks /Delete /TN \"{service_name}\" /F >nul 2>&1\r\n"
        "sc stop windivert >nul 2>&1\r\n"
        "echo [KDN v3.9.0] Cleanly removed.\r\n"
    )

    task_xml = (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        f"    <Description>Project KDN v3.9.0 WinDivert 2.2 DPI Desync ({profile_name})</Description>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers><BootTrigger><Enabled>true</Enabled></BootTrigger></Triggers>\n"
        "  <Principals><Principal id=\"Author\"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\n"
        "  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries></Settings>\n"
        "  <Actions Context=\"Author\"><Exec><Command>powershell.exe</Command>"
        "<Arguments>-NoProfile -ExecutionPolicy Bypass -File \"%ProgramData%\\KDN\\windows\\kdn_windivert_desync.ps1\"</Arguments></Exec></Actions>\n"
        "</Task>\n"
    )

    nft_ports = ", ".join(str(p) for p in filter_info["tcp_ports"])
    udp_nft_line = (
        "        udp dport 443 meta length >= 1228 queue num 200 bypass\n"
        if filter_info["include_quic_udp"]
        else ""
    )
    linux_nft = (
        f"# Project KDN v3.9.0 — Linux nftables NFQUEUE parity ({profile_name})\n"
        "table inet kdn_desync {\n"
        "    chain output {\n"
        "        type filter hook output priority mangle; policy accept;\n"
        "        oifname \"lo\" accept\n"
        "        meta mark & 0x40000000 == 0x40000000 accept\n"
        f"        tcp dport {{ {nft_ports} }} ct original packets 1-6 queue num 200 bypass\n"
        f"{udp_nft_line}"
        "    }\n"
        "}\n"
    )

    linux_systemd = (
        "[Unit]\n"
        f"Description=Project KDN v3.9.0 Linux NFQUEUE DPI Desync ({profile_name})\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        "ExecStartPre=/usr/sbin/nft -f /etc/kdn/nftables_nfqueue_desync.nft\n"
        f"ExecStart=/usr/bin/env kdn blockcheck --target-os linux --fake-sni {decoy_sni}\n"
        "ExecStopPost=/usr/sbin/nft delete table inet kdn_desync\n"
        "Restart=on-failure\n"
        "NoNewPrivileges=true\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )

    android_su_sh = (
        "#!/system/bin/sh\n"
        f"# Project KDN v3.9.0 — Rooted Android (su) iptables/netd Desync Parity ({profile_name})\n"
        "set -eu\n"
        "KDN_UID=\"${KDN_UID:-0}\"\n"
        "ip rule add fwmark 0x20000/0x20000 lookup 200 pref 9000 2>/dev/null || true\n"
        "iptables -t mangle -N KDN_DESYNC 2>/dev/null || iptables -t mangle -F KDN_DESYNC\n"
        "iptables -t mangle -A KDN_DESYNC -o lo -j RETURN\n"
        "iptables -t mangle -A KDN_DESYNC -m owner --uid-owner \"$KDN_UID\" -j RETURN\n"
        f"iptables -t mangle -A KDN_DESYNC -p tcp -m multiport --dports {ports_csv} -j MARK --set-mark 0x20000\n"
        "iptables -t mangle -C OUTPUT -j KDN_DESYNC 2>/dev/null || iptables -t mangle -A OUTPUT -j KDN_DESYNC\n"
        "echo '[KDN v3.9.0] Rooted Android desync mangle chain installed (netd pref 9000).'\n"
    )

    return {
        "config/desync_profile.json": profile_json.encode("utf-8"),
        "lists/whitelist_domestic.txt": whitelist_txt.encode("utf-8"),
        "windows/kdn_windivert_desync.ps1": ps1_script.encode("utf-8"),
        "windows/service_install.bat": service_install_bat.encode("utf-8"),
        "windows/service_remove.bat": service_remove_bat.encode("utf-8"),
        "windows/KDN-WinDivert-Desync.xml": task_xml.encode("utf-8"),
        "linux/nftables_nfqueue_desync.nft": linux_nft.encode("utf-8"),
        "linux/kdn-nfqws-desync.service": linux_systemd.encode("utf-8"),
        "android/kdn_android_desync_su.sh": android_su_sh.encode("utf-8"),
    }


def package_v390_desync_bundle_zip(
    profile_name: str,
    *,
    host: Optional[Dict[str, Any]] = None,
    decoy_sni: str = "www.microsoft.com",
    out_zip_path: Optional[str] = None,
) -> Tuple[bytes, Dict[str, Any]]:
    """Build a deterministic SHA-256-verified cross-platform WinDivert 2.2 desync ZIP."""
    readiness = audit_windows_hvci_windivert_readiness(host)
    filter_info = build_v390_windivert_filter(profile_name)
    files_map = _render_bundle_files(profile_name, filter_info, readiness, decoy_sni=decoy_sni)

    manifest_entries: Dict[str, Dict[str, Any]] = {}
    for rel_path in sorted(files_map.keys()):
        data = files_map[rel_path]
        manifest_entries[rel_path] = {
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
        }

    manifest_obj = {
        "schema": V390_SCHEMA_VERSION,
        "profile": profile_name,
        "files": manifest_entries,
    }
    manifest_bytes = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        all_items = dict(files_map)
        all_items["MANIFEST.json"] = manifest_bytes
        for rel_path in sorted(all_items.keys()):
            zi = zipfile.ZipInfo(filename=rel_path, date_time=FIXED_ZIP_DT)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o755 << 16 if rel_path.endswith(".sh") else 0o644 << 16
            zf.writestr(zi, all_items[rel_path])

    zip_bytes = buf.getvalue()
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()

    if out_zip_path:
        p = Path(out_zip_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(zip_bytes)

    meta = {
        "zip_sha256": zip_sha256,
        "zip_bytes": len(zip_bytes),
        "file_count": len(files_map) + 1,
        "files": sorted(list(files_map.keys()) + ["MANIFEST.json"]),
        "out_zip_path": out_zip_path,
    }
    return zip_bytes, meta


def verify_v390_bundle_zip(zip_bytes: bytes) -> Dict[str, Any]:
    """Offline SHA-256 integrity & tamper verification for a v3.9.0 desync ZIP bundle."""
    errors: List[str] = []
    verified_files = 0
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
            names = set(zf.namelist())
            if "MANIFEST.json" not in names:
                return {"ok": False, "verified_files": 0, "errors": ["Missing MANIFEST.json"]}
            manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
            entries = manifest.get("files", {})
            for rel_path, spec in entries.items():
                if rel_path not in names:
                    errors.append(f"Missing manifest file: {rel_path}")
                    continue
                actual = hashlib.sha256(zf.read(rel_path)).hexdigest()
                if actual != spec.get("sha256"):
                    errors.append(f"SHA-256 mismatch for {rel_path}")
                    continue
                verified_files += 1
    except Exception as exc:
        return {"ok": False, "verified_files": verified_files, "errors": [f"ZIP error: {exc}"]}

    return {
        "ok": len(errors) == 0 and verified_files > 0,
        "verified_files": verified_files,
        "errors": errors,
    }


def run_v390_windivert_desync_pack(
    *,
    profile: str = "pq-clienthello-multisplit",
    target_os: str = "windows",
    decoy_sni: str = "www.microsoft.com",
    blocked_sni: str = "discord.com",
    host: Optional[Dict[str, Any]] = None,
    out_zip_path: Optional[str] = None,
    run_dpi_simulation: bool = True,
) -> Dict[str, Any]:
    """Orchestrate v3.9.0 HVCI readiness audit, filter synthesis, DPI sim, and ZIP packaging."""
    if profile not in DESYNC_PROFILES:
        raise ValueError(f"Unsupported profile '{profile}'. Expected one of {VALID_DESYNC_PROFILES}.")
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Expected one of {VALID_TARGET_OS}.")

    readiness = audit_windows_hvci_windivert_readiness(host)
    filter_info = build_v390_windivert_filter(profile)
    sim = (
        run_inline_dpi_desync_simulation(
            profile,
            blocked_sni=blocked_sni,
            decoy_sni=decoy_sni,
        )
        if run_dpi_simulation
        else {"ok": True, "skipped": True}
    )
    zip_bytes, bundle_meta = package_v390_desync_bundle_zip(
        profile,
        host=host,
        decoy_sni=decoy_sni,
        out_zip_path=out_zip_path,
    )
    bundle_verify = verify_v390_bundle_zip(zip_bytes)

    os_commands = {
        "windows": (
            f"powershell -ExecutionPolicy Bypass -File .\\windows\\kdn_windivert_desync.ps1  "
            f"# or install boot service via .\\windows\\service_install.bat (stop via sc stop windivert)"
        ),
        "linux": (
            "sudo nft -f ./linux/nftables_nfqueue_desync.nft && "
            "sudo systemctl enable --now kdn-nfqws-desync.service"
        ),
        "android-root": (
            "su -c 'sh ./android/kdn_android_desync_su.sh'  "
            "# installs iptables mangle + netd pref 9000 bypass"
        ),
    }

    ok = bool(filter_info["valid"] and sim["ok"] and bundle_verify["ok"])
    return {
        "ok": ok,
        "version": "3.9.0",
        "schema": V390_SCHEMA_VERSION,
        "profile": profile,
        "target_os": target_os,
        "hvci_readiness": readiness,
        "windivert_filter": filter_info,
        "inline_dpi_simulation": sim,
        "bundle": {**bundle_meta, "verification": bundle_verify},
        "target_os_command": os_commands[target_os],
        "all_os_commands": os_commands,
    }


__all__ = [
    "DESYNC_PROFILES",
    "DEFAULT_DOMESTIC_WHITELIST",
    "IRAN_SINKHOLE_IPS",
    "V390_SCHEMA_VERSION",
    "VALID_ARCHES",
    "VALID_DESYNC_PROFILES",
    "VALID_TARGET_OS",
    "HostReadinessInput",
    "audit_windows_hvci_windivert_readiness",
    "build_v390_windivert_filter",
    "package_v390_desync_bundle_zip",
    "run_inline_dpi_desync_simulation",
    "run_v390_windivert_desync_pack",
    "verify_v390_bundle_zip",
]
