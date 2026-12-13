"""
Clean-Room Wrong-SEQ SNI Spoofing & MTU/MSS ClientHello Chunking (`kdn.evasion.sni_spoof`)
==========================================================================================

Pure-Python L3/L4 DPI evasion primitives:
- Realistic uTLS-style TLS 1.3 (Firefox / Chrome with GREASE) and minimal TLS 1.2 (legacy)
  ClientHello builders with SNI (`0x0000`), `supported_versions` (`0x002b`), `key_share`
  (`0x0033`), and ALPN (`0x0010`) extensions.
- Wrong-sequence-number decoy injection (valid IPv4/TCP checksums, original TTL, shifted
  uint32 TCP sequence number) so mid-path stateless DPI classifies the decoy SNI while the
  destination TCP stack discards it as out-of-window.
- Low-TTL bad-checksum decoy injection and combined hybrid mode.
- Mid-SNI fragmentation and MTU/MSS-bounded TCP payload chunking with RFC 1071 checksum
  recalculation and 32-bit modular TCP sequence/ACK wraparound arithmetic.
"""

from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass
from typing import List, Optional, Tuple

from kdn.evasion import locate_tls_sni
from kdn.platforms.windows_windivert import (
    build_ipv4_tcp_packet,
    ipv4_checksum,
    tcp_checksum,
)

# Valid TLS 1.3/1.2 ClientHello profile names
VALID_PROFILES = ("firefox", "chrome", "legacy")
# Valid SNI spoof injection modes
VALID_MODES = ("wrong-seq", "low-ttl", "hybrid")

# RFC 8701 GREASE code points used by Chromium / Chrome uTLS fingerprints
_GREASE_CIPHER = 0x0A0A
_GREASE_EXT_LEAD = 0x2A2A
_GREASE_EXT_TRAIL = 0x3A3A
_GREASE_GROUP = 0x4A4A
_GREASE_VERSION = 0x5A5A


@dataclass
class SNISpoofConfig:
    """Configuration for wrong-SEQ / low-TTL SNI spoofing and MSS ClientHello chunking."""

    fake_sni: str = "cdn.aparat.com"
    seq_offset: int = 65536
    fake_delay_ms: int = 15
    mtu: int = 1400
    mss: int = 1360
    profile: str = "firefox"
    enable_fragment: bool = False
    fragment_split_offset: int = 2
    mode: str = "wrong-seq"
    fake_ttl: int = 3


def _pack_extension(ext_type: int, body: bytes) -> bytes:
    """Packs a single TLS extension (uint16 type + uint16 length + body)."""
    return struct.pack("!HH", ext_type & 0xFFFF, len(body)) + body


def _build_sni_extension(sni: str) -> bytes:
    """Builds TLS Extension 0x0000 (server_name)."""
    sni_bytes = sni.encode("ascii")
    entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    server_name_list = struct.pack("!H", len(entry)) + entry
    return _pack_extension(0x0000, server_name_list)


def _build_alpn_extension(protocols: Tuple[bytes, ...] = (b"h2", b"http/1.1")) -> bytes:
    """Builds TLS Extension 0x0010 (application_layer_protocol_negotiation)."""
    proto_list = b"".join(bytes([len(p)]) + p for p in protocols)
    body = struct.pack("!H", len(proto_list)) + proto_list
    return _pack_extension(0x0010, body)


def _build_supported_groups_extension(groups: Tuple[int, ...]) -> bytes:
    """Builds TLS Extension 0x000a (supported_groups)."""
    packed = b"".join(struct.pack("!H", g & 0xFFFF) for g in groups)
    body = struct.pack("!H", len(packed)) + packed
    return _pack_extension(0x000A, body)


def _build_signature_algorithms_extension(algos: Tuple[int, ...]) -> bytes:
    """Builds TLS Extension 0x000d (signature_algorithms)."""
    packed = b"".join(struct.pack("!H", a & 0xFFFF) for a in algos)
    body = struct.pack("!H", len(packed)) + packed
    return _pack_extension(0x000D, body)


def _build_supported_versions_extension(versions: Tuple[int, ...]) -> bytes:
    """Builds TLS Extension 0x002b (supported_versions) for ClientHello."""
    packed = b"".join(struct.pack("!H", v & 0xFFFF) for v in versions)
    body = bytes([len(packed)]) + packed
    return _pack_extension(0x002B, body)


def _build_key_share_extension(include_grease: bool = False) -> bytes:
    """Builds TLS Extension 0x0033 (key_share) with an X25519 (0x001d) public key."""
    entries = bytearray()
    if include_grease:
        # GREASE key share entry: 1-byte dummy key_exchange payload
        entries.extend(struct.pack("!HH", _GREASE_GROUP, 1) + b"\x00")
    x25519_pub = os.urandom(32)
    entries.extend(struct.pack("!HH", 0x001D, len(x25519_pub)) + x25519_pub)
    body = struct.pack("!H", len(entries)) + bytes(entries)
    return _pack_extension(0x0033, body)


def build_utls_style_client_hello(sni: str, profile: str = "firefox") -> bytes:
    """
    Constructs a syntactically valid TLS 1.3 ClientHello (for `"firefox"` or `"chrome"`)
    or minimal TLS 1.2 ClientHello (for `"legacy"`) with realistic extension structure.

    The returned TLS record is parseable by `kdn.evasion.locate_tls_sni(raw)` yielding
    `is_tls_client_hello == True` and `sni_hostname == sni`.
    """
    if not sni:
        raise ValueError("SNI hostname must be non-empty")
    if profile not in VALID_PROFILES:
        raise ValueError(f"Unsupported profile {profile!r}; expected one of {VALID_PROFILES}")

    client_version = b"\x03\x03"  # TLS 1.2 legacy_version (RFC 8446 §4.1.2)
    client_random = os.urandom(32)
    compression = b"\x01\x00"  # 1 compression method: null

    sig_algos = (
        0x0403,  # ecdsa_secp256r1_sha256
        0x0804,  # rsa_pss_rsae_sha256
        0x0401,  # rsa_pkcs1_sha256
        0x0503,  # ecdsa_secp384r1_sha384
        0x0805,  # rsa_pss_rsae_sha384
        0x0501,  # rsa_pkcs1_sha384
    )

    if profile == "firefox":
        session_id = bytes([32]) + os.urandom(32)
        ciphers = (
            0x1301,  # TLS_AES_128_GCM_SHA256
            0x1303,  # TLS_CHACHA20_POLY1305_SHA256
            0x1302,  # TLS_AES_256_GCM_SHA384
            0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xCCA9,  # TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xCCA8,  # TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
        exts = [
            _build_sni_extension(sni),
            _pack_extension(0x0017, b""),  # extended_master_secret
            _pack_extension(0xFF01, b"\x00"),  # renegotiation_info
            _build_supported_groups_extension((0x001D, 0x0017, 0x0018, 0x0019)),
            _pack_extension(0x000B, b"\x01\x00"),  # ec_point_formats: uncompressed
            _build_alpn_extension((b"h2", b"http/1.1")),
            _build_signature_algorithms_extension(sig_algos),
            _build_key_share_extension(include_grease=False),
            _pack_extension(0x002D, b"\x01\x01"),  # psk_key_exchange_modes: psk_dhe_ke
            _build_supported_versions_extension((0x0304, 0x0303)),
        ]
    elif profile == "chrome":
        session_id = bytes([32]) + os.urandom(32)
        ciphers = (
            _GREASE_CIPHER,
            0x1301,  # TLS_AES_128_GCM_SHA256
            0x1302,  # TLS_AES_256_GCM_SHA384
            0x1303,  # TLS_CHACHA20_POLY1305_SHA256
            0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xCCA9,  # TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xCCA8,  # TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        )
        exts = [
            _pack_extension(_GREASE_EXT_LEAD, b""),
            _build_sni_extension(sni),
            _pack_extension(0x0017, b""),  # extended_master_secret
            _pack_extension(0xFF01, b"\x00"),  # renegotiation_info
            _build_supported_groups_extension((_GREASE_GROUP, 0x001D, 0x0017, 0x0018)),
            _pack_extension(0x000B, b"\x01\x00"),  # ec_point_formats
            _build_alpn_extension((b"h2", b"http/1.1")),
            _build_signature_algorithms_extension(sig_algos),
            _build_supported_versions_extension((_GREASE_VERSION, 0x0304, 0x0303)),
            _pack_extension(0x002D, b"\x01\x01"),  # psk_key_exchange_modes
            _pack_extension(0x001B, b"\x02\x00\x02"),  # compress_certificate: brotli (RFC 8879)
            _build_key_share_extension(include_grease=True),
            _pack_extension(_GREASE_EXT_TRAIL, b"\x00"),
        ]
    else:  # "legacy" minimal TLS 1.2
        session_id = b"\x00"
        ciphers = (
            0xC02F,  # TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xC02B,  # TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0x009C,  # TLS_RSA_WITH_AES_128_GCM_SHA256
        )
        exts = [
            _build_sni_extension(sni),
            _build_alpn_extension((b"http/1.1",)),
            _build_supported_groups_extension((0x001D, 0x0017)),
            _build_signature_algorithms_extension((0x0403, 0x0401)),
        ]

    cipher_bytes = b"".join(struct.pack("!H", c & 0xFFFF) for c in ciphers)
    cipher_suites = struct.pack("!H", len(cipher_bytes)) + cipher_bytes

    ext_blob = b"".join(exts)
    extensions = struct.pack("!H", len(ext_blob)) + ext_blob

    body = client_version + client_random + session_id + cipher_suites + compression + extensions
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def chunk_tcp_payload_by_mss(payload: bytes, mss: int = 1360) -> List[bytes]:
    """Splits `payload` into sequential chunks each of at most `mss` bytes."""
    if mss < 1:
        raise ValueError(f"MSS must be >= 1, got {mss}")
    if not payload:
        return []
    return [payload[i : i + mss] for i in range(0, len(payload), mss)]


def compute_ack_wraparound_delta(ack_a: int, ack_b: int) -> int:
    """
    Computes the signed 32-bit modular TCP sequence/ACK delta (`ack_b - ack_a`)
    wrapped into the signed int32 range `[-2^31, 2^31 - 1]`.
    """
    diff = (ack_b - ack_a) & 0xFFFFFFFF
    if diff >= 0x80000000:
        diff -= 0x100000000
    return diff


def _verify_packet_checksums(pkt: bytes) -> bool:
    """Verifies IPv4 header checksum and TCP segment checksum using windows_windivert helpers."""
    ihl = (pkt[0] & 0x0F) * 4
    total_len = struct.unpack("!H", pkt[2:4])[0]
    ip_hdr = pkt[:ihl]
    ip_cksum = struct.unpack("!H", ip_hdr[10:12])[0]
    if ipv4_checksum(ip_hdr) != ip_cksum:
        return False
    src_ip = pkt[12:16]
    dst_ip = pkt[16:20]
    tcp_seg = pkt[ihl:total_len]
    tcp_cksum = struct.unpack("!H", tcp_seg[16:18])[0]
    return tcp_checksum(src_ip, dst_ip, tcp_seg) == tcp_cksum


def inject_wrong_seq_client_hello(
    raw_pkt: bytes,
    cfg: Optional[SNISpoofConfig] = None,
) -> List[Tuple[int, bytes]]:
    """
    Parses a raw IPv4+TCP packet and emits a timed sequence of `(delay_ms, raw_packet)` tuples:

    - For `cfg.mode in ("wrong-seq", "hybrid")`:
      Emits a fake uTLS-style TLS ClientHello carrying `cfg.fake_sni` at
      `seq = (orig_seq - cfg.seq_offset) & 0xFFFFFFFF` with VALID IPv4 and TCP checksums
      and `ttl = orig_ttl` at delay `0`.
    - For `cfg.mode in ("low-ttl", "hybrid")`:
      Emits a low-TTL (`cfg.fake_ttl`) bad-TCP-checksum decoy packet carrying `cfg.fake_sni`
      at `seq = orig_seq` at delay `0`.
    - Real payload packets at delay `cfg.fake_delay_ms`:
      If `cfg.enable_fragment` is True, splits mid-SNI (when a TLS ClientHello SNI is detected
      via `locate_tls_sni`, otherwise at `cfg.fragment_split_offset`) first, then chunks any
      oversized segment by `cfg.mss`, updating TCP `seq` (mod 2^32) and recalculating IPv4
      and TCP checksums cleanly.
    """
    if cfg is None:
        cfg = SNISpoofConfig()

    if cfg.mode not in VALID_MODES:
        raise ValueError(f"Unsupported mode {cfg.mode!r}; expected one of {VALID_MODES}")
    if cfg.mss < 1:
        raise ValueError(f"MSS must be >= 1, got {cfg.mss}")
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

    src_port, dst_port, orig_seq, ack, data_off_res, tcp_flags, window, _tcp_cksum, _urg = (
        struct.unpack("!HHIIBBHHH", raw_pkt[ihl : ihl + 20])
    )
    tcp_hdr_len = (data_off_res >> 4) * 4
    if tcp_hdr_len < 20 or len(raw_pkt) < ihl + tcp_hdr_len:
        raise ValueError("Invalid TCP header length")

    pkt_end = min(len(raw_pkt), total_len) if total_len > 0 else len(raw_pkt)
    payload = raw_pkt[ihl + tcp_hdr_len : pkt_end]
    if not payload:
        return [(0, raw_pkt)]

    output: List[Tuple[int, bytes]] = []
    fake_payload = build_utls_style_client_hello(cfg.fake_sni, profile=cfg.profile)
    decoy_ip_id = (ip_id - 2) & 0xFFFF

    if cfg.mode in ("wrong-seq", "hybrid"):
        fake_seq = (orig_seq - cfg.seq_offset) & 0xFFFFFFFF
        wrong_seq_pkt = build_ipv4_tcp_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            seq=fake_seq,
            ack=ack,
            flags=tcp_flags,
            payload=fake_payload,
            ttl=orig_ttl,
            window=window,
            ip_id=decoy_ip_id,
            df=df,
            corrupt_tcp_checksum=False,
        )
        output.append((0, wrong_seq_pkt))
        decoy_ip_id = (decoy_ip_id + 1) & 0xFFFF

    if cfg.mode in ("low-ttl", "hybrid"):
        low_ttl_pkt = build_ipv4_tcp_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            seq=orig_seq,
            ack=ack,
            flags=tcp_flags,
            payload=fake_payload,
            ttl=cfg.fake_ttl,
            window=window,
            ip_id=decoy_ip_id,
            df=df,
            corrupt_tcp_checksum=True,
        )
        output.append((0, low_ttl_pkt))

    # Prepare real payload segments: optional mid-SNI / offset split, then MSS chunking
    if cfg.enable_fragment and len(payload) >= 2:
        sni_info = locate_tls_sni(payload)
        if (
            sni_info.is_tls_client_hello
            and sni_info.sni_start_offset > 0
            and sni_info.sni_end_offset > sni_info.sni_start_offset
        ):
            cut = (sni_info.sni_start_offset + sni_info.sni_end_offset) // 2
        else:
            cut = cfg.fragment_split_offset
        cut = max(1, min(cut, len(payload) - 1))
        initial_segments = [payload[:cut], payload[cut:]]
    else:
        initial_segments = [payload]

    final_segments: List[bytes] = []
    for seg in initial_segments:
        final_segments.extend(chunk_tcp_payload_by_mss(seg, mss=cfg.mss))

    cur_seq = orig_seq
    for idx, seg_payload in enumerate(final_segments):
        real_pkt = build_ipv4_tcp_packet(
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            seq=cur_seq,
            ack=ack,
            flags=tcp_flags,
            payload=seg_payload,
            ttl=orig_ttl,
            window=window,
            ip_id=(ip_id + idx) & 0xFFFF,
            df=df,
            corrupt_tcp_checksum=False,
        )
        output.append((cfg.fake_delay_ms, real_pkt))
        cur_seq = (cur_seq + len(seg_payload)) & 0xFFFFFFFF

    return output


__all__ = [
    "SNISpoofConfig",
    "build_utls_style_client_hello",
    "chunk_tcp_payload_by_mss",
    "compute_ack_wraparound_delta",
    "inject_wrong_seq_client_hello",
]
