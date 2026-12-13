"""
KDN-AmneziaWG 2.0 / 3.1 — Next-Gen Obfuscated UDP Carrier, CPS Signature Engine & Config Synthesizer
====================================================================================================

Implements 2026 AmneziaWG 2.0 & 3.1 (AWG 2.0 / 3.1) DPI-evasion primitives on top of Project KDN's
Noise_NK+PSK / ChaCha20-Poly1305 / PacketARQ / KDNMux UDP stack, plus authentic WireGuard/AmneziaWG
`awg0.conf` server/client config synthesis for Windows, Linux, and Rooted Android (`su`):

1. **Full S1–S4 Packet Padding & Invariant Enforcement**:
   - `S1` (Init, 15–150B), `S2` (Response, 15–150B, `S1 + 56 != S2`),
     `S3` (Cookie, 8–55B, `S3 != S2 + 28`), and `S4` (every Data packet, 4–27B, `S4 != 16`
     so data lengths never stay locked to `16k` multiples like vanilla WireGuard).
2. **Dynamic Non-Overlapping H1–H4 uint32 Header Ranges (AWG 2.0)**:
   - Draws a fresh random 32-bit header from `[low, high]` for every Init/Response/Cookie/Data packet
     so DPI cannot anchor on static 4-byte message-type constants.
3. **CPS (Custom Protocol Signature) `I1–I5` Tag Compiler**:
   - Compiles `<b 0xHEX>`, `<r N>`, `<rc N>`, `<rd N>`, and `<t>` concealment packets sent before
     the handshake to mimic QUIC Initial, DNS Reply, SIP INVITE, STUN Binding, or DTLS ClientHello.
4. **AmneziaWG 3.1 Header Protection (`HeaderProtectionKey` + `ContentPaddingAddition`)**:
   - Encrypts the 4-byte message-type header using BLAKE2s/XOR keystream derived from the shared
     32-byte `HeaderProtectionKey` and per-packet `S_x` random prefix, hiding message types on the wire.
5. **Silent Active-Probe Drop & Cross-Platform Deployment**:
   - Unauthenticated probes, out-of-range headers, and wrong `HeaderProtectionKey` datagrams receive
     zero response (dark port). Generates ready-to-run `server_awg0.conf`, `client_awg0.conf`, and
     Windows (`amneziawg.exe`), Linux (`awg-quick`), and Rooted Android (`su`/Magisk) commands.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import os
import random
import re
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream, PacketARQSession

AWG_V2_SCHEMA_VERSION = "kdn.amneziawg_v2.v1"
VALID_AWG_VERSIONS = ("awg-2.0", "awg-3.1")
MIN_H_VALUE = 5
MAX_H_VALUE = 2147483647  # 2^31 - 1

# Built-in 2026 CPS (Custom Protocol Signature) I1-I5 concealment templates
CPS_PRESETS: Dict[str, Dict[str, Any]] = {
    "quic_initial": {
        "description": "QUIC v1/v2 Initial-shaped UDP decoy with randomized DCID/SCID and token padding",
        "recommended_ports": [443, 8443, 2053],
        "templates": [
            "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x0040><r 64>",
            "<b 0x6b3343cf08><r 8><b 0x08><r 8><t><r 48>",
        ],
    },
    "dns_reply": {
        "description": "DNS response-shaped 70-128B UDP packet mimicking recursive resolver traffic",
        "recommended_ports": [53, 5353, 443],
        "templates": [
            "<r 2><b 0x81800001000100000000><b 0x03><rc 3><b 0x06><rc 6><b 0x0269720000010001c00c000100010000003c0004><r 4><r 24>",
        ],
    },
    "sip_invite": {
        "description": "SIP/2.0 UDP VoIP signaling decoy used on domestic-to-foreign VPS bridges",
        "recommended_ports": [5060, 443, 80],
        "templates": [
            "<b 0x494e56495445207369703a><rc 6><b 0x40><rc 5><b 0x2e6972205349502f322e300d0a43616c6c2d49443a20><rd 8><b 0x0d0a0d0a><r 16>",
        ],
    },
    "stun_binding": {
        "description": "RFC 5389 STUN Binding Request with magic cookie 0x2112A442 (WebRTC/VoIP mimicry)",
        "recommended_ports": [3478, 19302, 443],
        "templates": [
            "<b 0x000100142112a442><r 12><b 0x80280004><t><r 16>",
        ],
    },
    "dtls_hello": {
        "description": "DTLS 1.2 ClientHello prefix (0x16fefd) mimicking encrypted media setup",
        "recommended_ports": [443, 4433, 8443],
        "templates": [
            "<b 0x16fefd00000000000000010040010000340000000000000034fefd><t><r 28><b 0x00000002c02f0100>",
        ],
    },
}

VALID_CPS_PRESETS = tuple(CPS_PRESETS.keys())

_CPS_TAG_RE = re.compile(r"<(b|r|rc|rd|t)(?:\s+([^>]+))?>")


@dataclass(frozen=True)
class HeaderRange:
    """Inclusive uint32 header range for AmneziaWG 2.0 dynamic H1-H4 headers."""

    low: int
    high: int

    def __post_init__(self) -> None:
        if self.low > self.high:
            raise ValueError(f"HeaderRange low ({self.low}) > high ({self.high})")

    def contains(self, value: int) -> bool:
        return self.low <= value <= self.high

    def overlaps(self, other: "HeaderRange") -> bool:
        return self.low <= other.high and other.low <= self.high

    def sample(self, rng: Optional[random.Random] = None) -> int:
        if self.low == self.high:
            return self.low
        if rng is not None:
            return rng.randint(self.low, self.high)
        return self.low + secrets.randbelow(self.high - self.low + 1)

    def to_conf_str(self) -> str:
        if self.low == self.high:
            return str(self.low)
        return f"{self.low}-{self.high}"

    @classmethod
    def parse(cls, raw: Any) -> "HeaderRange":
        if isinstance(raw, HeaderRange):
            return raw
        if isinstance(raw, int):
            return cls(raw, raw)
        text = str(raw).strip()
        if "-" in text:
            lo_s, hi_s = text.split("-", 1)
            return cls(int(lo_s.strip()), int(hi_s.strip()))
        val = int(text)
        return cls(val, val)


@dataclass
class AmneziaWGv2Profile:
    """Complete AmneziaWG 2.0 / 3.1 obfuscation parameter set."""

    version: str = "awg-2.0"  # "awg-2.0" | "awg-3.1"
    jc: int = 5
    jmin: int = 55
    jmax: int = 200
    s1: int = 72
    s2: int = 56
    s3: int = 32
    s4: int = 17
    h1: HeaderRange = field(default_factory=lambda: HeaderRange(134567, 245678))
    h2: HeaderRange = field(default_factory=lambda: HeaderRange(3456789, 4567890))
    h3: HeaderRange = field(default_factory=lambda: HeaderRange(56789012, 67890123))
    h4: HeaderRange = field(default_factory=lambda: HeaderRange(456789012, 567890123))
    cps_preset: str = "quic_initial"
    i_packets: List[str] = field(default_factory=list)
    # AWG 3.1 extensions
    header_protection_key_b64: Optional[str] = None
    content_padding_addition: bool = False

    def __post_init__(self) -> None:
        if not self.i_packets and self.cps_preset in CPS_PRESETS:
            self.i_packets = list(CPS_PRESETS[self.cps_preset]["templates"])

    @property
    def header_protection_key_bytes(self) -> Optional[bytes]:
        if not self.header_protection_key_b64:
            return None
        return base64.b64decode(self.header_protection_key_b64)

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "version": self.version,
            "Jc": self.jc,
            "Jmin": self.jmin,
            "Jmax": self.jmax,
            "S1": self.s1,
            "S2": self.s2,
            "S3": self.s3,
            "S4": self.s4,
            "H1": self.h1.to_conf_str(),
            "H2": self.h2.to_conf_str(),
            "H3": self.h3.to_conf_str(),
            "H4": self.h4.to_conf_str(),
            "cps_preset": self.cps_preset,
        }
        for idx, tmpl in enumerate(self.i_packets[:5], start=1):
            out[f"I{idx}"] = tmpl
        if self.version == "awg-3.1":
            out["HeaderProtectionKey"] = self.header_protection_key_b64
            out["ContentPaddingAddition"] = self.content_padding_addition
        return out


def compile_cps_template(template: str, rng: Optional[random.Random] = None) -> bytes:
    """
    Compiles an AmneziaWG 2.0 CPS (`I1`–`I5`) tag template into raw UDP decoy bytes.
    Supports:
      - `<b 0xHEX>` : literal hex bytes
      - `<r N>`     : N random bytes
      - `<rc N>`    : N random ASCII lowercase/alphanumeric characters
      - `<rd N>`    : N random ASCII decimal digits
      - `<t>`       : 4-byte big-endian Unix timestamp
    """
    if not template or not template.strip():
        return b""
    out = bytearray()
    pos = 0
    alphabet_rc = "abcdefghijklmnopqrstuvwxyz0123456789"
    alphabet_rd = "0123456789"
    for match in _CPS_TAG_RE.finditer(template):
        if match.start() > pos:
            gap = template[pos : match.start()].strip()
            if gap:
                raise ValueError(f"Unexpected literal outside CPS tags: {gap!r}")
        tag = match.group(1)
        arg = (match.group(2) or "").strip()
        if tag == "b":
            hex_str = arg.lower()
            if hex_str.startswith("0x"):
                hex_str = hex_str[2:]
            if len(hex_str) % 2 != 0:
                hex_str = "0" + hex_str
            out.extend(bytes.fromhex(hex_str))
        elif tag == "r":
            n = int(arg)
            if n < 0 or n > 1200:
                raise ValueError(f"<r N> out of bounds: {n}")
            if rng is not None:
                out.extend(bytes(rng.getrandbits(8) for _ in range(n)))
            else:
                out.extend(os.urandom(n))
        elif tag == "rc":
            n = int(arg)
            if n < 0 or n > 1200:
                raise ValueError(f"<rc N> out of bounds: {n}")
            if rng is not None:
                out.extend("".join(rng.choice(alphabet_rc) for _ in range(n)).encode("ascii"))
            else:
                out.extend("".join(secrets.choice(alphabet_rc) for _ in range(n)).encode("ascii"))
        elif tag == "rd":
            n = int(arg)
            if n < 0 or n > 1200:
                raise ValueError(f"<rd N> out of bounds: {n}")
            if rng is not None:
                out.extend("".join(rng.choice(alphabet_rd) for _ in range(n)).encode("ascii"))
            else:
                out.extend("".join(secrets.choice(alphabet_rd) for _ in range(n)).encode("ascii"))
        elif tag == "t":
            out.extend(struct.pack("!I", int(time.time()) & 0xFFFFFFFF))
        pos = match.end()

    tail = template[pos:].strip()
    if tail:
        raise ValueError(f"Unexpected trailing CPS syntax: {tail!r}")
    return bytes(out)


def validate_awg_params(profile: AmneziaWGv2Profile) -> Dict[str, Any]:
    """Validates all AmneziaWG 2.0 / 3.1 cryptographic and DPI-evasion invariants."""
    errors: List[str] = []
    warnings: List[str] = []

    if profile.version not in VALID_AWG_VERSIONS:
        errors.append(f"Unsupported AWG version: {profile.version} (expected {VALID_AWG_VERSIONS})")

    # Junk parameters
    if not (1 <= profile.jc <= 128):
        errors.append(f"Jc ({profile.jc}) must be between 1 and 128")
    if not (0 <= profile.jmin < profile.jmax < 1280):
        errors.append(f"Require 0 <= Jmin ({profile.jmin}) < Jmax ({profile.jmax}) < 1280")

    # Padding parameters & collision invariants
    if not (0 <= profile.s1 <= 1132):
        errors.append(f"S1 ({profile.s1}) out of range 0..1132")
    if not (0 <= profile.s2 <= 1188):
        errors.append(f"S2 ({profile.s2}) out of range 0..1188")
    if not (0 <= profile.s3 <= 1216):
        errors.append(f"S3 ({profile.s3}) out of range 0..1216")
    if not (0 <= profile.s4 <= 32):
        errors.append(f"S4 ({profile.s4}) out of range 0..32")

    s1_s2_ok = (profile.s1 + 56) != profile.s2
    if not s1_s2_ok:
        errors.append(f"Invariant violated: S1 + 56 ({profile.s1 + 56}) must != S2 ({profile.s2})")

    s3_s2_ok = profile.s3 != (profile.s2 + 28)
    if not s3_s2_ok:
        errors.append(f"Invariant violated: S3 ({profile.s3}) must != S2 + 28 ({profile.s2 + 28})")

    s4_non_mod16_ok = profile.s4 != 16
    if not s4_non_mod16_ok:
        errors.append("Invariant violated: S4 must != 16 (preserves WireGuard mod-16 length signature)")

    # H1-H4 range checks
    ranges = [profile.h1, profile.h2, profile.h3, profile.h4]
    h_non_overlapping = True
    for i in range(len(ranges)):
        for j in range(i + 1, len(ranges)):
            if ranges[i].overlaps(ranges[j]):
                h_non_overlapping = False
                errors.append(
                    f"H{i + 1} ({ranges[i].to_conf_str()}) overlaps with H{j + 1} ({ranges[j].to_conf_str()})"
                )

    if profile.version == "awg-2.0":
        for idx, r in enumerate(ranges, start=1):
            if r.low < MIN_H_VALUE or r.high > MAX_H_VALUE:
                errors.append(f"AWG 2.0 H{idx} ({r.to_conf_str()}) must lie in {MIN_H_VALUE}..{MAX_H_VALUE}")
            if r.low == r.high:
                warnings.append(f"H{idx} is static ({r.low}); AWG 2.0 recommends a non-trivial range")
    elif profile.version == "awg-3.1":
        for label, sval in (("S1", profile.s1), ("S2", profile.s2), ("S3", profile.s3), ("S4", profile.s4)):
            if sval < 12:
                errors.append(f"AWG 3.1 requires {label} >= 12 (got {sval})")
        if not profile.header_protection_key_b64:
            errors.append("AWG 3.1 requires a 32-byte Base64 HeaderProtectionKey")
        else:
            try:
                raw_hp = base64.b64decode(profile.header_protection_key_b64)
                if len(raw_hp) != 32:
                    errors.append(f"HeaderProtectionKey must decode to 32 bytes (got {len(raw_hp)})")
            except Exception as exc:
                errors.append(f"Invalid HeaderProtectionKey base64: {exc}")
        if (profile.h1.low, profile.h2.low, profile.h3.low, profile.h4.low) != (1, 2, 3, 4):
            warnings.append("AWG 3.1 recommends H1=1, H2=2, H3=3, H4=4 with HeaderProtectionKey enabled")

    # Validate CPS templates compile cleanly
    cps_compiled_lengths: List[int] = []
    for idx, tmpl in enumerate(profile.i_packets[:5], start=1):
        try:
            compiled = compile_cps_template(tmpl)
            cps_compiled_lengths.append(len(compiled))
        except Exception as exc:
            errors.append(f"CPS I{idx} compile error: {exc}")

    return {
        "valid": len(errors) == 0,
        "version": profile.version,
        "errors": errors,
        "warnings": warnings,
        "cps_compiled_lengths": cps_compiled_lengths,
        "invariants": {
            "s1_plus_56_ne_s2": s1_s2_ok,
            "s3_ne_s2_plus_28": s3_s2_ok,
            "s4_ne_16": s4_non_mod16_ok,
            "h1_h4_non_overlapping": h_non_overlapping,
            "header_protection_enabled": profile.version == "awg-3.1" and bool(profile.header_protection_key_b64),
        },
    }


def generate_awg_profile(
    version: str = "awg-2.0",
    cps_preset: str = "quic_initial",
    seed: Optional[str] = None,
) -> AmneziaWGv2Profile:
    """Generates a valid, invariant-checked AmneziaWG 2.0 or 3.1 obfuscation profile."""
    if version not in VALID_AWG_VERSIONS:
        raise ValueError(f"Unsupported AWG version: {version}")
    if cps_preset not in CPS_PRESETS:
        raise ValueError(f"Unsupported CPS preset: {cps_preset} (valid: {VALID_CPS_PRESETS})")

    rng = random.Random(seed) if seed is not None else random.SystemRandom()

    jc = rng.randint(3, 6)
    jmin = rng.randint(40, 89)
    jmax = jmin + rng.randint(60, 220)

    s1 = rng.randint(15, 140)
    s2 = rng.randint(15, 140)
    while s1 + 56 == s2:
        s2 = rng.randint(15, 140)

    s3_min = 12 if version == "awg-3.1" else 8
    s3 = rng.randint(s3_min, 55)
    while s3 == s2 + 28:
        s3 = rng.randint(s3_min, 55)

    s4_choices = [x for x in range(12 if version == "awg-3.1" else 4, 28) if x != 16]
    s4 = rng.choice(s4_choices)

    if version == "awg-2.0":
        # Partition [10_000, 2_000_000_000] into 4 guaranteed non-overlapping shuffled bands
        bands = [
            (10_000, 400_000_000),
            (450_000_000, 900_000_000),
            (950_000_000, 1_450_000_000),
            (1_500_000_000, 2_050_000_000),
        ]
        rng.shuffle(bands)
        h_ranges: List[HeaderRange] = []
        for b_lo, b_hi in bands:
            span = rng.randint(50_000, 5_000_000)
            start = rng.randint(b_lo, b_hi - span)
            h_ranges.append(HeaderRange(start, start + span))
        h1, h2, h3, h4 = h_ranges
        hp_key_b64 = None
        content_pad = False
    else:
        h1, h2, h3, h4 = HeaderRange(1, 1), HeaderRange(2, 2), HeaderRange(3, 3), HeaderRange(4, 4)
        if seed is not None:
            hp_raw = hashlib.blake2s(f"kdn-awg31-hp:{seed}".encode("utf-8"), digest_size=32).digest()
        else:
            hp_raw = os.urandom(32)
        hp_key_b64 = base64.b64encode(hp_raw).decode("ascii")
        content_pad = True

    return AmneziaWGv2Profile(
        version=version,
        jc=jc,
        jmin=jmin,
        jmax=jmax,
        s1=s1,
        s2=s2,
        s3=s3,
        s4=s4,
        h1=h1,
        h2=h2,
        h3=h3,
        h4=h4,
        cps_preset=cps_preset,
        i_packets=list(CPS_PRESETS[cps_preset]["templates"]),
        header_protection_key_b64=hp_key_b64,
        content_padding_addition=content_pad,
    )


def _derive_hp_mask(hp_key: bytes, prefix_pad: bytes) -> bytes:
    """Derives a 4-byte AWG 3.1 header protection mask from HeaderProtectionKey + S_x random prefix."""
    h = hashlib.blake2s(prefix_pad, key=hp_key, digest_size=4)
    return h.digest()


def _encode_wire_header(profile: AmneziaWGv2Profile, hdr_val: int, prefix_pad: bytes) -> bytes:
    raw = struct.pack("!I", hdr_val)
    if profile.version == "awg-3.1" and profile.header_protection_key_bytes:
        mask = _derive_hp_mask(profile.header_protection_key_bytes, prefix_pad)
        return bytes(a ^ b for a, b in zip(raw, mask))
    return raw


def _decode_wire_header(profile: AmneziaWGv2Profile, wire_hdr: bytes, prefix_pad: bytes) -> int:
    if profile.version == "awg-3.1" and profile.header_protection_key_bytes:
        mask = _derive_hp_mask(profile.header_protection_key_bytes, prefix_pad)
        unmasked = bytes(a ^ b for a, b in zip(wire_hdr, mask))
        return struct.unpack("!I", unmasked)[0]
    return struct.unpack("!I", wire_hdr)[0]


def generate_wg_keypair_b64(seed: Optional[str] = None) -> Dict[str, str]:
    """Generates an authentic RFC 7748 X25519 WireGuard/AmneziaWG Base64 keypair."""
    if seed is not None:
        raw_priv = hashlib.sha256(f"kdn-wg-key:{seed}".encode("utf-8")).digest()
        priv = X25519PrivateKey.from_private_bytes(raw_priv)
    else:
        priv = X25519PrivateKey.generate()
    priv_bytes = priv.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {
        "private_key": base64.b64encode(priv_bytes).decode("ascii"),
        "public_key": base64.b64encode(pub_bytes).decode("ascii"),
    }


def synthesize_awg_v2_bundle(
    profile: Optional[AmneziaWGv2Profile] = None,
    version: str = "awg-2.0",
    cps_preset: str = "quic_initial",
    server_host: str = "203.0.113.42",
    server_port: int = 443,
    client_tunnel_ip: str = "10.66.66.2/32",
    server_tunnel_ip: str = "10.66.66.1/24",
    iran_split_tunnel: bool = True,
    target_os: str = "linux",
    seed: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Synthesizes ready-to-deploy AmneziaWG 2.0 / 3.1 `server_awg0.conf`, `client_awg0.conf`,
    X25519 keypairs, and Windows / Linux / Rooted Android (`su`) launch plans.
    """
    prof = profile or generate_awg_profile(version=version, cps_preset=cps_preset, seed=seed)
    validation = validate_awg_params(prof)

    srv_keys = generate_wg_keypair_b64(f"{seed}:srv" if seed else None)
    cli_keys = generate_wg_keypair_b64(f"{seed}:cli" if seed else None)
    psk_bytes = (
        hashlib.sha256(f"kdn-wg-psk:{seed}".encode("utf-8")).digest()
        if seed is not None
        else os.urandom(32)
    )
    psk_b64 = base64.b64encode(psk_bytes).decode("ascii")

    common_awg_lines = [
        f"Jc = {prof.jc}",
        f"Jmin = {prof.jmin}",
        f"Jmax = {prof.jmax}",
        f"S1 = {prof.s1}",
        f"S2 = {prof.s2}",
        f"S3 = {prof.s3}",
        f"S4 = {prof.s4}",
        f"H1 = {prof.h1.to_conf_str()}",
        f"H2 = {prof.h2.to_conf_str()}",
        f"H3 = {prof.h3.to_conf_str()}",
        f"H4 = {prof.h4.to_conf_str()}",
    ]
    if prof.version == "awg-3.1" and prof.header_protection_key_b64:
        common_awg_lines.append(f"HeaderProtectionKey = {prof.header_protection_key_b64}")
        common_awg_lines.append(
            f"ContentPaddingAddition = {'on' if prof.content_padding_addition else 'off'}"
        )

    cps_lines = [f"I{idx} = {tmpl}" for idx, tmpl in enumerate(prof.i_packets[:5], start=1)]

    # Iran-aware split-tunnel vs full-tunnel AllowedIPs
    allowed_ips = (
        "1.0.0.0/8, 8.0.0.0/8, 10.66.66.0/24, 104.16.0.0/12, 140.82.112.0/20, 172.64.0.0/13, 185.199.108.0/22"
        if iran_split_tunnel
        else "0.0.0.0/0, ::/0"
    )

    server_conf = "\n".join(
        [
            "[Interface]",
            f"Address = {server_tunnel_ip}",
            f"ListenPort = {server_port}",
            f"PrivateKey = {srv_keys['private_key']}",
            "MTU = 1280",
            *common_awg_lines,
            "PostUp = iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE",
            "PostDown = iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE",
            "",
            "[Peer]",
            f"PublicKey = {cli_keys['public_key']}",
            f"PresharedKey = {psk_b64}",
            f"AllowedIPs = {client_tunnel_ip}",
        ]
    )

    client_conf = "\n".join(
        [
            "[Interface]",
            f"Address = {client_tunnel_ip}",
            f"PrivateKey = {cli_keys['private_key']}",
            "DNS = 1.1.1.1, 9.9.9.9",
            "MTU = 1280",
            *common_awg_lines,
            *cps_lines,
            "",
            "[Peer]",
            f"PublicKey = {srv_keys['public_key']}",
            f"PresharedKey = {psk_b64}",
            f"Endpoint = {server_host}:{server_port}",
            f"AllowedIPs = {allowed_ips}",
            "PersistentKeepalive = 25",
        ]
    )

    platform_commands = {
        "windows": [
            'amneziawg.exe /installtunnelservice "C:\\ProgramData\\KDN\\kdn_awg0.conf"',
            f'powershell -Command "New-NetFirewallRule -DisplayName KDN-AWG2 -Direction Outbound -Protocol UDP -RemotePort {server_port} -Action Allow"',
            'powershell -Command "Set-NetIPInterface -InterfaceAlias kdn_awg0 -NlMtuBytes 1280"',
        ],
        "linux": [
            "sudo install -m 600 kdn_awg0.conf /etc/amnezia/amneziawg/kdn_awg0.conf",
            "sudo awg-quick up kdn_awg0",
            "sudo awg show kdn_awg0",
        ],
        "android-root": [
            'su -c "mkdir -p /data/adb/kdn/awg && cp kdn_awg0.conf /data/adb/kdn/awg/kdn_awg0.conf"',
            'su -c "amneziawg-go kdn_awg0 && awg setconf kdn_awg0 /data/adb/kdn/awg/kdn_awg0.conf"',
            'su -c "ip addr add 10.66.66.2/32 dev kdn_awg0 && ip link set kdn_awg0 mtu 1280 up"',
            'su -c "ip rule add pref 8900 fwmark 0x2000/0x2000 lookup wlan0"',
            'su -c "iptables -t mangle -A POSTROUTING -o kdn_awg0 -j TTL --ttl-set 64"',
        ],
    }

    return {
        "schema_version": AWG_V2_SCHEMA_VERSION,
        "version": prof.version,
        "cps_preset": prof.cps_preset,
        "profile": prof.to_dict(),
        "validation": validation,
        "endpoint": f"{server_host}:{server_port}",
        "iran_split_tunnel": iran_split_tunnel,
        "keys": {
            "server_public_key": srv_keys["public_key"],
            "client_public_key": cli_keys["public_key"],
        },
        "server_awg0_conf": server_conf,
        "client_awg0_conf": client_conf,
        "target_os": target_os,
        "platform_commands": platform_commands,
        "recommended_cli": f"kdn awg2 --version {prof.version} --cps {prof.cps_preset} --mode live-test",
    }


@dataclass
class AmneziaWGv2Config:
    """Live UDP carrier configuration wrapping an AmneziaWG 2.0 / 3.1 profile."""

    host: str = "127.0.0.1"
    port: int = 0
    psk: bytes = b"kdn-awg2-default-psk"
    profile: AmneziaWGv2Profile = field(default_factory=lambda: generate_awg_profile("awg-2.0", "quic_initial"))
    mtu_payload: int = 920
    rto_sec: float = 0.25
    tick_interval_ms: int = 10


class _AWG2DatagramProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram: Callable[[bytes, Tuple[str, int]], None]) -> None:
        self._on_datagram = on_datagram
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self._on_datagram(data, addr)


class _AWG2PeerState:
    def __init__(
        self,
        session_tag: bytes,
        addr: Tuple[str, int],
        cipher: SessionCipher,
        arq: PacketARQSession,
        mux: KDNMux,
    ) -> None:
        self.session_tag = session_tag
        self.addr = addr
        self.cipher = cipher
        self.arq = arq
        self.mux = mux
        self.rx_buf = bytearray()


class AmneziaWGv2CarrierServer(CarrierServer):
    """Live async UDP server implementing AWG 2.0 dynamic H1-H4 ranges, S1-S4 padding & AWG 3.1 HP."""

    carrier_type = "amneziawg-v2"

    def __init__(
        self,
        config: AmneziaWGv2Config,
        server_keypair: KeyPair,
        on_incoming_stream: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.profile = config.profile
        self.server_keypair = server_keypair
        self.on_incoming_stream = on_incoming_stream
        self.handshake = NoiseHandshake(psk=config.psk)
        self._transport: Optional[asyncio.DatagramTransport] = None
        self._peers: Dict[bytes, _AWG2PeerState] = {}
        self._tick_task: Optional[asyncio.Task] = None
        self._running = False
        self.bound_port: int = config.port
        self.dropped_probes: int = 0
        self.decoy_packets_dropped: int = 0
        self.observed_h1_values: List[int] = []
        self.observed_h4_values: List[int] = []
        self.observed_data_lengths: List[int] = []

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _AWG2DatagramProtocol(self._handle_datagram),
            local_addr=(self.config.host, self.config.port),
        )
        self._transport = transport
        sock = transport.get_extra_info("socket")
        if sock is not None:
            self.bound_port = sock.getsockname()[1]
        self._running = True
        self._tick_task = asyncio.create_task(self._tx_loop())

    async def stop(self) -> None:
        self._running = False
        if self._tick_task:
            self._tick_task.cancel()
            try:
                await self._tick_task
            except asyncio.CancelledError:
                pass
        for peer in list(self._peers.values()):
            await peer.mux.close()
        self._peers.clear()
        if self._transport:
            self._transport.close()
            self._transport = None

    def _handle_datagram(self, data: bytes, addr: Tuple[str, int]) -> None:
        p = self.profile

        # 1. Check Encrypted Data Datagram first: [S4 random pad][H4 (4B)][session_tag (4B)][AEAD]
        if len(data) > p.s4 + 8:
            s4_pad = data[: p.s4]
            hdr4 = _decode_wire_header(p, data[p.s4 : p.s4 + 4], s4_pad)
            if p.h4.contains(hdr4):
                session_tag = data[p.s4 + 4 : p.s4 + 8]
                peer = self._peers.get(session_tag)
                if peer is not None:
                    peer.addr = addr
                    try:
                        arq_raw = peer.cipher.decrypt_frame(data[p.s4 + 8 :])
                    except CryptoError:
                        self.dropped_probes += 1
                        return
                    self.observed_h4_values.append(hdr4)
                    self.observed_data_lengths.append(len(data))
                    ordered = peer.arq.receive_packet(arq_raw)
                    if ordered:
                        peer.rx_buf.extend(ordered)
                        self._drain_mux_frames(peer)
                    self._flush_peer(peer)
                    return

        # 2. Check Handshake Initiation: [S1 random pad][H1 (4B)][Noise ClientHello]
        if len(data) > p.s1 + 4:
            s1_pad = data[: p.s1]
            hdr1 = _decode_wire_header(p, data[p.s1 : p.s1 + 4], s1_pad)
            if p.h1.contains(hdr1):
                client_hello = data[p.s1 + 4 :]
                try:
                    server_hello, cipher, _meta = self.handshake.process_client_hello(
                        self.server_keypair, client_hello
                    )
                except CryptoError:
                    self.dropped_probes += 1
                    return

                self.observed_h1_values.append(hdr1)
                session_tag = cipher.session_id[:4]
                arq = PacketARQSession(
                    session_tag,
                    mtu_payload=self.config.mtu_payload,
                    rto_sec=self.config.rto_sec,
                )

                async def send_mux_frame(raw_frame: bytes, _arq: PacketARQSession = arq) -> None:
                    _arq.enqueue_send(struct.pack("!I", len(raw_frame)) + raw_frame)

                mux = KDNMux(
                    send_raw_fn=send_mux_frame,
                    is_client=False,
                    on_incoming_stream=self.on_incoming_stream,
                )
                self._peers[session_tag] = _AWG2PeerState(session_tag, addr, cipher, arq, mux)

                # Send AWG 2.0 / 3.1 Handshake Response: [S2 random pad][H2 (4B)][Noise ServerHello]
                s2_pad = os.urandom(p.s2)
                h2_val = p.h2.sample()
                h2_wire = _encode_wire_header(p, h2_val, s2_pad)
                resp = s2_pad + h2_wire + server_hello
                if self._transport:
                    self._transport.sendto(resp, addr)
                return

        # Unrecognized datagrams (CPS I1-I5 decoys, Jc junk, or active probes) silently dropped
        self.decoy_packets_dropped += 1
        self.dropped_probes += 1

    def _drain_mux_frames(self, peer: _AWG2PeerState) -> None:
        while len(peer.rx_buf) >= 4:
            frame_len = struct.unpack_from("!I", peer.rx_buf, 0)[0]
            if len(peer.rx_buf) < 4 + frame_len:
                break
            frame_bytes = bytes(peer.rx_buf[4 : 4 + frame_len])
            del peer.rx_buf[: 4 + frame_len]
            asyncio.create_task(peer.mux.feed_data(frame_bytes))

    def _flush_peer(self, peer: _AWG2PeerState) -> None:
        if not self._transport:
            return
        p = self.profile
        for _ in range(8):
            pkt = peer.arq.pop_next_outbound_packet(force_poll=False)
            if pkt is None:
                break
            s4_pad = os.urandom(p.s4)
            h4_wire = _encode_wire_header(p, p.h4.sample(), s4_pad)
            extra_pad = secrets.randbelow(24) + 1 if p.content_padding_addition else secrets.randbelow(15) + 1
            ct = peer.cipher.encrypt_frame(pkt, pad_bytes=extra_pad)
            self._transport.sendto(s4_pad + h4_wire + peer.session_tag + ct, peer.addr)

    async def _tx_loop(self) -> None:
        interval = self.config.tick_interval_ms / 1000.0
        while self._running:
            for peer in list(self._peers.values()):
                self._flush_peer(peer)
            await asyncio.sleep(interval)


class AmneziaWGv2CarrierClient(CarrierClient):
    """Live async UDP client implementing CPS I1-I5 decoys, Jc junk, S1-S4, H1-H4 ranges & AWG 3.1 HP."""

    carrier_type = "amneziawg-v2"

    def __init__(
        self,
        config: AmneziaWGv2Config,
        server_public_key: bytes,
        carrier_id: str = "amneziawg-v2-primary",
    ) -> None:
        self.config = config
        self.profile = config.profile
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id
        self.handshake = NoiseHandshake(psk=config.psk)
        self.cps_packets_sent: int = 0
        self.junk_packets_sent: int = 0
        self.sent_h4_values: List[int] = []

    async def connect(self) -> CarrierSession:
        t0 = time.perf_counter()
        loop = asyncio.get_running_loop()
        p = self.profile

        resp_future: asyncio.Future[bytes] = loop.create_future()
        state: Dict[str, Any] = {"cipher": None, "arq": None, "mux": None, "rx_buf": bytearray()}

        def on_datagram(data: bytes, _addr: Tuple[str, int]) -> None:
            if not resp_future.done():
                if len(data) > p.s2 + 4:
                    s2_pad = data[: p.s2]
                    hdr2 = _decode_wire_header(p, data[p.s2 : p.s2 + 4], s2_pad)
                    if p.h2.contains(hdr2):
                        resp_future.set_result(data[p.s2 + 4 :])
                return

            cipher: Optional[SessionCipher] = state["cipher"]
            arq: Optional[PacketARQSession] = state["arq"]
            mux: Optional[KDNMux] = state["mux"]
            if cipher is None or arq is None or mux is None:
                return
            if len(data) <= p.s4 + 8:
                return
            s4_pad = data[: p.s4]
            hdr4 = _decode_wire_header(p, data[p.s4 : p.s4 + 4], s4_pad)
            if not p.h4.contains(hdr4):
                return
            try:
                arq_raw = cipher.decrypt_frame(data[p.s4 + 8 :])
            except CryptoError:
                return
            ordered = arq.receive_packet(arq_raw)
            if ordered:
                state["rx_buf"].extend(ordered)
                while len(state["rx_buf"]) >= 4:
                    flen = struct.unpack_from("!I", state["rx_buf"], 0)[0]
                    if len(state["rx_buf"]) < 4 + flen:
                        break
                    fbytes = bytes(state["rx_buf"][4 : 4 + flen])
                    del state["rx_buf"][: 4 + flen]
                    asyncio.create_task(mux.feed_data(fbytes))

        transport, _ = await loop.create_datagram_endpoint(
            lambda: _AWG2DatagramProtocol(on_datagram),
            remote_addr=(self.config.host, self.config.port),
        )

        # 1. Send CPS I1-I5 concealment packets
        for tmpl in p.i_packets[:5]:
            raw_cps = compile_cps_template(tmpl)
            if raw_cps:
                transport.sendto(raw_cps)
                self.cps_packets_sent += 1

        # 2. Send Jc randomized junk packets
        for _ in range(p.jc):
            jlen = p.jmin + secrets.randbelow(max(1, p.jmax - p.jmin + 1))
            transport.sendto(os.urandom(jlen))
            self.junk_packets_sent += 1

        # 3. Send S1-padded dynamic-H1 (or AWG 3.1 HP) Noise ClientHello
        client_hello, hs_state = self.handshake.create_client_hello(self.server_public_key)
        s1_pad = os.urandom(p.s1)
        h1_wire = _encode_wire_header(p, p.h1.sample(), s1_pad)
        transport.sendto(s1_pad + h1_wire + client_hello)

        server_hello = await asyncio.wait_for(resp_future, timeout=3.0)
        cipher = self.handshake.finalize_client_handshake(hs_state, server_hello)
        session_tag = cipher.session_id[:4]

        arq = PacketARQSession(
            session_tag,
            mtu_payload=self.config.mtu_payload,
            rto_sec=self.config.rto_sec,
        )

        async def send_mux_frame(raw_frame: bytes) -> None:
            arq.enqueue_send(struct.pack("!I", len(raw_frame)) + raw_frame)
            _flush()

        def _flush() -> None:
            for _ in range(8):
                pkt = arq.pop_next_outbound_packet(force_poll=False)
                if pkt is None:
                    break
                s4_pad = os.urandom(p.s4)
                h4_val = p.h4.sample()
                self.sent_h4_values.append(h4_val)
                h4_wire = _encode_wire_header(p, h4_val, s4_pad)
                extra_pad = secrets.randbelow(24) + 1 if p.content_padding_addition else secrets.randbelow(15) + 1
                ct = cipher.encrypt_frame(pkt, pad_bytes=extra_pad)
                transport.sendto(s4_pad + h4_wire + session_tag + ct)

        mux = KDNMux(send_raw_fn=send_mux_frame, is_client=True)
        state["cipher"] = cipher
        state["arq"] = arq
        state["mux"] = mux

        running = True

        async def tx_loop() -> None:
            interval = self.config.tick_interval_ms / 1000.0
            while running:
                _flush()
                await asyncio.sleep(interval)

        tx_task = asyncio.create_task(tx_loop())

        async def _close() -> None:
            nonlocal running
            running = False
            tx_task.cancel()
            try:
                await tx_task
            except asyncio.CancelledError:
                pass
            transport.close()

        metrics = CarrierMetrics(
            carrier_name=self.carrier_id,
            extra={
                "handshake_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "version": p.version,
                "cps_preset": p.cps_preset,
                "jc": p.jc,
                "s1": p.s1,
                "s2": p.s2,
                "s3": p.s3,
                "s4": p.s4,
            },
        )
        return CarrierSession(
            carrier_id=self.carrier_id,
            carrier_type=self.carrier_type,
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=_close,
        )


async def run_live_amneziawg_v2_test(
    version: str = "awg-2.0",
    cps_preset: str = "quic_initial",
    payload_bytes: int = 2048,
    target_os: str = "linux",
    seed: Optional[str] = "kdn-v218-selftest",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Executes a live encrypted UDP loopback test of AmneziaWG 2.0 / 3.1 (CPS I1-I5 + Jc junk +
    S1-S4 padding + dynamic H1-H4 ranges or AWG 3.1 HeaderProtectionKey), verifies active-probe
    dark-port drop, audits WireGuard mod-16 length-leak elimination, and returns ready-to-deploy
    `server_awg0.conf` / `client_awg0.conf`.
    """
    from kdn.apps import KDNExitDispatcher

    t0 = time.perf_counter()
    profile = generate_awg_profile(version=version, cps_preset=cps_preset, seed=seed)
    validation = validate_awg_params(profile)
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)

    srv_cfg = AmneziaWGv2Config(host="127.0.0.1", port=0, profile=profile)
    server = AmneziaWGv2CarrierServer(srv_cfg, kp, dispatcher.handle_stream)
    await server.start()

    probe_silently_dropped = False
    plaintext_ok = False
    rtt_ms = 0.0
    try:
        # 1. Verify active DPI probe receives zero response (dark port)
        loop = asyncio.get_running_loop()
        probe_reply = loop.create_future()

        class _ProbeProto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
                if not probe_reply.done():
                    probe_reply.set_result(data)

        p_transport, _ = await loop.create_datagram_endpoint(
            _ProbeProto, remote_addr=("127.0.0.1", server.bound_port)
        )
        try:
            # Send vanilla WireGuard handshake init header (0x01000000) + 144B
            p_transport.sendto(b"\x01\x00\x00\x00" + os.urandom(144))
            try:
                await asyncio.wait_for(probe_reply, timeout=0.12)
                probe_silently_dropped = False
            except asyncio.TimeoutError:
                probe_silently_dropped = True
        finally:
            p_transport.close()

        # 2. Live encrypted AWG 2.0 / 3.1 loopback stream
        cli_cfg = AmneziaWGv2Config(host="127.0.0.1", port=server.bound_port, profile=profile)
        client = AmneziaWGv2CarrierClient(cli_cfg, kp.public_bytes)
        sess = await client.connect()
        try:
            st = await sess.open_stream("subsys:echo")
            payload = os.urandom(payload_bytes)
            t_xfer = time.perf_counter()
            await st.write(payload)
            echoed = await asyncio.wait_for(st.readexactly(payload_bytes), timeout=5.0)
            rtt_ms = round((time.perf_counter() - t_xfer) * 1000.0, 2)
            plaintext_ok = echoed == payload
            await st.close()
        finally:
            await sess.close()
    finally:
        await server.stop()

    unique_h4 = len(set(server.observed_h4_values))
    mod16_all = bool(server.observed_data_lengths) and all(
        (n % 16 == 0) for n in server.observed_data_lengths
    )
    bundle = synthesize_awg_v2_bundle(
        profile=profile,
        target_os=target_os,
        seed=seed,
    )

    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "event_type": "AWG_V2_VERIFIED",
                "version": profile.version,
                "cps_preset": profile.cps_preset,
                "passed": plaintext_ok and probe_silently_dropped and validation["valid"],
                "unique_h4_headers": unique_h4,
                "rtt_ms": rtt_ms,
            }
        )
        events_published += 1

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    passed = bool(
        plaintext_ok
        and probe_silently_dropped
        and validation["valid"]
        and not mod16_all
        and client.cps_packets_sent >= 1
        and client.junk_packets_sent == profile.jc
    )

    return {
        "schema_version": AWG_V2_SCHEMA_VERSION,
        "passed": passed,
        "version": profile.version,
        "cps_preset": profile.cps_preset,
        "elapsed_ms": elapsed_ms,
        "rtt_ms": rtt_ms,
        "payload_bytes": payload_bytes,
        "plaintext_verified": plaintext_ok,
        "probe_silently_dropped": probe_silently_dropped,
        "wire_telemetry": {
            "cps_packets_sent": client.cps_packets_sent,
            "junk_packets_sent": client.junk_packets_sent,
            "decoy_packets_dropped_by_server": server.decoy_packets_dropped,
            "unique_h4_headers_observed": unique_h4,
            "data_packets_observed": len(server.observed_data_lengths),
            "wireguard_mod16_leak_detected": mod16_all,
            "header_protection_active": profile.version == "awg-3.1",
        },
        "validation": validation,
        "bundle": bundle,
        "events_published": events_published,
    }
