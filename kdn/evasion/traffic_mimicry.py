"""
Adaptive Traffic Mimicry & JA4/Timing Profile Engine (`kdn.evasion.traffic_mimicry`)
====================================================================================

Defeats both **JA4 TLS fingerprinting** and **post-encryption ML traffic-analysis
classifiers** (packet-size histograms, inter-arrival-time (IAT) distributions, and
encapsulated TLS-in-TLS handshake burst signatures) used by modern national DPI
firewalls (e.g., Iran Filternet / NIN, Geedge Networks).

Capabilities:
1. **Spec-Accurate JA4 Fingerprinter** (`compute_ja4`): parses raw TLS ClientHello
   records (`0x16` / `0x01`), filters RFC 8701 GREASE code points, and computes the
   canonical `JA4` string (`<a_part>_<b_hash12>_<c_hash12>`).
2. **Domestic & Browser Traffic Profiles** (`BUILTIN_TRAFFIC_PROFILES` +
   `TrafficProfileRecorder`): empirical packet-size and IAT distributions for
   `aparat_hls_video`, `digikala_browsing`, `shaparak_api`, and `voip_webrtc_media`,
   plus a JSON-serializable recorder for capturing custom local profiles.
3. **Lossless Adaptive Traffic Shaper** (`AdaptiveTrafficShaper`): slices, pads,
   inserts optional chaff frames, and applies anti-TLS-in-TLS burst jitter so KDN
   tunnel traffic closely matches the target profile while reassembling 100% losslessly.
4. **Statistical Resistance Evaluator** (`evaluate_mimicry_resistance`): computes
   Jensen-Shannon Divergence (JSD) and 1D Wasserstein distance against the target
   profile, quantifying ML-classifier evasion improvement.
5. **Live Encrypted Loopback Verification** (`run_live_traffic_mimicry_test`):
   verifies JA4 profiles + lossless shaped transfer over a live KDN-FakeHTTP tunnel.
"""

from __future__ import annotations

import hashlib
import math
import os
import random
import statistics
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kdn.evasion.sni_spoof import build_utls_style_client_hello


# ---------------------------------------------------------------------------
# 1. Spec-Accurate JA4 TLS ClientHello Fingerprinter
# ---------------------------------------------------------------------------

def _is_grease(val: int) -> bool:
    """RFC 8701 GREASE values have identical nibbles of the form 0x?A?A."""
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


_TLS_VERSION_CODE_MAP: Dict[int, str] = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
    0xFEFD: "d2",
    0xFEFF: "d1",
}


@dataclass
class JA4Fingerprint:
    """Parsed JA4 TLS ClientHello fingerprint components."""

    ja4: str
    part_a: str
    part_b: str
    part_c: str
    protocol: str
    tls_version: str
    sni_indicator: str
    sni_hostname: Optional[str]
    cipher_count: int
    extension_count: int
    alpn_tag: str
    ciphers_hex: List[str]
    extensions_hex: List[str]
    signature_algorithms_hex: List[str]
    grease_filtered_count: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ja4": self.ja4,
            "part_a": self.part_a,
            "part_b": self.part_b,
            "part_c": self.part_c,
            "protocol": self.protocol,
            "tls_version": self.tls_version,
            "sni_indicator": self.sni_indicator,
            "sni_hostname": self.sni_hostname,
            "cipher_count": self.cipher_count,
            "extension_count": self.extension_count,
            "alpn_tag": self.alpn_tag,
            "ciphers_hex": list(self.ciphers_hex),
            "extensions_hex": list(self.extensions_hex),
            "signature_algorithms_hex": list(self.signature_algorithms_hex),
            "grease_filtered_count": self.grease_filtered_count,
        }


def compute_ja4(client_hello_record: bytes, protocol: str = "t") -> JA4Fingerprint:
    """
    Compute the canonical JA4 fingerprint from a raw TLS ClientHello record.

    Supports both full TLS record framing (`0x16 0x03 0x01 ...`) and bare
    handshake messages (`0x01 ...`).
    """
    if protocol not in ("t", "q", "d"):
        raise ValueError(f"Unsupported JA4 protocol tag: {protocol!r}")

    data = client_hello_record
    if len(data) < 6:
        raise ValueError("ClientHello too short to parse")

    offset = 0
    if data[0] == 0x16:
        rec_len = struct.unpack("!H", data[3:5])[0]
        if len(data) < 5 + rec_len:
            raise ValueError("Truncated TLS record")
        offset = 5

    if offset + 4 > len(data) or data[offset] != 0x01:
        raise ValueError("Expected TLS Handshake ClientHello (0x01)")

    hs_len = int.from_bytes(data[offset + 1 : offset + 4], "big")
    hs_end = offset + 4 + hs_len
    if hs_end > len(data):
        raise ValueError("Truncated ClientHello handshake body")

    pos = offset + 4
    if pos + 34 > hs_end:
        raise ValueError("ClientHello missing version/random")

    legacy_version = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 34  # version (2) + random (32)

    # Session ID
    if pos + 1 > hs_end:
        raise ValueError("Missing session_id length")
    sid_len = data[pos]
    pos += 1 + sid_len

    # Cipher Suites
    if pos + 2 > hs_end:
        raise ValueError("Missing cipher_suites length")
    cs_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2
    if pos + cs_len > hs_end or cs_len % 2 != 0:
        raise ValueError("Invalid cipher_suites block")

    grease_filtered = 0
    ciphers: List[int] = []
    for i in range(0, cs_len, 2):
        cs = struct.unpack("!H", data[pos + i : pos + i + 2])[0]
        if _is_grease(cs):
            grease_filtered += 1
        else:
            ciphers.append(cs)
    pos += cs_len

    # Compression Methods
    if pos + 1 > hs_end:
        raise ValueError("Missing compression_methods length")
    comp_len = data[pos]
    pos += 1 + comp_len

    # Extensions
    extensions: List[int] = []
    sig_algos: List[int] = []
    supported_versions: List[int] = []
    sni_hostname: Optional[str] = None
    first_alpn: Optional[str] = None

    if pos + 2 <= hs_end:
        ext_total_len = struct.unpack("!H", data[pos : pos + 2])[0]
        pos += 2
        ext_end = min(hs_end, pos + ext_total_len)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", data[pos : pos + 4])
            pos += 4
            body = data[pos : pos + ext_len]
            pos += ext_len
            if _is_grease(ext_type):
                grease_filtered += 1
                continue
            extensions.append(ext_type)

            if ext_type == 0x0000 and len(body) >= 5:
                # server_name
                list_len = struct.unpack("!H", body[0:2])[0]
                if 2 + list_len <= len(body) and body[2] == 0x00:
                    name_len = struct.unpack("!H", body[3:5])[0]
                    if 5 + name_len <= len(body):
                        sni_hostname = body[5 : 5 + name_len].decode("ascii", errors="ignore")

            elif ext_type == 0x0010 and len(body) >= 3:
                # ALPN
                alpn_list_len = struct.unpack("!H", body[0:2])[0]
                if 2 + alpn_list_len <= len(body):
                    p_len = body[2]
                    if 3 + p_len <= len(body) and p_len > 0:
                        first_alpn = body[3 : 3 + p_len].decode("ascii", errors="ignore")

            elif ext_type == 0x002B and len(body) >= 3:
                # supported_versions
                v_len = body[0]
                for i in range(1, min(len(body), 1 + v_len), 2):
                    if i + 2 <= len(body):
                        v = struct.unpack("!H", body[i : i + 2])[0]
                        if _is_grease(v):
                            grease_filtered += 1
                        else:
                            supported_versions.append(v)

            elif ext_type == 0x000D and len(body) >= 4:
                # signature_algorithms
                sa_len = struct.unpack("!H", body[0:2])[0]
                for i in range(2, min(len(body), 2 + sa_len), 2):
                    if i + 2 <= len(body):
                        sa = struct.unpack("!H", body[i : i + 2])[0]
                        if not _is_grease(sa):
                            sig_algos.append(sa)

    # Resolve highest TLS version
    best_ver = max(supported_versions) if supported_versions else legacy_version
    tls_version = _TLS_VERSION_CODE_MAP.get(best_ver, "00")

    sni_indicator = "d" if sni_hostname else "i"
    cipher_count = min(99, len(ciphers))
    ext_count = min(99, len(extensions))

    if first_alpn and len(first_alpn) >= 2:
        alpn_tag = f"{first_alpn[0]}{first_alpn[-1]}"
    elif first_alpn and len(first_alpn) == 1:
        alpn_tag = f"{first_alpn[0]}{first_alpn[0]}"
    else:
        alpn_tag = "00"

    part_a = f"{protocol}{tls_version}{sni_indicator}{cipher_count:02d}{ext_count:02d}{alpn_tag}"

    sorted_ciphers_hex = [f"{c:04x}" for c in sorted(ciphers)]
    if sorted_ciphers_hex:
        part_b = hashlib.sha256(",".join(sorted_ciphers_hex).encode("ascii")).hexdigest()[:12]
    else:
        part_b = "000000000000"

    # JA4_c excludes SNI (0x0000) and ALPN (0x0010), sorted, then appends '_' + unsorted sig_algos
    filtered_exts_hex = [f"{e:04x}" for e in sorted(e for e in extensions if e not in (0x0000, 0x0010))]
    sig_algos_hex = [f"{s:04x}" for s in sig_algos]
    if filtered_exts_hex or sig_algos_hex:
        c_input = ",".join(filtered_exts_hex)
        if sig_algos_hex:
            c_input = f"{c_input}_{','.join(sig_algos_hex)}"
        part_c = hashlib.sha256(c_input.encode("ascii")).hexdigest()[:12]
    else:
        part_c = "000000000000"

    ja4 = f"{part_a}_{part_b}_{part_c}"
    return JA4Fingerprint(
        ja4=ja4,
        part_a=part_a,
        part_b=part_b,
        part_c=part_c,
        protocol=protocol,
        tls_version=tls_version,
        sni_indicator=sni_indicator,
        sni_hostname=sni_hostname,
        cipher_count=cipher_count,
        extension_count=ext_count,
        alpn_tag=alpn_tag,
        ciphers_hex=sorted_ciphers_hex,
        extensions_hex=[f"{e:04x}" for e in extensions],
        signature_algorithms_hex=sig_algos_hex,
        grease_filtered_count=grease_filtered,
    )


def audit_kdn_ja4_profiles(sni: str = "cdn.aparat.com") -> Dict[str, Any]:
    """Build and fingerprint KDN's built-in Firefox, Chrome, and legacy uTLS ClientHellos."""
    profiles: Dict[str, Any] = {}
    unique_ja4s = set()
    for name in ("firefox", "chrome", "legacy"):
        ch = build_utls_style_client_hello(sni, profile=name)
        fp = compute_ja4(ch, protocol="t")
        profiles[name] = fp.to_dict()
        unique_ja4s.add(fp.ja4)
    return {
        "sni": sni,
        "profiles": profiles,
        "distinct_fingerprints": len(unique_ja4s),
        "chrome_grease_stripped": profiles["chrome"]["grease_filtered_count"] > 0,
    }


# ---------------------------------------------------------------------------
# 2. Traffic Mimicry Profiles & Recorder
# ---------------------------------------------------------------------------

@dataclass
class TrafficProfile:
    """Empirical packet-size and inter-arrival-time (IAT) profile for traffic mimicry."""

    name: str
    description: str
    decoy_host: str
    size_buckets: List[Tuple[int, int, float]]  # (min_bytes, max_bytes, weight)
    iat_buckets_ms: List[Tuple[float, float, float]]  # (min_ms, max_ms, weight)
    chaff_ratio: float = 0.08
    burst_jitter_ms: Tuple[float, float] = (3.0, 14.0)

    def sample_size(self, rng: random.Random) -> int:
        weights = [b[2] for b in self.size_buckets]
        lo, hi, _ = rng.choices(self.size_buckets, weights=weights, k=1)[0]
        return rng.randint(lo, hi)

    def sample_iat_ms(self, rng: random.Random) -> float:
        weights = [b[2] for b in self.iat_buckets_ms]
        lo, hi, _ = rng.choices(self.iat_buckets_ms, weights=weights, k=1)[0]
        return round(rng.uniform(lo, hi), 3)

    def generate_reference_samples(self, count: int = 200, seed: int = 2800) -> Tuple[List[int], List[float]]:
        rng = random.Random(seed)
        sizes = [self.sample_size(rng) for _ in range(count)]
        iats = [self.sample_iat_ms(rng) for _ in range(count)]
        return sizes, iats

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "decoy_host": self.decoy_host,
            "size_buckets": [list(b) for b in self.size_buckets],
            "iat_buckets_ms": [list(b) for b in self.iat_buckets_ms],
            "chaff_ratio": self.chaff_ratio,
            "burst_jitter_ms": list(self.burst_jitter_ms),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TrafficProfile":
        return cls(
            name=str(data["name"]),
            description=str(data.get("description", "")),
            decoy_host=str(data.get("decoy_host", "cdn.aparat.com")),
            size_buckets=[(int(a), int(b), float(w)) for a, b, w in data["size_buckets"]],
            iat_buckets_ms=[(float(a), float(b), float(w)) for a, b, w in data["iat_buckets_ms"]],
            chaff_ratio=float(data.get("chaff_ratio", 0.08)),
            burst_jitter_ms=(
                float(data.get("burst_jitter_ms", [3.0, 14.0])[0]),
                float(data.get("burst_jitter_ms", [3.0, 14.0])[1]),
            ),
        )


BUILTIN_TRAFFIC_PROFILES: Dict[str, TrafficProfile] = {
    "aparat_hls_video": TrafficProfile(
        name="aparat_hls_video",
        description="Iranian domestic HLS video streaming (cdn.aparat.com): large video segment bursts with periodic small uplink fetches.",
        decoy_host="cdn.aparat.com",
        size_buckets=[
            (160, 340, 0.22),
            (620, 980, 0.23),
            (1120, 1420, 0.55),
        ],
        iat_buckets_ms=[
            (8.0, 22.0, 0.45),
            (22.0, 48.0, 0.40),
            (48.0, 95.0, 0.15),
        ],
        chaff_ratio=0.06,
    ),
    "digikala_browsing": TrafficProfile(
        name="digikala_browsing",
        description="Iranian e-commerce HTTP/2 browsing (static.digikala.com): bimodal JSON API requests and compressed media chunks.",
        decoy_host="static.digikala.com",
        size_buckets=[
            (180, 460, 0.48),
            (520, 880, 0.22),
            (920, 1360, 0.30),
        ],
        iat_buckets_ms=[
            (5.0, 18.0, 0.38),
            (18.0, 55.0, 0.42),
            (55.0, 120.0, 0.20),
        ],
        chaff_ratio=0.10,
    ),
    "shaparak_api": TrafficProfile(
        name="shaparak_api",
        description="Domestic banking/payment JSON API (shaparak.ir): compact structured payload bursts with moderate pacing.",
        decoy_host="shaparak.ir",
        size_buckets=[
            (200, 420, 0.55),
            (420, 680, 0.35),
            (680, 960, 0.10),
        ],
        iat_buckets_ms=[
            (20.0, 50.0, 0.50),
            (50.0, 95.0, 0.35),
            (95.0, 160.0, 0.15),
        ],
        chaff_ratio=0.12,
    ),
    "voip_webrtc_media": TrafficProfile(
        name="voip_webrtc_media",
        description="Constant-cadence WebRTC/VoIP audio-video frames defeating burst-length DPI classifiers.",
        decoy_host="meet.arvancloud.ir",
        size_buckets=[
            (160, 280, 0.45),
            (280, 460, 0.40),
            (460, 640, 0.15),
        ],
        iat_buckets_ms=[
            (16.0, 22.0, 0.70),
            (22.0, 32.0, 0.25),
            (32.0, 45.0, 0.05),
        ],
        chaff_ratio=0.15,
    ),
}


class TrafficProfileRecorder:
    """Records observed packet sizes & IAT timings and synthesizes a reusable `TrafficProfile`."""

    def __init__(self, name: str, decoy_host: str = "cdn.aparat.com", description: str = "") -> None:
        self.name = name
        self.decoy_host = decoy_host
        self.description = description or f"Recorded traffic profile for {decoy_host}"
        self._sizes: List[int] = []
        self._iats_ms: List[float] = []
        self._directions: List[str] = []

    def observe(self, size_bytes: int, iat_ms: float, direction: str = "out") -> None:
        if size_bytes <= 0:
            raise ValueError("size_bytes must be positive")
        if iat_ms < 0:
            raise ValueError("iat_ms must be non-negative")
        self._sizes.append(int(size_bytes))
        self._iats_ms.append(float(iat_ms))
        self._directions.append(direction)

    @property
    def sample_count(self) -> int:
        return len(self._sizes)

    def _quantize_buckets(self, values: Sequence[float], num_buckets: int = 3) -> List[Tuple[float, float, float]]:
        if not values:
            raise ValueError("No samples recorded")
        ordered = sorted(values)
        n = len(ordered)
        if n < num_buckets:
            lo, hi = ordered[0], max(ordered[-1], ordered[0] + 1.0)
            return [(lo, hi, 1.0)]
        buckets: List[Tuple[float, float, float]] = []
        step = n / num_buckets
        for idx in range(num_buckets):
            start = int(idx * step)
            end = int((idx + 1) * step) if idx < num_buckets - 1 else n
            seg = ordered[start:end]
            lo = seg[0]
            hi = max(seg[-1], lo + 1.0)
            buckets.append((lo, hi, round(len(seg) / n, 4)))
        return buckets

    def build_profile(self, chaff_ratio: float = 0.08) -> TrafficProfile:
        raw_sz = self._quantize_buckets([float(s) for s in self._sizes], num_buckets=3)
        size_buckets = [(max(64, int(lo)), max(65, int(hi)), w) for lo, hi, w in raw_sz]
        iat_buckets = self._quantize_buckets(self._iats_ms, num_buckets=3)
        return TrafficProfile(
            name=self.name,
            description=self.description,
            decoy_host=self.decoy_host,
            size_buckets=size_buckets,
            iat_buckets_ms=iat_buckets,
            chaff_ratio=chaff_ratio,
        )

    def summary(self) -> Dict[str, Any]:
        if not self._sizes:
            return {"name": self.name, "samples": 0}
        return {
            "name": self.name,
            "decoy_host": self.decoy_host,
            "samples": len(self._sizes),
            "size_mean": round(statistics.fmean(self._sizes), 2),
            "size_min": min(self._sizes),
            "size_max": max(self._sizes),
            "iat_mean_ms": round(statistics.fmean(self._iats_ms), 2),
            "iat_min_ms": round(min(self._iats_ms), 2),
            "iat_max_ms": round(max(self._iats_ms), 2),
        }


# ---------------------------------------------------------------------------
# 3. Lossless Adaptive Traffic Shaper (Wire-Framing + Padding + Chaff)
# ---------------------------------------------------------------------------

# Compact 6-byte mimicry envelope header:
# magic(1='K') | flags(1: bit0=chaff) | seq(2 uint16) | payload_len(2 uint16)
_MIMICRY_MAGIC = 0x4B
_FLAG_CHAFF = 0x01
_HEADER_FMT = "!BBHH"
_HEADER_SIZE = struct.calcsize(_HEADER_FMT)


@dataclass
class ShapedPacket:
    """Single shaped wire frame carrying real payload or decoy chaff."""

    seq: int
    is_chaff: bool
    payload_len: int
    pad_len: int
    wire_bytes: bytes
    iat_ms: float

    @property
    def wire_size(self) -> int:
        return len(self.wire_bytes)


class AdaptiveTrafficShaper:
    """
    Shapes an arbitrary outbound byte stream into wire frames whose packet-size
    and IAT distributions match a target `TrafficProfile`, with optional decoy
    chaff and anti-TLS-in-TLS early-packet burst jitter.
    """

    def __init__(
        self,
        profile: TrafficProfile,
        chaff_ratio: Optional[float] = None,
        seed: Optional[int] = None,
    ) -> None:
        self.profile = profile
        self.chaff_ratio = profile.chaff_ratio if chaff_ratio is None else max(0.0, min(0.5, float(chaff_ratio)))
        self._rng = random.Random(seed)

    def shape_payload(self, data: bytes) -> List[ShapedPacket]:
        """Slice, pad, and interleave optional chaff to match `self.profile` losslessly."""
        packets: List[ShapedPacket] = []
        offset = 0
        seq = 0
        total = len(data)

        while offset < total:
            # Optional decoy chaff frame (also breaks uniform early-packet bursts)
            if self.chaff_ratio > 0.0 and packets and self._rng.random() < self.chaff_ratio:
                target_sz = max(_HEADER_SIZE + 8, self.profile.sample_size(self._rng))
                pad_len = target_sz - _HEADER_SIZE
                hdr = struct.pack(_HEADER_FMT, _MIMICRY_MAGIC, _FLAG_CHAFF, seq & 0xFFFF, 0)
                wire = hdr + os.urandom(pad_len)
                packets.append(
                    ShapedPacket(
                        seq=seq,
                        is_chaff=True,
                        payload_len=0,
                        pad_len=pad_len,
                        wire_bytes=wire,
                        iat_ms=self.profile.sample_iat_ms(self._rng),
                    )
                )
                seq += 1

            target_sz = max(_HEADER_SIZE + 16, self.profile.sample_size(self._rng))
            max_payload = target_sz - _HEADER_SIZE
            remaining = total - offset
            take = min(remaining, max_payload)
            chunk = data[offset : offset + take]
            offset += take
            pad_len = max(0, target_sz - _HEADER_SIZE - take)

            hdr = struct.pack(_HEADER_FMT, _MIMICRY_MAGIC, 0, seq & 0xFFFF, take)
            wire = hdr + chunk + (os.urandom(pad_len) if pad_len else b"")
            iat = self.profile.sample_iat_ms(self._rng)
            # Anti-TLS-in-TLS early-packet burst jitter on the first 3 packets
            if len(packets) < 3:
                j_lo, j_hi = self.profile.burst_jitter_ms
                iat = round(iat + self._rng.uniform(j_lo, j_hi), 3)

            packets.append(
                ShapedPacket(
                    seq=seq,
                    is_chaff=False,
                    payload_len=take,
                    pad_len=pad_len,
                    wire_bytes=wire,
                    iat_ms=iat,
                )
            )
            seq += 1

        return packets

    @staticmethod
    def pack_stream(packets: Sequence[ShapedPacket]) -> bytes:
        """Length-prefix pack shaped packets for transport over any stream carrier."""
        out = bytearray()
        for pkt in packets:
            out.extend(struct.pack("!H", len(pkt.wire_bytes)))
            out.extend(pkt.wire_bytes)
        return bytes(out)

    @staticmethod
    def unpack_stream(blob: bytes) -> bytes:
        """Unpack shaped stream, discard chaff/padding, and recover exact original bytes."""
        pos = 0
        n = len(blob)
        recovered = bytearray()
        while pos < n:
            if pos + 2 > n:
                raise ValueError("Truncated shaped packet length prefix")
            frame_len = struct.unpack("!H", blob[pos : pos + 2])[0]
            pos += 2
            if pos + frame_len > n or frame_len < _HEADER_SIZE:
                raise ValueError("Truncated or malformed shaped packet frame")
            frame = blob[pos : pos + frame_len]
            pos += frame_len
            magic, flags, _seq, payload_len = struct.unpack(_HEADER_FMT, frame[:_HEADER_SIZE])
            if magic != _MIMICRY_MAGIC:
                raise ValueError(f"Invalid mimicry frame magic: 0x{magic:02x}")
            if flags & _FLAG_CHAFF:
                continue
            if _HEADER_SIZE + payload_len > frame_len:
                raise ValueError("Payload length exceeds shaped frame size")
            recovered.extend(frame[_HEADER_SIZE : _HEADER_SIZE + payload_len])
        return bytes(recovered)


# ---------------------------------------------------------------------------
# 4. Statistical ML-Classifier Resistance Evaluator (JSD & Wasserstein)
# ---------------------------------------------------------------------------

def _build_histogram(values: Sequence[float], edges: Sequence[float]) -> List[float]:
    bins = [0.0] * (len(edges) - 1)
    for v in values:
        placed = False
        for i in range(len(edges) - 1):
            if edges[i] <= v < edges[i + 1]:
                bins[i] += 1.0
                placed = True
                break
        if not placed:
            bins[-1 if v >= edges[-1] else 0] += 1.0
    total = sum(bins) or 1.0
    # Laplace smoothing to keep JSD well-defined on sparse bins
    eps = 1e-6
    probs = [(c + eps) / (total + eps * len(bins)) for c in bins]
    return probs


def jensen_shannon_divergence(p: Sequence[float], q: Sequence[float]) -> float:
    """Base-2 Jensen-Shannon Divergence in [0.0, 1.0] (0.0 = identical distributions)."""
    m = [0.5 * (pi + qi) for pi, qi in zip(p, q)]
    kl_pm = sum(pi * math.log2(pi / mi) for pi, mi in zip(p, m) if pi > 0 and mi > 0)
    kl_qm = sum(qi * math.log2(qi / mi) for qi, mi in zip(q, m) if qi > 0 and mi > 0)
    return max(0.0, min(1.0, 0.5 * (kl_pm + kl_qm)))


def wasserstein_1d(a: Sequence[float], b: Sequence[float]) -> float:
    """Exact 1D Wasserstein (Earth Mover's) distance via quantile grid."""
    if not a or not b:
        return 0.0
    sa = sorted(float(x) for x in a)
    sb = sorted(float(x) for x in b)
    steps = max(len(sa), len(sb), 32)
    total = 0.0
    for i in range(steps):
        q = i / (steps - 1) if steps > 1 else 0.0
        ia = min(len(sa) - 1, int(round(q * (len(sa) - 1))))
        ib = min(len(sb) - 1, int(round(q * (len(sb) - 1))))
        total += abs(sa[ia] - sb[ib])
    return total / steps


def evaluate_mimicry_resistance(
    raw_sizes: Sequence[int],
    raw_iats_ms: Sequence[float],
    shaped_sizes: Sequence[int],
    shaped_iats_ms: Sequence[float],
    target_profile: TrafficProfile,
    ref_samples: int = 240,
) -> Dict[str, Any]:
    """Compare raw vs. shaped packet-size & IAT distributions against `target_profile`."""
    ref_sizes, ref_iats = target_profile.generate_reference_samples(count=ref_samples, seed=2800)

    size_edges = [0.0, 200.0, 400.0, 600.0, 800.0, 1000.0, 1200.0, 1500.0]
    iat_edges = [0.0, 10.0, 20.0, 35.0, 55.0, 85.0, 130.0, 200.0]

    ref_sz_hist = _build_histogram(ref_sizes, size_edges)
    raw_sz_hist = _build_histogram(raw_sizes, size_edges)
    shp_sz_hist = _build_histogram(shaped_sizes, size_edges)

    ref_iat_hist = _build_histogram(ref_iats, iat_edges)
    raw_iat_hist = _build_histogram(raw_iats_ms, iat_edges)
    shp_iat_hist = _build_histogram(shaped_iats_ms, iat_edges)

    raw_size_jsd = jensen_shannon_divergence(raw_sz_hist, ref_sz_hist)
    shaped_size_jsd = jensen_shannon_divergence(shp_sz_hist, ref_sz_hist)

    raw_iat_jsd = jensen_shannon_divergence(raw_iat_hist, ref_iat_hist)
    shaped_iat_jsd = jensen_shannon_divergence(shp_iat_hist, ref_iat_hist)

    raw_combined_jsd = 0.5 * (raw_size_jsd + raw_iat_jsd)
    shaped_combined_jsd = 0.5 * (shaped_size_jsd + shaped_iat_jsd)

    raw_size_w1 = wasserstein_1d(raw_sizes, ref_sizes)
    shaped_size_w1 = wasserstein_1d(shaped_sizes, ref_sizes)
    raw_iat_w1 = wasserstein_1d(raw_iats_ms, ref_iats)
    shaped_iat_w1 = wasserstein_1d(shaped_iats_ms, ref_iats)

    mimicry_score = round(max(0.0, min(100.0, (1.0 - shaped_combined_jsd) * 100.0)), 2)
    improvement_pct = (
        round(((raw_combined_jsd - shaped_combined_jsd) / raw_combined_jsd) * 100.0, 2)
        if raw_combined_jsd > 1e-6
        else 0.0
    )

    return {
        "target_profile": target_profile.name,
        "decoy_host": target_profile.decoy_host,
        "raw_size_jsd": round(raw_size_jsd, 4),
        "shaped_size_jsd": round(shaped_size_jsd, 4),
        "raw_iat_jsd": round(raw_iat_jsd, 4),
        "shaped_iat_jsd": round(shaped_iat_jsd, 4),
        "raw_combined_jsd": round(raw_combined_jsd, 4),
        "shaped_combined_jsd": round(shaped_combined_jsd, 4),
        "raw_size_wasserstein": round(raw_size_w1, 2),
        "shaped_size_wasserstein": round(shaped_size_w1, 2),
        "raw_iat_wasserstein_ms": round(raw_iat_w1, 2),
        "shaped_iat_wasserstein_ms": round(shaped_iat_w1, 2),
        "mimicry_score": mimicry_score,
        "ml_evasion_improvement_pct": improvement_pct,
    }


# ---------------------------------------------------------------------------
# 5. Live End-to-End Traffic Mimicry & JA4 Loopback Test
# ---------------------------------------------------------------------------

async def run_live_traffic_mimicry_test(
    profile_name: str = "aparat_hls_video",
    payload_bytes: int = 24576,
    chaff_ratio: Optional[float] = None,
    sni: str = "cdn.aparat.com",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Live v2.8.0 verification:
    1. Audits JA4 TLS ClientHello fingerprints across Firefox, Chrome (GREASE-stripped), & legacy.
    2. Shapes `payload_bytes` using `AdaptiveTrafficShaper(profile_name)`.
    3. Transfers the shaped stream over a live encrypted KDN-FakeHTTP loopback server/client.
    4. Unpacks and verifies SHA-256 lossless integrity.
    5. Evaluates JSD + Wasserstein ML-classifier resistance improvement vs. unshaped proxy bursts.
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.fakehttp import (
        FakeHTTPCarrierClient,
        FakeHTTPCarrierServer,
        FakeHTTPConfig,
    )
    from kdn.crypto import KeyPair

    if profile_name not in BUILTIN_TRAFFIC_PROFILES:
        raise ValueError(
            f"Unknown traffic profile {profile_name!r}; expected one of {sorted(BUILTIN_TRAFFIC_PROFILES)}"
        )

    t0 = time.monotonic()
    profile = BUILTIN_TRAFFIC_PROFILES[profile_name]
    ja4_audit = audit_kdn_ja4_profiles(sni=sni)

    raw_payload = os.urandom(payload_bytes)
    expected_sha256 = hashlib.sha256(raw_payload).hexdigest()

    shaper = AdaptiveTrafficShaper(profile, chaff_ratio=chaff_ratio, seed=2801)
    shaped_packets = shaper.shape_payload(raw_payload)
    packed_blob = shaper.pack_stream(shaped_packets)

    # Simulate unshaped proxy baseline (uniform 512B chunks, tight 1.2ms burst IAT)
    raw_chunk_count = max(1, (payload_bytes + 511) // 512)
    raw_sizes = [512] * raw_chunk_count
    raw_iats = [1.2] * raw_chunk_count

    shaped_sizes = [p.wire_size for p in shaped_packets]
    shaped_iats = [p.iat_ms for p in shaped_packets]
    chaff_count = sum(1 for p in shaped_packets if p.is_chaff)

    # Live encrypted FakeHTTP loopback transfer
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    srv = FakeHTTPCarrierServer(FakeHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    await srv.start()
    try:
        cli = FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=srv.bound_port, spoof_host=profile.decoy_host),
            kp.public_bytes,
        )
        sess = await cli.connect()
        try:
            st = await sess.open_stream("subsys:echo")
            await st.write(packed_blob)
            echoed_blob = await st.readexactly(len(packed_blob))
            await st.close()
        finally:
            await sess.close()
    finally:
        await srv.stop()

    recovered_payload = shaper.unpack_stream(echoed_blob)
    recovered_sha256 = hashlib.sha256(recovered_payload).hexdigest()
    integrity_ok = recovered_sha256 == expected_sha256

    metrics = evaluate_mimicry_resistance(
        raw_sizes=raw_sizes,
        raw_iats_ms=raw_iats,
        shaped_sizes=shaped_sizes,
        shaped_iats_ms=shaped_iats,
        target_profile=profile,
    )

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    passed = bool(
        integrity_ok
        and ja4_audit["distinct_fingerprints"] == 3
        and ja4_audit["chrome_grease_stripped"]
        and metrics["shaped_combined_jsd"] < metrics["raw_combined_jsd"]
        and metrics["mimicry_score"] >= 70.0
    )

    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "event_type": "TRAFFIC_MIMICRY_VERIFIED",
                "profile": profile_name,
                "decoy_host": profile.decoy_host,
                "mimicry_score": metrics["mimicry_score"],
                "ml_evasion_improvement_pct": metrics["ml_evasion_improvement_pct"],
                "passed": passed,
                "timestamp": round(time.time(), 3),
            }
        )
        events_published = 1

    return {
        "passed": passed,
        "elapsed_ms": elapsed_ms,
        "profile": profile_name,
        "decoy_host": profile.decoy_host,
        "payload_bytes": payload_bytes,
        "packed_wire_bytes": len(packed_blob),
        "overhead_pct": round(((len(packed_blob) - payload_bytes) / max(1, payload_bytes)) * 100.0, 2),
        "shaped_packet_count": len(shaped_packets),
        "chaff_packet_count": chaff_count,
        "integrity_ok": integrity_ok,
        "ja4_audit": ja4_audit,
        "mimicry_metrics": metrics,
        "events_published": events_published,
    }
