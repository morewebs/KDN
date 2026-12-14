"""
KDN-VayDNS v2 / NoizDNS + Soar Multi-RR & TCP-53 Fallback Engine (`kdn.carriers.vaydns_noiz`)
=============================================================================================

Implements 2026-grade covert DNS tunneling engineered to survive Iran NIN / Filternet
and GFW DNS-only blackouts:

1. **9-RR-Type VayDNS Wire Codec** (`TXT`, `CNAME`, `A`, `AAAA`, `MX`, `NS`, `SRV`, `NULL`, `CAA`):
   Order-independent, length-delimited binary payload packing across all 9 switchable DNS
   resource record types so when a censor blocks `TXT` or throttles `AAAA`, the session
   rotates seamlessly to `CAA`, `SRV`, `CNAME`, `MX`, `NS`, `A`, or `NULL` without dropping.
2. **Adaptive RR-Type Health & Rotation State Machine (`RRTypeRotator`)**:
   Tracks per-RR-type success, Iran `10.10.34.34-36` sinkhole poisoning, timeouts, and DPI
   blocks with circuit-breaker cooldowns and automatic failover to the next surviving RR type.
3. **NoizDNS Anti-Analysis Traffic Shaper & Statistical Stealth Auditor**:
   Injects calibrated decoy QNAME padding labels (respecting RFC 1035 253B FQDN / 63B label
   and VayDNS 101B wire clamp limits), jittered inter-arrival delays, and realistic benign
   cover-traffic queries (`aparat.com`, `digikala.com`, `shaparak.ir`, etc.), then audits
   label entropy, query-length variance, and cover-traffic ratio against statistical DNSTT
   classifiers.
4. **Soar-Style Dual-Transport UDP/53 + RFC 1035 TCP/53 Fallback**:
   Real async UDP and RFC 1035 2-byte length-prefixed TCP DNS transport with automatic
   UDP-to-TCP/53 cutover when UDP/53 is severed, truncated (`TC=1`), or drops consecutive
   queries, layered directly beneath KDN's `Noise_NK+PSK` + `KDNMux` encrypted stream engine.
5. **Cross-Platform Deployment Bundle Synthesizer**:
   Generates ready-to-run client/server configs and OS apply/rollback commands for
   **Windows**, **Linux**, and **Rooted Android (`su`)**.
"""

from __future__ import annotations

import asyncio
import base64
import collections
import ipaddress
import math
import os
import random
import secrets
import struct
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Set, Tuple

import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rdata
import dns.rrset

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.carriers.dns_carrier import (
    MAX_LABEL_LEN,
    decode_qname,
    encode_qname,
)

MAX_QNAME_LEN = 253
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream

VAYDNS_NOIZ_SCHEMA_VERSION = "kdn.vaydns_noiz.v1"
VAYDNS_NOIZ_PROTO_VERSION = "2.42"

VAYDNS_RR_TYPES: Tuple[str, ...] = (
    "TXT",
    "CAA",
    "SRV",
    "CNAME",
    "AAAA",
    "MX",
    "NS",
    "A",
    "NULL",
)

IRAN_SINKHOLE_IPS: frozenset[str] = frozenset({
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
})

DEFAULT_COVER_DOMAINS: Tuple[str, ...] = (
    "cdn.aparat.com",
    "static.digikala.com",
    "api.shaparak.ir",
    "assets.snapp.ir",
    "media.cafebazaar.ir",
    "edge.arvancloud.ir",
    "time.ir",
    "portal.samanbank.ir",
)

VAYDNS_NOIZ_PRESETS: Dict[str, Dict[str, Any]] = {
    "iran-nin-survival": {
        "rr_order": ["TXT", "CAA", "SRV", "CNAME", "AAAA", "MX", "NS", "A", "NULL"],
        "max_qname_wire_bytes": 101,
        "enable_tcp_fallback": True,
        "udp_fail_threshold": 2,
        "noiz_cover_ratio": 0.25,
        "min_jitter_ms": 2.0,
        "max_jitter_ms": 18.0,
        "pad_label_min": 4,
        "pad_label_max": 12,
    },
    "noiz-max-stealth": {
        "rr_order": ["CAA", "SRV", "CNAME", "TXT", "AAAA", "MX", "NS", "A", "NULL"],
        "max_qname_wire_bytes": 120,
        "enable_tcp_fallback": True,
        "udp_fail_threshold": 2,
        "noiz_cover_ratio": 0.40,
        "min_jitter_ms": 5.0,
        "max_jitter_ms": 35.0,
        "pad_label_min": 6,
        "pad_label_max": 18,
    },
    "soar-tcp53-resilient": {
        "rr_order": ["TXT", "AAAA", "CAA", "CNAME", "SRV", "MX", "NS", "A", "NULL"],
        "max_qname_wire_bytes": 180,
        "enable_tcp_fallback": True,
        "udp_fail_threshold": 1,
        "noiz_cover_ratio": 0.15,
        "min_jitter_ms": 1.0,
        "max_jitter_ms": 10.0,
        "pad_label_min": 2,
        "pad_label_max": 8,
    },
}

SUPPORTED_VAYDNS_PRESETS: Tuple[str, ...] = tuple(VAYDNS_NOIZ_PRESETS.keys())


# ---------------------------------------------------------------------------
# 1. 9-RR-Type VayDNS Wire Codec
# ---------------------------------------------------------------------------

def _b32_encode(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=").lower()


def _b32_decode(text: str) -> bytes:
    clean = text.strip().upper()
    pad = (-len(clean)) % 8
    return base64.b32decode(clean + "=" * pad)


def _chunk_labels(b32: str, max_label: int = 56) -> List[str]:
    if not b32:
        return ["0"]
    return [b32[i : i + max_label] for i in range(0, len(b32), max_label)]


def _domain_encode_chunks(
    prefix: str,
    data: bytes,
    zone: str,
    max_chunk_bytes: int = 55,
) -> List[Tuple[int, str]]:
    """Encodes binary payload into sequence-tagged FQDNs under `zone`."""
    z = zone.strip(".")
    blob = struct.pack("!H", len(data)) + data
    chunks = [blob[i : i + max_chunk_bytes] for i in range(0, len(blob), max_chunk_bytes)]
    out: List[Tuple[int, str]] = []
    for idx, ch in enumerate(chunks):
        b32 = _b32_encode(ch)
        labels = _chunk_labels(b32, max_label=56)
        fqdn = f"{prefix}{idx:02x}." + ".".join(labels) + f".{z}."
        out.append((idx, fqdn))
    return out


def _domain_decode_chunks(prefix: str, fqdns: Sequence[str], zone: str) -> bytes:
    z = zone.strip(".").lower()
    z_labels = z.split(".")
    indexed: List[Tuple[int, bytes]] = []
    for raw in fqdns:
        parts = raw.strip(".").lower().split(".")
        if len(parts) < len(z_labels) + 2:
            continue
        if parts[-len(z_labels) :] != z_labels:
            continue
        head = parts[0]
        if not head.startswith(prefix) or len(head) < len(prefix) + 2:
            continue
        idx = int(head[len(prefix) :], 16)
        b32_str = "".join(parts[1 : -len(z_labels)])
        indexed.append((idx, _b32_decode(b32_str)))
    if not indexed:
        return b""
    indexed.sort(key=lambda t: t[0])
    blob = b"".join(chunk for _, chunk in indexed)
    if len(blob) < 2:
        return b""
    total_len = struct.unpack("!H", blob[:2])[0]
    return blob[2 : 2 + total_len]


def encode_rr_payload(
    rr_type: str,
    data: bytes,
    zone: str = "t.kdn.local",
) -> List[dns.rdata.Rdata]:
    """
    Encodes arbitrary binary `data` into a list of real `dns.rdata.Rdata` objects
    for any of the 9 VayDNS record types:
    TXT, CAA, SRV, CNAME, AAAA, MX, NS, A, NULL.
    """
    rt = rr_type.upper()
    if rt not in VAYDNS_RR_TYPES:
        raise ValueError(f"Unsupported VayDNS RR type: {rr_type!r}")

    rdtype = dns.rdatatype.from_text(rt)
    z = zone.strip(".")

    if rt == "TXT":
        blob = struct.pack("!H", len(data)) + data
        b32 = _b32_encode(blob)
        step = 180
        chunks = [b32[i : i + step] for i in range(0, max(1, len(b32)), step)]
        return [
            dns.rdata.from_text(dns.rdataclass.IN, rdtype, f'"{idx:02x}:{ch}"')
            for idx, ch in enumerate(chunks)
        ]

    if rt == "CNAME":
        # CNAME is single-record per owner; pack whole payload into multi-label FQDN
        blob = struct.pack("!H", len(data)) + data
        b32 = _b32_encode(blob)
        labels = _chunk_labels(b32, max_label=56)
        fqdn = f"c00." + ".".join(labels) + f".{z}."
        if len(fqdn) > 254:
            raise ValueError("CNAME payload exceeds 253-byte FQDN limit")
        return [dns.rdata.from_text(dns.rdataclass.IN, rdtype, fqdn)]

    if rt == "MX":
        return [
            dns.rdata.from_text(dns.rdataclass.IN, rdtype, f"{10 + idx} {fqdn}")
            for idx, fqdn in _domain_encode_chunks("m", data, z)
        ]

    if rt == "NS":
        return [
            dns.rdata.from_text(dns.rdataclass.IN, rdtype, fqdn)
            for _, fqdn in _domain_encode_chunks("n", data, z)
        ]

    if rt == "SRV":
        return [
            dns.rdata.from_text(dns.rdataclass.IN, rdtype, f"{idx} 0 443 {fqdn}")
            for idx, fqdn in _domain_encode_chunks("s", data, z)
        ]

    if rt == "A":
        # Pack into RFC 6598 CGNAT 100.64.0.0/10 (100.<64+idx>.<b0>.<b1>) — never collides with 10.10.34.x
        blob = struct.pack("!H", len(data)) + data
        if len(blob) % 2 == 1:
            blob += b"\x00"
        records: List[dns.rdata.Rdata] = []
        for idx in range(0, len(blob) // 2):
            if idx >= 64:
                raise ValueError("A-record payload exceeds 64-record CGNAT packing ceiling")
            b0, b1 = blob[2 * idx], blob[2 * idx + 1]
            ip = f"100.{64 + idx}.{b0}.{b1}"
            records.append(dns.rdata.from_text(dns.rdataclass.IN, rdtype, ip))
        return records

    if rt == "AAAA":
        # Pack into fd4b:444e:<idx:04x>:<10 payload bytes> (10 bytes/record)
        blob = struct.pack("!H", len(data)) + data
        rem = len(blob) % 10
        if rem:
            blob += b"\x00" * (10 - rem)
        records = []
        for idx in range(0, len(blob) // 10):
            chunk = blob[10 * idx : 10 * (idx + 1)]
            raw16 = b"\xfd\x4b\x44\x4e" + struct.pack("!H", idx) + chunk
            ip6 = str(ipaddress.IPv6Address(raw16))
            records.append(dns.rdata.from_text(dns.rdataclass.IN, rdtype, ip6))
        return records

    if rt == "NULL":
        blob = struct.pack("!H", len(data)) + data
        return [dns.rdata.from_wire(dns.rdataclass.IN, rdtype, blob, 0, len(blob))]

    if rt == "CAA":
        blob = struct.pack("!H", len(data)) + data
        b32 = _b32_encode(blob)
        step = 160
        chunks = [b32[i : i + step] for i in range(0, max(1, len(b32)), step)]
        return [
            dns.rdata.from_text(dns.rdataclass.IN, rdtype, f'0 issue "v2.{idx:02x}.{ch}"')
            for idx, ch in enumerate(chunks)
        ]

    raise ValueError(f"Unhandled RR type: {rt}")


def decode_rr_payload(
    rr_type: str,
    rdatas: Sequence[dns.rdata.Rdata],
    zone: str = "t.kdn.local",
) -> bytes:
    """Decodes binary payload from `dns.rdata.Rdata` items for any of the 9 VayDNS RR types."""
    rt = rr_type.upper()
    if not rdatas:
        return b""

    if rt == "TXT":
        indexed: List[Tuple[int, str]] = []
        for rd in rdatas:
            s = b"".join(rd.strings).decode("ascii", errors="ignore")
            if ":" in s:
                hx, ch = s.split(":", 1)
                indexed.append((int(hx, 16), ch))
        indexed.sort(key=lambda t: t[0])
        blob = _b32_decode("".join(ch for _, ch in indexed))
        if len(blob) < 2:
            return b""
        n = struct.unpack("!H", blob[:2])[0]
        return blob[2 : 2 + n]

    if rt == "CNAME":
        return _domain_decode_chunks("c", [str(rd.target) for rd in rdatas], zone)

    if rt == "MX":
        return _domain_decode_chunks("m", [str(rd.exchange) for rd in rdatas], zone)

    if rt == "NS":
        return _domain_decode_chunks("n", [str(rd.target) for rd in rdatas], zone)

    if rt == "SRV":
        return _domain_decode_chunks("s", [str(rd.target) for rd in rdatas], zone)

    if rt == "A":
        pairs: List[Tuple[int, bytes]] = []
        for rd in rdatas:
            addr = str(rd.address)
            if addr in IRAN_SINKHOLE_IPS:
                raise CryptoError(f"Iran Filternet DNS sinkhole detected: {addr}")
            octets = [int(x) for x in addr.split(".")]
            if len(octets) == 4 and octets[0] == 100 and 64 <= octets[1] < 128:
                pairs.append((octets[1] - 64, bytes([octets[2], octets[3]])))
        if not pairs:
            return b""
        pairs.sort(key=lambda t: t[0])
        blob = b"".join(b for _, b in pairs)
        if len(blob) < 2:
            return b""
        n = struct.unpack("!H", blob[:2])[0]
        return blob[2 : 2 + n]

    if rt == "AAAA":
        chunks: List[Tuple[int, bytes]] = []
        for rd in rdatas:
            raw16 = ipaddress.IPv6Address(str(rd.address)).packed
            if raw16[:4] == b"\xfd\x4b\x44\x4e":
                idx = struct.unpack("!H", raw16[4:6])[0]
                chunks.append((idx, raw16[6:16]))
        if not chunks:
            return b""
        chunks.sort(key=lambda t: t[0])
        blob = b"".join(c for _, c in chunks)
        if len(blob) < 2:
            return b""
        n = struct.unpack("!H", blob[:2])[0]
        return blob[2 : 2 + n]

    if rt == "NULL":
        raw = bytes(rdatas[0].data)
        if len(raw) < 2:
            return b""
        n = struct.unpack("!H", raw[:2])[0]
        return raw[2 : 2 + n]

    if rt == "CAA":
        indexed_caa: List[Tuple[int, str]] = []
        for rd in rdatas:
            val = rd.value.decode("ascii", errors="ignore") if isinstance(rd.value, bytes) else str(rd.value)
            parts = val.split(".", 2)
            if len(parts) == 3 and parts[0] == "v2":
                indexed_caa.append((int(parts[1], 16), parts[2]))
        indexed_caa.sort(key=lambda t: t[0])
        blob = _b32_decode("".join(ch for _, ch in indexed_caa))
        if len(blob) < 2:
            return b""
        n = struct.unpack("!H", blob[:2])[0]
        return blob[2 : 2 + n]

    raise ValueError(f"Unsupported VayDNS RR type: {rr_type!r}")


# ---------------------------------------------------------------------------
# 2. Adaptive RR-Type Health & Rotation State Machine
# ---------------------------------------------------------------------------

@dataclass
class RRTypeHealth:
    rr_type: str
    successes: int = 0
    failures: int = 0
    consecutive_failures: int = 0
    sinkholes: int = 0
    blocked_until: float = 0.0
    ewma_rtt_ms: float = 40.0

    @property
    def is_available(self) -> bool:
        return time.monotonic() >= self.blocked_until


class RRTypeRotator:
    """Circuit-breaker RR-type selector that rotates away from DPI-blocked or sinkholed RR types."""

    def __init__(
        self,
        rr_order: Sequence[str] = VAYDNS_RR_TYPES,
        fail_threshold: int = 2,
        cooldown_sec: float = 15.0,
    ) -> None:
        order = [r.upper() for r in rr_order if r.upper() in VAYDNS_RR_TYPES]
        if not order:
            order = list(VAYDNS_RR_TYPES)
        self.rr_order: List[str] = order
        self.fail_threshold = max(1, fail_threshold)
        self.cooldown_sec = max(0.5, cooldown_sec)
        self.health: Dict[str, RRTypeHealth] = {r: RRTypeHealth(rr_type=r) for r in self.rr_order}
        self._active_idx: int = 0
        self.rotations: List[Dict[str, Any]] = []

    @property
    def current_rr(self) -> str:
        return self.rr_order[self._active_idx]

    def record_success(self, rr_type: str, rtt_ms: float) -> None:
        h = self.health.get(rr_type.upper())
        if not h:
            return
        h.successes += 1
        h.consecutive_failures = 0
        h.ewma_rtt_ms = 0.75 * h.ewma_rtt_ms + 0.25 * max(0.2, rtt_ms)

    def record_failure(self, rr_type: str, reason: str = "timeout", sinkhole: bool = False) -> str:
        rt = rr_type.upper()
        h = self.health.get(rt)
        if not h:
            return self.current_rr
        h.failures += 1
        h.consecutive_failures += 1
        if sinkhole:
            h.sinkholes += 1
        if sinkhole or h.consecutive_failures >= self.fail_threshold:
            h.blocked_until = time.monotonic() + self.cooldown_sec
            return self.rotate(reason=reason)
        return self.current_rr

    def rotate(self, reason: str = "dpi_block") -> str:
        prev = self.current_rr
        n = len(self.rr_order)
        for step in range(1, n + 1):
            cand_idx = (self._active_idx + step) % n
            cand = self.rr_order[cand_idx]
            if self.health[cand].is_available:
                self._active_idx = cand_idx
                self.rotations.append({
                    "ts": round(time.time(), 3),
                    "from_rr": prev,
                    "to_rr": cand,
                    "reason": reason,
                })
                return cand
        # All RR types in cooldown — advance by 1 anyway so we keep probing
        self._active_idx = (self._active_idx + 1) % n
        cand = self.current_rr
        self.rotations.append({
            "ts": round(time.time(), 3),
            "from_rr": prev,
            "to_rr": cand,
            "reason": f"{reason}_fallback_all_open",
        })
        return cand

    def snapshot(self) -> Dict[str, Any]:
        return {
            "active_rr": self.current_rr,
            "rotation_count": len(self.rotations),
            "rotations": list(self.rotations),
            "rr_health": {
                k: {
                    "successes": v.successes,
                    "failures": v.failures,
                    "sinkholes": v.sinkholes,
                    "available": v.is_available,
                    "ewma_rtt_ms": round(v.ewma_rtt_ms, 2),
                }
                for k, v in self.health.items()
            },
        }


# ---------------------------------------------------------------------------
# 3. NoizDNS Anti-Analysis Traffic Shaper & Statistical Stealth Auditor
# ---------------------------------------------------------------------------

@dataclass
class NoizDNSConfig:
    cover_ratio: float = 0.25
    min_jitter_ms: float = 2.0
    max_jitter_ms: float = 18.0
    pad_label_min: int = 4
    pad_label_max: int = 12
    max_qname_wire_bytes: int = 120
    cover_domains: Tuple[str, ...] = DEFAULT_COVER_DOMAINS
    seed: Optional[int] = None


class NoizDNSShaper:
    """
    Applies NoizDNS-style statistical noise (benign cover queries, variable-length
    decoy padding labels, and jittered inter-query timing) to defeat DNSTT traffic-
    analysis classifiers.
    """

    _BENIGN_WORDS: Tuple[str, ...] = (
        "cdn", "img", "api", "app", "web", "edge", "cache", "node",
        "media", "asset", "static", "cloud", "sync", "auth", "live", "gw",
    )

    def __init__(self, config: Optional[NoizDNSConfig] = None) -> None:
        self.config = config or NoizDNSConfig()
        self._rng = random.Random(self.config.seed)
        self.tunnel_queries: int = 0
        self.cover_queries: int = 0
        self.observed_qname_lens: List[int] = []
        self.observed_iats_ms: List[float] = []
        self._last_tx_ts: Optional[float] = None

    def shape_qname(self, payload: bytes, tunnel_domain: str, msg_type: str = "d") -> str:
        """
        Encodes `payload` into a tunnel QNAME and optionally appends a low-entropy
        decoy prefix label when within `max_qname_wire_bytes`.
        """
        base_qname = encode_qname(payload, tunnel_domain, msg_type=msg_type)
        # Keep the encoded QNAME decodable by placing decoy noise only when budget allows
        # using a reserved `z` decoy label prefix that `decode_noiz_qname` strips cleanly.
        budget = min(MAX_QNAME_LEN, self.config.max_qname_wire_bytes - 2) - len(base_qname)
        qname = base_qname
        if budget >= self.config.pad_label_min + 3:
            word = self._rng.choice(self._BENIGN_WORDS)
            max_extra = min(self.config.pad_label_max, budget - 3, MAX_LABEL_LEN - 2)
            if max_extra >= len(word):
                suffix_len = max(0, self._rng.randint(0, max_extra - len(word)))
                digits = "".join(self._rng.choices("0123456789", k=suffix_len))
                decoy_label = f"z-{word}{digits}"[:MAX_LABEL_LEN]
                candidate = f"{decoy_label}.{base_qname}"
                if len(candidate) <= MAX_QNAME_LEN and len(candidate) + 2 <= self.config.max_qname_wire_bytes:
                    qname = candidate
        self.tunnel_queries += 1
        self.observed_qname_lens.append(len(qname))
        return qname

    @staticmethod
    def decode_noiz_qname(qname: str, tunnel_domain: str) -> Tuple[str, bytes]:
        clean = qname.strip(".")
        if clean.lower().startswith("z-") and "." in clean:
            clean = clean.split(".", 1)[1]
        return decode_qname(clean, tunnel_domain)

    def should_emit_cover_query(self) -> bool:
        return self._rng.random() < max(0.0, min(0.8, self.config.cover_ratio))

    def build_cover_query(self) -> Tuple[str, str]:
        dom = self._rng.choice(self.config.cover_domains)
        sub = self._rng.choice(self._BENIGN_WORDS)
        num = self._rng.randint(1, 99)
        qname = f"{sub}{num}.{dom}"
        rr = self._rng.choice(("A", "AAAA"))
        self.cover_queries += 1
        self.observed_qname_lens.append(len(qname))
        return qname, rr

    def sample_jitter_ms(self) -> float:
        lo = max(0.0, self.config.min_jitter_ms)
        hi = max(lo, self.config.max_jitter_ms)
        # Mildly skewed distribution mimics real browser DNS bursts
        u = self._rng.random()
        val = lo + (hi - lo) * (u * u * 0.65 + u * 0.35)
        self.observed_iats_ms.append(val)
        return round(val, 2)


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = collections.Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def audit_dns_tunnel_stealth(
    qnames: Sequence[str],
    iats_ms: Sequence[float],
    cover_queries: int,
    tunnel_queries: int,
    rr_types_used: Sequence[str],
    tcp_fallback_available: bool = True,
) -> Dict[str, Any]:
    """
    Grades a DNS tunnel stream against statistical DNSTT/tunnel classifiers:
    - QNAME label Shannon entropy
    - Query length variance (fixed-length QNAMEs are an instant DPI giveaway)
    - Inter-arrival timing (IAT) coefficient of variation
    - Benign cover-query mixing ratio
    - Multi-RR diversity & TCP/53 resilience
    """
    entropies = [_shannon_entropy(q.split(".")[0]) for q in qnames if q]
    avg_entropy = sum(entropies) / len(entropies) if entropies else 0.0

    lens = [len(q) for q in qnames]
    mean_len = sum(lens) / len(lens) if lens else 0.0
    len_std = math.sqrt(sum((x - mean_len) ** 2 for x in lens) / len(lens)) if len(lens) > 1 else 0.0

    mean_iat = sum(iats_ms) / len(iats_ms) if iats_ms else 0.0
    iat_std = math.sqrt(sum((x - mean_iat) ** 2 for x in iats_ms) / len(iats_ms)) if len(iats_ms) > 1 else 0.0
    iat_cv = (iat_std / mean_iat) if mean_iat > 0 else 0.0

    total_q = max(1, tunnel_queries + cover_queries)
    cover_ratio = cover_queries / total_q
    unique_rrs = sorted(set(r.upper() for r in rr_types_used))

    score = 50
    if len_std >= 3.0:
        score += 15
    elif len_std >= 1.0:
        score += 8
    if iat_cv >= 0.25:
        score += 12
    elif iat_cv > 0.0:
        score += 6
    if cover_ratio >= 0.12:
        score += 10
    elif cover_ratio > 0.0:
        score += 5
    if len(unique_rrs) >= 2:
        score += 8
    if tcp_fallback_available:
        score += 5
    if avg_entropy > 4.6:
        score -= 8

    score = max(0, min(100, score))
    grade = "A+" if score >= 92 else "A" if score >= 82 else "B" if score >= 70 else "C"
    return {
        "score": score,
        "grade": grade,
        "avg_leading_label_entropy": round(avg_entropy, 3),
        "qname_length_std": round(len_std, 2),
        "iat_cv": round(iat_cv, 3),
        "cover_query_ratio": round(cover_ratio, 3),
        "unique_rr_types": unique_rrs,
        "tcp53_fallback_ready": tcp_fallback_available,
    }


# ---------------------------------------------------------------------------
# 4. Soar-Style Dual-Transport UDP/53 + RFC 1035 TCP/53 DNS Carrier
# ---------------------------------------------------------------------------

async def tcp_dns_exchange(
    query_wire: bytes,
    host: str,
    port: int,
    timeout: float = 2.0,
) -> Optional[bytes]:
    """RFC 1035 Section 4.2.2 TCP DNS exchange (2-byte big-endian length prefix)."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except Exception:
        return None
    try:
        writer.write(struct.pack("!H", len(query_wire)) + query_wire)
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        (resp_len,) = struct.unpack("!H", hdr)
        if resp_len <= 0 or resp_len > 65535:
            return None
        return await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
    except Exception:
        return None
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def udp_dns_exchange_raw(
    query_wire: bytes,
    host: str,
    port: int,
    timeout: float = 1.0,
) -> Optional[bytes]:
    """Ephemeral-socket async UDP DNS exchange."""
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            if not fut.done():
                fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not fut.done():
                fut.set_exception(exc)

    transport, _ = await loop.create_datagram_endpoint(_Proto, remote_addr=(host, port))
    try:
        transport.sendto(query_wire)
        return await asyncio.wait_for(fut, timeout=timeout)
    except Exception:
        return None
    finally:
        transport.close()


@dataclass
class VayDNSNoizConfig:
    remote_host: str = "127.0.0.1"
    udp_port: int = 53
    tcp_port: int = 53
    tunnel_domain: str = "t.kdn.local"
    rr_order: Tuple[str, ...] = VAYDNS_RR_TYPES
    enable_tcp_fallback: bool = True
    udp_fail_threshold: int = 2
    query_timeout: float = 0.8
    poll_interval: float = 0.015
    mtu_payload: int = 28
    noiz: NoizDNSConfig = field(default_factory=NoizDNSConfig)
    psk: bytes = b""
    preset: str = "iran-nin-survival"

    @classmethod
    def from_preset(
        cls,
        preset: str = "iran-nin-survival",
        remote_host: str = "127.0.0.1",
        udp_port: int = 53,
        tcp_port: int = 53,
        tunnel_domain: str = "t.kdn.local",
        psk: bytes = b"",
    ) -> "VayDNSNoizConfig":
        p = VAYDNS_NOIZ_PRESETS.get(preset, VAYDNS_NOIZ_PRESETS["iran-nin-survival"])
        return cls(
            remote_host=remote_host,
            udp_port=udp_port,
            tcp_port=tcp_port,
            tunnel_domain=tunnel_domain,
            rr_order=tuple(p["rr_order"]),
            enable_tcp_fallback=bool(p["enable_tcp_fallback"]),
            udp_fail_threshold=int(p["udp_fail_threshold"]),
            noiz=NoizDNSConfig(
                cover_ratio=float(p["noiz_cover_ratio"]),
                min_jitter_ms=float(p["min_jitter_ms"]),
                max_jitter_ms=float(p["max_jitter_ms"]),
                pad_label_min=int(p["pad_label_min"]),
                pad_label_max=int(p["pad_label_max"]),
                max_qname_wire_bytes=int(p["max_qname_wire_bytes"]),
            ),
            psk=psk,
            preset=preset,
        )


class _VayDNSSessionState:
    def __init__(self, sid: bytes, cipher: SessionCipher, mux: KDNMux) -> None:
        self.sid = sid
        self.cipher = cipher
        self.mux = mux
        self.rx_buf = bytearray()
        self.tx_queue: collections.deque[bytes] = collections.deque()
        self.last_seen = time.monotonic()


class VayDNSNoizServer(CarrierServer):
    """
    Dual-stack (UDP + RFC 1035 TCP) VayDNS v2 / NoizDNS + Soar authoritative server.
    Supports live fault injection (`blocked_rr_types`, `sinkhole_rr_types`, `drop_udp`)
    for deterministic chaos & failover testing.
    """

    carrier_type = "vaydns-noiz"

    def __init__(
        self,
        host: str = "127.0.0.1",
        udp_port: int = 0,
        tcp_port: int = 0,
        tunnel_domain: str = "t.kdn.local",
        server_keypair: Optional[KeyPair] = None,
        psk: bytes = b"",
        on_stream: Optional[Callable[[MuxStream], Awaitable[None]]] = None,
    ) -> None:
        self.host = host
        self.udp_port = udp_port
        self.tcp_port = tcp_port
        self.tunnel_domain = tunnel_domain.strip(".").lower()
        self.server_keypair = server_keypair or KeyPair.generate()
        self.psk = psk
        self.on_stream = on_stream

        self._udp_transport: Optional[asyncio.DatagramTransport] = None
        self._tcp_server: Optional[asyncio.AbstractServer] = None
        self.bound_udp_port: int = udp_port
        self.bound_tcp_port: int = tcp_port

        self._sessions: Dict[bytes, _VayDNSSessionState] = {}
        # Chaos / DPI fault injection toggles
        self.blocked_rr_types: Set[str] = set()
        self.sinkhole_rr_types: Set[str] = set()
        self.drop_udp: bool = False
        self.stats: Dict[str, int] = {
            "udp_queries": 0,
            "tcp_queries": 0,
            "cover_queries": 0,
            "rr_blocks_injected": 0,
            "sinkholes_injected": 0,
        }

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        server_ref = self

        class _UDPProto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
                if server_ref.drop_udp:
                    return
                server_ref.stats["udp_queries"] += 1
                resp = server_ref._handle_dns_wire(data)
                if resp and server_ref._udp_transport:
                    server_ref._udp_transport.sendto(resp, addr)

        self._udp_transport, _ = await loop.create_datagram_endpoint(
            _UDPProto, local_addr=(self.host, self.udp_port)
        )
        sock = self._udp_transport.get_extra_info("socket")
        if sock:
            self.bound_udp_port = sock.getsockname()[1]

        self._tcp_server = await asyncio.start_server(
            self._handle_tcp_client, self.host, self.tcp_port
        )
        if self._tcp_server.sockets:
            self.bound_tcp_port = self._tcp_server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        for st in list(self._sessions.values()):
            await st.mux.close()
        self._sessions.clear()
        if self._udp_transport:
            self._udp_transport.close()
            self._udp_transport = None
        if self._tcp_server:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None

    async def _handle_tcp_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                try:
                    hdr = await reader.readexactly(2)
                except asyncio.IncompleteReadError:
                    break
                (qlen,) = struct.unpack("!H", hdr)
                if qlen <= 0 or qlen > 65535:
                    break
                wire = await reader.readexactly(qlen)
                self.stats["tcp_queries"] += 1
                resp = self._handle_dns_wire(wire)
                if resp:
                    writer.write(struct.pack("!H", len(resp)) + resp)
                    await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    def _handle_dns_wire(self, wire: bytes) -> Optional[bytes]:
        try:
            req = dns.message.from_wire(wire)
        except Exception:
            return None
        if not req.question:
            return None

        q = req.question[0]
        qname = str(q.name).rstrip(".")
        rr_type = dns.rdatatype.to_text(q.rdtype).upper()

        # Benign NoizDNS cover query (outside tunnel_domain)
        if not qname.lower().endswith(self.tunnel_domain):
            self.stats["cover_queries"] += 1
            resp = dns.message.make_response(req)
            if q.rdtype == dns.rdatatype.AAAA:
                rrset = dns.rrset.from_text(q.name, 60, "IN", "AAAA", "2606:4700:4700::1111")
            else:
                rrset = dns.rrset.from_text(q.name, 60, "IN", "A", "185.143.232.10")
            resp.answer.append(rrset)
            return resp.to_wire()

        # Simulated DPI RR-type block (returns REFUSED / empty)
        if rr_type in self.blocked_rr_types:
            self.stats["rr_blocks_injected"] += 1
            resp = dns.message.make_response(req)
            resp.set_rcode(dns.rcode.REFUSED)
            return resp.to_wire()

        # Simulated Iran Filternet sinkhole injection
        if rr_type in self.sinkhole_rr_types:
            self.stats["sinkholes_injected"] += 1
            resp = dns.message.make_response(req)
            resp.answer.append(dns.rrset.from_text(q.name, 30, "IN", "A", "10.10.34.36"))
            return resp.to_wire()

        try:
            msg_type, raw_payload = NoizDNSShaper.decode_noiz_qname(qname, self.tunnel_domain)
        except Exception:
            resp = dns.message.make_response(req)
            resp.set_rcode(dns.rcode.NXDOMAIN)
            return resp.to_wire()

        reply_payload = self._process_tunnel_message(msg_type, raw_payload)
        resp = dns.message.make_response(req)
        resp.flags |= dns.flags.AA

        if reply_payload is not None and rr_type in VAYDNS_RR_TYPES:
            rdatas = encode_rr_payload(rr_type, reply_payload, zone=self.tunnel_domain)
            rrset = dns.rrset.RRset(q.name, dns.rdataclass.IN, q.rdtype)
            for rd in rdatas:
                rrset.add(rd, ttl=15)
            resp.answer.append(rrset)
        return resp.to_wire()

    def _process_tunnel_message(self, msg_type: str, payload: bytes) -> Optional[bytes]:
        if msg_type == "h":
            # Handshake: payload = client_hello (96 bytes? Too big for 101B QNAME, so chunked!)
            # Format: [sid(4)][seq(1)][total(1)][chunk...]
            if len(payload) < 6:
                return b""
            sid = payload[:4]
            seq, total = payload[4], payload[5]
            chunk = payload[6:]
            hs_key = b"hs:" + sid
            buf_map: Dict[int, bytes] = getattr(self, "_hs_parts", {}).setdefault(hs_key, {})
            if not hasattr(self, "_hs_parts"):
                self._hs_parts = {hs_key: buf_map}
            buf_map[seq] = chunk
            if len(buf_map) < total:
                return b"PART:" + bytes([seq])
            full_hello = b"".join(buf_map[i] for i in range(total))
            self._hs_parts.pop(hs_key, None)
            try:
                hs = NoiseHandshake(psk=self.psk or b"kdn-default-community-psk-v1")
                server_reply, cipher, _meta = hs.process_client_hello(
                    self.server_keypair, full_hello
                )
            except Exception:
                return b"ERR"

            async def _send_frame(frame: bytes, _sid: bytes = sid) -> None:
                st = self._sessions.get(_sid)
                if st:
                    encrypted = st.cipher.encrypt_frame(frame)
                    # Chunk downlink into <= 48-byte slices (fits all 9 RR types including CNAME & A)
                    wire_pkt = struct.pack("!H", len(encrypted)) + encrypted
                    for off in range(0, len(wire_pkt), 48):
                        st.tx_queue.append(wire_pkt[off : off + 48])

            mux = KDNMux(send_raw_fn=_send_frame, is_client=False, on_incoming_stream=self.on_stream)
            st = _VayDNSSessionState(sid=sid, cipher=cipher, mux=mux)
            # Chunk server_reply into <= 44-byte slices so even CNAME/A can carry it
            rep_chunks = [server_reply[i : i + 44] for i in range(0, len(server_reply), 44)]
            st.hs_reply_chunks = rep_chunks  # type: ignore[attr-defined]
            self._sessions[sid] = st
            return b"OK:" + bytes([len(rep_chunks)]) + rep_chunks[0]

        if msg_type == "d":
            if len(payload) < 4:
                return b""
            sid = payload[:4]
            chunk = payload[4:]
            st = self._sessions.get(sid)
            if not st:
                return b""
            st.last_seen = time.monotonic()
            if chunk:
                st.rx_buf.extend(chunk)
                self._drain_rx_frames(st)
            if st.tx_queue:
                return st.tx_queue.popleft()
            return b""

        if msg_type == "r":
            if len(payload) < 5:
                return b""
            sid = payload[:4]
            idx = payload[4]
            st = self._sessions.get(sid)
            chunks = getattr(st, "hs_reply_chunks", None) if st else None
            if not chunks or idx >= len(chunks):
                return b""
            return chunks[idx]

        if msg_type == "p":
            if len(payload) < 4:
                return b""
            sid = payload[:4]
            st = self._sessions.get(sid)
            if not st:
                return b""
            st.last_seen = time.monotonic()
            if st.tx_queue:
                return st.tx_queue.popleft()
            return b""

        return b""

    def _drain_rx_frames(self, st: _VayDNSSessionState) -> None:
        while len(st.rx_buf) >= 2:
            (frame_len,) = struct.unpack("!H", st.rx_buf[:2])
            if len(st.rx_buf) < 2 + frame_len:
                break
            encrypted = bytes(st.rx_buf[2 : 2 + frame_len])
            del st.rx_buf[: 2 + frame_len]
            try:
                plain = st.cipher.decrypt_frame(encrypted)
                asyncio.get_running_loop().create_task(st.mux.feed_data(plain))
            except Exception:
                break


class VayDNSNoizClient(CarrierClient):
    """
    KDN-VayDNS v2 / NoizDNS + Soar client with:
    - Dynamic 9-RR-type rotation on DPI block / Iran sinkhole poisoning
    - Automatic UDP/53 -> RFC 1035 TCP/53 fallback
    - NoizDNS decoy padding, cover queries, and jittered timing
    """

    carrier_type = "vaydns-noiz"

    def __init__(
        self,
        config: VayDNSNoizConfig,
        server_static_pubkey: bytes,
    ) -> None:
        self.config = config
        self.server_static_pubkey = server_static_pubkey
        self.rotator = RRTypeRotator(rr_order=config.rr_order)
        self.shaper = NoizDNSShaper(config=config.noiz)
        self.active_transport: str = "udp"
        self._udp_consecutive_failures: int = 0
        self.tcp_fallbacks: int = 0
        self.rr_types_used: List[str] = []
        self.qnames_sent: List[str] = []
        self._poll_task: Optional[asyncio.Task[None]] = None
        self._rx_buf = bytearray()
        self._cipher: Optional[SessionCipher] = None
        self._mux: Optional[KDNMux] = None
        self._sid: bytes = b""
        self._closed: bool = False
        self._exchange_lock = asyncio.Lock()

    async def _send_dns_once(self, qname: str, rr_type: str) -> Tuple[Optional[dns.message.Message], float]:
        rdtype = dns.rdatatype.from_text(rr_type)
        query = dns.message.make_query(qname, rdtype, use_edns=True, payload=1232)
        wire = query.to_wire()
        t0 = time.monotonic()

        resp_wire: Optional[bytes] = None
        if self.active_transport == "udp":
            resp_wire = await udp_dns_exchange_raw(
                wire, self.config.remote_host, self.config.udp_port, timeout=self.config.query_timeout
            )
            if resp_wire is None:
                self._udp_consecutive_failures += 1
                if (
                    self.config.enable_tcp_fallback
                    and self._udp_consecutive_failures >= self.config.udp_fail_threshold
                ):
                    self.active_transport = "tcp"
                    self.tcp_fallbacks += 1
                    resp_wire = await tcp_dns_exchange(
                        wire, self.config.remote_host, self.config.tcp_port, timeout=self.config.query_timeout * 2
                    )
            else:
                self._udp_consecutive_failures = 0
                try:
                    parsed_tmp = dns.message.from_wire(resp_wire)
                    if (parsed_tmp.flags & dns.flags.TC) and self.config.enable_tcp_fallback:
                        self.active_transport = "tcp"
                        self.tcp_fallbacks += 1
                        resp_wire = await tcp_dns_exchange(
                            wire, self.config.remote_host, self.config.tcp_port, timeout=self.config.query_timeout * 2
                        )
                except Exception:
                    pass
        else:
            resp_wire = await tcp_dns_exchange(
                wire, self.config.remote_host, self.config.tcp_port, timeout=self.config.query_timeout * 2
            )

        rtt_ms = (time.monotonic() - t0) * 1000.0
        if not resp_wire:
            return None, rtt_ms
        try:
            return dns.message.from_wire(resp_wire), rtt_ms
        except Exception:
            return None, rtt_ms

    async def _exchange_tunnel_payload(self, msg_type: str, payload: bytes) -> bytes:
        async with self._exchange_lock:
            # Optional NoizDNS cover query
            if self.shaper.should_emit_cover_query():
                cov_q, cov_rr = self.shaper.build_cover_query()
                self.qnames_sent.append(cov_q)
                await self._send_dns_once(cov_q, cov_rr)

            jitter_ms = self.shaper.sample_jitter_ms()
            if jitter_ms > 0:
                await asyncio.sleep(min(jitter_ms, 5.0) / 1000.0)

            max_attempts = len(self.rotator.rr_order) + 2
            for _ in range(max_attempts):
                rr_type = self.rotator.current_rr
                qname = self.shaper.shape_qname(payload, self.config.tunnel_domain, msg_type=msg_type)
                self.qnames_sent.append(qname)
                resp, rtt_ms = await self._send_dns_once(qname, rr_type)
                if resp is None:
                    self.rotator.record_failure(rr_type, reason="timeout")
                    continue

                if resp.rcode() != dns.rcode.NOERROR:
                    self.rotator.record_failure(rr_type, reason=f"rcode_{dns.rcode.to_text(resp.rcode())}")
                    continue

                # Inspect answer section for Iran Filternet sinkhole A records
                sinkholed = False
                matched_rdatas: List[dns.rdata.Rdata] = []
                want_rdtype = dns.rdatatype.from_text(rr_type)
                for rrset in resp.answer:
                    if rrset.rdtype == dns.rdatatype.A:
                        for rd in rrset:
                            if str(rd.address) in IRAN_SINKHOLE_IPS:
                                sinkholed = True
                    if rrset.rdtype == want_rdtype:
                        matched_rdatas.extend(list(rrset))

                if sinkholed:
                    self.rotator.record_failure(rr_type, reason="iran_sinkhole_10_10_34", sinkhole=True)
                    continue

                try:
                    decoded = decode_rr_payload(rr_type, matched_rdatas, zone=self.config.tunnel_domain)
                except CryptoError:
                    self.rotator.record_failure(rr_type, reason="sinkhole_decode", sinkhole=True)
                    continue

                self.rotator.record_success(rr_type, rtt_ms)
                self.rr_types_used.append(rr_type)
                return decoded

            raise RuntimeError("All VayDNS RR types and UDP/TCP transports failed")

    async def connect(self) -> CarrierSession:
        self._sid = secrets.token_bytes(4)
        hs = NoiseHandshake(psk=self.config.psk or b"kdn-default-community-psk-v1")
        client_hello, hs_state = hs.create_client_hello(
            self.server_static_pubkey, meta=b"KDN/2.42", min_pad=4, max_pad=12
        )

        # Split client_hello into small chunks (18 bytes) so every QNAME respects 101B clamp
        chunk_sz = 18
        parts = [client_hello[i : i + chunk_sz] for i in range(0, len(client_hello), chunk_sz)]
        total = len(parts)
        server_reply_chunks: List[bytes] = []
        reply_total = 0
        for idx, part in enumerate(parts):
            wire_part = self._sid + bytes([idx, total]) + part
            ans = await self._exchange_tunnel_payload("h", wire_part)
            if ans.startswith(b"OK:") and len(ans) >= 4:
                reply_total = ans[3]
                server_reply_chunks.append(ans[4:])

        if not server_reply_chunks or reply_total < 1:
            raise CryptoError("VayDNSNoiz handshake did not receive server reply")

        for ridx in range(1, reply_total):
            chunk = await self._exchange_tunnel_payload("r", self._sid + bytes([ridx]))
            server_reply_chunks.append(chunk)

        server_reply_raw = b"".join(server_reply_chunks)
        self._cipher = hs.finalize_client_handshake(hs_state, server_reply_raw)
        metrics = CarrierMetrics(carrier_name="vaydns-noiz")

        async def _send_frame(frame: bytes) -> None:
            if not self._cipher or self._closed:
                return
            enc = self._cipher.encrypt_frame(frame)
            wire_pkt = struct.pack("!H", len(enc)) + enc
            mtu = max(12, min(self.config.mtu_payload, 36))
            for off in range(0, len(wire_pkt), mtu):
                piece = wire_pkt[off : off + mtu]
                down = await self._exchange_tunnel_payload("d", self._sid + piece)
                metrics.bytes_tx += len(piece)
                metrics.packets_tx += 1
                if down:
                    metrics.bytes_rx += len(down)
                    metrics.packets_rx += 1
                    self._feed_downlink(down)

        self._mux = KDNMux(send_raw_fn=_send_frame, is_client=True)
        self._poll_task = asyncio.create_task(self._poll_loop(metrics))

        async def _close_cb() -> None:
            self._closed = True
            if self._poll_task:
                self._poll_task.cancel()
                try:
                    await self._poll_task
                except asyncio.CancelledError:
                    pass

        return CarrierSession(
            carrier_id=f"vaydns-noiz:{self._sid.hex()}",
            carrier_type="vaydns-noiz",
            mux=self._mux,
            cipher=self._cipher,
            metrics=metrics,
            close_cb=_close_cb,
        )

    def _feed_downlink(self, chunk: bytes) -> None:
        self._rx_buf.extend(chunk)
        while len(self._rx_buf) >= 2:
            (flen,) = struct.unpack("!H", self._rx_buf[:2])
            if len(self._rx_buf) < 2 + flen:
                break
            enc = bytes(self._rx_buf[2 : 2 + flen])
            del self._rx_buf[: 2 + flen]
            if self._cipher and self._mux:
                try:
                    plain = self._cipher.decrypt_frame(enc)
                    asyncio.get_running_loop().create_task(self._mux.feed_data(plain))
                except Exception:
                    break

    async def _poll_loop(self, metrics: CarrierMetrics) -> None:
        while not self._closed:
            try:
                down = await self._exchange_tunnel_payload("p", self._sid)
                if down:
                    metrics.bytes_rx += len(down)
                    metrics.packets_rx += 1
                    self._feed_downlink(down)
                    continue
            except asyncio.CancelledError:
                break
            except Exception:
                pass
            await asyncio.sleep(self.config.poll_interval)

    def telemetry_snapshot(self) -> Dict[str, Any]:
        stealth = audit_dns_tunnel_stealth(
            qnames=self.qnames_sent,
            iats_ms=self.shaper.observed_iats_ms,
            cover_queries=self.shaper.cover_queries,
            tunnel_queries=self.shaper.tunnel_queries,
            rr_types_used=self.rr_types_used,
            tcp_fallback_available=self.config.enable_tcp_fallback,
        )
        return {
            "active_transport": self.active_transport,
            "tcp_fallbacks": self.tcp_fallbacks,
            "rotator": self.rotator.snapshot(),
            "stealth_audit": stealth,
        }


# ---------------------------------------------------------------------------
# 5. Cross-Platform Bundle Synthesizer (Windows, Linux, Rooted Android su)
# ---------------------------------------------------------------------------

def synthesize_vaydns_noiz_bundle(
    preset: str = "iran-nin-survival",
    platform: str = "linux",
    tunnel_domain: str = "t.kdn.local",
    resolver_ip: str = "178.22.122.100",
    port: int = 53,
) -> Dict[str, Any]:
    """Synthesizes OS-specific deployment & rollback commands for Windows, Linux, and Rooted Android (su)."""
    plat = platform.lower()
    if plat not in ("windows", "linux", "android"):
        raise ValueError(f"Unsupported platform {platform!r}; expected windows, linux, or android")
    p = VAYDNS_NOIZ_PRESETS.get(preset, VAYDNS_NOIZ_PRESETS["iran-nin-survival"])

    if plat == "windows":
        apply_cmds = [
            f'netsh advfirewall firewall add rule name="KDN-VayDNS-UDP53" dir=out action=allow protocol=UDP remoteport={port}',
            f'netsh advfirewall firewall add rule name="KDN-VayDNS-TCP53" dir=out action=allow protocol=TCP remoteport={port}',
            f'powershell -Command "Add-DnsClientNrptRule -Namespace \'.{tunnel_domain}\' -NameServers \'{resolver_ip}\'"',
        ]
        rollback_cmds = [
            'netsh advfirewall firewall delete rule name="KDN-VayDNS-UDP53"',
            'netsh advfirewall firewall delete rule name="KDN-VayDNS-TCP53"',
            f'powershell -Command "Get-DnsClientNrptRule | Where-Object Namespace -eq \'.{tunnel_domain}\' | Remove-DnsClientNrptRule -Force"',
        ]
        requires_root = False
    elif plat == "linux":
        apply_cmds = [
            f"sudo nft add rule inet kdn_filter output udp dport {port} ip daddr {resolver_ip} accept",
            f"sudo nft add rule inet kdn_filter output tcp dport {port} ip daddr {resolver_ip} accept",
            f"sudo resolvectl domain kdn0 ~{tunnel_domain}",
        ]
        rollback_cmds = [
            "sudo nft flush chain inet kdn_filter output",
            "sudo resolvectl revert kdn0",
        ]
        requires_root = False
    else:  # Rooted Android (su)
        apply_cmds = [
            "su -c 'settings put global private_dns_mode off'",
            f"su -c 'iptables -I OUTPUT 1 -p udp --dport {port} -d {resolver_ip} -j ACCEPT'",
            f"su -c 'iptables -I OUTPUT 2 -p tcp --dport {port} -d {resolver_ip} -j ACCEPT'",
            "su -c 'ip rule add fwmark 0x242 table 242 pref 8950'",
        ]
        rollback_cmds = [
            f"su -c 'iptables -D OUTPUT -p udp --dport {port} -d {resolver_ip} -j ACCEPT'",
            f"su -c 'iptables -D OUTPUT -p tcp --dport {port} -d {resolver_ip} -j ACCEPT'",
            "su -c 'ip rule del fwmark 0x242 table 242 pref 8950'",
            "su -c 'settings put global private_dns_mode opportunistic'",
        ]
        requires_root = True

    return {
        "schema_version": VAYDNS_NOIZ_SCHEMA_VERSION,
        "proto_version": VAYDNS_NOIZ_PROTO_VERSION,
        "preset": preset,
        "platform": plat,
        "requires_root_su": requires_root,
        "tunnel_domain": tunnel_domain,
        "resolver": f"{resolver_ip}:{port}",
        "rr_order": list(p["rr_order"]),
        "enable_tcp_fallback": bool(p["enable_tcp_fallback"]),
        "max_qname_wire_bytes": int(p["max_qname_wire_bytes"]),
        "noiz_cover_ratio": float(p["noiz_cover_ratio"]),
        "apply_commands": apply_cmds,
        "rollback_commands": rollback_cmds,
    }


# ---------------------------------------------------------------------------
# 6. End-to-End Live Self-Test (9 RR Types + Live TXT Block + UDP->TCP Fallback)
# ---------------------------------------------------------------------------

async def run_live_vaydns_noiz_self_test(
    preset: str = "iran-nin-survival",
    platform: str = "linux",
) -> Dict[str, Any]:
    """
    Runs a real loopback end-to-end verification of KDN-VayDNS v2 / NoizDNS + Soar:
      1. Verifies all 9 VayDNS RR types encode/decode binary payloads byte-for-byte.
      2. Connects encrypted `Noise_NK+PSK` + `KDNMux` tunnel over UDP/53 (`TXT`).
      3. Injects live `TXT` block + `CAA` Iran `10.10.34.36` sinkhole poisoning and verifies
         automatic RR-type rotation (`TXT -> CAA (sinkholed) -> SRV`) with live encrypted echo.
      4. Injects total UDP/53 blackout (`drop_udp=True`) and verifies automatic Soar-style
         RFC 1035 TCP/53 fallback with live encrypted echo intact.
      5. Runs NoizDNS statistical stealth audit and synthesizes OS deployment bundle.
    """
    from kdn.apps import KDNExitDispatcher

    # Stage 0: Verify all 9 RR types byte-for-byte
    sample_payload = b"KDN-v242-VayDNS-9RR-verify-\x00\xff\x13\x37"
    rr_codec_results: Dict[str, bool] = {}
    for rr in VAYDNS_RR_TYPES:
        rdatas = encode_rr_payload(rr, sample_payload, zone="t.kdn.local")
        decoded = decode_rr_payload(rr, rdatas, zone="t.kdn.local")
        rr_codec_results[rr] = (decoded == sample_payload)

    srv_kp = KeyPair.generate()
    disp = KDNExitDispatcher()
    psk = b"kdn-vaydns-noiz-selftest-psk"
    srv = VayDNSNoizServer(
        host="127.0.0.1",
        udp_port=0,
        tcp_port=0,
        tunnel_domain="t.kdn.local",
        server_keypair=srv_kp,
        psk=psk,
        on_stream=disp.handle_stream,
    )
    await srv.start()
    try:
        cfg = VayDNSNoizConfig.from_preset(
            preset=preset,
            remote_host="127.0.0.1",
            udp_port=srv.bound_udp_port,
            tcp_port=srv.bound_tcp_port,
            tunnel_domain="t.kdn.local",
            psk=psk,
        )
        cfg.query_timeout = 0.25
        cfg.noiz.seed = 2420
        cli = VayDNSNoizClient(cfg, server_static_pubkey=srv_kp.public_bytes)
        sess = await cli.connect()
        try:
            # Stage 1: Baseline UDP + TXT encrypted echo
            st1 = await sess.open_stream("subsys:echo")
            msg1 = b"stage1-udp-txt-ok"
            await st1.write(msg1)
            echo1 = await asyncio.wait_for(st1.read(), timeout=4.0)
            await st1.close()
            stage1_ok = (echo1 == msg1)

            # Stage 2: Inject TXT DPI block + CAA Iran sinkhole -> auto-rotate to SRV
            srv.blocked_rr_types.add("TXT")
            srv.sinkhole_rr_types.add("CAA")
            st2 = await sess.open_stream("subsys:echo")
            msg2 = b"stage2-rr-rotated-ok"
            await st2.write(msg2)
            echo2 = await asyncio.wait_for(st2.read(), timeout=5.0)
            await st2.close()
            stage2_ok = (echo2 == msg2) and (cli.rotator.current_rr not in ("TXT", "CAA"))

            # Stage 3: Inject total UDP/53 blackout -> Soar RFC 1035 TCP/53 fallback
            srv.drop_udp = True
            st3 = await sess.open_stream("subsys:echo")
            msg3 = b"stage3-tcp53-fallback-ok"
            await st3.write(msg3)
            echo3 = await asyncio.wait_for(st3.read(), timeout=6.0)
            await st3.close()
            stage3_ok = (echo3 == msg3) and (cli.active_transport == "tcp") and (cli.tcp_fallbacks >= 1)

            telem = cli.telemetry_snapshot()
        finally:
            await sess.close()
    finally:
        await srv.stop()

    bundle = synthesize_vaydns_noiz_bundle(preset=preset, platform=platform)
    all_ok = (
        all(rr_codec_results.values())
        and stage1_ok
        and stage2_ok
        and stage3_ok
    )
    return {
        "schema_version": VAYDNS_NOIZ_SCHEMA_VERSION,
        "ok": all_ok,
        "preset": preset,
        "platform": platform,
        "all_9_rr_types_verified": all(rr_codec_results.values()),
        "rr_codec_results": rr_codec_results,
        "stage1_udp_txt_ok": stage1_ok,
        "stage2_rr_rotation_ok": stage2_ok,
        "stage3_tcp53_fallback_ok": stage3_ok,
        "final_active_rr": telem["rotator"]["active_rr"],
        "final_transport": telem["active_transport"],
        "tcp_fallbacks": telem["tcp_fallbacks"],
        "rotations": telem["rotator"]["rotations"],
        "server_stats": dict(srv.stats),
        "stealth_audit": telem["stealth_audit"],
        "platform_plan": bundle,
    }
