"""
KDN-Hysteria2 — QUIC/HTTP3 Masquerade, Salamander & Gecko Obfuscation, Brutal Congestion & Port Hopping
========================================================================================================

Implements Project KDN's 10th covert carrier grounded in the Hysteria 2 (`v2.13+` / `v2.14`) protocol
specification (`https://v2.hysteria.network/docs/developers/Protocol/`) and designed to survive Iran's
2025–2026 hybrid throttling model (artificial latency, systematic UDP packet loss, and per-port UDP
throttling):

1. **Salamander Obfuscation (`[8B Salt][Payload ^ BLAKE2b-256(key + salt)]`)**:
   - Scrambles every UDP datagram into uniform random bytes with zero QUIC header fingerprint.
2. **Gecko Obfuscation (Handshake Fragmentation over Salamander)**:
   - Splits QUIC long-header packets (`first_byte & 0x80 != 0`) into `2..8` randomly-sized,
     randomly-padded Gecko frames (`0x80 | msgID | chunkIdx:4|totalChunks:4 | padLen(2B) | pad | chunk`)
     before Salamander encryption, while passing short-header packets through unchanged.
3. **HTTP/3 Masquerading (`POST /auth` -> `233 HyOK`)**:
   - Authenticates clients via `Hysteria-Auth`, `Hysteria-CC-RX`, and `Hysteria-Padding`; returns
     a standard HTTP/3 decoy response (`404 Not Found` / reverse-proxy HTML) to unauthorized active probes.
4. **Brutal Congestion Control**:
   - Fixed-rate loss-compensated pacing (`target_bps / max(0.2, 1 - loss_rate)`) that sustains
     throughput across 15–40% artificial ISP UDP drop windows without collapsing like TCP/BBR.
5. **Random-Interval UDP Port Hopping & Cross-Platform Config Synthesizer**:
   - Multi-port/range parsing (`443,8443,20000-50000`), `minHopInterval >= 5s`, `hysteria2://` URI,
     client/server YAML synthesis, and deployment commands for Windows, Linux (`nftables`/`iptables`
     port-range DNAT), and Rooted Android (`su` / Magisk).
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import random
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlencode

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream, PacketARQSession

SUPPORTED_OBFS_MODES = ("none", "salamander", "gecko")
SUPPORTED_MASQUERADE_MODES = ("string", "file", "proxy")

# Wire packet types (high bit 0x80 = long-header handshake, cleared = short-header data)
HY2_PKT_H3_AUTH_REQ = 0x81
HY2_PKT_H3_AUTH_RESP = 0x82
HY2_PKT_NOISE_INIT = 0x83
HY2_PKT_NOISE_RESP = 0x84
HY2_PKT_DATA = 0x41  # short-header (high bit 0x80 clear)
HY2_PKT_ACK = 0x42   # short-header (high bit 0x80 clear)

GECKO_FLAG_FRAGMENT = 0x80


# ---------------------------------------------------------------------------
# 1. Salamander & Gecko Obfuscation (Spec-Accurate Hysteria 2 Wire Format)
# ---------------------------------------------------------------------------


class SalamanderObfuscator:
    """Implements Hysteria 2 Salamander obfuscation: [8B salt][payload ^ BLAKE2b-256(key + salt)]."""

    SALT_LEN = 8

    def __init__(self, password: str | bytes) -> None:
        self.key = password.encode("utf-8") if isinstance(password, str) else bytes(password)
        if not self.key:
            raise ValueError("Salamander password must be non-empty")

    def _keystream(self, salt: bytes) -> bytes:
        return hashlib.blake2b(self.key + salt, digest_size=32).digest()

    def obfuscate(self, payload: bytes, *, salt: Optional[bytes] = None) -> bytes:
        s = salt if salt is not None else os.urandom(self.SALT_LEN)
        if len(s) != self.SALT_LEN:
            raise ValueError(f"Salamander salt must be {self.SALT_LEN} bytes")
        digest = self._keystream(s)
        out = bytearray(self.SALT_LEN + len(payload))
        out[: self.SALT_LEN] = s
        for i, b in enumerate(payload):
            out[self.SALT_LEN + i] = b ^ digest[i % 32]
        return bytes(out)

    def deobfuscate(self, datagram: bytes) -> Optional[bytes]:
        if len(datagram) <= self.SALT_LEN:
            return None
        salt = datagram[: self.SALT_LEN]
        body = datagram[self.SALT_LEN :]
        digest = self._keystream(salt)
        out = bytearray(len(body))
        for i, b in enumerate(body):
            out[i] = b ^ digest[i % 32]
        return bytes(out)


class GeckoObfuscator:
    """
    Implements Hysteria 2 Gecko obfuscation wrapping Salamander:
      - Short-header packets (first_byte & 0x80 == 0): sent as-is through Salamander.
      - Long-header packets (first_byte & 0x80 != 0): split into 2..8 Gecko fragments:
        [1B flags=0x80][1B msgID][1B chunkIdx:4|totalChunks:4][2B padLen BE][padding][chunk]
        each independently Salamander-obfuscated.
    """

    def __init__(
        self,
        password: str | bytes,
        min_fragments: int = 2,
        max_fragments: int = 4,
        min_pad: int = 8,
        max_pad: int = 48,
        seed: Optional[int] = None,
    ) -> None:
        if not (2 <= min_fragments <= max_fragments <= 8):
            raise ValueError("Gecko totalChunks must satisfy 2 <= min_fragments <= max_fragments <= 8")
        self.salamander = SalamanderObfuscator(password)
        self.min_fragments = min_fragments
        self.max_fragments = max_fragments
        self.min_pad = max(0, min_pad)
        self.max_pad = max(self.min_pad, max_pad)
        self._rng = random.Random(seed)
        self._msg_id = self._rng.randint(0, 255)

    def encode_datagrams(self, packet: bytes) -> List[bytes]:
        if not packet:
            return []
        # Short-header packets bypass Gecko fragmentation
        if (packet[0] & GECKO_FLAG_FRAGMENT) == 0:
            return [self.salamander.obfuscate(packet)]

        max_possible = min(self.max_fragments, max(2, len(packet)))
        min_possible = min(self.min_fragments, max_possible)
        total_chunks = self._rng.randint(min_possible, max_possible)
        msg_id = self._msg_id
        self._msg_id = (self._msg_id + 1) & 0xFF

        # Compute split boundaries across packet
        if len(packet) < total_chunks:
            total_chunks = max(2, len(packet))
        cut_points = sorted(self._rng.sample(range(1, len(packet)), total_chunks - 1))
        bounds = [0] + cut_points + [len(packet)]

        frames: List[bytes] = []
        for idx in range(total_chunks):
            chunk = packet[bounds[idx] : bounds[idx + 1]]
            pad_len = self._rng.randint(self.min_pad, self.max_pad)
            padding = os.urandom(pad_len)
            idx_total = ((idx & 0x0F) << 4) | (total_chunks & 0x0F)
            gecko_hdr = struct.pack("!BBBH", GECKO_FLAG_FRAGMENT, msg_id, idx_total, pad_len)
            frames.append(self.salamander.obfuscate(gecko_hdr + padding + chunk))
        return frames


class GeckoReassembler:
    """Bounded per-source Gecko fragment reassembler with TTL & consistency validation."""

    def __init__(
        self,
        password: str | bytes,
        max_per_source: int = 32,
        max_total: int = 256,
        ttl_sec: float = 5.0,
    ) -> None:
        self.salamander = SalamanderObfuscator(password)
        self.max_per_source = max_per_source
        self.max_total = max_total
        self.ttl_sec = ttl_sec
        # (source_key, msg_id) -> {"total": int, "chunks": Dict[int, bytes], "ts": float}
        self._buffers: Dict[Tuple[str, int], Dict[str, Any]] = {}
        self.fragments_received = 0
        self.packets_reassembled = 0
        self.malformed_dropped = 0

    def _evict_expired(self, now: float) -> None:
        expired = [k for k, v in self._buffers.items() if (now - v["ts"]) > self.ttl_sec]
        for k in expired:
            del self._buffers[k]

    def decode_datagram(self, datagram: bytes, source_key: str = "default") -> Optional[bytes]:
        raw = self.salamander.deobfuscate(datagram)
        if not raw:
            self.malformed_dropped += 1
            return None
        # Short-header passthrough
        if (raw[0] & GECKO_FLAG_FRAGMENT) == 0:
            return raw

        if len(raw) < 5:
            self.malformed_dropped += 1
            return None
        flags, msg_id, idx_total, pad_len = struct.unpack("!BBBH", raw[:5])
        if flags != GECKO_FLAG_FRAGMENT:
            self.malformed_dropped += 1
            return None
        chunk_idx = (idx_total >> 4) & 0x0F
        total_chunks = idx_total & 0x0F
        if not (2 <= total_chunks <= 8) or chunk_idx >= total_chunks:
            self.malformed_dropped += 1
            return None
        if 5 + pad_len > len(raw):
            self.malformed_dropped += 1
            return None
        chunk = raw[5 + pad_len :]

        now = time.monotonic()
        self._evict_expired(now)

        key = (source_key, msg_id)
        entry = self._buffers.get(key)
        if entry is None:
            src_count = sum(1 for k in self._buffers if k[0] == source_key)
            if src_count >= self.max_per_source or len(self._buffers) >= self.max_total:
                self.malformed_dropped += 1
                return None
            entry = {"total": total_chunks, "chunks": {}, "ts": now}
            self._buffers[key] = entry
        elif entry["total"] != total_chunks or chunk_idx in entry["chunks"]:
            # Inconsistent totalChunks or duplicate fragment -> drop
            self.malformed_dropped += 1
            return None

        entry["chunks"][chunk_idx] = chunk
        entry["ts"] = now
        self.fragments_received += 1

        if len(entry["chunks"]) == total_chunks:
            del self._buffers[key]
            self.packets_reassembled += 1
            return b"".join(entry["chunks"][i] for i in range(total_chunks))
        return None


# ---------------------------------------------------------------------------
# 2. HTTP/3 Masquerade Auth (`POST /auth` -> `233 HyOK` or Decoy Fallback)
# ---------------------------------------------------------------------------


def build_h3_auth_request(
    auth_password: str,
    cc_rx_bps: int = 12_500_000,
    host: str = "hysteria",
    padding_len: int = 32,
) -> Dict[str, str]:
    """Builds spec-accurate Hysteria 2 HTTP/3 authentication pseudo-headers and headers."""
    pad = secrets.token_urlsafe(max(8, padding_len))[: max(8, padding_len)]
    return {
        ":method": "POST",
        ":path": "/auth",
        ":host": host,
        "Hysteria-Auth": auth_password,
        "Hysteria-CC-RX": str(max(0, int(cc_rx_bps))),
        "Hysteria-Padding": pad,
    }


def build_h3_auth_response(
    udp_enabled: bool = True,
    server_cc_rx: int | str = 12_500_000,
    padding_len: int = 32,
) -> Dict[str, str]:
    """Builds spec-accurate Hysteria 2 HTTP/3 `233 HyOK` authentication response."""
    pad = secrets.token_urlsafe(max(8, padding_len))[: max(8, padding_len)]
    return {
        ":status": "233",
        "reason": "HyOK",
        "Hysteria-UDP": "true" if udp_enabled else "false",
        "Hysteria-CC-RX": str(server_cc_rx),
        "Hysteria-Padding": pad,
    }


def build_h3_decoy_response(
    masquerade_mode: str = "string",
    masquerade_host: str = "cdn.aparat.com",
) -> Dict[str, str]:
    """Builds an innocent HTTP/3 web-server decoy response for unauthorized active probes."""
    if masquerade_mode == "proxy":
        return {
            ":status": "200",
            "server": "ArvanCloud",
            "content-type": "text/html; charset=utf-8",
            "x-upstream-host": masquerade_host,
            "body": f"<!doctype html><html><head><title>{masquerade_host}</title></head><body>OK</body></html>",
        }
    return {
        ":status": "404",
        "server": "nginx/1.26.2",
        "content-type": "text/plain; charset=utf-8",
        "body": "404 page not found\n",
    }


def verify_h3_auth_request(
    headers: Dict[str, str],
    expected_password: str,
    udp_enabled: bool = True,
    server_cc_rx: int | str = 12_500_000,
    masquerade_mode: str = "string",
    masquerade_host: str = "cdn.aparat.com",
) -> Tuple[bool, Dict[str, str], int]:
    """
    Validates an incoming Hysteria 2 HTTP/3 auth request.
    Returns `(authenticated, response_headers, client_cc_rx_bps)`.
    """
    method = headers.get(":method", "")
    path = headers.get(":path", "")
    supplied = headers.get("Hysteria-Auth", "")
    if (
        method == "POST"
        and path == "/auth"
        and supplied
        and secrets.compare_digest(supplied, expected_password)
    ):
        try:
            client_rx = max(0, int(headers.get("Hysteria-CC-RX", "0")))
        except ValueError:
            client_rx = 0
        resp = build_h3_auth_response(udp_enabled=udp_enabled, server_cc_rx=server_cc_rx)
        return True, resp, client_rx
    return False, build_h3_decoy_response(masquerade_mode, masquerade_host), 0


# ---------------------------------------------------------------------------
# 3. Brutal Congestion Controller & Port Hopping
# ---------------------------------------------------------------------------


@dataclass
class BrutalCongestionController:
    """
    Hysteria 2 Brutal fixed-rate congestion controller.
    Compensates for observed UDP packet loss:
        send_rate = min(max_cap, target_bps / max(0.20, 1.0 - ack_loss_rate))
    Falls back to `"bbr"` if negotiated peer CC-RX is `0` or `"auto"`.
    """

    target_tx_bps: int = 12_500_000  # 100 Mbps
    max_loss_compensation: float = 0.80
    mode: str = "brutal"
    packets_sent: int = 0
    packets_acked: int = 0
    packets_lost: int = 0
    rtt_ms: float = 40.0

    def negotiate(self, peer_cc_rx: int | str) -> str:
        if peer_cc_rx == "auto" or peer_cc_rx == 0:
            self.mode = "bbr"
            return self.mode
        peer_val = int(peer_cc_rx)
        if peer_val > 0:
            self.target_tx_bps = min(self.target_tx_bps, peer_val)
        self.mode = "brutal"
        return self.mode

    def record_outcome(self, acked: int, lost: int, rtt_ms: Optional[float] = None) -> None:
        self.packets_acked += max(0, acked)
        self.packets_lost += max(0, lost)
        self.packets_sent += max(0, acked) + max(0, lost)
        if rtt_ms is not None and rtt_ms > 0:
            self.rtt_ms = 0.7 * self.rtt_ms + 0.3 * rtt_ms

    @property
    def loss_rate(self) -> float:
        total = self.packets_acked + self.packets_lost
        if total == 0:
            return 0.0
        return self.packets_lost / total

    def effective_send_rate_bps(self) -> int:
        if self.mode != "brutal":
            # BBR-like conservative pullback under loss
            return max(125_000, int(self.target_tx_bps * max(0.25, 1.0 - 1.5 * self.loss_rate)))
        capped_loss = min(self.max_loss_compensation, self.loss_rate)
        denom = max(1.0 - self.max_loss_compensation, 1.0 - capped_loss)
        boosted = int(self.target_tx_bps / denom)
        return min(boosted, int(self.target_tx_bps * 5))

    def pacing_interval_ms(self, packet_bytes: int = 1200) -> float:
        rate = max(100_000, self.effective_send_rate_bps())
        return round((packet_bytes / rate) * 1000.0, 4)

    def snapshot(self) -> Dict[str, Any]:
        return {
            "mode": self.mode,
            "target_tx_mbps": round((self.target_tx_bps * 8) / 1_000_000, 2),
            "effective_send_mbps": round((self.effective_send_rate_bps() * 8) / 1_000_000, 2),
            "loss_rate_pct": round(self.loss_rate * 100.0, 2),
            "rtt_ms": round(self.rtt_ms, 2),
            "pacing_interval_ms": self.pacing_interval_ms(),
            "packets_acked": self.packets_acked,
            "packets_lost": self.packets_lost,
        }


def parse_port_spec(port_spec: str) -> List[int]:
    """Parses Hysteria 2 multi-port specs like '443,8443,20000-20005' into unique sorted ports."""
    ports: List[int] = []
    seen = set()
    for part in str(port_spec).split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            lo_s, hi_s = token.split("-", 1)
            lo, hi = int(lo_s.strip()), int(hi_s.strip())
            if not (1 <= lo <= hi <= 65535):
                raise ValueError(f"Invalid port range: {token}")
            if (hi - lo) > 50000:
                raise ValueError(f"Port range too large (>50000): {token}")
            for p in range(lo, hi + 1):
                if p not in seen:
                    seen.add(p)
                    ports.append(p)
        else:
            p = int(token)
            if not (1 <= p <= 65535):
                raise ValueError(f"Invalid port: {p}")
            if p not in seen:
                seen.add(p)
                ports.append(p)
    if not ports:
        raise ValueError("Port specification produced zero valid ports")
    return ports


@dataclass
class PortHopper:
    """Hysteria 2 random-interval UDP port hopper (`minHopInterval >= 5s`)."""

    port_spec: str = "443,8443,20000-20020"
    min_hop_interval_sec: float = 15.0
    max_hop_interval_sec: float = 45.0
    seed: Optional[int] = None
    ports: List[int] = field(init=False)
    current_port: int = field(init=False)
    hop_count: int = 0

    def __post_init__(self) -> None:
        if self.min_hop_interval_sec < 5.0:
            raise ValueError("Hysteria 2 minHopInterval must be >= 5.0 seconds")
        if self.max_hop_interval_sec < self.min_hop_interval_sec:
            raise ValueError("maxHopInterval must be >= minHopInterval")
        self.ports = parse_port_spec(self.port_spec)
        self._rng = random.Random(self.seed)
        self.current_port = self._rng.choice(self.ports)

    def next_hop(self) -> Tuple[int, float]:
        if len(self.ports) > 1:
            candidates = [p for p in self.ports if p != self.current_port]
            self.current_port = self._rng.choice(candidates)
        self.hop_count += 1
        interval = round(self._rng.uniform(self.min_hop_interval_sec, self.max_hop_interval_sec), 2)
        return self.current_port, interval


# ---------------------------------------------------------------------------
# 4. Configuration, Validation & Cross-Platform Config/URI Synthesizer
# ---------------------------------------------------------------------------


@dataclass
class Hysteria2Config:
    host: str = "127.0.0.1"
    port: int = 0
    sni: str = "cdn.aparat.com"
    auth_password: str = "kdn-hy2-secret-2026"
    obfs_mode: str = "salamander"  # "none" | "salamander" | "gecko"
    obfs_password: str = "kdn-salamander-psk-2026"
    masquerade_mode: str = "proxy"  # "string" | "file" | "proxy"
    masquerade_url: str = "https://cdn.aparat.com/"
    up_mbps: int = 50
    down_mbps: int = 100
    port_hopping_spec: str = "20000-25000"
    min_hop_interval_sec: float = 15.0
    max_hop_interval_sec: float = 45.0
    gecko_min_fragments: int = 2
    gecko_max_fragments: int = 4
    simulated_loss_rate: float = 0.0
    handshake_timeout: float = 6.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "host": self.host,
            "port": self.port,
            "sni": self.sni,
            "obfs_mode": self.obfs_mode,
            "masquerade_mode": self.masquerade_mode,
            "masquerade_url": self.masquerade_url,
            "up_mbps": self.up_mbps,
            "down_mbps": self.down_mbps,
            "port_hopping_spec": self.port_hopping_spec,
            "min_hop_interval_sec": self.min_hop_interval_sec,
            "max_hop_interval_sec": self.max_hop_interval_sec,
            "gecko_min_fragments": self.gecko_min_fragments,
            "gecko_max_fragments": self.gecko_max_fragments,
            "simulated_loss_rate": self.simulated_loss_rate,
        }


def validate_hysteria2_config(cfg: Hysteria2Config) -> Dict[str, Any]:
    errors: List[str] = []
    warnings: List[str] = []

    if cfg.obfs_mode not in SUPPORTED_OBFS_MODES:
        errors.append(f"Unsupported obfs_mode '{cfg.obfs_mode}'; expected one of {SUPPORTED_OBFS_MODES}")
    if cfg.obfs_mode in ("salamander", "gecko") and not cfg.obfs_password:
        errors.append(f"obfs_mode='{cfg.obfs_mode}' requires a non-empty obfs_password")
    if cfg.obfs_mode in ("salamander", "gecko") and cfg.masquerade_mode != "string":
        warnings.append(
            "Salamander/Gecko obfuscation hides QUIC headers, so standard HTTP/3 masquerade is inactive on obfuscated ports."
        )
    if not cfg.auth_password:
        errors.append("auth_password must be non-empty")
    if cfg.up_mbps <= 0 or cfg.down_mbps <= 0:
        errors.append("up_mbps and down_mbps must be positive integers")
    if cfg.min_hop_interval_sec < 5.0:
        errors.append("min_hop_interval_sec must be >= 5.0 per Hysteria 2 spec")
    if cfg.max_hop_interval_sec < cfg.min_hop_interval_sec:
        errors.append("max_hop_interval_sec must be >= min_hop_interval_sec")
    if not (2 <= cfg.gecko_min_fragments <= cfg.gecko_max_fragments <= 8):
        errors.append("Gecko fragments must satisfy 2 <= min <= max <= 8")
    try:
        ports = parse_port_spec(cfg.port_hopping_spec)
    except ValueError as exc:
        errors.append(str(exc))
        ports = []

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "hop_port_count": len(ports),
    }


def build_hysteria2_uri(cfg: Hysteria2Config, name: str = "KDN-Hy2") -> str:
    """Builds a standard shareable `hysteria2://` URI."""
    params: Dict[str, str] = {"sni": cfg.sni}
    if cfg.obfs_mode in ("salamander", "gecko"):
        params["obfs"] = cfg.obfs_mode
        params["obfs-password"] = cfg.obfs_password
    if cfg.port_hopping_spec:
        params["mport"] = cfg.port_hopping_spec
    port = cfg.port if cfg.port > 0 else 443
    query = urlencode(params)
    return f"hysteria2://{quote(cfg.auth_password, safe='')}@{cfg.host}:{port}/?{query}#{quote(name)}"


def synthesize_hysteria2_bundle(
    *,
    server_host: str = "203.0.113.42",
    server_port: int = 443,
    sni: str = "cdn.aparat.com",
    obfs_mode: str = "gecko",
    up_mbps: int = 50,
    down_mbps: int = 100,
    port_hopping_spec: str = "20000-25000",
    target_os: str = "linux",
    seed: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Synthesizes complete Hysteria 2 client/server YAML configs, shareable `hysteria2://` URI,
    and Windows / Linux / Rooted Android (`su`/Magisk) deployment commands.
    """
    rng = random.Random(seed) if seed is not None else random.SystemRandom()
    auth_pw = "kdn-" + "".join(rng.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(18))
    obfs_pw = "sal-" + "".join(rng.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(18))

    cfg = Hysteria2Config(
        host=server_host,
        port=server_port,
        sni=sni,
        auth_password=auth_pw,
        obfs_mode=obfs_mode,
        obfs_password=obfs_pw,
        up_mbps=up_mbps,
        down_mbps=down_mbps,
        port_hopping_spec=port_hopping_spec,
    )
    validation = validate_hysteria2_config(cfg)
    uri = build_hysteria2_uri(cfg)

    obfs_block = ""
    if obfs_mode in ("salamander", "gecko"):
        obfs_block = (
            f"obfs:\n"
            f"  type: {obfs_mode}\n"
            f"  {obfs_mode}:\n"
            f"    password: {obfs_pw}\n"
        )

    server_yaml = (
        f"listen: :{server_port}\n"
        f"tls:\n"
        f"  cert: /etc/kdn/hy2/fullchain.pem\n"
        f"  key: /etc/kdn/hy2/privkey.pem\n"
        f"auth:\n"
        f"  type: password\n"
        f"  password: {auth_pw}\n"
        f"bandwidth:\n"
        f"  up: {down_mbps} mbps\n"
        f"  down: {up_mbps} mbps\n"
        f"{obfs_block}"
        f"masquerade:\n"
        f"  type: proxy\n"
        f"  proxy:\n"
        f"    url: https://{sni}/\n"
        f"    rewriteHost: true\n"
    )

    client_yaml = (
        f"server: {server_host}:{port_hopping_spec}\n"
        f"auth: {auth_pw}\n"
        f"tls:\n"
        f"  sni: {sni}\n"
        f"bandwidth:\n"
        f"  up: {up_mbps} mbps\n"
        f"  down: {down_mbps} mbps\n"
        f"transport:\n"
        f"  type: udp\n"
        f"  udp:\n"
        f"    minHopInterval: {int(cfg.min_hop_interval_sec)}s\n"
        f"    maxHopInterval: {int(cfg.max_hop_interval_sec)}s\n"
        f"{obfs_block}"
        f"socks5:\n"
        f"  listen: 127.0.0.1:1080\n"
        f"http:\n"
        f"  listen: 127.0.0.1:8118\n"
    )

    # Linux server-side port-hopping DNAT rules
    first_range = port_hopping_spec.split(",")[0].strip()
    dnat_spec = first_range.replace("-", ":")
    linux_server_dnat = [
        f"iptables -t nat -A PREROUTING -i eth0 -p udp --dport {dnat_spec} -j DNAT --to-destination :{server_port}",
        f"nft add rule inet kdn_hy2 prerouting udp dport {first_range} redirect to :{server_port}",
    ]

    platform_commands: Dict[str, List[str]] = {
        "linux": [
            "hysteria client -c /etc/kdn/hy2/client.yaml",
            *linux_server_dnat,
        ],
        "windows": [
            ".\\hysteria-windows-amd64.exe client -c .\\hy2-client.yaml",
            "netsh advfirewall firewall add rule name=\"KDN-Hy2-UDP\" dir=out action=allow protocol=UDP",
        ],
        "android-root": [
            'su -c "/data/adb/modules/kdn_blackout/bin/hysteria client -c /data/adb/kdn/hy2-client.yaml &"',
            'su -c "ip rule add pref 8900 fwmark 0x2000/0x2000 lookup main"',
            'su -c "iptables -t mangle -A POSTROUTING -j TTL --ttl-set 64"',
        ],
    }

    return {
        "config": cfg.to_dict(),
        "validation": validation,
        "hysteria2_uri": uri,
        "server_yaml": server_yaml,
        "client_yaml": client_yaml,
        "target_os": target_os,
        "platform_commands": platform_commands.get(target_os, platform_commands["linux"]),
        "all_platform_commands": platform_commands,
    }


# ---------------------------------------------------------------------------
# 5. Live Encrypted UDP Carrier (Hysteria2CarrierServer / Hysteria2CarrierClient)
# ---------------------------------------------------------------------------


def _encode_kv_dict(d: Dict[str, str]) -> bytes:
    lines = [f"{k}: {v}" for k, v in d.items()]
    return "\r\n".join(lines).encode("utf-8")


def _decode_kv_dict(raw: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in raw.decode("utf-8", errors="ignore").split("\r\n"):
        if ": " in line:
            k, v = line.split(": ", 1)
            out[k.strip()] = v.strip()
        elif ":" in line[1:]:
            idx = line.index(":", 1)
            out[line[:idx].strip()] = line[idx + 1 :].strip()
    return out


class _Hy2PeerState:
    def __init__(
        self,
        addr: Tuple[str, int],
        cipher: SessionCipher,
        arq: PacketARQSession,
        mux: KDNMux,
        brutal: BrutalCongestionController,
    ) -> None:
        self.addr = addr
        self.cipher = cipher
        self.arq = arq
        self.mux = mux
        self.brutal = brutal
        self.rx_buf = bytearray()


class Hysteria2CarrierServer(CarrierServer):
    """
    Live KDN-Hysteria2 UDP Carrier Server:
      - Supports `none` (HTTP/3 masquerade), `salamander`, and `gecko` wire obfuscation.
      - Authenticates clients via HTTP/3 `POST /auth` -> `233 HyOK` (returning decoy HTTP/3 to probes).
      - Upgrades authenticated peers to KDN X25519 Noise_NK + ChaCha20-Poly1305 + PacketARQSession + KDNMux.
    """

    carrier_type = "hysteria2"

    def __init__(
        self,
        config: Hysteria2Config,
        server_keypair: KeyPair,
        stream_handler: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.server_keypair = server_keypair
        self.stream_handler = stream_handler
        self.handshake = NoiseHandshake()
        self._transport: Optional[asyncio.DatagramTransport] = None
        self._tick_task: Optional[asyncio.Task] = None
        self._running = False
        self.bound_port: int = config.port
        self._sessions: Dict[Tuple[str, int], _Hy2PeerState] = {}
        self._authed_peers: Dict[Tuple[str, int], int] = {}
        self._salamander = (
            SalamanderObfuscator(config.obfs_password)
            if config.obfs_mode in ("salamander", "gecko")
            else None
        )
        self._gecko_enc = (
            GeckoObfuscator(
                config.obfs_password,
                min_fragments=config.gecko_min_fragments,
                max_fragments=config.gecko_max_fragments,
            )
            if config.obfs_mode == "gecko"
            else None
        )
        self._gecko_rx = (
            GeckoReassembler(config.obfs_password)
            if config.obfs_mode == "gecko"
            else None
        )
        self.probes_rejected = 0
        self.packets_dropped_sim = 0
        self._rng = random.Random(2190)

    def _encode_wire(self, pkt: bytes) -> List[bytes]:
        if self.config.obfs_mode == "gecko" and self._gecko_enc is not None:
            return self._gecko_enc.encode_datagrams(pkt)
        if self.config.obfs_mode == "salamander" and self._salamander is not None:
            return [self._salamander.obfuscate(pkt)]
        return [pkt]

    def _decode_wire(self, data: bytes, addr: Tuple[str, int]) -> Optional[bytes]:
        if self.config.obfs_mode == "gecko" and self._gecko_rx is not None:
            return self._gecko_rx.decode_datagram(data, source_key=f"{addr[0]}:{addr[1]}")
        if self.config.obfs_mode == "salamander" and self._salamander is not None:
            return self._salamander.deobfuscate(data)
        return data

    def _send_packet(self, pkt: bytes, addr: Tuple[str, int]) -> None:
        if self._transport is None:
            return
        for dgram in self._encode_wire(pkt):
            self._transport.sendto(dgram, addr)

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        server = self

        class _Proto(asyncio.DatagramProtocol):
            def connection_made(self, transport: asyncio.BaseTransport) -> None:
                server._transport = transport  # type: ignore[assignment]

            def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
                server._on_datagram(data, addr)

        transport, _ = await loop.create_datagram_endpoint(
            _Proto, local_addr=(self.config.host, self.config.port)
        )
        self._transport = transport  # type: ignore[assignment]
        sock = transport.get_extra_info("socket")
        if sock is not None:
            self.bound_port = sock.getsockname()[1]
        self._running = True
        self._tick_task = asyncio.create_task(self._tx_loop())

    def _drain_mux_frames(self, peer: _Hy2PeerState) -> None:
        while len(peer.rx_buf) >= 4:
            frame_len = struct.unpack_from("!I", peer.rx_buf, 0)[0]
            if len(peer.rx_buf) < 4 + frame_len:
                break
            frame_bytes = bytes(peer.rx_buf[4 : 4 + frame_len])
            del peer.rx_buf[: 4 + frame_len]
            asyncio.create_task(peer.mux.feed_data(frame_bytes))

    def _flush_peer(self, peer: _Hy2PeerState) -> None:
        if self._transport is None:
            return
        for _ in range(8):
            pkt = peer.arq.pop_next_outbound_packet(force_poll=False)
            if pkt is None:
                break
            ct = peer.cipher.encrypt_frame(pkt, pad_bytes=secrets.randbelow(16) + 1)
            self._send_packet(bytes([HY2_PKT_DATA]) + ct, peer.addr)

    async def _tx_loop(self) -> None:
        while self._running:
            for peer in list(self._sessions.values()):
                self._flush_peer(peer)
            await asyncio.sleep(0.015)

    def _on_datagram(self, data: bytes, addr: Tuple[str, int]) -> None:
        pkt = self._decode_wire(data, addr)
        if not pkt or len(pkt) < 2:
            if self.config.obfs_mode in ("salamander", "gecko") and len(data) > 0:
                self.probes_rejected += 1
            return

        ptype = pkt[0]
        body = pkt[1:]

        if ptype == HY2_PKT_H3_AUTH_REQ:
            hdrs = _decode_kv_dict(body)
            ok, resp_hdrs, client_rx = verify_h3_auth_request(
                hdrs,
                expected_password=self.config.auth_password,
                udp_enabled=True,
                server_cc_rx=self.config.down_mbps * 125_000,
                masquerade_mode=self.config.masquerade_mode,
                masquerade_host=self.config.sni,
            )
            if ok:
                self._authed_peers[addr] = client_rx
            else:
                self.probes_rejected += 1
            self._send_packet(bytes([HY2_PKT_H3_AUTH_RESP]) + _encode_kv_dict(resp_hdrs), addr)
            return

        if ptype == HY2_PKT_NOISE_INIT:
            if addr not in self._authed_peers:
                self.probes_rejected += 1
                return
            try:
                server_hello, cipher, _meta = self.handshake.process_client_hello(
                    self.server_keypair, body
                )
            except CryptoError:
                self.probes_rejected += 1
                return

            session_tag = cipher.session_id[:4]
            brutal = BrutalCongestionController(target_tx_bps=self.config.down_mbps * 125_000)
            brutal.negotiate(self._authed_peers[addr])
            arq = PacketARQSession(session_tag, mtu_payload=900, rto_sec=0.06)

            async def _send_mux_frame(raw_frame: bytes, _arq: PacketARQSession = arq) -> None:
                _arq.enqueue_send(struct.pack("!I", len(raw_frame)) + raw_frame)

            mux = KDNMux(
                send_raw_fn=_send_mux_frame,
                is_client=False,
                on_incoming_stream=self.stream_handler,
            )
            self._sessions[addr] = _Hy2PeerState(addr, cipher, arq, mux, brutal)
            self._send_packet(bytes([HY2_PKT_NOISE_RESP]) + server_hello, addr)
            return

        if ptype == HY2_PKT_DATA:
            peer = self._sessions.get(addr)
            if peer is None:
                self.probes_rejected += 1
                return
            if self.config.simulated_loss_rate > 0 and self._rng.random() < self.config.simulated_loss_rate:
                self.packets_dropped_sim += 1
                peer.brutal.record_outcome(acked=0, lost=1)
                return
            try:
                arq_raw = peer.cipher.decrypt_frame(body)
            except CryptoError:
                self.probes_rejected += 1
                return
            peer.brutal.record_outcome(acked=1, lost=0)
            ordered = peer.arq.receive_packet(arq_raw)
            if ordered:
                peer.rx_buf.extend(ordered)
                self._drain_mux_frames(peer)
            self._flush_peer(peer)
            return

        self.probes_rejected += 1

    async def stop(self) -> None:
        self._running = False
        if self._tick_task is not None:
            self._tick_task.cancel()
            try:
                await self._tick_task
            except asyncio.CancelledError:
                pass
            self._tick_task = None
        for peer in self._sessions.values():
            await peer.mux.close()
        self._sessions.clear()
        if self._transport is not None:
            self._transport.close()
            self._transport = None


class Hysteria2CarrierClient(CarrierClient):
    """Live KDN-Hysteria2 UDP Carrier Client with Salamander/Gecko + HTTP/3 auth + Brutal pacing."""

    carrier_type = "hysteria2"

    def __init__(
        self,
        config: Hysteria2Config,
        server_public_key: bytes,
        carrier_id: str = "hysteria2-primary",
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id
        self.handshake = NoiseHandshake()
        self._salamander = (
            SalamanderObfuscator(config.obfs_password)
            if config.obfs_mode in ("salamander", "gecko")
            else None
        )
        self._gecko_enc = (
            GeckoObfuscator(
                config.obfs_password,
                min_fragments=config.gecko_min_fragments,
                max_fragments=config.gecko_max_fragments,
            )
            if config.obfs_mode == "gecko"
            else None
        )
        self._gecko_rx = (
            GeckoReassembler(config.obfs_password)
            if config.obfs_mode == "gecko"
            else None
        )
        self.brutal = BrutalCongestionController(target_tx_bps=config.up_mbps * 125_000)
        self.last_auth_response: Dict[str, str] = {}
        self.gecko_fragments_sent = 0
        self._rng = random.Random(2191)

    def _encode_wire(self, pkt: bytes) -> List[bytes]:
        if self.config.obfs_mode == "gecko" and self._gecko_enc is not None:
            dgrams = self._gecko_enc.encode_datagrams(pkt)
            if len(dgrams) > 1:
                self.gecko_fragments_sent += len(dgrams)
            return dgrams
        if self.config.obfs_mode == "salamander" and self._salamander is not None:
            return [self._salamander.obfuscate(pkt)]
        return [pkt]

    def _decode_wire(self, data: bytes) -> Optional[bytes]:
        if self.config.obfs_mode == "gecko" and self._gecko_rx is not None:
            return self._gecko_rx.decode_datagram(data, source_key="server")
        if self.config.obfs_mode == "salamander" and self._salamander is not None:
            return self._salamander.deobfuscate(data)
        return data

    async def connect(self) -> CarrierSession:
        loop = asyncio.get_running_loop()
        t0 = time.monotonic()
        auth_fut: asyncio.Future[Dict[str, str]] = loop.create_future()
        noise_fut: asyncio.Future[bytes] = loop.create_future()
        state: Dict[str, Any] = {"cipher": None, "arq": None, "mux": None, "rx_buf": bytearray()}
        client = self

        class _ClientProto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
                pkt = client._decode_wire(data)
                if not pkt or len(pkt) < 2:
                    return
                ptype, body = pkt[0], pkt[1:]
                if ptype == HY2_PKT_H3_AUTH_RESP and not auth_fut.done():
                    auth_fut.set_result(_decode_kv_dict(body))
                elif ptype == HY2_PKT_NOISE_RESP and not noise_fut.done():
                    noise_fut.set_result(body)
                elif ptype == HY2_PKT_DATA:
                    cipher: Optional[SessionCipher] = state["cipher"]
                    arq: Optional[PacketARQSession] = state["arq"]
                    mux: Optional[KDNMux] = state["mux"]
                    if cipher is None or arq is None or mux is None:
                        return
                    if client.config.simulated_loss_rate > 0 and client._rng.random() < client.config.simulated_loss_rate:
                        client.brutal.record_outcome(acked=0, lost=1)
                        return
                    try:
                        arq_raw = cipher.decrypt_frame(body)
                    except CryptoError:
                        return
                    client.brutal.record_outcome(acked=1, lost=0)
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
            _ClientProto, remote_addr=(self.config.host, self.config.port)
        )

        def _send_pkt(pkt: bytes) -> None:
            for dgram in self._encode_wire(pkt):
                transport.sendto(dgram)

        # Stage 1: HTTP/3 POST /auth -> 233 HyOK
        auth_req = build_h3_auth_request(
            auth_password=self.config.auth_password,
            cc_rx_bps=self.config.down_mbps * 125_000,
        )
        _send_pkt(bytes([HY2_PKT_H3_AUTH_REQ]) + _encode_kv_dict(auth_req))
        resp = await asyncio.wait_for(auth_fut, timeout=self.config.handshake_timeout)
        self.last_auth_response = resp
        if resp.get(":status") != "233":
            transport.close()
            raise PermissionError(
                f"Hysteria 2 HTTP/3 auth rejected (status={resp.get(':status')}, server={resp.get('server')})"
            )

        srv_cc = resp.get("Hysteria-CC-RX", "auto")
        self.brutal.negotiate("auto" if srv_cc == "auto" else int(srv_cc))

        # Stage 2: KDN Noise_NK X25519 Handshake
        client_hello, hs_state = self.handshake.create_client_hello(self.server_public_key)
        _send_pkt(bytes([HY2_PKT_NOISE_INIT]) + client_hello)
        noise_resp = await asyncio.wait_for(noise_fut, timeout=self.config.handshake_timeout)
        cipher = self.handshake.finalize_client_handshake(hs_state, noise_resp)
        session_tag = cipher.session_id[:4]

        arq = PacketARQSession(session_tag, mtu_payload=900, rto_sec=0.06)

        def _flush() -> None:
            for _ in range(8):
                out_pkt = arq.pop_next_outbound_packet(force_poll=False)
                if out_pkt is None:
                    break
                ct = cipher.encrypt_frame(out_pkt, pad_bytes=secrets.randbelow(16) + 1)
                _send_pkt(bytes([HY2_PKT_DATA]) + ct)

        async def _send_mux_frame(raw_frame: bytes) -> None:
            arq.enqueue_send(struct.pack("!I", len(raw_frame)) + raw_frame)
            _flush()

        mux = KDNMux(send_raw_fn=_send_mux_frame, is_client=True)
        state["cipher"] = cipher
        state["arq"] = arq
        state["mux"] = mux

        running = True

        async def _tx_loop() -> None:
            while running:
                _flush()
                await asyncio.sleep(0.015)

        tx_task = asyncio.create_task(_tx_loop())

        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        self.brutal.record_outcome(acked=2, lost=0, rtt_ms=rtt_ms)
        metrics = CarrierMetrics(carrier_name="hysteria2", ewma_rtt_ms=rtt_ms)

        async def _close() -> None:
            nonlocal running
            running = False
            tx_task.cancel()
            try:
                await tx_task
            except asyncio.CancelledError:
                pass
            transport.close()

        return CarrierSession(
            carrier_id=self.carrier_id,
            carrier_type="hysteria2",
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=_close,
        )


# ---------------------------------------------------------------------------
# 6. End-to-End Live Verification Runner (CLI / MCP / SDK / Telemetry / GUI)
# ---------------------------------------------------------------------------


async def run_live_hysteria2_test(
    *,
    obfs_mode: str = "gecko",
    payload_bytes: int = 2048,
    simulated_loss_rate: float = 0.0,
    up_mbps: int = 50,
    down_mbps: int = 100,
    target_os: str = "linux",
    seed: str = "kdn-v219-hy2",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Runs a live encrypted loopback test for KDN-Hysteria2:
      1. Validates config & synthesizes cross-platform YAML + `hysteria2://` URI.
      2. Verifies active DPI probe rejection (wrong password gets decoy HTTP/3, never 233).
      3. Performs HTTP/3 `233 HyOK` auth + Noise_NK X25519 handshake (fragmented if Gecko).
      4. Transfers `payload_bytes` through `subsys:echo` with Brutal congestion telemetry.
      5. Exercises random-interval UDP port hopping schedule & emits FailoverEventBus events.
    """
    from kdn.apps import KDNExitDispatcher

    kp = KeyPair.from_seed(seed)
    dispatcher = KDNExitDispatcher(allow_tcp_egress=False)
    srv_cfg = Hysteria2Config(
        host="127.0.0.1",
        port=0,
        obfs_mode=obfs_mode,
        up_mbps=up_mbps,
        down_mbps=down_mbps,
        simulated_loss_rate=simulated_loss_rate,
    )
    validation = validate_hysteria2_config(srv_cfg)
    srv = Hysteria2CarrierServer(srv_cfg, kp, dispatcher.handle_stream)
    await srv.start()
    events_published = 0

    try:
        # 1. Active probe test (wrong auth password must NOT receive 233)
        probe_rejected = False
        probe_status = ""
        bad_cfg = Hysteria2Config(
            host="127.0.0.1",
            port=srv.bound_port,
            obfs_mode=obfs_mode,
            auth_password="wrong-prober-password",
            obfs_password=srv_cfg.obfs_password,
            handshake_timeout=2.0,
        )
        bad_cli = Hysteria2CarrierClient(bad_cfg, kp.public_bytes)
        try:
            await bad_cli.connect()
        except PermissionError:
            probe_rejected = True
            probe_status = bad_cli.last_auth_response.get(":status", "")

        # 2. Authorized live encrypted echo transfer
        cli_cfg = Hysteria2Config(
            host="127.0.0.1",
            port=srv.bound_port,
            obfs_mode=obfs_mode,
            auth_password=srv_cfg.auth_password,
            obfs_password=srv_cfg.obfs_password,
            up_mbps=up_mbps,
            down_mbps=down_mbps,
            simulated_loss_rate=simulated_loss_rate,
        )
        cli = Hysteria2CarrierClient(cli_cfg, kp.public_bytes)
        t0 = time.monotonic()
        sess = await cli.connect()
        st = await sess.open_stream("subsys:echo")
        payload = os.urandom(payload_bytes)
        await st.write(payload)
        echoed = await st.readexactly(payload_bytes)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        await st.close()
        await sess.close()

        # 3. Port hopping preview
        hopper = PortHopper(port_spec=srv_cfg.port_hopping_spec, seed=219)
        hop_port, hop_interval = hopper.next_hop()

        # 4. Synthesize deployment bundle
        bundle = synthesize_hysteria2_bundle(
            server_host="203.0.113.42",
            server_port=443,
            obfs_mode=obfs_mode,
            up_mbps=up_mbps,
            down_mbps=down_mbps,
            target_os=target_os,
            seed=seed,
        )

        if event_bus is not None:
            event_bus.publish(
                {
                    "event_type": "HYSTERIA2_HANDSHAKE_OK",
                    "carrier": "hysteria2",
                    "obfs_mode": obfs_mode,
                    "rtt_ms": rtt_ms,
                    "brutal": cli.brutal.snapshot(),
                    "next_hop_port": hop_port,
                    "next_hop_interval_sec": hop_interval,
                }
            )
            events_published += 1

        return {
            "passed": (echoed == payload) and probe_rejected and validation["valid"],
            "carrier": "hysteria2",
            "obfs_mode": obfs_mode,
            "payload_bytes": payload_bytes,
            "integrity_ok": echoed == payload,
            "rtt_ms": rtt_ms,
            "http3_auth_status": cli.last_auth_response.get(":status"),
            "probe_rejected": probe_rejected,
            "probe_decoy_status": probe_status,
            "server_probes_rejected": srv.probes_rejected,
            "simulated_loss_rate": simulated_loss_rate,
            "server_packets_dropped_sim": srv.packets_dropped_sim,
            "gecko_fragments_sent": cli.gecko_fragments_sent,
            "gecko_packets_reassembled_server": (
                srv._gecko_rx.packets_reassembled if srv._gecko_rx is not None else 0
            ),
            "brutal_congestion": cli.brutal.snapshot(),
            "port_hopping_preview": {
                "initial_port": hopper.ports[0],
                "next_hop_port": hop_port,
                "next_hop_interval_sec": hop_interval,
                "pool_size": len(hopper.ports),
            },
            "validation": validation,
            "hysteria2_uri": bundle["hysteria2_uri"],
            "target_os": target_os,
            "platform_commands": bundle["platform_commands"],
            "events_published": events_published,
        }
    finally:
        await srv.stop()
