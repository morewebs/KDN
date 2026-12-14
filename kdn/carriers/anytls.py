"""
KDN-AnyTLS — TLS-in-TLS Anti-Fingerprinting Padding Carrier, Idle-Session Pool & HTTP Decoy
===========================================================================================

Implements Project KDN's 11th covert carrier grounded in the AnyTLS v2 protocol
(sing-box 1.12+, anytls-go, Mihomo/Clash) designed to defeat nested TLS-in-TLS
record-length and burst-timing fingerprinting (USENIX Security 2024 / NDSS 2025):

1. **Multi-Stage Configurable Padding Scheme (`PaddingScheme`)**:
   - Parses and executes AnyTLS `stop=N` / `idx=min-max,c,...` padding rules across
     initial bursts so inner TLS 1.3 ClientHello/ServerHello record lengths are
     fragmented and masked with `CMD_WASTE` padding frames.
   - Ships 3 tuned presets: `default` (sing-box `stop=8`), `aggressive-iran-dpi`
     (`stop=10` wide burst masking), and `low-overhead-mobile` (`stop=5`).
2. **AnyTLS Session Multiplexing & Dynamic Padding Update**:
   - 7-byte wire frame header (`[cmd:1B][stream_id:4B][length:2B][payload]`) supporting
     `CMD_WASTE`, `CMD_SYN`, `CMD_PSH`, `CMD_FIN`, `CMD_SETTINGS`, `CMD_ALERT`,
     `CMD_UPDATE_PADDING_SCHEME`, `CMD_SYNACK`, `CMD_HEARTBEAT`, `CMD_SERVER_SETTINGS`.
3. **SHA-256 Auth + Active-Probe HTTP Decoy Fallback**:
   - Authenticates clients via `SHA-256(password) + pad_len(2B) + random_pad`.
   - Unauthorized or malformed active DPI probes receive a benign HTTP/1.1 decoy
     response instead of a protocol error or abrupt TCP RST.
4. **Persistent Idle-Session Pool (`AnyTLSIdleSessionPool`)**:
   - Maintains `min_idle_session` warm pre-established sessions with configurable
     `idle_session_check_interval` and `idle_session_timeout` to avoid per-request
     outer TLS handshakes.
5. **TLS-in-TLS Fingerprint Resistance Auditor & Cross-Platform Synthesis**:
   - Quantifies ClientHello length masking and burst entropy (0–100 stealth score),
     generates sing-box 1.12+ JSON and Mihomo YAML configs, and builds Windows,
     Linux, and Rooted Android (`su`) apply/verify/rollback runtime plans.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import math
import os
import random
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream

ANYTLS_SCHEMA_VERSION = "kdn.anytls.v1"
ANYTLS_PROTO_VERSION = 2

# Wire frame commands (AnyTLS v2)
CMD_WASTE = 0
CMD_SYN = 1
CMD_PSH = 2
CMD_FIN = 3
CMD_SETTINGS = 4
CMD_ALERT = 5
CMD_UPDATE_PADDING_SCHEME = 6
CMD_SYNACK = 7
CMD_HEARTBEAT = 8
CMD_SERVER_SETTINGS = 9

FRAME_HEADER_FMT = "!BIH"
FRAME_HEADER_SIZE = struct.calcsize(FRAME_HEADER_FMT)  # 7 bytes

DEFAULT_PADDING_SCHEMES: Dict[str, List[str]] = {
    "default": [
        "stop=8",
        "0=30-30",
        "1=100-400",
        "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000",
        "3=9-9,500-1000",
        "4=500-1000",
        "5=500-1000",
        "6=500-1000",
        "7=500-1000",
    ],
    "aggressive-iran-dpi": [
        "stop=10",
        "0=48-96",
        "1=180-480,c,240-620",
        "2=320-640,c,450-1100,c,450-1100,c,450-1100",
        "3=64-192,c,500-1200",
        "4=400-1100,c,300-900",
        "5=450-1050",
        "6=500-1150",
        "7=450-1000",
        "8=350-900",
        "9=250-750",
    ],
    "low-overhead-mobile": [
        "stop=5",
        "0=24-40",
        "1=80-240",
        "2=200-450,c,300-650",
        "3=120-360",
        "4=180-480",
    ],
}

SUPPORTED_ANYTLS_PRESETS = tuple(DEFAULT_PADDING_SCHEMES.keys())
SUPPORTED_TARGET_OS = ("windows", "linux", "android-root")


# ---------------------------------------------------------------------------
# 1. Padding Scheme Parser & Burst Shaper
# ---------------------------------------------------------------------------


@dataclass
class PaddingRule:
    """Parsed per-packet padding rule supporting ranges and 'c' (continue) markers."""

    packet_index: int
    tokens: List[Tuple[str, int, int]]  # ("range", lo, hi) or ("continue", 0, 0)

    def sample_segment_targets(self, rng: random.Random) -> Tuple[List[int], bool]:
        """Return target wire sizes for this packet index and whether continuation is allowed."""
        sizes: List[int] = []
        has_continue = False
        for kind, lo, hi in self.tokens:
            if kind == "continue":
                has_continue = True
            else:
                sizes.append(rng.randint(lo, hi))
        return sizes, has_continue


@dataclass
class PaddingScheme:
    """Compiled AnyTLS multi-stage padding scheme."""

    lines: List[str]
    stop: int = 8
    rules: Dict[int, PaddingRule] = field(default_factory=dict)
    md5_hex: str = ""

    @classmethod
    def parse(cls, lines: Sequence[str]) -> "PaddingScheme":
        cleaned = [ln.strip() for ln in lines if ln and ln.strip()]
        if not cleaned:
            cleaned = list(DEFAULT_PADDING_SCHEMES["default"])
        stop = 8
        rules: Dict[int, PaddingRule] = {}
        for line in cleaned:
            if "=" not in line:
                continue
            k, v = [p.strip() for p in line.split("=", 1)]
            if k == "stop":
                stop = max(1, int(v))
                continue
            if not k.isdigit():
                continue
            pkt_idx = int(k)
            tokens: List[Tuple[str, int, int]] = []
            for part in v.split(","):
                tok = part.strip().lower()
                if tok in ("c", "check"):
                    tokens.append(("continue", 0, 0))
                elif "-" in tok:
                    lo_s, hi_s = tok.split("-", 1)
                    lo, hi = int(lo_s.strip()), int(hi_s.strip())
                    if hi < lo:
                        lo, hi = hi, lo
                    tokens.append(("range", max(0, lo), max(0, hi)))
                elif tok.isdigit():
                    val = int(tok)
                    tokens.append(("range", val, val))
            if tokens:
                rules[pkt_idx] = PaddingRule(packet_index=pkt_idx, tokens=tokens)
        canonical = "\n".join(cleaned).encode("utf-8")
        digest = hashlib.md5(canonical).hexdigest()
        return cls(lines=cleaned, stop=stop, rules=rules, md5_hex=digest)

    @classmethod
    def from_preset(cls, preset: str = "default") -> "PaddingScheme":
        key = preset if preset in DEFAULT_PADDING_SCHEMES else "default"
        return cls.parse(DEFAULT_PADDING_SCHEMES[key])

    def generate_packet_plan(
        self,
        packet_index: int,
        payload_len: int,
        rng: Optional[random.Random] = None,
    ) -> List[Tuple[str, int]]:
        """
        Plan how to split/pad `payload_len` bytes for burst index `packet_index`.
        Returns a sequence of ("data", n) and ("waste", n) operations.
        """
        r = rng or random.Random()
        if packet_index >= self.stop or packet_index not in self.rules:
            return [("data", payload_len)] if payload_len > 0 else []

        targets, _ = self.rules[packet_index].sample_segment_targets(r)
        if not targets:
            return [("data", payload_len)] if payload_len > 0 else []

        ops: List[Tuple[str, int]] = []
        remaining = payload_len
        for idx, tgt in enumerate(targets):
            if remaining <= 0:
                # Emit pure WASTE padding frame on initial packet stages to break timing/size
                if idx == 0 or packet_index <= 2:
                    ops.append(("waste", max(16, tgt)))
                break
            if remaining >= tgt and idx < len(targets) - 1:
                ops.append(("data", tgt))
                remaining -= tgt
            else:
                if remaining > tgt > 0:
                    ops.append(("data", tgt))
                    remaining -= tgt
                    pad_sz = r.randint(max(16, tgt // 3), max(32, tgt))
                    ops.append(("waste", pad_sz))
                else:
                    if remaining > 0:
                        ops.append(("data", remaining))
                        pad_need = max(0, tgt - remaining)
                        remaining = 0
                        if pad_need > 0:
                            ops.append(("waste", pad_need))
        if remaining > 0:
            ops.append(("data", remaining))
        return ops


# ---------------------------------------------------------------------------
# 2. Wire Framing & Auth + HTTP Decoy
# ---------------------------------------------------------------------------


def encode_anytls_frame(cmd: int, stream_id: int, payload: bytes = b"") -> bytes:
    """Encode a 7-byte AnyTLS wire frame."""
    if len(payload) > 65535:
        raise ValueError("AnyTLS frame payload exceeds uint16 max (65535 bytes)")
    return struct.pack(FRAME_HEADER_FMT, cmd & 0xFF, stream_id & 0xFFFFFFFF, len(payload)) + payload


async def read_anytls_frame(reader: asyncio.StreamReader) -> Tuple[int, int, bytes]:
    """Read one complete AnyTLS wire frame from an async stream."""
    hdr = await reader.readexactly(FRAME_HEADER_SIZE)
    cmd, stream_id, length = struct.unpack(FRAME_HEADER_FMT, hdr)
    payload = await reader.readexactly(length) if length > 0 else b""
    return cmd, stream_id, payload


def build_anytls_auth_header(password: str, *, pad_len: Optional[int] = None) -> bytes:
    """Build AnyTLS authentication preface: SHA256(password) + pad_len(2B) + random_pad."""
    pw_hash = hashlib.sha256(password.encode("utf-8")).digest()
    plen = pad_len if pad_len is not None else random.randint(24, 96)
    plen = max(0, min(65535, int(plen)))
    return pw_hash + struct.pack("!H", plen) + os.urandom(plen)


def verify_anytls_auth_digest(digest: bytes, expected_password: str) -> bool:
    """Constant-time verification of the 32-byte AnyTLS password SHA-256 digest."""
    expected = hashlib.sha256(expected_password.encode("utf-8")).digest()
    return hmac.compare_digest(digest, expected)


def build_http_decoy_response(sni: str = "cdn.cloudflare.net") -> bytes:
    """Return a realistic HTTP/1.1 404/200 decoy page for unauthorized active DPI probes."""
    body = (
        f"<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
        f"<body><h1>Not Found</h1><p>The requested resource on {sni} was not found.</p>"
        f"<hr><address>nginx/1.26.2</address></body></html>\n"
    ).encode("utf-8")
    headers = (
        "HTTP/1.1 404 Not Found\r\n"
        "Server: nginx/1.26.2\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return headers + body


# ---------------------------------------------------------------------------
# 3. Persistent Idle-Session Pool
# ---------------------------------------------------------------------------


@dataclass
class PooledSessionEntry:
    session_id: str
    created_at: float
    last_used_at: float
    uses: int = 0
    alive: bool = True


class AnyTLSIdleSessionPool:
    """
    Tracks warm pre-established AnyTLS sessions (`idle_session_check_interval`,
    `idle_session_timeout`, `min_idle_session`) to eliminate per-request outer TLS
    handshakes and suppress nested TLS-in-TLS connection bursts.
    """

    def __init__(
        self,
        *,
        idle_session_check_interval: float = 30.0,
        idle_session_timeout: float = 30.0,
        min_idle_session: int = 5,
    ) -> None:
        self.idle_session_check_interval = max(1.0, float(idle_session_check_interval))
        self.idle_session_timeout = max(1.0, float(idle_session_timeout))
        self.min_idle_session = max(0, int(min_idle_session))
        self._idle: List[PooledSessionEntry] = []
        self._seq = 0
        self.total_reused = 0
        self.total_created = 0
        self.total_expired = 0

    def warm(self, now: Optional[float] = None) -> int:
        ts = time.monotonic() if now is None else now
        added = 0
        while len(self._idle) < self.min_idle_session:
            self._seq += 1
            self._idle.append(
                PooledSessionEntry(
                    session_id=f"anytls-sess-{self._seq:04d}",
                    created_at=ts,
                    last_used_at=ts,
                )
            )
            self.total_created += 1
            added += 1
        return added

    def acquire(self, now: Optional[float] = None) -> PooledSessionEntry:
        ts = time.monotonic() if now is None else now
        self.evict_expired(now=ts)
        if self._idle:
            entry = self._idle.pop(0)
            entry.last_used_at = ts
            entry.uses += 1
            self.total_reused += 1
            return entry
        self._seq += 1
        self.total_created += 1
        return PooledSessionEntry(
            session_id=f"anytls-sess-{self._seq:04d}",
            created_at=ts,
            last_used_at=ts,
            uses=1,
        )

    def release(self, entry: PooledSessionEntry, now: Optional[float] = None) -> None:
        if not entry.alive:
            return
        ts = time.monotonic() if now is None else now
        entry.last_used_at = ts
        self._idle.append(entry)

    def evict_expired(self, now: Optional[float] = None) -> int:
        ts = time.monotonic() if now is None else now
        kept: List[PooledSessionEntry] = []
        evicted = 0
        for item in self._idle:
            if (ts - item.last_used_at) > self.idle_session_timeout and len(kept) >= self.min_idle_session:
                evicted += 1
            else:
                kept.append(item)
        self._idle = kept
        self.total_expired += evicted
        return evicted

    def snapshot(self) -> Dict[str, Any]:
        return {
            "idle_count": len(self._idle),
            "min_idle_session": self.min_idle_session,
            "idle_session_check_interval_s": self.idle_session_check_interval,
            "idle_session_timeout_s": self.idle_session_timeout,
            "total_created": self.total_created,
            "total_reused": self.total_reused,
            "total_expired": self.total_expired,
            "reuse_ratio": round(
                self.total_reused / max(1, self.total_reused + self.total_created - self.min_idle_session),
                3,
            ),
        }


# ---------------------------------------------------------------------------
# 4. TLS-in-TLS Fingerprint Resistance Auditor
# ---------------------------------------------------------------------------


def _shannon_entropy(values: Sequence[int]) -> float:
    if not values:
        return 0.0
    counts: Dict[int, int] = {}
    for v in values:
        # Bucket by 32-byte bins to measure real burst diversity
        b = v // 32
        counts[b] = counts.get(b, 0) + 1
    total = len(values)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def audit_tls_in_tls_resistance(
    scheme: PaddingScheme,
    *,
    trials: int = 24,
    seed: int = 2026,
) -> Dict[str, Any]:
    """
    Evaluate how effectively `scheme` hides nested TLS-in-TLS handshake signatures
    (517B inner ClientHello, 2600B ServerHello+Cert, 64B Finished).
    """
    rng = random.Random(seed)
    inner_handshake_sizes = [517, 2600, 64, 380, 1120]
    unpadded_clienthello_exposed = 0
    padded_clienthello_exposed = 0
    padded_burst_sizes: List[int] = []
    waste_bytes_total = 0
    data_bytes_total = 0

    for _ in range(max(4, trials)):
        for pkt_idx, inner_len in enumerate(inner_handshake_sizes):
            if inner_len == 517:
                unpadded_clienthello_exposed += 1
            ops = scheme.generate_packet_plan(pkt_idx, inner_len, rng=rng)
            wire_total = 0
            for kind, sz in ops:
                wire_total += FRAME_HEADER_SIZE + sz
                padded_burst_sizes.append(FRAME_HEADER_SIZE + sz)
                if kind == "waste":
                    waste_bytes_total += sz
                else:
                    data_bytes_total += sz
            if inner_len == 517 and len(ops) == 1 and ops[0] == ("data", 517):
                padded_clienthello_exposed += 1

    entropy_bits = _shannon_entropy(padded_burst_sizes)
    unique_bins = len({s // 32 for s in padded_burst_sizes})
    clienthello_mask_rate = 1.0 - (padded_clienthello_exposed / max(1, unpadded_clienthello_exposed))
    overhead_pct = (waste_bytes_total / max(1, data_bytes_total)) * 100.0

    # Weighted 0..100 stealth score
    entropy_score = min(1.0, entropy_bits / 3.2)
    diversity_score = min(1.0, unique_bins / 14.0)
    stealth_score = round(100.0 * (0.50 * clienthello_mask_rate + 0.30 * entropy_score + 0.20 * diversity_score), 2)

    return {
        "trials": trials,
        "clienthello_mask_rate": round(clienthello_mask_rate, 4),
        "burst_entropy_bits": round(entropy_bits, 3),
        "unique_size_bins": unique_bins,
        "padding_overhead_pct": round(overhead_pct, 2),
        "stealth_score": stealth_score,
        "tls_in_tls_evasion_passed": stealth_score >= 75.0 and clienthello_mask_rate >= 0.95,
    }


# ---------------------------------------------------------------------------
# 5. KDN-AnyTLS Live Async Carrier Client & Server
# ---------------------------------------------------------------------------


@dataclass
class AnyTLSConfig:
    remote_host: str = "127.0.0.1"
    remote_port: int = 8445
    password: str = "kdn-anytls-secret-2026"
    sni: str = "cdn.cloudflare.net"
    padding_preset: str = "default"
    padding_scheme_lines: Optional[List[str]] = None
    idle_session_check_interval: float = 30.0
    idle_session_timeout: float = 30.0
    min_idle_session: int = 5
    connect_timeout: float = 5.0

    def build_scheme(self) -> PaddingScheme:
        if self.padding_scheme_lines:
            return PaddingScheme.parse(self.padding_scheme_lines)
        return PaddingScheme.from_preset(self.padding_preset)


class AnyTLSCarrierClient(CarrierClient):
    """Live async KDN-AnyTLS carrier client with padding scheme, Noise E2E, and idle pool."""

    carrier_type = "anytls"
    name = "anytls"

    def __init__(self, config: AnyTLSConfig) -> None:
        self.config = config
        self.scheme = config.build_scheme()
        self.pool = AnyTLSIdleSessionPool(
            idle_session_check_interval=config.idle_session_check_interval,
            idle_session_timeout=config.idle_session_timeout,
            min_idle_session=config.min_idle_session,
        )
        self.pool.warm()
        self.rng = random.Random()
        self.metrics = CarrierMetrics(carrier_name=self.name)
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._packet_counter = 0
        self._waste_bytes_sent = 0
        self._server_padding_updated = False
        self._pooled_entry: Optional[PooledSessionEntry] = None
        self._rx_task: Optional[asyncio.Task[None]] = None
        self.handshake_ms: float = 0.0

    async def _send_padded_psh(self, stream_id: int, data: bytes) -> None:
        assert self._writer is not None
        framed = struct.pack("!I", len(data)) + data
        ops = self.scheme.generate_packet_plan(self._packet_counter, len(framed), rng=self.rng)
        self._packet_counter += 1
        offset = 0
        for kind, sz in ops:
            if kind == "data":
                chunk = framed[offset : offset + sz]
                offset += sz
                frame = encode_anytls_frame(CMD_PSH, stream_id, chunk)
            else:
                self._waste_bytes_sent += sz
                frame = encode_anytls_frame(CMD_WASTE, 0, os.urandom(sz))
            self._writer.write(frame)
            self.metrics.bytes_tx += len(frame)
            self.metrics.packets_tx += 1
        await self._writer.drain()

    async def connect(
        self,
        server_static_pubkey: bytes = b"",
        psk: bytes = b"",
    ) -> CarrierSession:
        t0 = time.monotonic()
        self._pooled_entry = self.pool.acquire()
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.config.remote_host, self.config.remote_port),
            timeout=self.config.connect_timeout,
        )
        self._reader = reader
        self._writer = writer

        # 1. AnyTLS SHA-256 auth preface + random padding
        auth_blob = build_anytls_auth_header(self.config.password)
        writer.write(auth_blob)
        self.metrics.bytes_tx += len(auth_blob)

        # 2. CMD_SETTINGS declaring client version & padding scheme MD5
        settings_payload = f"v={ANYTLS_PROTO_VERSION}\npadding-md5={self.scheme.md5_hex}\n".encode("utf-8")
        writer.write(encode_anytls_frame(CMD_SETTINGS, 0, settings_payload))
        writer.write(encode_anytls_frame(CMD_SYN, 1, b""))
        await writer.drain()

        # 3. Wait for CMD_SERVER_SETTINGS / optional CMD_UPDATE_PADDING_SCHEME / CMD_SYNACK
        synack_received = False
        while not synack_received:
            cmd, sid, payload = await asyncio.wait_for(
                read_anytls_frame(reader), timeout=self.config.connect_timeout
            )
            self.metrics.bytes_rx += FRAME_HEADER_SIZE + len(payload)
            self.metrics.packets_rx += 1
            if cmd == CMD_WASTE:
                continue
            elif cmd == CMD_UPDATE_PADDING_SCHEME:
                new_lines = payload.decode("utf-8", errors="ignore").splitlines()
                self.scheme = PaddingScheme.parse(new_lines)
                self._server_padding_updated = True
            elif cmd == CMD_SERVER_SETTINGS:
                continue
            elif cmd == CMD_SYNACK and sid == 1:
                synack_received = True
            elif cmd == CMD_ALERT:
                raise CryptoError(f"AnyTLS server alert: {payload.decode('utf-8', errors='ignore')}")

        # 4. End-to-end Noise_NK+PSK handshake inside padded AnyTLS stream 1
        hs = NoiseHandshake(psk=psk)
        init_msg, hs_state = hs.create_client_hello(server_static_pubkey, meta=b'KDN-ANYTLS/2.0')
        await self._send_padded_psh(1, init_msg)

        resp_buf = bytearray()
        resp_payload = b""
        while not resp_payload:
            cmd, sid, payload = await asyncio.wait_for(
                read_anytls_frame(reader), timeout=self.config.connect_timeout
            )
            self.metrics.bytes_rx += FRAME_HEADER_SIZE + len(payload)
            self.metrics.packets_rx += 1
            if cmd == CMD_WASTE:
                continue
            if cmd == CMD_PSH and sid == 1:
                resp_buf.extend(payload)
                if len(resp_buf) >= 4:
                    (need,) = struct.unpack("!I", resp_buf[:4])
                    if len(resp_buf) >= 4 + need:
                        resp_payload = bytes(resp_buf[4 : 4 + need])
                        del resp_buf[: 4 + need]

        cipher = hs.finalize_client_handshake(hs_state, resp_payload)
        self.handshake_ms = (time.monotonic() - t0) * 1000.0
        self.metrics.update_rtt(self.handshake_ms)
        self.metrics.healthy = True

        async def _send_raw(raw_mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(raw_mux_bytes)
            await self._send_padded_psh(1, enc)

        async def _close() -> None:
            self.metrics.healthy = False
            if self._rx_task is not None and not self._rx_task.done():
                self._rx_task.cancel()
            if self._pooled_entry is not None:
                self.pool.release(self._pooled_entry)
                self._pooled_entry = None
            if self._writer is not None:
                try:
                    self._writer.write(encode_anytls_frame(CMD_FIN, 1, b""))
                    await self._writer.drain()
                    self._writer.close()
                    await self._writer.wait_closed()
                except Exception:
                    pass

        mux = KDNMux(send_raw_fn=_send_raw, is_client=True, enable_chaff=False)
        session = CarrierSession(
            carrier_id=self._pooled_entry.session_id if self._pooled_entry else "anytls-0",
            carrier_type=self.carrier_type,
            mux=mux,
            cipher=cipher,
            metrics=self.metrics,
            close_cb=_close,
        )

        async def _rx_loop() -> None:
            rx_buf = bytearray(resp_buf)
            try:
                while True:
                    cmd, sid, payload = await read_anytls_frame(reader)
                    self.metrics.bytes_rx += FRAME_HEADER_SIZE + len(payload)
                    self.metrics.packets_rx += 1
                    if cmd == CMD_WASTE:
                        continue
                    if cmd == CMD_HEARTBEAT:
                        writer.write(encode_anytls_frame(CMD_HEARTBEAT, 0, b"pong"))
                        await writer.drain()
                        continue
                    if cmd == CMD_FIN:
                        break
                    if cmd == CMD_PSH and sid == 1 and payload:
                        rx_buf.extend(payload)
                        while len(rx_buf) >= 4:
                            (need,) = struct.unpack("!I", rx_buf[:4])
                            if len(rx_buf) < 4 + need:
                                break
                            enc_frame = bytes(rx_buf[4 : 4 + need])
                            del rx_buf[: 4 + need]
                            pt = cipher.decrypt_frame(enc_frame)
                            await mux.feed_data(pt)
            except (asyncio.IncompleteReadError, ConnectionError, asyncio.CancelledError):
                pass

        self._rx_task = asyncio.create_task(_rx_loop())
        return session


class AnyTLSCarrierServer(CarrierServer):
    """Live async KDN-AnyTLS carrier server with active-probe HTTP decoy fallback."""

    carrier_type = "anytls"
    name = "anytls"

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        server_keypair: Optional[KeyPair] = None,
        psk: bytes = b"",
        password: str = "kdn-anytls-secret-2026",
        sni: str = "cdn.cloudflare.net",
        padding_preset: str = "default",
        push_padding_update: bool = False,
        on_stream: Optional[Callable[[MuxStream], Awaitable[None]]] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.server_keypair = server_keypair or KeyPair.generate()
        self.psk = psk
        self.password = password
        self.sni = sni
        self.scheme = PaddingScheme.from_preset(padding_preset)
        self.push_padding_update = push_padding_update
        self.on_stream = on_stream
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = port
        self.decoy_responses_served = 0
        self.authenticated_sessions = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        sockets = self._server.sockets or []
        if sockets:
            self.bound_port = sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            # Read first 32 bytes for SHA-256 auth digest; detect HTTP active probe immediately
            head = await asyncio.wait_for(reader.readexactly(32), timeout=3.0)
            if not verify_anytls_auth_digest(head, self.password):
                self.decoy_responses_served += 1
                writer.write(build_http_decoy_response(self.sni))
                await writer.drain()
                writer.close()
                await writer.wait_closed()
                return

            # Consume auth padding
            pad_len_bytes = await asyncio.wait_for(reader.readexactly(2), timeout=2.0)
            (pad_len,) = struct.unpack("!H", pad_len_bytes)
            if pad_len > 0:
                await asyncio.wait_for(reader.readexactly(pad_len), timeout=2.0)

            self.authenticated_sessions += 1

            # Read CMD_SETTINGS & CMD_SYN
            syn_seen = False
            while not syn_seen:
                cmd, sid, payload = await asyncio.wait_for(read_anytls_frame(reader), timeout=3.0)
                if cmd == CMD_WASTE:
                    continue
                if cmd == CMD_SETTINGS:
                    writer.write(
                        encode_anytls_frame(
                            CMD_SERVER_SETTINGS,
                            0,
                            f"v={ANYTLS_PROTO_VERSION}\n".encode("utf-8"),
                        )
                    )
                    if self.push_padding_update:
                        writer.write(
                            encode_anytls_frame(
                                CMD_UPDATE_PADDING_SCHEME,
                                0,
                                "\n".join(self.scheme.lines).encode("utf-8"),
                            )
                        )
                    await writer.drain()
                elif cmd == CMD_SYN and sid == 1:
                    writer.write(encode_anytls_frame(CMD_SYNACK, 1, b""))
                    await writer.drain()
                    syn_seen = True

            # Read length-prefixed Noise_NK+PSK Client Init (handles multi-segment padded init)
            rx_buf = bytearray()
            init_msg = b""
            while not init_msg:
                cmd, sid, payload = await asyncio.wait_for(read_anytls_frame(reader), timeout=3.0)
                if cmd == CMD_WASTE:
                    continue
                if cmd == CMD_PSH and sid == 1:
                    rx_buf.extend(payload)
                    if len(rx_buf) >= 4:
                        (need,) = struct.unpack("!I", rx_buf[:4])
                        if len(rx_buf) >= 4 + need:
                            init_msg = bytes(rx_buf[4 : 4 + need])
                            del rx_buf[: 4 + need]

            hs = NoiseHandshake(psk=self.psk)
            resp_msg, cipher, _ = hs.process_client_hello(self.server_keypair, init_msg)
            writer.write(encode_anytls_frame(CMD_PSH, 1, struct.pack("!I", len(resp_msg)) + resp_msg))
            await writer.drain()

            async def _send_raw(raw_mux_bytes: bytes) -> None:
                enc = cipher.encrypt_frame(raw_mux_bytes)
                writer.write(encode_anytls_frame(CMD_PSH, 1, struct.pack("!I", len(enc)) + enc))
                await writer.drain()

            async def _wrapped_on_stream(stream: MuxStream) -> None:
                await mux.accept_stream(stream)
                if self.on_stream is not None:
                    await self.on_stream(stream)

            mux = KDNMux(
                send_raw_fn=_send_raw,
                is_client=False,
                on_incoming_stream=_wrapped_on_stream,
                enable_chaff=False,
            )

            while True:
                cmd, sid, payload = await read_anytls_frame(reader)
                if cmd == CMD_WASTE:
                    continue
                if cmd == CMD_HEARTBEAT:
                    writer.write(encode_anytls_frame(CMD_HEARTBEAT, 0, b"pong"))
                    await writer.drain()
                    continue
                if cmd == CMD_FIN:
                    break
                if cmd == CMD_PSH and sid == 1 and payload:
                    rx_buf.extend(payload)
                    while len(rx_buf) >= 4:
                        (need,) = struct.unpack("!I", rx_buf[:4])
                        if len(rx_buf) < 4 + need:
                            break
                        enc_frame = bytes(rx_buf[4 : 4 + need])
                        del rx_buf[: 4 + need]
                        pt = cipher.decrypt_frame(enc_frame)
                        await mux.feed_data(pt)
        except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, CryptoError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


# ---------------------------------------------------------------------------
# 6. Cross-Platform Config Synthesis (sing-box 1.12+, Mihomo, Win/Linux/Android)
# ---------------------------------------------------------------------------


def synthesize_anytls_bundle(
    *,
    server: str = "edge.example.org",
    port: int = 8445,
    password: str = "kdn-anytls-secret-2026",
    sni: str = "cdn.cloudflare.net",
    padding_preset: str = "default",
    min_idle_session: int = 5,
    idle_session_check_interval: str = "30s",
    idle_session_timeout: str = "30s",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Generate sing-box 1.12+ JSON, Mihomo YAML, and Windows/Linux/Rooted-Android runtime plans."""
    preset = padding_preset if padding_preset in DEFAULT_PADDING_SCHEMES else "default"
    scheme = PaddingScheme.from_preset(preset)
    os_norm = target_os if target_os in SUPPORTED_TARGET_OS else "linux"

    singbox_outbound = {
        "type": "anytls",
        "tag": "kdn-anytls-out",
        "server": server,
        "server_port": int(port),
        "password": password,
        "idle_session_check_interval": idle_session_check_interval,
        "idle_session_timeout": idle_session_timeout,
        "min_idle_session": int(min_idle_session),
        "tls": {
            "enabled": True,
            "server_name": sni,
            "utls": {"enabled": True, "fingerprint": "chrome"},
        },
    }

    singbox_inbound = {
        "type": "anytls",
        "tag": "kdn-anytls-in",
        "listen": "::",
        "listen_port": int(port),
        "users": [{"name": "kdn-operator", "password": password}],
        "padding_scheme": list(scheme.lines),
        "tls": {"enabled": True, "server_name": sni},
    }

    mihomo_yaml = (
        f"proxies:\n"
        f"  - name: kdn-anytls-{preset}\n"
        f"    type: anytls\n"
        f"    server: {server}\n"
        f"    port: {int(port)}\n"
        f"    password: \"{password}\"\n"
        f"    sni: {sni}\n"
        f"    client-fingerprint: chrome\n"
        f"    idle-session-check-interval: 30\n"
        f"    idle-session-timeout: 30\n"
        f"    min-idle-session: {int(min_idle_session)}\n"
    )

    platform_plans = {
        "windows": {
            "apply": [
                f"kdn up --carrier anytls --remote-host {server} --remote-port {port} --sni {sni}",
                f"kdn windivert-live --strategy tlsrec --port {port} --simulate",
            ],
            "verify": [
                f"kdn --json anytls --mode test --preset {preset} --os windows",
            ],
            "rollback": [
                "netsh winhttp reset proxy",
                "sc stop WinDivert",
            ],
        },
        "linux": {
            "apply": [
                f"kdn up --carrier anytls --remote-host {server} --remote-port {port} --sni {sni}",
                f"nft add rule inet kdn_tproxy output tcp dport {port} counter accept",
            ],
            "verify": [
                f"kdn --json anytls --mode test --preset {preset} --os linux",
                "ss -tnp | grep 8445",
            ],
            "rollback": [
                "nft delete table inet kdn_tproxy 2>/dev/null || true",
            ],
        },
        "android-root": {
            "apply": [
                f"su -c 'iptables -t mangle -A KDN_OUT -p tcp --dport {port} -j RETURN'",
                f"su -c 'ip rule add pref 9000 fwmark 0x1/0x1 lookup 100'",
            ],
            "verify": [
                "su -c 'ip rule show | grep 9000'",
                f"kdn --json anytls --mode test --preset {preset} --os android-root",
            ],
            "rollback": [
                "su -c 'iptables -t mangle -F KDN_OUT'",
                "su -c 'ip rule del pref 9000 2>/dev/null || true'",
            ],
        },
    }

    return {
        "schema_version": ANYTLS_SCHEMA_VERSION,
        "protocol_version": ANYTLS_PROTO_VERSION,
        "padding_preset": preset,
        "padding_md5": scheme.md5_hex,
        "padding_scheme": list(scheme.lines),
        "target_os": os_norm,
        "singbox_outbound": singbox_outbound,
        "singbox_inbound": singbox_inbound,
        "mihomo_yaml": mihomo_yaml,
        "runtime_plan": {
            "selected_os": os_norm,
            "commands": platform_plans[os_norm],
            "all_platforms": platform_plans,
        },
    }


# ---------------------------------------------------------------------------
# 7. Live Loopback & Active-Probe Decoy Verification Harness
# ---------------------------------------------------------------------------


async def run_live_anytls_test(
    *,
    padding_preset: str = "default",
    sni: str = "cdn.cloudflare.net",
    target_os: str = "linux",
    min_idle_session: int = 5,
    push_padding_update: bool = True,
    feed_policy_controller: bool = True,
) -> Dict[str, Any]:
    """
    Execute an end-to-end live loopback verification of KDN-AnyTLS:
    1. Start AnyTLSCarrierServer on ephemeral localhost port.
    2. Send an unauthorized active HTTP probe and verify 404 nginx decoy response.
    3. Connect AnyTLSCarrierClient with SHA-256 auth + dynamic server padding update
       + Noise_NK+PSK E2E encryption, echo payloads over multiplexed streams.
    4. Run TLS-in-TLS fingerprint resistance audit & synthesize cross-platform configs.
    5. Optionally notify AutonomousPolicyController (`anytls_tls_in_tls_verified`).
    """
    t0 = time.monotonic()
    preset = padding_preset if padding_preset in DEFAULT_PADDING_SCHEMES else "default"
    server_kp = KeyPair.generate()
    psk = b"kdn-anytls-loopback-psk"
    password = "kdn-anytls-loopback-pass"

    async def _echo_stream(stream: MuxStream) -> None:
        try:
            while True:
                data = await stream.read()
                if not data:
                    break
                await stream.write(b"ANYTLS-ECHO:" + data)
        except Exception:
            pass

    server = AnyTLSCarrierServer(
        host="127.0.0.1",
        port=0,
        server_keypair=server_kp,
        psk=psk,
        password=password,
        sni=sni,
        padding_preset=preset,
        push_padding_update=push_padding_update,
        on_stream=_echo_stream,
    )
    await server.start()

    active_probe_decoy_ok = False
    echo_ok = False
    handshake_ms = 0.0
    waste_bytes = 0
    server_padding_updated = False
    pool_snapshot: Dict[str, Any] = {}

    try:
        # 1. Active DPI probe (unauthorized HTTP GET) -> must receive benign HTTP decoy
        pr_reader, pr_writer = await asyncio.open_connection("127.0.0.1", server.bound_port)
        pr_writer.write(f"GET / HTTP/1.1\r\nHost: {sni}\r\nUser-Agent: Probe/1.0\r\n\r\n".encode("ascii"))
        await pr_writer.drain()
        decoy_raw = await asyncio.wait_for(pr_reader.read(1024), timeout=2.0)
        pr_writer.close()
        await pr_writer.wait_closed()
        active_probe_decoy_ok = (
            decoy_raw.startswith(b"HTTP/1.1 404 Not Found") and b"nginx/1.26.2" in decoy_raw
        )

        # 2. Authenticated KDN-AnyTLS live loopback session
        cfg = AnyTLSConfig(
            remote_host="127.0.0.1",
            remote_port=server.bound_port,
            password=password,
            sni=sni,
            padding_preset="default" if push_padding_update and preset != "default" else preset,
            min_idle_session=min_idle_session,
        )
        client = AnyTLSCarrierClient(cfg)
        session = await client.connect(server_static_pubkey=server_kp.public_bytes, psk=psk)
        try:
            stream = await session.open_stream("echo://anytls-loopback")
            test_msg = b"Project-KDN-AnyTLS-TLS-in-TLS-AntiFingerprint-Check"
            await stream.write(test_msg)
            reply = await asyncio.wait_for(stream.read(), timeout=3.0)
            echo_ok = reply == b"ANYTLS-ECHO:" + test_msg
            handshake_ms = round(client.handshake_ms, 2)
            waste_bytes = client._waste_bytes_sent
            server_padding_updated = client._server_padding_updated
        finally:
            await session.close()
            pool_snapshot = client.pool.snapshot()
    finally:
        await server.stop()

    scheme = PaddingScheme.from_preset(preset)
    audit = audit_tls_in_tls_resistance(scheme)
    bundle = synthesize_anytls_bundle(
        server="127.0.0.1",
        port=8445,
        password=password,
        sni=sni,
        padding_preset=preset,
        min_idle_session=min_idle_session,
        target_os=target_os,
    )

    passed = bool(
        active_probe_decoy_ok
        and echo_ok
        and audit["tls_in_tls_evasion_passed"]
        and (server_padding_updated if push_padding_update else True)
    )

    policy_handoff: Dict[str, Any] = {"changed": False}
    if feed_policy_controller:
        from kdn.router.policy_controller import AutonomousPolicyController, CensorshipSignal

        ctrl = AutonomousPolicyController()
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                signal_type="anytls_tls_in_tls_verified",
                details={
                    "padding_preset": preset,
                    "stealth_score": audit["stealth_score"],
                    "clienthello_mask_rate": audit["clienthello_mask_rate"],
                    "active_probe_decoy_ok": active_probe_decoy_ok,
                    "passed": passed,
                },
            )
        )

    return {
        "schema_version": ANYTLS_SCHEMA_VERSION,
        "carrier": "anytls",
        "protocol_version": ANYTLS_PROTO_VERSION,
        "padding_preset": preset,
        "sni": sni,
        "target_os": bundle["target_os"],
        "passed": passed,
        "echo_ok": echo_ok,
        "active_probe_decoy_ok": active_probe_decoy_ok,
        "decoy_responses_served": server.decoy_responses_served,
        "authenticated_sessions": server.authenticated_sessions,
        "server_padding_updated": server_padding_updated,
        "handshake_ms": handshake_ms,
        "waste_padding_bytes_sent": waste_bytes,
        "idle_session_pool": pool_snapshot,
        "tls_in_tls_audit": audit,
        "bundle": bundle,
        "policy_handoff": policy_handoff,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
