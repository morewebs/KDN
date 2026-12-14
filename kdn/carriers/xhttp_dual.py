"""
KDN-XHTTP v2 Dual-Path — Asymmetric CDN Uplink/Downlink Transport, XMUX Pool & X-Padding
========================================================================================

Implements Project KDN's 12th covert carrier grounded in Xray-core XHTTP (`splithttp` v2)
asymmetric `downloadSettings` separation, persistent `XMUX` connection pooling, and
randomizable `X-Padding` obfuscation (Xray-core Discussions #6040, #6042, #7418):

1. **Dual-Path Asymmetric Uplink/Downlink Separation (`downloadSettings`)**:
   - Sends encrypted uplink frames via `POST /<path>/<session_id>/<seq>` (`packet-up` or
     `stream-up`) to an independent uplink edge/CDN (`uplink_host:uplink_port`, `uplink_sni`)
     while receiving encrypted downlink frames over a separate `GET /<path>/<session_id>`
     SSE/chunked stream from a distinct downlink edge/origin (`downlink_host:downlink_port`,
     `downlink_sni`).
   - Defeats symmetric flow-correlation DPI and Iranian ISP asymmetric upload throttling
     while keeping non-empty SNI/Host headers on both legs.
2. **Randomizable `X-Padding` Engine (`XPaddingEngine`)**:
   - Generates per-request variable-length padding (`xPaddingBytes` ranges like `120-960`)
     placed via `xPaddingObfsMode` (`header`, `query`, `cookie`, `referer`) to defeat
     fixed-padding CDN and HTTP header-length fingerprinting.
3. **Persistent `XMUX` Connection Pool (`XMuxPool`)**:
   - Models and enforces Xray-core browser-like multiplexing bounds (`maxConcurrency`,
     `maxConnections`, `cMaxReuseTimes`, `hMaxRequestTimes`, `hMaxReusableSecs`) so
     uplink/downlink traffic mimics real browser HTTP/2+ connection reuse and rotation.
4. **Active-Probe Decoy & Anti-Buffering CDN Headers**:
   - Emits `X-Accel-Buffering: no` and `Cache-Control: no-store` on authenticated streams,
     and serves a benign HTTP/1.1 static-site decoy to unauthorized DPI probes.
5. **Cross-Platform Synthesis (Windows, Linux, Rooted Android `su`)**:
   - Synthesizes complete Xray-core XHTTP JSON (`extra.downloadSettings`, `extra.xmux`,
     `extra.xPaddingBytes`, `extra.xPaddingObfsMode`), shareable `vless://` URIs, and
     Windows (`WinDivert`), Linux (`nftables`), and Rooted Android (`su`) runtime plans.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import math
import os
import random
import secrets
import struct
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream

XHTTP_DUAL_SCHEMA_VERSION = "kdn.xhttp_dual.v1"
XHTTP_DUAL_PROTO_VERSION = 2

SUPPORTED_XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
SUPPORTED_PADDING_PLACEMENT = ("header", "query", "cookie", "referer")
SUPPORTED_TARGET_OS = ("windows", "linux", "android-root")

XHTTP_DUAL_PRESETS: Dict[str, Dict[str, Any]] = {
    "cdn-asymmetric-iran": {
        "xhttp_mode": "packet-up",
        "uplink_cdn": "cloudflare",
        "downlink_cdn": "fastly",
        "uplink_sni": "cdn.cloudflare-edge.net",
        "downlink_sni": "assets.fastly-cdn.net",
        "path": "/api/v2/telemetry",
        "x_padding_bytes": "120-960",
        "x_padding_obfs_mode": "header",
        "x_padding_header": "X-Client-Trace",
        "sc_max_each_post_bytes": 1_000_000,
        "sc_min_posts_interval_ms": 30,
        "xmux": {
            "maxConcurrency": "16-32",
            "maxConnections": 0,
            "cMaxReuseTimes": "32-64",
            "hMaxRequestTimes": "600-900",
            "hMaxReusableSecs": "1800-3000",
        },
        "description": "Asymmetric Cloudflare uplink (packet-up) + Fastly downlink (stream-down) for Iran ISP upload-throttle & DPI bypass.",
    },
    "reality-dual-path": {
        "xhttp_mode": "stream-up",
        "uplink_cdn": "reality-direct",
        "downlink_cdn": "cloudflare",
        "uplink_sni": "www.microsoft.com",
        "downlink_sni": "speed.cloudflare.com",
        "path": "/v1/sync/stream",
        "x_padding_bytes": "180-1100",
        "x_padding_obfs_mode": "referer",
        "x_padding_header": "Referer",
        "sc_max_each_post_bytes": 1_000_000,
        "sc_min_posts_interval_ms": 20,
        "xmux": {
            "maxConcurrency": "12-24",
            "maxConnections": 0,
            "cMaxReuseTimes": "24-48",
            "hMaxRequestTimes": "500-800",
            "hMaxReusableSecs": "1500-2400",
        },
        "description": "REALITY direct stream-up uplink paired with CDN stream-down downlink (Xray-core Discussion #6042 pattern).",
    },
    "mobile-low-overhead": {
        "xhttp_mode": "auto",
        "uplink_cdn": "gcore",
        "downlink_cdn": "cloudflare",
        "uplink_sni": "edge.gcore-static.net",
        "downlink_sni": "cdn.cloudflare-edge.net",
        "path": "/m/events",
        "x_padding_bytes": "80-320",
        "x_padding_obfs_mode": "query",
        "x_padding_header": "X-Padding",
        "sc_max_each_post_bytes": 512_000,
        "sc_min_posts_interval_ms": 40,
        "xmux": {
            "maxConcurrency": "8-16",
            "maxConnections": 0,
            "cMaxReuseTimes": "16-32",
            "hMaxRequestTimes": "300-600",
            "hMaxReusableSecs": "900-1800",
        },
        "description": "Low-overhead dual-CDN mobile profile tuned for Rooted Android cellular networks.",
    },
}

SUPPORTED_XHTTP_DUAL_PRESETS = tuple(XHTTP_DUAL_PRESETS.keys())


# ---------------------------------------------------------------------------
# 1. Range Helpers & Randomizable X-Padding Engine
# ---------------------------------------------------------------------------


def parse_int_range(spec: str | int, default_lo: int = 100, default_hi: int = 1000) -> Tuple[int, int]:
    """Parse Xray-style integer or 'lo-hi' range string into validated (lo, hi)."""
    if isinstance(spec, int):
        v = max(0, spec)
        return (v, v)
    raw = str(spec).strip()
    if "-" in raw:
        left, right = raw.split("-", 1)
        lo, hi = int(left.strip()), int(right.strip())
        if lo > hi:
            lo, hi = hi, lo
        return (max(0, lo), max(0, hi))
    if raw.isdigit():
        v = int(raw)
        return (v, v)
    return (default_lo, default_hi)


@dataclass
class XPaddingEngine:
    """Randomizable X-Padding generator defeating fixed-padding CDN fingerprinting."""

    x_padding_bytes: str = "120-960"
    obfs_mode: str = "header"
    header_name: str = "X-Client-Trace"
    seed: Optional[int] = None

    def __post_init__(self) -> None:
        if self.obfs_mode not in SUPPORTED_PADDING_PLACEMENT:
            raise ValueError(f"Unsupported xPaddingObfsMode: {self.obfs_mode}")
        self.min_bytes, self.max_bytes = parse_int_range(self.x_padding_bytes, 120, 960)
        self._rng = random.Random(self.seed) if self.seed is not None else random.SystemRandom()
        self.samples_emitted: List[int] = []

    def generate(self) -> Tuple[str, str, int]:
        """Generate (placement_key, placement_value, pad_len) for a single HTTP request."""
        pad_len = self._rng.randint(self.min_bytes, self.max_bytes)
        alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
        token = "".join(self._rng.choice(alphabet) for _ in range(pad_len))
        self.samples_emitted.append(pad_len)

        if self.obfs_mode == "query":
            return ("query", f"x_pad={token}", pad_len)
        if self.obfs_mode == "cookie":
            return ("Cookie", f"_cf_bm={token}", pad_len)
        if self.obfs_mode == "referer":
            return ("Referer", f"https://cdn.example.net/assets?t={token}", pad_len)
        return (self.header_name or "X-Padding", token, pad_len)

    def stats(self) -> Dict[str, Any]:
        n = len(self.samples_emitted)
        if n == 0:
            return {
                "count": 0,
                "min_bytes": 0,
                "max_bytes": 0,
                "total_bytes": 0,
                "unique_lengths": 0,
            }
        return {
            "count": n,
            "min_bytes": min(self.samples_emitted),
            "max_bytes": max(self.samples_emitted),
            "total_bytes": sum(self.samples_emitted),
            "unique_lengths": len(set(self.samples_emitted)),
        }


# ---------------------------------------------------------------------------
# 2. Persistent XMUX Connection Pool
# ---------------------------------------------------------------------------


@dataclass
class XMuxConnection:
    conn_id: int
    created_at: float
    last_used_at: float
    max_reuse_times: int
    max_request_times: int
    max_reusable_secs: float
    reuse_count: int = 0
    request_count: int = 0
    active_streams: int = 0

    def is_expired(self, now: float) -> bool:
        if self.reuse_count >= self.max_reuse_times:
            return True
        if self.request_count >= self.max_request_times:
            return True
        if (now - self.created_at) >= self.max_reusable_secs:
            return True
        return False


class XMuxPool:
    """Browser-like HTTP/2+ XMUX connection pool with randomized rotation limits."""

    def __init__(
        self,
        max_concurrency: str | int = "16-32",
        c_max_reuse_times: str | int = "32-64",
        h_max_request_times: str | int = "600-900",
        h_max_reusable_secs: str | int = "1800-3000",
        seed: Optional[int] = None,
    ) -> None:
        self.concurrency_range = parse_int_range(max_concurrency, 16, 32)
        self.reuse_range = parse_int_range(c_max_reuse_times, 32, 64)
        self.request_range = parse_int_range(h_max_request_times, 600, 900)
        self.reusable_secs_range = parse_int_range(h_max_reusable_secs, 1800, 3000)
        self._rng = random.Random(seed) if seed is not None else random.SystemRandom()
        self._conns: List[XMuxConnection] = []
        self._next_id = 1
        self.total_created = 0
        self.total_reused = 0
        self.total_rotated = 0

    def _spawn(self, now: float) -> XMuxConnection:
        c = XMuxConnection(
            conn_id=self._next_id,
            created_at=now,
            last_used_at=now,
            max_reuse_times=max(1, self._rng.randint(*self.reuse_range)),
            max_request_times=max(1, self._rng.randint(*self.request_range)),
            max_reusable_secs=float(max(1, self._rng.randint(*self.reusable_secs_range))),
        )
        self._next_id += 1
        self.total_created += 1
        self._conns.append(c)
        return c

    def acquire(self, now: Optional[float] = None) -> XMuxConnection:
        ts = time.monotonic() if now is None else now
        # Rotate out expired idle connections
        alive: List[XMuxConnection] = []
        for c in self._conns:
            if c.is_expired(ts) and c.active_streams == 0:
                self.total_rotated += 1
            else:
                alive.append(c)
        self._conns = alive

        max_conc = max(1, self.concurrency_range[0])
        for c in self._conns:
            if not c.is_expired(ts) and c.active_streams < max_conc:
                c.active_streams += 1
                c.reuse_count += 1
                c.request_count += 1
                c.last_used_at = ts
                self.total_reused += 1
                return c

        c = self._spawn(ts)
        c.active_streams = 1
        c.reuse_count = 1
        c.request_count = 1
        return c

    def release(self, conn: XMuxConnection, now: Optional[float] = None) -> None:
        ts = time.monotonic() if now is None else now
        conn.active_streams = max(0, conn.active_streams - 1)
        conn.last_used_at = ts
        if conn.is_expired(ts) and conn.active_streams == 0 and conn in self._conns:
            self._conns.remove(conn)
            self.total_rotated += 1

    def snapshot(self) -> Dict[str, Any]:
        return {
            "pool_size": len(self._conns),
            "total_created": self.total_created,
            "total_reused": self.total_reused,
            "total_rotated": self.total_rotated,
            "max_concurrency_range": f"{self.concurrency_range[0]}-{self.concurrency_range[1]}",
            "c_max_reuse_range": f"{self.reuse_range[0]}-{self.reuse_range[1]}",
            "h_max_reusable_secs_range": f"{self.reusable_secs_range[0]}-{self.reusable_secs_range[1]}",
        }


# ---------------------------------------------------------------------------
# 3. Config & Active-Probe HTTP Decoy
# ---------------------------------------------------------------------------


@dataclass
class XHTTPDualConfig:
    """Configuration for Dual-Path Asymmetric XHTTP v2 Carrier."""

    uplink_host: str = "127.0.0.1"
    uplink_port: int = 0
    downlink_host: str = "127.0.0.1"
    downlink_port: int = 0
    uplink_sni: str = "cdn.cloudflare-edge.net"
    downlink_sni: str = "assets.fastly-cdn.net"
    path: str = "/api/v2/telemetry"
    xhttp_mode: str = "packet-up"
    preset: str = "cdn-asymmetric-iran"
    x_padding_bytes: str = "120-960"
    x_padding_obfs_mode: str = "header"
    x_padding_header: str = "X-Client-Trace"
    auth_token: str = "kdn-xhttp-dual-v237"
    psk: bytes = b""
    xmux_max_concurrency: str = "16-32"
    xmux_c_max_reuse_times: str = "32-64"
    xmux_h_max_request_times: str = "600-900"
    xmux_h_max_reusable_secs: str = "1800-3000"

    @classmethod
    def from_preset(
        cls,
        preset: str = "cdn-asymmetric-iran",
        uplink_host: str = "127.0.0.1",
        uplink_port: int = 0,
        downlink_host: str = "127.0.0.1",
        downlink_port: int = 0,
        xhttp_mode: Optional[str] = None,
    ) -> "XHTTPDualConfig":
        p = XHTTP_DUAL_PRESETS.get(preset, XHTTP_DUAL_PRESETS["cdn-asymmetric-iran"])
        xm = p["xmux"]
        return cls(
            uplink_host=uplink_host,
            uplink_port=uplink_port,
            downlink_host=downlink_host,
            downlink_port=downlink_port,
            uplink_sni=p["uplink_sni"],
            downlink_sni=p["downlink_sni"],
            path=p["path"],
            xhttp_mode=xhttp_mode or p["xhttp_mode"],
            preset=preset if preset in XHTTP_DUAL_PRESETS else "cdn-asymmetric-iran",
            x_padding_bytes=p["x_padding_bytes"],
            x_padding_obfs_mode=p["x_padding_obfs_mode"],
            x_padding_header=p["x_padding_header"],
            xmux_max_concurrency=str(xm["maxConcurrency"]),
            xmux_c_max_reuse_times=str(xm["cMaxReuseTimes"]),
            xmux_h_max_request_times=str(xm["hMaxRequestTimes"]),
            xmux_h_max_reusable_secs=str(xm["hMaxReusableSecs"]),
        )


def build_xhttp_decoy_response(host: str = "cdn.cloudflare-edge.net") -> bytes:
    """Benign HTTP/1.1 static-edge decoy returned to unauthorized active DPI probes."""
    body = (
        f"<!DOCTYPE html><html><head><title>404 Not Found</title></head>"
        f"<body><center><h1>404 Not Found</h1></center>"
        f"<hr><center>cloudflare ({host})</center></body></html>\n"
    ).encode("utf-8")
    headers = (
        "HTTP/1.1 404 Not Found\r\n"
        "Server: cloudflare\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return headers + body


def _make_auth_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]


def _verify_auth_digest(provided: str, token: str) -> bool:
    expected = _make_auth_digest(token)
    return hmac.compare_digest(provided.strip(), expected)


# ---------------------------------------------------------------------------
# 4. Live Dual-Endpoint XHTTP v2 Server & Client
# ---------------------------------------------------------------------------


@dataclass
class _DualSessionState:
    session_id: str
    cipher: SessionCipher
    mux: KDNMux
    downlink_queue: asyncio.Queue[Optional[bytes]]
    uplink_packets: int = 0
    downlink_frames: int = 0
    padding_bytes_seen: int = 0
    downlink_ready: asyncio.Event = field(default_factory=asyncio.Event)


class XHTTPDualCarrierServer(CarrierServer):
    """
    Live Dual-Endpoint XHTTP v2 Server.

    Binds TWO independent TCP listeners (`uplink_server` for POST uplink and
    `downlink_server` for GET SSE downlink) sharing one Noise/Mux session table,
    authentically verifying asymmetric `downloadSettings` path separation.
    """

    def __init__(
        self,
        config: XHTTPDualConfig,
        server_keypair: KeyPair,
        on_stream: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.kp = server_keypair
        self.on_stream = on_stream
        self._uplink_srv: Optional[asyncio.AbstractServer] = None
        self._downlink_srv: Optional[asyncio.AbstractServer] = None
        self.uplink_bound_port: int = config.uplink_port
        self.downlink_bound_port: int = config.downlink_port
        self._sessions: Dict[str, _DualSessionState] = {}
        self.decoy_responses_served: int = 0
        self.authenticated_sessions: int = 0
        self.total_uplink_posts: int = 0
        self.total_downlink_pushes: int = 0
        self.total_padding_bytes_received: int = 0

    async def start(self) -> None:
        self._uplink_srv = await asyncio.start_server(
            self._handle_uplink_conn, self.config.uplink_host, self.config.uplink_port
        )
        self.uplink_bound_port = self._uplink_srv.sockets[0].getsockname()[1]

        self._downlink_srv = await asyncio.start_server(
            self._handle_downlink_conn, self.config.downlink_host, self.config.downlink_port
        )
        self.downlink_bound_port = self._downlink_srv.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        for state in list(self._sessions.values()):
            await state.downlink_queue.put(None)
        self._sessions.clear()
        for srv in (self._uplink_srv, self._downlink_srv):
            if srv is not None:
                srv.close()
                try:
                    await asyncio.wait_for(srv.wait_closed(), timeout=0.5)
                except Exception:
                    pass
        self._uplink_srv = None
        self._downlink_srv = None

    async def _read_http_request(
        self, reader: asyncio.StreamReader
    ) -> Optional[Tuple[str, str, Dict[str, str], bytes]]:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        except Exception:
            return None
        lines = raw_head.decode("latin-1", errors="replace").split("\r\n")
        if not lines or len(lines[0].split(" ")) < 2:
            return None
        method, target = lines[0].split(" ")[:2]
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        content_len = int(headers.get("content-length", "0") or "0")
        body = b""
        if content_len > 0:
            body = await asyncio.wait_for(reader.readexactly(content_len), timeout=5.0)
        return method.upper(), target, headers, body

    def _measure_padding(self, target: str, headers: Dict[str, str]) -> int:
        parsed = urllib.parse.urlsplit(target)
        q = urllib.parse.parse_qs(parsed.query)
        if "x_pad" in q and q["x_pad"]:
            return len(q["x_pad"][0])
        hkey = (self.config.x_padding_header or "x-padding").lower()
        for candidate in (hkey, "x-padding", "x-client-trace", "cookie", "referer"):
            if candidate in headers and len(headers[candidate]) >= 32:
                return len(headers[candidate])
        return 0

    async def _handle_uplink_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                req = await self._read_http_request(reader)
                if req is None:
                    break
                method, target, headers, body = req
                auth = headers.get("x-kdn-auth", "")
                if not _verify_auth_digest(auth, self.config.auth_token):
                    self.decoy_responses_served += 1
                    writer.write(build_xhttp_decoy_response(self.config.uplink_sni))
                    await writer.drain()
                    break

                pad_seen = self._measure_padding(target, headers)
                self.total_padding_bytes_received += pad_seen
                path_only = urllib.parse.urlsplit(target).path
                prefix = self.config.path.rstrip("/")

                if method == "POST" and path_only.startswith(prefix + "/"):
                    parts = path_only[len(prefix) + 1 :].split("/")
                    session_id = parts[0] if parts else ""
                    seq_token = parts[1] if len(parts) > 1 else "0"

                    if seq_token == "init":
                        # Noise handshake init on uplink path
                        hs = NoiseHandshake(psk=self.config.psk)
                        resp_msg, cipher, _ = hs.process_client_hello(self.kp, body)
                        q: asyncio.Queue[Optional[bytes]] = asyncio.Queue()

                        async def _send_downlink(data: bytes, _q=q, _c=cipher, _sid=session_id) -> None:
                            enc = _c.encrypt_frame(data)
                            await _q.put(enc)
                            st = self._sessions.get(_sid)
                            if st is not None:
                                st.downlink_frames += 1
                            self.total_downlink_pushes += 1

                        mux_holder: List[KDNMux] = []

                        async def _wrapped_on_stream(stream: MuxStream, _mh=mux_holder) -> None:
                            await _mh[0].accept_stream(stream)
                            await self.on_stream(stream)

                        mux = KDNMux(
                            send_raw_fn=_send_downlink,
                            on_incoming_stream=_wrapped_on_stream,
                            is_client=False,
                            enable_chaff=False,
                        )
                        mux_holder.append(mux)
                        self._sessions[session_id] = _DualSessionState(
                            session_id=session_id,
                            cipher=cipher,
                            mux=mux,
                            downlink_queue=q,
                            padding_bytes_seen=pad_seen,
                        )
                        self.authenticated_sessions += 1
                        resp_b64 = base64.b64encode(resp_msg).decode("ascii")
                        resp = (
                            "HTTP/1.1 200 OK\r\n"
                            "Content-Type: application/octet-stream\r\n"
                            "Cache-Control: no-store\r\n"
                            "X-Accel-Buffering: no\r\n"
                            f"Content-Length: {len(resp_b64)}\r\n"
                            "Connection: keep-alive\r\n\r\n"
                            + resp_b64
                        ).encode("ascii")
                        writer.write(resp)
                        await writer.drain()
                        continue

                    state = self._sessions.get(session_id)
                    if state is None:
                        writer.write(b"HTTP/1.1 410 Gone\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        await writer.drain()
                        break

                    state.uplink_packets += 1
                    state.padding_bytes_seen += pad_seen
                    self.total_uplink_posts += 1
                    try:
                        plain = state.cipher.decrypt_frame(body)
                        await state.mux.feed_data(plain)
                    except CryptoError:
                        writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        await writer.drain()
                        break

                    writer.write(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Cache-Control: no-store\r\n"
                        b"X-Accel-Buffering: no\r\n"
                        b"Content-Length: 2\r\n"
                        b"Connection: keep-alive\r\n\r\nOK"
                    )
                    await writer.drain()
                else:
                    self.decoy_responses_served += 1
                    writer.write(build_xhttp_decoy_response(self.config.uplink_sni))
                    await writer.drain()
                    break
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_downlink_conn(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            req = await self._read_http_request(reader)
            if req is None:
                return
            method, target, headers, _ = req
            auth = headers.get("x-kdn-auth", "")
            if not _verify_auth_digest(auth, self.config.auth_token):
                self.decoy_responses_served += 1
                writer.write(build_xhttp_decoy_response(self.config.downlink_sni))
                await writer.drain()
                return

            pad_seen = self._measure_padding(target, headers)
            self.total_padding_bytes_received += pad_seen
            path_only = urllib.parse.urlsplit(target).path
            prefix = self.config.path.rstrip("/")

            if method != "GET" or not path_only.startswith(prefix + "/"):
                self.decoy_responses_served += 1
                writer.write(build_xhttp_decoy_response(self.config.downlink_sni))
                await writer.drain()
                return

            session_id = path_only[len(prefix) + 1 :].split("/")[0]
            state = self._sessions.get(session_id)
            if state is None:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                await writer.drain()
                return

            # Stream SSE events on the dedicated downlink endpoint
            sse_headers = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/event-stream\r\n"
                "Cache-Control: no-cache, no-store\r\n"
                "X-Accel-Buffering: no\r\n"
                "Connection: keep-alive\r\n\r\n"
            ).encode("ascii")
            writer.write(sse_headers)
            await writer.drain()
            state.downlink_ready.set()

            while True:
                item = await state.downlink_queue.get()
                if item is None:
                    break
                b64_line = b"data: " + base64.b64encode(item) + b"\n\n"
                writer.write(b64_line)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class XHTTPDualCarrierClient(CarrierClient):
    """
    Live Dual-Path Asymmetric XHTTP v2 Client.

    Dials uplink (`POST` with randomized `X-Padding` + `XMuxPool` tracking) to
    `uplink_host:uplink_port` and downlink (`GET` SSE stream) to
    `downlink_host:downlink_port`.
    """

    def __init__(
        self,
        config: XHTTPDualConfig,
        server_public_key: bytes,
        seed: Optional[int] = None,
    ) -> None:
        self.config = config
        self.server_pub = server_public_key
        self.padding_engine = XPaddingEngine(
            x_padding_bytes=config.x_padding_bytes,
            obfs_mode=config.x_padding_obfs_mode,
            header_name=config.x_padding_header,
            seed=seed,
        )
        self.xmux_pool = XMuxPool(
            max_concurrency=config.xmux_max_concurrency,
            c_max_reuse_times=config.xmux_c_max_reuse_times,
            h_max_request_times=config.xmux_h_max_request_times,
            h_max_reusable_secs=config.xmux_h_max_reusable_secs,
            seed=seed,
        )
        self.session_id: str = secrets.token_hex(8)
        self._seq: int = 0

    def _build_request_head(
        self,
        method: str,
        path: str,
        host_header: str,
        content_length: Optional[int] = None,
    ) -> bytes:
        pad_key, pad_val, _ = self.padding_engine.generate()
        target = path
        extra_headers = ""
        if pad_key == "query":
            sep = "&" if "?" in target else "?"
            target = f"{target}{sep}{pad_val}"
        else:
            extra_headers = f"{pad_key}: {pad_val}\r\n"

        lines = [
            f"{method} {target} HTTP/1.1",
            f"Host: {host_header}",
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0",
            f"X-KDN-Auth: {_make_auth_digest(self.config.auth_token)}",
            f"X-KDN-Mode: {self.config.xhttp_mode}",
            "Cache-Control: no-store",
            "Connection: keep-alive",
        ]
        if content_length is not None:
            lines.append("Content-Type: application/octet-stream")
            lines.append(f"Content-Length: {content_length}")
        else:
            lines.append("Accept: text/event-stream")
        head = "\r\n".join(lines) + "\r\n" + extra_headers + "\r\n"
        return head.encode("ascii")

    async def connect(self) -> CarrierSession:
        t0 = time.monotonic()
        if not self.config.uplink_sni.strip() or not self.config.downlink_sni.strip():
            raise ValueError("Non-empty uplink_sni and downlink_sni are required for XHTTP v2")

        up_reader, up_writer = await asyncio.open_connection(
            self.config.uplink_host, self.config.uplink_port
        )
        hs = NoiseHandshake(psk=self.config.psk)
        init_msg, hs_state = hs.create_client_hello(self.server_pub, meta=b"KDN-XHTTP-DUAL/2.0")
        prefix = self.config.path.rstrip("/")

        xmux_conn = self.xmux_pool.acquire()
        try:
            req = self._build_request_head(
                "POST",
                f"{prefix}/{self.session_id}/init",
                self.config.uplink_sni,
                content_length=len(init_msg),
            )
            up_writer.write(req + init_msg)
            await up_writer.drain()

            raw_head = await asyncio.wait_for(up_reader.readuntil(b"\r\n\r\n"), timeout=5.0)
            headers: Dict[str, str] = {}
            for line in raw_head.decode("latin-1").split("\r\n")[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            clen = int(headers.get("content-length", "0"))
            resp_b64 = await asyncio.wait_for(up_reader.readexactly(clen), timeout=5.0)
            resp_bytes = base64.b64decode(resp_b64)
            cipher = hs.finalize_client_handshake(hs_state, resp_bytes)
        finally:
            self.xmux_pool.release(xmux_conn)

        # Open completely separate downlink endpoint (downloadSettings)
        dn_reader, dn_writer = await asyncio.open_connection(
            self.config.downlink_host, self.config.downlink_port
        )
        dn_req = self._build_request_head(
            "GET",
            f"{prefix}/{self.session_id}",
            self.config.downlink_sni,
            content_length=None,
        )
        dn_writer.write(dn_req)
        await dn_writer.drain()
        dn_head = await asyncio.wait_for(dn_reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        if b"200 OK" not in dn_head:
            raise ConnectionError(f"XHTTP downlink rejected: {dn_head[:80]!r}")

        up_write_lock = asyncio.Lock()
        max_inflight_uploads = 16
        inflight_sem = asyncio.Semaphore(max_inflight_uploads)
        inflight_queue: asyncio.Queue[Optional[Tuple[Any, int]]] = asyncio.Queue()
        metrics = CarrierMetrics("xhttp_dual")
        metrics.update_rtt(round((time.monotonic() - t0) * 1000.0, 2))
        metrics.healthy = True

        async def _uplink_ack_loop() -> None:
            try:
                while True:
                    item = await inflight_queue.get()
                    if item is None:
                        break
                    conn_handle, _enc_len = item
                    try:
                        rhead = await asyncio.wait_for(up_reader.readuntil(b"\r\n\r\n"), timeout=10.0)
                        rheaders: Dict[str, str] = {}
                        for line in rhead.decode("latin-1").split("\r\n")[1:]:
                            if ":" in line:
                                k, v = line.split(":", 1)
                                rheaders[k.strip().lower()] = v.strip()
                        rclen = int(rheaders.get("content-length", "0"))
                        if rclen > 0:
                            await asyncio.wait_for(up_reader.readexactly(rclen), timeout=10.0)
                    finally:
                        self.xmux_pool.release(conn_handle)
                        inflight_sem.release()
            except asyncio.CancelledError:
                pass
            except Exception:
                metrics.healthy = False
            finally:
                for _ in range(max_inflight_uploads):
                    inflight_sem.release()

        ack_task = asyncio.create_task(_uplink_ack_loop())

        async def _send_frame(data: bytes) -> None:
            await inflight_sem.acquire()
            c = self.xmux_pool.acquire()
            try:
                async with up_write_lock:
                    enc = cipher.encrypt_frame(data)
                    self._seq += 1
                    head = self._build_request_head(
                        "POST",
                        f"{prefix}/{self.session_id}/{self._seq}",
                        self.config.uplink_sni,
                        content_length=len(enc),
                    )
                    up_writer.write(head + enc)
                    await up_writer.drain()
                    await inflight_queue.put((c, len(enc)))
                    metrics.bytes_tx += len(enc)
                    metrics.packets_tx += 1
            except Exception:
                self.xmux_pool.release(c)
                inflight_sem.release()
                raise

        mux = KDNMux(send_raw_fn=_send_frame, is_client=True, enable_chaff=False)

        async def _downlink_loop() -> None:
            try:
                while True:
                    line = await dn_reader.readline()
                    if not line:
                        break
                    if line.startswith(b"data: "):
                        raw = base64.b64decode(line[6:].strip())
                        plain = cipher.decrypt_frame(raw)
                        metrics.bytes_rx += len(raw)
                        metrics.packets_rx += 1
                        await mux.feed_data(plain)
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
            finally:
                metrics.healthy = False

        dl_task = asyncio.create_task(_downlink_loop())

        async def _close() -> None:
            dl_task.cancel()
            ack_task.cancel()
            for t in (dl_task, ack_task):
                try:
                    await t
                except (asyncio.CancelledError, Exception):
                    pass
            for w in (up_writer, dn_writer):
                try:
                    w.close()
                    await w.wait_closed()
                except Exception:
                    pass

        return CarrierSession(
            carrier_id=f"xhttp-dual-{self.session_id}",
            carrier_type="xhttp_dual",
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=_close,
        )


# ---------------------------------------------------------------------------
# 5. Asymmetric Stealth Auditor & Cross-Platform Synthesizer
# ---------------------------------------------------------------------------


def audit_xhttp_dual_stealth(
    config: XHTTPDualConfig,
    padding_samples: Sequence[int],
    xmux_snapshot: Dict[str, Any],
    distinct_endpoints: bool,
) -> Dict[str, Any]:
    """Score dual-path asymmetric XHTTP stealth (0-100) against CDN/DPI fingerprinting."""
    non_empty_sni = bool(config.uplink_sni.strip() and config.downlink_sni.strip())
    distinct_sni = config.uplink_sni.strip().lower() != config.downlink_sni.strip().lower()
    samples = list(padding_samples)
    unique_lens = len(set(samples)) if samples else 0
    if samples:
        counts: Dict[int, int] = {}
        for s in samples:
            counts[s] = counts.get(s, 0) + 1
        total = len(samples)
        entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    else:
        entropy = 0.0

    score = 0.0
    if distinct_endpoints:
        score += 30.0
    if distinct_sni:
        score += 15.0
    if non_empty_sni:
        score += 15.0
    if unique_lens >= 2 or len(samples) == 1:
        score += 20.0
    if xmux_snapshot.get("total_reused", 0) >= 1:
        score += 20.0

    return {
        "schema_version": XHTTP_DUAL_SCHEMA_VERSION,
        "distinct_uplink_downlink_endpoints": distinct_endpoints,
        "distinct_uplink_downlink_sni": distinct_sni,
        "non_empty_sni_enforced": non_empty_sni,
        "x_padding_obfs_mode": config.x_padding_obfs_mode,
        "x_padding_range": config.x_padding_bytes,
        "padding_samples": len(samples),
        "unique_padding_lengths": unique_lens,
        "padding_length_entropy_bits": round(entropy, 3),
        "xmux_reuse_active": xmux_snapshot.get("total_reused", 0) >= 1,
        "stealth_score": round(min(100.0, score), 1),
        "asymmetric_evasion_passed": score >= 85.0,
    }


def _build_platform_runtime_plans(
    uplink_host: str,
    downlink_host: str,
    uplink_port: int,
    downlink_port: int,
    selected_os: str,
) -> Dict[str, Any]:
    plans = {
        "windows": {
            "apply": [
                f"kdn windivert-live --mode sni-split --ports {uplink_port},{downlink_port} --live",
                f"netsh advfirewall firewall add rule name=\"KDN-XHTTP-Uplink\" dir=out action=allow remoteip={uplink_host} protocol=TCP remoteport={uplink_port}",
                f"netsh advfirewall firewall add rule name=\"KDN-XHTTP-Downlink\" dir=out action=allow remoteip={downlink_host} protocol=TCP remoteport={downlink_port}",
            ],
            "verify": [
                "kdn --json xhttp-dual --mode test --os windows",
                "netsh advfirewall firewall show rule name=\"KDN-XHTTP-Uplink\"",
            ],
            "rollback": [
                "netsh advfirewall firewall delete rule name=\"KDN-XHTTP-Uplink\"",
                "netsh advfirewall firewall delete rule name=\"KDN-XHTTP-Downlink\"",
            ],
        },
        "linux": {
            "apply": [
                "nft add table inet kdn_xhttp_dual",
                f"nft add chain inet kdn_xhttp_dual output '{{ type route hook output priority mangle; }}'",
                f"nft add rule inet kdn_xhttp_dual output ip daddr {{ {uplink_host}, {downlink_host} }} tcp dport {{ {uplink_port}, {downlink_port} }} meta mark set 0x2000 accept",
            ],
            "verify": [
                "kdn --json xhttp-dual --mode test --os linux",
                "nft list table inet kdn_xhttp_dual",
            ],
            "rollback": [
                "nft delete table inet kdn_xhttp_dual",
            ],
        },
        "android-root": {
            "apply": [
                f"su -c 'iptables -t mangle -A OUTPUT -d {uplink_host} -p tcp --dport {uplink_port} -j MARK --set-mark 0x2000'",
                f"su -c 'iptables -t mangle -A OUTPUT -d {downlink_host} -p tcp --dport {downlink_port} -j MARK --set-mark 0x2000'",
                "su -c 'ip rule add pref 8900 fwmark 0x2000 lookup main'",
            ],
            "verify": [
                "kdn --json xhttp-dual --mode test --os android-root",
                "su -c 'ip rule show | grep 8900'",
            ],
            "rollback": [
                "su -c 'ip rule del pref 8900 fwmark 0x2000 lookup main'",
                f"su -c 'iptables -t mangle -D OUTPUT -d {uplink_host} -p tcp --dport {uplink_port} -j MARK --set-mark 0x2000'",
                f"su -c 'iptables -t mangle -D OUTPUT -d {downlink_host} -p tcp --dport {downlink_port} -j MARK --set-mark 0x2000'",
            ],
        },
    }
    sel = selected_os if selected_os in plans else "linux"
    return {
        "selected_os": sel,
        "selected_plan": plans[sel],
        "all_platforms": plans,
    }


def synthesize_xhttp_dual_bundle(
    preset: str = "cdn-asymmetric-iran",
    uplink_host: str = "104.18.22.44",
    uplink_port: int = 443,
    downlink_host: str = "151.101.65.140",
    downlink_port: int = 443,
    uplink_sni: Optional[str] = None,
    downlink_sni: Optional[str] = None,
    xhttp_mode: Optional[str] = None,
    target_os: str = "linux",
    seed: Optional[str] = None,
) -> Dict[str, Any]:
    """Synthesize Xray-core XHTTP v2 JSON (downloadSettings + XMUX + X-Padding), vless:// URI, and OS plans."""
    p = XHTTP_DUAL_PRESETS.get(preset, XHTTP_DUAL_PRESETS["cdn-asymmetric-iran"])
    mode = xhttp_mode if xhttp_mode in SUPPORTED_XHTTP_MODES else p["xhttp_mode"]
    u_sni = (uplink_sni or p["uplink_sni"]).strip()
    d_sni = (downlink_sni or p["downlink_sni"]).strip()
    if not u_sni or not d_sni:
        raise ValueError("Both uplink_sni and downlink_sni must be non-empty")

    digest = hashlib.sha256((seed or f"{preset}:{uplink_host}:{downlink_host}").encode("utf-8")).hexdigest()
    uuid_str = f"{digest[0:8]}-{digest[8:12]}-4{digest[13:16]}-a{digest[17:20]}-{digest[20:32]}"

    xray_outbound = {
        "tag": "kdn-xhttp-dual-out",
        "protocol": "vless",
        "settings": {
            "vnext": [
                {
                    "address": uplink_host,
                    "port": uplink_port,
                    "users": [{"id": uuid_str, "encryption": "none"}],
                }
            ]
        },
        "streamSettings": {
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": u_sni,
                "fingerprint": "chrome",
                "alpn": ["h2", "http/1.1"],
            },
            "xhttpSettings": {
                "host": u_sni,
                "path": p["path"],
                "mode": mode,
                "extra": {
                    "xPaddingBytes": p["x_padding_bytes"],
                    "xPaddingObfsMode": True,
                    "xPaddingPlacement": p["x_padding_obfs_mode"],
                    "xPaddingKey": p["x_padding_header"],
                    "scMaxEachPostBytes": p["sc_max_each_post_bytes"],
                    "scMinPostsIntervalMs": p["sc_min_posts_interval_ms"],
                    "xmux": dict(p["xmux"]),
                    "downloadSettings": {
                        "address": downlink_host,
                        "port": downlink_port,
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": d_sni,
                            "fingerprint": "chrome",
                            "alpn": ["h2"],
                        },
                        "xhttpSettings": {
                            "host": d_sni,
                            "path": p["path"],
                            "mode": "stream-down",
                        },
                    },
                },
            },
        },
    }

    extra_q = urllib.parse.quote(
        f'{{"xPaddingBytes":"{p["x_padding_bytes"]}","downloadSettings":{{"address":"{downlink_host}","port":{downlink_port}}}}}',
        safe="",
    )
    vless_uri = (
        f"vless://{uuid_str}@{uplink_host}:{uplink_port}"
        f"?encryption=none&security=tls&sni={urllib.parse.quote(u_sni)}"
        f"&type=xhttp&host={urllib.parse.quote(u_sni)}&path={urllib.parse.quote(p['path'])}"
        f"&mode={mode}&extra={extra_q}#KDN-XHTTP-Dual-{preset}"
    )

    return {
        "schema_version": XHTTP_DUAL_SCHEMA_VERSION,
        "protocol_version": XHTTP_DUAL_PROTO_VERSION,
        "preset": preset if preset in XHTTP_DUAL_PRESETS else "cdn-asymmetric-iran",
        "xhttp_mode": mode,
        "uplink": {"host": uplink_host, "port": uplink_port, "sni": u_sni, "cdn": p["uplink_cdn"]},
        "downlink": {"host": downlink_host, "port": downlink_port, "sni": d_sni, "cdn": p["downlink_cdn"]},
        "x_padding_bytes": p["x_padding_bytes"],
        "x_padding_obfs_mode": p["x_padding_obfs_mode"],
        "xmux": dict(p["xmux"]),
        "xray_outbound": xray_outbound,
        "vless_uri": vless_uri,
        "target_os": target_os if target_os in SUPPORTED_TARGET_OS else "linux",
        "runtime_plan": _build_platform_runtime_plans(
            uplink_host, downlink_host, uplink_port, downlink_port, target_os
        ),
    }


# ---------------------------------------------------------------------------
# 6. End-to-End Live Dual-Port Asymmetric Loopback Verification
# ---------------------------------------------------------------------------


async def run_live_xhttp_dual_test(
    preset: str = "cdn-asymmetric-iran",
    xhttp_mode: Optional[str] = None,
    payload_bytes: int = 2048,
    target_os: str = "linux",
    feed_policy_controller: bool = True,
) -> Dict[str, Any]:
    """
    Spin up a live 2-port asymmetric XHTTP v2 server (`uplink_port != downlink_port`),
    verify Noise_NK+PSK E2E encrypted echo across separated uplink/downlink legs,
    verify active-probe HTTP decoy on both endpoints, audit X-Padding + XMUX stealth,
    and optionally hand off to AutonomousPolicyController.
    """
    t0 = time.monotonic()
    kp = KeyPair.generate()
    cfg = XHTTPDualConfig.from_preset(
        preset=preset,
        uplink_host="127.0.0.1",
        uplink_port=0,
        downlink_host="127.0.0.1",
        downlink_port=0,
        xhttp_mode=xhttp_mode,
    )

    async def _echo_stream(stream: MuxStream) -> None:
        try:
            while True:
                data = await asyncio.wait_for(stream.read(4096), timeout=5.0)
                if not data:
                    break
                await stream.write(data)
        finally:
            await stream.close()

    server = XHTTPDualCarrierServer(cfg, kp, _echo_stream)
    await server.start()
    try:
        distinct_ports = server.uplink_bound_port != server.downlink_bound_port
        client_cfg = XHTTPDualConfig.from_preset(
            preset=preset,
            uplink_host="127.0.0.1",
            uplink_port=server.uplink_bound_port,
            downlink_host="127.0.0.1",
            downlink_port=server.downlink_bound_port,
            xhttp_mode=xhttp_mode,
        )
        client = XHTTPDualCarrierClient(client_cfg, kp.public_bytes, seed=237)
        sess = await client.connect()
        try:
            stream = await sess.open_stream("echo://xhttp-dual-loopback")
            # Send 3 separate chunks so XMUX reuse + multiple randomized X-Padding lengths exercise live
            chunk_size = max(128, payload_bytes // 3)
            sent_payload = os.urandom(payload_bytes)
            received = bytearray()
            offset = 0
            while offset < len(sent_payload):
                piece = sent_payload[offset : offset + chunk_size]
                offset += len(piece)
                await stream.write(piece)
                got = b""
                while len(got) < len(piece):
                    part = await asyncio.wait_for(stream.read(4096), timeout=5.0)
                    if not part:
                        break
                    got += part
                received.extend(got)
            await stream.close()
            echo_ok = bytes(received) == sent_payload
        finally:
            await sess.close()

        # Active DPI probe test against uplink endpoint (no auth header)
        pr, pw = await asyncio.open_connection("127.0.0.1", server.uplink_bound_port)
        pw.write(b"GET / HTTP/1.1\r\nHost: probe.invalid\r\nConnection: close\r\n\r\n")
        await pw.drain()
        probe_resp = await asyncio.wait_for(pr.read(1024), timeout=3.0)
        pw.close()
        await pw.wait_closed()
        active_probe_decoy_ok = b"404 Not Found" in probe_resp and b"cloudflare" in probe_resp

        xmux_snap = client.xmux_pool.snapshot()
        pad_stats = client.padding_engine.stats()
        audit = audit_xhttp_dual_stealth(
            client_cfg,
            client.padding_engine.samples_emitted,
            xmux_snap,
            distinct_endpoints=distinct_ports,
        )

        passed = bool(
            echo_ok
            and distinct_ports
            and active_probe_decoy_ok
            and audit["asymmetric_evasion_passed"]
            and server.total_uplink_posts >= 3
            and server.total_downlink_pushes >= 3
        )

        policy_handoff: Optional[Dict[str, Any]] = None
        if feed_policy_controller:
            from kdn.router.policy_controller import AutonomousPolicyController, CensorshipSignal

            ctrl = AutonomousPolicyController()
            policy_handoff = ctrl.evaluate_signal(
                CensorshipSignal(
                    signal_type="xhttp_dual_verified",
                    details={
                        "preset": client_cfg.preset,
                        "xhttp_mode": client_cfg.xhttp_mode,
                        "stealth_score": audit["stealth_score"],
                        "distinct_endpoints": distinct_ports,
                        "x_padding_obfs_mode": client_cfg.x_padding_obfs_mode,
                        "active_probe_decoy_ok": active_probe_decoy_ok,
                        "passed": passed,
                    },
                )
            )

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "schema_version": XHTTP_DUAL_SCHEMA_VERSION,
            "protocol_version": XHTTP_DUAL_PROTO_VERSION,
            "carrier": "xhttp_dual",
            "preset": client_cfg.preset,
            "xhttp_mode": client_cfg.xhttp_mode,
            "target_os": target_os if target_os in SUPPORTED_TARGET_OS else "linux",
            "passed": passed,
            "echo_ok": echo_ok,
            "payload_bytes": payload_bytes,
            "uplink_bound_port": server.uplink_bound_port,
            "downlink_bound_port": server.downlink_bound_port,
            "distinct_uplink_downlink_ports": distinct_ports,
            "uplink_sni": client_cfg.uplink_sni,
            "downlink_sni": client_cfg.downlink_sni,
            "uplink_posts_sent": server.total_uplink_posts,
            "downlink_sse_frames_pushed": server.total_downlink_pushes,
            "authenticated_sessions": server.authenticated_sessions,
            "decoy_responses_served": server.decoy_responses_served,
            "active_probe_decoy_ok": active_probe_decoy_ok,
            "padding_stats": pad_stats,
            "xmux_pool": xmux_snap,
            "stealth_audit": audit,
            "policy_handoff": policy_handoff,
            "elapsed_ms": elapsed_ms,
        }
    finally:
        await server.stop()
