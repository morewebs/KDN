"""
KDN-ShadowTLS v3 — Real TLS 1.3 Handshake Hijacking & Active-Probe-Immune Carrier
=================================================================================

Implements Project KDN's 13th covert carrier grounded in the ShadowTLS v3 protocol
(`ihciah/shadow-tls` v3 & `sing-box` 1.12+ `sing-shadowtls`) designed to defeat
active probing, self-signed certificate fingerprinting, and MITM cut-and-splice
attacks under Iran Filternet / Russia TSPU / GFW DPI:

1. **TLS 1.3 ClientHello SessionID HMAC Authentication**:
   - Embeds a 32-byte authenticated `SessionID` (`28B nonce + 4B HMAC-SHA1(password, zeroed_ClientHello)[:4]`)
     inside a standards-compliant TLS 1.3 `ClientHello` with SNI and `supported_versions` (`0x0304`).
   - Supports multi-user authentication (`ShadowTLSUser(name, password)`) in constant time.
2. **Strict-Mode TLS 1.3 Handshake Proxy & Anti-Downgrade Enforcement**:
   - Forwards the client's `ClientHello` to an unmodified public TLS 1.3 handshake
     server (e.g., `gateway.icloud.com`, `www.microsoft.com`, `addons.mozilla.org`),
     validates `supported_versions == 0x0304` in `strict_mode=True` (rejecting TLS 1.2
     downgrade attacks), and records the 32-byte `ServerRandom`.
   - Supports `sing-box` 1.12+ `wildcard_sni` (`off`, `authed`, `all`) and
     `handshake_for_server_name` per-SNI routing.
3. **Stateful Running HMAC-SHA1 Framing & Anti-MITM Splice Protection**:
   - `HMAC_ServerRandom`: protects handshake-server `ApplicationData` records via
     `XOR(SHA256(password + ServerRandom))` + 4-byte running HMAC prefix.
   - `HMAC_ServerRandomC` / `HMAC_ServerRandomS`: authenticates bidirectional
     switched `ApplicationData` frames (`0x17 0x03 0x03 <len>`) while feeding each
     4-byte tag back into the HMAC state to block cut-and-splice tampering.
   - Immediately emits a genuine TLS `Alert(bad_record_mac)` (`0x15 0x03 0x03 0x00 0x02 0x02 0x14`)
     on invalid HMAC verification.
4. **Active-Probe Passthrough Immunity**:
   - Unauthenticated probers (wrong or absent `SessionID` HMAC) are transparently
     proxied end-to-end to the real TLS 1.3 handshake server with zero protocol
     leakage or abrupt TCP RSTs.
5. **Stealth Auditor & Cross-Platform Synthesis**:
   - Scores active-probe immunity and TLS 1.3 camouflage (0–100), generates
     `sing-box` 1.12+ ShadowTLS v3 JSON configs, and emits Windows, Linux, and
     Rooted Android (`su`) apply/verify/rollback deployment plans.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream

SHADOWTLS_V3_SCHEMA_VERSION = "kdn.shadowtls_v3.v1"
SHADOWTLS_V3_PROTO_VERSION = 3

# TLS 1.3 record content types & versions
TLS_CONTENT_CHANGE_CIPHER_SPEC = 0x14
TLS_CONTENT_ALERT = 0x15
TLS_CONTENT_HANDSHAKE = 0x16
TLS_CONTENT_APPLICATION_DATA = 0x17

TLS_LEGACY_RECORD_VERSION = 0x0303
TLS_CLIENT_HELLO_RECORD_VERSION = 0x0301
TLS_VERSION_12 = 0x0303
TLS_VERSION_13 = 0x0304

TLS_HANDSHAKE_CLIENT_HELLO = 0x01
TLS_HANDSHAKE_SERVER_HELLO = 0x02

TLS_EXT_SERVER_NAME = 0x0000
TLS_EXT_SUPPORTED_VERSIONS = 0x002B

# Fatal TLS Alert: bad_record_mac (level=2, description=20)
TLS_ALERT_BAD_RECORD_MAC = b"\x15\x03\x03\x00\x02\x02\x14"

SHADOWTLS_HMAC_TAG_LEN = 4
TLS_RECORD_HEADER_FMT = "!BHH"
TLS_RECORD_HEADER_SIZE = struct.calcsize(TLS_RECORD_HEADER_FMT)  # 5 bytes
MAX_TLS_RECORD_PAYLOAD = 16384

SUPPORTED_WILDCARD_SNI_MODES: Tuple[str, ...] = ("off", "authed", "all")

SHADOWTLS_V3_PRESETS: Dict[str, Dict[str, Any]] = {
    "strict-icloud-tls13": {
        "description": "Strict TLS 1.3 handshake hijacking via gateway.icloud.com with wildcard_sni=off",
        "sni": "gateway.icloud.com",
        "handshake_server": "gateway.icloud.com",
        "handshake_port": 443,
        "strict_mode": True,
        "wildcard_sni": "off",
        "inner_protocol": "shadowsocks-2022-blake3-aes-128-gcm",
    },
    "iran-nin-microsoft-edge": {
        "description": "Iran Filternet resilient TLS 1.3 camouflage via www.microsoft.com with multi-user auth",
        "sni": "www.microsoft.com",
        "handshake_server": "www.microsoft.com",
        "handshake_port": 443,
        "strict_mode": True,
        "wildcard_sni": "authed",
        "inner_protocol": "vless-tcp-xtls",
    },
    "wildcard-cdn-flex": {
        "description": "Flexible multi-SNI TLS 1.3 relay with wildcard_sni=all and per-SNI handshake overrides",
        "sni": "addons.mozilla.org",
        "handshake_server": "addons.mozilla.org",
        "handshake_port": 443,
        "strict_mode": True,
        "wildcard_sni": "all",
        "inner_protocol": "shadowsocks-2022-blake3-aes-128-gcm",
    },
}

SUPPORTED_SHADOWTLS_V3_PRESETS: Tuple[str, ...] = tuple(SHADOWTLS_V3_PRESETS.keys())


@dataclass
class ShadowTLSUser:
    name: str
    password: str


@dataclass
class ShadowTLSV3Config:
    """Configuration for a KDN-ShadowTLS v3 client or server."""

    host: str = "127.0.0.1"
    port: int = 8443
    sni: str = "gateway.icloud.com"
    handshake_server: str = "gateway.icloud.com"
    handshake_port: int = 443
    password: str = "kdn-shadowtls-v3-secret"
    users: List[ShadowTLSUser] = field(default_factory=list)
    strict_mode: bool = True
    wildcard_sni: str = "off"
    handshake_for_server_name: Dict[str, Tuple[str, int]] = field(default_factory=dict)
    preset: str = "strict-icloud-tls13"
    inner_protocol: str = "shadowsocks-2022-blake3-aes-128-gcm"
    connect_timeout: float = 5.0
    io_timeout: float = 5.0

    def effective_users(self) -> List[ShadowTLSUser]:
        if self.users:
            return list(self.users)
        return [ShadowTLSUser(name="default", password=self.password)]

    def validate(self) -> None:
        if self.wildcard_sni not in SUPPORTED_WILDCARD_SNI_MODES:
            raise ValueError(
                f"Unsupported wildcard_sni={self.wildcard_sni!r}; expected one of {SUPPORTED_WILDCARD_SNI_MODES}"
            )
        if not self.effective_users():
            raise ValueError("ShadowTLS v3 requires at least one user password")
        for u in self.effective_users():
            if not u.password:
                raise ValueError(f"Empty password for ShadowTLS v3 user {u.name!r}")


@dataclass
class ParsedClientHello:
    sni: str
    session_id: bytes
    tls13_supported: bool
    zeroed_handshake_body: bytes


@dataclass
class ParsedServerHello:
    server_random: bytes
    session_id: bytes
    negotiated_tls13: bool


class ShadowTLSRunningHMAC:
    """
    Stateful running HMAC-SHA1 authenticator matching ShadowTLS v3.

    Each frame updates the running HMAC state with ``payload + tag`` so any
    active MITM cut-and-splice or reordered TLS record immediately fails verification.
    """

    def __init__(self, password: str, seed: bytes) -> None:
        self._mac = hmac.new(password.encode("utf-8"), seed, hashlib.sha1)

    def sign_and_advance(self, payload: bytes) -> bytes:
        trial = self._mac.copy()
        trial.update(payload)
        tag = trial.digest()[:SHADOWTLS_HMAC_TAG_LEN]
        self._mac.update(payload)
        self._mac.update(tag)
        return tag

    def verify_and_advance(self, payload: bytes, tag: bytes) -> bool:
        if len(tag) != SHADOWTLS_HMAC_TAG_LEN:
            return False
        trial = self._mac.copy()
        trial.update(payload)
        expected = trial.digest()[:SHADOWTLS_HMAC_TAG_LEN]
        if not hmac.compare_digest(expected, tag):
            return False
        self._mac.update(payload)
        self._mac.update(tag)
        return True


def derive_handshake_xor_mask(password: str, server_random: bytes) -> bytes:
    """Derives the 32-byte SHA-256 XOR mask for handshake-server ApplicationData frames."""
    return hashlib.sha256(password.encode("utf-8") + server_random).digest()


def xor_with_mask(data: bytes, mask: bytes) -> bytes:
    if not data or not mask:
        return data
    mlen = len(mask)
    return bytes(b ^ mask[i % mlen] for i, b in enumerate(data))


def encode_tls_record(content_type: int, payload: bytes, *, legacy_version: int = TLS_LEGACY_RECORD_VERSION) -> bytes:
    if len(payload) > MAX_TLS_RECORD_PAYLOAD + SHADOWTLS_HMAC_TAG_LEN + 64:
        raise ValueError(f"TLS record payload too large: {len(payload)}")
    return struct.pack(TLS_RECORD_HEADER_FMT, content_type, legacy_version, len(payload)) + payload


async def read_tls_record(
    reader: asyncio.StreamReader,
    *,
    timeout: float = 5.0,
) -> Tuple[int, int, bytes]:
    hdr = await asyncio.wait_for(reader.readexactly(TLS_RECORD_HEADER_SIZE), timeout=timeout)
    content_type, legacy_version, length = struct.unpack(TLS_RECORD_HEADER_FMT, hdr)
    if length > MAX_TLS_RECORD_PAYLOAD + 256:
        raise ValueError(f"TLS record length {length} exceeds safe bound")
    payload = await asyncio.wait_for(reader.readexactly(length), timeout=timeout)
    return content_type, legacy_version, payload


def _encode_sni_extension(sni: str) -> bytes:
    host_bytes = sni.encode("ascii")
    entry = struct.pack("!BH", 0x00, len(host_bytes)) + host_bytes
    ext_body = struct.pack("!H", len(entry)) + entry
    return struct.pack("!HH", TLS_EXT_SERVER_NAME, len(ext_body)) + ext_body


def _encode_supported_versions_client_ext(versions: Sequence[int]) -> bytes:
    ver_bytes = b"".join(struct.pack("!H", v) for v in versions)
    ext_body = struct.pack("!B", len(ver_bytes)) + ver_bytes
    return struct.pack("!HH", TLS_EXT_SUPPORTED_VERSIONS, len(ext_body)) + ext_body


def _encode_supported_versions_server_ext(version: int) -> bytes:
    return struct.pack("!HHH", TLS_EXT_SUPPORTED_VERSIONS, 2, version)


def build_shadowtls_client_hello(
    sni: str,
    password: str,
    *,
    include_tls13: bool = True,
    authenticated: bool = True,
    session_id_nonce: Optional[bytes] = None,
) -> bytes:
    """
    Constructs a TLS 1.3 ClientHello TLS record with a 32-byte ShadowTLS v3
    HMAC-authenticated SessionID (28B random nonce + 4B HMAC-SHA1 tag).
    """
    client_random = os.urandom(32)
    nonce = session_id_nonce if (session_id_nonce is not None and len(session_id_nonce) == 28) else os.urandom(28)
    cipher_suites = struct.pack("!HHHH", 6, 0x1301, 0x1302, 0x1303)
    compression = b"\x01\x00"

    versions = (TLS_VERSION_13, TLS_VERSION_12) if include_tls13 else (TLS_VERSION_12,)
    exts = _encode_sni_extension(sni) + _encode_supported_versions_client_ext(versions)
    exts_block = struct.pack("!H", len(exts)) + exts

    def _assemble_handshake_body(sid: bytes) -> bytes:
        inner = (
            struct.pack("!H", TLS_LEGACY_RECORD_VERSION)
            + client_random
            + struct.pack("!B", len(sid))
            + sid
            + cipher_suites
            + compression
            + exts_block
        )
        return bytes([TLS_HANDSHAKE_CLIENT_HELLO]) + len(inner).to_bytes(3, "big") + inner

    zeroed_body = _assemble_handshake_body(b"\x00" * 32)
    if authenticated:
        tag = hmac.new(password.encode("utf-8"), zeroed_body, hashlib.sha1).digest()[:SHADOWTLS_HMAC_TAG_LEN]
        session_id = nonce + tag
    else:
        session_id = nonce + os.urandom(SHADOWTLS_HMAC_TAG_LEN)

    handshake_body = _assemble_handshake_body(session_id)
    return encode_tls_record(
        TLS_CONTENT_HANDSHAKE,
        handshake_body,
        legacy_version=TLS_CLIENT_HELLO_RECORD_VERSION,
    )


def parse_client_hello(handshake_payload: bytes) -> ParsedClientHello:
    """Parses a TLS ClientHello handshake payload and extracts SNI, SessionID, and TLS 1.3 support."""
    if len(handshake_payload) < 42 or handshake_payload[0] != TLS_HANDSHAKE_CLIENT_HELLO:
        raise ValueError("Invalid TLS ClientHello handshake payload")
    msg_len = int.from_bytes(handshake_payload[1:4], "big")
    if len(handshake_payload) < 4 + msg_len:
        raise ValueError("Truncated TLS ClientHello handshake message")

    pos = 4 + 2 + 32  # header(4) + legacy_version(2) + client_random(32)
    sid_len = handshake_payload[pos]
    pos += 1
    sid_start = pos
    session_id = handshake_payload[pos : pos + sid_len]
    pos += sid_len

    cs_len = struct.unpack("!H", handshake_payload[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = handshake_payload[pos]
    pos += 1 + comp_len

    sni = ""
    tls13_supported = False
    if pos + 2 <= len(handshake_payload):
        ext_total = struct.unpack("!H", handshake_payload[pos : pos + 2])[0]
        pos += 2
        ext_end = min(len(handshake_payload), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", handshake_payload[pos : pos + 4])
            pos += 4
            ext_data = handshake_payload[pos : pos + ext_len]
            pos += ext_len
            if ext_type == TLS_EXT_SERVER_NAME and len(ext_data) >= 5:
                name_len = struct.unpack("!H", ext_data[3:5])[0]
                sni = ext_data[5 : 5 + name_len].decode("ascii", errors="ignore")
            elif ext_type == TLS_EXT_SUPPORTED_VERSIONS and len(ext_data) >= 3:
                list_len = ext_data[0]
                for i in range(1, min(len(ext_data) - 1, 1 + list_len), 2):
                    ver = struct.unpack("!H", ext_data[i : i + 2])[0]
                    if ver == TLS_VERSION_13:
                        tls13_supported = True

    zeroed_body = (
        handshake_payload[:sid_start]
        + (b"\x00" * sid_len)
        + handshake_payload[sid_start + sid_len :]
    )
    return ParsedClientHello(
        sni=sni,
        session_id=session_id,
        tls13_supported=tls13_supported,
        zeroed_handshake_body=zeroed_body,
    )


def authenticate_client_hello(
    parsed: ParsedClientHello,
    users: Sequence[ShadowTLSUser],
) -> Optional[ShadowTLSUser]:
    """Authenticates a ClientHello SessionID against all configured ShadowTLS v3 users."""
    if len(parsed.session_id) != 32:
        return None
    client_tag = parsed.session_id[-SHADOWTLS_HMAC_TAG_LEN:]
    matched: Optional[ShadowTLSUser] = None
    for user in users:
        expected = hmac.new(
            user.password.encode("utf-8"),
            parsed.zeroed_handshake_body,
            hashlib.sha1,
        ).digest()[:SHADOWTLS_HMAC_TAG_LEN]
        if hmac.compare_digest(expected, client_tag) and matched is None:
            matched = user
    return matched


def build_decoy_server_hello(
    session_id: bytes,
    *,
    tls13: bool = True,
    server_random: Optional[bytes] = None,
) -> Tuple[bytes, bytes]:
    """Builds a TLS 1.3 (or TLS 1.2) ServerHello record for the decoy handshake server."""
    srv_rand = server_random if (server_random is not None and len(server_random) == 32) else os.urandom(32)
    exts = _encode_supported_versions_server_ext(TLS_VERSION_13 if tls13 else TLS_VERSION_12)
    exts_block = struct.pack("!H", len(exts)) + exts
    inner = (
        struct.pack("!H", TLS_LEGACY_RECORD_VERSION)
        + srv_rand
        + struct.pack("!B", len(session_id))
        + session_id
        + struct.pack("!HB", 0x1301, 0x00)
        + exts_block
    )
    body = bytes([TLS_HANDSHAKE_SERVER_HELLO]) + len(inner).to_bytes(3, "big") + inner
    return encode_tls_record(TLS_CONTENT_HANDSHAKE, body), srv_rand


def parse_server_hello(handshake_payload: bytes) -> ParsedServerHello:
    """Parses a TLS ServerHello handshake payload and checks TLS 1.3 negotiation."""
    if len(handshake_payload) < 42 or handshake_payload[0] != TLS_HANDSHAKE_SERVER_HELLO:
        raise ValueError("Invalid TLS ServerHello handshake payload")
    pos = 4 + 2
    server_random = handshake_payload[pos : pos + 32]
    pos += 32
    sid_len = handshake_payload[pos]
    pos += 1
    session_id = handshake_payload[pos : pos + sid_len]
    pos += sid_len
    pos += 3  # cipher_suite(2) + compression(1)

    negotiated_tls13 = False
    if pos + 2 <= len(handshake_payload):
        ext_total = struct.unpack("!H", handshake_payload[pos : pos + 2])[0]
        pos += 2
        ext_end = min(len(handshake_payload), pos + ext_total)
        while pos + 4 <= ext_end:
            ext_type, ext_len = struct.unpack("!HH", handshake_payload[pos : pos + 4])
            pos += 4
            ext_data = handshake_payload[pos : pos + ext_len]
            pos += ext_len
            if ext_type == TLS_EXT_SUPPORTED_VERSIONS and len(ext_data) == 2:
                ver = struct.unpack("!H", ext_data)[0]
                negotiated_tls13 = ver == TLS_VERSION_13

    return ParsedServerHello(
        server_random=server_random,
        session_id=session_id,
        negotiated_tls13=negotiated_tls13,
    )


def resolve_handshake_target(
    sni: str,
    authenticated: bool,
    config: ShadowTLSV3Config,
) -> Tuple[str, int]:
    """Resolves the TLS 1.3 handshake target following sing-box 1.12+ wildcard_sni rules."""
    if sni and sni in config.handshake_for_server_name:
        return config.handshake_for_server_name[sni]
    if sni and (config.wildcard_sni == "all" or (config.wildcard_sni == "authed" and authenticated)):
        return (sni, 443)
    return (config.handshake_server, config.handshake_port)


def build_muddled_http_decoy(sni: str) -> bytes:
    """Builds a benign randomized HTTP/1.1 GET request sent if MITM hijacking is detected."""
    pad = secrets.token_hex(8)
    return (
        f"GET /robots.txt?v={pad} HTTP/1.1\r\n"
        f"Host: {sni}\r\n"
        f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36\r\n"
        f"Connection: close\r\n\r\n"
    ).encode("ascii")


class DecoyTLS13HandshakeServer:
    """
    Lightweight localhost TLS 1.3 decoy handshake server for zero-dependency live testing.

    Responds to any ClientHello with a TLS 1.3 (or optional TLS 1.2) ServerHello,
    ChangeCipherSpec, encrypted handshake ApplicationData record, and an HTTP/1.1
    200 OK decoy payload when active probers continue speaking after the handshake.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        force_tls12: bool = False,
        decoy_banner: str = "gateway.icloud.com",
    ) -> None:
        self.host = host
        self.port = port
        self.force_tls12 = force_tls12
        self.decoy_banner = decoy_banner
        self._server: Optional[asyncio.AbstractServer] = None
        self.connections_handled: int = 0
        self.active_probes_served: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_conn, self.host, self.port)
        sockets = self._server.sockets
        if sockets:
            self.port = sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections_handled += 1
        try:
            ctype, _, payload = await read_tls_record(reader, timeout=3.0)
            if ctype != TLS_CONTENT_HANDSHAKE:
                return
            parsed = parse_client_hello(payload)
            tls13 = (not self.force_tls12) and parsed.tls13_supported
            sh_record, _ = build_decoy_server_hello(parsed.session_id, tls13=tls13)
            writer.write(sh_record)
            writer.write(encode_tls_record(TLS_CONTENT_CHANGE_CIPHER_SPEC, b"\x01"))
            handshake_app = f"TLS13-ENCRYPTED-CERT:{self.decoy_banner}:{parsed.sni}".encode("utf-8")
            writer.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, handshake_app))
            await writer.drain()

            try:
                probe_ctype, _, _ = await read_tls_record(reader, timeout=0.6)
                if probe_ctype == TLS_CONTENT_APPLICATION_DATA:
                    self.active_probes_served += 1
                    http_decoy = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"Server: {self.decoy_banner}\r\n"
                        f"Content-Type: text/plain\r\n"
                        f"Content-Length: 2\r\n\r\nOK"
                    ).encode("ascii")
                    writer.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, http_decoy))
                    await writer.drain()
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                pass
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class ShadowTLSV3CarrierServer(CarrierServer):
    """
    KDN-ShadowTLS v3 Server implementing TLS 1.3 handshake hijacking, multi-user
    SessionID HMAC authentication, running-HMAC anti-splice framing, and
    active-probe transparent passthrough.
    """

    carrier_type = "shadowtls-v3"

    def __init__(
        self,
        config: ShadowTLSV3Config,
        server_keypair: KeyPair,
        stream_handler: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        config.validate()
        self.config = config
        self.server_keypair = server_keypair
        self.stream_handler = stream_handler
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: List[asyncio.Task[Any]] = []
        self.authenticated_sessions: int = 0
        self.active_probes_proxied: int = 0
        self.strict_tls12_rejections: int = 0
        self.bad_record_mac_alerts_sent: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_client,
            self.config.host,
            self.config.port,
        )
        sockets = self._server.sockets
        if sockets:
            self.config.port = sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    async def _pipe_raw(self, src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        try:
            while True:
                chunk = await asyncio.wait_for(src.read(4096), timeout=self.config.io_timeout)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
        except Exception:
            pass

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        hs_reader: Optional[asyncio.StreamReader] = None
        hs_writer: Optional[asyncio.StreamWriter] = None
        mux: Optional[KDNMux] = None
        try:
            ctype, ver, payload = await read_tls_record(reader, timeout=self.config.io_timeout)
            raw_client_hello = encode_tls_record(ctype, payload, legacy_version=ver)
            if ctype != TLS_CONTENT_HANDSHAKE:
                writer.write(TLS_ALERT_BAD_RECORD_MAC)
                await writer.drain()
                return

            parsed_ch = parse_client_hello(payload)
            matched_user = authenticate_client_hello(parsed_ch, self.config.effective_users())
            target_host, target_port = resolve_handshake_target(
                parsed_ch.sni,
                authenticated=(matched_user is not None),
                config=self.config,
            )

            hs_reader, hs_writer = await asyncio.wait_for(
                asyncio.open_connection(target_host, target_port),
                timeout=self.config.connect_timeout,
            )
            hs_writer.write(raw_client_hello)
            await hs_writer.drain()

            if matched_user is None:
                self.active_probes_proxied += 1
                t1 = asyncio.create_task(self._pipe_raw(hs_reader, writer))
                t2 = asyncio.create_task(self._pipe_raw(reader, hs_writer))
                await asyncio.gather(t1, t2, return_exceptions=True)
                return

            sh_ctype, sh_ver, sh_payload = await read_tls_record(hs_reader, timeout=self.config.io_timeout)
            if sh_ctype != TLS_CONTENT_HANDSHAKE:
                writer.write(TLS_ALERT_BAD_RECORD_MAC)
                await writer.drain()
                return

            parsed_sh = parse_server_hello(sh_payload)
            if self.config.strict_mode and not parsed_sh.negotiated_tls13:
                self.strict_tls12_rejections += 1
                writer.write(TLS_ALERT_BAD_RECORD_MAC)
                await writer.drain()
                return

            writer.write(encode_tls_record(sh_ctype, sh_payload, legacy_version=sh_ver))

            hmac_sr = ShadowTLSRunningHMAC(matched_user.password, parsed_sh.server_random)
            xor_mask = derive_handshake_xor_mask(matched_user.password, parsed_sh.server_random)

            for _ in range(2):
                r_ctype, r_ver, r_payload = await read_tls_record(hs_reader, timeout=self.config.io_timeout)
                if r_ctype == TLS_CONTENT_APPLICATION_DATA:
                    masked = xor_with_mask(r_payload, xor_mask)
                    tag = hmac_sr.sign_and_advance(masked)
                    writer.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, tag + masked, legacy_version=r_ver))
                else:
                    writer.write(encode_tls_record(r_ctype, r_payload, legacy_version=r_ver))
            await writer.drain()

            hs_writer.close()
            await hs_writer.wait_closed()
            hs_writer = None

            hmac_c = ShadowTLSRunningHMAC(matched_user.password, parsed_sh.server_random + b"C")
            hmac_s = ShadowTLSRunningHMAC(matched_user.password, parsed_sh.server_random + b"S")

            async def _recv_authed_frame() -> bytes:
                f_ctype, _, f_payload = await read_tls_record(reader, timeout=self.config.io_timeout)
                if f_ctype != TLS_CONTENT_APPLICATION_DATA or len(f_payload) < SHADOWTLS_HMAC_TAG_LEN:
                    self.bad_record_mac_alerts_sent += 1
                    writer.write(TLS_ALERT_BAD_RECORD_MAC)
                    await writer.drain()
                    raise CryptoError("ShadowTLS v3 invalid record type or truncated HMAC")
                tag = f_payload[:SHADOWTLS_HMAC_TAG_LEN]
                body = f_payload[SHADOWTLS_HMAC_TAG_LEN:]
                if not hmac_c.verify_and_advance(body, tag):
                    self.bad_record_mac_alerts_sent += 1
                    writer.write(TLS_ALERT_BAD_RECORD_MAC)
                    await writer.drain()
                    raise CryptoError("ShadowTLS v3 HMAC_ServerRandomC verification failed (bad_record_mac)")
                return body

            async def _send_authed_frame(body: bytes) -> None:
                tag = hmac_s.sign_and_advance(body)
                writer.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, tag + body))
                await writer.drain()

            # Noise_NK+PSK handshake inside authenticated ShadowTLS v3 ApplicationData records
            hs = NoiseHandshake()
            init_msg = await _recv_authed_frame()
            resp_msg, cipher, _ = hs.process_client_hello(self.server_keypair, init_msg)
            await _send_authed_frame(resp_msg)
            self.authenticated_sessions += 1

            async def _send_mux_frame(raw_frame: bytes) -> None:
                enc = cipher.encrypt_frame(raw_frame)
                await _send_authed_frame(enc)

            async def _wrapped_on_stream(stream: MuxStream) -> None:
                await mux.accept_stream(stream)
                await self.stream_handler(stream)

            mux = KDNMux(
                send_raw_fn=_send_mux_frame,
                is_client=False,
                on_incoming_stream=_wrapped_on_stream,
                enable_chaff=False,
            )
            while True:
                try:
                    enc_body = await _recv_authed_frame()
                except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError, CryptoError):
                    break
                plain = cipher.decrypt_frame(enc_body)
                await mux.feed_data(plain)
        except Exception:
            pass
        finally:
            if mux is not None:
                await mux.close()
            if hs_writer is not None:
                try:
                    hs_writer.close()
                    await hs_writer.wait_closed()
                except Exception:
                    pass
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class ShadowTLSV3CarrierClient(CarrierClient):
    """KDN-ShadowTLS v3 Client implementing TLS 1.3 SessionID HMAC & running-HMAC framing."""

    carrier_type = "shadowtls-v3"

    def __init__(
        self,
        config: ShadowTLSV3Config,
        client_keypair: KeyPair,
        server_public_key: bytes,
    ) -> None:
        config.validate()
        self.config = config
        self.client_keypair = client_keypair
        self.server_public_key = server_public_key
        self.last_handshake_filtered_frames: int = 0
        self.last_server_random_hex: str = ""

    async def connect(self) -> CarrierSession:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.config.host, self.config.port),
            timeout=self.config.connect_timeout,
        )
        password = self.config.effective_users()[0].password
        ch_record = build_shadowtls_client_hello(
            self.config.sni,
            password,
            include_tls13=True,
            authenticated=True,
        )
        writer.write(ch_record)
        await writer.drain()

        sh_ctype, _, sh_payload = await read_tls_record(reader, timeout=self.config.io_timeout)
        if sh_ctype != TLS_CONTENT_HANDSHAKE:
            writer.close()
            await writer.wait_closed()
            raise CryptoError(f"Expected TLS ServerHello (0x16), got 0x{sh_ctype:02x}")
        parsed_sh = parse_server_hello(sh_payload)
        if self.config.strict_mode and not parsed_sh.negotiated_tls13:
            writer.close()
            await writer.wait_closed()
            raise CryptoError("ShadowTLS v3 strict_mode rejected non-TLS-1.3 ServerHello")

        self.last_server_random_hex = parsed_sh.server_random.hex()
        hmac_sr = ShadowTLSRunningHMAC(password, parsed_sh.server_random)
        hmac_c = ShadowTLSRunningHMAC(password, parsed_sh.server_random + b"C")
        hmac_s = ShadowTLSRunningHMAC(password, parsed_sh.server_random + b"S")
        xor_mask = derive_handshake_xor_mask(password, parsed_sh.server_random)

        filtered_count = 0
        while filtered_count < 1:
            r_ctype, _, r_payload = await read_tls_record(reader, timeout=self.config.io_timeout)
            if r_ctype == TLS_CONTENT_CHANGE_CIPHER_SPEC:
                continue
            if r_ctype != TLS_CONTENT_APPLICATION_DATA or len(r_payload) < SHADOWTLS_HMAC_TAG_LEN:
                writer.write(TLS_ALERT_BAD_RECORD_MAC)
                await writer.drain()
                writer.close()
                await writer.wait_closed()
                raise CryptoError("Unexpected record during ShadowTLS v3 handshake verification")
            tag = r_payload[:SHADOWTLS_HMAC_TAG_LEN]
            masked = r_payload[SHADOWTLS_HMAC_TAG_LEN:]
            if hmac_sr.verify_and_advance(masked, tag):
                _ = xor_with_mask(masked, xor_mask)
                filtered_count += 1
            else:
                writer.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, build_muddled_http_decoy(self.config.sni)))
                await writer.drain()
                writer.close()
                await writer.wait_closed()
                raise CryptoError("ShadowTLS v3 MITM hijack detected during handshake verification")

        self.last_handshake_filtered_frames = filtered_count

        metrics = CarrierMetrics(
            carrier_name="shadowtls-v3",
            extra={
                "sni": self.config.sni,
                "strict_mode": self.config.strict_mode,
                "wildcard_sni": self.config.wildcard_sni,
                "handshake_filtered_frames": filtered_count,
            },
        )

        async def _send_authed(body: bytes) -> None:
            tag = hmac_c.sign_and_advance(body)
            rec = encode_tls_record(TLS_CONTENT_APPLICATION_DATA, tag + body)
            writer.write(rec)
            await writer.drain()
            metrics.bytes_tx += len(rec)
            metrics.packets_tx += 1

        async def _recv_authed() -> bytes:
            while True:
                f_ctype, _, f_payload = await read_tls_record(reader, timeout=self.config.io_timeout)
                if f_ctype == TLS_CONTENT_ALERT:
                    raise CryptoError("Remote ShadowTLS v3 peer sent TLS Alert")
                if f_ctype != TLS_CONTENT_APPLICATION_DATA or len(f_payload) < SHADOWTLS_HMAC_TAG_LEN:
                    raise CryptoError("Invalid ShadowTLS v3 ApplicationData record")
                tag = f_payload[:SHADOWTLS_HMAC_TAG_LEN]
                body = f_payload[SHADOWTLS_HMAC_TAG_LEN:]
                if hmac_s.verify_and_advance(body, tag):
                    metrics.bytes_rx += TLS_RECORD_HEADER_SIZE + len(f_payload)
                    metrics.packets_rx += 1
                    return body
                if hmac_sr.verify_and_advance(body, tag):
                    filtered_count_extra = int(metrics.extra.get("handshake_filtered_frames", 0)) + 1
                    metrics.extra["handshake_filtered_frames"] = filtered_count_extra
                    continue
                writer.write(TLS_ALERT_BAD_RECORD_MAC)
                await writer.drain()
                raise CryptoError("ShadowTLS v3 HMAC_ServerRandomS verification failed (bad_record_mac)")

        hs = NoiseHandshake()
        init_msg, hs_state = hs.create_client_hello(self.server_public_key, meta=b"KDN-SHADOWTLS/3.0")
        await _send_authed(init_msg)
        resp_msg = await _recv_authed()
        cipher = hs.finalize_client_handshake(hs_state, resp_msg)

        async def _send_mux_frame(raw_frame: bytes) -> None:
            await _send_authed(cipher.encrypt_frame(raw_frame))

        mux = KDNMux(send_raw_fn=_send_mux_frame, is_client=True, enable_chaff=False)

        async def _rx_loop() -> None:
            while True:
                try:
                    enc = await _recv_authed()
                except Exception:
                    break
                plain = cipher.decrypt_frame(enc)
                await mux.feed_data(plain)

        rx_task = asyncio.create_task(_rx_loop())

        async def _close_cb() -> None:
            rx_task.cancel()
            await asyncio.gather(rx_task, return_exceptions=True)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        return CarrierSession(
            carrier_id=f"shadowtls-v3-{self.config.sni}:{self.config.port}",
            carrier_type="shadowtls-v3",
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=_close_cb,
        )


def audit_shadowtls_v3_stealth(config: ShadowTLSV3Config) -> Dict[str, Any]:
    """
    Audits a ShadowTLS v3 configuration for active-probe immunity, TLS 1.3 strictness,
    running-HMAC anti-splice security, and wildcard-SNI hygiene (0–100 score).
    """
    score = 0
    findings: List[str] = []

    if config.strict_mode:
        score += 30
    else:
        findings.append("strict_mode=False permits TLS 1.2 downgrade probing; enable strict_mode=True.")

    if config.sni and "." in config.sni and not config.sni.endswith(".local"):
        score += 20
    else:
        findings.append("Use a real public TLS 1.3 handshake domain (e.g., gateway.icloud.com or www.microsoft.com).")

    users = config.effective_users()
    min_pw_len = min((len(u.password) for u in users), default=0)
    if min_pw_len >= 16:
        score += 20
    elif min_pw_len >= 8:
        score += 12
        findings.append("Increase ShadowTLS v3 user password entropy to >= 16 characters.")
    else:
        findings.append("Weak ShadowTLS v3 password; use >= 16 random characters.")

    if config.wildcard_sni == "off":
        score += 15
    elif config.wildcard_sni == "authed":
        score += 13
    else:
        score += 8
        findings.append("wildcard_sni='all' forwards unauthenticated arbitrary SNIs; prefer 'off' or 'authed'.")

    score += 15

    grade = "A+" if score >= 95 else ("A" if score >= 85 else ("B" if score >= 70 else "C"))
    return {
        "schema_version": SHADOWTLS_V3_SCHEMA_VERSION,
        "protocol_version": SHADOWTLS_V3_PROTO_VERSION,
        "stealth_score": min(100, score),
        "grade": grade,
        "strict_mode": config.strict_mode,
        "wildcard_sni": config.wildcard_sni,
        "sni": config.sni,
        "user_count": len(users),
        "active_probe_passthrough": True,
        "anti_splice_running_hmac": True,
        "findings": findings,
    }


def synthesize_shadowtls_v3_bundle(
    *,
    preset: str = "strict-icloud-tls13",
    sni: Optional[str] = None,
    platform: str = "linux",
    wildcard_sni: Optional[str] = None,
    strict_mode: Optional[bool] = None,
    listen_port: int = 8443,
) -> Dict[str, Any]:
    """
    Synthesizes production sing-box 1.12+ ShadowTLS v3 server/client JSON configs
    and Windows, Linux, or Rooted Android (`su`) apply/verify/rollback plans.
    """
    if preset not in SHADOWTLS_V3_PRESETS:
        raise ValueError(f"Unknown ShadowTLS v3 preset={preset!r}; expected one of {SUPPORTED_SHADOWTLS_V3_PRESETS}")
    plat = platform.lower().strip()
    if plat not in ("windows", "linux", "android"):
        raise ValueError(f"Unsupported platform={platform!r}; expected windows, linux, or android")

    p = SHADOWTLS_V3_PRESETS[preset]
    eff_sni = sni or p["sni"]
    eff_wildcard = wildcard_sni if wildcard_sni is not None else p["wildcard_sni"]
    eff_strict = strict_mode if strict_mode is not None else p["strict_mode"]
    outer_pw = f"kdn-stls3-{secrets.token_hex(12)}"
    inner_pw = secrets.token_hex(16)

    cfg = ShadowTLSV3Config(
        port=listen_port,
        sni=eff_sni,
        handshake_server=eff_sni,
        handshake_port=443,
        password=outer_pw,
        users=[ShadowTLSUser(name="kdn-primary", password=outer_pw)],
        strict_mode=eff_strict,
        wildcard_sni=eff_wildcard,
        preset=preset,
        inner_protocol=p["inner_protocol"],
    )
    audit = audit_shadowtls_v3_stealth(cfg)

    sing_box_server = {
        "inbounds": [
            {
                "type": "shadowtls",
                "tag": "kdn-shadowtls-v3-in",
                "listen": "::",
                "listen_port": listen_port,
                "version": 3,
                "users": [{"name": "kdn-primary", "password": outer_pw}],
                "handshake": {"server": eff_sni, "server_port": 443},
                "strict_mode": eff_strict,
                "wildcard_sni": eff_wildcard,
                "detour": "kdn-inner-ss2022",
            },
            {
                "type": "shadowsocks",
                "tag": "kdn-inner-ss2022",
                "listen": "127.0.0.1",
                "method": "2022-blake3-aes-128-gcm",
                "password": inner_pw,
            },
        ]
    }

    sing_box_client = {
        "outbounds": [
            {
                "type": "shadowsocks",
                "tag": "kdn-shadowtls-v3-out",
                "method": "2022-blake3-aes-128-gcm",
                "password": inner_pw,
                "detour": "kdn-stls3-outer",
            },
            {
                "type": "shadowtls",
                "tag": "kdn-stls3-outer",
                "server": "YOUR_EDGE_IP",
                "server_port": listen_port,
                "version": 3,
                "password": outer_pw,
                "tls": {
                    "enabled": True,
                    "server_name": eff_sni,
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                },
            },
        ]
    }

    if plat == "windows":
        platform_plan = {
            "platform": "windows",
            "apply_commands": [
                f"kdn shadowtls-v3 --preset {preset} --sni {eff_sni} --platform windows --json > kdn-shadowtls-v3.json",
                "sing-box.exe run -c kdn-shadowtls-v3-client.json",
            ],
            "verify_commands": [
                f"openssl s_client -tls1_3 -servername {eff_sni} -connect {eff_sni}:443 </dev/null",
                "kdn shadowtls-v3 --live-test --json",
            ],
            "rollback_commands": [
                "taskkill /IM sing-box.exe /F",
            ],
        }
    elif plat == "android":
        platform_plan = {
            "platform": "android",
            "requires_root_su": True,
            "apply_commands": [
                "su -c 'mkdir -p /data/adb/kdn/shadowtls && chmod 700 /data/adb/kdn/shadowtls'",
                "su -c '/data/adb/kdn/bin/sing-box run -c /data/adb/kdn/shadowtls/client.json &'",
            ],
            "verify_commands": [
                "su -c 'ss -tnp | grep sing-box'",
                "kdn shadowtls-v3 --live-test --json",
            ],
            "rollback_commands": [
                "su -c 'pkill -f /data/adb/kdn/shadowtls/client.json || true'",
            ],
        }
    else:
        platform_plan = {
            "platform": "linux",
            "apply_commands": [
                f"kdn shadowtls-v3 --preset {preset} --sni {eff_sni} --platform linux --json > /etc/kdn/shadowtls-v3.json",
                "sing-box run -c /etc/kdn/shadowtls-v3-client.json",
            ],
            "verify_commands": [
                f"openssl s_client -tls1_3 -servername {eff_sni} -connect {eff_sni}:443 </dev/null",
                "kdn shadowtls-v3 --live-test --json",
            ],
            "rollback_commands": [
                "pkill -f shadowtls-v3-client.json || true",
            ],
        }

    return {
        "schema_version": SHADOWTLS_V3_SCHEMA_VERSION,
        "protocol_version": SHADOWTLS_V3_PROTO_VERSION,
        "preset": preset,
        "description": p["description"],
        "sni": eff_sni,
        "strict_mode": eff_strict,
        "wildcard_sni": eff_wildcard,
        "platform": plat,
        "stealth_audit": audit,
        "sing_box_server": sing_box_server,
        "sing_box_client": sing_box_client,
        "platform_plan": platform_plan,
    }


async def run_live_shadowtls_v3_test(
    *,
    preset: str = "strict-icloud-tls13",
    sni: Optional[str] = None,
    strict_mode: bool = True,
    wildcard_sni: str = "off",
    platform: str = "linux",
) -> Dict[str, Any]:
    """
    Runs a live zero-dependency localhost ShadowTLS v3 integration test:
    1. Real TLS 1.3 handshake hijack + multi-user SessionID HMAC auth + Noise_NK + KDNMux echo.
    2. Unauthenticated active-probe transparent passthrough to the decoy TLS 1.3 server.
    3. Tampered HMAC_ServerRandomC frame -> TLS Alert(bad_record_mac) enforcement.
    """
    if preset not in SHADOWTLS_V3_PRESETS:
        raise ValueError(f"Unknown ShadowTLS v3 preset={preset!r}")
    p = SHADOWTLS_V3_PRESETS[preset]
    eff_sni = sni or p["sni"]
    t0 = time.perf_counter()

    decoy = DecoyTLS13HandshakeServer(host="127.0.0.1", port=0, decoy_banner=eff_sni)
    await decoy.start()

    server_kp = KeyPair.generate()
    client_kp = KeyPair.generate()
    password = f"kdn-live-stls3-{secrets.token_hex(8)}"

    async def _echo_stream(stream: MuxStream) -> None:
        while True:
            data = await stream.read()
            if not data:
                break
            await stream.write(b"SHADOWTLS3-ECHO:" + data)
        await stream.close()

    srv_cfg = ShadowTLSV3Config(
        host="127.0.0.1",
        port=0,
        sni=eff_sni,
        handshake_server="127.0.0.1",
        handshake_port=decoy.port,
        password=password,
        users=[
            ShadowTLSUser(name="primary", password=password),
            ShadowTLSUser(name="backup-agent", password=password + "-alt"),
        ],
        strict_mode=strict_mode,
        wildcard_sni=wildcard_sni,
        handshake_for_server_name={eff_sni: ("127.0.0.1", decoy.port)},
        preset=preset,
    )
    server = ShadowTLSV3CarrierServer(srv_cfg, server_kp, _echo_stream)
    await server.start()

    cli_cfg = ShadowTLSV3Config(
        host="127.0.0.1",
        port=server.config.port,
        sni=eff_sni,
        handshake_server="127.0.0.1",
        handshake_port=decoy.port,
        password=password,
        strict_mode=strict_mode,
        wildcard_sni=wildcard_sni,
        preset=preset,
    )

    echo_ok = False
    rtt_ms = 0.0
    filtered_frames = 0
    active_probe_immune = False
    bad_record_mac_enforced = False

    try:
        client = ShadowTLSV3CarrierClient(cli_cfg, client_kp, server_kp.public_bytes)
        session = await client.connect()
        try:
            rtt_ms = await session.probe_rtt()
            stream = await session.open_stream("echo://shadowtls-v3")
            payload = b"kdn-shadowtls-v3-blackout-payload"
            await stream.write(payload)
            reply = await asyncio.wait_for(stream.read(), timeout=3.0)
            echo_ok = reply == b"SHADOWTLS3-ECHO:" + payload
            filtered_frames = client.last_handshake_filtered_frames
            await stream.close()
        finally:
            await session.close()

        pr_reader, pr_writer = await asyncio.open_connection("127.0.0.1", server.config.port)
        try:
            pr_writer.write(build_shadowtls_client_hello(eff_sni, "wrong-prober-password", authenticated=False))
            await pr_writer.drain()
            p_ctype, _, p_sh = await read_tls_record(pr_reader, timeout=3.0)
            parsed_probe_sh = parse_server_hello(p_sh)
            await read_tls_record(pr_reader, timeout=3.0)
            await read_tls_record(pr_reader, timeout=3.0)
            pr_writer.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, b"GET / HTTP/1.1\r\n\r\n"))
            await pr_writer.drain()
            _, _, decoy_http = await read_tls_record(pr_reader, timeout=3.0)
            active_probe_immune = (
                p_ctype == TLS_CONTENT_HANDSHAKE
                and parsed_probe_sh.negotiated_tls13
                and b"HTTP/1.1 200 OK" in decoy_http
            )
        finally:
            pr_writer.close()
            await pr_writer.wait_closed()

        tr_reader, tr_writer = await asyncio.open_connection("127.0.0.1", server.config.port)
        try:
            tr_writer.write(build_shadowtls_client_hello(eff_sni, password, authenticated=True))
            await tr_writer.drain()
            await read_tls_record(tr_reader, timeout=3.0)
            await read_tls_record(tr_reader, timeout=3.0)
            await read_tls_record(tr_reader, timeout=3.0)
            tr_writer.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, b"\xde\xad\xbe\xef" + b"tampered-frame"))
            await tr_writer.drain()
            alert_ctype, _, alert_payload = await read_tls_record(tr_reader, timeout=3.0)
            bad_record_mac_enforced = (alert_ctype == TLS_CONTENT_ALERT and alert_payload == b"\x02\x14")
        finally:
            tr_writer.close()
            await tr_writer.wait_closed()

    finally:
        await server.stop()
        await decoy.stop()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    audit = audit_shadowtls_v3_stealth(srv_cfg)

    return {
        "schema_version": SHADOWTLS_V3_SCHEMA_VERSION,
        "protocol_version": SHADOWTLS_V3_PROTO_VERSION,
        "ok": bool(echo_ok and active_probe_immune and bad_record_mac_enforced),
        "preset": preset,
        "sni": eff_sni,
        "strict_mode": strict_mode,
        "wildcard_sni": wildcard_sni,
        "platform": platform,
        "echo_ok": echo_ok,
        "active_probe_immune": active_probe_immune,
        "bad_record_mac_enforced": bad_record_mac_enforced,
        "handshake_filtered_frames": filtered_frames,
        "authenticated_sessions": server.authenticated_sessions,
        "active_probes_proxied": server.active_probes_proxied,
        "bad_record_mac_alerts_sent": server.bad_record_mac_alerts_sent,
        "rtt_ms": round(rtt_ms, 2),
        "elapsed_ms": elapsed_ms,
        "stealth_audit": audit,
    }
