"""
KDN-MASQUE — QUIC v1/v2 & RFC 9298 CONNECT-UDP Covert Carrier (`kdn.carriers.quic_masque`)
==========================================================================================

Implements an RFC-faithful QUIC v1 (RFC 9000) / QUIC v2 (RFC 9369) wire-mimicry carrier
combining RFC 9298 MASQUE `CONNECT-UDP` HTTP/3 Datagram framing and RFC 9297 Capsules with
KDN's Noise_NK+PSK handshake, PacketARQSession, and KDNMux stream multiplexer:

1. **QUIC v1 & QUIC v2 Long Header Mimicry**:
   - Uses `0x00000001` (QUIC v1) or `0x6B3343CF` (QUIC v2, RFC 9369) with spec-accurate
     packet-type bit mappings (v1 Initial=`0b00`, Handshake=`0b10`; v2 Initial=`0b01`,
     Handshake=`0b11`).
   - Pads Initial datagrams to >= 1200 bytes (RFC 9000 §14.1) so middleboxes and Iran
     NIN/Filternet UDP/443 classifiers see a standard browser HTTP/3 QUIC Initial flight.
2. **RFC 9298 MASQUE `CONNECT-UDP` + RFC 9297 Capsules**:
   - Encapsulates Noise-encrypted KDNMux ARQ frames inside HTTP/3 Datagrams
     (`Quarter-Stream-ID` varint + `Context-ID=0x00` varint + payload) and optional
     RFC 9297 `DATAGRAM` (`0x00`) + GREASE (`0x21 + 0x1f*N`) capsules to defeat static
     length fingerprinting.
3. **1-RTT Short Header + Spin-Bit & DCID Rotation**:
   - Post-handshake packets use QUIC 1-RTT Short Headers (`0x40 | spin_bit | pn_len`)
     with configurable spin-bit obfuscation (`random`, `fixed_0`, `toggle`) and
     HMAC-derived Destination Connection ID (DCID) rotation to frustrate stateless
     DPI flow pinning.
4. **Silent Active-Probe Resistance**:
   - Malformed, unauthenticated, or wrong-version UDP datagrams receive zero response.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import secrets
import struct
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream, PacketARQSession


# RFC 9000 / RFC 9369 QUIC Version Constants
QUIC_VERSION_1 = 0x00000001
QUIC_VERSION_2 = 0x6B3343CF

# Long header 2-bit packet type codes per version
_LONG_TYPE_MAP: Dict[int, Dict[str, int]] = {
    QUIC_VERSION_1: {"initial": 0b00, "0rtt": 0b01, "handshake": 0b10, "retry": 0b11},
    QUIC_VERSION_2: {"retry": 0b00, "initial": 0b01, "0rtt": 0b10, "handshake": 0b11},
}
_LONG_TYPE_REVERSE: Dict[int, Dict[int, str]] = {
    ver: {code: name for name, code in mapping.items()}
    for ver, mapping in _LONG_TYPE_MAP.items()
}

# RFC 9297 Capsule Types
CAPSULE_DATAGRAM = 0x00
# RFC 9297 §3.2 GREASE capsule types: 0x21 + 0x1f * N
GREASE_CAPSULE_TYPES = tuple(0x21 + 0x1F * n for n in range(8))

RFC9000_MIN_INITIAL_BYTES = 1200


# ---------------------------------------------------------------------------
# RFC 9000 §16 Variable-Length Integer Codec
# ---------------------------------------------------------------------------

def encode_quic_varint(value: int) -> bytes:
    """Encodes an unsigned integer (0 .. 2^62-1) using RFC 9000 §16 varint encoding."""
    if value < 0 or value >= (1 << 62):
        raise ValueError(f"QUIC varint out of range: {value}")
    if value < (1 << 6):
        return struct.pack("!B", value)
    if value < (1 << 14):
        return struct.pack("!H", 0x4000 | value)
    if value < (1 << 30):
        return struct.pack("!I", 0x80000000 | value)
    return struct.pack("!Q", 0xC000000000000000 | value)


def decode_quic_varint(data: bytes, offset: int = 0) -> Tuple[int, int]:
    """Decodes an RFC 9000 §16 varint at `offset`, returning `(value, new_offset)`."""
    if offset >= len(data):
        raise ValueError("Truncated QUIC varint")
    first = data[offset]
    prefix = first >> 6
    length = 1 << prefix
    if offset + length > len(data):
        raise ValueError(f"Truncated {length}-byte QUIC varint")
    if length == 1:
        return first & 0x3F, offset + 1
    if length == 2:
        val = struct.unpack_from("!H", data, offset)[0] & 0x3FFF
        return val, offset + 2
    if length == 4:
        val = struct.unpack_from("!I", data, offset)[0] & 0x3FFFFFFF
        return val, offset + 4
    val = struct.unpack_from("!Q", data, offset)[0] & 0x3FFFFFFFFFFFFFFF
    return val, offset + 8


# ---------------------------------------------------------------------------
# RFC 9298 MASQUE CONNECT-UDP & RFC 9297 Capsule Framing
# ---------------------------------------------------------------------------

def build_masque_connect_udp_headers(
    authority: str = "cloudflare-dns.com",
    target_host: str = "1.1.1.1",
    target_port: int = 443,
) -> Dict[str, str]:
    """Constructs RFC 9298 Extended CONNECT pseudo-headers for MASQUE UDP proxying."""
    return {
        ":method": "CONNECT",
        ":protocol": "connect-udp",
        ":scheme": "https",
        ":authority": authority,
        ":path": f"/.well-known/masque/udp/{target_host}/{target_port}/",
        "capsule-protocol": "?1",
    }


def encode_h3_datagram(
    quarter_stream_id: int,
    payload: bytes,
    context_id: int = 0,
) -> bytes:
    """
    Encodes an RFC 9297 / RFC 9298 HTTP/3 Datagram:
        Quarter Stream ID (i) | Context ID (i, 0x00=UDP payload) | Payload (..)
    """
    return (
        encode_quic_varint(quarter_stream_id)
        + encode_quic_varint(context_id)
        + payload
    )


def decode_h3_datagram(data: bytes) -> Tuple[int, int, bytes]:
    """Decodes an RFC 9298 HTTP/3 Datagram into `(quarter_stream_id, context_id, payload)`."""
    qsid, off = decode_quic_varint(data, 0)
    ctx_id, off = decode_quic_varint(data, off)
    return qsid, ctx_id, data[off:]


def encode_masque_capsule(capsule_type: int, value: bytes) -> bytes:
    """Encodes an RFC 9297 Capsule: `Capsule Type (i) | Capsule Length (i) | Value (..)`."""
    return encode_quic_varint(capsule_type) + encode_quic_varint(len(value)) + value


def decode_masque_capsules(data: bytes) -> List[Tuple[int, bytes]]:
    """Decodes a sequence of RFC 9297 Capsules, preserving unknown/GREASE capsules."""
    capsules: List[Tuple[int, bytes]] = []
    off = 0
    while off < len(data):
        ctype, off = decode_quic_varint(data, off)
        clen, off = decode_quic_varint(data, off)
        if off + clen > len(data):
            raise ValueError("Truncated MASQUE capsule value")
        capsules.append((ctype, data[off : off + clen]))
        off += clen
    return capsules


def wrap_payload_with_masque_capsules(payload: bytes, add_grease: bool = True) -> bytes:
    """
    Wraps a binary payload in an RFC 9297 `DATAGRAM` capsule (`0x00`), optionally
    interleaving an RFC 9297 GREASE capsule (`0x21 + 0x1f*N`) to mask packet length.
    """
    out = bytearray()
    if add_grease:
        gtype = GREASE_CAPSULE_TYPES[secrets.randbelow(len(GREASE_CAPSULE_TYPES))]
        glen = 4 + secrets.randbelow(20)
        out.extend(encode_masque_capsule(gtype, os.urandom(glen)))
    out.extend(encode_masque_capsule(CAPSULE_DATAGRAM, payload))
    return bytes(out)


def unwrap_payload_from_masque_capsules(data: bytes) -> Optional[bytes]:
    """Extracts the first `CAPSULE_DATAGRAM` (`0x00`) payload, ignoring GREASE capsules."""
    for ctype, val in decode_masque_capsules(data):
        if ctype == CAPSULE_DATAGRAM:
            return val
    return None


# ---------------------------------------------------------------------------
# QUIC v1/v2 Long Header & 1-RTT Short Header Packet Framing
# ---------------------------------------------------------------------------

def resolve_quic_version(version: str | int) -> int:
    if isinstance(version, int):
        if version in _LONG_TYPE_MAP:
            return version
        raise ValueError(f"Unsupported QUIC version integer: {hex(version)}")
    norm = version.strip().lower()
    if norm in ("v1", "1", "rfc9000"):
        return QUIC_VERSION_1
    if norm in ("v2", "2", "rfc9369"):
        return QUIC_VERSION_2
    raise ValueError(f"Unsupported QUIC version: {version!r}")


def build_quic_long_header_packet(
    version: int,
    packet_type: str,
    dcid: bytes,
    scid: bytes,
    payload: bytes,
    token: bytes = b"",
    packet_number: int = 0,
    min_datagram_size: int = RFC9000_MIN_INITIAL_BYTES,
) -> bytes:
    """
    Builds a wire-accurate QUIC v1/v2 Long Header packet (Initial or Handshake).
    For `initial` packets, appends RFC 9000 §19.1 PADDING (0x00) bytes if needed to
    reach `min_datagram_size` (default 1200 bytes per RFC 9000 §14.1).
    """
    if version not in _LONG_TYPE_MAP:
        raise ValueError(f"Unsupported QUIC version: {hex(version)}")
    if packet_type not in _LONG_TYPE_MAP[version]:
        raise ValueError(f"Unsupported QUIC long packet type: {packet_type!r}")
    if len(dcid) > 20 or len(scid) > 20:
        raise ValueError("QUIC Connection IDs must be <= 20 bytes")

    type_bits = _LONG_TYPE_MAP[version][packet_type]
    # Header Form (1) | Fixed Bit (1) | Long Packet Type (2) | Reserved (2=0) | PN Len (2=0b01 -> 2B PN)
    first_byte = 0xC0 | (type_bits << 4) | 0x01
    pn_bytes = struct.pack("!H", packet_number & 0xFFFF)

    # Frame payload with a 2-byte explicit payload length inside the encrypted-region mimic
    # so zero-byte QUIC PADDING trailers can be stripped cleanly by the peer.
    inner = struct.pack("!H", len(payload)) + payload

    header = bytearray()
    header.append(first_byte)
    header.extend(struct.pack("!I", version))
    header.append(len(dcid))
    header.extend(dcid)
    header.append(len(scid))
    header.extend(scid)
    if packet_type == "initial":
        header.extend(encode_quic_varint(len(token)))
        header.extend(token)

    body = pn_bytes + inner
    # Compute padding for Initial datagram minimum size (RFC 9000 §14.1)
    if packet_type == "initial" and min_datagram_size > 0:
        provisional_len_field = encode_quic_varint(len(body))
        total_so_far = len(header) + len(provisional_len_field) + len(body)
        if total_so_far < min_datagram_size:
            pad_needed = min_datagram_size - total_so_far
            # Account for varint length growth if body crosses 63B or 16383B
            new_len_field = encode_quic_varint(len(body) + pad_needed)
            delta = len(new_len_field) - len(provisional_len_field)
            pad_needed = max(0, pad_needed - delta)
            body = body + (b"\x00" * pad_needed)

    header.extend(encode_quic_varint(len(body)))
    header.extend(body)
    return bytes(header)


def parse_quic_long_header_packet(data: bytes) -> Dict[str, Any]:
    """Parses a QUIC v1/v2 Long Header packet created by `build_quic_long_header_packet`."""
    if len(data) < 10:
        raise ValueError("Packet too short for QUIC Long Header")
    first_byte = data[0]
    if (first_byte & 0xC0) != 0xC0:
        raise ValueError("Not a QUIC Long Header (Header Form / Fixed Bit invalid)")

    version = struct.unpack_from("!I", data, 1)[0]
    if version not in _LONG_TYPE_REVERSE:
        raise ValueError(f"Unknown QUIC version: {hex(version)}")

    type_bits = (first_byte >> 4) & 0x03
    packet_type = _LONG_TYPE_REVERSE[version][type_bits]
    pn_len = (first_byte & 0x03) + 1

    off = 5
    dcid_len = data[off]
    off += 1
    dcid = data[off : off + dcid_len]
    off += dcid_len
    if off >= len(data):
        raise ValueError("Truncated SCID length")
    scid_len = data[off]
    off += 1
    scid = data[off : off + scid_len]
    off += scid_len

    token = b""
    if packet_type == "initial":
        tlen, off = decode_quic_varint(data, off)
        if off + tlen > len(data):
            raise ValueError("Truncated QUIC Initial token")
        token = data[off : off + tlen]
        off += tlen

    body_len, off = decode_quic_varint(data, off)
    if off + body_len > len(data) or body_len < pn_len + 2:
        raise ValueError("Truncated QUIC Long Header body")

    pn_bytes = data[off : off + pn_len]
    pn = int.from_bytes(pn_bytes, "big")
    inner_off = off + pn_len
    payload_len = struct.unpack_from("!H", data, inner_off)[0]
    inner_off += 2
    if inner_off + payload_len > off + body_len:
        raise ValueError("Truncated QUIC inner payload")
    payload = data[inner_off : inner_off + payload_len]

    return {
        "header_form": "long",
        "version": version,
        "version_name": "v2" if version == QUIC_VERSION_2 else "v1",
        "packet_type": packet_type,
        "dcid": dcid,
        "scid": scid,
        "token": token,
        "packet_number": pn,
        "payload": payload,
        "total_len": len(data),
    }


def build_quic_short_header_packet(
    dcid: bytes,
    packet_number: int,
    payload: bytes,
    spin_bit: int = 0,
    key_phase: int = 0,
) -> bytes:
    """
    Builds a QUIC 1-RTT Short Header packet (RFC 9000 §17.3):
        [0 | 1 | Spin(1) | Reserved(2=0) | KeyPhase(1) | PNLen(2=0b01 -> 2B)]
        [DCID] [PacketNumber (2B)] [Payload]
    """
    first_byte = (
        0x40
        | ((spin_bit & 0x01) << 5)
        | ((key_phase & 0x01) << 2)
        | 0x01
    )
    return bytes([first_byte]) + dcid + struct.pack("!H", packet_number & 0xFFFF) + payload


def parse_quic_short_header_packet(data: bytes, dcid_len: int = 8) -> Dict[str, Any]:
    """Parses a QUIC 1-RTT Short Header packet."""
    if len(data) < 1 + dcid_len + 2:
        raise ValueError("Packet too short for QUIC Short Header")
    first_byte = data[0]
    if (first_byte & 0xC0) != 0x40:
        raise ValueError("Not a QUIC 1-RTT Short Header")
    spin_bit = (first_byte >> 5) & 0x01
    key_phase = (first_byte >> 2) & 0x01
    pn_len = (first_byte & 0x03) + 1
    dcid = data[1 : 1 + dcid_len]
    pn_off = 1 + dcid_len
    if pn_off + pn_len > len(data):
        raise ValueError("Truncated QUIC Short Header packet number")
    pn = int.from_bytes(data[pn_off : pn_off + pn_len], "big")
    payload = data[pn_off + pn_len :]
    return {
        "header_form": "short",
        "spin_bit": spin_bit,
        "key_phase": key_phase,
        "dcid": dcid,
        "packet_number": pn,
        "payload": payload,
        "total_len": len(data),
    }


def derive_rotated_dcid(session_id: bytes, epoch: int, dcid_len: int = 8) -> bytes:
    """Deterministically derives the active DCID for `epoch` so peers rotate DCIDs in lockstep."""
    digest = hmac.new(session_id, struct.pack("!I", epoch), hashlib.sha256).digest()
    return digest[:dcid_len]


def inspect_quic_masque_packet(data: bytes, dcid_len: int = 8) -> Dict[str, Any]:
    """Returns a DPI-inspection summary of a QUIC v1/v2 Long or 1-RTT Short packet."""
    if not data:
        return {"valid": False, "error": "empty packet"}
    if (data[0] & 0x80) == 0x80:
        parsed = parse_quic_long_header_packet(data)
        return {
            "valid": True,
            "header_form": "long",
            "quic_version": parsed["version_name"],
            "quic_version_hex": f"0x{parsed['version']:08x}",
            "packet_type": parsed["packet_type"],
            "dcid_hex": parsed["dcid"].hex(),
            "scid_hex": parsed["scid"].hex(),
            "packet_number": parsed["packet_number"],
            "payload_len": len(parsed["payload"]),
            "total_len": parsed["total_len"],
            "meets_rfc9000_initial_min": (
                parsed["total_len"] >= RFC9000_MIN_INITIAL_BYTES
                if parsed["packet_type"] == "initial"
                else True
            ),
        }
    parsed = parse_quic_short_header_packet(data, dcid_len=dcid_len)
    return {
        "valid": True,
        "header_form": "short",
        "spin_bit": parsed["spin_bit"],
        "key_phase": parsed["key_phase"],
        "dcid_hex": parsed["dcid"].hex(),
        "packet_number": parsed["packet_number"],
        "payload_len": len(parsed["payload"]),
        "total_len": parsed["total_len"],
    }


# ---------------------------------------------------------------------------
# Live Async QUIC/MASQUE Covert Carrier (Server + Client)
# ---------------------------------------------------------------------------

@dataclass
class QUICMasqueConfig:
    host: str = "127.0.0.1"
    port: int = 44344
    psk: bytes = b"kdn-masque-default-psk"
    quic_version: str = "v2"                 # "v1" (RFC 9000) or "v2" (RFC 9369)
    authority: str = "cloudflare-dns.com"
    target_host: str = "1.1.1.1"
    target_port: int = 443
    initial_min_bytes: int = RFC9000_MIN_INITIAL_BYTES
    dcid_len: int = 8
    dcid_rotate_every: int = 16              # Rotate DCID every N outbound 1-RTT packets
    spin_bit_mode: str = "random"            # "random", "fixed_0", "toggle"
    grease_capsules: bool = True
    quarter_stream_id: int = 0
    mtu_payload: int = 920
    rto_sec: float = 0.25
    tick_interval_ms: int = 12


def _select_spin_bit(mode: str, pn: int) -> int:
    if mode == "fixed_0":
        return 0
    if mode == "toggle":
        return pn & 0x01
    return secrets.randbits(1)


class _UDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram: Callable[[bytes, Tuple[str, int]], None]) -> None:
        self._on_datagram = on_datagram
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self._on_datagram(data, addr)


class _MasquePeerState:
    def __init__(
        self,
        session_id: bytes,
        addr: Tuple[str, int],
        cipher: SessionCipher,
        arq: PacketARQSession,
        mux: KDNMux,
        dcid_len: int,
    ) -> None:
        self.session_id = session_id
        self.addr = addr
        self.cipher = cipher
        self.arq = arq
        self.mux = mux
        self.dcid_len = dcid_len
        self.rx_buf = bytearray()
        self.tx_pn: int = 1
        self.current_epoch: int = 0
        self.active_dcid: bytes = derive_rotated_dcid(session_id, 0, dcid_len)


class QUICMasqueCarrierServer(CarrierServer):
    """Async UDP server speaking QUIC v1/v2 + RFC 9298 MASQUE CONNECT-UDP + KDNMux."""

    carrier_type = "quic-masque"

    def __init__(
        self,
        config: QUICMasqueConfig,
        server_keypair: KeyPair,
        on_incoming_stream: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.version_int = resolve_quic_version(config.quic_version)
        self.server_keypair = server_keypair
        self.on_incoming_stream = on_incoming_stream
        self.handshake = NoiseHandshake(psk=config.psk)
        self._transport: Optional[asyncio.DatagramTransport] = None
        self._peers_by_sid: Dict[bytes, _MasquePeerState] = {}
        self._dcid_to_peer: Dict[bytes, _MasquePeerState] = {}
        self._tick_task: Optional[asyncio.Task] = None
        self._running = False
        self.bound_port: int = config.port
        self.dropped_probes: int = 0
        self.dcid_rotations_seen: int = 0

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPProtocol(self._handle_datagram),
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
        for peer in list(self._peers_by_sid.values()):
            await peer.mux.close()
        self._peers_by_sid.clear()
        self._dcid_to_peer.clear()
        if self._transport:
            self._transport.close()
            self._transport = None

    def _register_dcid_window(self, peer: _MasquePeerState, epoch: int) -> None:
        # Maintain current + next 2 epochs so rotating client packets never miss
        for e in range(max(0, epoch - 1), epoch + 3):
            dcid = derive_rotated_dcid(peer.session_id, e, peer.dcid_len)
            self._dcid_to_peer[dcid] = peer

    def _handle_datagram(self, data: bytes, addr: Tuple[str, int]) -> None:
        if len(data) < 11:
            self.dropped_probes += 1
            return

        # 1. Long Header Initial -> Noise_NK+PSK ClientHello wrapped in MASQUE Capsule
        if (data[0] & 0xC0) == 0xC0:
            try:
                pkt = parse_quic_long_header_packet(data)
            except ValueError:
                self.dropped_probes += 1
                return
            if pkt["version"] != self.version_int or pkt["packet_type"] != "initial":
                self.dropped_probes += 1
                return
            try:
                client_hello = unwrap_payload_from_masque_capsules(pkt["payload"])
            except ValueError:
                self.dropped_probes += 1
                return
            if not client_hello:
                self.dropped_probes += 1
                return
            try:
                server_hello, cipher, _meta = self.handshake.process_client_hello(
                    self.server_keypair, client_hello
                )
            except CryptoError:
                self.dropped_probes += 1
                return

            session_id = cipher.session_id
            arq = PacketARQSession(
                session_id[:4],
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
            peer = _MasquePeerState(
                session_id=session_id,
                addr=addr,
                cipher=cipher,
                arq=arq,
                mux=mux,
                dcid_len=self.config.dcid_len,
            )
            self._peers_by_sid[session_id] = peer
            self._register_dcid_window(peer, 0)

            resp_capsule = wrap_payload_with_masque_capsules(
                server_hello, add_grease=self.config.grease_capsules
            )
            resp_wire = build_quic_long_header_packet(
                version=self.version_int,
                packet_type="handshake",
                dcid=pkt["scid"],
                scid=peer.active_dcid,
                payload=resp_capsule,
                packet_number=0,
                min_datagram_size=0,
            )
            if self._transport:
                self._transport.sendto(resp_wire, addr)
            return

        # 2. 1-RTT Short Header -> RFC 9298 HTTP/3 Datagram -> Capsule -> AEAD ARQ frame
        if (data[0] & 0xC0) == 0x40:
            try:
                pkt = parse_quic_short_header_packet(data, dcid_len=self.config.dcid_len)
            except ValueError:
                self.dropped_probes += 1
                return
            dcid = pkt["dcid"]
            peer = self._dcid_to_peer.get(dcid)
            if peer is None:
                self.dropped_probes += 1
                return

            if dcid != peer.active_dcid:
                peer.active_dcid = dcid
                peer.current_epoch += 1
                self.dcid_rotations_seen += 1
                self._register_dcid_window(peer, peer.current_epoch)

            peer.addr = addr
            try:
                qsid, ctx_id, dgram_body = decode_h3_datagram(pkt["payload"])
                if qsid != self.config.quarter_stream_id or ctx_id != 0:
                    self.dropped_probes += 1
                    return
                enc_frame = unwrap_payload_from_masque_capsules(dgram_body)
                if not enc_frame:
                    self.dropped_probes += 1
                    return
                arq_raw = peer.cipher.decrypt_frame(enc_frame)
            except (ValueError, CryptoError):
                self.dropped_probes += 1
                return

            ordered = peer.arq.receive_packet(arq_raw)
            if ordered:
                peer.rx_buf.extend(ordered)
                self._drain_mux_frames(peer)
            self._flush_peer(peer)
            return

        self.dropped_probes += 1

    def _drain_mux_frames(self, peer: _MasquePeerState) -> None:
        while len(peer.rx_buf) >= 4:
            frame_len = struct.unpack_from("!I", peer.rx_buf, 0)[0]
            if len(peer.rx_buf) < 4 + frame_len:
                break
            frame_bytes = bytes(peer.rx_buf[4 : 4 + frame_len])
            del peer.rx_buf[: 4 + frame_len]
            asyncio.create_task(peer.mux.feed_data(frame_bytes))

    def _flush_peer(self, peer: _MasquePeerState) -> None:
        if not self._transport:
            return
        for _ in range(8):
            pkt = peer.arq.pop_next_outbound_packet(force_poll=False)
            if pkt is None:
                break
            enc = peer.cipher.encrypt_frame(pkt, pad_bytes=secrets.randbelow(16))
            cap = wrap_payload_with_masque_capsules(
                enc, add_grease=self.config.grease_capsules
            )
            h3_dgram = encode_h3_datagram(self.config.quarter_stream_id, cap, context_id=0)
            spin = _select_spin_bit(self.config.spin_bit_mode, peer.tx_pn)
            wire = build_quic_short_header_packet(
                dcid=peer.active_dcid,
                packet_number=peer.tx_pn,
                payload=h3_dgram,
                spin_bit=spin,
                key_phase=peer.current_epoch & 0x01,
            )
            peer.tx_pn = (peer.tx_pn + 1) & 0xFFFF
            self._transport.sendto(wire, peer.addr)

    async def _tx_loop(self) -> None:
        interval = self.config.tick_interval_ms / 1000.0
        while self._running:
            for peer in list(self._peers_by_sid.values()):
                self._flush_peer(peer)
            await asyncio.sleep(interval)


class QUICMasqueCarrierClient(CarrierClient):
    """Async UDP client speaking QUIC v1/v2 + RFC 9298 MASQUE CONNECT-UDP + KDNMux."""

    carrier_type = "quic-masque"

    def __init__(
        self,
        config: QUICMasqueConfig,
        server_public_key: bytes,
        carrier_id: str = "quic-masque-primary",
    ) -> None:
        self.config = config
        self.version_int = resolve_quic_version(config.quic_version)
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id
        self.handshake = NoiseHandshake(psk=config.psk)

    async def connect(self, timeout: float = 8.0) -> CarrierSession:
        loop = asyncio.get_running_loop()
        hs_future: asyncio.Future[bytes] = loop.create_future()
        state_holder: Dict[str, Any] = {}

        def on_datagram(data: bytes, _addr: Tuple[str, int]) -> None:
            if not hs_future.done():
                if len(data) >= 10 and (data[0] & 0xC0) == 0xC0:
                    try:
                        pkt = parse_quic_long_header_packet(data)
                        if (
                            pkt["version"] == self.version_int
                            and pkt["packet_type"] == "handshake"
                        ):
                            sh = unwrap_payload_from_masque_capsules(pkt["payload"])
                            if sh:
                                hs_future.set_result(sh)
                    except ValueError:
                        return
                return

            if len(data) < 11 or (data[0] & 0xC0) != 0x40:
                return
            cipher: SessionCipher = state_holder["cipher"]
            arq: PacketARQSession = state_holder["arq"]
            mux: KDNMux = state_holder["mux"]
            rx_buf: bytearray = state_holder["rx_buf"]
            metrics: CarrierMetrics = state_holder["metrics"]

            try:
                pkt = parse_quic_short_header_packet(data, dcid_len=self.config.dcid_len)
                qsid, ctx_id, dgram_body = decode_h3_datagram(pkt["payload"])
                if qsid != self.config.quarter_stream_id or ctx_id != 0:
                    return
                enc_frame = unwrap_payload_from_masque_capsules(dgram_body)
                if not enc_frame:
                    return
                arq_raw = cipher.decrypt_frame(enc_frame)
            except (ValueError, CryptoError):
                return

            metrics.bytes_rx += len(data)
            metrics.packets_rx += 1
            ordered = arq.receive_packet(arq_raw)
            if ordered:
                rx_buf.extend(ordered)
                while len(rx_buf) >= 4:
                    flen = struct.unpack_from("!I", rx_buf, 0)[0]
                    if len(rx_buf) < 4 + flen:
                        break
                    fbytes = bytes(rx_buf[4 : 4 + flen])
                    del rx_buf[: 4 + flen]
                    asyncio.create_task(mux.feed_data(fbytes))

        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPProtocol(on_datagram),
            remote_addr=(self.config.host, self.config.port),
        )

        # Build RFC 9000/9369 Initial packet >= 1200B carrying MASQUE-wrapped Noise ClientHello
        client_hello, hs_state = self.handshake.create_client_hello(
            self.server_public_key,
            meta=f"quic-masque-{self.config.quic_version}".encode("ascii"),
        )
        init_capsule = wrap_payload_with_masque_capsules(
            client_hello, add_grease=self.config.grease_capsules
        )
        init_wire = build_quic_long_header_packet(
            version=self.version_int,
            packet_type="initial",
            dcid=os.urandom(self.config.dcid_len),
            scid=os.urandom(self.config.dcid_len),
            payload=init_capsule,
            packet_number=0,
            min_datagram_size=self.config.initial_min_bytes,
        )
        transport.sendto(init_wire)

        try:
            server_hello = await asyncio.wait_for(hs_future, timeout=timeout)
            cipher = self.handshake.finalize_client_handshake(hs_state, server_hello)
        except Exception:
            transport.close()
            raise

        session_id = cipher.session_id
        arq = PacketARQSession(
            session_id[:4],
            mtu_payload=self.config.mtu_payload,
            rto_sec=self.config.rto_sec,
        )
        metrics = CarrierMetrics(
            carrier_name=self.carrier_id,
            extra={
                "quic_version": self.config.quic_version,
                "authority": self.config.authority,
                "initial_datagram_bytes": len(init_wire),
                "dcid_rotate_every": self.config.dcid_rotate_every,
                "grease_capsules": self.config.grease_capsules,
                "dcid_rotations": 0,
            },
        )
        running = True
        tx_pn = 1
        tx_sent_since_rotate = 0
        epoch = 0
        current_dcid = derive_rotated_dcid(session_id, epoch, self.config.dcid_len)

        def flush_tx() -> None:
            nonlocal tx_pn, tx_sent_since_rotate, epoch, current_dcid
            for _ in range(8):
                pkt = arq.pop_next_outbound_packet(force_poll=False)
                if pkt is None:
                    break
                if (
                    self.config.dcid_rotate_every > 0
                    and tx_sent_since_rotate >= self.config.dcid_rotate_every
                ):
                    epoch += 1
                    current_dcid = derive_rotated_dcid(session_id, epoch, self.config.dcid_len)
                    tx_sent_since_rotate = 0
                    metrics.extra["dcid_rotations"] = epoch

                enc = cipher.encrypt_frame(pkt, pad_bytes=secrets.randbelow(16))
                cap = wrap_payload_with_masque_capsules(
                    enc, add_grease=self.config.grease_capsules
                )
                h3_dgram = encode_h3_datagram(
                    self.config.quarter_stream_id, cap, context_id=0
                )
                spin = _select_spin_bit(self.config.spin_bit_mode, tx_pn)
                wire = build_quic_short_header_packet(
                    dcid=current_dcid,
                    packet_number=tx_pn,
                    payload=h3_dgram,
                    spin_bit=spin,
                    key_phase=epoch & 0x01,
                )
                transport.sendto(wire)
                tx_pn = (tx_pn + 1) & 0xFFFF
                tx_sent_since_rotate += 1
                metrics.bytes_tx += len(wire)
                metrics.packets_tx += 1

        async def send_mux_frame(raw_frame: bytes) -> None:
            arq.enqueue_send(struct.pack("!I", len(raw_frame)) + raw_frame)
            flush_tx()

        mux = KDNMux(send_raw_fn=send_mux_frame, is_client=True)
        state_holder.update(
            {"cipher": cipher, "arq": arq, "mux": mux, "rx_buf": bytearray(), "metrics": metrics}
        )

        async def tx_loop() -> None:
            interval = self.config.tick_interval_ms / 1000.0
            while running:
                flush_tx()
                await asyncio.sleep(interval)

        tx_task = asyncio.create_task(tx_loop())

        async def close_cb() -> None:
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
            carrier_type=self.carrier_type,
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=close_cb,
        )
