"""
KDN-StegoICMP Carrier (`kdn.carriers.stego_icmp`)
=================================================

RFC 792 ICMP Echo Request (Type 8) / Echo Reply (Type 0) payload steganography with valid
16-bit ones'-complement ICMP checksums, paired with an unprivileged async UDP-encapsulated
datagram carrier (`StegoDatagramCarrierServer` / `StegoDatagramCarrierClient`) using
`PacketARQSession` + `NoiseHandshake` + `KDNMux`.
"""

from __future__ import annotations

import asyncio
import struct
from dataclasses import dataclass
from typing import Awaitable, Callable, Dict, Optional, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream, PacketARQSession


ICMP_ECHO_REQUEST = 8
ICMP_ECHO_REPLY = 0
ICMP_HDR_STRUCT = struct.Struct("!BBHHH")  # type(1B), code(1B), checksum(2B), ident(2B), seq(2B)


def icmp_checksum(data: bytes) -> int:
    """Computes RFC 1071 / RFC 792 16-bit ones'-complement checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def encode_icmp_echo_frame(
    payload: bytes,
    icmp_type: int = ICMP_ECHO_REQUEST,
    ident: int = 0x4B44,
    seq: int = 1,
) -> bytes:
    """Wraps `payload` inside a valid RFC 792 ICMP Echo frame with verified checksum."""
    hdr_zero = ICMP_HDR_STRUCT.pack(icmp_type, 0, 0, ident & 0xFFFF, seq & 0xFFFF)
    csum = icmp_checksum(hdr_zero + payload)
    return ICMP_HDR_STRUCT.pack(icmp_type, 0, csum, ident & 0xFFFF, seq & 0xFFFF) + payload


def decode_icmp_echo_frame(raw: bytes) -> Tuple[int, int, int, bytes]:
    """Validates ICMP Echo checksum and returns `(icmp_type, ident, seq, payload)`."""
    if len(raw) < ICMP_HDR_STRUCT.size:
        raise ValueError("Truncated ICMP frame")
    icmp_type, code, csum, ident, seq = ICMP_HDR_STRUCT.unpack_from(raw, 0)
    if code != 0 or icmp_type not in (ICMP_ECHO_REQUEST, ICMP_ECHO_REPLY):
        raise ValueError(f"Unexpected ICMP type/code: {icmp_type}/{code}")
    if icmp_checksum(raw) != 0:
        raise ValueError("Invalid ICMP checksum")
    return icmp_type, ident, seq, raw[ICMP_HDR_STRUCT.size :]


@dataclass
class StegoICMPConfig:
    host: str = "127.0.0.1"
    port: int = 49300
    psk: bytes = b"kdn-default-psk"
    ident: int = 0x4B44
    mtu_payload: int = 768
    rto_sec: float = 0.25
    tick_interval_ms: int = 12


class _UDPProto(asyncio.DatagramProtocol):
    def __init__(self, cb: Callable[[bytes, Tuple[str, int]], None]) -> None:
        self._cb = cb

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self._cb(data, addr)


class _StegoPeer:
    def __init__(
        self,
        tag: bytes,
        addr: Tuple[str, int],
        cipher: SessionCipher,
        arq: PacketARQSession,
        mux: KDNMux,
    ) -> None:
        self.tag = tag
        self.addr = addr
        self.cipher = cipher
        self.arq = arq
        self.mux = mux
        self.rx_buf = bytearray()
        self.seq = 1


class StegoDatagramCarrierServer(CarrierServer):
    """Receives ICMP-framed Echo Request packets (over UDP fallback) and replies with Echo Reply."""

    carrier_type = "stego-icmp"

    def __init__(
        self,
        config: StegoICMPConfig,
        server_keypair: KeyPair,
        on_incoming_stream: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.server_keypair = server_keypair
        self.on_incoming_stream = on_incoming_stream
        self.handshake = NoiseHandshake(psk=config.psk)
        self._transport: Optional[asyncio.DatagramTransport] = None
        self._peers: Dict[bytes, _StegoPeer] = {}
        self._tick_task: Optional[asyncio.Task] = None
        self._running = False
        self.bound_port: int = config.port

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPProto(self._on_datagram),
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
        for p in list(self._peers.values()):
            await p.mux.close()
        self._peers.clear()
        if self._transport:
            self._transport.close()
            self._transport = None

    def _on_datagram(self, raw: bytes, addr: Tuple[str, int]) -> None:
        try:
            _itype, _ident, seq, payload = decode_icmp_echo_frame(raw)
        except ValueError:
            return
        if len(payload) < 5:
            return

        kind = payload[0:1]
        body = payload[1:]

        if kind == b"H":
            try:
                sh, cipher, _meta = self.handshake.process_client_hello(self.server_keypair, body)
            except CryptoError:
                return
            tag = cipher.session_id[:4]
            arq = PacketARQSession(tag, mtu_payload=self.config.mtu_payload, rto_sec=self.config.rto_sec)

            async def send_mux_frame(raw_frame: bytes, _arq: PacketARQSession = arq) -> None:
                _arq.enqueue_send(struct.pack("!I", len(raw_frame)) + raw_frame)

            mux = KDNMux(send_raw_fn=send_mux_frame, is_client=False, on_incoming_stream=self.on_incoming_stream)
            self._peers[tag] = _StegoPeer(tag, addr, cipher, arq, mux)
            reply = encode_icmp_echo_frame(b"R" + sh, icmp_type=ICMP_ECHO_REPLY, ident=self.config.ident, seq=seq)
            if self._transport:
                self._transport.sendto(reply, addr)
            return

        if kind == b"D" and len(body) > 4:
            tag = body[:4]
            peer = self._peers.get(tag)
            if not peer:
                return
            peer.addr = addr
            try:
                arq_raw = peer.cipher.decrypt_frame(body[4:])
            except CryptoError:
                return
            ordered = peer.arq.receive_packet(arq_raw)
            if ordered:
                peer.rx_buf.extend(ordered)
                while len(peer.rx_buf) >= 4:
                    flen = struct.unpack_from("!I", peer.rx_buf, 0)[0]
                    if len(peer.rx_buf) < 4 + flen:
                        break
                    fbytes = bytes(peer.rx_buf[4 : 4 + flen])
                    del peer.rx_buf[: 4 + flen]
                    asyncio.create_task(peer.mux.feed_data(fbytes))
            self._flush_peer(peer)

    def _flush_peer(self, peer: _StegoPeer) -> None:
        if not self._transport:
            return
        for _ in range(8):
            pkt = peer.arq.pop_next_outbound_packet(force_poll=False)
            if pkt is None:
                break
            enc = peer.cipher.encrypt_frame(pkt, pad_bytes=4)
            frame = encode_icmp_echo_frame(
                b"D" + peer.tag + enc,
                icmp_type=ICMP_ECHO_REPLY,
                ident=self.config.ident,
                seq=peer.seq,
            )
            peer.seq = (peer.seq + 1) & 0xFFFF
            self._transport.sendto(frame, peer.addr)

    async def _tx_loop(self) -> None:
        interval = self.config.tick_interval_ms / 1000.0
        while self._running:
            for p in list(self._peers.values()):
                self._flush_peer(p)
            await asyncio.sleep(interval)


class StegoDatagramCarrierClient(CarrierClient):
    """Client tunneling encrypted KDNMux streams inside RFC 792 ICMP Echo Request frames."""

    carrier_type = "stego-icmp"

    def __init__(
        self,
        config: StegoICMPConfig,
        server_public_key: bytes,
        carrier_id: str = "stego-icmp-primary",
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id
        self.handshake = NoiseHandshake(psk=config.psk)

    async def connect(self, timeout: float = 8.0) -> CarrierSession:
        loop = asyncio.get_running_loop()
        hs_future: asyncio.Future[bytes] = loop.create_future()
        state: Dict[str, object] = {}
        seq_counter = 1

        def on_datagram(raw: bytes, _addr: Tuple[str, int]) -> None:
            try:
                _itype, _ident, _seq, payload = decode_icmp_echo_frame(raw)
            except ValueError:
                return
            if not payload:
                return
            if not hs_future.done():
                if payload[0:1] == b"R":
                    hs_future.set_result(payload[1:])
                return
            if payload[0:1] != b"D" or len(payload) <= 5:
                return
            cipher: SessionCipher = state["cipher"]  # type: ignore[assignment]
            arq: PacketARQSession = state["arq"]  # type: ignore[assignment]
            mux: KDNMux = state["mux"]  # type: ignore[assignment]
            rx_buf: bytearray = state["rx_buf"]  # type: ignore[assignment]
            metrics: CarrierMetrics = state["metrics"]  # type: ignore[assignment]
            try:
                arq_raw = cipher.decrypt_frame(payload[5:])
            except CryptoError:
                return
            metrics.bytes_rx += len(raw)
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
            lambda: _UDPProto(on_datagram),
            remote_addr=(self.config.host, self.config.port),
        )

        ch, hs_state = self.handshake.create_client_hello(self.server_public_key, meta=b"stego-icmp")
        init_pkt = encode_icmp_echo_frame(b"H" + ch, icmp_type=ICMP_ECHO_REQUEST, ident=self.config.ident, seq=seq_counter)
        seq_counter += 1
        transport.sendto(init_pkt)

        try:
            sh = await asyncio.wait_for(hs_future, timeout=timeout)
            cipher = self.handshake.finalize_client_handshake(hs_state, sh)
        except Exception:
            transport.close()
            raise

        tag = cipher.session_id[:4]
        arq = PacketARQSession(tag, mtu_payload=self.config.mtu_payload, rto_sec=self.config.rto_sec)
        metrics = CarrierMetrics(carrier_name=self.carrier_id)
        running = True

        def flush_tx() -> None:
            nonlocal seq_counter
            for _ in range(8):
                pkt = arq.pop_next_outbound_packet(force_poll=False)
                if pkt is None:
                    break
                enc = cipher.encrypt_frame(pkt, pad_bytes=4)
                wire = encode_icmp_echo_frame(
                    b"D" + tag + enc,
                    icmp_type=ICMP_ECHO_REQUEST,
                    ident=self.config.ident,
                    seq=seq_counter,
                )
                seq_counter = (seq_counter + 1) & 0xFFFF
                transport.sendto(wire)
                metrics.bytes_tx += len(wire)
                metrics.packets_tx += 1

        async def send_mux_frame(raw_frame: bytes) -> None:
            arq.enqueue_send(struct.pack("!I", len(raw_frame)) + raw_frame)
            flush_tx()

        mux = KDNMux(send_raw_fn=send_mux_frame, is_client=True)
        state.update({"cipher": cipher, "arq": arq, "mux": mux, "rx_buf": bytearray(), "metrics": metrics})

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
