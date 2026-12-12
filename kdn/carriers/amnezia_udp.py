"""
KDN-AmneziaUDP — AmneziaWG-Inspired Obfuscated UDP Carrier (`kdn.carriers.amnezia_udp`)
=======================================================================================

Defeats stateful UDP / WireGuard DPI classifiers (used by Iran Filternet & TSPU):
1. **Junk Packet Burst (`jc`, `jmin`, `jmax`)**: Sends `jc` randomized decoy UDP datagrams
   before the Noise_NK+PSK handshake initiation to poison DPI first-packet heuristics.
2. **Randomized Handshake Padding (`s1`, `s2`)**: Prepends `s1` random bytes to handshake
   initiation and `s2` random bytes to handshake response, breaking fixed-length signatures.
3. **Custom Spoofed Protocol Magic Headers (`h_init`, `h_resp`, `h_data`)**: Replaces fixed
   protocol type bytes with arbitrary 4-byte headers (defaulting to QUIC/STUN-like prefixes).
4. **Silent Active-Probe Drop**: Unauthenticated probes or mismatched magic headers receive
   zero response — indistinguishable from a dark port.
5. **Reliable Multiplexed Transport**: Runs `PacketARQSession` + `SessionCipher` + `KDNMux`
   over UDP so TCP/HTTPS/SSH/SFTP streams survive packet loss and reordering.
"""

from __future__ import annotations

import asyncio
import os
import secrets
import struct
from dataclasses import dataclass
from typing import Awaitable, Callable, Dict, Optional, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream, PacketARQSession


@dataclass
class AmneziaUDPConfig:
    host: str = "127.0.0.1"
    port: int = 44300
    psk: bytes = b"kdn-default-psk"
    # AmneziaWG-style obfuscation parameters
    jc: int = 4                 # Junk packet count before handshake
    jmin: int = 40              # Min junk packet length (bytes)
    jmax: int = 180             # Max junk packet length (bytes)
    s1: int = 24                # Random prefix padding on handshake init
    s2: int = 32                # Random prefix padding on handshake response
    h_init: bytes = b"\xc3\x00\x00\x01"   # Mimics QUIC v1 long header prefix
    h_resp: bytes = b"\xd3\x00\x00\x01"   # Mimics QUIC handshake response prefix
    h_data: bytes = b"\x43\x9a\x21\x0f"   # Mimics QUIC short header prefix
    mtu_payload: int = 960
    rto_sec: float = 0.25
    tick_interval_ms: int = 12


def _frame_encrypted_arq(cipher: SessionCipher, arq_pkt: bytes) -> bytes:
    return cipher.encrypt_frame(arq_pkt, pad_bytes=secrets.randbelow(16))


class _ClientUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram: Callable[[bytes, Tuple[str, int]], None]) -> None:
        self._on_datagram = on_datagram
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self._on_datagram(data, addr)


class _ServerUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, on_datagram: Callable[[bytes, Tuple[str, int]], None]) -> None:
        self._on_datagram = on_datagram
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self._on_datagram(data, addr)


class _ServerPeerState:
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


class AmneziaUDPCarrierServer(CarrierServer):
    """Async UDP server implementing AmneziaWG-inspired junk/header obfuscation + KDNMux."""

    carrier_type = "amnezia-udp"

    def __init__(
        self,
        config: AmneziaUDPConfig,
        server_keypair: KeyPair,
        on_incoming_stream: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.server_keypair = server_keypair
        self.on_incoming_stream = on_incoming_stream
        self.handshake = NoiseHandshake(psk=config.psk)
        self._transport: Optional[asyncio.DatagramTransport] = None
        self._peers: Dict[bytes, _ServerPeerState] = {}
        self._tick_task: Optional[asyncio.Task] = None
        self._running = False
        self.bound_port: int = config.port
        self.dropped_probes: int = 0
        self.junk_packets_seen: int = 0

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _ServerUDPProtocol(self._handle_datagram),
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
        if len(data) < 8:
            self.dropped_probes += 1
            return

        # 1. Handshake Initiation: [s1 random pad][h_init (4B)][client_hello]
        init_off = self.config.s1
        if len(data) > init_off + 4 and data[init_off : init_off + 4] == self.config.h_init:
            client_hello = data[init_off + 4 :]
            try:
                server_hello, cipher, _meta = self.handshake.process_client_hello(
                    self.server_keypair, client_hello
                )
            except CryptoError:
                self.dropped_probes += 1
                return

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
            self._peers[session_tag] = _ServerPeerState(session_tag, addr, cipher, arq, mux)

            # Send obfuscated Handshake Response: [s2 random pad][h_resp (4B)][server_hello]
            resp = os.urandom(self.config.s2) + self.config.h_resp + server_hello
            if self._transport:
                self._transport.sendto(resp, addr)
            return

        # 2. Encrypted Data Datagram: [h_data (4B)][session_tag (4B)][AEAD encrypted ARQ packet]
        if data[:4] == self.config.h_data and len(data) > 8:
            session_tag = data[4:8]
            peer = self._peers.get(session_tag)
            if peer is None:
                self.dropped_probes += 1
                return
            peer.addr = addr
            try:
                arq_raw = peer.cipher.decrypt_frame(data[8:])
            except CryptoError:
                self.dropped_probes += 1
                return
            ordered = peer.arq.receive_packet(arq_raw)
            if ordered:
                peer.rx_buf.extend(ordered)
                self._drain_mux_frames(peer)
            self._flush_peer(peer)
            return

        # Unrecognized datagrams (including pre-handshake junk bursts or active probes) are silently dropped
        self.junk_packets_seen += 1
        self.dropped_probes += 1

    def _drain_mux_frames(self, peer: _ServerPeerState) -> None:
        while len(peer.rx_buf) >= 4:
            frame_len = struct.unpack_from("!I", peer.rx_buf, 0)[0]
            if len(peer.rx_buf) < 4 + frame_len:
                break
            frame_bytes = bytes(peer.rx_buf[4 : 4 + frame_len])
            del peer.rx_buf[: 4 + frame_len]
            asyncio.create_task(peer.mux.feed_data(frame_bytes))

    def _flush_peer(self, peer: _ServerPeerState) -> None:
        if not self._transport:
            return
        for _ in range(8):
            pkt = peer.arq.pop_next_outbound_packet(force_poll=False)
            if pkt is None:
                break
            wire = self.config.h_data + peer.session_tag + _frame_encrypted_arq(peer.cipher, pkt)
            self._transport.sendto(wire, peer.addr)

    async def _tx_loop(self) -> None:
        interval = self.config.tick_interval_ms / 1000.0
        while self._running:
            for peer in list(self._peers.values()):
                self._flush_peer(peer)
            await asyncio.sleep(interval)


class AmneziaUDPCarrierClient(CarrierClient):
    """Async UDP client implementing AmneziaWG junk bursts, padded handshakes, and spoofed headers."""

    carrier_type = "amnezia-udp"

    def __init__(
        self,
        config: AmneziaUDPConfig,
        server_public_key: bytes,
        carrier_id: str = "amnezia-udp-primary",
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id
        self.handshake = NoiseHandshake(psk=config.psk)

    async def connect(self, timeout: float = 8.0) -> CarrierSession:
        loop = asyncio.get_running_loop()
        hs_future: asyncio.Future[bytes] = loop.create_future()
        state_holder: Dict[str, object] = {}

        def on_datagram(data: bytes, _addr: Tuple[str, int]) -> None:
            # Handshake response path
            if not hs_future.done():
                resp_off = self.config.s2
                if len(data) > resp_off + 4 and data[resp_off : resp_off + 4] == self.config.h_resp:
                    hs_future.set_result(data[resp_off + 4 :])
                return

            # Data path
            if data[:4] != self.config.h_data or len(data) <= 8:
                return
            cipher: SessionCipher = state_holder["cipher"]  # type: ignore[assignment]
            arq: PacketARQSession = state_holder["arq"]  # type: ignore[assignment]
            mux: KDNMux = state_holder["mux"]  # type: ignore[assignment]
            rx_buf: bytearray = state_holder["rx_buf"]  # type: ignore[assignment]
            metrics: CarrierMetrics = state_holder["metrics"]  # type: ignore[assignment]

            try:
                arq_raw = cipher.decrypt_frame(data[8:])
            except CryptoError:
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
            lambda: _ClientUDPProtocol(on_datagram),
            remote_addr=(self.config.host, self.config.port),
        )

        # 1. Fire AmneziaWG-style junk packet burst to scramble DPI first-packet classification
        for _ in range(self.config.jc):
            span = max(1, self.config.jmax - self.config.jmin)
            jlen = self.config.jmin + secrets.randbelow(span)
            transport.sendto(os.urandom(jlen))

        # 2. Send padded + spoofed-header Handshake Initiation
        client_hello, hs_state = self.handshake.create_client_hello(
            self.server_public_key, meta=b"amnezia-udp"
        )
        init_wire = os.urandom(self.config.s1) + self.config.h_init + client_hello
        transport.sendto(init_wire)

        try:
            server_hello = await asyncio.wait_for(hs_future, timeout=timeout)
            cipher = self.handshake.finalize_client_handshake(hs_state, server_hello)
        except Exception:
            transport.close()
            raise

        session_tag = cipher.session_id[:4]
        arq = PacketARQSession(
            session_tag,
            mtu_payload=self.config.mtu_payload,
            rto_sec=self.config.rto_sec,
        )
        metrics = CarrierMetrics(
            carrier_name=self.carrier_id,
            extra={
                "jc": self.config.jc,
                "s1": self.config.s1,
                "s2": self.config.s2,
                "h_data_hex": self.config.h_data.hex(),
            },
        )
        running = True

        def flush_tx() -> None:
            for _ in range(8):
                pkt = arq.pop_next_outbound_packet(force_poll=False)
                if pkt is None:
                    break
                wire = self.config.h_data + session_tag + _frame_encrypted_arq(cipher, pkt)
                transport.sendto(wire)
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
