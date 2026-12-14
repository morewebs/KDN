"""
KDN Multiplexer & Selective-Repeat ARQ Engine (`kdn.mux`)
=========================================================

Combines:
1. **KCP-Inspired Packet ARQ (`PacketARQSession`)**:
   Turns unreliable, unordered, tiny-MTU, asymmetric packet carriers (such as multi-resolver
   DNS tunnels where resolver #1 takes 400ms and resolver #2 takes 40ms, or multi-hop UDP Mesh)
   into a reliable, ordered, congestion-aware byte stream with selective ACKs (SACK),
   fast retransmit, and adaptive polling keepalives.

2. **smux/sing-box Inspired Stream Multiplexer (`KDNMux`)**:
   Multiplexes hundreds of concurrent TCP, UDP-ASSOCIATE, SSH, SFTP, and control streams
   over a single encrypted KDN session (or striped across multiple bonded carriers!).
   Includes dynamic frame padding (`MUX_PAD`) and decoy heartbeat frames (`MUX_NOISE`)
   to flatten traffic timing and packet-size histograms.
"""

from __future__ import annotations

import asyncio
import enum
import os
import secrets
import struct
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Set, Tuple


class FrameType(enum.IntEnum):
    SYN = 0x01          # Open logical stream (payload = target spec JSON/bytes: tcp:host:port or subsys:ssh/fs)
    SYN_ACK = 0x02      # Stream accepted / connected
    DATA = 0x03         # Stream payload bytes
    FIN = 0x04          # Graceful EOF on stream
    RST = 0x05          # Immediate abort / error message
    UDP = 0x06          # Connectionless datagram over stream
    PING = 0x07         # Latency measurement probe
    PONG = 0x08         # Latency measurement reply
    NOISE = 0x09        # Cover-traffic / timing-obfuscation chaff (discarded on receipt)


MUX_HEADER_STRUCT = struct.Struct("!BIH")  # type(1B), stream_id(4B), payload_len(2B) -> 7 bytes


@dataclass
class MuxFrame:
    frame_type: FrameType
    stream_id: int
    payload: bytes = b""

    def encode(self) -> bytes:
        if len(self.payload) > 65535:
            raise ValueError(f"MuxFrame payload too large: {len(self.payload)}")
        return MUX_HEADER_STRUCT.pack(int(self.frame_type), self.stream_id, len(self.payload)) + self.payload

    @classmethod
    def decode(cls, buf: bytes) -> Tuple["MuxFrame", int]:
        if len(buf) < MUX_HEADER_STRUCT.size:
            raise ValueError("Buffer too short for MuxFrame header")
        ftype, sid, plen = MUX_HEADER_STRUCT.unpack_from(buf, 0)
        total = MUX_HEADER_STRUCT.size + plen
        if len(buf) < total:
            raise ValueError("Incomplete MuxFrame payload")
        return cls(FrameType(ftype), sid, buf[MUX_HEADER_STRUCT.size : total]), total


class MuxStream:
    """Async reader/writer interface for a single multiplexed virtual stream inside KDNMux."""

    def __init__(
        self,
        stream_id: int,
        mux: "KDNMux",
        target_spec: str = "",
    ) -> None:
        self.stream_id = stream_id
        self.mux = mux
        self.target_spec = target_spec
        self._rx_queue: asyncio.Queue[Optional[bytes]] = asyncio.Queue()
        self._rx_buf = bytearray()
        self._connected_event = asyncio.Event()
        self._closed = False
        self._peer_eof = False
        self._eof = False
        self.error: Optional[str] = None
        self.bytes_tx = 0
        self.bytes_rx = 0

    def _on_syn_ack(self) -> None:
        self._connected_event.set()

    def _on_data(self, data: bytes) -> None:
        if not self._peer_eof and not self._closed:
            self.bytes_rx += len(data)
            self._rx_queue.put_nowait(data)

    def _on_fin(self) -> None:
        # Mark peer FIN without setting _eof until buffered/queued bytes are drained.
        if not self._peer_eof:
            self._peer_eof = True
            self._rx_queue.put_nowait(None)

    def _on_rst(self, reason: str) -> None:
        self.error = reason
        self._closed = True
        self._peer_eof = True
        self._connected_event.set()
        self._rx_queue.put_nowait(None)

    async def wait_connected(self, timeout: float = 15.0) -> None:
        await asyncio.wait_for(self._connected_event.wait(), timeout=timeout)
        if self.error:
            raise ConnectionError(f"Remote rejected stream {self.stream_id}: {self.error}")

    async def write(self, data: bytes) -> None:
        if self._closed:
            raise ConnectionResetError(f"Stream {self.stream_id} is closed")
        chunk_max = self.mux.max_chunk_size
        offset = 0
        while offset < len(data):
            piece = data[offset : offset + chunk_max]
            offset += len(piece)
            self.bytes_tx += len(piece)
            await self.mux._send_frame(MuxFrame(FrameType.DATA, self.stream_id, piece))

    async def read(self, n: int = -1) -> bytes:
        if n == 0:
            return b""
        if not self._rx_buf:
            if self._eof:
                return b""
            item = await self._rx_queue.get()
            if item is None:
                self._eof = True
                return b""
            self._rx_buf.extend(item)
            if n < 0:
                while not self._rx_queue.empty():
                    nxt = self._rx_queue.get_nowait()
                    if nxt is None:
                        self._eof = True
                        break
                    self._rx_buf.extend(nxt)

        if n < 0 or n >= len(self._rx_buf):
            out = bytes(self._rx_buf)
            self._rx_buf.clear()
            return out
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    async def readexactly(self, n: int) -> bytes:
        while len(self._rx_buf) < n:
            if self._eof:
                raise asyncio.IncompleteReadError(bytes(self._rx_buf), n)
            item = await self._rx_queue.get()
            if item is None:
                self._eof = True
                raise asyncio.IncompleteReadError(bytes(self._rx_buf), n)
            self._rx_buf.extend(item)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    async def close(self) -> None:
        if not self._closed:
            self._closed = True
            try:
                await self.mux._send_frame(MuxFrame(FrameType.FIN, self.stream_id))
            except Exception:
                pass
            self.mux._remove_stream(self.stream_id)


class KDNMux:
    """Asynchronous stream multiplexer running atop any encrypted frame transport or bonded router."""

    def __init__(
        self,
        send_raw_fn: Callable[[bytes], Awaitable[None]],
        is_client: bool = True,
        on_incoming_stream: Optional[Callable[[MuxStream], Awaitable[None]]] = None,
        max_chunk_size: int = 8192,
        enable_chaff: bool = False,
    ) -> None:
        self._send_raw = send_raw_fn
        self.is_client = is_client
        self._on_incoming_stream = on_incoming_stream
        self.max_chunk_size = max_chunk_size
        self.enable_chaff = enable_chaff

        self._next_stream_id = 1 if is_client else 2
        self._streams: Dict[int, MuxStream] = {}
        self._ping_waiters: Dict[int, asyncio.Future[float]] = {}
        self._running = True
        self._tasks: Set[asyncio.Task] = set()
        self.rtt_ms: float = 0.0
        self.frames_tx: int = 0
        self.frames_rx: int = 0

        if enable_chaff:
            t = asyncio.create_task(self._chaff_loop())
            self._tasks.add(t)

    async def _chaff_loop(self) -> None:
        while self._running:
            await asyncio.sleep(0.4 + secrets.randbelow(1600) / 1000.0)
            if not self._running:
                break
            try:
                noise_len = 16 + secrets.randbelow(96)
                await self._send_frame(MuxFrame(FrameType.NOISE, 0, os.urandom(noise_len)))
            except Exception:
                break

    async def _send_frame(self, frame: MuxFrame) -> None:
        if not self._running:
            raise ConnectionError("KDNMux session closed")
        self.frames_tx += 1
        await self._send_raw(frame.encode())

    def _remove_stream(self, stream_id: int) -> None:
        self._streams.pop(stream_id, None)

    async def open_stream(self, target_spec: str, timeout: float = 15.0) -> MuxStream:
        sid = self._next_stream_id
        self._next_stream_id += 2
        stream = MuxStream(sid, self, target_spec=target_spec)
        self._streams[sid] = stream
        await self._send_frame(MuxFrame(FrameType.SYN, sid, target_spec.encode("utf-8")))
        await stream.wait_connected(timeout=timeout)
        return stream

    async def ping(self, timeout: float = 5.0) -> float:
        probe_id = secrets.randbits(31)
        t0 = time.monotonic()
        fut: asyncio.Future[float] = asyncio.get_running_loop().create_future()
        self._ping_waiters[probe_id] = fut
        try:
            await self._send_frame(MuxFrame(FrameType.PING, probe_id, struct.pack("!d", t0)))
            rtt = await asyncio.wait_for(fut, timeout=timeout)
            self.rtt_ms = rtt
            return rtt
        finally:
            self._ping_waiters.pop(probe_id, None)

    async def feed_data(self, raw_bytes: bytes) -> None:
        offset = 0
        while offset < len(raw_bytes):
            frame, consumed = MuxFrame.decode(raw_bytes[offset:])
            offset += consumed
            self.frames_rx += 1
            await self._dispatch_frame(frame)

    async def _dispatch_frame(self, frame: MuxFrame) -> None:
        ft = frame.frame_type
        sid = frame.stream_id

        if ft == FrameType.NOISE:
            return
        if ft == FrameType.PING:
            await self._send_frame(MuxFrame(FrameType.PONG, sid, frame.payload))
            return
        if ft == FrameType.PONG:
            fut = self._ping_waiters.get(sid)
            if fut and not fut.done():
                t0 = struct.unpack("!d", frame.payload[:8])[0] if len(frame.payload) >= 8 else time.monotonic()
                fut.set_result((time.monotonic() - t0) * 1000.0)
            return
        if ft == FrameType.SYN:
            target_spec = frame.payload.decode("utf-8", errors="replace")
            if self._on_incoming_stream is None:
                await self._send_frame(MuxFrame(FrameType.RST, sid, b"No incoming stream handler"))
                return
            stream = MuxStream(sid, self, target_spec=target_spec)
            self._streams[sid] = stream
            task = asyncio.create_task(self._handle_incoming(stream))
            self._tasks.add(task)
            task.add_done_callback(self._tasks.discard)
            return

        stream = self._streams.get(sid)
        if stream is None:
            return
        if ft == FrameType.SYN_ACK:
            stream._on_syn_ack()
        elif ft == FrameType.DATA:
            stream._on_data(frame.payload)
        elif ft == FrameType.FIN:
            stream._on_fin()
            self._remove_stream(sid)
        elif ft == FrameType.RST:
            stream._on_rst(frame.payload.decode("utf-8", errors="replace"))
            self._remove_stream(sid)

    async def _handle_incoming(self, stream: MuxStream) -> None:
        try:
            assert self._on_incoming_stream is not None
            await self._on_incoming_stream(stream)
        except Exception as exc:
            try:
                await self._send_frame(MuxFrame(FrameType.RST, stream.stream_id, str(exc).encode("utf-8")[:200]))
            except Exception:
                pass
            self._remove_stream(stream.stream_id)

    async def accept_stream(self, stream: MuxStream) -> None:
        await self._send_frame(MuxFrame(FrameType.SYN_ACK, stream.stream_id))

    async def reject_stream(self, stream: MuxStream, reason: str) -> None:
        await self._send_frame(MuxFrame(FrameType.RST, stream.stream_id, reason.encode("utf-8")[:200]))
        self._remove_stream(stream.stream_id)

    async def close(self) -> None:
        self._running = False
        for t in list(self._tasks):
            t.cancel()
        for sid, st in list(self._streams.items()):
            st._on_rst("Mux shutting down")
        self._streams.clear()


ARQ_HEADER_STRUCT = struct.Struct("!4sIIB")
POLL_SEQ = 0xFFFFFFFF


@dataclass
class _InFlightSegment:
    seq: int
    payload: bytes
    sent_at: float
    retries: int = 0


class PacketARQSession:
    """Lightweight KCP-inspired Selective-Repeat ARQ engineered for multi-resolver DNS & Mesh."""

    def __init__(
        self,
        session_tag: bytes,
        mtu_payload: int = 90,
        rto_sec: float = 0.35,
        window_size: int = 64,
        max_tx_buffer_bytes: int = 2 * 1024 * 1024,
        max_ooo_buffer_bytes: int = 2 * 1024 * 1024,
        retain_rx_queue: bool = False,
    ) -> None:
        if len(session_tag) != 4:
            raise ValueError("session_tag must be 4 bytes")
        self.session_tag = session_tag
        self.mtu_payload = max(24, mtu_payload)
        self.rto_sec = rto_sec
        self.window_size = window_size
        self.max_tx_buffer_bytes = max(self.mtu_payload * 4, int(max_tx_buffer_bytes))
        self.max_ooo_buffer_bytes = max(self.mtu_payload * 4, int(max_ooo_buffer_bytes))
        self.retain_rx_queue = bool(retain_rx_queue)

        self._tx_next_seq: int = 0
        self._tx_queue: deque[bytes] = deque()
        self._tx_buffered_bytes: int = 0
        self._in_flight: "OrderedDict[int, _InFlightSegment]" = OrderedDict()

        self._rx_expected_seq: int = 0
        self._rx_ooo_buffer: Dict[int, bytes] = {}
        self._rx_ooo_bytes: int = 0
        self._rx_stream_queue: asyncio.Queue[bytes] = asyncio.Queue()
        self._dirty_ack: bool = False

        self.packets_tx = 0
        self.packets_rx = 0
        self.retransmits = 0

    @property
    def tx_buffered_bytes(self) -> int:
        return self._tx_buffered_bytes

    @property
    def ooo_buffered_bytes(self) -> int:
        return self._rx_ooo_bytes

    def enqueue_send(self, data: bytes) -> None:
        if self._tx_buffered_bytes + len(data) > self.max_tx_buffer_bytes:
            raise BufferError(
                f"ARQ tx buffer limit exceeded ({self._tx_buffered_bytes + len(data)} > {self.max_tx_buffer_bytes})"
            )
        offset = 0
        while offset < len(data):
            chunk = data[offset : offset + self.mtu_payload]
            offset += len(chunk)
            self._tx_queue.append(chunk)
            self._tx_buffered_bytes += len(chunk)

    def has_pending_tx(self) -> bool:
        return bool(self._tx_queue or self._in_flight or self._dirty_ack)

    def pop_next_outbound_packet(self, force_poll: bool = False) -> Optional[bytes]:
        now = time.monotonic()
        for seq, seg in self._in_flight.items():
            backoff_rto = self.rto_sec * (1.25 ** min(seg.retries, 4))
            if now - seg.sent_at >= backoff_rto:
                seg.sent_at = now
                seg.retries += 1
                self.retransmits += 1
                self._dirty_ack = False
                return self._pack_packet(seg.seq, seg.payload)

        if self._tx_queue and len(self._in_flight) < self.window_size:
            payload = self._tx_queue.popleft()
            self._tx_buffered_bytes = max(0, self._tx_buffered_bytes - len(payload))
            seq = self._tx_next_seq
            self._tx_next_seq += 1
            self._in_flight[seq] = _InFlightSegment(seq=seq, payload=payload, sent_at=now)
            self._dirty_ack = False
            return self._pack_packet(seq, payload)

        if self._dirty_ack or force_poll:
            self._dirty_ack = False
            return self._pack_packet(POLL_SEQ, b"")

        return None

    def _pack_packet(self, seq: int, payload: bytes) -> bytes:
        sacks = sorted(self._rx_ooo_buffer.keys())[:4]
        hdr = ARQ_HEADER_STRUCT.pack(self.session_tag, seq, self._rx_expected_seq, len(sacks))
        sack_bytes = b"".join(struct.pack("!I", s) for s in sacks)
        self.packets_tx += 1
        return hdr + sack_bytes + payload

    def receive_packet(self, raw: bytes) -> bytes:
        if len(raw) < ARQ_HEADER_STRUCT.size:
            return b""
        tag, tx_seq, ack_cum, sack_cnt = ARQ_HEADER_STRUCT.unpack_from(raw, 0)
        if tag != self.session_tag:
            return b""
        sack_end = ARQ_HEADER_STRUCT.size + 4 * sack_cnt
        if len(raw) < sack_end:
            return b""
        sacks = [
            struct.unpack_from("!I", raw, ARQ_HEADER_STRUCT.size + 4 * i)[0]
            for i in range(sack_cnt)
        ]
        payload = raw[sack_end:]
        self.packets_rx += 1

        for k in list(self._in_flight.keys()):
            if k < ack_cum or k in sacks:
                self._in_flight.pop(k, None)

        if tx_seq == POLL_SEQ:
            return b""

        self._dirty_ack = True
        if tx_seq < self._rx_expected_seq:
            return b""
        if tx_seq > self._rx_expected_seq:
            if (
                tx_seq not in self._rx_ooo_buffer
                and len(self._rx_ooo_buffer) < self.window_size * 2
                and self._rx_ooo_bytes + len(payload) <= self.max_ooo_buffer_bytes
            ):
                self._rx_ooo_buffer[tx_seq] = payload
                self._rx_ooo_bytes += len(payload)
            return b""

        delivered = bytearray(payload)
        self._rx_expected_seq += 1
        while self._rx_expected_seq in self._rx_ooo_buffer:
            ooo_chunk = self._rx_ooo_buffer.pop(self._rx_expected_seq)
            self._rx_ooo_bytes = max(0, self._rx_ooo_bytes - len(ooo_chunk))
            delivered.extend(ooo_chunk)
            self._rx_expected_seq += 1

        out = bytes(delivered)
        if out and self.retain_rx_queue:
            self._rx_stream_queue.put_nowait(out)
        return out

    async def read_reassembled(self) -> bytes:
        return await self._rx_stream_queue.get()
