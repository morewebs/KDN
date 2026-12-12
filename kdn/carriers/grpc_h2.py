"""
KDN-gRPC Carrier (`kdn.carriers.grpc_h2`)
=========================================

Mimics gRPC streaming (`POST /grpc.health.v1.Health/Watch`, `Content-Type: application/grpc+proto`)
using 5-byte gRPC length-prefixed frames (`[compressed:1B][length:4B]`) wrapping KDN's
X25519 + ChaCha20-Poly1305 AEAD frames and `KDNMux`.

Active-probe immunity: unauthenticated probes or invalid `x-grpc-trace-bin` handshakes receive
a realistic `HTTP/1.1 200 OK` with `grpc-status: 12` (`UNIMPLEMENTED`) response.
"""

from __future__ import annotations

import asyncio
import base64
import struct
from dataclasses import dataclass
from typing import Awaitable, Callable, Dict, Optional

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream


GRPC_FRAME_HDR = struct.Struct("!BI")  # compressed(1B), length(4B)


@dataclass
class GRPCCarrierConfig:
    host: str = "127.0.0.1"
    port: int = 50051
    psk: bytes = b"kdn-default-psk"
    service_path: str = "/grpc.health.v1.Health/Watch"
    authority: str = "api.arvancloud.ir"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(txt: str) -> bytes:
    pad = "=" * ((4 - len(txt) % 4) % 4)
    return base64.urlsafe_b64decode(txt + pad)


def _parse_headers(raw_block: bytes) -> Dict[str, str]:
    lines = raw_block.decode("latin-1", errors="ignore").split("\r\n")
    out: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip().lower()] = v.strip()
    return out


class GRPCCarrierServer(CarrierServer):
    """Async server speaking gRPC length-prefixed binary framing with `grpc-status: 12` decoy."""

    carrier_type = "grpc"

    def __init__(
        self,
        config: GRPCCarrierConfig,
        server_keypair: KeyPair,
        on_incoming_stream: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.server_keypair = server_keypair
        self.on_incoming_stream = on_incoming_stream
        self.handshake = NoiseHandshake(psk=config.psk)
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = config.port
        self.decoy_hits: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(
            self._handle_conn, self.config.host, self.config.port
        )
        self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _send_decoy(self, writer: asyncio.StreamWriter) -> None:
        self.decoy_hits += 1
        resp = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/grpc+proto\r\n"
            "grpc-status: 12\r\n"
            "grpc-message: Method not implemented\r\n"
            "Content-Length: 0\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(resp)
        await writer.drain()
        writer.close()

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr_raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        except Exception:
            writer.close()
            return

        headers = _parse_headers(hdr_raw)
        trace_b64 = headers.get("x-grpc-trace-bin", "")
        if not trace_b64:
            await self._send_decoy(writer)
            return

        try:
            ch_bytes = _b64url_decode(trace_b64)
            sh_bytes, cipher, _meta = self.handshake.process_client_hello(
                self.server_keypair, ch_bytes
            )
        except Exception:
            await self._send_decoy(writer)
            return

        resp_hdr = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/grpc+proto\r\n"
            f"x-grpc-trace-bin: {_b64url_encode(sh_bytes)}\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        writer.write(resp_hdr)
        await writer.drain()

        write_lock = asyncio.Lock()

        async def send_mux_frame(raw_frame: bytes) -> None:
            enc = cipher.encrypt_frame(raw_frame, pad_bytes=8)
            grpc_pkt = GRPC_FRAME_HDR.pack(0, len(enc)) + enc
            async with write_lock:
                writer.write(grpc_pkt)
                await writer.drain()

        mux = KDNMux(
            send_raw_fn=send_mux_frame,
            is_client=False,
            on_incoming_stream=self.on_incoming_stream,
        )
        try:
            while True:
                prefix = await reader.readexactly(GRPC_FRAME_HDR.size)
                _comp, flen = GRPC_FRAME_HDR.unpack(prefix)
                if flen > 4 * 1024 * 1024:
                    break
                enc_frame = await reader.readexactly(flen)
                plain = cipher.decrypt_frame(enc_frame)
                await mux.feed_data(plain)
        except (asyncio.IncompleteReadError, ConnectionError, CryptoError):
            pass
        finally:
            await mux.close()
            writer.close()


class GRPCCarrierClient(CarrierClient):
    """Async client speaking gRPC length-prefixed framing over KDN AEAD + KDNMux."""

    carrier_type = "grpc"

    def __init__(
        self,
        config: GRPCCarrierConfig,
        server_public_key: bytes,
        carrier_id: str = "grpc-primary",
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id
        self.handshake = NoiseHandshake(psk=config.psk)

    async def connect(self, timeout: float = 8.0) -> CarrierSession:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self.config.host, self.config.port), timeout=timeout
        )
        ch_bytes, hs_state = self.handshake.create_client_hello(
            self.server_public_key, meta=b"grpc"
        )
        req = (
            f"POST {self.config.service_path} HTTP/1.1\r\n"
            f"Host: {self.config.authority}\r\n"
            "Content-Type: application/grpc+proto\r\n"
            "TE: trailers\r\n"
            f"x-grpc-trace-bin: {_b64url_encode(ch_bytes)}\r\n"
            "Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await writer.drain()

        resp_hdr = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=timeout)
        headers = _parse_headers(resp_hdr)
        sh_b64 = headers.get("x-grpc-trace-bin", "")
        if not sh_b64:
            writer.close()
            raise ConnectionError("gRPC server did not return handshake trace header")

        cipher = self.handshake.finalize_client_handshake(hs_state, _b64url_decode(sh_b64))
        metrics = CarrierMetrics(carrier_name=self.carrier_id, extra={"path": self.config.service_path})
        write_lock = asyncio.Lock()

        async def send_mux_frame(raw_frame: bytes) -> None:
            enc = cipher.encrypt_frame(raw_frame, pad_bytes=8)
            grpc_pkt = GRPC_FRAME_HDR.pack(0, len(enc)) + enc
            async with write_lock:
                writer.write(grpc_pkt)
                await writer.drain()
                metrics.bytes_tx += len(grpc_pkt)
                metrics.packets_tx += 1

        mux = KDNMux(send_raw_fn=send_mux_frame, is_client=True)

        async def rx_loop() -> None:
            try:
                while True:
                    prefix = await reader.readexactly(GRPC_FRAME_HDR.size)
                    _comp, flen = GRPC_FRAME_HDR.unpack(prefix)
                    enc_frame = await reader.readexactly(flen)
                    metrics.bytes_rx += GRPC_FRAME_HDR.size + flen
                    metrics.packets_rx += 1
                    plain = cipher.decrypt_frame(enc_frame)
                    await mux.feed_data(plain)
            except (asyncio.IncompleteReadError, ConnectionError, CryptoError, asyncio.CancelledError):
                metrics.healthy = False

        rx_task = asyncio.create_task(rx_loop())

        async def close_cb() -> None:
            rx_task.cancel()
            try:
                await rx_task
            except asyncio.CancelledError:
                pass
            writer.close()

        return CarrierSession(
            carrier_id=self.carrier_id,
            carrier_type=self.carrier_type,
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=close_cb,
        )
