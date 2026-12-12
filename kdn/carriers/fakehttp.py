"""KDN-FakeHTTP Carrier (`kdn.carriers.fakehttp`)."""

from __future__ import annotations

import asyncio
import base64
import secrets
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake
from kdn.evasion import DecoyResponder
from kdn.mux import KDNMux, MuxStream


WHITELIST_DOMESTIC_HOSTS = [
    "cdn.aparat.com",
    "static.digikala.com",
    "edge.telewebion.com",
    "shaparak.ir",
    "arvancloud.ir",
    "snapp.ir",
]


def encode_http_chunk(data: bytes) -> bytes:
    return f"{len(data):x}\r\n".encode("ascii") + data + b"\r\n"


Tuple_Headers = tuple[str, dict[str, str], bytes]


async def read_http_headers(reader: asyncio.StreamReader, max_bytes: int = 16384) -> Tuple_Headers:
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = await reader.read(1024)
        if not chunk:
            raise EOFError("EOF while reading HTTP headers")
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("HTTP header block exceeded limit")
    idx = buf.index(b"\r\n\r\n")
    header_bytes = bytes(buf[:idx])
    leftover = bytes(buf[idx + 4 :])
    lines = header_bytes.decode("latin-1").split("\r\n")
    request_line = lines[0]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return request_line, headers, leftover


class _ChunkedStreamParser:
    def __init__(self, reader: asyncio.StreamReader, initial_buf: bytes = b"") -> None:
        self.reader = reader
        self.buf = bytearray(initial_buf)

    async def _ensure(self, n: int) -> None:
        while len(self.buf) < n:
            data = await self.reader.read(4096)
            if not data:
                raise EOFError("Connection closed during HTTP chunk stream")
            self.buf.extend(data)

    async def read_chunk(self) -> bytes:
        while b"\r\n" not in self.buf:
            data = await self.reader.read(4096)
            if not data:
                return b""
            self.buf.extend(data)
        idx = self.buf.index(b"\r\n")
        size_line = bytes(self.buf[:idx]).decode("ascii", errors="strict").split(";")[0].strip()
        del self.buf[: idx + 2]
        chunk_len = int(size_line, 16)
        if chunk_len == 0:
            await self._ensure(2)
            del self.buf[:2]
            return b""
        await self._ensure(chunk_len + 2)
        payload = bytes(self.buf[:chunk_len])
        if self.buf[chunk_len : chunk_len + 2] != b"\r\n":
            raise ValueError("Malformed HTTP chunk CRLF terminator")
        del self.buf[: chunk_len + 2]
        return payload


@dataclass
class FakeHTTPConfig:
    host: str = "127.0.0.1"
    port: int = 8080
    spoof_host: str = "cdn.aparat.com"
    spoof_path: str = "/live/hls/stream_720p.ts"
    psk: bytes = b"kdn-default-community-psk-v1"
    user_agent: str = (
        "Mozilla/5.0 (Linux; Android 14; Pixel 7) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36"
    )
    enable_chaff: bool = False


class FakeHTTPCarrierClient(CarrierClient):
    carrier_type = "fakehttp"

    def __init__(
        self,
        config: FakeHTTPConfig,
        server_public_key: bytes,
        carrier_id: Optional[str] = None,
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id or f"fakehttp-{secrets.token_hex(3)}"

    async def connect(self) -> CarrierSession:
        reader, writer = await asyncio.open_connection(self.config.host, self.config.port)
        hs = NoiseHandshake(psk=self.config.psk)
        ch_pkt, hs_state = hs.create_client_hello(self.server_public_key, meta=b"KDN-FAKEHTTP/1.0")
        token_b64 = base64.urlsafe_b64encode(ch_pkt).decode("ascii")
        req_lines = [
            f"POST {self.config.spoof_path} HTTP/1.1",
            f"Host: {self.config.spoof_host}",
            f"User-Agent: {self.config.user_agent}",
            "Accept: */*",
            "Accept-Language: fa-IR,fa;q=0.9,en-US;q=0.8",
            "Content-Type: application/octet-stream",
            "Transfer-Encoding: chunked",
            "Connection: keep-alive",
            "Cache-Control: no-cache",
            f"X-CDN-Session: {token_b64}",
            "",
            "",
        ]
        writer.write("\r\n".join(req_lines).encode("ascii"))
        await writer.drain()

        status_line, resp_headers, leftover = await read_http_headers(reader)
        if "200" not in status_line or "x-cdn-edge-token" not in resp_headers:
            writer.close()
            raise ConnectionError(f"FakeHTTP handshake rejected (server returned decoy or error: {status_line})")

        sh_pkt = base64.urlsafe_b64decode(resp_headers["x-cdn-edge-token"].encode("ascii"))
        cipher = hs.finalize_client_handshake(hs_state, sh_pkt)
        metrics = CarrierMetrics(
            carrier_name=self.carrier_id,
            extra={"spoof_host": self.config.spoof_host, "endpoint": f"{self.config.host}:{self.config.port}"},
        )
        write_lock = asyncio.Lock()

        async def send_encrypted(mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(mux_bytes)
            http_chunk = encode_http_chunk(enc)
            async with write_lock:
                writer.write(http_chunk)
                await writer.drain()
            metrics.bytes_tx += len(http_chunk)
            metrics.packets_tx += 1

        mux = KDNMux(send_raw_fn=send_encrypted, is_client=True, enable_chaff=self.config.enable_chaff)
        parser = _ChunkedStreamParser(reader, initial_buf=leftover)

        async def rx_loop() -> None:
            try:
                while True:
                    chunk = await parser.read_chunk()
                    if not chunk:
                        break
                    metrics.bytes_rx += len(chunk)
                    metrics.packets_rx += 1
                    pt = cipher.decrypt_frame(chunk)
                    await mux.feed_data(pt)
            except (EOFError, asyncio.CancelledError):
                pass
            except Exception:
                metrics.healthy = False
            finally:
                metrics.healthy = False
                await mux.close()

        rx_task = asyncio.create_task(rx_loop())

        async def close_cb() -> None:
            rx_task.cancel()
            try:
                writer.write(b"0\r\n\r\n")
                writer.close()
            except Exception:
                pass

        return CarrierSession(
            carrier_id=self.carrier_id,
            carrier_type=self.carrier_type,
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=close_cb,
        )


class FakeHTTPCarrierServer(CarrierServer):
    carrier_type = "fakehttp"

    def __init__(
        self,
        config: FakeHTTPConfig,
        server_keypair: KeyPair,
        stream_handler: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.server_keypair = server_keypair
        self.stream_handler = stream_handler
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = config.port
        self.decoy_hits: int = 0
        self.active_sessions: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, host=self.config.host, port=self.config.port)
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _serve_decoy(self, writer: asyncio.StreamWriter, host_hdr: str) -> None:
        self.decoy_hits += 1
        resp = DecoyResponder.build_decoy_http_response(status_code=200, host_header=host_hdr)
        try:
            writer.write(resp)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req_line, headers, leftover = await asyncio.wait_for(read_http_headers(reader), timeout=10.0)
        except Exception:
            writer.close()
            return

        host_hdr = headers.get("host", self.config.spoof_host)
        token_b64 = headers.get("x-cdn-session")
        if not token_b64 or not req_line.startswith("POST "):
            await self._serve_decoy(writer, host_hdr)
            return

        hs = NoiseHandshake(psk=self.config.psk)
        try:
            ch_pkt = base64.urlsafe_b64decode(token_b64.encode("ascii"))
            sh_pkt, cipher, _ = hs.process_client_hello(self.server_keypair, ch_pkt)
        except (CryptoError, Exception):
            await self._serve_decoy(writer, host_hdr)
            return

        sh_b64 = base64.urlsafe_b64encode(sh_pkt).decode("ascii")
        resp_hdrs = [
            "HTTP/1.1 200 OK",
            "Server: ArvanCloud",
            "Content-Type: video/mp2t",
            "Transfer-Encoding: chunked",
            "Connection: keep-alive",
            "Cache-Control: no-store",
            f"X-CDN-Edge-Token: {sh_b64}",
            "",
            "",
        ]
        writer.write("\r\n".join(resp_hdrs).encode("ascii"))
        await writer.drain()

        self.active_sessions += 1
        write_lock = asyncio.Lock()

        async def send_encrypted(mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(mux_bytes)
            chunk = encode_http_chunk(enc)
            async with write_lock:
                writer.write(chunk)
                await writer.drain()

        mux = KDNMux(send_raw_fn=send_encrypted, is_client=False, on_incoming_stream=self.stream_handler)
        parser = _ChunkedStreamParser(reader, initial_buf=leftover)
        try:
            while True:
                chunk = await parser.read_chunk()
                if not chunk:
                    break
                pt = cipher.decrypt_frame(chunk)
                await mux.feed_data(pt)
        except Exception:
            pass
        finally:
            self.active_sessions -= 1
            await mux.close()
            try:
                writer.close()
            except Exception:
                pass
