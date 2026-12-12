"""KDN-FragmentTLS & SplitHTTP Carrier (`kdn.carriers.splithttp_tls`)."""

from __future__ import annotations

import asyncio
import base64
import secrets
from dataclasses import dataclass
from typing import Awaitable, Callable, Dict, Optional

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.carriers.fakehttp import read_http_headers
from kdn.crypto import KeyPair, NoiseHandshake, SessionCipher
from kdn.evasion import DecoyResponder, NoiseInjector, TLSFragmenter
from kdn.mux import KDNMux, MuxStream


@dataclass
class SplitHTTPConfig:
    host: str = "127.0.0.1"
    port: int = 8443
    spoof_host: str = "static.digikala.com"
    psk: bytes = b"kdn-default-community-psk-v1"
    fragment_strategy: str = "random-chunks"
    frag_min_len: int = 8
    frag_max_len: int = 24
    frag_delay_ms: float = 5.0
    udp_noise_count: int = 0


class SplitHTTPCarrierClient(CarrierClient):
    carrier_type = "splithttp"

    def __init__(
        self,
        config: SplitHTTPConfig,
        server_public_key: bytes,
        carrier_id: Optional[str] = None,
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id or f"splithttp-{secrets.token_hex(3)}"

    async def connect(self) -> CarrierSession:
        if self.config.udp_noise_count > 0:
            NoiseInjector.send_udp_noise(self.config.host, self.config.port, count=self.config.udp_noise_count)
        hs = NoiseHandshake(psk=self.config.psk)
        ch_pkt, hs_state = hs.create_client_hello(self.server_public_key, meta=b"KDN-SPLITHTTP/1.0")
        ch_b64 = base64.urlsafe_b64encode(ch_pkt).decode("ascii")

        dl_reader, dl_writer = await asyncio.open_connection(self.config.host, self.config.port)
        fragmenter = TLSFragmenter(
            strategy=self.config.fragment_strategy,
            min_len=self.config.frag_min_len,
            max_len=self.config.frag_max_len,
            min_delay_ms=self.config.frag_delay_ms,
            max_delay_ms=self.config.frag_delay_ms * 1.5,
        )
        dl_req = (
            f"GET /api/v1/events/stream HTTP/1.1\r\n"
            f"Host: {self.config.spoof_host}\r\n"
            f"Accept: text/event-stream\r\n"
            f"X-Stream-Init: {ch_b64}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        await fragmenter.write_fragmented(dl_writer, dl_req)

        status_line, headers, leftover = await read_http_headers(dl_reader)
        if "200" not in status_line or "x-stream-ack" not in headers or "x-stream-id" not in headers:
            dl_writer.close()
            raise ConnectionError(f"SplitHTTP downlink rejected: {status_line}")

        stream_token = headers["x-stream-id"]
        sh_pkt = base64.urlsafe_b64decode(headers["x-stream-ack"].encode("ascii"))
        cipher = hs.finalize_client_handshake(hs_state, sh_pkt)
        metrics = CarrierMetrics(
            carrier_name=self.carrier_id,
            extra={"spoof_host": self.config.spoof_host, "mode": "splithttp-sse"},
        )

        async def send_encrypted(mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(mux_bytes)
            body = base64.b64encode(enc)
            ul_reader, ul_writer = await asyncio.open_connection(self.config.host, self.config.port)
            try:
                req = (
                    f"POST /api/v1/events/push HTTP/1.1\r\n"
                    f"Host: {self.config.spoof_host}\r\n"
                    f"X-Stream-Id: {stream_token}\r\n"
                    f"Content-Type: text/plain\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii") + body
                ul_writer.write(req)
                await ul_writer.drain()
                await asyncio.wait_for(ul_reader.read(256), timeout=5.0)
                metrics.bytes_tx += len(body)
                metrics.packets_tx += 1
            finally:
                ul_writer.close()

        mux = KDNMux(send_raw_fn=send_encrypted, is_client=True)

        async def rx_sse_loop() -> None:
            buf = bytearray(leftover)
            try:
                while True:
                    while b"\n\n" not in buf:
                        data = await dl_reader.read(4096)
                        if not data:
                            return
                        buf.extend(data)
                    idx = buf.index(b"\n\n")
                    event_block = bytes(buf[:idx]).decode("ascii", errors="ignore")
                    del buf[: idx + 2]
                    for line in event_block.split("\n"):
                        if line.startswith("data: "):
                            raw_ct = base64.b64decode(line[6:].strip())
                            metrics.bytes_rx += len(raw_ct)
                            metrics.packets_rx += 1
                            pt = cipher.decrypt_frame(raw_ct)
                            await mux.feed_data(pt)
            except Exception:
                metrics.healthy = False
            finally:
                await mux.close()

        rx_task = asyncio.create_task(rx_sse_loop())

        async def close_cb() -> None:
            rx_task.cancel()
            try:
                dl_writer.close()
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


class SplitHTTPCarrierServer(CarrierServer):
    carrier_type = "splithttp"

    def __init__(
        self,
        config: SplitHTTPConfig,
        server_keypair: KeyPair,
        stream_handler: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.server_keypair = server_keypair
        self.stream_handler = stream_handler
        self._server: Optional[asyncio.AbstractServer] = None
        self._sessions: Dict[str, tuple[SessionCipher, KDNMux]] = {}
        self.bound_port: int = config.port

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_conn, host=self.config.host, port=self.config.port)
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for _, mux in list(self._sessions.values()):
            await mux.close()
        self._sessions.clear()

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            req_line, headers, leftover = await asyncio.wait_for(read_http_headers(reader), timeout=10.0)
        except Exception:
            writer.close()
            return

        if req_line.startswith("GET /api/v1/events/stream") and "x-stream-init" in headers:
            hs = NoiseHandshake(psk=self.config.psk)
            try:
                ch_pkt = base64.urlsafe_b64decode(headers["x-stream-init"].encode("ascii"))
                sh_pkt, cipher, _ = hs.process_client_hello(self.server_keypair, ch_pkt)
            except Exception:
                writer.write(DecoyResponder.build_decoy_http_response(host_header=headers.get("host", "localhost")))
                await writer.drain()
                writer.close()
                return

            stream_token = secrets.token_hex(12)
            sh_b64 = base64.urlsafe_b64encode(sh_pkt).decode("ascii")
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Server: nginx/1.24.0\r\n"
                "Content-Type: text/event-stream\r\n"
                "Cache-Control: no-cache\r\n"
                f"X-Stream-Id: {stream_token}\r\n"
                f"X-Stream-Ack: {sh_b64}\r\n\r\n"
            ).encode("ascii")
            writer.write(resp)
            await writer.drain()

            write_lock = asyncio.Lock()

            async def send_sse(mux_bytes: bytes) -> None:
                enc = cipher.encrypt_frame(mux_bytes)
                msg = f"data: {base64.b64encode(enc).decode('ascii')}\n\n".encode("ascii")
                async with write_lock:
                    writer.write(msg)
                    await writer.drain()

            mux = KDNMux(send_raw_fn=send_sse, is_client=False, on_incoming_stream=self.stream_handler)
            self._sessions[stream_token] = (cipher, mux)
            try:
                while not reader.at_eof():
                    if not await reader.read(256):
                        break
            except Exception:
                pass
            finally:
                self._sessions.pop(stream_token, None)
                await mux.close()
                writer.close()
            return

        if req_line.startswith("POST /api/v1/events/push") and "x-stream-id" in headers:
            sess = self._sessions.get(headers["x-stream-id"])
            if not sess:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                writer.close()
                return
            clen = int(headers.get("content-length", "0"))
            body = bytearray(leftover)
            while len(body) < clen:
                chunk = await reader.read(clen - len(body))
                if not chunk:
                    break
                body.extend(chunk)
            cipher, mux = sess
            try:
                pt = cipher.decrypt_frame(base64.b64decode(bytes(body[:clen])))
                await mux.feed_data(pt)
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            except Exception:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        writer.write(DecoyResponder.build_decoy_http_response(host_header=headers.get("host", "localhost")))
        await writer.drain()
        writer.close()
