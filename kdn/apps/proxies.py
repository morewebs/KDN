"""KDN Application Proxies & Bridges (`kdn.apps.proxies`)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import socket
import struct
from pathlib import Path
from typing import Any, Optional, Protocol

from kdn.mux import MuxStream


class StreamDialer(Protocol):
    async def open_stream(self, target_spec: str, timeout: float = 15.0) -> MuxStream: ...


async def _bridge_tcp_and_mux(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    stream: MuxStream,
) -> None:
    async def local_to_mux() -> None:
        try:
            while True:
                data = await reader.read(8192)
                if not data:
                    break
                await stream.write(data)
        except Exception:
            pass
        finally:
            await stream.close()

    async def mux_to_local() -> None:
        try:
            while True:
                data = await stream.read(8192)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    await asyncio.gather(local_to_mux(), mux_to_local())


class SOCKS5ProxyServer:
    def __init__(
        self,
        dialer: StreamDialer,
        host: str = "127.0.0.1",
        port: int = 1080,
        fakeip_pool: Optional[Any] = None,
    ) -> None:
        self.dialer = dialer
        self.host = host
        self.port = port
        self.fakeip_pool = fakeip_pool
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = port

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.host, port=self.port)
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await asyncio.wait_for(reader.readexactly(2), timeout=5.0)
            ver, nmethods = hdr[0], hdr[1]
            if ver != 0x05:
                writer.close()
                return
            await reader.readexactly(nmethods)
            writer.write(b"\x05\x00")
            await writer.drain()

            req = await asyncio.wait_for(reader.readexactly(4), timeout=5.0)
            ver, cmd, _, atyp = req[0], req[1], req[2], req[3]
            if ver != 0x05 or cmd != 0x01:
                writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            if atyp == 0x01:
                addr = socket.inet_ntop(socket.AF_INET, await reader.readexactly(4))
            elif atyp == 0x03:
                dlen = (await reader.readexactly(1))[0]
                addr = (await reader.readexactly(dlen)).decode("utf-8", errors="replace")
            elif atyp == 0x04:
                addr = "[" + socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16)) + "]"
            else:
                writer.close()
                return

            if self.fakeip_pool is not None and atyp in (0x01, 0x04):
                resolved = self.fakeip_pool.reverse_lookup(addr)
                if resolved:
                    addr = resolved

            port = struct.unpack("!H", await reader.readexactly(2))[0]
            try:
                stream = await self.dialer.open_stream(f"tcp:{addr}:{port}")
            except Exception:
                writer.write(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
                await writer.drain()
                writer.close()
                return

            writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            await _bridge_tcp_and_mux(reader, writer, stream)
        except Exception:
            try:
                writer.close()
            except Exception:
                pass


class HTTPConnectProxyServer:
    def __init__(
        self,
        dialer: StreamDialer,
        host: str = "127.0.0.1",
        port: int = 8118,
        fakeip_pool: Optional[Any] = None,
    ) -> None:
        self.dialer = dialer
        self.host = host
        self.port = port
        self.fakeip_pool = fakeip_pool
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = port

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host=self.host, port=self.port)
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            buf = bytearray()
            while b"\r\n\r\n" not in buf:
                chunk = await asyncio.wait_for(reader.read(2048), timeout=5.0)
                if not chunk:
                    writer.close()
                    return
                buf.extend(chunk)
                if len(buf) > 16384:
                    writer.close()
                    return

            idx = buf.index(b"\r\n\r\n")
            first_line = bytes(buf[:idx]).decode("latin-1").split("\r\n")[0]
            parts = first_line.split(" ")
            if len(parts) < 2:
                writer.close()
                return
            method, target = parts[0].upper(), parts[1]

            if method == "CONNECT":
                host, port_s = target.rsplit(":", 1)
                if self.fakeip_pool is not None:
                    resolved = self.fakeip_pool.reverse_lookup(host)
                    if resolved:
                        host = resolved
                stream = await self.dialer.open_stream(f"tcp:{host}:{int(port_s)}")
                writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: KDN-Engine/1.0\r\n\r\n")
                await writer.drain()
                leftover = bytes(buf[idx + 4 :])
                if leftover:
                    await stream.write(leftover)
                await _bridge_tcp_and_mux(reader, writer, stream)
            else:
                writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                writer.close()
        except Exception:
            try:
                writer.close()
            except Exception:
                pass


class KDNSSHClient:
    def __init__(self, dialer: StreamDialer) -> None:
        self.dialer = dialer

    async def exec_command(self, command: str, timeout: float = 30.0) -> dict:
        stream = await self.dialer.open_stream("subsys:ssh-exec", timeout=timeout)
        try:
            req = json.dumps({"command": command, "timeout": timeout}).encode("utf-8")
            await stream.write(req)
            chunks = []
            while True:
                data = await stream.read(8192)
                if not data:
                    break
                chunks.append(data)
            return json.loads(b"".join(chunks).decode("utf-8"))
        finally:
            await stream.close()


class KDNSFTPClient:
    def __init__(self, dialer: StreamDialer, chunk_size: int = 2048) -> None:
        self.dialer = dialer
        self.chunk_size = chunk_size

    async def _rpc(self, stream: MuxStream, rx_buf: bytearray, payload: dict) -> dict:
        await stream.write((json.dumps(payload) + "\n").encode("utf-8"))
        while b"\n" not in rx_buf:
            data = await stream.read(8192)
            if not data:
                raise EOFError("SFTP stream closed unexpectedly")
            rx_buf.extend(data)
        idx = rx_buf.index(b"\n")
        line = bytes(rx_buf[:idx])
        del rx_buf[: idx + 1]
        return json.loads(line.decode("utf-8"))

    async def upload_file(self, local_path: str | Path, remote_path: str) -> dict:
        src = Path(local_path)
        raw = src.read_bytes()
        total_sha256 = hashlib.sha256(raw).hexdigest()
        stream = await self.dialer.open_stream("subsys:sftp")
        rx_buf = bytearray()
        chunks_sent = 0
        try:
            offset = 0
            while offset < len(raw):
                chunk = raw[offset : offset + self.chunk_size]
                resp = await self._rpc(
                    stream,
                    rx_buf,
                    {
                        "op": "put_chunk",
                        "path": remote_path,
                        "offset": offset,
                        "data_b64": base64.b64encode(chunk).decode("ascii"),
                        "sha256": hashlib.sha256(chunk).hexdigest(),
                    },
                )
                if not resp.get("ok"):
                    raise IOError(f"Chunk upload failed at offset {offset}: {resp.get('error')}")
                offset += len(chunk)
                chunks_sent += 1
            stat = await self._rpc(stream, rx_buf, {"op": "stat", "path": remote_path})
            return {
                "ok": stat.get("sha256") == total_sha256,
                "bytes": len(raw),
                "chunks": chunks_sent,
                "local_sha256": total_sha256,
                "remote_sha256": stat.get("sha256"),
            }
        finally:
            await stream.close()

    async def download_file(self, remote_path: str, local_path: str | Path) -> dict:
        dst = Path(local_path)
        dst.parent.mkdir(parents=True, exist_ok=True)
        stream = await self.dialer.open_stream("subsys:sftp")
        rx_buf = bytearray()
        out = bytearray()
        chunks_rx = 0
        try:
            stat = await self._rpc(stream, rx_buf, {"op": "stat", "path": remote_path})
            if not stat.get("exists"):
                raise FileNotFoundError(f"Remote file not found: {remote_path}")
            offset = 0
            while True:
                resp = await self._rpc(
                    stream,
                    rx_buf,
                    {"op": "get_chunk", "path": remote_path, "offset": offset, "length": self.chunk_size},
                )
                if not resp.get("ok"):
                    raise IOError(f"Chunk download failed: {resp.get('error')}")
                chunk = base64.b64decode(resp["data_b64"])
                if hashlib.sha256(chunk).hexdigest() != resp.get("sha256"):
                    raise IOError(f"Downloaded chunk SHA-256 mismatch at offset {offset}")
                out.extend(chunk)
                offset += len(chunk)
                chunks_rx += 1
                if resp.get("eof") or not chunk:
                    break
            dst.write_bytes(bytes(out))
            local_sha = hashlib.sha256(out).hexdigest()
            return {
                "ok": local_sha == stat.get("sha256"),
                "bytes": len(out),
                "chunks": chunks_rx,
                "local_sha256": local_sha,
                "remote_sha256": stat.get("sha256"),
            }
        finally:
            await stream.close()
