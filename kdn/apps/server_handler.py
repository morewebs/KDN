"""KDN Exit Stream Dispatcher (`kdn.apps.server_handler`)."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
from typing import Optional

from kdn.mux import MuxStream


class KDNExitDispatcher:
    def __init__(
        self,
        allow_tcp_egress: bool = True,
        allow_ssh_exec: bool = False,
        allow_sftp: bool = False,
        sftp_root: Optional[str] = None,
        admin_token: Optional[str] = None,
    ) -> None:
        self.allow_tcp_egress = allow_tcp_egress
        self.allow_ssh_exec = allow_ssh_exec
        self.allow_sftp = bool(allow_sftp)
        self.sftp_root: Optional[Path] = Path(sftp_root).resolve() if sftp_root else None
        self.admin_token = admin_token

    async def handle_stream(self, stream: MuxStream) -> None:
        spec = stream.target_spec.strip()
        if spec == "subsys:echo":
            await stream.mux.accept_stream(stream)
            try:
                while True:
                    data = await stream.read(4096)
                    if not data:
                        break
                    await stream.write(data)
            finally:
                await stream.close()
            return

        if spec == "subsys:ssh-exec":
            if not self.allow_ssh_exec:
                await stream.mux.reject_stream(stream, "ssh-exec subsystem disabled on exit node")
                return
            await stream.mux.accept_stream(stream)
            await self._handle_ssh_exec(stream)
            return

        if spec == "subsys:sftp":
            if not self.allow_sftp or self.sftp_root is None:
                await stream.mux.reject_stream(stream, "sftp subsystem disabled on exit node")
                return
            await stream.mux.accept_stream(stream)
            await self._handle_sftp(stream)
            return

        if spec.startswith("tcp:"):
            if not self.allow_tcp_egress:
                await stream.mux.reject_stream(stream, "tcp egress disabled")
                return
            rest = spec[4:]
            if rest.startswith("[") and "]:" in rest:
                host, port_s = rest[1:].split("]:", 1)
            else:
                host, port_s = rest.rsplit(":", 1)
            port = int(port_s)
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=10.0)
            except Exception as exc:
                await stream.mux.reject_stream(stream, f"dial failed: {exc}")
                return

            await stream.mux.accept_stream(stream)

            async def mux_to_tcp() -> None:
                try:
                    while True:
                        chunk = await stream.read(8192)
                        if not chunk:
                            break
                        writer.write(chunk)
                        await writer.drain()
                except Exception:
                    pass
                finally:
                    try:
                        writer.write_eof()
                    except Exception:
                        pass

            async def tcp_to_mux() -> None:
                try:
                    while True:
                        chunk = await reader.read(8192)
                        if not chunk:
                            break
                        await stream.write(chunk)
                except Exception:
                    pass
                finally:
                    await stream.close()

            await asyncio.gather(mux_to_tcp(), tcp_to_mux())
            try:
                writer.close()
            except Exception:
                pass
            return

        await stream.mux.reject_stream(stream, f"Unknown target_spec: {spec}")

    async def _handle_ssh_exec(self, stream: MuxStream) -> None:
        try:
            raw_req = await stream.read(65536)
            req = json.loads(raw_req.decode("utf-8"))
            if self.admin_token is not None and req.get("admin_token") != self.admin_token:
                await stream.write(json.dumps({"exit_code": -1, "stdout": "", "stderr": "Unauthorized ssh-exec admin token"}).encode("utf-8"))
                return
            cmd = req.get("command", "")
            timeout = float(req.get("timeout", 30.0))
            proc = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
            resp = {
                "exit_code": proc.returncode,
                "stdout": stdout.decode("utf-8", errors="replace"),
                "stderr": stderr.decode("utf-8", errors="replace"),
            }
            await stream.write(json.dumps(resp).encode("utf-8"))
        except Exception as exc:
            await stream.write(json.dumps({"exit_code": -1, "stdout": "", "stderr": str(exc)}).encode("utf-8"))
        finally:
            await stream.close()

    def _safe_path(self, rel: str) -> Path:
        if self.sftp_root is None:
            raise PermissionError("SFTP root is not configured")
        root = self.sftp_root.resolve()
        candidate = (root / rel.lstrip("/")).resolve()
        if not candidate.is_relative_to(root):
            raise PermissionError("Path escapes SFTP root")
        return candidate

    async def _handle_sftp(self, stream: MuxStream) -> None:
        buf = bytearray()
        try:
            while True:
                while b"\n" not in buf:
                    data = await stream.read(8192)
                    if not data:
                        return
                    buf.extend(data)
                idx = buf.index(b"\n")
                line = bytes(buf[:idx])
                del buf[: idx + 1]
                if not line.strip():
                    continue
                req = json.loads(line.decode("utf-8"))
                op = req.get("op")
                try:
                    if op == "ls":
                        target = self._safe_path(req.get("path", "."))
                        entries = [
                            {"name": p.name, "is_dir": p.is_dir(), "size": p.stat().st_size if p.is_file() else 0}
                            for p in sorted(target.iterdir())
                        ]
                        resp = {"ok": True, "entries": entries}
                    elif op == "stat":
                        target = self._safe_path(req["path"])
                        if target.exists() and target.is_file():
                            raw = target.read_bytes()
                            resp = {"ok": True, "exists": True, "size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}
                        else:
                            resp = {"ok": True, "exists": False, "size": 0, "sha256": None}
                    elif op == "put_chunk":
                        target = self._safe_path(req["path"])
                        target.parent.mkdir(parents=True, exist_ok=True)
                        offset = int(req.get("offset", 0))
                        chunk = base64.b64decode(req["data_b64"])
                        expected_hash = req.get("sha256")
                        actual_hash = hashlib.sha256(chunk).hexdigest()
                        if expected_hash and expected_hash != actual_hash:
                            resp = {"ok": False, "error": "Chunk SHA-256 mismatch"}
                        else:
                            mode = "r+b" if target.exists() else "wb"
                            with open(target, mode) as f:
                                f.seek(offset)
                                f.write(chunk)
                            resp = {"ok": True, "written": len(chunk), "offset": offset, "sha256": actual_hash}
                    elif op == "get_chunk":
                        target = self._safe_path(req["path"])
                        offset = int(req.get("offset", 0))
                        length = int(req.get("length", 4096))
                        with open(target, "rb") as f:
                            f.seek(offset)
                            chunk = f.read(length)
                        resp = {
                            "ok": True,
                            "offset": offset,
                            "eof": len(chunk) < length,
                            "data_b64": base64.b64encode(chunk).decode("ascii"),
                            "sha256": hashlib.sha256(chunk).hexdigest(),
                        }
                    else:
                        resp = {"ok": False, "error": f"Unknown SFTP op: {op}"}
                except Exception as exc:
                    resp = {"ok": False, "error": str(exc)}
                await stream.write((json.dumps(resp) + "\n").encode("utf-8"))
        except Exception:
            pass
        finally:
            await stream.close()
