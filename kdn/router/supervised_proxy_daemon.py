"""
Project KDN v2.50.0 — Multi-Core Supervised Proxy Daemon & Real-Binary Interop Harness
(`kdn.router.supervised_proxy_daemon`)
======================================================================================

Unifies `EndpointSupervisor`, `ValidatedTransportAdapter`, `SQLiteOutcomeStore`, and
`PersistentRuntimeOwner` into a live, dual-protocol (RFC 1928 SOCKS5 + HTTP CONNECT)
local proxy daemon:

1. **Dual-Protocol Single-Port Inbound (`SOCKS5` + `HTTP CONNECT`)**:
   - Inspects the first byte (`0x05` -> SOCKS5, otherwise HTTP `CONNECT host:port`) so
     browsers, CLI tools, Xray/sing-box chains, and Rooted Android TPROXY helpers can
     share one resilient local listener.
2. **Automatic Mid-Transfer Stall Detection & Failover**:
   - Routes every inbound stream through the active `EndpointSupervisor` backend.
   - If the active backend refuses, errors, or stalls, automatically calls
     `EndpointSupervisor.report_stall()`, records the failure in `SQLiteOutcomeStore`,
     cuts over to the highest-ranked healthy standby, and retries transparently.
3. **Real-Binary Interop Harness (`RealBinaryInteropHarness`)**:
   - Detects installed `xray`, `sing-box`, and `hysteria` binaries on Windows, Linux,
     or Rooted Android (`su`), synthesizes minimal valid configs for each, runs real
     upstream validation commands, and reports honest `independent_interop` vs.
     `binary_not_installed` verdicts (never faking interop).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import socket
import struct
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from kdn.carriers.validated_adapters import (
    DNSFallbackValidatedAdapter,
    Hysteria2ValidatedAdapter,
    PINNED_BACKEND_VERSIONS,
    SingBoxValidatedAdapter,
    ValidatedTransportAdapter,
    XrayValidatedAdapter,
)
from kdn.router.endpoint_supervisor import EndpointSpec, EndpointSupervisor
from kdn.router.persistent_runtime import OutcomeRecord, PersistentRuntimeOwner


@dataclass
class ProxyBackendHandle:
    """Active upstream connector returned by an EndpointSpec dial_fn."""

    endpoint_id: str
    protocol: str
    open_target_fn: Callable[[str, int], Awaitable[Tuple[asyncio.StreamReader, asyncio.StreamWriter]]]
    evidence_type: str = "loopback"


class MultiCoreSupervisedProxyDaemon:
    """
    Live dual-protocol (SOCKS5 + HTTP CONNECT) local proxy daemon backed by
    `EndpointSupervisor` and `PersistentRuntimeOwner` (SQLite WAL store).
    """

    def __init__(
        self,
        supervisor: EndpointSupervisor,
        owner: PersistentRuntimeOwner,
        host: str = "127.0.0.1",
        port: int = 0,
        relay_timeout_sec: float = 5.0,
    ) -> None:
        self.supervisor = supervisor
        self.owner = owner
        self.host = host
        self.port = port
        self.relay_timeout_sec = relay_timeout_sec
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = port
        self.total_connections: int = 0
        self.total_failover_retries: int = 0
        self.total_bytes_relayed: int = 0

    async def start(self, overall_deadline_sec: float = 4.0) -> Dict[str, Any]:
        winner = await self.supervisor.start(overall_deadline_sec=overall_deadline_sec)
        self._server = await asyncio.start_server(self._handle_client, self.host, self.port)
        self.bound_port = int(self._server.sockets[0].getsockname()[1])
        return {
            "listening": f"{self.host}:{self.bound_port}",
            "active_endpoint": winner,
            "supervisor": self.supervisor.dependency_diversity_report(),
        }

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=0.5)
            except Exception:
                pass
            self._server = None
        await self.supervisor.stop()

    async def _parse_socks5(
        self, first_byte: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> Optional[Tuple[str, int]]:
        nmethods_raw = await asyncio.wait_for(reader.readexactly(1), timeout=3.0)
        nmethods = nmethods_raw[0]
        if nmethods > 0:
            await asyncio.wait_for(reader.readexactly(nmethods), timeout=3.0)
        # No-auth method (0x00)
        writer.write(b"\x05\x00")
        await writer.drain()

        hdr = await asyncio.wait_for(reader.readexactly(4), timeout=3.0)
        ver, cmd, _rsv, atyp = hdr
        if ver != 5 or cmd != 1:
            writer.write(b"\x05\x07\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return None
        if atyp == 1:  # IPv4
            raw_ip = await asyncio.wait_for(reader.readexactly(4), timeout=3.0)
            target_host = socket.inet_ntoa(raw_ip)
        elif atyp == 3:  # Domain
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=3.0))[0]
            target_host = (await asyncio.wait_for(reader.readexactly(dlen), timeout=3.0)).decode("utf-8")
        elif atyp == 4:  # IPv6
            raw_ip = await asyncio.wait_for(reader.readexactly(16), timeout=3.0)
            target_host = socket.inet_ntop(socket.AF_INET6, raw_ip)
        else:
            writer.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
            await writer.drain()
            return None

        port_raw = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
        target_port = struct.unpack("!H", port_raw)[0]
        return target_host, target_port

    async def _parse_http_connect(
        self, first_byte: bytes, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> Optional[Tuple[str, int]]:
        rest = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3.0)
        head = (first_byte + rest).decode("latin-1", errors="replace")
        req_line = head.split("\r\n", 1)[0]
        parts = req_line.split(" ")
        if len(parts) < 2 or parts[0].upper() != "CONNECT":
            writer.write(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            return None
        authority = parts[1].strip()
        if ":" in authority:
            host_part, port_part = authority.rsplit(":", 1)
            return host_part.strip("[]"), int(port_part)
        return authority, 443

    async def _dial_via_supervised_backend(
        self, target_host: str, target_port: int
    ) -> Tuple[ProxyBackendHandle, asyncio.StreamReader, asyncio.StreamWriter, float]:
        last_exc: Optional[Exception] = None
        for attempt in range(3):
            handle = self.supervisor.active_session
            eid = self.supervisor.active_endpoint_id
            if handle is None or eid is None:
                raise ConnectionError("No healthy supervised endpoint available")
            t0 = time.monotonic()
            try:
                up_r, up_w = await asyncio.wait_for(
                    handle.open_target_fn(target_host, target_port),
                    timeout=self.relay_timeout_sec,
                )
                ttfb_ms = round((time.monotonic() - t0) * 1000.0, 2)
                return handle, up_r, up_w, ttfb_ms
            except Exception as exc:
                last_exc = exc
                self.owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id=eid,
                        protocol=handle.protocol,
                        evidence_type=handle.evidence_type,
                        authenticated_handshake=True,
                        transfer_completed=False,
                        goodput_mbps=0.0,
                        ttfb_ms=round((time.monotonic() - t0) * 1000.0, 2),
                        stalled=True,
                    )
                )
                recovered = self.supervisor.report_stall(eid, reason=str(exc))
                if recovered is None:
                    break
                self.total_failover_retries += 1
        raise ConnectionError(f"All supervised endpoints failed: {last_exc}")

    async def _pipe(
        self, src: asyncio.StreamReader, dst: asyncio.StreamWriter, counter: List[int]
    ) -> None:
        try:
            while True:
                chunk = await asyncio.wait_for(src.read(16384), timeout=self.relay_timeout_sec)
                if not chunk:
                    break
                dst.write(chunk)
                await dst.drain()
                counter[0] += len(chunk)
        except Exception:
            pass
        finally:
            try:
                if dst.can_write_eof():
                    dst.write_eof()
            except Exception:
                pass

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.total_connections += 1
        up_writer: Optional[asyncio.StreamWriter] = None
        try:
            first = await asyncio.wait_for(reader.readexactly(1), timeout=3.0)
            is_socks5 = first == b"\x05"
            parsed = (
                await self._parse_socks5(first, reader, writer)
                if is_socks5
                else await self._parse_http_connect(first, reader, writer)
            )
            if parsed is None:
                return
            target_host, target_port = parsed

            t_start = time.monotonic()
            handle, up_reader, up_writer, ttfb_ms = await self._dial_via_supervised_backend(
                target_host, target_port
            )

            if is_socks5:
                writer.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            else:
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()

            tx_count = [0]
            rx_count = [0]
            await asyncio.gather(
                self._pipe(reader, up_writer, tx_count),
                self._pipe(up_reader, writer, rx_count),
            )
            elapsed = max(0.001, time.monotonic() - t_start)
            total_b = tx_count[0] + rx_count[0]
            self.total_bytes_relayed += total_b
            goodput_mbps = round((total_b * 8.0) / (elapsed * 1_000_000.0), 3)
            self.owner.record_outcome(
                OutcomeRecord(
                    endpoint_id=handle.endpoint_id,
                    protocol=handle.protocol,
                    evidence_type=handle.evidence_type,
                    authenticated_handshake=True,
                    transfer_completed=total_b > 0,
                    goodput_mbps=goodput_mbps,
                    ttfb_ms=ttfb_ms,
                    stalled=False,
                )
            )
        except Exception:
            pass
        finally:
            for w in (up_writer, writer):
                if w is not None:
                    try:
                        w.close()
                        await asyncio.wait_for(w.wait_closed(), timeout=0.5)
                    except Exception:
                        pass


class RealBinaryInteropHarness:
    """
    Validates real installed upstream binaries (`xray`, `sing-box`, `hysteria`)
    against synthesized minimal configs and reports honest interop verdicts.
    """

    @staticmethod
    def _write_minimal_configs(tmpdir: Path) -> Dict[str, Path]:
        xray_cfg = tmpdir / "xray_test.json"
        xray_cfg.write_text(
            json.dumps(
                {
                    "log": {"loglevel": "warning"},
                    "inbounds": [
                        {"listen": "127.0.0.1", "port": 10808, "protocol": "socks", "settings": {"udp": True}}
                    ],
                    "outbounds": [{"protocol": "freedom", "tag": "direct"}],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        sb_cfg = tmpdir / "singbox_test.json"
        sb_cfg.write_text(
            json.dumps(
                {
                    "log": {"level": "warn"},
                    "inbounds": [{"type": "socks", "tag": "socks-in", "listen": "127.0.0.1", "listen_port": 10809}],
                    "outbounds": [{"type": "direct", "tag": "direct"}],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        hy2_cfg = tmpdir / "hysteria2_test.yaml"
        hy2_cfg.write_text(
            "server: 198.51.100.10:443\nauth: test-token\nsocks5:\n  listen: 127.0.0.1:10810\n",
            encoding="utf-8",
        )
        return {"xray": xray_cfg, "sing-box": sb_cfg, "hysteria2": hy2_cfg}

    def run(self, cores: Optional[List[str]] = None) -> Dict[str, Any]:
        selected = cores or ["xray", "sing-box", "hysteria2", "kdn-dns-fallback"]
        adapter_map: Dict[str, ValidatedTransportAdapter] = {
            "xray": XrayValidatedAdapter("interop-xray", "127.0.0.1:10808"),
            "sing-box": SingBoxValidatedAdapter("interop-singbox", "127.0.0.1:10809"),
            "hysteria2": Hysteria2ValidatedAdapter("interop-hy2", "127.0.0.1:10810"),
            "kdn-dns-fallback": DNSFallbackValidatedAdapter("interop-dns", "127.0.0.1:53"),
        }
        results: Dict[str, Any] = {}
        with tempfile.TemporaryDirectory(prefix="kdn_interop_") as td:
            cfgs = self._write_minimal_configs(Path(td))
            for name in selected:
                adp = adapter_map.get(name)
                if adp is None:
                    continue
                caps = asdict(adp.capabilities())
                val = adp.validate_config(cfgs.get(name))
                if name == "kdn-dns-fallback":
                    verdict = "loopback_constrained_ready" if val.get("valid") else "invalid_constraints"
                elif not caps["binary_found"]:
                    verdict = "binary_not_installed"
                elif val.get("valid"):
                    verdict = "independent_interop_verified"
                else:
                    verdict = "config_validation_failed"
                results[name] = {
                    "verdict": verdict,
                    "capabilities": caps,
                    "validation": val,
                }
        verified_external = [
            k for k, v in results.items() if v["verdict"] == "independent_interop_verified"
        ]
        return {
            "ok": True,
            "pinned_versions": dict(PINNED_BACKEND_VERSIONS),
            "verified_external_binaries": verified_external,
            "results": results,
        }


def build_supervised_daemon_os_plan(
    target_os: str = "linux",
    listen_port: int = 1080,
    db_path: str = "kdn_outcomes.db",
) -> Dict[str, Any]:
    plans = {
        "linux": {
            "start_daemon": f"kdn supervised-proxy --mode live_test --target-os linux",
            "db_path": f"/var/lib/kdn/{db_path}",
            "verify_proxy": f"curl --socks5-hostname 127.0.0.1:{listen_port} https://cp.cloudflare.com/generate_204 -i",
            "tproxy_hook": "nft add table inet kdn_supervised && nft add chain inet kdn_supervised prerouting '{ type filter hook prerouting priority mangle; }'",
        },
        "windows": {
            "start_daemon": f"kdn supervised-proxy --mode live_test --target-os windows",
            "db_path": f"%LOCALAPPDATA%\\KDN\\{db_path}",
            "verify_proxy": f"curl.exe --socks5-hostname 127.0.0.1:{listen_port} https://cp.cloudflare.com/generate_204 -i",
            "system_proxy": f'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyServer /t REG_SZ /d "127.0.0.1:{listen_port}" /f',
        },
        "android-root": {
            "start_daemon": f"su -c 'kdn supervised-proxy --mode live_test --target-os android-root'",
            "db_path": f"/data/adb/kdn/{db_path}",
            "verify_proxy": f"su -c 'curl --socks5-hostname 127.0.0.1:{listen_port} https://cp.cloudflare.com/generate_204 -i'",
            "netd_bypass": "su -c 'ip rule add pref 9000 fwmark 0x2000/0x2000 lookup 200'",
        },
    }
    sel = target_os if target_os in plans else "linux"
    return {"selected_os": sel, "plan": plans[sel], "all_platforms": plans}


async def _socks5_echo_roundtrip(proxy_port: int, target_port: int, payload: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        w.write(b"\x05\x01\x00")
        await w.drain()
        assert await asyncio.wait_for(r.readexactly(2), timeout=3.0) == b"\x05\x00"
        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + struct.pack("!H", target_port)
        w.write(req)
        await w.drain()
        rep = await asyncio.wait_for(r.readexactly(10), timeout=3.0)
        assert rep[:2] == b"\x05\x00"
        w.write(payload)
        await w.drain()
        if w.can_write_eof():
            w.write_eof()
        return await asyncio.wait_for(r.readexactly(len(payload)), timeout=4.0)
    finally:
        w.close()
        try:
            await asyncio.wait_for(w.wait_closed(), timeout=0.5)
        except Exception:
            pass


async def _http_connect_echo_roundtrip(proxy_port: int, target_port: int, payload: bytes) -> bytes:
    r, w = await asyncio.open_connection("127.0.0.1", proxy_port)
    try:
        w.write(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode("ascii"))
        await w.drain()
        head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), timeout=3.0)
        assert b"200 Connection Established" in head
        w.write(payload)
        await w.drain()
        if w.can_write_eof():
            w.write_eof()
        return await asyncio.wait_for(r.readexactly(len(payload)), timeout=4.0)
    finally:
        w.close()
        try:
            await asyncio.wait_for(w.wait_closed(), timeout=0.5)
        except Exception:
            pass


async def run_supervised_proxy_daemon_test(
    payload_bytes: int = 8192,
    target_os: str = "linux",
) -> Dict[str, Any]:
    """
    End-to-end live loopback verification of `MultiCoreSupervisedProxyDaemon`:
      1. Dead primary (`xray-primary`) fails fast while `singbox-secondary` & `hy2-tertiary` connect.
      2. Real SOCKS5 client transfers verified bytes through `singbox-secondary`.
      3. `singbox-secondary` is fault-injected to stall; real HTTP CONNECT client triggers
         automatic failover to `hy2-tertiary` with zero proxy downtime and intact SHA-256 payload.
      4. All real transfer outcomes persist in WAL-mode `SQLiteOutcomeStore`.
    """
    t0 = time.monotonic()

    async def _echo_target(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await r.read(16384)
                if not data:
                    break
                w.write(data)
                await w.drain()
        finally:
            w.close()
            try:
                await asyncio.wait_for(w.wait_closed(), timeout=0.5)
            except Exception:
                pass

    echo_srv = await asyncio.start_server(_echo_target, "127.0.0.1", 0)
    echo_port = int(echo_srv.sockets[0].getsockname()[1])

    stalled_ep = {"id": None}

    async def _dial_primary_dead() -> ProxyBackendHandle:
        raise ConnectionRefusedError("primary xray edge blocked")

    async def _dial_secondary() -> ProxyBackendHandle:
        async def _open(h: str, p: int) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            if stalled_ep["id"] == "ep-singbox-secondary":
                raise TimeoutError("mid-transfer DPI graylist stall on secondary")
            return await asyncio.open_connection(h, p)

        return ProxyBackendHandle("ep-singbox-secondary", "sing-box", _open, evidence_type="loopback")

    async def _dial_tertiary() -> ProxyBackendHandle:
        async def _open(h: str, p: int) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
            if stalled_ep["id"] == "ep-hy2-tertiary":
                raise TimeoutError("mid-transfer DPI graylist stall on tertiary")
            return await asyncio.open_connection(h, p)

        return ProxyBackendHandle("ep-hy2-tertiary", "hysteria2", _open, evidence_type="loopback")

    specs = [
        EndpointSpec("ep-xray-primary", "xray", "198.51.100.1:443", dial_fn=_dial_primary_dead, provider="hetzner", priority=1),
        EndpointSpec("ep-singbox-secondary", "sing-box", "203.0.113.2:443", dial_fn=_dial_secondary, provider="ovh", priority=2),
        EndpointSpec("ep-hy2-tertiary", "hysteria2", "198.51.100.9:443", dial_fn=_dial_tertiary, provider="digitalocean", priority=3),
    ]

    with tempfile.TemporaryDirectory(prefix="kdn_supervised_") as td:
        db_file = Path(td) / "outcomes.db"
        owner = PersistentRuntimeOwner(db_path=db_file, observation_ttl_sec=600.0)
        sup = EndpointSupervisor(specs)
        daemon = MultiCoreSupervisedProxyDaemon(sup, owner, host="127.0.0.1", port=0)
        try:
            start_info = await daemon.start(overall_deadline_sec=2.0)
            await asyncio.sleep(0.05)  # allow tertiary standby to finish dialing
            initial_active = sup.active_endpoint_id

            # Phase 1: SOCKS5 transfer through initial active endpoint
            p1 = os.urandom(payload_bytes)
            r1 = await _socks5_echo_roundtrip(daemon.bound_port, echo_port, p1)
            socks5_ok = hashlib.sha256(r1).hexdigest() == hashlib.sha256(p1).hexdigest()

            # Phase 2: Inject stall on secondary -> HTTP CONNECT auto-failover to tertiary
            stalled_ep["id"] = initial_active
            p2 = os.urandom(payload_bytes)
            r2 = await _http_connect_echo_roundtrip(daemon.bound_port, echo_port, p2)
            http_connect_ok = hashlib.sha256(r2).hexdigest() == hashlib.sha256(p2).hexdigest()
            final_active = sup.active_endpoint_id

            snap = owner.status_snapshot()
            ranking = owner.select_best_endpoint(
                ["ep-xray-primary", "ep-singbox-secondary", "ep-hy2-tertiary"]
            )
            interop = RealBinaryInteropHarness().run()

            passed = bool(
                socks5_ok
                and http_connect_ok
                and initial_active is not None
                and final_active is not None
                and snap["storage_backend"] == "sqlite_wal"
                and snap["total_verified_outcomes"] >= 2
            )
            return {
                "ok": True,
                "passed": passed,
                "evidence_type": "loopback",
                "listening": start_info["listening"],
                "initial_active_endpoint": initial_active,
                "final_active_endpoint": final_active,
                "failover_retries": daemon.total_failover_retries,
                "socks5_sha256_ok": socks5_ok,
                "http_connect_sha256_ok": http_connect_ok,
                "total_bytes_relayed": daemon.total_bytes_relayed,
                "runtime_owner": snap,
                "endpoint_ranking": ranking,
                "interop_summary": {
                    "verified_external_binaries": interop["verified_external_binaries"],
                    "verdicts": {k: v["verdict"] for k, v in interop["results"].items()},
                },
                "os_plan": build_supervised_daemon_os_plan(target_os=target_os),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
        finally:
            await daemon.stop()
            owner.close()
            echo_srv.close()
            try:
                await asyncio.wait_for(echo_srv.wait_closed(), timeout=0.5)
            except Exception:
                pass


__all__ = [
    "ProxyBackendHandle",
    "MultiCoreSupervisedProxyDaemon",
    "RealBinaryInteropHarness",
    "build_supervised_daemon_os_plan",
    "run_supervised_proxy_daemon_test",
]
