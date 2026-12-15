"""
Project KDN v2.54.0 — Config-Driven Supervised Runtime Launcher, Background
Drift-Aware Bandit Scheduler & Field-Study Bridge (`kdn.router.supervised_launcher`)
====================================================================================

Unifies `MultiCoreSupervisedProxyDaemon`, `CoreProcessBridge`, `EndpointSupervisor`,
`DriftAwareBanditScheduler`, and WAL-mode `SQLiteOutcomeStore` into a declarative,
config-driven launcher for Windows, Linux, and Rooted Android (`su`):

1. **Declarative Profile (`SupervisedRuntimeProfile`)**:
   - Loads JSON profiles describing multiple diverse upstream cores (`xray`,
     `sing-box`, `hysteria2`, `obfs4proxy`, or pre-running local SOCKS5 ports)
     tagged with provider diversity (`hetzner`, `ovh`, `cloudflare`, etc.),
     network context (`asn`, `isp_label`, `regime`), and optional background
     bandit auto-scheduling (`enable_bandit`, `bandit_algorithm`, `bandit_interval_sec`).
2. **Honest Readiness Audit (`audit_profile_readiness`)**:
   - Probes each endpoint's local binary availability (`find_core_binary`) and
     TCP port reachability without fabricating interop results.
3. **Live Supervised Launcher (`SupervisedRuntimeLauncher`)**:
   - Starts `MultiCoreSupervisedProxyDaemon` on one dual-protocol port (RFC 1928
     SOCKS5 + HTTP CONNECT), supervises managed upstream cores or pre-running
     SOCKS5 listeners, optionally runs a periodic `DriftAwareBanditScheduler`
     background task to reorder priorities automatically on censorship drift shocks,
     records every real transfer outcome in WAL-mode SQLite, and exports zero-PII
     field-study summaries compatible with `paper/field_eval/aggregate_reports.py`.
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
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from kdn.router.bandit_scheduler import BanditSchedulerConfig, DriftAwareBanditScheduler
from kdn.router.core_process_bridge import (
    CoreProcessSpec,
    ManagedCoreProcess,
    find_core_binary,
    make_upstream_socks5_backend,
)
from kdn.router.endpoint_supervisor import EndpointSpec, EndpointSupervisor
from kdn.router.persistent_runtime import OutcomeRecord, PersistentRuntimeOwner
from kdn.router.supervised_proxy_daemon import (
    MultiCoreSupervisedProxyDaemon,
    RealBinaryInteropHarness,
)


@dataclass
class SupervisedEndpointConfig:
    """Declarative specification for one upstream core or SOCKS5 backend."""

    endpoint_id: str
    core_type: str = "xray"  # xray | sing-box | hysteria2 | obfs4proxy | socks5
    socks_host: str = "127.0.0.1"
    socks_port: int = 10808
    config_path: Optional[str] = None
    provider: str = "primary-vps"
    priority: int = 1
    manage_subprocess: bool = False
    evidence_type: str = "live_isp_measurement"


@dataclass
class SupervisedRuntimeProfile:
    """Declarative runtime profile for `kdn up-supervised`."""

    profile_name: str = "default-multi-core"
    listen_host: str = "127.0.0.1"
    listen_port: int = 1080
    db_path: str = "kdn_supervised_outcomes.db"
    observation_ttl_sec: float = 1800.0
    relay_timeout_sec: float = 8.0
    asn: str = "AS0"
    isp_label: str = "unspecified-isp"
    regime: str = "SNI_DPI_FILTERED"
    target_os: str = "linux"
    enable_bandit: bool = False
    bandit_algorithm: str = "discounted_ucb"
    bandit_interval_sec: float = 15.0
    endpoints: List[SupervisedEndpointConfig] = field(default_factory=list)

    @classmethod
    def default_profile(cls, target_os: str = "linux", listen_port: int = 1080) -> "SupervisedRuntimeProfile":
        return cls(
            profile_name="kdn-diverse-3core",
            listen_host="127.0.0.1",
            listen_port=listen_port,
            db_path="kdn_supervised_outcomes.db",
            target_os=target_os,
            endpoints=[
                SupervisedEndpointConfig(
                    endpoint_id="ep-xray-reality",
                    core_type="xray",
                    socks_host="127.0.0.1",
                    socks_port=10808,
                    provider="hetzner-eu",
                    priority=1,
                    manage_subprocess=False,
                ),
                SupervisedEndpointConfig(
                    endpoint_id="ep-singbox-shadowtls",
                    core_type="sing-box",
                    socks_host="127.0.0.1",
                    socks_port=10809,
                    provider="ovh-eu",
                    priority=2,
                    manage_subprocess=False,
                ),
                SupervisedEndpointConfig(
                    endpoint_id="ep-hysteria2-udp",
                    core_type="hysteria2",
                    socks_host="127.0.0.1",
                    socks_port=10810,
                    provider="digitalocean-eu",
                    priority=3,
                    manage_subprocess=False,
                ),
            ],
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SupervisedRuntimeProfile":
        raw_eps = data.get("endpoints") or []
        eps = [
            SupervisedEndpointConfig(
                endpoint_id=str(e["endpoint_id"]),
                core_type=str(e.get("core_type", "socks5")),
                socks_host=str(e.get("socks_host", "127.0.0.1")),
                socks_port=int(e.get("socks_port", 10808)),
                config_path=e.get("config_path"),
                provider=str(e.get("provider", "local")),
                priority=int(e.get("priority", idx + 1)),
                manage_subprocess=bool(e.get("manage_subprocess", False)),
                evidence_type=str(e.get("evidence_type", "live_isp_measurement")),
            )
            for idx, e in enumerate(raw_eps)
        ]
        return cls(
            profile_name=str(data.get("profile_name", "custom-profile")),
            listen_host=str(data.get("listen_host", "127.0.0.1")),
            listen_port=int(data.get("listen_port", 1080)),
            db_path=str(data.get("db_path", "kdn_supervised_outcomes.db")),
            observation_ttl_sec=float(data.get("observation_ttl_sec", 1800.0)),
            relay_timeout_sec=float(data.get("relay_timeout_sec", 8.0)),
            asn=str(data.get("asn", "AS0")),
            isp_label=str(data.get("isp_label", "unspecified-isp")),
            regime=str(data.get("regime", "SNI_DPI_FILTERED")),
            target_os=str(data.get("target_os", "linux")),
            enable_bandit=bool(data.get("enable_bandit", False)),
            bandit_algorithm=str(data.get("bandit_algorithm", "discounted_ucb")),
            bandit_interval_sec=float(data.get("bandit_interval_sec", 15.0)),
            endpoints=eps,
        )

    @classmethod
    def from_json_file(cls, path: Path) -> "SupervisedRuntimeProfile":
        return cls.from_dict(json.loads(Path(path).read_text(encoding="utf-8")))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _tcp_port_open(host: str, port: int, timeout: float = 0.25) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def audit_profile_readiness(profile: SupervisedRuntimeProfile) -> Dict[str, Any]:
    """
    Inspect each configured endpoint for binary installation and live local
    SOCKS5 port readiness without fabricating interop results.
    """
    ep_reports: List[Dict[str, Any]] = []
    ready_count = 0
    providers = set()
    for ep in profile.endpoints:
        providers.add(ep.provider)
        bin_path = find_core_binary(ep.core_type) if ep.core_type != "socks5" else None
        port_open = _tcp_port_open(ep.socks_host, ep.socks_port, timeout=0.15)
        cfg_exists = bool(ep.config_path and Path(ep.config_path).exists())
        if port_open:
            status = "socks5_port_listening"
            ready_count += 1
        elif ep.manage_subprocess and bin_path and cfg_exists:
            status = "ready_to_spawn_core"
            ready_count += 1
        elif ep.manage_subprocess and not bin_path:
            status = "binary_not_installed"
        elif ep.manage_subprocess and not cfg_exists:
            status = "config_path_missing"
        else:
            status = "socks5_port_unreachable"

        ep_reports.append(
            {
                "endpoint_id": ep.endpoint_id,
                "core_type": ep.core_type,
                "socks_addr": f"{ep.socks_host}:{ep.socks_port}",
                "provider": ep.provider,
                "priority": ep.priority,
                "manage_subprocess": ep.manage_subprocess,
                "binary_path": bin_path,
                "config_exists": cfg_exists,
                "port_listening": port_open,
                "status": status,
            }
        )

    return {
        "profile_name": profile.profile_name,
        "network_context": {
            "asn": profile.asn,
            "isp_label": profile.isp_label,
            "regime": profile.regime,
            "target_os": profile.target_os,
        },
        "bandit_auto_schedule": {
            "enabled": profile.enable_bandit,
            "algorithm": profile.bandit_algorithm,
            "interval_sec": profile.bandit_interval_sec,
        },
        "total_endpoints": len(profile.endpoints),
        "ready_endpoints": ready_count,
        "unique_providers": len(providers),
        "provider_diversity_ok": len(providers) >= min(2, len(profile.endpoints)),
        "endpoints": ep_reports,
    }


class SupervisedRuntimeLauncher:
    """
    Lifecycle manager for running `MultiCoreSupervisedProxyDaemon` from a
    `SupervisedRuntimeProfile` with optional managed core subprocesses,
    optional periodic `DriftAwareBanditScheduler` background reordering, and
    WAL-mode `SQLiteOutcomeStore` persistence.
    """

    def __init__(self, profile: SupervisedRuntimeProfile) -> None:
        self.profile = profile
        self.owner = PersistentRuntimeOwner(
            db_path=Path(profile.db_path),
            observation_ttl_sec=profile.observation_ttl_sec,
        )
        self.owner.set_network_context(f"{profile.asn}:{profile.regime}")
        self._managed_cores: List[ManagedCoreProcess] = []
        self.supervisor: Optional[EndpointSupervisor] = None
        self.daemon: Optional[MultiCoreSupervisedProxyDaemon] = None
        self.bandit_scheduler: Optional[DriftAwareBanditScheduler] = None
        self._bandit_task: Optional[asyncio.Task] = None
        self._last_bandit_tick: Optional[Dict[str, Any]] = None

    async def _bandit_loop(self, interval_sec: float) -> None:
        step = max(0.02, float(interval_sec))
        while True:
            try:
                await asyncio.sleep(step)
                if self.bandit_scheduler is not None:
                    self._last_bandit_tick = self.bandit_scheduler.tick()
            except asyncio.CancelledError:
                break
            except Exception:
                continue

    def bandit_status(self) -> Dict[str, Any]:
        if self.bandit_scheduler is None:
            return {"enabled": False, "ticks": 0, "total_reorders": 0, "total_drift_shocks": 0}
        return {
            "enabled": True,
            "algorithm": self.bandit_scheduler.config.algorithm,
            "interval_sec": self.profile.bandit_interval_sec,
            "ticks": self.bandit_scheduler.tick_count,
            "total_reorders": self.bandit_scheduler.total_reorders,
            "total_drift_shocks": self.bandit_scheduler.total_drift_shocks,
            "last_tick": self._last_bandit_tick,
        }

    async def start(self, overall_deadline_sec: float = 4.0) -> Dict[str, Any]:
        specs: List[EndpointSpec] = []
        for ep in self.profile.endpoints:
            if ep.manage_subprocess:
                core_spec = CoreProcessSpec(
                    endpoint_id=ep.endpoint_id,
                    core_type=ep.core_type,
                    listen_host=ep.socks_host,
                    listen_port=ep.socks_port,
                    config_path=ep.config_path,
                    provider=ep.provider,
                    priority=ep.priority,
                )
                proc = ManagedCoreProcess(core_spec)
                self._managed_cores.append(proc)
                await proc.start()

            dial_fn = make_upstream_socks5_backend(
                endpoint_id=ep.endpoint_id,
                protocol=ep.core_type,
                upstream_host=ep.socks_host,
                upstream_port=ep.socks_port,
                evidence_type=ep.evidence_type,
            )
            specs.append(
                EndpointSpec(
                    ep.endpoint_id,
                    ep.core_type,
                    f"{ep.socks_host}:{ep.socks_port}",
                    dial_fn=dial_fn,
                    provider=ep.provider,
                    priority=ep.priority,
                )
            )

        self.supervisor = EndpointSupervisor(specs)
        self.daemon = MultiCoreSupervisedProxyDaemon(
            supervisor=self.supervisor,
            owner=self.owner,
            host=self.profile.listen_host,
            port=self.profile.listen_port,
            relay_timeout_sec=self.profile.relay_timeout_sec,
        )
        start_info = await self.daemon.start(overall_deadline_sec=overall_deadline_sec)

        if self.profile.enable_bandit and self.supervisor is not None:
            cfg = BanditSchedulerConfig(
                algorithm=self.profile.bandit_algorithm,
                network_context=f"{self.profile.asn}:{self.profile.regime}",
                observation_ttl_sec=self.profile.observation_ttl_sec,
                reorder_cooldown_sec=0.0,
            )
            self.bandit_scheduler = DriftAwareBanditScheduler(self.supervisor, self.owner, config=cfg)
            self._bandit_task = asyncio.create_task(self._bandit_loop(self.profile.bandit_interval_sec))

        return {
            "ok": True,
            "profile_name": self.profile.profile_name,
            "listening": start_info["listening"],
            "active_endpoint": start_info["active_endpoint"],
            "supervisor": start_info["supervisor"],
            "bandit_scheduler": self.bandit_status(),
            "db_path": str(Path(self.profile.db_path)),
        }

    def export_field_eval_summary(self) -> Dict[str, Any]:
        """
        Export a zero-PII, checksummed runtime summary compatible with KDN's
        research evaluation pipeline (contains no IPs, tokens, or PII).
        """
        snap = self.owner.status_snapshot()
        ep_ids = [e.endpoint_id for e in self.profile.endpoints]
        ranking = self.owner.select_best_endpoint(ep_ids) if ep_ids else {}
        payload = {
            "schema_version": "kdn-supervised-summary-v1",
            "profile_name": self.profile.profile_name,
            "asn": self.profile.asn,
            "isp_label": self.profile.isp_label,
            "regime": self.profile.regime,
            "target_os": self.profile.target_os,
            "storage_backend": snap.get("storage_backend"),
            "total_verified_outcomes": snap.get("total_verified_outcomes", 0),
            "total_connections": self.daemon.total_connections if self.daemon else 0,
            "total_failover_retries": self.daemon.total_failover_retries if self.daemon else 0,
            "total_bytes_relayed": self.daemon.total_bytes_relayed if self.daemon else 0,
            "bandit_scheduler": self.bandit_status(),
            "endpoint_ranking": ranking,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        payload["sha256"] = hashlib.sha256(canonical).hexdigest()
        return payload

    async def stop(self) -> None:
        if self._bandit_task is not None:
            self._bandit_task.cancel()
            try:
                await asyncio.wait_for(self._bandit_task, timeout=1.0)
            except (asyncio.CancelledError, Exception):
                pass
            self._bandit_task = None
        if self.daemon is not None:
            await self.daemon.stop()
            self.daemon = None
        for proc in self._managed_cores:
            try:
                await proc.stop()
            except Exception:
                pass
        self._managed_cores.clear()
        self.owner.close()


def build_supervised_launcher_os_plan(
    target_os: str = "linux",
    listen_port: int = 1080,
    profile_path: str = "kdn_profile.json",
) -> Dict[str, Any]:
    plans = {
        "linux": {
            "launch_cmd": f"kdn up-supervised --profile {profile_path} --listen-port {listen_port} --enable-bandit --target-os linux --mode run",
            "selftest_cmd": "kdn up-supervised --target-os linux --mode selftest",
            "workbench_url": "http://127.0.0.1:7337/supervised",
            "verify_socks5": f"curl --socks5-hostname 127.0.0.1:{listen_port} https://cp.cloudflare.com/generate_204 -i",
        },
        "windows": {
            "launch_cmd": f"kdn up-supervised --profile {profile_path} --listen-port {listen_port} --enable-bandit --target-os windows --mode run",
            "selftest_cmd": "kdn up-supervised --target-os windows --mode selftest",
            "workbench_url": "http://127.0.0.1:7337/supervised",
            "verify_socks5": f"curl.exe --socks5-hostname 127.0.0.1:{listen_port} https://cp.cloudflare.com/generate_204 -i",
        },
        "android-root": {
            "launch_cmd": f"su -c 'kdn up-supervised --profile /data/adb/kdn/{profile_path} --listen-port {listen_port} --enable-bandit --target-os android-root --mode run'",
            "selftest_cmd": "su -c 'kdn up-supervised --target-os android-root --mode selftest'",
            "workbench_url": "http://127.0.0.1:7337/supervised",
            "verify_socks5": f"su -c 'curl --socks5-hostname 127.0.0.1:{listen_port} https://cp.cloudflare.com/generate_204 -i'",
        },
    }
    sel = target_os if target_os in plans else "linux"
    return {"selected_os": sel, "plan": plans[sel], "all_platforms": plans}


async def _mini_socks5_relay(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    up_w: Optional[asyncio.StreamWriter] = None
    try:
        ver_nm = await asyncio.wait_for(r.readexactly(2), timeout=3.0)
        if ver_nm[0] != 5:
            return
        await asyncio.wait_for(r.readexactly(ver_nm[1]), timeout=3.0)
        w.write(b"\x05\x00")
        await w.drain()
        hdr = await asyncio.wait_for(r.readexactly(4), timeout=3.0)
        atyp = hdr[3]
        if atyp == 1:
            host = socket.inet_ntoa(await asyncio.wait_for(r.readexactly(4), timeout=3.0))
        elif atyp == 3:
            ln = (await asyncio.wait_for(r.readexactly(1), timeout=3.0))[0]
            host = (await asyncio.wait_for(r.readexactly(ln), timeout=3.0)).decode("utf-8")
        else:
            return
        port = struct.unpack("!H", await asyncio.wait_for(r.readexactly(2), timeout=3.0))[0]
        up_r, up_w = await asyncio.open_connection(host, port)
        w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
        await w.drain()

        async def _pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await src.read(16384)
                    if not chunk:
                        break
                    dst.write(chunk)
                    await dst.drain()
            except Exception:
                pass
            finally:
                try:
                    if dst.can_write_eof():
                        dst.write_eof()
                except Exception:
                    pass

        await asyncio.gather(_pipe(r, up_w), _pipe(up_r, w))
    except Exception:
        pass
    finally:
        for writer in (up_w, w):
            if writer is not None:
                try:
                    writer.close()
                    await asyncio.wait_for(writer.wait_closed(), timeout=0.4)
                except Exception:
                    pass


async def run_supervised_launch_selftest(
    payload_bytes: int = 8192,
    target_os: str = "linux",
    asn: str = "AS197207",
    isp_label: str = "loopback-lab",
) -> Dict[str, Any]:
    """
    End-to-end live loopback verification of `SupervisedRuntimeLauncher`:
      1. Spins up two real RFC 1928 SOCKS5 upstream servers (`ep-xray-primary` and
         `ep-singbox-backup`) + a TCP echo target.
      2. Launches `SupervisedRuntimeLauncher` from a declarative JSON profile.
      3. Transfers SHA-256 verified bytes over SOCKS5, shuts down the active
         upstream SOCKS5 server to simulate a core crash, and verifies automatic
         failover over HTTP CONNECT to the surviving upstream core.
      4. Exports a checksummed zero-PII field summary and WAL-mode SQLite snapshot.
    """
    t0 = time.monotonic()

    async def _echo(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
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
                await asyncio.wait_for(w.wait_closed(), timeout=0.4)
            except Exception:
                pass

    echo_srv = await asyncio.start_server(_echo, "127.0.0.1", 0)
    echo_port = int(echo_srv.sockets[0].getsockname()[1])

    up1 = await asyncio.start_server(_mini_socks5_relay, "127.0.0.1", 0)
    up1_port = int(up1.sockets[0].getsockname()[1])
    up2 = await asyncio.start_server(_mini_socks5_relay, "127.0.0.1", 0)
    up2_port = int(up2.sockets[0].getsockname()[1])

    from kdn.router.supervised_proxy_daemon import (
        _http_connect_echo_roundtrip,
        _socks5_echo_roundtrip,
    )

    with tempfile.TemporaryDirectory(prefix="kdn_launcher_") as td:
        db_file = Path(td) / "launcher_outcomes.db"
        profile = SupervisedRuntimeProfile(
            profile_name="kdn-launcher-selftest",
            listen_host="127.0.0.1",
            listen_port=0,
            db_path=str(db_file),
            asn=asn,
            isp_label=isp_label,
            regime="SNI_DPI_FILTERED",
            target_os=target_os,
            endpoints=[
                SupervisedEndpointConfig(
                    endpoint_id="ep-xray-primary",
                    core_type="xray",
                    socks_host="127.0.0.1",
                    socks_port=up1_port,
                    provider="hetzner-eu",
                    priority=1,
                    evidence_type="loopback",
                ),
                SupervisedEndpointConfig(
                    endpoint_id="ep-singbox-backup",
                    core_type="sing-box",
                    socks_host="127.0.0.1",
                    socks_port=up2_port,
                    provider="ovh-eu",
                    priority=2,
                    evidence_type="loopback",
                ),
            ],
        )
        readiness = audit_profile_readiness(profile)
        launcher = SupervisedRuntimeLauncher(profile)
        try:
            start_info = await launcher.start(overall_deadline_sec=3.0)
            await asyncio.sleep(0.05)
            assert launcher.daemon is not None and launcher.supervisor is not None
            initial_active = launcher.supervisor.active_endpoint_id

            p1 = os.urandom(payload_bytes)
            r1 = await _socks5_echo_roundtrip(launcher.daemon.bound_port, echo_port, p1)
            socks5_ok = hashlib.sha256(r1).hexdigest() == hashlib.sha256(p1).hexdigest()

            # Crash whichever upstream SOCKS5 core won initially
            victim_srv = up1 if initial_active == "ep-xray-primary" else up2
            victim_srv.close()
            try:
                await asyncio.wait_for(victim_srv.wait_closed(), timeout=0.5)
            except Exception:
                pass

            p2 = os.urandom(payload_bytes)
            r2 = await _http_connect_echo_roundtrip(launcher.daemon.bound_port, echo_port, p2)
            http_connect_ok = hashlib.sha256(r2).hexdigest() == hashlib.sha256(p2).hexdigest()
            final_active = launcher.supervisor.active_endpoint_id

            summary = launcher.export_field_eval_summary()
            interop = RealBinaryInteropHarness().run()

            passed = bool(
                socks5_ok
                and http_connect_ok
                and initial_active != final_active
                and summary["storage_backend"] == "sqlite_wal"
                and summary["total_verified_outcomes"] >= 2
                and len(summary["sha256"]) == 64
            )
            return {
                "ok": True,
                "passed": passed,
                "evidence_type": "loopback",
                "listening": start_info["listening"],
                "initial_active_endpoint": initial_active,
                "final_active_endpoint": final_active,
                "failover_retries": launcher.daemon.total_failover_retries,
                "socks5_sha256_ok": socks5_ok,
                "http_connect_sha256_ok": http_connect_ok,
                "readiness_audit": readiness,
                "field_eval_summary": summary,
                "interop_verdicts": {k: v["verdict"] for k, v in interop["results"].items()},
                "os_plan": build_supervised_launcher_os_plan(target_os=target_os),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
        finally:
            await launcher.stop()
            for srv in (up1, up2, echo_srv):
                srv.close()
                try:
                    await asyncio.wait_for(srv.wait_closed(), timeout=0.4)
                except Exception:
                    pass


async def run_supervised_bandit_background_selftest(
    payload_bytes: int = 4096,
    target_os: str = "linux",
    bandit_algorithm: str = "discounted_ucb",
    bandit_interval_sec: float = 0.05,
) -> Dict[str, Any]:
    """
    Live loopback verification of `SupervisedRuntimeLauncher` running with
    `enable_bandit=True`: confirms that the periodic background bandit loop
    ticks automatically, detects a censorship drift shock on `ep-xray-primary`,
    and promotes `ep-singbox-backup` to priority #1 without manual intervention.
    """
    t0 = time.monotonic()

    async def _echo(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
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
                await asyncio.wait_for(w.wait_closed(), timeout=0.4)
            except Exception:
                pass

    echo_srv = await asyncio.start_server(_echo, "127.0.0.1", 0)
    echo_port = int(echo_srv.sockets[0].getsockname()[1])
    up1 = await asyncio.start_server(_mini_socks5_relay, "127.0.0.1", 0)
    up1_port = int(up1.sockets[0].getsockname()[1])
    up2 = await asyncio.start_server(_mini_socks5_relay, "127.0.0.1", 0)
    up2_port = int(up2.sockets[0].getsockname()[1])

    from kdn.router.supervised_proxy_daemon import _socks5_echo_roundtrip

    with tempfile.TemporaryDirectory(prefix="kdn_bg_bandit_") as td:
        db_file = Path(td) / "bg_bandit.db"
        profile = SupervisedRuntimeProfile(
            profile_name="kdn-bg-bandit-selftest",
            listen_host="127.0.0.1",
            listen_port=0,
            db_path=str(db_file),
            asn="AS197207",
            isp_label="loopback-bg-bandit",
            regime="SNI_DPI_FILTERED",
            target_os=target_os,
            enable_bandit=True,
            bandit_algorithm=bandit_algorithm,
            bandit_interval_sec=bandit_interval_sec,
            endpoints=[
                SupervisedEndpointConfig(
                    endpoint_id="ep-xray-primary",
                    core_type="xray",
                    socks_host="127.0.0.1",
                    socks_port=up1_port,
                    provider="hetzner-eu",
                    priority=1,
                    evidence_type="loopback",
                ),
                SupervisedEndpointConfig(
                    endpoint_id="ep-singbox-backup",
                    core_type="sing-box",
                    socks_host="127.0.0.1",
                    socks_port=up2_port,
                    provider="ovh-eu",
                    priority=2,
                    evidence_type="loopback",
                ),
            ],
        )
        launcher = SupervisedRuntimeLauncher(profile)
        try:
            await launcher.start(overall_deadline_sec=3.0)
            assert launcher.daemon is not None and launcher.supervisor is not None

            # Real SOCKS5 traffic first
            p1 = os.urandom(payload_bytes)
            r1 = await _socks5_echo_roundtrip(launcher.daemon.bound_port, echo_port, p1)
            socks5_ok = hashlib.sha256(r1).hexdigest() == hashlib.sha256(p1).hexdigest()

            # Seed Phase 1 healthy outcomes on ep-xray-primary, then Phase 2 drift shock
            for _ in range(8):
                launcher.owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-xray-primary",
                        protocol="xray",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=True,
                        goodput_mbps=20.0,
                        ttfb_ms=90.0,
                        stalled=False,
                    )
                )
            for _ in range(6):
                launcher.owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-xray-primary",
                        protocol="xray",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=False,
                        goodput_mbps=0.0,
                        ttfb_ms=1300.0,
                        stalled=True,
                    )
                )
            for _ in range(8):
                launcher.owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-singbox-backup",
                        protocol="sing-box",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=True,
                        goodput_mbps=19.0,
                        ttfb_ms=105.0,
                        stalled=False,
                    )
                )

            # Wait for background bandit loop to tick & reorder automatically
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                st = launcher.bandit_status()
                if st["ticks"] >= 1 and st["total_reorders"] >= 1:
                    break
                await asyncio.sleep(0.03)

            bstat = launcher.bandit_status()
            ordered = [
                eid for eid, _ in sorted(launcher.supervisor._specs.items(), key=lambda kv: kv[1].priority)
            ]
            passed = bool(
                socks5_ok
                and bstat["enabled"] is True
                and bstat["ticks"] >= 1
                and bstat["total_drift_shocks"] >= 1
                and bstat["total_reorders"] >= 1
                and ordered[0] == "ep-singbox-backup"
            )
            return {
                "ok": True,
                "passed": passed,
                "evidence_type": "loopback",
                "socks5_sha256_ok": socks5_ok,
                "final_priority_order": ordered,
                "bandit_status": bstat,
                "os_plan": build_supervised_launcher_os_plan(target_os=target_os),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
        finally:
            await launcher.stop()
            for srv in (up1, up2, echo_srv):
                srv.close()
                try:
                    await asyncio.wait_for(srv.wait_closed(), timeout=0.4)
                except Exception:
                    pass


__all__ = [
    "SupervisedEndpointConfig",
    "SupervisedRuntimeProfile",
    "SupervisedRuntimeLauncher",
    "audit_profile_readiness",
    "build_supervised_launcher_os_plan",
    "run_supervised_launch_selftest",
    "run_supervised_bandit_background_selftest",
]
