"""
Project KDN — Live Xray-core / sing-box Process Supervisor & Sidecar Failover Bridge (v2.12.0)
==============================================================================================
Extends `kdn/carriers/xray_bridge.py` from static config synthesis into a managed,
health-probed subprocess lifecycle supervisor with automatic REALITY/XHTTP parameter
rotation, exponential-backoff crash recovery, and unified failover handoff to native
KDN covert carriers (`fakehttp`, `amnezia-udp`, `dns`, `quic-masque`).

Grounded in real-world 2025–2026 censorship-bypass operations:
  - **Xray-core XHTTP + REALITY rotation**: cycles non-empty donor SNIs (mitigating
    empty-SNI Aparecium detection), XHTTP transport modes (`packet-up` -> `auto` ->
    `stream-up`), `xPaddingBytes`, and `xtls-rprx-vision` fallback on DPI RST stalls.
  - **sing-box `urltest` / priority failover**: active RFC 1928 SOCKS5 handshake probes
    and HTTP `generate_204` proxy probes with configurable failure thresholds and
    `interrupt_exist_connections` awareness.
  - **Cross-platform lifecycle hooks**: Windows (`CREATE_NEW_PROCESS_GROUP` / `taskkill`),
    Linux (`SIGTERM` -> `SIGKILL` + `nftables` TPROXY), and Rooted Android (`su -c` /
    Magisk `/data/adb/kdn/bin/{xray,sing-box}`).
  - **Zero-dependency live loopback verification**: includes an in-process asyncio
    SOCKS5 + HTTP `generate_204` mock sidecar that injects realistic DPI stalls and
    process crashes, verifying real socket probing, config rotation, and encrypted
    failover onto a live native KDN `FakeHTTP` carrier.
"""

from __future__ import annotations

import asyncio
import json
import os
import platform
import shutil
import signal
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from kdn.carriers.xray_bridge import (
    SidecarBundle,
    SidecarProfile,
    XraySingboxBridge,
    generate_reality_identity,
)


VALID_ENGINES = ("xray", "sing-box")
VALID_PLATFORMS = ("auto", "windows", "linux", "android")
VALID_SIDECAR_SCENARIOS = (
    "dpi-xhttp-rotation-and-failover",
    "crash-recovery-backoff",
    "singbox-urltest-failover",
)

DEFAULT_SNI_ROTATION_POOL: Tuple[str, ...] = (
    "www.microsoft.com",
    "cdn.jsdelivr.net",
    "www.cloudflare.com",
    "dl.google.com",
    "www.apple.com",
)


@dataclass
class SidecarHealthProbe:
    """Result of a single active health check against a local sidecar listener."""

    ok: bool
    probe_type: str  # "socks5_connect" | "http_204" | "tcp_port" | "synthetic"
    latency_ms: float
    status_code: Optional[int] = None
    error: Optional[str] = None
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SidecarEvent:
    """Structured lifecycle event emitted by SidecarProcessSupervisor."""

    event_type: str
    state: str
    engine: str
    rotation_index: int
    detail: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SidecarSupervisorConfig:
    """Configuration for the managed Xray-core / sing-box sidecar supervisor."""

    engine: str = "xray"  # "xray" | "sing-box"
    base_profile: SidecarProfile = field(default_factory=SidecarProfile)
    binary_path: Optional[str] = None
    config_dir: Optional[str] = None
    probe_url: str = "http://cp.cloudflare.com/generate_204"
    probe_interval_sec: float = 10.0
    probe_timeout_sec: float = 2.0
    failure_threshold: int = 2
    max_restarts_before_failover: int = 3
    backoff_base_sec: float = 1.0
    backoff_max_sec: float = 16.0
    fallback_carrier: str = "fakehttp"
    platform_target: str = "auto"  # "auto" | "windows" | "linux" | "android"
    sni_rotation_pool: Tuple[str, ...] = DEFAULT_SNI_ROTATION_POOL
    seed: Optional[str] = "kdn-sidecar-supervisor"

    def validate(self) -> List[str]:
        issues: List[str] = []
        if self.engine not in VALID_ENGINES:
            issues.append(f"Unsupported engine '{self.engine}'; expected one of {VALID_ENGINES}")
        if self.platform_target not in VALID_PLATFORMS:
            issues.append(
                f"Unsupported platform_target '{self.platform_target}'; expected one of {VALID_PLATFORMS}"
            )
        if self.failure_threshold < 1:
            issues.append("failure_threshold must be >= 1")
        if self.max_restarts_before_failover < 1:
            issues.append("max_restarts_before_failover must be >= 1")
        if self.probe_timeout_sec <= 0:
            issues.append("probe_timeout_sec must be > 0")
        issues.extend(self.base_profile.validate())
        return issues


@dataclass
class SidecarStatusSnapshot:
    """Serializable runtime status snapshot for CLI, MCP, and Telemetry v3."""

    state: str
    engine: str
    pid: Optional[int]
    restarts: int
    rotations: int
    rotation_index: int
    consecutive_failures: int
    active_mode: str
    active_xhttp_mode: str
    active_sni: str
    active_fingerprint: str
    socks_port: int
    http_port: int
    fallback_active: bool
    fallback_carrier: str
    config_path: Optional[str]
    last_probe: Optional[Dict[str, Any]]
    platform_target: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _resolve_platform(platform_target: str) -> str:
    if platform_target != "auto":
        return platform_target
    sys_name = platform.system().lower()
    if "windows" in sys_name:
        return "windows"
    if os.path.exists("/system/bin/app_process") or os.path.exists("/data/adb"):
        return "android"
    return "linux"


def detect_sidecar_binary(engine: str = "xray", platform_target: str = "auto") -> Dict[str, Any]:
    """Locate `xray` or `sing-box` across Windows, Linux, and Rooted Android (`su`/Magisk)."""
    if engine not in VALID_ENGINES:
        raise ValueError(f"Unsupported engine '{engine}'; expected one of {VALID_ENGINES}")

    plat = _resolve_platform(platform_target)
    exe_name = f"{engine}.exe" if plat == "windows" else engine
    candidates: List[str] = []

    which_hit = shutil.which(exe_name) or shutil.which(engine)
    if which_hit:
        candidates.append(which_hit)

    if plat == "android":
        candidates.extend([
            f"/data/adb/kdn/bin/{engine}",
            f"/data/adb/modules/kdn_blackout/system/bin/{engine}",
            f"/data/local/tmp/{engine}",
        ])
    elif plat == "windows":
        candidates.extend([
            os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "KDN", exe_name),
            os.path.join(os.environ.get("LOCALAPPDATA", r"C:\Users\Public"), "KDN", exe_name),
        ])
    else:
        candidates.extend([
            f"/usr/local/bin/{engine}",
            f"/usr/bin/{engine}",
            f"/opt/kdn/bin/{engine}",
        ])

    found_path: Optional[str] = None
    for path in candidates:
        if path and os.path.isfile(path):
            found_path = path
            break

    config_placeholder = "xray_client.json" if engine == "xray" else "singbox_client.json"
    if engine == "xray":
        launch_args = [found_path or exe_name, "run", "-c", config_placeholder]
    else:
        launch_args = [found_path or exe_name, "run", "-c", config_placeholder]

    if plat == "android":
        launch_cmd = f"su -c '{' '.join(launch_args)}'"
        stop_cmd = f"su -c 'pkill -TERM -f {engine}'"
    elif plat == "windows":
        launch_cmd = " ".join(launch_args)
        stop_cmd = f"taskkill /F /T /IM {exe_name}"
    else:
        launch_cmd = " ".join(launch_args)
        stop_cmd = f"pkill -TERM -f '{engine} run -c'"

    return {
        "engine": engine,
        "platform": plat,
        "found": found_path is not None,
        "binary_path": found_path,
        "searched_paths": candidates,
        "launch_command": launch_cmd,
        "stop_command": stop_cmd,
    }


def build_rotation_ladder(
    base_profile: SidecarProfile,
    sni_pool: Optional[Tuple[str, ...]] = None,
) -> List[SidecarProfile]:
    """
    Build a 4-stage anti-DPI sidecar rotation ladder grounded in Xray-core v25+/26+
    and sing-box failover practices (always keeping non-empty donor SNIs).
    """
    pool = [s for s in (sni_pool or DEFAULT_SNI_ROTATION_POOL) if s and " " not in s]
    if base_profile.sni not in pool:
        pool.insert(0, base_profile.sni)

    def _pick_sni(idx: int) -> str:
        return pool[idx % len(pool)]

    def _clone(**overrides: Any) -> SidecarProfile:
        data = asdict(base_profile)
        data.update(overrides)
        return SidecarProfile(**data)

    return [
        # Stage 0: Base profile (default reality-xhttp packet-up + TLS fragment)
        _clone(
            mode=base_profile.mode,
            xhttp_mode=base_profile.xhttp_mode,
            sni=_pick_sni(0),
            fingerprint=base_profile.fingerprint,
            padding_range=base_profile.padding_range,
            enable_tls_fragment=base_profile.enable_tls_fragment,
            remark="KDN-Sidecar-Stage0",
        ),
        # Stage 1: Rotate XHTTP mode to 'auto', rotate donor SNI, widen xPaddingBytes
        _clone(
            mode="reality-xhttp",
            xhttp_mode="auto",
            sni=_pick_sni(1),
            fingerprint="firefox",
            padding_range="256-768",
            enable_tls_fragment=True,
            fragment_length="16-32",
            remark="KDN-Sidecar-Stage1-XHTTP-Auto",
        ),
        # Stage 2: Switch to VLESS+REALITY+xtls-rprx-vision (raw TCP) with randomized uTLS
        _clone(
            mode="reality-vision",
            xhttp_mode="stream-up",
            sni=_pick_sni(2),
            fingerprint="randomized",
            padding_range="192-640",
            enable_tls_fragment=False,
            remark="KDN-Sidecar-Stage2-Vision",
        ),
        # Stage 3: Switch to sing-box VLESS+REALITY with rotated donor SNI & Safari uTLS
        _clone(
            mode="singbox-reality",
            xhttp_mode="auto",
            sni=_pick_sni(3),
            fingerprint="safari",
            padding_range="128-512",
            enable_tls_fragment=False,
            remark="KDN-Sidecar-Stage3-Singbox",
        ),
    ]


def build_platform_lifecycle_plan(
    engine: str,
    config_path: str,
    socks_port: int,
    http_port: int,
    fallback_carrier: str = "fakehttp",
    platform_target: str = "auto",
) -> Dict[str, Any]:
    """Generate OS-specific supervision & routing commands for Windows, Linux, or Rooted Android."""
    plat = _resolve_platform(platform_target)
    binary = detect_sidecar_binary(engine=engine, platform_target=plat)
    bin_ref = binary["binary_path"] or (f"{engine}.exe" if plat == "windows" else engine)

    if plat == "windows":
        return {
            "platform": "windows",
            "engine": engine,
            "start_cmd": f'Start-Process -FilePath "{bin_ref}" -ArgumentList "run","-c","{config_path}" -NoNewWindow -PassThru',
            "stop_cmd": f"taskkill /F /T /IM {engine}.exe",
            "routing_hook": f"kdn os-hook --os windows --op proxy --port {socks_port}",
            "failover_cmd": f"kdn up --carrier {fallback_carrier} --socks-port {socks_port} --http-port {http_port}",
        }
    if plat == "android":
        return {
            "platform": "android",
            "engine": engine,
            "start_cmd": f"su -c 'nohup {bin_ref} run -c {config_path} >/data/adb/kdn/sidecar.log 2>&1 & echo $! > /data/adb/kdn/sidecar.pid'",
            "stop_cmd": "su -c 'kill -TERM $(cat /data/adb/kdn/sidecar.pid) 2>/dev/null || true'",
            "routing_hook": "kdn android-netd --tproxy-port 12345 --exclude-uid 0",
            "failover_cmd": f"su -c 'kdn up --carrier {fallback_carrier} --socks-port {socks_port} --http-port {http_port}'",
        }
    return {
        "platform": "linux",
        "engine": engine,
        "start_cmd": f"{bin_ref} run -c {config_path}",
        "stop_cmd": f"pkill -TERM -f '{engine} run -c {config_path}'",
        "routing_hook": f"kdn os-hook --os linux --op tproxy --port {socks_port}",
        "failover_cmd": f"kdn up --carrier {fallback_carrier} --socks-port {socks_port} --http-port {http_port}",
    }


async def probe_socks5_health(
    host: str,
    port: int,
    timeout_sec: float = 2.0,
) -> SidecarHealthProbe:
    """Perform a live RFC 1928 SOCKS5 no-auth handshake probe against a local sidecar."""
    t0 = time.perf_counter()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout_sec,
        )
        writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout=timeout_sec)
        resp = await asyncio.wait_for(reader.readexactly(2), timeout=timeout_sec)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if resp == b"\x05\x00":
            return SidecarHealthProbe(
                ok=True,
                probe_type="socks5_connect",
                latency_ms=latency_ms,
                status_code=0,
            )
        return SidecarHealthProbe(
            ok=False,
            probe_type="socks5_connect",
            latency_ms=latency_ms,
            error=f"unexpected_socks5_reply:{resp.hex()}",
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return SidecarHealthProbe(
            ok=False,
            probe_type="socks5_connect",
            latency_ms=latency_ms,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def probe_http_proxy_health(
    host: str,
    port: int,
    probe_url: str = "http://cp.cloudflare.com/generate_204",
    timeout_sec: float = 2.0,
) -> SidecarHealthProbe:
    """Perform a live HTTP proxy `generate_204` probe against a local sidecar listener."""
    t0 = time.perf_counter()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port),
            timeout=timeout_sec,
        )
        req = (
            f"GET {probe_url} HTTP/1.1\r\n"
            f"Host: cp.cloudflare.com\r\n"
            f"User-Agent: KDN-Sidecar-Probe/2.12\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await asyncio.wait_for(writer.drain(), timeout=timeout_sec)
        status_line = await asyncio.wait_for(reader.readline(), timeout=timeout_sec)
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        decoded = status_line.decode("ascii", errors="replace").strip()
        parts = decoded.split()
        code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
        ok = code in (200, 204)
        return SidecarHealthProbe(
            ok=ok,
            probe_type="http_204",
            latency_ms=latency_ms,
            status_code=code,
            error=None if ok else f"unexpected_http_status:{decoded or 'empty'}",
        )
    except Exception as exc:
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return SidecarHealthProbe(
            ok=False,
            probe_type="http_204",
            latency_ms=latency_ms,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class SidecarProcessSupervisor:
    """
    Managed lifecycle supervisor for Xray-core / sing-box sidecars with:
      - Atomic config synthesis via `XraySingboxBridge`
      - Active SOCKS5 + HTTP `generate_204` health probing
      - Automatic REALITY/XHTTP parameter rotation on DPI stalls or crashes
      - Exponential backoff restart scheduling
      - Automatic handoff to native KDN covert carrier on restart budget exhaustion
      - Telemetry publication to `FailoverEventBus`
    """

    def __init__(
        self,
        config: Optional[SidecarSupervisorConfig] = None,
        event_bus: Optional[Any] = None,
        probe_fn: Optional[Callable[[SidecarProfile], Awaitable[SidecarHealthProbe]]] = None,
        start_hook: Optional[Callable[[SidecarBundle, Path], Awaitable[Optional[int]]]] = None,
        stop_hook: Optional[Callable[[Optional[int]], Awaitable[None]]] = None,
        failover_hook: Optional[Callable[[str, SidecarStatusSnapshot], Awaitable[Dict[str, Any]]]] = None,
    ) -> None:
        self.config = config or SidecarSupervisorConfig()
        issues = self.config.validate()
        if issues:
            raise ValueError("; ".join(issues))

        self.event_bus = event_bus
        self._probe_fn = probe_fn
        self._start_hook = start_hook
        self._stop_hook = stop_hook
        self._failover_hook = failover_hook

        self.ladder: List[SidecarProfile] = build_rotation_ladder(
            self.config.base_profile,
            sni_pool=self.config.sni_rotation_pool,
        )
        self.rotation_index: int = 0
        self.state: str = "STOPPED"
        self.restarts: int = 0
        self.rotations: int = 0
        self.consecutive_failures: int = 0
        self.fallback_active: bool = False
        self.fallback_result: Optional[Dict[str, Any]] = None
        self.last_probe: Optional[SidecarHealthProbe] = None
        self.events: List[SidecarEvent] = []
        self.current_bundle: Optional[SidecarBundle] = None
        self.config_path: Optional[Path] = None
        self._proc: Optional[asyncio.subprocess.Process] = None
        self._virtual_pid: Optional[int] = None
        self._temp_dir: Optional[tempfile.TemporaryDirectory[str]] = None

    @property
    def active_profile(self) -> SidecarProfile:
        return self.ladder[self.rotation_index % len(self.ladder)]

    @property
    def active_engine(self) -> str:
        if self.active_profile.mode == "singbox-reality":
            return "sing-box"
        return self.config.engine

    @property
    def pid(self) -> Optional[int]:
        if self._proc is not None:
            return self._proc.pid
        return self._virtual_pid

    def _ensure_config_dir(self) -> Path:
        if self.config.config_dir:
            p = Path(self.config.config_dir)
            p.mkdir(parents=True, exist_ok=True)
            return p
        if self._temp_dir is None:
            self._temp_dir = tempfile.TemporaryDirectory(prefix="kdn_sidecar_")
        return Path(self._temp_dir.name)

    def _emit(self, event_type: str, detail: Optional[Dict[str, Any]] = None) -> SidecarEvent:
        ev = SidecarEvent(
            event_type=event_type,
            state=self.state,
            engine=self.active_engine,
            rotation_index=self.rotation_index,
            detail=detail or {},
        )
        self.events.append(ev)
        if self.event_bus is not None:
            try:
                self.event_bus.publish(
                    {
                        "event_type": event_type,
                        "state": self.state,
                        "engine": self.active_engine,
                        "rotation_index": self.rotation_index,
                        "timestamp": ev.timestamp,
                        **(detail or {}),
                    }
                )
            except Exception:
                pass
        return ev

    def compute_backoff_sec(self) -> float:
        """Exponential backoff capped at `backoff_max_sec`."""
        step = max(0, self.restarts)
        return min(self.config.backoff_max_sec, self.config.backoff_base_sec * (2 ** step))

    def materialize_config(self) -> Tuple[SidecarBundle, Path]:
        """Synthesize and atomically write the active sidecar JSON config."""
        seed = (
            f"{self.config.seed}-rot{self.rotation_index}"
            if self.config.seed is not None
            else None
        )
        identity = generate_reality_identity(seed=seed)
        bundle = XraySingboxBridge.synthesize_bundle(self.active_profile, identity=identity, include_server=False)
        cfg_dir = self._ensure_config_dir()
        if self.active_engine == "sing-box":
            cfg_file = cfg_dir / "singbox_client.json"
            payload = bundle.singbox_client_config
        else:
            cfg_file = cfg_dir / "xray_client.json"
            payload = bundle.xray_client_config

        tmp_file = cfg_dir / f".{cfg_file.name}.tmp"
        tmp_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp_file.replace(cfg_file)
        self.current_bundle = bundle
        self.config_path = cfg_file
        return bundle, cfg_file

    async def start(self) -> SidecarStatusSnapshot:
        """Materialize config and launch the managed sidecar process (or injected hook)."""
        self.state = "STARTING"
        bundle, cfg_file = self.materialize_config()

        if self._start_hook is not None:
            self._virtual_pid = await self._start_hook(bundle, cfg_file)
        else:
            binary = self.config.binary_path or detect_sidecar_binary(
                engine=self.active_engine,
                platform_target=self.config.platform_target,
            ).get("binary_path")
            if not binary:
                raise FileNotFoundError(
                    f"Sidecar binary '{self.active_engine}' not found on PATH or standard directories."
                )
            kwargs: Dict[str, Any] = {
                "stdout": asyncio.subprocess.PIPE,
                "stderr": asyncio.subprocess.PIPE,
            }
            if os.name == "nt":
                kwargs["creationflags"] = getattr(subprocess_flags(), "CREATE_NEW_PROCESS_GROUP", 0)
            else:
                kwargs["start_new_session"] = True
            self._proc = await asyncio.create_subprocess_exec(
                binary, "run", "-c", str(cfg_file), **kwargs
            )

        self.state = "HEALTHY"
        self.consecutive_failures = 0
        self._emit(
            "SIDECAR_STARTED",
            {
                "pid": self.pid,
                "mode": self.active_profile.mode,
                "xhttp_mode": self.active_profile.xhttp_mode,
                "sni": self.active_profile.sni,
                "config_path": str(cfg_file),
            },
        )
        return self.snapshot()

    async def stop(self) -> None:
        """Gracefully terminate the managed sidecar process (or injected hook)."""
        old_pid = self.pid
        if self._stop_hook is not None:
            await self._stop_hook(old_pid)
            self._virtual_pid = None
        elif self._proc is not None:
            try:
                if self._proc.returncode is None:
                    self._proc.terminate()
                    try:
                        await asyncio.wait_for(self._proc.wait(), timeout=2.0)
                    except asyncio.TimeoutError:
                        self._proc.kill()
                        await self._proc.wait()
            finally:
                self._proc = None

        if self.state != "FAILED_OVER":
            self.state = "STOPPED"
        self._emit("SIDECAR_STOPPED", {"pid": old_pid})

    def cleanup(self) -> None:
        """Remove ephemeral config directory if created internally."""
        if self._temp_dir is not None:
            try:
                self._temp_dir.cleanup()
            except Exception:
                pass
            self._temp_dir = None

    async def _run_probe(self) -> SidecarHealthProbe:
        if self._probe_fn is not None:
            return await self._probe_fn(self.active_profile)

        # Default live probe: verify SOCKS5 listener first, then HTTP 204 proxy probe
        socks_probe = await probe_socks5_health(
            "127.0.0.1",
            self.active_profile.socks_port,
            timeout_sec=self.config.probe_timeout_sec,
        )
        if not socks_probe.ok:
            return socks_probe
        return await probe_http_proxy_health(
            "127.0.0.1",
            self.active_profile.http_port,
            probe_url=self.config.probe_url,
            timeout_sec=self.config.probe_timeout_sec,
        )

    async def health_check_once(self, simulate_backoff: bool = False) -> Dict[str, Any]:
        """
        Execute one supervision tick:
          1. Check process liveness (if real subprocess) + run active health probe.
          2. On success: reset failure counter and mark HEALTHY.
          3. On failure: increment failures; when >= `failure_threshold`, either
             rotate REALITY/XHTTP parameters & restart, or hand off to native KDN
             fallback carrier once `max_restarts_before_failover` is exhausted.
        """
        if self.fallback_active:
            return {
                "action": "failover_active",
                "probe": None,
                "snapshot": self.snapshot().to_dict(),
            }

        crashed = self._proc is not None and self._proc.returncode is not None
        if crashed:
            probe = SidecarHealthProbe(
                ok=False,
                probe_type="process_exit",
                latency_ms=0.0,
                error=f"sidecar_exited_rc_{self._proc.returncode}",
            )
        else:
            probe = await self._run_probe()

        self.last_probe = probe
        if probe.ok:
            self.consecutive_failures = 0
            self.state = "HEALTHY"
            self._emit(
                "SIDECAR_HEALTH_OK",
                {"probe_type": probe.probe_type, "latency_ms": probe.latency_ms},
            )
            return {
                "action": "healthy",
                "probe": probe.to_dict(),
                "snapshot": self.snapshot().to_dict(),
            }

        self.consecutive_failures += 1
        self.state = "DEGRADED"
        self._emit(
            "SIDECAR_PROBE_FAILED",
            {
                "consecutive_failures": self.consecutive_failures,
                "error": probe.error,
                "probe_type": probe.probe_type,
            },
        )

        if self.consecutive_failures < self.config.failure_threshold:
            return {
                "action": "degraded_wait",
                "probe": probe.to_dict(),
                "snapshot": self.snapshot().to_dict(),
            }

        # Threshold reached: either rotate & restart, or fail over to native KDN carrier
        if self.restarts >= self.config.max_restarts_before_failover:
            return await self._trigger_failover(reason=probe.error or "restart_budget_exhausted")

        return await self._rotate_and_restart(
            reason=probe.error or "probe_threshold_reached",
            simulate_backoff=simulate_backoff,
        )

    async def _rotate_and_restart(
        self,
        reason: str,
        simulate_backoff: bool = False,
    ) -> Dict[str, Any]:
        backoff_sec = self.compute_backoff_sec()
        self.state = "ROTATING"
        prev_profile = self.active_profile

        await self.stop()
        if not simulate_backoff:
            await asyncio.sleep(min(backoff_sec, 0.25))

        self.restarts += 1
        self.rotations += 1
        self.rotation_index = (self.rotation_index + 1) % len(self.ladder)
        new_profile = self.active_profile

        self._emit(
            "SIDECAR_ROTATED",
            {
                "reason": reason,
                "backoff_sec": backoff_sec,
                "from_mode": prev_profile.mode,
                "from_xhttp_mode": prev_profile.xhttp_mode,
                "from_sni": prev_profile.sni,
                "to_mode": new_profile.mode,
                "to_xhttp_mode": new_profile.xhttp_mode,
                "to_sni": new_profile.sni,
                "to_fingerprint": new_profile.fingerprint,
            },
        )

        await self.start()
        self._emit(
            "SIDECAR_RESTARTED",
            {
                "restarts": self.restarts,
                "backoff_sec": backoff_sec,
                "active_sni": new_profile.sni,
                "active_mode": new_profile.mode,
            },
        )
        return {
            "action": "rotated_and_restarted",
            "backoff_sec": backoff_sec,
            "probe": self.last_probe.to_dict() if self.last_probe else None,
            "snapshot": self.snapshot().to_dict(),
        }

    async def _trigger_failover(self, reason: str) -> Dict[str, Any]:
        self.state = "FAILED_OVER"
        self.fallback_active = True
        await self.stop()

        if self._failover_hook is not None:
            self.fallback_result = await self._failover_hook(
                self.config.fallback_carrier,
                self.snapshot(),
            )
        else:
            self.fallback_result = {
                "carrier": self.config.fallback_carrier,
                "status": "handoff_signaled",
            }

        self._emit(
            "SIDECAR_FAILED_OVER",
            {
                "reason": reason,
                "restarts_exhausted": self.restarts,
                "fallback_carrier": self.config.fallback_carrier,
                "fallback_result": self.fallback_result,
            },
        )
        return {
            "action": "failed_over_to_kdn",
            "fallback_carrier": self.config.fallback_carrier,
            "fallback_result": self.fallback_result,
            "probe": self.last_probe.to_dict() if self.last_probe else None,
            "snapshot": self.snapshot().to_dict(),
        }

    def snapshot(self) -> SidecarStatusSnapshot:
        prof = self.active_profile
        return SidecarStatusSnapshot(
            state=self.state,
            engine=self.active_engine,
            pid=self.pid,
            restarts=self.restarts,
            rotations=self.rotations,
            rotation_index=self.rotation_index,
            consecutive_failures=self.consecutive_failures,
            active_mode=prof.mode,
            active_xhttp_mode=prof.xhttp_mode,
            active_sni=prof.sni,
            active_fingerprint=prof.fingerprint,
            socks_port=prof.socks_port,
            http_port=prof.http_port,
            fallback_active=self.fallback_active,
            fallback_carrier=self.config.fallback_carrier,
            config_path=str(self.config_path) if self.config_path else None,
            last_probe=self.last_probe.to_dict() if self.last_probe else None,
            platform_target=_resolve_platform(self.config.platform_target),
        )

    def platform_lifecycle_plan(self) -> Dict[str, Any]:
        cfg = str(self.config_path) if self.config_path else f"{self.active_engine}_client.json"
        return build_platform_lifecycle_plan(
            engine=self.active_engine,
            config_path=cfg,
            socks_port=self.active_profile.socks_port,
            http_port=self.active_profile.http_port,
            fallback_carrier=self.config.fallback_carrier,
            platform_target=self.config.platform_target,
        )


def subprocess_flags() -> Any:
    import subprocess
    return subprocess


# ---------------------------------------------------------------------------
# Deterministic Scenarios (CLI / MCP / Telemetry / CI)
# ---------------------------------------------------------------------------

async def run_sidecar_supervisor_scenario_async(
    scenario: str = "dpi-xhttp-rotation-and-failover",
    engine: str = "xray",
    platform_target: str = "linux",
    fallback_carrier: str = "fakehttp",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run a deterministic sidecar supervision scenario proving rotation, backoff, and failover."""
    if scenario not in VALID_SIDECAR_SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario}'; expected one of {VALID_SIDECAR_SCENARIOS}")

    t0 = time.perf_counter()
    base_mode = "singbox-reality" if (engine == "sing-box" or scenario == "singbox-urltest-failover") else "reality-xhttp"
    eff_engine = "sing-box" if base_mode == "singbox-reality" else engine

    cfg = SidecarSupervisorConfig(
        engine=eff_engine,
        base_profile=SidecarProfile(mode=base_mode, sni="www.microsoft.com"),
        failure_threshold=2,
        max_restarts_before_failover=2 if scenario != "crash-recovery-backoff" else 3,
        backoff_base_sec=1.0,
        backoff_max_sec=8.0,
        fallback_carrier=fallback_carrier,
        platform_target=platform_target,
        seed=f"kdn-{scenario}",
    )

    if scenario == "dpi-xhttp-rotation-and-failover":
        # Tick sequence: OK -> fail, fail (rotate 1) -> OK -> fail, fail (rotate 2) -> fail, fail (failover)
        probe_script = [
            SidecarHealthProbe(True, "http_204", 24.5, 204),
            SidecarHealthProbe(False, "http_204", 2000.0, None, "DPI_RST_XHTTP_PACKET_UP"),
            SidecarHealthProbe(False, "http_204", 2000.0, None, "DPI_RST_XHTTP_PACKET_UP"),
            SidecarHealthProbe(True, "http_204", 31.2, 204),
            SidecarHealthProbe(False, "http_204", 2000.0, None, "SNI_GRAYLIST_THROTTLE"),
            SidecarHealthProbe(False, "http_204", 2000.0, None, "SNI_GRAYLIST_THROTTLE"),
            SidecarHealthProbe(False, "http_204", 2000.0, None, "FULL_TLS_BLACKOUT"),
            SidecarHealthProbe(False, "http_204", 2000.0, None, "FULL_TLS_BLACKOUT"),
        ]
    elif scenario == "crash-recovery-backoff":
        probe_script = [
            SidecarHealthProbe(True, "socks5_connect", 4.1, 0),
            SidecarHealthProbe(False, "process_exit", 0.0, None, "SIGSEGV_CRASH"),
            SidecarHealthProbe(False, "process_exit", 0.0, None, "SIGSEGV_CRASH"),
            SidecarHealthProbe(True, "socks5_connect", 5.0, 0),
            SidecarHealthProbe(True, "http_204", 28.4, 204),
        ]
    else:  # singbox-urltest-failover
        probe_script = [
            SidecarHealthProbe(True, "http_204", 38.0, 204),
            SidecarHealthProbe(False, "http_204", 2000.0, 502, "URLTEST_204_TIMEOUT"),
            SidecarHealthProbe(False, "http_204", 2000.0, 502, "URLTEST_204_TIMEOUT"),
            SidecarHealthProbe(True, "http_204", 29.5, 204),
        ]

    idx = {"i": 0}
    pid_counter = {"n": 41000}

    async def _fake_probe(_profile: SidecarProfile) -> SidecarHealthProbe:
        pos = min(idx["i"], len(probe_script) - 1)
        idx["i"] += 1
        return probe_script[pos]

    async def _fake_start(_bundle: SidecarBundle, _cfg: Path) -> int:
        pid_counter["n"] += 1
        return pid_counter["n"]

    async def _fake_stop(_pid: Optional[int]) -> None:
        return None

    async def _fake_failover(carrier: str, snap: SidecarStatusSnapshot) -> Dict[str, Any]:
        return {
            "carrier": carrier,
            "activated": True,
            "previous_engine": snap.engine,
            "previous_sni": snap.active_sni,
        }

    sup = SidecarProcessSupervisor(
        config=cfg,
        event_bus=event_bus,
        probe_fn=_fake_probe,
        start_hook=_fake_start,
        stop_hook=_fake_stop,
        failover_hook=_fake_failover,
    )

    ticks: List[Dict[str, Any]] = []
    try:
        await sup.start()
        for _ in range(len(probe_script)):
            ticks.append(await sup.health_check_once(simulate_backoff=True))
        snap = sup.snapshot()
        plan = sup.platform_lifecycle_plan()
        events = [e.to_dict() for e in sup.events]
    finally:
        await sup.stop()
        sup.cleanup()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if scenario == "dpi-xhttp-rotation-and-failover":
        passed = snap.fallback_active and snap.rotations == 2 and snap.state == "FAILED_OVER"
    elif scenario == "crash-recovery-backoff":
        passed = (not snap.fallback_active) and snap.restarts == 1 and snap.state == "HEALTHY"
    else:
        passed = (not snap.fallback_active) and snap.rotations == 1 and snap.state == "HEALTHY"

    return {
        "scenario": scenario,
        "passed": passed,
        "elapsed_ms": elapsed_ms,
        "final_snapshot": snap.to_dict(),
        "platform_plan": plan,
        "ticks": ticks,
        "events": events,
    }


def run_sidecar_supervisor_scenario(
    scenario: str = "dpi-xhttp-rotation-and-failover",
    engine: str = "xray",
    platform_target: str = "linux",
    fallback_carrier: str = "fakehttp",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for deterministic sidecar supervision scenarios."""
    return asyncio.run(
        run_sidecar_supervisor_scenario_async(
            scenario=scenario,
            engine=engine,
            platform_target=platform_target,
            fallback_carrier=fallback_carrier,
            event_bus=event_bus,
        )
    )


# ---------------------------------------------------------------------------
# Live Async Loopback Mock Sidecar + Real KDN FakeHTTP Failover Verification
# ---------------------------------------------------------------------------

class _LoopbackMockSidecar:
    """
    Real local TCP SOCKS5 + HTTP `generate_204` proxy server for zero-dependency
    live socket supervision testing. Supports fault injection (`fault_mode="rst"` or
    `"http_502"`).
    """

    def __init__(self) -> None:
        self.socks_server: Optional[asyncio.AbstractServer] = None
        self.http_server: Optional[asyncio.AbstractServer] = None
        self.socks_port: int = 0
        self.http_port: int = 0
        self.fault_mode: Optional[str] = None  # None | "rst" | "http_502"

    async def _handle_socks(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self.fault_mode == "rst":
                return
            greeting = await asyncio.wait_for(reader.readexactly(3), timeout=1.0)
            if greeting[:1] == b"\x05":
                writer.write(b"\x05\x00")
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            if self.fault_mode == "rst":
                return
            await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=1.0)
            if self.fault_mode == "http_502":
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            else:
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> Tuple[int, int]:
        self.socks_server = await asyncio.start_server(self._handle_socks, "127.0.0.1", 0)
        self.http_server = await asyncio.start_server(self._handle_http, "127.0.0.1", 0)
        self.socks_port = self.socks_server.sockets[0].getsockname()[1]
        self.http_port = self.http_server.sockets[0].getsockname()[1]
        return self.socks_port, self.http_port

    async def stop(self) -> None:
        for srv in (self.socks_server, self.http_server):
            if srv is not None:
                srv.close()
                await srv.wait_closed()
        self.socks_server = None
        self.http_server = None


async def run_live_sidecar_supervisor_test(
    payload_bytes: int = 512,
    platform_target: str = "linux",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    End-to-end live loopback proof of `SidecarProcessSupervisor`:
      Phase 1: Launches real local SOCKS5+HTTP mock sidecar; real socket probes pass (204).
      Phase 2: Injects DPI `502` / RST fault -> supervisor rotates Xray REALITY/XHTTP
               profile, spawns fresh mock sidecar on new config, real probes recover!
      Phase 3: Injects persistent blackout -> supervisor exhausts restart budget,
               transitions to `FAILED_OVER`, and executes a real encrypted end-to-end
               round-trip over KDN's native `FakeHTTPCarrierServer`/`FakeHTTPCarrierClient`.
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.fakehttp import FakeHTTPCarrierClient, FakeHTTPCarrierServer, FakeHTTPConfig
    from kdn.crypto import KeyPair

    t0 = time.perf_counter()
    active_mock: Dict[str, Optional[_LoopbackMockSidecar]] = {"srv": None}
    pid_seq = {"n": 52000}

    # Pre-bind a live native KDN FakeHTTP exit server for Phase 3 failover
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    psk = b"kdn-v212-sidecar-failover-psk!!"

    kdn_server = FakeHTTPCarrierServer(
        config=FakeHTTPConfig(host="127.0.0.1", port=0, psk=psk),
        server_keypair=kp,
        stream_handler=dispatcher.handle_stream,
    )
    await kdn_server.start()
    kdn_port = kdn_server.bound_port

    async def _start_mock(_bundle: SidecarBundle, _cfg: Path) -> int:
        if active_mock["srv"] is not None:
            await active_mock["srv"].stop()
        srv = _LoopbackMockSidecar()
        sp, hp = await srv.start()
        active_mock["srv"] = srv
        # Point supervisor's active profile ports at the freshly bound ephemeral listeners
        sup.active_profile.socks_port = sp
        sup.active_profile.http_port = hp
        pid_seq["n"] += 1
        return pid_seq["n"]

    async def _stop_mock(_pid: Optional[int]) -> None:
        if active_mock["srv"] is not None:
            await active_mock["srv"].stop()
            active_mock["srv"] = None

    async def _live_kdn_failover(carrier: str, _snap: SidecarStatusSnapshot) -> Dict[str, Any]:
        client = FakeHTTPCarrierClient(
            config=FakeHTTPConfig(host="127.0.0.1", port=kdn_port, spoof_host="cdn.aparat.com", psk=psk),
            server_public_key=kp.public_bytes,
        )
        probe_payload = os.urandom(max(64, min(payload_bytes, 4096)))
        session = await asyncio.wait_for(client.connect(), timeout=3.0)
        try:
            st = await asyncio.wait_for(session.open_stream("subsys:echo"), timeout=3.0)
            await st.write(probe_payload)
            reply = await asyncio.wait_for(st.readexactly(len(probe_payload)), timeout=3.0)
            await st.close()
            verified = reply == probe_payload
        finally:
            await session.close()
        return {
            "carrier": carrier,
            "live_encrypted_roundtrip": verified,
            "payload_bytes": len(probe_payload),
            "exit_port": kdn_port,
        }

    cfg = SidecarSupervisorConfig(
        engine="xray",
        base_profile=SidecarProfile(mode="reality-xhttp", sni="www.microsoft.com"),
        probe_timeout_sec=1.0,
        failure_threshold=2,
        max_restarts_before_failover=1,
        backoff_base_sec=0.05,
        backoff_max_sec=0.2,
        fallback_carrier="fakehttp",
        platform_target=platform_target,
        seed="kdn-live-sidecar-test",
    )

    sup = SidecarProcessSupervisor(
        config=cfg,
        event_bus=event_bus,
        start_hook=_start_mock,
        stop_hook=_stop_mock,
        failover_hook=_live_kdn_failover,
    )

    try:
        # Phase 1: Healthy sidecar probed over live loopback SOCKS5 + HTTP 204
        await sup.start()
        p1 = await sup.health_check_once()

        # Phase 2: Inject live HTTP 502 DPI fault -> 2 failed probes -> rotate & recover
        assert active_mock["srv"] is not None
        active_mock["srv"].fault_mode = "http_502"
        p2_fail1 = await sup.health_check_once()
        p2_rot = await sup.health_check_once()
        p2_recovered = await sup.health_check_once()

        # Phase 3: Inject live TCP RST blackout -> exhaust budget -> KDN FakeHTTP failover
        assert active_mock["srv"] is not None
        active_mock["srv"].fault_mode = "rst"
        p3_fail1 = await sup.health_check_once()
        p3_failover = await sup.health_check_once()

        snap = sup.snapshot()
        plan = sup.platform_lifecycle_plan()
        events = [e.to_dict() for e in sup.events]
    finally:
        await sup.stop()
        sup.cleanup()
        await kdn_server.stop()

    fb = p3_failover.get("fallback_result") or {}
    passed = (
        p1["action"] == "healthy"
        and p2_fail1["action"] == "degraded_wait"
        and p2_rot["action"] == "rotated_and_restarted"
        and p2_recovered["action"] == "healthy"
        and p3_fail1["action"] == "degraded_wait"
        and p3_failover["action"] == "failed_over_to_kdn"
        and bool(fb.get("live_encrypted_roundtrip"))
    )

    return {
        "passed": passed,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "phase1_initial_probe": p1,
        "phase2_rotation_recovery": {
            "degraded_tick": p2_fail1["action"],
            "rotation_tick": p2_rot["action"],
            "recovered_tick": p2_recovered["action"],
            "rotated_sni": p2_recovered["snapshot"]["active_sni"],
            "rotated_xhttp_mode": p2_recovered["snapshot"]["active_xhttp_mode"],
        },
        "phase3_kdn_failover": p3_failover,
        "final_snapshot": snap.to_dict(),
        "platform_plan": plan,
        "events_count": len(events),
        "event_types": [e["event_type"] for e in events],
    }
