"""
KDN Live Self-Healing Failover Runtime & Real-Time SSE Event Bus
(`kdn.router.live_runtime`)
================================================================

Bridges `MultiRouteBonder` + `SelfHealingFailoverDaemon` + `FailoverEventBus`
for live `kdn up --auto-failover` client sessions and real-time Telemetry v3
Server-Sent Events (SSE) failover streaming.

Key components:
- `FailoverEventBus`: Bounded ring buffer + non-blocking async fan-out bus so
  multiple SSE clients can subscribe to live circuit-breaker & carrier-switch
  events without stalling the data plane.
- `LiveFailoverRuntime`: Drop-in `open_stream(...)` controller for KDN's
  `SOCKS5ProxyServer` and `HTTPConnectProxyServer`. Continuously probes every
  registered carrier session, syncs `SelfHealingFailoverDaemon` circuit states
  with `MultiRouteBonder`, transparently retries failed dials across backup
  carriers, and publishes every transition to `FailoverEventBus`.
- `run_live_failover_loopback_test`: End-to-end dual-carrier encrypted loopback
  verification (`FakeHTTP` primary + `AmneziaUDP` backup) proving zero-drop
  failover and live `FailoverEventBus` delivery.
"""

from __future__ import annotations

import asyncio
import time
from collections import deque
from dataclasses import dataclass
from typing import Any, AsyncIterator, Deque, Dict, List, Optional, Sequence, Set, Tuple

from kdn.carriers.base import CarrierSession
from kdn.mux import MuxStream

from .bonder import MultiRouteBonder
from .failover_daemon import (
    CARRIER_DEFAULTS,
    CircuitState,
    FailoverDaemonConfig,
    FailoverEvent,
    ProbeObservation,
    SelfHealingFailoverDaemon,
)


class FailoverEventBus:
    """
    Non-blocking async pub/sub event bus with bounded ring-buffer history for
    real-time `FailoverEvent` streaming over FastAPI SSE (`/api/v2/telemetry/failover-stream`).
    """

    def __init__(self, maxlen: int = 100) -> None:
        self._history: Deque[Dict[str, Any]] = deque(maxlen=maxlen)
        self._subscribers: Set[asyncio.Queue[Dict[str, Any]]] = set()
        self._published_count: int = 0

    @property
    def published_count(self) -> int:
        return self._published_count

    @property
    def subscriber_count(self) -> int:
        return len(self._subscribers)

    def publish(self, event: FailoverEvent | Dict[str, Any]) -> Dict[str, Any]:
        payload = event.to_dict() if isinstance(event, FailoverEvent) else dict(event)
        self._published_count += 1
        payload.setdefault("bus_seq", self._published_count)
        payload.setdefault("published_at", round(time.time(), 3))
        self._history.append(payload)
        for q in list(self._subscribers):
            if q.full():
                try:
                    q.get_nowait()
                except asyncio.QueueEmpty:
                    pass
            try:
                q.put_nowait(payload)
            except asyncio.QueueFull:
                pass
        return payload

    def recent(self, limit: int = 25) -> List[Dict[str, Any]]:
        if limit <= 0:
            return []
        return list(self._history)[-limit:]

    def last_event(self) -> Optional[Dict[str, Any]]:
        return self._history[-1] if self._history else None

    def clear(self) -> None:
        self._history.clear()
        self._published_count = 0

    async def subscribe(
        self,
        replay: int = 0,
        max_events: Optional[int] = None,
        timeout_sec: Optional[float] = None,
    ) -> AsyncIterator[Dict[str, Any]]:
        """Yield replayed recent events (if requested) followed by live published events."""
        q: asyncio.Queue[Dict[str, Any]] = asyncio.Queue(maxsize=128)
        self._subscribers.add(q)
        emitted = 0
        deadline = (time.monotonic() + timeout_sec) if timeout_sec is not None else None
        try:
            if replay > 0:
                for item in self.recent(limit=replay):
                    yield item
                    emitted += 1
                    if max_events is not None and emitted >= max_events:
                        return
            while max_events is None or emitted < max_events:
                remaining: Optional[float] = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        return
                try:
                    if remaining is None:
                        item = await q.get()
                    else:
                        item = await asyncio.wait_for(q.get(), timeout=remaining)
                except asyncio.TimeoutError:
                    return
                yield item
                emitted += 1
        finally:
            self._subscribers.discard(q)


@dataclass
class BackupCarrierSpec:
    """Parsed `--backup-carrier` CLI specification (`carrier:host:port`)."""

    carrier: str
    host: str
    port: int

    @classmethod
    def parse(cls, raw: str, default_host: str = "127.0.0.1") -> "BackupCarrierSpec":
        parts = raw.strip().split(":")
        if len(parts) == 3:
            return cls(carrier=parts[0].strip().lower(), host=parts[1].strip(), port=int(parts[2]))
        if len(parts) == 2:
            return cls(carrier=parts[0].strip().lower(), host=default_host, port=int(parts[1]))
        raise ValueError(
            f"Invalid backup carrier spec '{raw}'. Expected 'carrier:host:port' or 'carrier:port'."
        )


class LiveFailoverRuntime:
    """
    Live self-healing multi-route tunnel runtime connecting `MultiRouteBonder`,
    `SelfHealingFailoverDaemon`, and `FailoverEventBus`.

    Implements the same `open_stream(target_spec, timeout)` interface as
    `MultiRouteBonder`, so it plugs directly into `SOCKS5ProxyServer` and
    `HTTPConnectProxyServer` during `kdn up --auto-failover`.
    """

    def __init__(
        self,
        sessions: Sequence[Tuple[str, CarrierSession]],
        config: Optional[FailoverDaemonConfig] = None,
        event_bus: Optional[FailoverEventBus] = None,
    ) -> None:
        if not sessions:
            raise ValueError("LiveFailoverRuntime requires at least one CarrierSession")

        self.event_bus = event_bus or FailoverEventBus()
        self._sessions: Dict[str, CarrierSession] = {}
        ladder: List[str] = []
        policy = config.policy if config is not None else "failover"
        self.bonder = MultiRouteBonder(policy=policy)

        for idx, (carrier_name, sess) in enumerate(sessions):
            name = carrier_name.strip().lower()
            self._sessions[name] = sess
            ladder.append(name)
            prio, stealth = CARRIER_DEFAULTS.get(name, (max(10, 100 - idx * 10), 75))
            self.bonder.add_route(sess, priority=prio, stealth_score=stealth)

        base_cfg = config or FailoverDaemonConfig()
        self.config = FailoverDaemonConfig(
            probe_interval_sec=base_cfg.probe_interval_sec,
            failure_threshold=base_cfg.failure_threshold,
            recovery_threshold=base_cfg.recovery_threshold,
            cooldown_sec=base_cfg.cooldown_sec,
            degraded_rtt_ms=base_cfg.degraded_rtt_ms,
            max_rtt_ms=base_cfg.max_rtt_ms,
            hysteresis_min_dwell_sec=base_cfg.hysteresis_min_dwell_sec,
            policy=base_cfg.policy,
            ladder=tuple(ladder),
            max_event_history=base_cfg.max_event_history,
        )

        self.daemon = SelfHealingFailoverDaemon(
            config=self.config,
            on_event=self._handle_daemon_event,
        )
        self._probe_task: Optional[asyncio.Task] = None
        self._running: bool = False
        self.streams_opened: int = 0
        self.stream_failovers: int = 0

    def _handle_daemon_event(self, ev: FailoverEvent) -> None:
        self.event_bus.publish(ev)

    @property
    def active_carrier(self) -> Optional[str]:
        return self.daemon.active_carrier

    def _sync_bonder_health(self) -> None:
        """Synchronize circuit-breaker states onto the underlying `MultiRouteBonder` routes."""
        for name, sess in self._sessions.items():
            circ = self.daemon.circuits.get(name)
            if circ is None:
                continue
            sess.metrics.healthy = circ.is_routable and not sess.closed

    async def probe_carrier(self, carrier_name: str, timeout: float = 3.0) -> ProbeObservation:
        """Probe one live `CarrierSession` and return a structured `ProbeObservation`."""
        sess = self._sessions[carrier_name]
        if sess.closed:
            return ProbeObservation(
                carrier=carrier_name,
                ok=False,
                error="session_closed",
            )
        try:
            rtt_ms = await sess.probe_rtt(timeout=timeout)
            return ProbeObservation(
                carrier=carrier_name,
                ok=True,
                rtt_ms=rtt_ms,
            )
        except Exception as exc:
            msg = str(exc) or exc.__class__.__name__
            dpi_rst = "reset" in msg.lower() or "rst" in msg.lower()
            return ProbeObservation(
                carrier=carrier_name,
                ok=False,
                error=msg,
                dpi_rst_detected=dpi_rst,
            )

    async def probe_once(self, timeout: float = 3.0) -> Dict[str, Any]:
        """Probe all registered carriers once, update circuit breakers, and sync the bonder."""
        observations: List[ProbeObservation] = []
        for name in list(self._sessions.keys()):
            obs = await self.probe_carrier(name, timeout=timeout)
            self.daemon.ingest_observation(obs)
            observations.append(obs)
        self._sync_bonder_health()
        return self.snapshot()

    def inject_fault(
        self,
        carrier_name: str,
        reason: str = "injected_dpi_rst",
        dpi_rst: bool = True,
        close_session: bool = False,
    ) -> Dict[str, Any]:
        """Inject a live fault observation into the daemon to force/verify failover."""
        name = carrier_name.strip().lower()
        if name not in self._sessions:
            raise KeyError(f"Unknown carrier '{carrier_name}'")
        obs = ProbeObservation(
            carrier=name,
            ok=False,
            error=reason,
            dpi_rst_detected=dpi_rst,
        )
        # Trip immediately if dpi_rst=True, otherwise feed failure_threshold misses
        repeat = 1 if dpi_rst else max(1, self.config.failure_threshold)
        for _ in range(repeat):
            self.daemon.ingest_observation(obs)
        if close_session:
            self._sessions[name].metrics.healthy = False
        self._sync_bonder_health()
        return self.snapshot()

    def _ordered_candidates(self) -> List[str]:
        active = self.daemon.active_carrier
        routable = [
            name
            for name, circ in self.daemon.circuits.items()
            if circ.is_routable and not self._sessions[name].closed
        ]
        if active and active in routable:
            routable.remove(active)
            routable.insert(0, active)
        # If every circuit is open, still attempt any non-closed session as last resort
        if not routable:
            routable = [name for name, sess in self._sessions.items() if not sess.closed]
        return routable

    async def open_stream(self, target_spec: str, timeout: float = 15.0) -> MuxStream:
        """
        Open a multiplexed stream via the daemon's active carrier, automatically
        feeding dial failures into the circuit breaker and failing over to backups.
        """
        candidates = self._ordered_candidates()
        if not candidates:
            raise ConnectionError("No healthy KDN carrier sessions available in LiveFailoverRuntime")

        last_err: Optional[Exception] = None
        for attempt_idx, name in enumerate(candidates):
            sess = self._sessions[name]
            t0 = time.perf_counter()
            try:
                stream = await sess.open_stream(target_spec, timeout=timeout)
                rtt_ms = (time.perf_counter() - t0) * 1000.0
                self.daemon.ingest_observation(
                    ProbeObservation(carrier=name, ok=True, rtt_ms=rtt_ms)
                )
                self._sync_bonder_health()
                self.streams_opened += 1
                if attempt_idx > 0:
                    self.stream_failovers += 1
                return stream
            except Exception as exc:
                last_err = exc
                msg = str(exc) or exc.__class__.__name__
                self.daemon.ingest_observation(
                    ProbeObservation(
                        carrier=name,
                        ok=False,
                        error=msg,
                        dpi_rst_detected=("reset" in msg.lower() or "rst" in msg.lower()),
                    )
                )
                self._sync_bonder_health()
                continue

        raise ConnectionError(
            f"All {len(candidates)} live KDN routes failed for {target_spec}: {last_err}"
        )

    def start(self) -> None:
        """Start the background async health-probe & failover watchdog loop."""
        if self._probe_task is None or self._probe_task.done():
            self._running = True
            self._probe_task = asyncio.create_task(self._watch_loop())

    async def _watch_loop(self) -> None:
        while self._running:
            await asyncio.sleep(self.config.probe_interval_sec)
            if not self._running:
                break
            await self.probe_once(timeout=min(4.0, max(1.0, self.config.probe_interval_sec)))

    async def stop(self, close_sessions: bool = True) -> None:
        """Stop the background watchdog and optionally close all carrier sessions."""
        self._running = False
        if self._probe_task is not None:
            self._probe_task.cancel()
            try:
                await self._probe_task
            except asyncio.CancelledError:
                pass
            self._probe_task = None
        if close_sessions:
            await self.bonder.close_all()

    def snapshot(self) -> Dict[str, Any]:
        daemon_snap = self.daemon.snapshot()
        return {
            "active_carrier": self.active_carrier,
            "policy": self.config.policy,
            "running": self._running,
            "streams_opened": self.streams_opened,
            "stream_failovers": self.stream_failovers,
            "switch_count": daemon_snap["switch_count"],
            "evasion_escalations": daemon_snap["evasion_escalations"],
            "recovery_events": daemon_snap["recovery_events"],
            "circuits": daemon_snap["circuits"],
            "bonder": self.bonder.telemetry(),
            "recent_events": self.event_bus.recent(limit=25),
        }


async def run_live_failover_loopback_test(
    payload_bytes: int = 512,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    Spin up TWO real encrypted KDN loopback exit servers (`FakeHTTP` primary +
    `AmneziaUDP` backup), wire both clients into `LiveFailoverRuntime`, verify
    live encrypted echo traffic on the primary carrier, cut/fault the primary
    carrier live, and prove automatic zero-drop failover to the backup carrier
    with real-time `FailoverEventBus` events.
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.amnezia_udp import (
        AmneziaUDPCarrierClient,
        AmneziaUDPCarrierServer,
        AmneziaUDPConfig,
    )
    from kdn.carriers.fakehttp import (
        FakeHTTPCarrierClient,
        FakeHTTPCarrierServer,
        FakeHTTPConfig,
    )
    from kdn.crypto import KeyPair

    t_start = time.perf_counter()
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    bus = event_bus or FailoverEventBus()

    fake_srv = FakeHTTPCarrierServer(FakeHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    amz_srv = AmneziaUDPCarrierServer(AmneziaUDPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    await fake_srv.start()
    await amz_srv.start()

    runtime: Optional[LiveFailoverRuntime] = None
    try:
        fake_cli = FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=fake_srv.bound_port), kp.public_bytes
        )
        amz_cli = AmneziaUDPCarrierClient(
            AmneziaUDPConfig(host="127.0.0.1", port=amz_srv.bound_port), kp.public_bytes
        )
        fake_sess = await fake_cli.connect()
        amz_sess = await amz_cli.connect()

        runtime = LiveFailoverRuntime(
            sessions=[("fakehttp", fake_sess), ("amnezia-udp", amz_sess)],
            config=FailoverDaemonConfig(
                policy="failover",
                failure_threshold=1,
                cooldown_sec=30.0,
                hysteresis_min_dwell_sec=0.0,
            ),
            event_bus=bus,
        )

        # Phase 1: Verify live encrypted stream on primary carrier (fakehttp)
        initial_carrier = runtime.active_carrier
        payload_1 = (b"KDN-LIVE-PRIMARY-" * ((payload_bytes // 17) + 1))[:payload_bytes]
        st1 = await runtime.open_stream("subsys:echo", timeout=5.0)
        await st1.write(payload_1)
        echo_1 = await st1.readexactly(len(payload_1))
        await st1.close()
        primary_ok = echo_1 == payload_1

        # Phase 2: Sever primary carrier (simulate sudden Iran NIN DPI RST on fakehttp)
        await fake_sess.close()
        runtime.inject_fault("fakehttp", reason="dpi_rst_primary_cut", dpi_rst=True, close_session=True)
        failover_carrier = runtime.active_carrier

        # Phase 3: Verify transparent zero-drop encrypted echo on backup carrier (amnezia-udp)
        payload_2 = (b"KDN-LIVE-BACKUP--" * ((payload_bytes // 17) + 1))[:payload_bytes]
        st2 = await runtime.open_stream("subsys:echo", timeout=5.0)
        await st2.write(payload_2)
        echo_2 = await st2.readexactly(len(payload_2))
        await st2.close()
        backup_ok = echo_2 == payload_2

        snap = runtime.snapshot()
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        return {
            "passed": bool(primary_ok and backup_ok and initial_carrier != failover_carrier),
            "elapsed_ms": elapsed_ms,
            "payload_bytes": payload_bytes,
            "initial_carrier": initial_carrier,
            "failover_carrier": failover_carrier,
            "primary_echo_ok": primary_ok,
            "backup_echo_ok": backup_ok,
            "switch_count": snap["switch_count"],
            "events_published": bus.published_count,
            "events": snap["recent_events"],
            "circuits": snap["circuits"],
            "cli_hint": (
                "kdn up --carrier fakehttp --remote-host <EXIT_IP> --remote-port 8080 "
                "--server-pubkey <PUBKEY> --auto-failover "
                "--backup-carrier amnezia-udp:<EXIT_IP>:8443"
            ),
        }
    finally:
        if runtime is not None:
            await runtime.stop(close_sessions=True)
        await fake_srv.stop()
        await amz_srv.stop()
