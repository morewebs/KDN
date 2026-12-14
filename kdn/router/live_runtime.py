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
        self._dns_clients: Dict[str, Any] = {}
        for name, sess in self._sessions.items():
            dns_cli = getattr(sess, "_dns_client", None)
            if dns_cli is not None:
                self._dns_clients[name] = dns_cli
                dns_cli._on_dns_event = self._handle_dns_event

    def _handle_daemon_event(self, ev: FailoverEvent) -> None:
        self.event_bus.publish(ev)

    def _handle_dns_event(self, event_type: str, details: Dict[str, Any]) -> None:
        self.event_bus.publish(
            {
                "event_type": event_type,
                "carrier": "dns",
                "active_carrier": self.active_carrier,
                "details": details,
            }
        )

    def trigger_dns_aaaa_fallback(
        self,
        carrier_name: str = "dns",
        reason: str = "txt_blocked_or_filtered",
    ) -> Dict[str, Any]:
        """Live-switch an attached DNS carrier session from TXT to polymorphic AAAA records."""
        dns_cli = self._dns_clients.get(carrier_name.strip().lower())
        if dns_cli is None:
            raise KeyError(f"No live DNSCarrierClient attached for carrier '{carrier_name}'")
        new_type = dns_cli.switch_record_type("AAAA", reason=reason)
        return {
            "carrier": carrier_name,
            "active_record_type": new_type,
            "dns_striping": dns_cli.striping_telemetry(),
        }

    def activate_chinvat_fallback(
        self,
        relays: Optional[List[Tuple[str, int]]] = None,
        carrier_name: str = "dns",
        reason: str = "isp_dns_poisoned",
    ) -> Dict[str, Any]:
        """Promote Chinvat domestic stealth DNS NAT relays on an attached live DNS carrier."""
        dns_cli = self._dns_clients.get(carrier_name.strip().lower())
        if dns_cli is None:
            raise KeyError(f"No live DNSCarrierClient attached for carrier '{carrier_name}'")
        res = dns_cli.activate_chinvat_fallback(relays=relays, reason=reason)
        return {
            "carrier": carrier_name,
            **res,
            "dns_striping": dns_cli.striping_telemetry(),
        }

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
            "dns_striping": {
                name: cli.striping_telemetry()
                for name, cli in self._dns_clients.items()
            },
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



class _LocalUDPDNSRelay:
    """Lightweight async UDP relay simulating a domestic recursive DNS or Chinvat stealth NAT bridge."""

    def __init__(self, target_host: str, target_port: int, name: str = "relay") -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.name = name
        self.bound_port: int = 0
        self.queries_forwarded: int = 0
        self._transport: Optional[asyncio.DatagramTransport] = None

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        relay = self

        class _RelayProto(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
                relay.queries_forwarded += 1
                asyncio.create_task(relay._forward(data, addr))

        self._transport, _ = await loop.create_datagram_endpoint(
            _RelayProto, local_addr=("127.0.0.1", 0)
        )
        sock = self._transport.get_extra_info("socket")
        if sock:
            self.bound_port = sock.getsockname()[1]

    async def _forward(self, data: bytes, client_addr: Tuple[str, int]) -> None:
        from kdn.carriers.dns_carrier import udp_dns_exchange

        try:
            resp = await udp_dns_exchange(self.target_host, self.target_port, data, timeout=2.0)
            if self._transport is not None:
                self._transport.sendto(resp, client_addr)
        except Exception:
            pass

    async def stop(self) -> None:
        if self._transport is not None:
            self._transport.close()
            self._transport = None


async def run_live_dns_striping_failover_test(
    payload_bytes: int = 256,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    End-to-end 3-tier blackout survival verification over real encrypted loopback servers:
      1. Primary `FakeHTTP` encrypted echo succeeds.
      2. Primary `FakeHTTP` is severed -> `LiveFailoverRuntime` fails over to multi-resolver
         striped `KDN-DNS` (`TXT`) across two live local UDP recursive relays.
      3. `TXT` is downgraded live to polymorphic `AAAA` IPv6 record packing AND a Chinvat
         stealth DNS NAT relay is activated -> encrypted echo succeeds over `AAAA` + Chinvat
         with zero session drop, emitting `FAILOVER_SWITCH`, `DNS_RECORD_FALLBACK`, and
         `CHINVAT_BRIDGE_ACTIVATED` onto `FailoverEventBus`.
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.dns_carrier import (
        DNSCarrierClient,
        DNSCarrierConfig,
        DNSCarrierServer,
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

    fake_srv = FakeHTTPCarrierServer(
        FakeHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream
    )
    dns_srv = DNSCarrierServer(
        listen_host="127.0.0.1",
        listen_port=0,
        tunnel_domain="t.kdn.local",
        server_keypair=kp,
        stream_handler=dispatcher.handle_stream,
    )
    await fake_srv.start()
    await dns_srv.start()

    relay_a = _LocalUDPDNSRelay("127.0.0.1", dns_srv.bound_port, name="isp-resolver-a")
    relay_b = _LocalUDPDNSRelay("127.0.0.1", dns_srv.bound_port, name="isp-resolver-b")
    chinvat_relay = _LocalUDPDNSRelay("127.0.0.1", dns_srv.bound_port, name="chinvat-stealth-2053")
    await relay_a.start()
    await relay_b.start()
    await chinvat_relay.start()

    runtime: Optional[LiveFailoverRuntime] = None
    try:
        fake_cli = FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=fake_srv.bound_port), kp.public_bytes
        )
        dns_cli = DNSCarrierClient(
            DNSCarrierConfig(
                tunnel_domain="t.kdn.local",
                resolvers=[
                    ("127.0.0.1", relay_a.bound_port),
                    ("127.0.0.1", relay_b.bound_port),
                ],
                chinvat_resolvers=[("127.0.0.1", chinvat_relay.bound_port)],
                record_type="TXT",
                auto_aaaa_fallback=True,
                mtu_payload=56,
                poll_interval_ms=15,
            ),
            kp.public_bytes,
        )
        fake_sess = await fake_cli.connect()
        dns_sess = await dns_cli.connect()

        runtime = LiveFailoverRuntime(
            sessions=[("fakehttp", fake_sess), ("dns", dns_sess)],
            config=FailoverDaemonConfig(
                policy="failover",
                failure_threshold=1,
                cooldown_sec=30.0,
                hysteresis_min_dwell_sec=0.0,
            ),
            event_bus=bus,
        )

        # Tier 1: Primary FakeHTTP encrypted echo
        initial_carrier = runtime.active_carrier
        p1 = (b"KDN-TIER1-FAKEHTTP-" * ((payload_bytes // 19) + 1))[:payload_bytes]
        s1 = await runtime.open_stream("subsys:echo", timeout=5.0)
        await s1.write(p1)
        e1 = await s1.readexactly(len(p1))
        await s1.close()
        tier1_ok = e1 == p1

        # Tier 2: Cut FakeHTTP -> auto-failover to striped multi-resolver DNS (TXT)
        await fake_sess.close()
        runtime.inject_fault("fakehttp", reason="nin_blackout_http_cut", dpi_rst=True, close_session=True)
        failover_carrier = runtime.active_carrier

        p2 = (b"KDN-TIER2-DNS-TXT--" * ((payload_bytes // 19) + 1))[:payload_bytes]
        s2 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s2.write(p2)
        e2 = await s2.readexactly(len(p2))
        await s2.close()
        tier2_dns_txt_ok = e2 == p2
        striped_resolvers_phase2 = dns_cli.pool.striped_count()

        # Tier 3: Trigger TXT->AAAA polymorphic fallback + Chinvat stealth relay activation
        runtime.trigger_dns_aaaa_fallback(reason="isp_txt_filter_detected")
        chinvat_info = runtime.activate_chinvat_fallback(reason="isp_port53_poisoned")

        p3 = (b"KDN-TIER3-AAAA-CHV-" * ((payload_bytes // 19) + 1))[:payload_bytes]
        s3 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s3.write(p3)
        e3 = await s3.readexactly(len(p3))
        await s3.close()
        tier3_aaaa_chinvat_ok = e3 == p3

        snap = runtime.snapshot()
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        passed = bool(
            tier1_ok
            and tier2_dns_txt_ok
            and tier3_aaaa_chinvat_ok
            and initial_carrier == "fakehttp"
            and failover_carrier == "dns"
            and striped_resolvers_phase2 >= 2
            and chinvat_relay.queries_forwarded > 0
            and dns_cli.active_record_type == "AAAA"
            and dns_cli.chinvat_active
        )
        return {
            "passed": passed,
            "elapsed_ms": elapsed_ms,
            "payload_bytes": payload_bytes,
            "initial_carrier": initial_carrier,
            "failover_carrier": failover_carrier,
            "tier1_fakehttp_ok": tier1_ok,
            "tier2_dns_txt_striped_ok": tier2_dns_txt_ok,
            "tier3_dns_aaaa_chinvat_ok": tier3_aaaa_chinvat_ok,
            "striped_resolvers_used": dns_cli.pool.striped_count(),
            "relay_queries": {
                "isp_resolver_a": relay_a.queries_forwarded,
                "isp_resolver_b": relay_b.queries_forwarded,
                "chinvat_stealth_relay": chinvat_relay.queries_forwarded,
            },
            "active_dns_record_type": dns_cli.active_record_type,
            "chinvat_fallback": chinvat_info,
            "switch_count": snap["switch_count"],
            "events_published": bus.published_count,
            "events": snap["recent_events"],
            "dns_striping": snap["dns_striping"],
            "cli_hint": (
                "kdn up --carrier fakehttp --remote-host <EXIT_IP> --remote-port 8080 "
                "--server-pubkey <PUBKEY> --auto-failover "
                "--backup-carrier dns:<RESOLVER_1>:53 "
                "--dns-resolver <RESOLVER_2>:53 --chinvat-relay <DOMESTIC_VPS>:2053"
            ),
        }
    finally:
        if runtime is not None:
            await runtime.stop(close_sessions=True)
        await relay_a.stop()
        await relay_b.stop()
        await chinvat_relay.stop()
        await fake_srv.stop()
        await dns_srv.stop()


async def run_live_udp_obfs_failover_test(
    payload_bytes: int = 1024,
    simulated_loss_rate: float = 0.15,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    End-to-end 3-tier next-gen UDP/QUIC obfuscated failover verification over real
    encrypted loopback servers:
      1. Tier 1 (`fakehttp`): Encrypted echo succeeds over FakeHTTP.
      2. Tier 2 (`hysteria2`, Gecko + Salamander + Brutal CC under simulated packet loss):
         FakeHTTP is cut (`tcp_nat_reassembly_cut`) -> `LiveFailoverRuntime` auto-fails
         over to `hysteria2`, completing encrypted echo with zero drop.
      3. Tier 3 (`amneziawg-v2`, AWG 2.0 + `quic_initial` CPS):
         Hysteria 2 is cut (`udp_port_block`) -> `LiveFailoverRuntime` auto-fails over to
         `amneziawg-v2`, completing encrypted echo with zero drop and publishing all
         circuit-breaker & policy transitions to `FailoverEventBus`.
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.amneziawg_v2 import (
        AmneziaWGv2CarrierClient,
        AmneziaWGv2CarrierServer,
        AmneziaWGv2Config,
        generate_awg_profile,
    )
    from kdn.carriers.fakehttp import (
        FakeHTTPCarrierClient,
        FakeHTTPCarrierServer,
        FakeHTTPConfig,
    )
    from kdn.carriers.hysteria2 import (
        Hysteria2CarrierClient,
        Hysteria2CarrierServer,
        Hysteria2Config,
    )
    from kdn.crypto import KeyPair

    t_start = time.perf_counter()
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    bus = event_bus or FailoverEventBus(maxlen=100)

    awg_prof = generate_awg_profile(version="awg-2.0", cps_preset="quic_initial", seed="kdn-v220-udp-failover")
    fake_srv = FakeHTTPCarrierServer(
        FakeHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream
    )
    hy2_srv = Hysteria2CarrierServer(
        Hysteria2Config(
            host="127.0.0.1",
            port=0,
            obfs_mode="gecko",
            simulated_loss_rate=max(0.0, min(0.35, float(simulated_loss_rate))),
            up_mbps=50,
            down_mbps=100,
        ),
        kp,
        dispatcher.handle_stream,
    )
    awg_srv = AmneziaWGv2CarrierServer(
        AmneziaWGv2Config(host="127.0.0.1", port=0, profile=awg_prof),
        kp,
        dispatcher.handle_stream,
    )
    await fake_srv.start()
    await hy2_srv.start()
    await awg_srv.start()

    runtime: Optional[LiveFailoverRuntime] = None
    try:
        fake_cli = FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=fake_srv.bound_port, spoof_host="cdn.aparat.com"),
            kp.public_bytes,
        )
        hy2_cli = Hysteria2CarrierClient(
            Hysteria2Config(
                host="127.0.0.1",
                port=hy2_srv.bound_port,
                obfs_mode="gecko",
                simulated_loss_rate=max(0.0, min(0.35, float(simulated_loss_rate))),
                up_mbps=50,
                down_mbps=100,
            ),
            kp.public_bytes,
        )
        awg_cli = AmneziaWGv2CarrierClient(
            AmneziaWGv2Config(host="127.0.0.1", port=awg_srv.bound_port, profile=awg_prof),
            kp.public_bytes,
        )

        fake_sess = await fake_cli.connect()
        hy2_sess = await hy2_cli.connect()
        awg_sess = await awg_cli.connect()

        runtime = LiveFailoverRuntime(
            sessions=[("fakehttp", fake_sess), ("hysteria2", hy2_sess), ("amneziawg-v2", awg_sess)],
            config=FailoverDaemonConfig(
                policy="failover",
                failure_threshold=1,
                cooldown_sec=30.0,
                hysteresis_min_dwell_sec=0.0,
                ladder=("fakehttp", "hysteria2", "amneziawg-v2"),
            ),
            event_bus=bus,
        )
        # Ensure explicit priority order fakehttp -> hysteria2 -> amneziawg-v2 for this 3-tier drill
        runtime.daemon.circuits["fakehttp"].priority = 100
        runtime.daemon.circuits["hysteria2"].priority = 90
        runtime.daemon.circuits["amneziawg-v2"].priority = 80
        runtime.daemon.active_carrier = "fakehttp"

        # Tier 1: FakeHTTP primary
        tier1_carrier = runtime.active_carrier
        p1 = (b"KDN-V220-T1-FAKEHTTP-" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s1 = await runtime.open_stream("subsys:echo", timeout=5.0)
        await s1.write(p1)
        e1 = await asyncio.wait_for(s1.readexactly(len(p1)), timeout=8.0)
        await s1.close()
        tier1_ok = e1 == p1

        # Tier 2: Cut FakeHTTP -> auto-failover to Hysteria 2 (Gecko + Brutal CC under loss)
        await fake_sess.close()
        runtime.inject_fault(
            "fakehttp",
            reason="tcp_nat_reassembly_6pkt_cut",
            dpi_rst=True,
            close_session=True,
        )
        tier2_carrier = runtime.active_carrier
        p2 = (b"KDN-V220-T2-HYSTERIA-" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s2 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s2.write(p2)
        e2 = await asyncio.wait_for(s2.readexactly(len(p2)), timeout=10.0)
        await s2.close()
        tier2_ok = e2 == p2

        # Tier 3: Cut Hysteria 2 -> auto-failover to AmneziaWG 2.0 (CPS quic_initial)
        await hy2_sess.close()
        runtime.inject_fault(
            "hysteria2",
            reason="udp_port_range_blocked",
            dpi_rst=True,
            close_session=True,
        )
        tier3_carrier = runtime.active_carrier
        p3 = (b"KDN-V220-T3-AWG2-CPS-" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s3 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s3.write(p3)
        e3 = await asyncio.wait_for(s3.readexactly(len(p3)), timeout=10.0)
        await s3.close()
        tier3_ok = e3 == p3

        snap = runtime.snapshot()
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        passed = bool(
            tier1_ok
            and tier2_ok
            and tier3_ok
            and tier1_carrier == "fakehttp"
            and tier2_carrier == "hysteria2"
            and tier3_carrier == "amneziawg-v2"
            and snap["switch_count"] >= 2
        )
        return {
            "passed": passed,
            "elapsed_ms": elapsed_ms,
            "payload_bytes": payload_bytes,
            "simulated_loss_rate": simulated_loss_rate,
            "tier1_carrier": tier1_carrier,
            "tier2_carrier": tier2_carrier,
            "tier3_carrier": tier3_carrier,
            "tier1_fakehttp_ok": tier1_ok,
            "tier2_hysteria2_gecko_brutal_ok": tier2_ok,
            "tier3_amneziawg_v2_cps_ok": tier3_ok,
            "switch_count": snap["switch_count"],
            "events_published": bus.published_count,
            "events": snap["recent_events"],
            "cli_hint": (
                "kdn udp-failover-test --payload-bytes 1024 --loss-rate 0.15 "
                "&& kdn hy2 --mode synth --obfs gecko && kdn awg2 --mode synth --version awg-3.1"
            ),
        }
    finally:
        if runtime is not None:
            await runtime.stop(close_sessions=True)
        await fake_srv.stop()
        await hy2_srv.stop()
        await awg_srv.stop()


async def run_live_tls_in_tls_failover_test(
    payload_bytes: int = 1024,
    padding_preset: str = "aggressive-iran-dpi",
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    End-to-end 3-tier TLS-in-TLS anti-fingerprinting failover verification over real
    encrypted loopback servers:
      1. Tier 1 (`splithttp`): Encrypted echo succeeds over SplitHTTP.
      2. Tier 2 (`anytls`, dynamic TLS-in-TLS padding scheme + persistent idle-session pool):
         SplitHTTP is cut (`tls_in_tls_fingerprint_detected`) -> `LiveFailoverRuntime`
         auto-fails over to `anytls`, completing encrypted echo with zero drop.
      3. Tier 3 (`hysteria2`, Gecko + Salamander + Brutal CC UDP fallback):
         AnyTLS is cut (`tcp_443_total_block`) -> `LiveFailoverRuntime` auto-fails over
         to `hysteria2`, completing encrypted echo with zero drop and publishing all
         circuit-breaker transitions to `FailoverEventBus`.
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.anytls import (
        DEFAULT_PADDING_SCHEMES,
        AnyTLSCarrierClient,
        AnyTLSCarrierServer,
        AnyTLSConfig,
    )
    from kdn.carriers.hysteria2 import (
        Hysteria2CarrierClient,
        Hysteria2CarrierServer,
        Hysteria2Config,
    )
    from kdn.carriers.splithttp_tls import (
        SplitHTTPCarrierClient,
        SplitHTTPCarrierServer,
        SplitHTTPConfig,
    )
    from kdn.crypto import KeyPair

    t_start = time.perf_counter()
    preset = padding_preset if padding_preset in DEFAULT_PADDING_SCHEMES else "aggressive-iran-dpi"
    kp = KeyPair.generate()
    anytls_psk = b"kdn-v236-tls-failover-psk"
    anytls_pass = "kdn-v236-tls-failover-pass"
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    bus = event_bus or FailoverEventBus(maxlen=100)

    split_srv = SplitHTTPCarrierServer(
        SplitHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream
    )
    anytls_srv = AnyTLSCarrierServer(
        host="127.0.0.1",
        port=0,
        server_keypair=kp,
        psk=anytls_psk,
        password=anytls_pass,
        padding_preset=preset,
        push_padding_update=True,
        on_stream=dispatcher.handle_stream,
    )
    hy2_srv = Hysteria2CarrierServer(
        Hysteria2Config(
            host="127.0.0.1",
            port=0,
            obfs_mode="gecko",
            simulated_loss_rate=0.05,
            up_mbps=50,
            down_mbps=100,
        ),
        kp,
        dispatcher.handle_stream,
    )
    await split_srv.start()
    await anytls_srv.start()
    await hy2_srv.start()

    runtime: Optional[LiveFailoverRuntime] = None
    try:
        split_cli = SplitHTTPCarrierClient(
            SplitHTTPConfig(host="127.0.0.1", port=split_srv.bound_port, frag_delay_ms=0.5),
            kp.public_bytes,
        )
        anytls_cli = AnyTLSCarrierClient(
            AnyTLSConfig(
                remote_host="127.0.0.1",
                remote_port=anytls_srv.bound_port,
                password=anytls_pass,
                padding_preset="default" if preset != "default" else preset,
            )
        )
        hy2_cli = Hysteria2CarrierClient(
            Hysteria2Config(
                host="127.0.0.1",
                port=hy2_srv.bound_port,
                obfs_mode="gecko",
                simulated_loss_rate=0.05,
                up_mbps=50,
                down_mbps=100,
            ),
            kp.public_bytes,
        )

        split_sess = await split_cli.connect()
        anytls_sess = await anytls_cli.connect(server_static_pubkey=kp.public_bytes, psk=anytls_psk)
        hy2_sess = await hy2_cli.connect()

        runtime = LiveFailoverRuntime(
            sessions=[("splithttp", split_sess), ("anytls", anytls_sess), ("hysteria2", hy2_sess)],
            config=FailoverDaemonConfig(
                policy="failover",
                failure_threshold=1,
                cooldown_sec=30.0,
                hysteresis_min_dwell_sec=0.0,
                ladder=("splithttp", "anytls", "hysteria2"),
            ),
            event_bus=bus,
        )
        runtime.daemon.circuits["splithttp"].priority = 100
        runtime.daemon.circuits["anytls"].priority = 90
        runtime.daemon.circuits["hysteria2"].priority = 80
        runtime.daemon.active_carrier = "splithttp"

        # Tier 1: SplitHTTP primary
        tier1_carrier = runtime.active_carrier
        p1 = (b"KDN-V236-T1-SPLITHTTP" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s1 = await runtime.open_stream("subsys:echo", timeout=5.0)
        await s1.write(p1)
        e1 = await asyncio.wait_for(s1.readexactly(len(p1)), timeout=8.0)
        await s1.close()
        tier1_ok = e1 == p1

        # Tier 2: Cut SplitHTTP (TLS-in-TLS DPI reset) -> auto-failover to KDN-AnyTLS
        await split_sess.close()
        runtime.inject_fault(
            "splithttp",
            reason="tls_in_tls_fingerprint_detected",
            dpi_rst=True,
            close_session=True,
        )
        tier2_carrier = runtime.active_carrier
        p2 = (b"KDN-V236-T2-ANYTLS-FP" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s2 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s2.write(p2)
        e2 = await asyncio.wait_for(s2.readexactly(len(p2)), timeout=10.0)
        await s2.close()
        tier2_ok = e2 == p2

        # Tier 3: Cut AnyTLS (TCP:443 cut) -> auto-failover to Hysteria 2 (Gecko + Brutal CC)
        await anytls_sess.close()
        runtime.inject_fault(
            "anytls",
            reason="tcp_443_total_block",
            dpi_rst=True,
            close_session=True,
        )
        tier3_carrier = runtime.active_carrier
        p3 = (b"KDN-V236-T3-HYSTERIA2" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s3 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s3.write(p3)
        e3 = await asyncio.wait_for(s3.readexactly(len(p3)), timeout=10.0)
        await s3.close()
        tier3_ok = e3 == p3

        snap = runtime.snapshot()
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        passed = bool(
            tier1_ok
            and tier2_ok
            and tier3_ok
            and tier1_carrier == "splithttp"
            and tier2_carrier == "anytls"
            and tier3_carrier == "hysteria2"
            and snap["switch_count"] >= 2
        )
        return {
            "passed": passed,
            "elapsed_ms": elapsed_ms,
            "payload_bytes": payload_bytes,
            "padding_preset": preset,
            "tier1_carrier": tier1_carrier,
            "tier2_carrier": tier2_carrier,
            "tier3_carrier": tier3_carrier,
            "tier1_splithttp_ok": tier1_ok,
            "tier2_anytls_ok": tier2_ok,
            "tier3_hysteria2_ok": tier3_ok,
            "anytls_waste_padding_bytes": anytls_cli._waste_bytes_sent,
            "anytls_server_padding_updated": anytls_cli._server_padding_updated,
            "switch_count": snap["switch_count"],
            "events_published": bus.published_count,
            "events": snap["recent_events"],
            "cli_hint": (
                f"kdn tls-failover-test --payload-bytes {payload_bytes} --padding-preset {preset} "
                f"&& kdn anytls --mode synth --padding-preset {preset}"
            ),
        }
    finally:
        if runtime is not None:
            await runtime.stop(close_sessions=True)
        await split_srv.stop()
        await anytls_srv.stop()
        await hy2_srv.stop()


async def run_live_xhttp_dual_failover_test(
    payload_bytes: int = 1024,
    preset: str = "cdn-asymmetric-iran",
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    End-to-end 3-tier asymmetric CDN self-healing failover verification over real
    encrypted loopback servers:
      1. Tier 1 (`xhttp-dual`, 2-port separated uplink POST / downlink SSE + XMUX + X-Padding):
         Encrypted echo succeeds across distinct uplink and downlink bound ports.
      2. Tier 2 (`anytls`, dynamic TLS-in-TLS padding scheme + persistent idle-session pool):
         XHTTP Dual-Path is cut (`asymmetric_cdn_uplink_cut`) -> `LiveFailoverRuntime`
         auto-fails over to `anytls`, completing encrypted echo with zero drop.
      3. Tier 3 (`hysteria2`, Gecko + Salamander + Brutal CC UDP fallback):
         AnyTLS is cut (`tcp_443_total_block`) -> `LiveFailoverRuntime` auto-fails over
         to `hysteria2`, completing encrypted echo with zero drop and publishing all
         circuit-breaker transitions to `FailoverEventBus`.
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.anytls import (
        AnyTLSCarrierClient,
        AnyTLSCarrierServer,
        AnyTLSConfig,
    )
    from kdn.carriers.hysteria2 import (
        Hysteria2CarrierClient,
        Hysteria2CarrierServer,
        Hysteria2Config,
    )
    from kdn.carriers.xhttp_dual import (
        SUPPORTED_XHTTP_DUAL_PRESETS,
        XHTTPDualCarrierClient,
        XHTTPDualCarrierServer,
        XHTTPDualConfig,
    )
    from kdn.crypto import KeyPair

    t_start = time.perf_counter()
    active_preset = preset if preset in SUPPORTED_XHTTP_DUAL_PRESETS else "cdn-asymmetric-iran"
    kp = KeyPair.generate()
    anytls_psk = b"kdn-v238-xhttp-failover-psk"
    anytls_pass = "kdn-v238-xhttp-failover-pass"
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    bus = event_bus or FailoverEventBus(maxlen=100)

    xhttp_srv_cfg = XHTTPDualConfig.from_preset(
        preset=active_preset,
        uplink_host="127.0.0.1",
        uplink_port=0,
        downlink_host="127.0.0.1",
        downlink_port=0,
    )
    xhttp_srv = XHTTPDualCarrierServer(xhttp_srv_cfg, kp, dispatcher.handle_stream)
    anytls_srv = AnyTLSCarrierServer(
        host="127.0.0.1",
        port=0,
        server_keypair=kp,
        psk=anytls_psk,
        password=anytls_pass,
        padding_preset="aggressive-iran-dpi",
        push_padding_update=True,
        on_stream=dispatcher.handle_stream,
    )
    hy2_srv = Hysteria2CarrierServer(
        Hysteria2Config(
            host="127.0.0.1",
            port=0,
            obfs_mode="gecko",
            simulated_loss_rate=0.05,
            up_mbps=50,
            down_mbps=100,
        ),
        kp,
        dispatcher.handle_stream,
    )
    await xhttp_srv.start()
    await anytls_srv.start()
    await hy2_srv.start()

    runtime: Optional[LiveFailoverRuntime] = None
    try:
        distinct_ports = xhttp_srv.uplink_bound_port != xhttp_srv.downlink_bound_port
        xhttp_cli_cfg = XHTTPDualConfig.from_preset(
            preset=active_preset,
            uplink_host="127.0.0.1",
            uplink_port=xhttp_srv.uplink_bound_port,
            downlink_host="127.0.0.1",
            downlink_port=xhttp_srv.downlink_bound_port,
        )
        xhttp_cli = XHTTPDualCarrierClient(xhttp_cli_cfg, kp.public_bytes, seed=238)
        anytls_cli = AnyTLSCarrierClient(
            AnyTLSConfig(
                remote_host="127.0.0.1",
                remote_port=anytls_srv.bound_port,
                password=anytls_pass,
                padding_preset="default",
            )
        )
        hy2_cli = Hysteria2CarrierClient(
            Hysteria2Config(
                host="127.0.0.1",
                port=hy2_srv.bound_port,
                obfs_mode="gecko",
                simulated_loss_rate=0.05,
                up_mbps=50,
                down_mbps=100,
            ),
            kp.public_bytes,
        )

        xhttp_sess = await xhttp_cli.connect()
        anytls_sess = await anytls_cli.connect(server_static_pubkey=kp.public_bytes, psk=anytls_psk)
        hy2_sess = await hy2_cli.connect()

        runtime = LiveFailoverRuntime(
            sessions=[("xhttp-dual", xhttp_sess), ("anytls", anytls_sess), ("hysteria2", hy2_sess)],
            config=FailoverDaemonConfig(
                policy="failover",
                failure_threshold=1,
                cooldown_sec=30.0,
                hysteresis_min_dwell_sec=0.0,
                ladder=("xhttp-dual", "anytls", "hysteria2"),
            ),
            event_bus=bus,
        )
        runtime.daemon.circuits["xhttp-dual"].priority = 100
        runtime.daemon.circuits["anytls"].priority = 90
        runtime.daemon.circuits["hysteria2"].priority = 80
        runtime.daemon.active_carrier = "xhttp-dual"

        # Tier 1: KDN-XHTTP Dual-Path primary
        tier1_carrier = runtime.active_carrier
        p1 = (b"KDN-V238-T1-XHTTPDUAL" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s1 = await runtime.open_stream("subsys:echo", timeout=5.0)
        await s1.write(p1)
        e1 = await asyncio.wait_for(s1.readexactly(len(p1)), timeout=8.0)
        await s1.close()
        tier1_ok = e1 == p1

        # Tier 2: Cut XHTTP Dual-Path (asymmetric CDN uplink cut) -> auto-failover to KDN-AnyTLS
        await xhttp_sess.close()
        runtime.inject_fault(
            "xhttp-dual",
            reason="asymmetric_cdn_uplink_cut",
            dpi_rst=True,
            close_session=True,
        )
        tier2_carrier = runtime.active_carrier
        p2 = (b"KDN-V238-T2-ANYTLS-FP" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s2 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s2.write(p2)
        e2 = await asyncio.wait_for(s2.readexactly(len(p2)), timeout=10.0)
        await s2.close()
        tier2_ok = e2 == p2

        # Tier 3: Cut AnyTLS (TCP:443 cut) -> auto-failover to Hysteria 2 (Gecko + Brutal CC)
        await anytls_sess.close()
        runtime.inject_fault(
            "anytls",
            reason="tcp_443_total_block",
            dpi_rst=True,
            close_session=True,
        )
        tier3_carrier = runtime.active_carrier
        p3 = (b"KDN-V238-T3-HYSTERIA2" * ((payload_bytes // 21) + 1))[:payload_bytes]
        s3 = await runtime.open_stream("subsys:echo", timeout=8.0)
        await s3.write(p3)
        e3 = await asyncio.wait_for(s3.readexactly(len(p3)), timeout=10.0)
        await s3.close()
        tier3_ok = e3 == p3

        snap = runtime.snapshot()
        elapsed_ms = round((time.perf_counter() - t_start) * 1000.0, 2)
        passed = bool(
            tier1_ok
            and tier2_ok
            and tier3_ok
            and distinct_ports
            and tier1_carrier == "xhttp-dual"
            and tier2_carrier == "anytls"
            and tier3_carrier == "hysteria2"
            and snap["switch_count"] >= 2
        )
        return {
            "passed": passed,
            "elapsed_ms": elapsed_ms,
            "payload_bytes": payload_bytes,
            "preset": active_preset,
            "distinct_uplink_downlink_ports": distinct_ports,
            "xhttp_uplink_port": xhttp_srv.uplink_bound_port,
            "xhttp_downlink_port": xhttp_srv.downlink_bound_port,
            "tier1_carrier": tier1_carrier,
            "tier2_carrier": tier2_carrier,
            "tier3_carrier": tier3_carrier,
            "tier1_xhttp_dual_ok": tier1_ok,
            "tier2_anytls_ok": tier2_ok,
            "tier3_hysteria2_ok": tier3_ok,
            "anytls_waste_padding_bytes": anytls_cli._waste_bytes_sent,
            "switch_count": snap["switch_count"],
            "events_published": bus.published_count,
            "events": snap["recent_events"],
            "cli_hint": (
                f"kdn xhttp-failover-test --payload-bytes {payload_bytes} --preset {active_preset} "
                f"&& kdn xhttp-dual --mode synth --preset {active_preset}"
            ),
        }
    finally:
        if runtime is not None:
            await runtime.stop(close_sessions=True)
        await xhttp_srv.stop()
        await anytls_srv.stop()
        await hy2_srv.stop()
