"""
KDN Self-Healing Multi-Route Failover Daemon & Circuit-Breaker Watchdog
(`kdn.router.failover_daemon`)
=======================================================================

Continuously monitors covert KDN carriers (`quic-masque`, `splithttp`,
`amnezia-udp`, `fakehttp`, `dns-txt`, `dns-aaaa`, `mesh-3hop`) with a
per-carrier circuit-breaker state machine:

    CLOSED  ──(high RTT / single miss)──►  DEGRADED (evasion step-up)
      ▲                                        │
      │ (recovery_threshold OKs)               │ (failure_threshold / DPI RST)
      │                                        ▼
    HALF_OPEN ◄────(cooldown_sec elapsed)─── OPEN (quarantined)

Designed for sudden Iran NIN / Filternet escalations where QUIC/UDP or
international TCP:443 are abruptly severed: the daemon automatically escalates
DPI evasion profiles, rotates poisoned DNS resolvers, fails over down the
survival ladder without flapping (hysteresis dwell guard), and emits structured
events into KDN's Live Telemetry v3 SSE workbench.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple


class CircuitState(str, Enum):
    CLOSED = "CLOSED"
    DEGRADED = "DEGRADED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


DEFAULT_FAILOVER_LADDER: Tuple[str, ...] = (
    "quic-masque",
    "splithttp",
    "amnezia-udp",
    "fakehttp",
    "dns-txt",
    "dns-aaaa",
    "mesh-3hop",
)

NEXTGEN_FAILOVER_LADDER: Tuple[str, ...] = (
    "quic-masque",
    "xhttp-dual",
    "anytls",
    "shadowtls-v3",
    "hysteria2",
    "amneziawg-v2",
    "splithttp",
    "amnezia-udp",
    "fakehttp",
    "dns-txt",
    "dns-aaaa",
    "vaydns-noiz",
    "mesh-3hop",
)

CARRIER_DEFAULTS: Dict[str, Tuple[int, int]] = {
    # carrier -> (priority, stealth_score)
    "quic-masque": (100, 75),
    "splithttp": (90, 82),
    "xhttp-dual": (97, 95),
    "anytls": (96, 94),
    "shadowtls-v3": (95, 97),
    "hysteria2": (94, 88),
    "amneziawg-v2": (92, 91),
    "amnezia-udp": (85, 80),
    "fakehttp": (75, 92),
    "dns-txt": (60, 88),
    "dns-aaaa": (55, 90),
    "vaydns-noiz": (58, 95),
    "mesh-3hop": (40, 96),
}

EVASION_ESCALATION_PROFILES: Dict[str, Tuple[str, ...]] = {
    "quic-masque": ("rfc9298-pad", "grease-capsule", "dcid-rotate-aggressive"),
    "splithttp": ("sni-split", "tls-record-split", "wrong-seq-decoy"),
    "xhttp-dual": ("xhttp-packet-up-pad", "xhttp-dual-cdn-asymmetric", "xhttp-reality-dual-path"),
    "anytls": ("anytls-default-pad", "anytls-aggressive-iran-dpi", "anytls-max-stealth-decoy"),
    "shadowtls-v3": ("shadowtls-v3-strict-icloud", "shadowtls-v3-wildcard-authed", "shadowtls-v3-multi-sni-rotate"),
    "hysteria2": ("salamander-brutal", "gecko-brutal-port-hop", "gecko-masquerade-max"),
    "amneziawg-v2": ("awg2-cps-quic", "awg2-s1s4-dynamic-h1h4", "awg31-header-protection"),
    "amnezia-udp": ("junk-std", "junk-burst-high", "header-randomize"),
    "fakehttp": ("hls-aparat", "ws-upgrade-digikala", "chunk-jitter-high"),
    "dns-txt": ("vaydns-101b", "dns-resolver-rotate", "chinvat-bridge-nat"),
    "dns-aaaa": ("aaaa-poly-50b", "dns-resolver-rotate", "chinvat-bridge-nat"),
    "vaydns-noiz": ("vaydns-9rr-rotate", "noizdns-cover-jitter", "soar-tcp53-fallback"),
    "mesh-3hop": ("lan-multihop", "wifi-direct-p2p", "dtn-store-forward"),
}

DRILL_SCENARIOS: Tuple[str, ...] = (
    "iran-nin-escalation",
    "udp-quic-throttle",
    "dns-txt-block",
    "recovery-flap-guard",
    "total-blackout",
    "high-loss-cellular-blackout",
    "tls-in-tls-dpi-escalation",
    "asymmetric-cdn-dpi-escalation",
    "active-probe-tls-downgrade-escalation",
    "dns-only-rr-block-and-udp53-blackout",
)


@dataclass
class FailoverDaemonConfig:
    probe_interval_sec: float = 5.0
    failure_threshold: int = 3
    recovery_threshold: int = 2
    cooldown_sec: float = 30.0
    degraded_rtt_ms: float = 350.0
    max_rtt_ms: float = 2500.0
    hysteresis_min_dwell_sec: float = 10.0
    policy: str = "failover"  # "failover" | "fastest" | "stealth"
    ladder: Tuple[str, ...] = DEFAULT_FAILOVER_LADDER
    max_event_history: int = 200


@dataclass
class ProbeObservation:
    carrier: str
    ok: bool
    rtt_ms: Optional[float] = None
    error: Optional[str] = None
    dpi_rst_detected: bool = False
    dns_poisoned: bool = False


@dataclass
class CarrierCircuit:
    carrier: str
    priority: int = 50
    stealth_score: int = 50
    state: CircuitState = CircuitState.CLOSED
    ewma_rtt_ms: float = 40.0
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    trip_count: int = 0
    evasion_level: int = 0
    last_tripped_at: float = 0.0
    last_probe_at: float = 0.0
    last_error: Optional[str] = None

    @property
    def active_evasion(self) -> str:
        profiles = EVASION_ESCALATION_PROFILES.get(self.carrier, ("default",))
        idx = min(self.evasion_level, len(profiles) - 1)
        return profiles[idx]

    @property
    def is_routable(self) -> bool:
        return self.state in (CircuitState.CLOSED, CircuitState.DEGRADED)

    def composite_score(self, policy: str = "failover") -> float:
        if self.state == CircuitState.OPEN:
            return -1e9
        if self.state == CircuitState.HALF_OPEN:
            return -1e6
        degraded_penalty = 150.0 if self.state == CircuitState.DEGRADED else 0.0
        rtt = max(1.0, self.ewma_rtt_ms)
        if policy == "stealth":
            return (self.stealth_score * 10.0) - (rtt * 0.1) - degraded_penalty
        if policy == "fastest":
            return (10000.0 / rtt) + (self.priority * 0.5) - degraded_penalty
        # Default: strict priority failover with RTT tie-breaker
        return (self.priority * 10.0) - (rtt * 0.05) - degraded_penalty

    def to_dict(self) -> Dict[str, Any]:
        return {
            "carrier": self.carrier,
            "priority": self.priority,
            "stealth_score": self.stealth_score,
            "state": self.state.value,
            "routable": self.is_routable,
            "ewma_rtt_ms": round(self.ewma_rtt_ms, 2),
            "consecutive_failures": self.consecutive_failures,
            "consecutive_successes": self.consecutive_successes,
            "trip_count": self.trip_count,
            "evasion_level": self.evasion_level,
            "active_evasion": self.active_evasion,
            "last_error": self.last_error,
        }


@dataclass
class FailoverEvent:
    seq: int
    timestamp: float
    event_type: str
    carrier: str
    reason: str
    from_carrier: Optional[str] = None
    to_carrier: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "timestamp": round(self.timestamp, 3),
            "event_type": self.event_type,
            "carrier": self.carrier,
            "from_carrier": self.from_carrier,
            "to_carrier": self.to_carrier,
            "reason": self.reason,
            "details": self.details,
        }


class SelfHealingFailoverDaemon:
    """
    Autonomous circuit-breaker watchdog and multi-route failover controller.

    Can run deterministically step-by-step via `ingest_observation(...)` (ideal
    for offline blackout drills, unit tests, and AI MCP planning) or as a live
    async background loop via `start(probe_fn)` / `stop()`.
    """

    def __init__(
        self,
        config: Optional[FailoverDaemonConfig] = None,
        on_event: Optional[Callable[[FailoverEvent], None]] = None,
        now_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        self.config = config or FailoverDaemonConfig()
        self._on_event = on_event
        self._now_fn = now_fn or time.time
        self.circuits: Dict[str, CarrierCircuit] = {}
        for idx, carrier in enumerate(self.config.ladder):
            default_prio, default_stealth = CARRIER_DEFAULTS.get(
                carrier, (max(10, 100 - idx * 10), 70)
            )
            self.circuits[carrier] = CarrierCircuit(
                carrier=carrier,
                priority=default_prio,
                stealth_score=default_stealth,
            )

        self.active_carrier: Optional[str] = (
            self.config.ladder[0] if self.config.ladder else None
        )
        self._last_switch_at: float = 0.0
        self._event_seq: int = 0
        self.events: List[FailoverEvent] = []
        self.switch_count: int = 0
        self.evasion_escalations: int = 0
        self.recovery_events: int = 0
        self._task: Optional[asyncio.Task] = None
        self._running: bool = False

    def _emit(
        self,
        event_type: str,
        carrier: str,
        reason: str,
        now: float,
        from_carrier: Optional[str] = None,
        to_carrier: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> FailoverEvent:
        self._event_seq += 1
        ev = FailoverEvent(
            seq=self._event_seq,
            timestamp=now,
            event_type=event_type,
            carrier=carrier,
            reason=reason,
            from_carrier=from_carrier,
            to_carrier=to_carrier,
            details=details or {},
        )
        self.events.append(ev)
        if len(self.events) > self.config.max_event_history:
            self.events = self.events[-self.config.max_event_history :]
        if self._on_event is not None:
            self._on_event(ev)
        return ev

    def _escalate_evasion(self, circuit: CarrierCircuit, reason: str, now: float) -> None:
        profiles = EVASION_ESCALATION_PROFILES.get(circuit.carrier, ("default",))
        if circuit.evasion_level + 1 < len(profiles):
            prev = circuit.active_evasion
            circuit.evasion_level += 1
            self.evasion_escalations += 1
            self._emit(
                "EVASION_ESCALATED",
                circuit.carrier,
                reason,
                now=now,
                details={
                    "previous_profile": prev,
                    "new_profile": circuit.active_evasion,
                    "evasion_level": circuit.evasion_level,
                },
            )

    def advance_cooldowns(self, now: Optional[float] = None) -> List[str]:
        """Transitions any `OPEN` circuit whose cooldown has elapsed to `HALF_OPEN`."""
        ts = self._now_fn() if now is None else now
        transitioned: List[str] = []
        for circuit in self.circuits.values():
            if (
                circuit.state == CircuitState.OPEN
                and (ts - circuit.last_tripped_at) >= self.config.cooldown_sec
            ):
                circuit.state = CircuitState.HALF_OPEN
                circuit.consecutive_successes = 0
                transitioned.append(circuit.carrier)
                self._emit(
                    "CIRCUIT_HALF_OPEN",
                    circuit.carrier,
                    f"Cooldown ({self.config.cooldown_sec}s) elapsed; canary probing enabled",
                    now=ts,
                )
        return transitioned

    def ingest_observation(
        self, obs: ProbeObservation, now: Optional[float] = None
    ) -> Optional[str]:
        """
        Process one health probe observation, update the carrier's circuit breaker,
        escalate DPI evasion if needed, and re-evaluate active route selection.
        Returns the currently active carrier after processing.
        """
        ts = self._now_fn() if now is None else now
        self.advance_cooldowns(now=ts)

        if obs.carrier not in self.circuits:
            prio, stealth = CARRIER_DEFAULTS.get(obs.carrier, (50, 70))
            self.circuits[obs.carrier] = CarrierCircuit(
                carrier=obs.carrier, priority=prio, stealth_score=stealth
            )
        circuit = self.circuits[obs.carrier]
        circuit.last_probe_at = ts

        if obs.ok and not obs.dpi_rst_detected and not obs.dns_poisoned:
            rtt = obs.rtt_ms if obs.rtt_ms is not None else circuit.ewma_rtt_ms
            if rtt > self.config.max_rtt_ms:
                # Treat extreme latency above max_rtt_ms as a soft failure
                obs = ProbeObservation(
                    carrier=obs.carrier,
                    ok=False,
                    rtt_ms=rtt,
                    error=f"RTT {rtt:.1f}ms exceeded max_rtt_ms ({self.config.max_rtt_ms}ms)",
                )
            else:
                circuit.ewma_rtt_ms = 0.7 * circuit.ewma_rtt_ms + 0.3 * rtt
                circuit.consecutive_failures = 0
                circuit.consecutive_successes += 1
                circuit.last_error = None

                if circuit.state == CircuitState.HALF_OPEN:
                    if circuit.consecutive_successes >= self.config.recovery_threshold:
                        circuit.state = CircuitState.CLOSED
                        self.recovery_events += 1
                        self._emit(
                            "CIRCUIT_RECOVERED",
                            circuit.carrier,
                            f"Passed {circuit.consecutive_successes} consecutive canary probes",
                            now=ts,
                            details={"ewma_rtt_ms": round(circuit.ewma_rtt_ms, 2)},
                        )
                elif rtt >= self.config.degraded_rtt_ms:
                    if circuit.state != CircuitState.DEGRADED:
                        circuit.state = CircuitState.DEGRADED
                        self._emit(
                            "DEGRADED",
                            circuit.carrier,
                            f"Elevated RTT {rtt:.1f}ms >= {self.config.degraded_rtt_ms}ms",
                            now=ts,
                            details={"rtt_ms": round(rtt, 2)},
                        )
                    self._escalate_evasion(circuit, "Elevated latency / throttling detected", ts)
                else:
                    if circuit.state == CircuitState.DEGRADED:
                        circuit.state = CircuitState.CLOSED
                        self.recovery_events += 1
                        self._emit(
                            "CIRCUIT_RECOVERED",
                            circuit.carrier,
                            f"RTT normalized to {rtt:.1f}ms",
                            now=ts,
                        )
                return self._reconcile_active_route(ts)

        # Failure path (or DPI RST / DNS poisoning)
        circuit.consecutive_successes = 0
        circuit.consecutive_failures += 1
        circuit.last_error = obs.error or (
            "DPI TCP RST injection detected"
            if obs.dpi_rst_detected
            else ("DNS poisoning detected" if obs.dns_poisoned else "Probe failed")
        )

        # Escalate evasion immediately on DPI RST or DNS poisoning
        if obs.dpi_rst_detected:
            self._escalate_evasion(circuit, "DPI TCP RST detected on carrier", ts)
        elif obs.dns_poisoned:
            self._escalate_evasion(circuit, "Domestic DNS resolver poisoning detected", ts)
        elif circuit.consecutive_failures == 1:
            self._escalate_evasion(circuit, "First probe failure; stepping up evasion", ts)

        # Trip immediately on DPI RST / DNS poisoning or once failure_threshold is reached
        should_trip = (
            obs.dpi_rst_detected
            or obs.dns_poisoned
            or circuit.state == CircuitState.HALF_OPEN
            or circuit.consecutive_failures >= self.config.failure_threshold
        )

        if should_trip:
            if circuit.state != CircuitState.OPEN:
                circuit.state = CircuitState.OPEN
                circuit.trip_count += 1
                circuit.last_tripped_at = ts
                self._emit(
                    "CIRCUIT_OPEN",
                    circuit.carrier,
                    circuit.last_error,
                    now=ts,
                    details={
                        "consecutive_failures": circuit.consecutive_failures,
                        "trip_count": circuit.trip_count,
                        "dpi_rst": obs.dpi_rst_detected,
                        "dns_poisoned": obs.dns_poisoned,
                    },
                )
        elif circuit.state == CircuitState.CLOSED:
            circuit.state = CircuitState.DEGRADED
            self._emit(
                "DEGRADED",
                circuit.carrier,
                f"Probe miss ({circuit.consecutive_failures}/{self.config.failure_threshold}): {circuit.last_error}",
                now=ts,
            )

        return self._reconcile_active_route(ts)

    def select_best_carrier(self) -> Optional[str]:
        routable = [c for c in self.circuits.values() if c.is_routable]
        if not routable:
            return None
        routable.sort(
            key=lambda c: c.composite_score(self.config.policy),
            reverse=True,
        )
        return routable[0].carrier

    def _reconcile_active_route(self, now: float) -> Optional[str]:
        best = self.select_best_carrier()
        if best is None:
            if self.active_carrier is not None:
                prev = self.active_carrier
                self.active_carrier = None
                self._emit(
                    "ALL_ROUTES_EXHAUSTED",
                    prev,
                    "All configured carriers tripped; waiting for cooldown or off-grid DTN mesh",
                    now=now,
                    from_carrier=prev,
                    to_carrier=None,
                )
            return None

        if self.active_carrier is None:
            self.active_carrier = best
            self._last_switch_at = now
            self.switch_count += 1
            self._emit(
                "FAILOVER_SWITCH",
                best,
                "Selected best available routable carrier",
                now=now,
                from_carrier=None,
                to_carrier=best,
            )
            return best

        if best == self.active_carrier:
            return best

        current = self.circuits.get(self.active_carrier)
        current_broken = current is None or not current.is_routable
        current_degraded = current is not None and current.state == CircuitState.DEGRADED
        dwell_elapsed = (now - self._last_switch_at) >= self.config.hysteresis_min_dwell_sec

        # Fail over immediately if current route is broken/degraded; otherwise respect hysteresis dwell
        if current_broken or current_degraded or dwell_elapsed:
            prev = self.active_carrier
            self.active_carrier = best
            self._last_switch_at = now
            self.switch_count += 1
            reason = (
                f"Immediate failover: {prev} tripped ({current.state.value if current else 'MISSING'})"
                if current_broken
                else (
                    f"Degraded failover: {prev} degraded, promoting healthier {best}"
                    if current_degraded
                    else f"Hysteresis dwell elapsed; promoting higher-ranked {best}"
                )
            )
            self._emit(
                "FAILOVER_SWITCH",
                best,
                reason,
                now=now,
                from_carrier=prev,
                to_carrier=best,
                details={"policy": self.config.policy},
            )
        return self.active_carrier

    async def probe_once(
        self,
        probe_fn: Callable[[str], Awaitable[ProbeObservation]],
    ) -> Dict[str, Any]:
        """Run one async probe cycle across all configured carriers."""
        now = self._now_fn()
        self.advance_cooldowns(now=now)
        targets = [
            name
            for name, c in self.circuits.items()
            if c.state != CircuitState.OPEN
        ]
        if targets:
            observations = await asyncio.gather(*(probe_fn(c) for c in targets))
            for obs in observations:
                self.ingest_observation(obs, now=self._now_fn())
        return self.snapshot()

    def start(
        self,
        probe_fn: Callable[[str], Awaitable[ProbeObservation]],
    ) -> None:
        if self._task is None or self._task.done():
            self._running = True
            self._task = asyncio.create_task(self._run_loop(probe_fn))

    async def _run_loop(
        self,
        probe_fn: Callable[[str], Awaitable[ProbeObservation]],
    ) -> None:
        while self._running:
            await self.probe_once(probe_fn)
            await asyncio.sleep(self.config.probe_interval_sec)

    async def stop(self) -> None:
        self._running = False
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    def snapshot(self) -> Dict[str, Any]:
        routable_count = sum(1 for c in self.circuits.values() if c.is_routable)
        open_count = sum(1 for c in self.circuits.values() if c.state == CircuitState.OPEN)
        return {
            "policy": self.config.policy,
            "active_carrier": self.active_carrier,
            "active_evasion": (
                self.circuits[self.active_carrier].active_evasion
                if self.active_carrier and self.active_carrier in self.circuits
                else None
            ),
            "total_carriers": len(self.circuits),
            "routable_carriers": routable_count,
            "open_circuits": open_count,
            "switch_count": self.switch_count,
            "evasion_escalations": self.evasion_escalations,
            "recovery_events": self.recovery_events,
            "circuits": {name: c.to_dict() for name, c in self.circuits.items()},
            "recent_events": [e.to_dict() for e in self.events[-20:]],
        }


def run_failover_drill(
    scenario: str = "iran-nin-escalation",
    config: Optional[FailoverDaemonConfig] = None,
) -> Dict[str, Any]:
    """
    Execute a deterministic, cross-platform outage failover drill to verify
    circuit-breaker transitions, DPI evasion escalation, DNS resolver rotation,
    hysteresis anti-flapping, and automatic recovery.
    """
    if scenario not in DRILL_SCENARIOS:
        raise ValueError(f"Unknown drill scenario '{scenario}'. Valid: {DRILL_SCENARIOS}")

    cfg = config or FailoverDaemonConfig(
        failure_threshold=2,
        recovery_threshold=2,
        cooldown_sec=30.0,
        hysteresis_min_dwell_sec=10.0,
    )
    t = 1000.0
    if scenario in ("high-loss-cellular-blackout", "tls-in-tls-dpi-escalation", "asymmetric-cdn-dpi-escalation", "active-probe-tls-downgrade-escalation", "dns-only-rr-block-and-udp53-blackout") and cfg.ladder == DEFAULT_FAILOVER_LADDER:
        cfg = FailoverDaemonConfig(
            probe_interval_sec=cfg.probe_interval_sec,
            failure_threshold=cfg.failure_threshold,
            recovery_threshold=cfg.recovery_threshold,
            cooldown_sec=cfg.cooldown_sec,
            degraded_rtt_ms=cfg.degraded_rtt_ms,
            max_rtt_ms=cfg.max_rtt_ms,
            hysteresis_min_dwell_sec=cfg.hysteresis_min_dwell_sec,
            policy=cfg.policy,
            ladder=NEXTGEN_FAILOVER_LADDER,
            max_event_history=cfg.max_event_history,
        )
    daemon = SelfHealingFailoverDaemon(config=cfg, now_fn=lambda: t)
    initial_carrier = daemon.active_carrier

    if scenario == "iran-nin-escalation":
        # Phase 1: Baseline healthy QUIC/MASQUE
        daemon.ingest_observation(ProbeObservation("quic-masque", ok=True, rtt_ms=34.0), now=t)
        # Phase 2: Sudden NIN cut -> DPI RST hits QUIC, SplitHTTP, AmneziaUDP
        t += 5.0
        daemon.ingest_observation(
            ProbeObservation("quic-masque", ok=False, dpi_rst_detected=True, error="QUIC blocked by NIN"),
            now=t,
        )
        daemon.ingest_observation(
            ProbeObservation("splithttp", ok=False, dpi_rst_detected=True, error="Intl TCP:443 RST"),
            now=t + 0.5,
        )
        daemon.ingest_observation(
            ProbeObservation("amnezia-udp", ok=False, dpi_rst_detected=True, error="Intl UDP blackholed"),
            now=t + 1.0,
        )
        # Domestic FakeHTTP survives!
        daemon.ingest_observation(ProbeObservation("fakehttp", ok=True, rtt_ms=62.0), now=t + 1.5)
        # Phase 3: Domestic relay throttled -> fails over to VayDNS TXT
        t += 12.0
        daemon.ingest_observation(ProbeObservation("fakehttp", ok=False, error="Domestic relay timeout"), now=t)
        daemon.ingest_observation(ProbeObservation("fakehttp", ok=False, error="Domestic relay timeout"), now=t + 1.0)
        daemon.ingest_observation(ProbeObservation("dns-txt", ok=True, rtt_ms=145.0), now=t + 1.5)
        # Phase 4: After cooldown, FakeHTTP recovers via canary probes and reclaims active route
        t += cfg.cooldown_sec + 2.0
        daemon.ingest_observation(ProbeObservation("fakehttp", ok=True, rtt_ms=55.0), now=t)
        daemon.ingest_observation(ProbeObservation("fakehttp", ok=True, rtt_ms=48.0), now=t + 2.0)

    elif scenario == "udp-quic-throttle":
        daemon.ingest_observation(ProbeObservation("quic-masque", ok=True, rtt_ms=420.0), now=t)
        t += 5.0
        daemon.ingest_observation(ProbeObservation("quic-masque", ok=False, error="UDP 443 throttled"), now=t)
        daemon.ingest_observation(ProbeObservation("quic-masque", ok=False, error="UDP 443 throttled"), now=t + 1.0)
        daemon.ingest_observation(ProbeObservation("splithttp", ok=True, rtt_ms=78.0), now=t + 2.0)

    elif scenario == "dns-txt-block":
        # Start directly at DNS-only survival
        for c in ("quic-masque", "splithttp", "amnezia-udp", "fakehttp"):
            daemon.ingest_observation(ProbeObservation(c, ok=False, dpi_rst_detected=True), now=t)
        t += 5.0
        daemon.ingest_observation(
            ProbeObservation("dns-txt", ok=False, dns_poisoned=True, error="10.10.34.34 sinkhole"),
            now=t,
        )
        daemon.ingest_observation(ProbeObservation("dns-aaaa", ok=True, rtt_ms=190.0), now=t + 1.0)

    elif scenario == "recovery-flap-guard":
        daemon.ingest_observation(
            ProbeObservation("quic-masque", ok=False, dpi_rst_detected=True), now=t
        )
        daemon.ingest_observation(ProbeObservation("splithttp", ok=True, rtt_ms=65.0), now=t + 1.0)
        # Advance past cooldown so quic-masque enters HALF_OPEN, pass ONLY 1 probe (below recovery_threshold=2)
        t += cfg.cooldown_sec + 1.0
        daemon.ingest_observation(ProbeObservation("quic-masque", ok=True, rtt_ms=30.0), now=t)
        # Second probe fails -> must immediately re-open without flapping splithttp!
        daemon.ingest_observation(ProbeObservation("quic-masque", ok=False, error="Flap drop"), now=t + 1.0)

    elif scenario == "total-blackout":
        for c in ("quic-masque", "splithttp", "amnezia-udp", "fakehttp", "dns-txt", "dns-aaaa"):
            daemon.ingest_observation(
                ProbeObservation(c, ok=False, dpi_rst_detected=True, error="Total RF / ISP cut"),
                now=t,
            )
        daemon.ingest_observation(ProbeObservation("mesh-3hop", ok=True, rtt_ms=28.0), now=t + 1.0)

    elif scenario == "high-loss-cellular-blackout":
        # Phase 1: Standard QUIC/MASQUE & TCP SplitHTTP hit NAT reassembly + 6-packet graylist cut
        daemon.ingest_observation(
            ProbeObservation("quic-masque", ok=False, dpi_rst_detected=True, error="QUIC Initial dropped"),
            now=t,
        )
        daemon.ingest_observation(
            ProbeObservation("splithttp", ok=False, dpi_rst_detected=True, error="TCP NAT reassembly 6-pkt cap"),
            now=t + 0.5,
        )
        daemon.ingest_observation(
            ProbeObservation("xhttp-dual", ok=False, dpi_rst_detected=True, error="TCP NAT reassembly 6-pkt cap"),
            now=t + 0.55,
        )
        daemon.ingest_observation(
            ProbeObservation("anytls", ok=False, dpi_rst_detected=True, error="TCP NAT reassembly 6-pkt cap"),
            now=t + 0.6,
        )
        daemon.ingest_observation(
            ProbeObservation("shadowtls-v3", ok=False, dpi_rst_detected=True, error="TCP NAT reassembly 6-pkt cap"),
            now=t + 0.65,
        )
        # Phase 2: Hysteria 2 (Gecko + Brutal CC) takes over under high cellular jitter, escalating evasion
        daemon.ingest_observation(ProbeObservation("hysteria2", ok=True, rtt_ms=410.0), now=t + 1.0)
        # Phase 3: Sudden UDP port-range block hits Hysteria 2 -> fails over to AmneziaWG 2.0/3.1 CPS
        t += 12.0
        daemon.ingest_observation(
            ProbeObservation("hysteria2", ok=False, dpi_rst_detected=True, error="UDP port range blocked"),
            now=t,
        )
        daemon.ingest_observation(ProbeObservation("amneziawg-v2", ok=True, rtt_ms=72.0), now=t + 1.0)

    elif scenario == "tls-in-tls-dpi-escalation":
        # Phase 1: QUIC/MASQUE & SplitHTTP hit TLS-in-TLS length-pattern DPI classifier
        daemon.ingest_observation(
            ProbeObservation("quic-masque", ok=False, dpi_rst_detected=True, error="QUIC blocked"),
            now=t,
        )
        daemon.ingest_observation(
            ProbeObservation("xhttp-dual", ok=False, dpi_rst_detected=True, error="TLS-in-TLS fingerprint RST"),
            now=t + 0.4,
        )
        daemon.ingest_observation(
            ProbeObservation("splithttp", ok=False, dpi_rst_detected=True, error="TLS-in-TLS fingerprint RST"),
            now=t + 0.5,
        )
        # Phase 2: KDN-AnyTLS absorbs traffic with aggressive padding scheme & escalates evasion under jitter
        daemon.ingest_observation(ProbeObservation("anytls", ok=True, rtt_ms=395.0), now=t + 1.0)
        # Phase 3: Sudden international TCP:443 cut hits AnyTLS -> fails over to Hysteria 2 (Gecko + Brutal CC)
        t += 12.0
        daemon.ingest_observation(
            ProbeObservation("anytls", ok=False, dpi_rst_detected=True, error="Intl TCP:443 blackholed"),
            now=t,
        )
        daemon.ingest_observation(
            ProbeObservation("shadowtls-v3", ok=False, dpi_rst_detected=True, error="Intl TCP:443 blackholed"),
            now=t + 0.2,
        )
        daemon.ingest_observation(ProbeObservation("hysteria2", ok=True, rtt_ms=68.0), now=t + 1.0)

    elif scenario == "asymmetric-cdn-dpi-escalation":
        # Phase 1: QUIC/MASQUE blocked -> KDN-XHTTP Dual-Path takes over with separated uplink/downlink CDNs
        daemon.ingest_observation(
            ProbeObservation("quic-masque", ok=False, dpi_rst_detected=True, error="QUIC blocked"),
            now=t,
        )
        # Phase 2: KDN-XHTTP Dual-Path absorbs traffic under asymmetric CDN jitter, escalating evasion
        daemon.ingest_observation(ProbeObservation("xhttp-dual", ok=True, rtt_ms=405.0), now=t + 1.0)
        # Phase 3: Sudden CDN uplink cut hits XHTTP Dual-Path -> fails over to AnyTLS
        t += 12.0
        daemon.ingest_observation(
            ProbeObservation("xhttp-dual", ok=False, dpi_rst_detected=True, error="CDN uplink SNI cut"),
            now=t,
        )
        daemon.ingest_observation(ProbeObservation("anytls", ok=True, rtt_ms=92.0), now=t + 1.0)
        # Phase 4: International TCP:443 cut hits AnyTLS & ShadowTLS -> fails over to Hysteria 2 (Gecko + Brutal CC)
        t += 12.0
        daemon.ingest_observation(
            ProbeObservation("anytls", ok=False, dpi_rst_detected=True, error="Intl TCP:443 blackholed"),
            now=t,
        )
        daemon.ingest_observation(
            ProbeObservation("shadowtls-v3", ok=False, dpi_rst_detected=True, error="Intl TCP:443 blackholed"),
            now=t + 0.2,
        )
        daemon.ingest_observation(ProbeObservation("hysteria2", ok=True, rtt_ms=68.0), now=t + 1.0)

    elif scenario == "active-probe-tls-downgrade-escalation":
        # Phase 1: Active DPI probing & self-signed cert fingerprinting kill QUIC, XHTTP-Dual, and AnyTLS
        daemon.ingest_observation(
            ProbeObservation("quic-masque", ok=False, dpi_rst_detected=True, error="QUIC blocked"),
            now=t,
        )
        daemon.ingest_observation(
            ProbeObservation("xhttp-dual", ok=False, dpi_rst_detected=True, error="Active probe cert mismatch"),
            now=t + 0.3,
        )
        daemon.ingest_observation(
            ProbeObservation("anytls", ok=False, dpi_rst_detected=True, error="Active probe & TLS 1.2 downgrade trap"),
            now=t + 0.6,
        )
        # Phase 2: KDN-ShadowTLS v3 hijacks real TLS 1.3 handshake & escalates evasion under jitter
        daemon.ingest_observation(ProbeObservation("shadowtls-v3", ok=True, rtt_ms=400.0), now=t + 1.0)
        # Phase 3: Sudden international TCP:443 cut hits ShadowTLS v3 -> fails over to Hysteria 2 (Gecko + Brutal CC)
        t += 12.0
        daemon.ingest_observation(
            ProbeObservation("shadowtls-v3", ok=False, dpi_rst_detected=True, error="Intl TCP:443 blackholed"),
            now=t,
        )
        daemon.ingest_observation(ProbeObservation("hysteria2", ok=True, rtt_ms=66.0), now=t + 1.0)

    elif scenario == "dns-only-rr-block-and-udp53-blackout":
        # Phase 1: Total NIN blackout kills all TCP/UDP/HTTP carriers plus legacy TXT & AAAA DNS tunnels
        for idx, c in enumerate((
            "quic-masque",
            "xhttp-dual",
            "anytls",
            "shadowtls-v3",
            "hysteria2",
            "amneziawg-v2",
            "splithttp",
            "amnezia-udp",
            "fakehttp",
        )):
            daemon.ingest_observation(
                ProbeObservation(c, ok=False, dpi_rst_detected=True, error="NIN blackout: international IP cut"),
                now=t + idx * 0.1,
            )
        daemon.ingest_observation(
            ProbeObservation("dns-txt", ok=False, dns_poisoned=True, error="TXT RR blocked by DPI"),
            now=t + 1.0,
        )
        daemon.ingest_observation(
            ProbeObservation("dns-aaaa", ok=False, dns_poisoned=True, error="10.10.34.34 DNS sinkhole"),
            now=t + 1.2,
        )
        # Phase 2: KDN-VayDNS v2 / NoizDNS takes over on surviving RR (SRV) under elevated UDP/53 jitter -> escalates evasion
        daemon.ingest_observation(ProbeObservation("vaydns-noiz", ok=True, rtt_ms=425.0), now=t + 2.0)
        # Phase 3: UDP/53 blackout triggers Soar RFC 1035 TCP/53 fallback stabilization
        t += 12.0
        daemon.ingest_observation(ProbeObservation("vaydns-noiz", ok=True, rtt_ms=138.0), now=t)

    snap = daemon.snapshot()
    cli_map = {
        "quic-masque": "kdn up --carrier quic-masque",
        "splithttp": "kdn up --carrier splithttp",
        "xhttp-dual": "kdn xhttp-dual --mode synth --preset cdn-asymmetric-iran",
        "anytls": "kdn anytls --mode synth --padding-preset aggressive-iran-dpi",
        "shadowtls-v3": "kdn up --carrier shadowtls-v3 --sni gateway.icloud.com --strict-mode",
        "hysteria2": "kdn hy2 --mode synth --obfs gecko --up-mbps 50 --down-mbps 100",
        "amneziawg-v2": "kdn awg2 --mode synth --version awg-3.1 --cps-preset quic_initial",
        "amnezia-udp": "kdn up --carrier amnezia-udp",
        "fakehttp": "kdn up --carrier fakehttp --spoof-host cdn.aparat.com",
        "dns-txt": "kdn up --carrier dns",
        "dns-aaaa": "kdn up --carrier dns --record-type AAAA",
        "vaydns-noiz": "kdn up --carrier vaydns-noiz --preset iran-nin-survival --tcp-fallback",
        "mesh-3hop": "kdn mesh start --discover --dtn-spool",
    }
    return {
        "scenario": scenario,
        "initial_carrier": initial_carrier,
        "final_carrier": snap["active_carrier"],
        "final_evasion": snap["active_evasion"],
        "switch_count": snap["switch_count"],
        "evasion_escalations": snap["evasion_escalations"],
        "recovery_events": snap["recovery_events"],
        "routable_carriers": snap["routable_carriers"],
        "open_circuits": snap["open_circuits"],
        "recommended_cli": cli_map.get(snap["active_carrier"] or "", "kdn probe"),
        "circuits": snap["circuits"],
        "timeline": [e.to_dict() for e in daemon.events],
    }
