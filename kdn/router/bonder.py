"""
KDN Multi-Route Bonder & Weighted Bandwidth Striping Router (`kdn.router.bonder`)
=================================================================================

Manages multiple simultaneous covert `CarrierSession`s (e.g., FakeHTTP + AmneziaUDP +
QUIC/MASQUE + Multi-Resolver DNS + Multi-Hop Mesh) as a single resilient virtual egress
fabric with **active weighted bandwidth striping** and **anti-DPI per-carrier volume caps**.

Routing Policies:
- `failover`: Always picks the highest-priority healthy carrier; instantly fails over on drop.
- `fastest` / `race`: Picks the carrier with lowest EWMA RTT and highest health score.
- `round-robin`: Equal-share round-robin across all healthy carriers.
- `bond` / `weighted-bond`: Smooth Weighted Round-Robin (SWRR) scaled by static weight,
  EWMA RTT, and optional per-carrier anti-DPI volume caps so no single carrier triggers
  per-IP volume throttling (e.g., Iran Filternet per-flow throttling thresholds).
- `stealth`: Prefers carriers marked low-profile (e.g., FakeHTTP or Mesh) over noisy carriers.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from kdn.carriers.base import CarrierSession
from kdn.mux import MuxStream


@dataclass
class RouteEntry:
    session: CarrierSession
    priority: int = 100
    weight: int = 1
    stealth_score: int = 50  # 0..100 (higher = stealthier)
    failures: int = 0
    last_used: float = 0.0
    max_volume_bytes: Optional[int] = None  # Optional anti-DPI per-carrier volume cap
    dispatched_bytes: int = 0
    dispatched_chunks: int = 0
    _swrr_current: float = 0.0

    @property
    def is_healthy(self) -> bool:
        return not self.session.closed and self.session.metrics.healthy

    @property
    def volume_cap_reached(self) -> bool:
        return self.max_volume_bytes is not None and self.dispatched_bytes >= self.max_volume_bytes

    @property
    def effective_weight(self) -> float:
        """
        RTT-adaptive effective weight for smooth weighted striping:
        scales static `weight` inversely with EWMA RTT and penalizes recent failures.
        """
        if not self.is_healthy:
            return 0.0
        rtt = max(5.0, float(self.session.metrics.ewma_rtt_ms or 50.0))
        rtt_factor = min(3.0, max(0.25, 50.0 / rtt))
        failure_penalty = 1.0 / (1.0 + self.failures)
        return max(0.1, float(self.weight) * rtt_factor * failure_penalty)

    @property
    def composite_score(self) -> float:
        if not self.is_healthy:
            return -1e9
        rtt = max(1.0, self.session.metrics.ewma_rtt_ms)
        penalty = self.failures * 25.0
        return (1000.0 / rtt) * self.weight + (self.priority * 0.5) - penalty


@dataclass
class StripedTransferResult:
    """Detailed telemetry and reassembled payload from a multi-carrier striped transfer."""

    total_bytes: int
    chunk_size: int
    total_chunks: int
    elapsed_ms: float
    aggregate_kbps: float
    carriers_used: List[str]
    per_carrier_chunks: Dict[str, int]
    per_carrier_bytes: Dict[str, int]
    failover_retries: int
    payload_verified: bool
    reassembled_bytes: bytes = field(default=b"", repr=False)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_bytes": self.total_bytes,
            "chunk_size": self.chunk_size,
            "total_chunks": self.total_chunks,
            "elapsed_ms": round(self.elapsed_ms, 2),
            "aggregate_kbps": round(self.aggregate_kbps, 2),
            "carriers_used": list(self.carriers_used),
            "per_carrier_chunks": dict(self.per_carrier_chunks),
            "per_carrier_bytes": dict(self.per_carrier_bytes),
            "failover_retries": self.failover_retries,
            "payload_verified": self.payload_verified,
        }


class MultiRouteBonder:
    """
    Combines 1..N heterogeneous KDN carriers into one unified stream dialer and
    weighted bandwidth striper with automatic failover, anti-DPI volume caps,
    RTT health probing, and telemetry export for Local AI / GUI.
    """

    def __init__(self, policy: str = "fastest") -> None:
        self.policy = policy
        self._routes: Dict[str, RouteEntry] = {}
        self._rr_cursor: int = 0
        self._health_task: Optional[asyncio.Task] = None
        self._running = False
        self.total_striped_chunks: int = 0
        self.total_striped_bytes: int = 0
        self.total_failover_retries: int = 0

    def add_route(
        self,
        session: CarrierSession,
        priority: int = 100,
        weight: int = 1,
        stealth_score: int = 50,
        max_volume_bytes: Optional[int] = None,
    ) -> None:
        self._routes[session.carrier_id] = RouteEntry(
            session=session,
            priority=priority,
            weight=weight,
            stealth_score=stealth_score,
            max_volume_bytes=max_volume_bytes,
        )

    def remove_route(self, carrier_id: str) -> None:
        self._routes.pop(carrier_id, None)

    def healthy_routes(self) -> List[RouteEntry]:
        return [r for r in self._routes.values() if r.is_healthy]

    def reset_volume_budgets(self) -> None:
        """Reset per-carrier dispatched byte counters when a new shaping window begins."""
        for entry in self._routes.values():
            entry.dispatched_bytes = 0

    def _select_smooth_weighted(self, candidates: List[RouteEntry]) -> RouteEntry:
        """
        Nginx-style Smooth Weighted Round-Robin (SWRR) using `effective_weight`,
        respecting `max_volume_bytes` anti-DPI caps (soft-resetting if all routes hit cap).
        """
        eligible = [r for r in candidates if not r.volume_cap_reached]
        if not eligible:
            # All healthy routes exhausted their anti-DPI window; start a fresh window
            for r in candidates:
                r.dispatched_bytes = 0
            eligible = candidates

        total_w = 0.0
        best: Optional[RouteEntry] = None
        for r in sorted(eligible, key=lambda x: x.session.carrier_id):
            w = r.effective_weight
            r._swrr_current += w
            total_w += w
            if best is None or r._swrr_current > best._swrr_current:
                best = r

        assert best is not None
        best._swrr_current -= total_w
        return best

    def select_route(self) -> RouteEntry:
        candidates = self.healthy_routes()
        if not candidates:
            raise ConnectionError("No healthy KDN carrier routes available")

        if self.policy == "failover":
            return sorted(candidates, key=lambda r: (-r.priority, r.session.metrics.ewma_rtt_ms))[0]

        if self.policy == "stealth":
            return sorted(candidates, key=lambda r: (-r.stealth_score, r.session.metrics.ewma_rtt_ms))[0]

        if self.policy == "round-robin":
            ordered = sorted(candidates, key=lambda r: r.session.carrier_id)
            chosen = ordered[self._rr_cursor % len(ordered)]
            self._rr_cursor = (self._rr_cursor + 1) % len(ordered)
            return chosen

        if self.policy in ("bond", "weighted-bond", "adaptive-stripe"):
            return self._select_smooth_weighted(candidates)

        # Default: "fastest" / composite score
        return sorted(candidates, key=lambda r: r.composite_score, reverse=True)[0]

    async def open_stream(self, target_spec: str, timeout: float = 15.0) -> MuxStream:
        """
        Opens a multiplexed stream to `target_spec`, automatically failing over across
        backup carriers if the selected primary route errors out.
        """
        candidates = self.healthy_routes()
        if not candidates:
            raise ConnectionError("No healthy KDN carrier routes available")

        primary = self.select_route()
        ordered = [primary] + [r for r in candidates if r.session.carrier_id != primary.session.carrier_id]

        last_err: Optional[Exception] = None
        for entry in ordered:
            try:
                entry.last_used = time.time()
                stream = await entry.session.open_stream(target_spec, timeout=timeout)
                entry.failures = 0
                return stream
            except Exception as exc:
                entry.failures += 1
                last_err = exc
                continue

        raise ConnectionError(f"All {len(ordered)} KDN routes failed for {target_spec}: {last_err}")

    async def striped_echo_transfer(
        self,
        payload: bytes,
        chunk_size: int = 512,
        target_spec: str = "subsys:echo",
        max_concurrency: int = 6,
        timeout: float = 10.0,
    ) -> StripedTransferResult:
        """
        Actively stripe `payload` across all healthy carriers concurrently using Smooth
        Weighted Round-Robin (`weighted-bond`), reassemble echoed chunks strictly in order
        (`0..N-1`), and transparently retry any chunk on a surviving carrier if a route fails.
        """
        if not payload:
            return StripedTransferResult(
                total_bytes=0,
                chunk_size=chunk_size,
                total_chunks=0,
                elapsed_ms=0.0,
                aggregate_kbps=0.0,
                carriers_used=[],
                per_carrier_chunks={},
                per_carrier_bytes={},
                failover_retries=0,
                payload_verified=True,
                reassembled_bytes=b"",
            )

        step = max(32, int(chunk_size))
        slices: List[Tuple[int, bytes]] = [
            (idx, payload[off : off + step])
            for idx, off in enumerate(range(0, len(payload), step))
        ]

        t0 = time.monotonic()
        sem = asyncio.Semaphore(max(1, int(max_concurrency)))
        reassembled: Dict[int, bytes] = {}
        per_carrier_chunks: Dict[str, int] = {}
        per_carrier_bytes: Dict[str, int] = {}
        retries = 0

        async def _send_slice(idx: int, data: bytes) -> None:
            nonlocal retries
            async with sem:
                candidates = self.healthy_routes()
                if not candidates:
                    raise ConnectionError("No healthy KDN carrier routes available for striping")
                primary = self._select_smooth_weighted(candidates)
                ordered = [primary] + [
                    r for r in candidates if r.session.carrier_id != primary.session.carrier_id
                ]
                last_err: Optional[Exception] = None
                for attempt, entry in enumerate(ordered):
                    if attempt > 0:
                        retries += 1
                        self.total_failover_retries += 1
                    try:
                        entry.last_used = time.time()
                        stream = await entry.session.open_stream(target_spec, timeout=timeout)
                        try:
                            await stream.write(data)
                            echoed = await asyncio.wait_for(stream.readexactly(len(data)), timeout=timeout)
                        finally:
                            await stream.close()
                        if echoed != data:
                            raise IOError(f"Chunk {idx} echo mismatch on {entry.session.carrier_id}")
                        entry.failures = 0
                        entry.dispatched_bytes += len(data)
                        entry.dispatched_chunks += 1
                        self.total_striped_chunks += 1
                        self.total_striped_bytes += len(data)
                        cid = entry.session.carrier_type
                        per_carrier_chunks[cid] = per_carrier_chunks.get(cid, 0) + 1
                        per_carrier_bytes[cid] = per_carrier_bytes.get(cid, 0) + len(data)
                        reassembled[idx] = echoed
                        return
                    except Exception as exc:
                        entry.failures += 1
                        last_err = exc
                        continue
                raise ConnectionError(f"Striped chunk {idx} failed across all routes: {last_err}")

        await asyncio.gather(*(_send_slice(idx, chunk) for idx, chunk in slices))

        elapsed_ms = max(0.01, (time.monotonic() - t0) * 1000.0)
        joined = b"".join(reassembled[i] for i in range(len(slices)))
        kbps = (len(payload) * 8.0) / elapsed_ms  # bits / ms == kbps

        return StripedTransferResult(
            total_bytes=len(payload),
            chunk_size=step,
            total_chunks=len(slices),
            elapsed_ms=elapsed_ms,
            aggregate_kbps=kbps,
            carriers_used=sorted(per_carrier_chunks.keys()),
            per_carrier_chunks=per_carrier_chunks,
            per_carrier_bytes=per_carrier_bytes,
            failover_retries=retries,
            payload_verified=(joined == payload),
            reassembled_bytes=joined,
        )

    def start_health_monitor(self, interval_sec: float = 10.0) -> None:
        if self._health_task is None or self._health_task.done():
            self._running = True
            self._health_task = asyncio.create_task(self._monitor_loop(interval_sec))

    async def _monitor_loop(self, interval_sec: float) -> None:
        while self._running:
            await asyncio.sleep(interval_sec)
            for entry in list(self._routes.values()):
                if entry.session.closed:
                    continue
                try:
                    await entry.session.probe_rtt(timeout=4.0)
                    entry.failures = 0
                except Exception:
                    entry.failures += 1
                    if entry.failures >= 3:
                        entry.session.metrics.healthy = False

    def telemetry(self) -> dict:
        return {
            "policy": self.policy,
            "total_routes": len(self._routes),
            "healthy_routes": len(self.healthy_routes()),
            "total_striped_chunks": self.total_striped_chunks,
            "total_striped_bytes": self.total_striped_bytes,
            "total_failover_retries": self.total_failover_retries,
            "routes": [
                {
                    "carrier_id": r.session.carrier_id,
                    "carrier_type": r.session.carrier_type,
                    "healthy": r.is_healthy,
                    "priority": r.priority,
                    "weight": r.weight,
                    "effective_weight": round(r.effective_weight, 3),
                    "ewma_rtt_ms": round(r.session.metrics.ewma_rtt_ms, 2),
                    "dispatched_chunks": r.dispatched_chunks,
                    "dispatched_bytes": r.dispatched_bytes,
                    "max_volume_bytes": r.max_volume_bytes,
                    "bytes_tx": r.session.metrics.bytes_tx,
                    "bytes_rx": r.session.metrics.bytes_rx,
                    "packets_tx": r.session.metrics.packets_tx,
                    "packets_rx": r.session.metrics.packets_rx,
                    "failures": r.failures,
                    "extra": r.session.metrics.extra,
                }
                for r in self._routes.values()
            ],
        }

    async def close_all(self) -> None:
        self._running = False
        if self._health_task:
            self._health_task.cancel()
        for entry in list(self._routes.values()):
            await entry.session.close()
        self._routes.clear()


async def run_live_bonded_striping_test(
    payload_bytes: int = 4096,
    chunk_size: int = 512,
    max_concurrency: int = 6,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Live 3-carrier encrypted loopback verification for KDN v2.7.0 Active Multi-Route
    Packet Bonding & Weighted Bandwidth Striping:
    1. Starts 3 simultaneous encrypted loopback servers: FakeHTTP (weight=3), AmneziaUDP (weight=2),
       and QUIC/MASQUE (weight=2).
    2. Phase 1: Stripes `payload_bytes` across all 3 carriers concurrently using Smooth Weighted
       Round-Robin and verifies all 3 carriers carry encrypted chunks and reassemble identically.
    3. Phase 2: Cuts `amnezia-udp` mid-operation and runs a second striped transfer, proving
       transparent zero-drop redistribution across the surviving 2 carriers (`fakehttp` + `quic-masque`).
    """
    import os

    from kdn.apps import KDNExitDispatcher
    from kdn.carriers import (
        AmneziaUDPCarrierClient,
        AmneziaUDPCarrierServer,
        AmneziaUDPConfig,
        FakeHTTPCarrierClient,
        FakeHTTPCarrierServer,
        FakeHTTPConfig,
        QUICMasqueCarrierClient,
        QUICMasqueCarrierServer,
        QUICMasqueConfig,
    )
    from kdn.crypto import KeyPair

    t0 = time.monotonic()
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)

    f_srv = FakeHTTPCarrierServer(FakeHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    a_srv = AmneziaUDPCarrierServer(AmneziaUDPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    q_srv = QUICMasqueCarrierServer(QUICMasqueConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)

    await f_srv.start()
    await a_srv.start()
    await q_srv.start()

    bonder = MultiRouteBonder(policy="weighted-bond")
    try:
        f_sess = await FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=f_srv.bound_port), kp.public_bytes
        ).connect()
        a_sess = await AmneziaUDPCarrierClient(
            AmneziaUDPConfig(host="127.0.0.1", port=a_srv.bound_port), kp.public_bytes
        ).connect()
        q_sess = await QUICMasqueCarrierClient(
            QUICMasqueConfig(host="127.0.0.1", port=q_srv.bound_port), kp.public_bytes
        ).connect()

        bonder.add_route(f_sess, priority=100, weight=3, stealth_score=85)
        bonder.add_route(a_sess, priority=90, weight=2, stealth_score=70)
        bonder.add_route(q_sess, priority=85, weight=2, stealth_score=75)

        # Phase 1: Full 3-carrier active weighted striping
        payload1 = os.urandom(max(256, int(payload_bytes)))
        phase1 = await bonder.striped_echo_transfer(
            payload1, chunk_size=chunk_size, max_concurrency=max_concurrency
        )

        # Phase 2: Cut AmneziaUDP mid-session and verify zero-drop 2-carrier redistribution
        await a_sess.close()
        await a_srv.stop()
        payload2 = os.urandom(max(256, int(payload_bytes) // 2))
        phase2 = await bonder.striped_echo_transfer(
            payload2, chunk_size=chunk_size, max_concurrency=max_concurrency
        )

        passed = bool(
            phase1.payload_verified
            and len(phase1.carriers_used) == 3
            and phase2.payload_verified
            and len(phase2.carriers_used) == 2
            and "amnezia-udp" not in phase2.carriers_used
        )

        events_published = 0
        if event_bus is not None:
            event_bus.publish(
                {
                    "event_type": "BONDED_STRIPING_VERIFIED",
                    "phase1_carriers": phase1.carriers_used,
                    "phase2_carriers": phase2.carriers_used,
                    "phase1_kbps": round(phase1.aggregate_kbps, 2),
                    "phase2_kbps": round(phase2.aggregate_kbps, 2),
                    "passed": passed,
                }
            )
            events_published = 1

        return {
            "passed": passed,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "phase1_three_carrier_stripe": phase1.to_dict(),
            "phase2_post_cut_redistribution": phase2.to_dict(),
            "bonder_telemetry": bonder.telemetry(),
            "events_published": events_published,
            "cli_hint": f"kdn --json bond-test --payload-bytes {payload_bytes} --chunk-size {chunk_size}",
        }
    finally:
        await bonder.close_all()
        await f_srv.stop()
        try:
            await a_srv.stop()
        except Exception:
            pass
        await q_srv.stop()
