"""KDN Multi-Route Bonder & Smart Policy Router (`kdn.router.bonder`)."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Dict, List, Optional

from kdn.carriers.base import CarrierSession
from kdn.mux import MuxStream


@dataclass
class RouteEntry:
    session: CarrierSession
    priority: int = 100
    weight: int = 1
    stealth_score: int = 50
    failures: int = 0
    last_used: float = 0.0

    @property
    def is_healthy(self) -> bool:
        return not self.session.closed and self.session.metrics.healthy

    @property
    def composite_score(self) -> float:
        if not self.is_healthy:
            return -1e9
        rtt = max(1.0, self.session.metrics.ewma_rtt_ms)
        penalty = self.failures * 25.0
        return (1000.0 / rtt) * self.weight + (self.priority * 0.5) - penalty


class MultiRouteBonder:
    def __init__(self, policy: str = "fastest") -> None:
        self.policy = policy
        self._routes: Dict[str, RouteEntry] = {}
        self._rr_cursor: int = 0
        self._health_task: Optional[asyncio.Task] = None
        self._running = False

    def add_route(
        self,
        session: CarrierSession,
        priority: int = 100,
        weight: int = 1,
        stealth_score: int = 50,
    ) -> None:
        self._routes[session.carrier_id] = RouteEntry(
            session=session,
            priority=priority,
            weight=weight,
            stealth_score=stealth_score,
        )

    def remove_route(self, carrier_id: str) -> None:
        self._routes.pop(carrier_id, None)

    def healthy_routes(self) -> List[RouteEntry]:
        return [r for r in self._routes.values() if r.is_healthy]

    def select_route(self) -> RouteEntry:
        candidates = self.healthy_routes()
        if not candidates:
            raise ConnectionError("No healthy KDN carrier routes available")
        if self.policy == "failover":
            return sorted(candidates, key=lambda r: (-r.priority, r.session.metrics.ewma_rtt_ms))[0]
        if self.policy == "stealth":
            return sorted(candidates, key=lambda r: (-r.stealth_score, r.session.metrics.ewma_rtt_ms))[0]
        if self.policy in ("round-robin", "bond"):
            ordered = sorted(candidates, key=lambda r: r.session.carrier_id)
            chosen = ordered[self._rr_cursor % len(ordered)]
            self._rr_cursor = (self._rr_cursor + 1) % len(ordered)
            return chosen
        return sorted(candidates, key=lambda r: r.composite_score, reverse=True)[0]

    async def open_stream(self, target_spec: str, timeout: float = 15.0) -> MuxStream:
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
            "routes": [
                {
                    "carrier_id": r.session.carrier_id,
                    "carrier_type": r.session.carrier_type,
                    "healthy": r.is_healthy,
                    "priority": r.priority,
                    "ewma_rtt_ms": round(r.session.metrics.ewma_rtt_ms, 2),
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
