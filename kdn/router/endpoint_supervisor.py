"""
Project KDN — Resilient Multi-Endpoint Supervisor (`kdn.router.endpoint_supervisor`)
====================================================================================

Fixes startup and failover limitations in the normal connection path:
  - Every endpoint has a unique `endpoint_id` independent of its `protocol`
    (so two endpoints using the same carrier never overwrite one another).
  - Concurrent/staggered dial under a single overall connection deadline.
  - Starts serving as soon as the first authenticated healthy route is ready
    (a dead primary or dead backup never blocks a healthy endpoint).
  - Background reconnect with exponential backoff + jitter.
  - Real read/write stalls feed directly into endpoint health state.
  - Tracks failure-dependency diversity (provider, address family, DNS, interface).
"""

from __future__ import annotations

import asyncio
import random
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional


@dataclass
class EndpointSpec:
    endpoint_id: str
    protocol: str
    address: str
    credential_ref: str = ""
    dial_fn: Optional[Callable[[], Awaitable[Any]]] = field(default=None, repr=False)
    provider: str = "unknown"
    address_family: str = "ipv4"
    dns_dependency: str = "none"
    local_interface: str = "default"
    timeout_sec: float = 5.0
    priority: int = 100


@dataclass
class EndpointRuntimeState:
    endpoint_id: str
    protocol: str
    address: str
    credential_ref: str
    provider: str
    address_family: str
    dns_dependency: str
    local_interface: str
    current_session: Any = field(default=None, repr=False)
    last_verified_success: Optional[float] = None
    reconnect_state: str = "idle"  # idle | connecting | connected | backoff | failed
    observed_failure_reason: Optional[str] = None
    consecutive_failures: int = 0
    stall_count: int = 0

    def public_view(self) -> Dict[str, Any]:
        return {
            "endpoint_id": self.endpoint_id,
            "protocol": self.protocol,
            "address": self.address,
            "provider": self.provider,
            "address_family": self.address_family,
            "dns_dependency": self.dns_dependency,
            "local_interface": self.local_interface,
            "connected": self.current_session is not None,
            "last_verified_success": self.last_verified_success,
            "reconnect_state": self.reconnect_state,
            "observed_failure_reason": self.observed_failure_reason,
            "consecutive_failures": self.consecutive_failures,
            "stall_count": self.stall_count,
        }


class EndpointSupervisor:
    """
    Manages multiple endpoints keyed strictly by unique `endpoint_id`,
    starting service on the first authenticated viable route under one
    overall connection deadline.
    """

    def __init__(
        self,
        endpoints: List[EndpointSpec],
        max_concurrent_dials: int = 4,
        base_backoff_sec: float = 0.25,
        max_backoff_sec: float = 10.0,
    ) -> None:
        self._specs: Dict[str, EndpointSpec] = {}
        self._states: Dict[str, EndpointRuntimeState] = {}
        for ep in endpoints:
            if ep.endpoint_id in self._specs:
                raise ValueError(f"Duplicate endpoint_id: {ep.endpoint_id}")
            self._specs[ep.endpoint_id] = ep
            self._states[ep.endpoint_id] = EndpointRuntimeState(
                endpoint_id=ep.endpoint_id,
                protocol=ep.protocol,
                address=ep.address,
                credential_ref=ep.credential_ref,
                provider=ep.provider,
                address_family=ep.address_family,
                dns_dependency=ep.dns_dependency,
                local_interface=ep.local_interface,
            )
        self.max_concurrent_dials = max(1, max_concurrent_dials)
        self.base_backoff_sec = base_backoff_sec
        self.max_backoff_sec = max_backoff_sec
        self.active_endpoint_id: Optional[str] = None
        self._bg_tasks: set[asyncio.Task] = set()
        self._running = False

    @property
    def active_session(self) -> Any:
        if self.active_endpoint_id is None:
            return None
        return self._states[self.active_endpoint_id].current_session

    def get_state(self, endpoint_id: str) -> EndpointRuntimeState:
        return self._states[endpoint_id]

    async def _dial_one(self, ep: EndpointSpec, sem: asyncio.Semaphore, deadline_at: float) -> Optional[str]:
        st = self._states[ep.endpoint_id]
        remaining = max(0.05, min(ep.timeout_sec, deadline_at - time.monotonic()))
        if ep.dial_fn is None:
            st.reconnect_state = "failed"
            st.observed_failure_reason = "no_dial_fn"
            return None
        async with sem:
            st.reconnect_state = "connecting"
            try:
                sess = await asyncio.wait_for(ep.dial_fn(), timeout=remaining)
                st.current_session = sess
                st.last_verified_success = time.time()
                st.reconnect_state = "connected"
                st.observed_failure_reason = None
                st.consecutive_failures = 0
                return ep.endpoint_id
            except Exception as exc:
                st.current_session = None
                st.consecutive_failures += 1
                st.reconnect_state = "backoff"
                st.observed_failure_reason = f"{type(exc).__name__}: {exc}"
                return None

    async def start(self, overall_deadline_sec: float = 5.0) -> str:
        """
        Dials endpoints concurrently under ONE shared deadline.
        Returns the `endpoint_id` of the first authenticated healthy endpoint,
        while continuing to manage remaining/failed endpoints in the background.
        """
        if not self._specs:
            raise ConnectionError("No endpoints configured")

        self._running = True
        deadline_at = time.monotonic() + overall_deadline_sec
        sem = asyncio.Semaphore(self.max_concurrent_dials)
        ordered = sorted(self._specs.values(), key=lambda e: e.priority)
        tasks = [asyncio.create_task(self._dial_one(ep, sem, deadline_at)) for ep in ordered]

        winner: Optional[str] = None
        pending = set(tasks)
        try:
            while pending:
                rem = deadline_at - time.monotonic()
                if rem <= 0:
                    break
                done, pending = await asyncio.wait(pending, timeout=rem, return_when=asyncio.FIRST_COMPLETED)
                if not done:
                    break
                for t in done:
                    res = t.result() if not t.cancelled() else None
                    if res is not None:
                        winner = res
                        break
                if winner is not None:
                    break
        finally:
            # Keep still-running backup dials as background tasks (do not block caller)
            for t in pending:
                self._bg_tasks.add(t)
                t.add_done_callback(self._bg_tasks.discard)

        if winner is None:
            # Cancel timed-out tasks cleanly
            for t in list(self._bg_tasks):
                t.cancel()
            raise TimeoutError(
                f"No healthy endpoint connected within overall deadline ({overall_deadline_sec}s)"
            )

        self.active_endpoint_id = winner
        return winner

    def report_stall(self, endpoint_id: str, reason: str = "io_stall") -> Optional[str]:
        """
        Feed an observed read/write stall into health state and immediately
        fail over to another connected endpoint if available, scheduling
        background reconnect for the stalled endpoint.
        """
        st = self._states[endpoint_id]
        st.stall_count += 1
        st.consecutive_failures += 1
        st.observed_failure_reason = reason
        st.reconnect_state = "backoff"
        st.current_session = None

        if self._running:
            t = asyncio.create_task(self._reconnect_background(endpoint_id))
            self._bg_tasks.add(t)
            t.add_done_callback(self._bg_tasks.discard)

        if self.active_endpoint_id == endpoint_id:
            for eid, cand in self._states.items():
                if eid != endpoint_id and cand.current_session is not None:
                    self.active_endpoint_id = eid
                    return eid
            self.active_endpoint_id = None
        return self.active_endpoint_id

    async def _reconnect_background(self, endpoint_id: str, max_attempts: int = 3) -> None:
        ep = self._specs[endpoint_id]
        st = self._states[endpoint_id]
        for attempt in range(max_attempts):
            if not self._running:
                return
            backoff = min(self.max_backoff_sec, self.base_backoff_sec * (2 ** attempt))
            jitter = backoff * random.uniform(0.1, 0.35)
            await asyncio.sleep(backoff + jitter)
            if not self._running or ep.dial_fn is None:
                return
            try:
                st.reconnect_state = "connecting"
                sess = await asyncio.wait_for(ep.dial_fn(), timeout=ep.timeout_sec)
                st.current_session = sess
                st.last_verified_success = time.time()
                st.reconnect_state = "connected"
                st.observed_failure_reason = None
                st.consecutive_failures = 0
                if self.active_endpoint_id is None:
                    self.active_endpoint_id = endpoint_id
                return
            except Exception as exc:
                st.consecutive_failures += 1
                st.reconnect_state = "backoff"
                st.observed_failure_reason = f"{type(exc).__name__}: {exc}"

    def dependency_diversity_report(self) -> Dict[str, Any]:
        providers = {s.provider for s in self._states.values()}
        protocols = {s.protocol for s in self._states.values()}
        families = {s.address_family for s in self._states.values()}
        dns_deps = {s.dns_dependency for s in self._states.values()}
        interfaces = {s.local_interface for s in self._states.values()}
        single_point_warnings: List[str] = []
        if len(self._states) > 1 and len(providers) == 1:
            single_point_warnings.append(f"All endpoints share provider '{next(iter(providers))}'")
        if len(self._states) > 1 and len(interfaces) == 1:
            single_point_warnings.append(f"All endpoints share local_interface '{next(iter(interfaces))}'")
        return {
            "total_endpoints": len(self._states),
            "unique_providers": sorted(providers),
            "unique_protocols": sorted(protocols),
            "unique_address_families": sorted(families),
            "unique_dns_dependencies": sorted(dns_deps),
            "single_point_warnings": single_point_warnings,
            "endpoints": [s.public_view() for s in self._states.values()],
        }

    async def stop(self) -> None:
        self._running = False
        for t in list(self._bg_tasks):
            t.cancel()
        await asyncio.gather(*list(self._bg_tasks), return_exceptions=True)
        self._bg_tasks.clear()
        for st in self._states.values():
            if st.current_session is not None and hasattr(st.current_session, "close"):
                try:
                    await st.current_session.close()
                except Exception:
                    pass
            st.current_session = None
        self.active_endpoint_id = None


__all__ = [
    "EndpointSpec",
    "EndpointRuntimeState",
    "EndpointSupervisor",
]
