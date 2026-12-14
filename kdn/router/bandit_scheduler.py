"""
Project KDN v2.53.0 — Live Drift-Aware Bandit Scheduler & SSE Telemetry Stream
(`kdn.router.bandit_scheduler`)
==============================================================================

Connects WAL-mode `SQLiteOutcomeStore` directly to `EndpointSupervisor` via a
non-stationary **Discounted UCB1 (Garivier-Moulines)** / **Discounted Thompson
Sampling** closed-loop scheduler:

1. **Real-Outcome Ingestion (Zero Simulation Pollution)**:
   - Reads only fresh verified outcomes from `PersistentRuntimeOwner` /
     `SQLiteOutcomeStore.fetch_fresh_outcomes()` scoped to `(network_context, ttl_sec)`.
   - Converts each real transfer outcome into a bounded `[0.0, 1.0]` composite
     reward combining completion, non-stall status, goodput, and low TTFB.
2. **Concept-Drift Shock Detection & Anti-Flapping Hysteresis**:
   - Detects sudden censorship regime shifts (e.g., 10-packet graylist stall or
     UDP/443 throttle on an Iranian ISP) when an endpoint's recent window drops
     by >= `drift_drop_threshold` below its historical discounted mean.
   - Applies shock decay (`gamma_shock`) and reorders `EndpointSupervisor`
     priorities cleanly with cooldown & minimum-margin hysteresis.
3. **Live SSE Telemetry Bus (`BanditSchedulerEventBus`)**:
   - Publishes `bandit_tick`, `drift_shock`, and `priority_reordered` events
     consumed by `/api/v2/runtime/bandit-stream` and `/supervised`.
"""

from __future__ import annotations

import asyncio
import json
import math
import random
import tempfile
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Tuple

from kdn.router.endpoint_supervisor import EndpointSpec, EndpointSupervisor
from kdn.router.persistent_runtime import OutcomeRecord, PersistentRuntimeOwner


@dataclass
class BanditSchedulerConfig:
    """Configuration for `DriftAwareBanditScheduler`."""

    algorithm: str = "discounted_ucb"  # discounted_ucb | discounted_thompson
    gamma: float = 0.92
    gamma_shock: float = 0.60
    ucb_xi: float = 0.25
    drift_drop_threshold: float = 0.35
    hysteresis_margin: float = 0.08
    reorder_cooldown_sec: float = 0.0
    observation_ttl_sec: float = 1800.0
    network_context: str = "default"
    seed: int = 2026


@dataclass
class EndpointBanditScore:
    endpoint_id: str
    discounted_pulls: float
    discounted_mean: float
    ucb_or_sample_score: float
    recent_window_mean: float
    drift_shock: bool
    sample_count: int
    assigned_priority: int


class BanditSchedulerEventBus:
    """In-process bounded ring buffer + async pub/sub for SSE streaming."""

    def __init__(self, maxlen: int = 100) -> None:
        self._history: Deque[Dict[str, Any]] = deque(maxlen=maxlen)
        self._subscribers: List[asyncio.Queue] = []

    def publish(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        evt = {
            "event": event_type,
            "timestamp": round(time.time(), 3),
            "data": payload,
        }
        self._history.append(evt)
        for q in list(self._subscribers):
            try:
                q.put_nowait(evt)
            except asyncio.QueueFull:
                pass
        return evt

    def replay(self, limit: int = 10) -> List[Dict[str, Any]]:
        if limit <= 0:
            return []
        return list(self._history)[-limit:]

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=64)
        self._subscribers.append(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        if q in self._subscribers:
            self._subscribers.remove(q)


GLOBAL_BANDIT_EVENT_BUS = BanditSchedulerEventBus(maxlen=200)


def compute_outcome_reward(row: Dict[str, Any]) -> float:
    """
    Map a single verified SQLite outcome row to a bounded [0.0, 1.0] reward.
    Stalled or incomplete transfers receive 0.0; healthy transfers blend
    completion (0.65), goodput (0.20), and low TTFB (0.15).
    """
    if bool(row.get("stalled")) or not bool(row.get("transfer_completed")):
        return 0.0
    if not bool(row.get("authenticated_handshake", True)):
        return 0.0
    goodput = max(0.0, float(row.get("goodput_mbps", 0.0)))
    ttfb_ms = max(1.0, float(row.get("ttfb_ms", 150.0)))
    goodput_term = min(1.0, goodput / 25.0)
    latency_term = max(0.0, min(1.0, 1.0 - (ttfb_ms / 2000.0)))
    return round(min(1.0, 0.65 + 0.20 * goodput_term + 0.15 * latency_term), 4)


class DriftAwareBanditScheduler:
    """
    Closed-loop scheduler reading verified outcomes from `PersistentRuntimeOwner`
    (WAL-mode SQLite) and dynamically reordering `EndpointSupervisor` priorities
    using Discounted UCB1 or Discounted Thompson Sampling with drift shock decay.
    """

    def __init__(
        self,
        supervisor: EndpointSupervisor,
        owner: PersistentRuntimeOwner,
        config: Optional[BanditSchedulerConfig] = None,
        event_bus: Optional[BanditSchedulerEventBus] = None,
    ) -> None:
        self.supervisor = supervisor
        self.owner = owner
        self.config = config or BanditSchedulerConfig()
        self.event_bus = event_bus or GLOBAL_BANDIT_EVENT_BUS
        self._rng = random.Random(self.config.seed)
        self._last_reorder_ts: float = 0.0
        self.tick_count: int = 0
        self.total_reorders: int = 0
        self.total_drift_shocks: int = 0

    def _score_endpoint(
        self,
        endpoint_id: str,
        rows: List[Dict[str, Any]],
        total_discounted_pulls: float,
    ) -> Tuple[float, float, float, float, bool]:
        if not rows:
            # Optimistic prior for unprobed endpoints so they get explored
            return 0.0, 0.5, 1.25, 0.5, False

        rewards = [compute_outcome_reward(r) for r in rows]
        recent_slice = rewards[-min(5, len(rewards)) :]
        recent_mean = sum(recent_slice) / len(recent_slice)

        # Detect sudden concept drift (historical good performance followed by recent drop)
        hist_slice = rewards[:-len(recent_slice)] if len(rewards) > len(recent_slice) else rewards
        hist_mean = sum(hist_slice) / len(hist_slice) if hist_slice else recent_mean
        drift_shock = (len(rewards) >= 6) and ((hist_mean - recent_mean) >= self.config.drift_drop_threshold)

        gamma = self.config.gamma_shock if drift_shock else self.config.gamma
        disc_n = 0.0
        disc_sum = 0.0
        for r in rewards:
            disc_n = gamma * disc_n + 1.0
            disc_sum = gamma * disc_sum + r

        disc_mean = disc_sum / max(disc_n, 1e-9)
        if self.config.algorithm == "discounted_thompson":
            alpha = 1.0 + disc_sum
            beta = 1.0 + max(0.0, disc_n - disc_sum)
            score = self._rng.betavariate(alpha, beta)
        else:
            # Garivier-Moulines Discounted UCB1
            log_t = math.log(max(2.0, total_discounted_pulls))
            bonus = 2.0 * math.sqrt(self.config.ucb_xi * log_t / max(disc_n, 1e-9))
            score = disc_mean + bonus

        return disc_n, disc_mean, score, recent_mean, drift_shock

    def tick(self, now: Optional[float] = None) -> Dict[str, Any]:
        """
        Execute one closed-loop bandit evaluation tick:
          1. Fetch fresh non-simulation outcomes from WAL-mode SQLite.
          2. Score all supervised endpoints & detect concept-drift shocks.
          3. Reorder `EndpointSupervisor._specs` priorities with hysteresis.
          4. Publish structured telemetry to `BanditSchedulerEventBus` & SQLite.
        """
        t_now = float(now if now is not None else time.time())
        self.tick_count += 1
        ep_ids = list(self.supervisor._specs.keys())

        store = getattr(self.owner, "_sqlite", None)
        ep_rows: Dict[str, List[Dict[str, Any]]] = {}
        total_n = 1.0
        for eid in ep_ids:
            if store is not None:
                rows = store.fetch_fresh_outcomes(
                    eid,
                    network_context=self.config.network_context,
                    ttl_sec=self.config.observation_ttl_sec,
                    now=t_now,
                )
            else:
                rows = []
            ep_rows[eid] = rows
            total_n += max(0.0, float(len(rows)))

        raw_scores: List[Tuple[str, float, float, float, float, bool, int]] = []
        shocks: List[str] = []
        for eid in ep_ids:
            rows = ep_rows[eid]
            dn, dm, sc, rm, shock = self._score_endpoint(eid, rows, total_n)
            if shock:
                shocks.append(eid)
            raw_scores.append((eid, dn, dm, sc, rm, shock, len(rows)))

        raw_scores.sort(key=lambda item: item[3], reverse=True)

        old_order = [
            eid for eid, _ in sorted(self.supervisor._specs.items(), key=lambda kv: kv[1].priority)
        ]
        new_order = [item[0] for item in raw_scores]

        # Apply hysteresis & cooldown before reordering top priority
        reordered = False
        can_reorder = (t_now - self._last_reorder_ts) >= self.config.reorder_cooldown_sec
        if new_order != old_order and can_reorder and len(raw_scores) >= 2:
            top_score = raw_scores[0][3]
            old_top_score = next((x[3] for x in raw_scores if x[0] == old_order[0]), 0.0)
            if (top_score - old_top_score) >= self.config.hysteresis_margin or (old_order[0] in shocks):
                for prio_idx, item in enumerate(raw_scores, start=1):
                    self.supervisor._specs[item[0]].priority = prio_idx
                self._last_reorder_ts = t_now
                self.total_reorders += 1
                reordered = True

        if shocks:
            self.total_drift_shocks += len(shocks)

        scores_out = [
            asdict(
                EndpointBanditScore(
                    endpoint_id=eid,
                    discounted_pulls=round(dn, 3),
                    discounted_mean=round(dm, 4),
                    ucb_or_sample_score=round(sc, 4),
                    recent_window_mean=round(rm, 4),
                    drift_shock=shock,
                    sample_count=cnt,
                    assigned_priority=self.supervisor._specs[eid].priority,
                )
            )
            for eid, dn, dm, sc, rm, shock, cnt in raw_scores
        ]

        tick_report = {
            "tick": self.tick_count,
            "algorithm": self.config.algorithm,
            "network_context": self.config.network_context,
            "recommended_endpoint": new_order[0] if new_order else None,
            "previous_order": old_order,
            "current_order": [
                eid for eid, _ in sorted(self.supervisor._specs.items(), key=lambda kv: kv[1].priority)
            ],
            "reordered": reordered,
            "drift_shocks": shocks,
            "scores": scores_out,
        }

        if shocks:
            self.event_bus.publish("drift_shock", {"shocks": shocks, "tick": self.tick_count, "recommended": tick_report["recommended_endpoint"]})
        if reordered:
            self.event_bus.publish("priority_reordered", {"from": old_order, "to": tick_report["current_order"], "tick": self.tick_count})
        self.event_bus.publish("bandit_tick", tick_report)

        if store is not None and (reordered or shocks):
            try:
                store.record_event(
                    "bandit_reorder" if reordered else "bandit_drift_shock",
                    {
                        "tick": self.tick_count,
                        "recommended": tick_report["recommended_endpoint"],
                        "shocks": shocks,
                        "order": tick_report["current_order"],
                    },
                )
            except Exception:
                pass

        return tick_report


def build_bandit_scheduler_os_plan(target_os: str = "linux") -> Dict[str, Any]:
    plans = {
        "linux": {
            "run_cmd": "kdn bandit-scheduler --mode live_test --algorithm discounted_ucb --target-os linux",
            "sse_stream": "curl -N http://127.0.0.1:7337/api/v2/runtime/bandit-stream?replay=5&max_events=10",
            "workbench": "http://127.0.0.1:7337/supervised",
        },
        "windows": {
            "run_cmd": "kdn bandit-scheduler --mode live_test --algorithm discounted_ucb --target-os windows",
            "sse_stream": "curl.exe -N http://127.0.0.1:7337/api/v2/runtime/bandit-stream?replay=5&max_events=10",
            "workbench": "http://127.0.0.1:7337/supervised",
        },
        "android-root": {
            "run_cmd": "su -c 'kdn bandit-scheduler --mode live_test --algorithm discounted_ucb --target-os android-root'",
            "sse_stream": "su -c 'curl -N http://127.0.0.1:7337/api/v2/runtime/bandit-stream?replay=5&max_events=10'",
            "workbench": "http://127.0.0.1:7337/supervised",
        },
    }
    sel = target_os if target_os in plans else "linux"
    return {"selected_os": sel, "plan": plans[sel], "all_platforms": plans}


def run_live_bandit_scheduler_test(
    algorithm: str = "discounted_ucb",
    target_os: str = "linux",
    network_context: str = "AS197207:SNI_DPI_FILTERED",
) -> Dict[str, Any]:
    """
    End-to-end verification of `DriftAwareBanditScheduler` backed by real
    WAL-mode `SQLiteOutcomeStore` and `EndpointSupervisor`:
      - Phase 1: `ep-xray-reality` is healthy (10 completed transfers) while
        `ep-singbox-shadowtls` has moderate throughput -> `ep-xray-reality` stays #1.
      - Phase 2: Censor drift hits `ep-xray-reality` (6 consecutive graylist stalls)
        while `ep-singbox-shadowtls` delivers clean transfers -> scheduler detects
        `drift_shock` on `ep-xray-reality` and reorders `ep-singbox-shadowtls` to #1!
    """
    t0 = time.monotonic()
    specs = [
        EndpointSpec("ep-xray-reality", "xray", "198.51.100.1:443", provider="hetzner-eu", priority=1),
        EndpointSpec("ep-singbox-shadowtls", "sing-box", "203.0.113.2:443", provider="ovh-eu", priority=2),
        EndpointSpec("ep-hysteria2-udp", "hysteria2", "198.51.100.9:443", provider="digitalocean-eu", priority=3),
    ]
    sup = EndpointSupervisor(specs)

    with tempfile.TemporaryDirectory(prefix="kdn_bandit_sched_") as td:
        db_path = Path(td) / "bandit_sched.db"
        owner = PersistentRuntimeOwner(db_path=db_path, observation_ttl_sec=1800.0)
        owner.set_network_context(network_context)
        try:
            cfg = BanditSchedulerConfig(
                algorithm=algorithm,
                network_context=network_context,
                reorder_cooldown_sec=0.0,
            )
            sched = DriftAwareBanditScheduler(sup, owner, config=cfg)

            # Phase 1: ep-xray-reality dominates
            for _ in range(8):
                owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-xray-reality",
                        protocol="xray",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=True,
                        goodput_mbps=22.0,
                        ttfb_ms=85.0,
                        stalled=False,
                    )
                )
            for idx in range(8):
                ok_sb = idx < 4
                owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-singbox-shadowtls",
                        protocol="sing-box",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=ok_sb,
                        goodput_mbps=14.0 if ok_sb else 0.0,
                        ttfb_ms=140.0 if ok_sb else 900.0,
                        stalled=not ok_sb,
                    )
                )
            for _ in range(4):
                owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-hysteria2-udp",
                        protocol="hysteria2",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=False,
                        goodput_mbps=0.0,
                        ttfb_ms=900.0,
                        stalled=True,
                    )
                )
            phase1 = sched.tick()

            # Phase 2: Sudden 10-packet graylist stall hits ep-xray-reality; sing-box thrives
            for _ in range(6):
                owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-xray-reality",
                        protocol="xray",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=False,
                        goodput_mbps=0.0,
                        ttfb_ms=1200.0,
                        stalled=True,
                    )
                )
            for _ in range(8):
                owner.record_outcome(
                    OutcomeRecord(
                        endpoint_id="ep-singbox-shadowtls",
                        protocol="sing-box",
                        evidence_type="loopback",
                        authenticated_handshake=True,
                        transfer_completed=True,
                        goodput_mbps=20.0,
                        ttfb_ms=110.0,
                        stalled=False,
                    )
                )
            phase2 = sched.tick()

            passed = bool(
                phase1["recommended_endpoint"] == "ep-xray-reality"
                and "ep-xray-reality" in phase2["drift_shocks"]
                and phase2["reordered"] is True
                and phase2["current_order"][0] == "ep-singbox-shadowtls"
            )
            return {
                "ok": True,
                "passed": passed,
                "evidence_type": "loopback",
                "algorithm": algorithm,
                "network_context": network_context,
                "phase1_tick": phase1,
                "phase2_tick": phase2,
                "total_reorders": sched.total_reorders,
                "total_drift_shocks": sched.total_drift_shocks,
                "os_plan": build_bandit_scheduler_os_plan(target_os=target_os),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            }
        finally:
            owner.close()


__all__ = [
    "BanditSchedulerConfig",
    "EndpointBanditScore",
    "BanditSchedulerEventBus",
    "GLOBAL_BANDIT_EVENT_BUS",
    "compute_outcome_reward",
    "DriftAwareBanditScheduler",
    "build_bandit_scheduler_os_plan",
    "run_live_bandit_scheduler_test",
]
