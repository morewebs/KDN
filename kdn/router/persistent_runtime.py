"""
Project KDN v2.50.0 — Single Persistent Runtime Owner (`kdn.router.persistent_runtime`)
=====================================================================================

Unifies CLI, GUI, and MCP around ONE persistent runtime state owner:
  - Owns endpoints, real observed outcomes, deterministic baseline selection,
    event history, and an authenticated local API token.
  - Supports durable WAL-mode `SQLiteOutcomeStore` (`db_path`) in addition to
    optional JSON snapshots (`state_path`).
  - Strictly rejects `evidence_type == "simulation"` from entering production
    health metrics or learned state.
  - Expires stale observations when the network context changes.
"""

from __future__ import annotations

import json
import secrets
import time
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional

from kdn.router.sqlite_outcome_store import NON_PRODUCTION_EVIDENCE, SQLiteOutcomeStore


@dataclass
class OutcomeRecord:
    endpoint_id: str
    protocol: str
    evidence_type: str
    authenticated_handshake: bool
    transfer_completed: bool
    goodput_mbps: float
    ttfb_ms: float
    stalled: bool = False
    reconnected: bool = False
    network_context: str = "default"
    timestamp: float = field(default_factory=time.time)


class PersistentRuntimeOwner:
    """
    Single authoritative runtime state owner shared by CLI, GUI, and MCP.
    Starts with a deterministic baseline route selector and strictly blocks
    simulated results from polluting production health or learned state.
    """

    def __init__(
        self,
        state_path: Optional[Path] = None,
        observation_ttl_sec: float = 1800.0,
        db_path: Optional[Path] = None,
    ) -> None:
        self.state_path = Path(state_path) if state_path else None
        self.db_path = Path(db_path) if db_path else None
        self.observation_ttl_sec = float(observation_ttl_sec)
        self.api_token: str = secrets.token_urlsafe(24)
        self.network_context: str = "default"
        self._outcomes: Dict[str, List[OutcomeRecord]] = {}
        self._events: Deque[Dict[str, Any]] = deque(maxlen=200)
        self.active_policy: str = "deterministic_baseline"
        self.rejected_simulated_records: int = 0
        self._sqlite: Optional[SQLiteOutcomeStore] = (
            SQLiteOutcomeStore(self.db_path) if self.db_path else None
        )

        if self.state_path and self.state_path.exists():
            self._load()

    def close(self) -> None:
        if self._sqlite is not None:
            self._sqlite.close()

    def verify_api_token(self, token: str) -> bool:
        return secrets.compare_digest(self.api_token, token or "")

    def set_network_context(self, context: str) -> None:
        if context != self.network_context:
            self.network_context = context
            evt = {
                "ts": time.time(),
                "type": "NETWORK_CONTEXT_CHANGED",
                "context": context,
            }
            self._events.append(evt)
            if self._sqlite is not None:
                self._sqlite.record_event("NETWORK_CONTEXT_CHANGED", details={"context": context})

    def record_outcome(self, rec: OutcomeRecord) -> Dict[str, Any]:
        if rec.evidence_type in NON_PRODUCTION_EVIDENCE:
            self.rejected_simulated_records += 1
            raise ValueError(
                "Refusing to record simulated outcome into production runtime health/learned state"
            )
        rec.network_context = self.network_context if (not rec.network_context or rec.network_context == "default") else rec.network_context
        self._outcomes.setdefault(rec.endpoint_id, []).append(rec)
        # Bound per-endpoint in-memory history
        if len(self._outcomes[rec.endpoint_id]) > 100:
            self._outcomes[rec.endpoint_id] = self._outcomes[rec.endpoint_id][-100:]
        ok_flag = rec.authenticated_handshake and rec.transfer_completed and not rec.stalled
        self._events.append(
            {
                "ts": rec.timestamp,
                "type": "OUTCOME_RECORDED",
                "endpoint_id": rec.endpoint_id,
                "evidence_type": rec.evidence_type,
                "ok": ok_flag,
                "goodput_mbps": rec.goodput_mbps,
            }
        )
        if self._sqlite is not None:
            self._sqlite.record_outcome(
                endpoint_id=rec.endpoint_id,
                protocol=rec.protocol,
                evidence_type=rec.evidence_type,
                authenticated_handshake=rec.authenticated_handshake,
                transfer_completed=rec.transfer_completed,
                goodput_mbps=rec.goodput_mbps,
                ttfb_ms=rec.ttfb_ms,
                stalled=rec.stalled,
                reconnected=rec.reconnected,
                network_context=rec.network_context,
                timestamp=rec.timestamp,
            )
            self._sqlite.record_event(
                "OUTCOME_RECORDED",
                endpoint_id=rec.endpoint_id,
                details={
                    "evidence_type": rec.evidence_type,
                    "ok": ok_flag,
                    "goodput_mbps": rec.goodput_mbps,
                },
                ts=rec.timestamp,
            )
        if self.state_path:
            self._save()
        return {"ok": True, "recorded": True, "endpoint_id": rec.endpoint_id}

    def _fresh_outcomes(self, endpoint_id: str, now: Optional[float] = None) -> List[OutcomeRecord]:
        t = now if now is not None else time.time()
        if self._sqlite is not None:
            rows = self._sqlite.fetch_fresh_outcomes(
                endpoint_id=endpoint_id,
                network_context=self.network_context,
                ttl_sec=self.observation_ttl_sec,
                now=t,
            )
            return [OutcomeRecord(**r) for r in rows]
        return [
            r
            for r in self._outcomes.get(endpoint_id, [])
            if (t - r.timestamp) <= self.observation_ttl_sec
            and r.network_context == self.network_context
        ]

    def select_best_endpoint(self, candidate_ids: List[str]) -> Dict[str, Any]:
        """
        Deterministic baseline selector using only fresh, non-simulated outcomes:
        scores by completion rate, stall penalty, goodput, and TTFB.
        """
        now = time.time()
        scored: List[Dict[str, Any]] = []
        for eid in candidate_ids:
            recs = self._fresh_outcomes(eid, now=now)
            if not recs:
                scored.append(
                    {"endpoint_id": eid, "score": 50.0, "samples": 0, "reason": "unobserved_prior"}
                )
                continue
            ok_rate = sum(
                1 for r in recs if r.authenticated_handshake and r.transfer_completed and not r.stalled
            ) / len(recs)
            avg_goodput = sum(r.goodput_mbps for r in recs) / len(recs)
            avg_ttfb = sum(r.ttfb_ms for r in recs) / len(recs)
            stall_rate = sum(1 for r in recs if r.stalled) / len(recs)
            score = round(
                (ok_rate * 70.0)
                + min(25.0, avg_goodput * 2.5)
                - (stall_rate * 35.0)
                - min(20.0, avg_ttfb / 50.0),
                2,
            )
            scored.append(
                {
                    "endpoint_id": eid,
                    "score": score,
                    "samples": len(recs),
                    "completion_rate": round(ok_rate, 3),
                    "avg_goodput_mbps": round(avg_goodput, 2),
                    "avg_ttfb_ms": round(avg_ttfb, 1),
                }
            )

        ranked = sorted(scored, key=lambda x: x["score"], reverse=True)
        return {
            "policy": self.active_policy,
            "network_context": self.network_context,
            "selected_endpoint": ranked[0]["endpoint_id"] if ranked else None,
            "ranking": ranked,
        }

    def status_snapshot(self) -> Dict[str, Any]:
        if self._sqlite is not None:
            tracked = self._sqlite.tracked_endpoints()
            total = self._sqlite.total_verified_outcomes()
            events = self._sqlite.recent_events(limit=20)
            storage_backend = "sqlite_wal"
        else:
            tracked = sorted(self._outcomes.keys())
            total = sum(len(v) for v in self._outcomes.values())
            events = list(self._events)[-20:]
            storage_backend = "json_file" if self.state_path else "memory"

        return {
            "mode": "live",
            "storage_backend": storage_backend,
            "active_policy": self.active_policy,
            "network_context": self.network_context,
            "tracked_endpoints": tracked,
            "total_verified_outcomes": total,
            "rejected_simulated_records": self.rejected_simulated_records,
            "recent_events": events,
        }

    def _save(self) -> None:
        if not self.state_path:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "network_context": self.network_context,
            "outcomes": {eid: [asdict(r) for r in recs] for eid, recs in self._outcomes.items()},
        }
        self.state_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    def _load(self) -> None:
        if not self.state_path or not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            self.network_context = str(data.get("network_context", "default"))
            for eid, rows in (data.get("outcomes") or {}).items():
                self._outcomes[eid] = [OutcomeRecord(**r) for r in rows]
        except Exception:
            pass


_GLOBAL_OWNER = PersistentRuntimeOwner()


def get_runtime_owner() -> PersistentRuntimeOwner:
    return _GLOBAL_OWNER


__all__ = [
    "NON_PRODUCTION_EVIDENCE",
    "OutcomeRecord",
    "PersistentRuntimeOwner",
    "get_runtime_owner",
]
