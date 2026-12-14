"""
Project KDN v2.50.0 — WAL-Mode SQLite Outcome Store (`kdn.router.sqlite_outcome_store`)
======================================================================================

Provides durable, concurrent, crash-safe SQLite storage (WAL mode) for real
observed connection/transfer outcomes and runtime failover events:
  - Strictly rejects `evidence_type == "simulation"` at the database boundary
    so synthetic benchmarks can never pollute production health or routing.
  - Scopes deterministic endpoint scoring to the active `network_context` and
    `observation_ttl_sec`, automatically expiring stale observations on ISP/ASN
    or interface changes.
  - Enforces bounded per-endpoint row retention so long-running Windows, Linux,
    and Rooted Android (`su`) daemons never grow unbounded on disk.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional


NON_PRODUCTION_EVIDENCE = frozenset({"simulation"})


class SQLiteOutcomeStore:
    """Thread-safe WAL-mode SQLite persistence for verified transport outcomes."""

    def __init__(
        self,
        db_path: Path | str,
        max_rows_per_endpoint: int = 200,
        max_event_rows: int = 500,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.max_rows_per_endpoint = max(10, int(max_rows_per_endpoint))
        self.max_event_rows = max(50, int(max_event_rows))
        self._lock = threading.RLock()
        self.rejected_simulated_records: int = 0
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS outcomes (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint_id TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    evidence_type TEXT NOT NULL,
                    authenticated_handshake INTEGER NOT NULL,
                    transfer_completed INTEGER NOT NULL,
                    goodput_mbps REAL NOT NULL,
                    ttfb_ms REAL NOT NULL,
                    stalled INTEGER NOT NULL DEFAULT 0,
                    reconnected INTEGER NOT NULL DEFAULT 0,
                    network_context TEXT NOT NULL DEFAULT 'default',
                    timestamp REAL NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_outcomes_ep_ctx_ts
                ON outcomes (endpoint_id, network_context, timestamp DESC);
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS runtime_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    event_type TEXT NOT NULL,
                    endpoint_id TEXT,
                    details_json TEXT NOT NULL
                );
                """
            )
            cur.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_events_ts
                ON runtime_events (ts DESC);
                """
            )
            self._conn.commit()

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.close()
            except Exception:
                pass

    def record_outcome(
        self,
        *,
        endpoint_id: str,
        protocol: str,
        evidence_type: str,
        authenticated_handshake: bool,
        transfer_completed: bool,
        goodput_mbps: float,
        ttfb_ms: float,
        stalled: bool = False,
        reconnected: bool = False,
        network_context: str = "default",
        timestamp: Optional[float] = None,
    ) -> int:
        if evidence_type in NON_PRODUCTION_EVIDENCE:
            self.rejected_simulated_records += 1
            raise ValueError(
                "Refusing to persist simulated outcome into production SQLiteOutcomeStore"
            )
        ts = float(timestamp if timestamp is not None else time.time())
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO outcomes (
                    endpoint_id, protocol, evidence_type,
                    authenticated_handshake, transfer_completed,
                    goodput_mbps, ttfb_ms, stalled, reconnected,
                    network_context, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    endpoint_id,
                    protocol,
                    evidence_type,
                    int(bool(authenticated_handshake)),
                    int(bool(transfer_completed)),
                    float(goodput_mbps),
                    float(ttfb_ms),
                    int(bool(stalled)),
                    int(bool(reconnected)),
                    network_context or "default",
                    ts,
                ),
            )
            row_id = int(cur.lastrowid or 0)
            # Bounded retention per endpoint
            cur.execute(
                """
                DELETE FROM outcomes
                WHERE endpoint_id = ?
                  AND id NOT IN (
                      SELECT id FROM outcomes
                      WHERE endpoint_id = ?
                      ORDER BY timestamp DESC, id DESC
                      LIMIT ?
                  )
                """,
                (endpoint_id, endpoint_id, self.max_rows_per_endpoint),
            )
            self._conn.commit()
            return row_id

    def record_event(
        self,
        event_type: str,
        endpoint_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        ts: Optional[float] = None,
    ) -> int:
        t = float(ts if ts is not None else time.time())
        payload = json.dumps(details or {}, sort_keys=True)
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO runtime_events (ts, event_type, endpoint_id, details_json)
                VALUES (?, ?, ?, ?)
                """,
                (t, event_type, endpoint_id, payload),
            )
            row_id = int(cur.lastrowid or 0)
            cur.execute(
                """
                DELETE FROM runtime_events
                WHERE id NOT IN (
                    SELECT id FROM runtime_events
                    ORDER BY ts DESC, id DESC
                    LIMIT ?
                )
                """,
                (self.max_event_rows,),
            )
            self._conn.commit()
            return row_id

    def fetch_fresh_outcomes(
        self,
        endpoint_id: str,
        network_context: str = "default",
        ttl_sec: float = 1800.0,
        now: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        t = float(now if now is not None else time.time())
        cutoff = t - float(ttl_sec)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT endpoint_id, protocol, evidence_type,
                       authenticated_handshake, transfer_completed,
                       goodput_mbps, ttfb_ms, stalled, reconnected,
                       network_context, timestamp
                FROM outcomes
                WHERE endpoint_id = ?
                  AND network_context = ?
                  AND timestamp >= ?
                ORDER BY timestamp ASC, id ASC
                """,
                (endpoint_id, network_context, cutoff),
            ).fetchall()
        return [
            {
                "endpoint_id": r["endpoint_id"],
                "protocol": r["protocol"],
                "evidence_type": r["evidence_type"],
                "authenticated_handshake": bool(r["authenticated_handshake"]),
                "transfer_completed": bool(r["transfer_completed"]),
                "goodput_mbps": float(r["goodput_mbps"]),
                "ttfb_ms": float(r["ttfb_ms"]),
                "stalled": bool(r["stalled"]),
                "reconnected": bool(r["reconnected"]),
                "network_context": r["network_context"],
                "timestamp": float(r["timestamp"]),
            }
            for r in rows
        ]

    def endpoint_summary(
        self,
        network_context: str = "default",
        ttl_sec: float = 1800.0,
        now: Optional[float] = None,
    ) -> List[Dict[str, Any]]:
        t = float(now if now is not None else time.time())
        cutoff = t - float(ttl_sec)
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT
                    endpoint_id,
                    protocol,
                    COUNT(*) AS samples,
                    AVG(CASE WHEN authenticated_handshake = 1 AND transfer_completed = 1 AND stalled = 0 THEN 1.0 ELSE 0.0 END) AS completion_rate,
                    AVG(goodput_mbps) AS avg_goodput_mbps,
                    AVG(ttfb_ms) AS avg_ttfb_ms,
                    AVG(stalled) AS stall_rate,
                    MAX(timestamp) AS last_seen
                FROM outcomes
                WHERE network_context = ?
                  AND timestamp >= ?
                GROUP BY endpoint_id, protocol
                ORDER BY completion_rate DESC, avg_goodput_mbps DESC
                """,
                (network_context, cutoff),
            ).fetchall()
        return [
            {
                "endpoint_id": r["endpoint_id"],
                "protocol": r["protocol"],
                "samples": int(r["samples"]),
                "completion_rate": round(float(r["completion_rate"]), 3),
                "avg_goodput_mbps": round(float(r["avg_goodput_mbps"]), 2),
                "avg_ttfb_ms": round(float(r["avg_ttfb_ms"]), 1),
                "stall_rate": round(float(r["stall_rate"]), 3),
                "last_seen": float(r["last_seen"]),
            }
            for r in rows
        ]

    def recent_events(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT ts, event_type, endpoint_id, details_json
                FROM runtime_events
                ORDER BY ts DESC, id DESC
                LIMIT ?
                """,
                (max(1, int(limit)),),
            ).fetchall()
        out = []
        for r in reversed(rows):
            try:
                details = json.loads(r["details_json"])
            except Exception:
                details = {}
            out.append(
                {
                    "ts": float(r["ts"]),
                    "type": r["event_type"],
                    "endpoint_id": r["endpoint_id"],
                    **details,
                }
            )
        return out

    def tracked_endpoints(self) -> List[str]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT DISTINCT endpoint_id FROM outcomes ORDER BY endpoint_id ASC"
            ).fetchall()
        return [str(r["endpoint_id"]) for r in rows]

    def total_verified_outcomes(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS cnt FROM outcomes").fetchone()
        return int(row["cnt"]) if row else 0

    def prune_older_than(self, age_sec: float, now: Optional[float] = None) -> int:
        t = float(now if now is not None else time.time())
        cutoff = t - float(age_sec)
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("DELETE FROM outcomes WHERE timestamp < ?", (cutoff,))
            deleted = int(cur.rowcount or 0)
            self._conn.commit()
            return deleted


__all__ = ["NON_PRODUCTION_EVIDENCE", "SQLiteOutcomeStore"]
