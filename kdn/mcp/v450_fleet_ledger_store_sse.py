"""
Project KDN v4.5.0 — Persistent Cross-Host Ed25519 Fleet Ledger SQLite Store,
Longitudinal Per-ASN / Per-OS Drift Detector & Live Multi-Node Remediation
MCP 2026-07-28 SSE Stream (`kdn.mcp.v450_fleet_ledger_store_sse`)
=============================================================================

Extends v4.4.0 (`kdn.mcp.v440_fleet_ledger_airgap_remediator`) and v4.2.0/v4.3.0
(`SignedDrillLedger`, `MCPProgressStream`, `MultiTurnBlackoutAgentLoop`) across
Windows, Linux, and Rooted Android (`su`) with:

1. Persistent WAL-mode Hash-Chained Fleet Ledger SQLite Store (`FleetQuorumLedger`):
   - Persists multi-host fleet quorum rounds (`fleet_rounds`), verified per-host
     snapshots (`fleet_host_records`), quarantined Byzantine peer audit logs
     (`fleet_quarantine_events`), and autonomous remediation receipts
     (`fleet_remediation_runs`).
   - Enforces sequential `seq == prev_seq + 1` continuity and canonical SHA-256
     `prev_hash -> entry_hash` chaining so offline `verify_chain()` pinpoints
     both silent SQL edits (`hash_mismatch_at_seq:<N>`) and gap deletions
     (`seq_gap_at:<N>`).
2. Longitudinal Per-ASN & Per-OS Drift Detector (`detect_fleet_longitudinal_drift`)
   & Ed25519-Signed Fleet Ledger Bundle (`export_signed_fleet_ledger_bundle` /
   `verify_signed_fleet_ledger_bundle`):
   - Tracks multi-round trajectories across Windows, Linux, and Rooted Android
     (`su`) and across ASNs (`AS58224-TCI`, `AS31549-Shatel`, `AS197207-MCI`,
     `AS44244-Irancell`), flagging persistent degradation streaks, per-ASN
     pass-rate delta regressions, quorum drops, and rogue peer quarantine spikes.
   - Exports a tamper-evident Ed25519-signed `.zip` bundle for offline verification
     and renders Prometheus 0.0.4 longitudinal drift metrics.
3. Live Multi-Node Remediation MCP 2026-07-28 SSE Stream
   (`stream_fleet_remediation_sse_async`):
   - Streams strictly monotonic `notifications/progress` SSE frames
     (`Content-Type: text/event-stream`, terminated by a single JSON-RPC 2.0
     response per MCP `2026-07-28` Streamable HTTP) across degraded fleet hosts
     during bounded `MultiTurnBlackoutAgentLoop` recovery.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import sqlite3
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .v420_live_llm_sse_ledger import (
    MCP_STREAMABLE_PROTOCOL_VERSION,
    MCPProgressStream,
    SUPPORTED_BACKENDS,
    SUPPORTED_OS,
    SignedDrillLedger,
)
from .v430_multiturn_ledger_bundle import (
    MultiTurnBlackoutAgentLoop,
    MultiTurnLoopConfig,
    ToolDispatcher,
    TurnTransport,
    build_os_rollback_plan,
    export_signed_ledger_snapshot,
    generate_ed25519_keypair,
)
from .v440_fleet_ledger_airgap_remediator import (
    PASSING_VERDICTS,
    aggregate_signed_ledger_fleet,
)

FLEET_LEDGER_BUNDLE_SCHEMA = "kdn.fleet-ledger-bundle.v1"

OS_FLEET_LEDGER_PATHS: Dict[str, str] = {
    "windows": r"%LOCALAPPDATA%\KDN\fleet_quorum_ledger.sqlite3",
    "linux": "~/.local/share/kdn/fleet_quorum_ledger.sqlite3",
    "android-root": "/data/adb/kdn/fleet_quorum_ledger.sqlite3",
}

V450_REFERENCES: List[Dict[str, str]] = [
    {
        "title": "MCP Specification 2026-07-28: Streamable HTTP Transport & SSE Progress",
        "url": "https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http",
    },
    {
        "title": "MCP Progress Notifications: progressToken Explained (Oct 2026)",
        "url": "https://eseospace.com/blog/mcp-progress-notifications/",
    },
    {
        "title": "Tamper-Evident SHA-256 Hash-Chained Audit Logs in SQLite Ledgers (Dec 2026)",
        "url": "https://dev.to/faultlessai/tamper-evident-sha-256-hash-chained-audit-logs-in-double-entry-sqlite-ledgers-3p64",
    },
    {
        "title": "Palimpsest Evidence Atlas: Windowed Longitudinal Censorship Interference Tracking (Aug 2026)",
        "url": "https://www.palimpsest.info/data.html",
    },
]

_BASE_DRILL_CACHE: Dict[str, Dict[str, Any]] = {}

_LAST_V450_PROMETHEUS_TEXT: str = (
    "# HELP kdn_v450_fleet_ledger_rounds_total Total fleet quorum rounds stored in SQLite ledger\n"
    "# TYPE kdn_v450_fleet_ledger_rounds_total gauge\n"
    "kdn_v450_fleet_ledger_rounds_total 0\n"
)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_ed25519_priv(pem: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key PEM")
    return key


def _load_ed25519_pub(pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode("utf-8"))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected Ed25519 public key PEM")
    return key


def _pub_hex(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


# ---------------------------------------------------------------------------
# 1. Persistent WAL-mode Hash-Chained Fleet Quorum Ledger SQLite Store
# ---------------------------------------------------------------------------


class FleetQuorumLedger:
    """WAL-mode SQLite ledger persisting multi-host Ed25519 fleet quorum rounds,
    host health records, quarantine events, and autonomous remediation receipts
    linked by a sequential tamper-evident SHA-256 hash chain."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        if self.db_path != ":memory:":
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=FULL;")
        cur.execute("PRAGMA foreign_keys=ON;")
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS fleet_rounds (
                seq INTEGER PRIMARY KEY,
                round_id TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                scenario TEXT NOT NULL,
                operator_key_id TEXT NOT NULL,
                fleet_verdict TEXT NOT NULL,
                nodes_total INTEGER NOT NULL,
                nodes_verified INTEGER NOT NULL,
                nodes_quarantined INTEGER NOT NULL,
                nodes_degraded INTEGER NOT NULL,
                quorum_required INTEGER NOT NULL,
                quorum_met INTEGER NOT NULL,
                avg_pass_rate REAL NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fleet_host_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                round_seq INTEGER NOT NULL REFERENCES fleet_rounds(seq) ON DELETE CASCADE,
                round_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                target_os TEXT NOT NULL,
                asn TEXT NOT NULL,
                transport_channel TEXT NOT NULL,
                latest_verdict TEXT NOT NULL,
                latest_pass_rate REAL NOT NULL,
                degraded INTEGER NOT NULL,
                head_chain_hash TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fleet_quarantine_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                round_seq INTEGER NOT NULL REFERENCES fleet_rounds(seq) ON DELETE CASCADE,
                round_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                asn TEXT NOT NULL,
                transport_channel TEXT NOT NULL,
                reasons_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fleet_remediation_runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                round_seq INTEGER NOT NULL REFERENCES fleet_rounds(seq) ON DELETE CASCADE,
                round_id TEXT NOT NULL,
                host_id TEXT NOT NULL,
                target_os TEXT NOT NULL,
                scenario TEXT NOT NULL,
                prior_verdict TEXT NOT NULL,
                prior_pass_rate REAL NOT NULL,
                remediation_ok INTEGER NOT NULL,
                stop_reason TEXT NOT NULL,
                turns_executed INTEGER NOT NULL,
                tool_calls_executed INTEGER NOT NULL,
                final_summary TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _compute_entry_hash(
        *,
        seq: int,
        round_id: str,
        scenario: str,
        operator_key_id: str,
        fleet_verdict: str,
        nodes_total: int,
        nodes_verified: int,
        nodes_quarantined: int,
        nodes_degraded: int,
        quorum_required: int,
        quorum_met: bool,
        avg_pass_rate: float,
        payload_json: str,
        prev_hash: str,
    ) -> str:
        material = {
            "seq": int(seq),
            "round_id": str(round_id),
            "scenario": str(scenario),
            "operator_key_id": str(operator_key_id),
            "fleet_verdict": str(fleet_verdict),
            "nodes_total": int(nodes_total),
            "nodes_verified": int(nodes_verified),
            "nodes_quarantined": int(nodes_quarantined),
            "nodes_degraded": int(nodes_degraded),
            "quorum_required": int(quorum_required),
            "quorum_met": bool(quorum_met),
            "avg_pass_rate": round(float(avg_pass_rate), 6),
            "payload_sha256": _sha256_hex(payload_json.encode("utf-8")),
            "prev_hash": str(prev_hash),
        }
        return _sha256_hex(_canonical_json_bytes(material))

    def record_fleet_round(
        self,
        *,
        round_id: str,
        scenario: str,
        operator_key_id: str,
        fleet_agg: Dict[str, Any],
        remediations: Optional[List[Dict[str, Any]]] = None,
    ) -> Dict[str, Any]:
        """Append a verified fleet quorum round and associated host/quarantine/remediation rows."""
        cur = self._conn.cursor()
        last = cur.execute(
            "SELECT seq, entry_hash FROM fleet_rounds ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        next_seq = (int(last["seq"]) + 1) if last is not None else 1
        prev_hash = str(last["entry_hash"]) if last is not None else self.GENESIS_HASH

        verified_nodes = fleet_agg.get("verified_nodes") or []
        quarantined_nodes = fleet_agg.get("quarantined_nodes") or []
        rates = [float(n.get("latest_pass_rate", 0.0)) for n in verified_nodes]
        avg_pass_rate = round(sum(rates) / len(rates), 6) if rates else 0.0

        nodes_total = int(fleet_agg.get("nodes_total", len(verified_nodes) + len(quarantined_nodes)))
        nodes_verified = int(fleet_agg.get("nodes_verified", len(verified_nodes)))
        nodes_quarantined = int(fleet_agg.get("nodes_quarantined", len(quarantined_nodes)))
        nodes_degraded = int(fleet_agg.get("nodes_degraded", 0))
        quorum_required = int(fleet_agg.get("quorum_required", 1))
        quorum_met = bool(fleet_agg.get("quorum_met", False))
        fleet_verdict = str(fleet_agg.get("fleet_verdict", "UNKNOWN"))

        payload_obj = {
            "os_matrix": fleet_agg.get("os_matrix") or {},
            "asn_matrix": fleet_agg.get("asn_matrix") or {},
            "verified_hosts": [str(n.get("host_id", "")) for n in verified_nodes],
            "quarantined_hosts": [str(q.get("host_id", "")) for q in quarantined_nodes],
        }
        payload_json = _canonical_json_bytes(payload_obj).decode("utf-8")
        entry_hash = self._compute_entry_hash(
            seq=next_seq,
            round_id=round_id,
            scenario=scenario,
            operator_key_id=operator_key_id,
            fleet_verdict=fleet_verdict,
            nodes_total=nodes_total,
            nodes_verified=nodes_verified,
            nodes_quarantined=nodes_quarantined,
            nodes_degraded=nodes_degraded,
            quorum_required=quorum_required,
            quorum_met=quorum_met,
            avg_pass_rate=avg_pass_rate,
            payload_json=payload_json,
            prev_hash=prev_hash,
        )
        created_at = datetime.now(timezone.utc).isoformat()

        cur.execute(
            """
            INSERT INTO fleet_rounds (
                seq, round_id, created_at, scenario, operator_key_id, fleet_verdict,
                nodes_total, nodes_verified, nodes_quarantined, nodes_degraded,
                quorum_required, quorum_met, avg_pass_rate, payload_json, prev_hash, entry_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_seq,
                round_id,
                created_at,
                scenario,
                operator_key_id,
                fleet_verdict,
                nodes_total,
                nodes_verified,
                nodes_quarantined,
                nodes_degraded,
                quorum_required,
                1 if quorum_met else 0,
                avg_pass_rate,
                payload_json,
                prev_hash,
                entry_hash,
            ),
        )

        for node in verified_nodes:
            cur.execute(
                """
                INSERT INTO fleet_host_records (
                    round_seq, round_id, host_id, target_os, asn, transport_channel,
                    latest_verdict, latest_pass_rate, degraded, head_chain_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    round_id,
                    str(node.get("host_id", "unknown")),
                    str(node.get("target_os", "linux")),
                    str(node.get("asn", "AS0")),
                    str(node.get("transport_channel", "direct-zip")),
                    str(node.get("latest_verdict", "UNKNOWN")),
                    float(node.get("latest_pass_rate", 0.0)),
                    1 if node.get("degraded") else 0,
                    str(node.get("head_chain_hash", "")),
                ),
            )

        for q in quarantined_nodes:
            cur.execute(
                """
                INSERT INTO fleet_quarantine_events (
                    round_seq, round_id, host_id, asn, transport_channel, reasons_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    next_seq,
                    round_id,
                    str(q.get("host_id", "unknown")),
                    str(q.get("asn", "AS0")),
                    str(q.get("transport_channel", "unknown")),
                    json.dumps(q.get("reasons") or [], ensure_ascii=False),
                ),
            )

        if remediations:
            self._insert_remediations(cur, next_seq, round_id, remediations)

        self._conn.commit()
        return {
            "ok": True,
            "seq": next_seq,
            "round_id": round_id,
            "created_at": created_at,
            "fleet_verdict": fleet_verdict,
            "avg_pass_rate": round(avg_pass_rate, 4),
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def _insert_remediations(
        self,
        cur: sqlite3.Cursor,
        round_seq: int,
        round_id: str,
        remediations: List[Dict[str, Any]],
    ) -> None:
        for rem in remediations:
            cur.execute(
                """
                INSERT INTO fleet_remediation_runs (
                    round_seq, round_id, host_id, target_os, scenario,
                    prior_verdict, prior_pass_rate, remediation_ok,
                    stop_reason, turns_executed, tool_calls_executed, final_summary
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(round_seq),
                    str(round_id),
                    str(rem.get("host_id", "unknown")),
                    str(rem.get("target_os", "linux")),
                    str(rem.get("scenario", "iran-phased-nin-blackout-drill")),
                    str(rem.get("prior_verdict", "UNKNOWN")),
                    float(rem.get("prior_pass_rate", 0.0)),
                    1 if rem.get("remediation_ok") else 0,
                    str(rem.get("stop_reason", "unknown")),
                    int(rem.get("turns_executed", 0)),
                    int(rem.get("tool_calls_executed", 0)),
                    str(rem.get("final_summary", "")),
                ),
            )

    def record_remediations(
        self,
        *,
        round_seq: int,
        round_id: str,
        remediations: List[Dict[str, Any]],
    ) -> int:
        cur = self._conn.cursor()
        self._insert_remediations(cur, round_seq, round_id, remediations)
        self._conn.commit()
        return len(remediations)

    def list_rounds(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM fleet_rounds ORDER BY seq ASC").fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["quorum_met"] = bool(d["quorum_met"])
            out.append(d)
        return out

    def list_host_records(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM fleet_host_records ORDER BY round_seq ASC, id ASC"
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["degraded"] = bool(d["degraded"])
            out.append(d)
        return out

    def list_quarantine_events(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM fleet_quarantine_events ORDER BY round_seq ASC, id ASC"
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            try:
                d["reasons"] = json.loads(d.pop("reasons_json"))
            except Exception:
                d["reasons"] = []
            out.append(d)
        return out

    def list_remediation_runs(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM fleet_remediation_runs ORDER BY round_seq ASC, id ASC"
        ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["remediation_ok"] = bool(d["remediation_ok"])
            out.append(d)
        return out

    def verify_chain(self) -> Dict[str, Any]:
        """Verify sequential `seq == prev_seq + 1` continuity and SHA-256 `prev_hash -> entry_hash` links."""
        rounds = self.list_rounds()
        return verify_fleet_round_chain(rounds)


def verify_fleet_round_chain(rounds: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Pure-function chain verifier usable both on live SQLite ledgers and exported bundles."""
    expected_seq = 1
    expected_prev = FleetQuorumLedger.GENESIS_HASH
    errors: List[str] = []
    head_seq = 0
    head_hash = FleetQuorumLedger.GENESIS_HASH

    for row in rounds:
        seq = int(row["seq"])
        if seq != expected_seq:
            errors.append(f"seq_gap_at:{seq} (expected {expected_seq})")
        if str(row["prev_hash"]) != expected_prev:
            errors.append(f"prev_hash_mismatch_at_seq:{seq}")

        recomputed = FleetQuorumLedger._compute_entry_hash(
            seq=seq,
            round_id=str(row["round_id"]),
            scenario=str(row["scenario"]),
            operator_key_id=str(row["operator_key_id"]),
            fleet_verdict=str(row["fleet_verdict"]),
            nodes_total=int(row["nodes_total"]),
            nodes_verified=int(row["nodes_verified"]),
            nodes_quarantined=int(row["nodes_quarantined"]),
            nodes_degraded=int(row["nodes_degraded"]),
            quorum_required=int(row["quorum_required"]),
            quorum_met=bool(row["quorum_met"]),
            avg_pass_rate=float(row["avg_pass_rate"]),
            payload_json=str(row["payload_json"]),
            prev_hash=str(row["prev_hash"]),
        )
        if recomputed != str(row["entry_hash"]):
            errors.append(f"hash_mismatch_at_seq:{seq}")

        expected_prev = str(row["entry_hash"])
        expected_seq = seq + 1
        head_seq = seq
        head_hash = str(row["entry_hash"])

    return {
        "ok": len(errors) == 0,
        "rounds_checked": len(rounds),
        "head_seq": head_seq,
        "head_hash": head_hash,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# 2. Longitudinal Per-ASN / Per-OS Drift Detector & Ed25519 Bundle Export
# ---------------------------------------------------------------------------


def detect_fleet_longitudinal_drift(
    ledger: FleetQuorumLedger,
    *,
    pass_rate_drop_threshold: float = 0.05,
    min_degraded_streak: int = 2,
) -> Dict[str, Any]:
    """Analyze multi-round trajectories across ASNs, OS targets, hosts, and quarantine logs."""
    rounds = ledger.list_rounds()
    host_records = ledger.list_host_records()
    quarantine_events = ledger.list_quarantine_events()

    asn_series: Dict[str, Dict[int, List[float]]] = {}
    os_series: Dict[str, Dict[int, List[float]]] = {}
    host_history: Dict[str, List[Dict[str, Any]]] = {}

    for rec in host_records:
        seq = int(rec["round_seq"])
        rate = float(rec["latest_pass_rate"])
        asn = str(rec["asn"])
        target_os = str(rec["target_os"])
        host_id = str(rec["host_id"])

        asn_series.setdefault(asn, {}).setdefault(seq, []).append(rate)
        os_series.setdefault(target_os, {}).setdefault(seq, []).append(rate)
        host_history.setdefault(host_id, []).append(rec)

    def _summarize_dimension(series_map: Dict[str, Dict[int, List[float]]]) -> Dict[str, Dict[str, Any]]:
        summary: Dict[str, Dict[str, Any]] = {}
        for key, per_round in sorted(series_map.items()):
            seqs = sorted(per_round.keys())
            round_avgs = [round(sum(per_round[s]) / len(per_round[s]), 4) for s in seqs]
            first_rate = round_avgs[0] if round_avgs else 0.0
            latest_rate = round_avgs[-1] if round_avgs else 0.0
            delta = round(latest_rate - first_rate, 4)
            degraded_rounds = sum(1 for r in round_avgs if r < 0.85)
            drift_alert = (delta <= -abs(pass_rate_drop_threshold)) or (
                degraded_rounds >= min_degraded_streak
            )
            summary[key] = {
                "rounds_observed": len(seqs),
                "first_pass_rate": first_rate,
                "latest_pass_rate": latest_rate,
                "pass_rate_delta": delta,
                "degraded_rounds": degraded_rounds,
                "drift_alert": drift_alert,
                "trajectory": round_avgs,
            }
        return summary

    asn_drift = _summarize_dimension(asn_series)
    os_drift = _summarize_dimension(os_series)

    persistent_degraded_hosts: List[Dict[str, Any]] = []
    for host_id, records in sorted(host_history.items()):
        records_sorted = sorted(records, key=lambda r: int(r["round_seq"]))
        streak = 0
        for rec in reversed(records_sorted):
            if rec["degraded"]:
                streak += 1
            else:
                break
        if streak >= min_degraded_streak:
            latest = records_sorted[-1]
            persistent_degraded_hosts.append(
                {
                    "host_id": host_id,
                    "target_os": latest["target_os"],
                    "asn": latest["asn"],
                    "degraded_streak": streak,
                    "latest_pass_rate": round(float(latest["latest_pass_rate"]), 4),
                    "latest_verdict": latest["latest_verdict"],
                }
            )

    quarantined_by_host: Dict[str, int] = {}
    for ev in quarantine_events:
        h = str(ev["host_id"])
        quarantined_by_host[h] = quarantined_by_host.get(h, 0) + 1

    quorum_failures = [r["round_id"] for r in rounds if not r["quorum_met"]]
    flagged_asns = [k for k, v in asn_drift.items() if v["drift_alert"]]
    flagged_os = [k for k, v in os_drift.items() if v["drift_alert"]]

    if quorum_failures:
        drift_status = "CRITICAL_QUORUM_DRIFT"
    elif persistent_degraded_hosts:
        drift_status = "PERSISTENT_DEGRADATION_DRIFT"
    elif flagged_asns or flagged_os:
        drift_status = "ASN_REGRESSION_DRIFT"
    else:
        drift_status = "STABLE"

    return {
        "rounds_analyzed": len(rounds),
        "drift_status": drift_status,
        "pass_rate_drop_threshold": pass_rate_drop_threshold,
        "min_degraded_streak": min_degraded_streak,
        "quorum_failures": quorum_failures,
        "flagged_asns": flagged_asns,
        "flagged_os": flagged_os,
        "asn_drift": asn_drift,
        "os_drift": os_drift,
        "persistent_degraded_hosts": persistent_degraded_hosts,
        "quarantine_events_total": len(quarantine_events),
        "quarantined_by_host": quarantined_by_host,
    }


def export_signed_fleet_ledger_bundle(
    ledger: FleetQuorumLedger,
    *,
    operator_private_key_pem: str,
    fleet_id: str = "kdn-fleet-primary",
) -> Dict[str, Any]:
    """Export an Ed25519-signed `.zip` bundle of the entire persistent FleetQuorumLedger."""
    priv = _load_ed25519_priv(operator_private_key_pem)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    chain_status = ledger.verify_chain()
    dump_obj = {
        "schema": FLEET_LEDGER_BUNDLE_SCHEMA,
        "fleet_id": fleet_id,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "rounds": ledger.list_rounds(),
        "host_records": ledger.list_host_records(),
        "quarantine_events": ledger.list_quarantine_events(),
        "remediation_runs": ledger.list_remediation_runs(),
    }
    dump_bytes = _canonical_json_bytes(dump_obj)
    dump_sha256 = _sha256_hex(dump_bytes)

    manifest = {
        "schema": FLEET_LEDGER_BUNDLE_SCHEMA,
        "fleet_id": fleet_id,
        "round_count": len(dump_obj["rounds"]),
        "host_record_count": len(dump_obj["host_records"]),
        "quarantine_event_count": len(dump_obj["quarantine_events"]),
        "remediation_run_count": len(dump_obj["remediation_runs"]),
        "head_seq": chain_status["head_seq"],
        "head_hash": chain_status["head_hash"],
        "dump_sha256": dump_sha256,
        "exported_at": dump_obj["exported_at"],
    }
    manifest_bytes = _canonical_json_bytes(manifest)
    sig_hex = priv.sign(manifest_bytes).hex()
    sig_obj = {
        "alg": "Ed25519",
        "public_key_pem": pub_pem,
        "public_key_hex": _pub_hex(priv.public_key()),
        "signature_hex": sig_hex,
    }

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("fleet_ledger_dump.json", dump_bytes)
        zf.writestr("manifest.json", manifest_bytes)
        zf.writestr("signature.json", _canonical_json_bytes(sig_obj))

    zip_bytes = buf.getvalue()
    return {
        "ok": chain_status["ok"],
        "fleet_id": fleet_id,
        "zip_sha256": _sha256_hex(zip_bytes),
        "zip_bytes_len": len(zip_bytes),
        "zip_bytes_b64": base64.b64encode(zip_bytes).decode("ascii"),
        "manifest": manifest,
    }


def verify_signed_fleet_ledger_bundle(
    zip_bytes: bytes,
    *,
    pinned_pubkey_pem: str,
) -> Dict[str, Any]:
    """Offline fail-closed verification of an exported Ed25519-signed fleet ledger bundle."""
    errors: List[str] = []
    pinned_pub = _load_ed25519_pub(pinned_pubkey_pem)
    expected_pub_hex = _pub_hex(pinned_pub)

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            dump_bytes = zf.read("fleet_ledger_dump.json")
            manifest_bytes = zf.read("manifest.json")
            sig_obj = json.loads(zf.read("signature.json").decode("utf-8"))
    except Exception as exc:
        return {"ok": False, "errors": [f"Bundle zip parse failed: {exc}"]}

    manifest = json.loads(manifest_bytes.decode("utf-8"))
    dump_obj = json.loads(dump_bytes.decode("utf-8"))

    pinned_key_matched = str(sig_obj.get("public_key_hex", "")) == expected_pub_hex
    if not pinned_key_matched:
        errors.append("Pinned operator Ed25519 public key mismatch")

    sig_valid = False
    try:
        pinned_pub.verify(bytes.fromhex(str(sig_obj.get("signature_hex", ""))), manifest_bytes)
        sig_valid = True
    except (ValueError, InvalidSignature):
        errors.append("Ed25519 signature verification failed on fleet ledger manifest")

    dump_digest_valid = _sha256_hex(dump_bytes) == str(manifest.get("dump_sha256", ""))
    if not dump_digest_valid:
        errors.append("fleet_ledger_dump.json SHA-256 digest mismatch")

    chain_res = verify_fleet_round_chain(dump_obj.get("rounds") or [])
    if not chain_res["ok"]:
        errors.extend(chain_res["errors"])

    if chain_res["head_hash"] != manifest.get("head_hash"):
        errors.append("Manifest head_hash does not match verified round chain head")

    return {
        "ok": len(errors) == 0,
        "pinned_key_matched": pinned_key_matched,
        "signature_valid": sig_valid,
        "dump_digest_valid": dump_digest_valid,
        "chain_valid": chain_res["ok"],
        "rounds_verified": chain_res["rounds_checked"],
        "head_seq": chain_res["head_seq"],
        "head_hash": chain_res["head_hash"],
        "errors": errors,
    }


def render_v450_fleet_drift_prometheus(
    drift: Dict[str, Any],
    chain_status: Dict[str, Any],
) -> str:
    """Render Prometheus 0.0.4 exposition text for persistent fleet ledger & longitudinal drift."""
    lines = [
        "# HELP kdn_v450_fleet_ledger_rounds_total Total fleet quorum rounds stored in SQLite ledger",
        "# TYPE kdn_v450_fleet_ledger_rounds_total gauge",
        f"kdn_v450_fleet_ledger_rounds_total {int(drift.get('rounds_analyzed', 0))}",
        "# HELP kdn_v450_fleet_ledger_chain_valid Whether SQLite hash chain verified intact (1=yes, 0=no)",
        "# TYPE kdn_v450_fleet_ledger_chain_valid gauge",
        f"kdn_v450_fleet_ledger_chain_valid {1 if chain_status.get('ok') else 0}",
        "# HELP kdn_v450_fleet_persistent_degraded_hosts Count of hosts with multi-round degradation streaks",
        "# TYPE kdn_v450_fleet_persistent_degraded_hosts gauge",
        f"kdn_v450_fleet_persistent_degraded_hosts {len(drift.get('persistent_degraded_hosts') or [])}",
        "# HELP kdn_v450_fleet_quarantine_events_total Cumulative quarantined Byzantine peer events",
        "# TYPE kdn_v450_fleet_quarantine_events_total counter",
        f"kdn_v450_fleet_quarantine_events_total {int(drift.get('quarantine_events_total', 0))}",
        "# HELP kdn_v450_asn_pass_rate_delta Pass-rate delta across stored fleet rounds per ASN",
        "# TYPE kdn_v450_asn_pass_rate_delta gauge",
    ]
    for asn, info in sorted((drift.get("asn_drift") or {}).items()):
        safe_asn = str(asn).replace('"', "")
        lines.append(
            f'kdn_v450_asn_pass_rate_delta{{asn="{safe_asn}"}} {float(info.get("pass_rate_delta", 0.0)):.4f}'
        )
    lines.extend(
        [
            "# HELP kdn_v450_os_pass_rate_delta Pass-rate delta across stored fleet rounds per OS",
            "# TYPE kdn_v450_os_pass_rate_delta gauge",
        ]
    )
    for os_name, info in sorted((drift.get("os_drift") or {}).items()):
        safe_os = str(os_name).replace('"', "")
        lines.append(
            f'kdn_v450_os_pass_rate_delta{{os="{safe_os}"}} {float(info.get("pass_rate_delta", 0.0)):.4f}'
        )
    return "\n".join(lines) + "\n"


def get_last_v450_prometheus_metrics() -> str:
    return _LAST_V450_PROMETHEUS_TEXT


# ---------------------------------------------------------------------------
# 3. Live Multi-Node Remediation MCP 2026-07-28 SSE Stream
# ---------------------------------------------------------------------------


async def stream_fleet_remediation_sse_async(
    degraded_nodes: List[Dict[str, Any]],
    *,
    backend: str = "ollama",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    max_turns: int = 4,
    live_probe: bool = False,
    allow_lan: bool = False,
    progress_token: str | int = "kdn-v450-fleet-remediate-1",
    request_id: str | int = "v450-remediate-req-1",
    turn_transport: Optional[TurnTransport] = None,
    tool_dispatcher: Optional[ToolDispatcher] = None,
) -> Dict[str, Any]:
    """Execute bounded multi-turn remediation across degraded fleet nodes and emit
    strictly monotonic MCP 2026-07-28 `notifications/progress` SSE frames terminated
    by the final JSON-RPC response frame."""
    total_units = max(1, len(degraded_nodes) * 2 + 1)
    stream = MCPProgressStream(progress_token=progress_token, total=float(total_units))
    sse_frames: List[str] = []
    remediations: List[Dict[str, Any]] = []

    step = 1
    sse_frames.append(
        stream.emit(
            float(step),
            f"Initialized v4.5.0 multi-node remediation stream for {len(degraded_nodes)} degraded host(s)",
        )
    )

    for node in degraded_nodes:
        host_id = str(node.get("host_id", "unknown"))
        target_os = str(node.get("target_os", "linux"))
        scenario = str(node.get("latest_scenario", "iran-phased-nin-blackout-drill"))
        step += 1
        sse_frames.append(
            stream.emit(
                float(step),
                f"[{host_id} | {target_os}] Dispatching MultiTurnBlackoutAgentLoop ({backend})",
            )
        )
        cfg = MultiTurnLoopConfig(
            backend=backend,
            model=model,
            endpoint=endpoint,
            scenario=scenario,
            target_os=target_os,
            max_turns=max_turns,
            live_probe=live_probe,
            allow_lan=allow_lan,
            progress_token=f"{progress_token}:{host_id}",
        )
        loop = MultiTurnBlackoutAgentLoop(
            cfg,
            turn_transport=turn_transport,
            tool_dispatcher=tool_dispatcher,
        )
        loop_res = await loop.run_async()
        rec = {
            "host_id": host_id,
            "target_os": target_os,
            "scenario": scenario,
            "prior_verdict": node.get("latest_verdict", "DRILL_FAILED"),
            "prior_pass_rate": float(node.get("latest_pass_rate", 0.0)),
            "remediation_ok": bool(loop_res["ok"]),
            "stop_reason": str(loop_res["stop_reason"]),
            "turns_executed": int(loop_res["turns_executed"]),
            "tool_calls_executed": int(loop_res["tool_calls_executed"]),
            "final_summary": str(loop_res.get("final_summary", "")),
            "rollback_plan": loop_res.get("rollback_plan")
            or build_os_rollback_plan(target_os, reason="FLEET_NODE_REMEDIATION"),
        }
        remediations.append(rec)
        step += 1
        sse_frames.append(
            stream.emit(
                float(step),
                f"[{host_id} | {target_os}] Completed remediation (ok={rec['remediation_ok']}, stop={rec['stop_reason']})",
            )
        )

    final_payload = {
        "ok": all(r["remediation_ok"] for r in remediations) if remediations else True,
        "protocol_version": MCP_STREAMABLE_PROTOCOL_VERSION,
        "progress_token": progress_token,
        "hosts_remediated": len(remediations),
        "remediations": remediations,
    }
    sse_frames.append(stream.finish(request_id=request_id, result=final_payload))
    return {
        **final_payload,
        "sse_frames": sse_frames,
        "sse_frame_count": len(sse_frames),
        "stream_closed": stream.closed,
    }


# ---------------------------------------------------------------------------
# 4. Top-Level v4.5.0 End-to-End Orchestrator
# ---------------------------------------------------------------------------


async def run_v450_fleet_ledger_store_async(
    *,
    backend: str = "ollama",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    scenario: str = "iran-phased-nin-blackout-drill",
    rounds: int = 3,
    ledger_path: str = ":memory:",
    simulate_asn_drift: bool = True,
    include_rogue_node: bool = True,
    auto_remediate: bool = True,
    max_turns: int = 4,
    progress_token: str | int = "kdn-v450-fleet-sse-1",
    live_probe: bool = False,
    allow_lan: bool = False,
    turn_transport: Optional[TurnTransport] = None,
    tool_dispatcher: Optional[ToolDispatcher] = None,
    base_drill_override: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run multi-round persistent FleetQuorumLedger persistence, longitudinal per-ASN/per-OS
    drift detection, Ed25519 signed bundle verification, and live MCP 2026-07-28 SSE remediation."""
    global _LAST_V450_PROMETHEUS_TEXT
    import kdn
    from .v400_blackout_drill_runner import run_v400_blackout_drill_async

    norm_backend = backend.strip().lower()
    if norm_backend not in SUPPORTED_BACKENDS:
        norm_backend = "ollama"
    n_rounds = max(2, min(5, int(rounds)))

    kp_operator = generate_ed25519_keypair()
    kp_rogue = generate_ed25519_keypair()

    if base_drill_override is not None:
        base_drill = base_drill_override
    elif scenario in _BASE_DRILL_CACHE:
        base_drill = _BASE_DRILL_CACHE[scenario]
    else:
        base_drill = await run_v400_blackout_drill_async(
            scenario=scenario, target_os="linux"
        )
        _BASE_DRILL_CACHE[scenario] = base_drill
    transcript = base_drill["audit_transcript"]
    t_jsonl = str(transcript["jsonl"])
    t_hmac = str(transcript["hmac_sha256"])
    stages_passed = int(base_drill["stages_passed"])
    total_stages = int(base_drill["total_stages"])
    base_verdict = str(base_drill["verdict"])

    fleet_ledger = FleetQuorumLedger(ledger_path)
    round_receipts: List[Dict[str, Any]] = []
    latest_agg: Dict[str, Any] = {}
    try:
        for r_idx in range(1, n_rounds + 1):
            round_id = f"fleet-round-{r_idx:02d}"
            # Simulate progressive longitudinal degradation across ASNs/OS:
            # - Linux (AS58224-TCI): consistently healthy
            # - Windows (AS31549-Shatel): healthy in round 1, dips on final round if simulate_asn_drift
            # - Rooted Android (AS197207-MCI): persistently degraded from round 2 onward if simulate_asn_drift
            win_degraded = simulate_asn_drift and (r_idx == n_rounds)
            android_degraded = simulate_asn_drift and (r_idx >= 2)

            specs: List[Tuple[str, str, str, str, int, str, bool]] = [
                ("kdn-linux-tehran-01", "linux", "AS58224-TCI", base_verdict, stages_passed, "fountain-qr", False),
                (
                    "kdn-win11-isfahan-02",
                    "windows",
                    "AS31549-Shatel",
                    "DRILL_FAILED" if win_degraded else base_verdict,
                    max(1, total_stages - 2) if win_degraded else stages_passed,
                    "lan-mesh-zip",
                    False,
                ),
                (
                    "kdn-android-mci-03",
                    "android-root",
                    "AS197207-MCI",
                    "DRILL_FAILED" if android_degraded else base_verdict,
                    1 if android_degraded else stages_passed,
                    "dtn-mule-zip",
                    False,
                ),
            ]
            if include_rogue_node and (r_idx in (1, n_rounds)):
                specs.append(
                    ("kdn-rogue-impostor-99", "linux", "AS44244-Irancell", base_verdict, stages_passed, "untrusted-relay", True)
                )

            fleet_inputs: List[Dict[str, Any]] = []
            for host_id, os_name, asn, verdict, passed_cnt, chan_label, is_rogue in specs:
                node_ledger = SignedDrillLedger(":memory:")
                try:
                    node_ledger.record_drill(
                        run_id=f"{host_id}-{round_id}",
                        scenario=scenario,
                        target_os=os_name,
                        backend=norm_backend,
                        model=model or "qwen3:8b",
                        verdict=verdict,
                        steps_passed=passed_cnt,
                        steps_total=total_stages,
                        transcript_jsonl=t_jsonl,
                        transcript_hmac=t_hmac,
                    )
                    snap = export_signed_ledger_snapshot(
                        node_ledger,
                        host_id=host_id,
                        target_os=os_name,
                        private_key_pem=kp_rogue["private_key_pem"] if is_rogue else kp_operator["private_key_pem"],
                    )
                finally:
                    node_ledger.close()

                fleet_inputs.append(
                    {
                        "host_id": host_id,
                        "asn": asn,
                        "transport_channel": chan_label,
                        "zip_bytes": base64.b64decode(snap["zip_bytes_b64"]),
                    }
                )

            latest_agg = aggregate_signed_ledger_fleet(
                fleet_inputs,
                pinned_pubkey_pem=kp_operator["public_key_pem"],
            )
            receipt = fleet_ledger.record_fleet_round(
                round_id=round_id,
                scenario=scenario,
                operator_key_id=kp_operator["key_id"],
                fleet_agg=latest_agg,
            )
            round_receipts.append(receipt)

        # Stream live multi-node MCP 2026-07-28 remediation SSE for degraded nodes in the latest round
        sse_report: Dict[str, Any] = {
            "ok": True,
            "protocol_version": MCP_STREAMABLE_PROTOCOL_VERSION,
            "progress_token": progress_token,
            "hosts_remediated": 0,
            "remediations": [],
            "sse_frames": [],
            "sse_frame_count": 0,
            "stream_closed": True,
        }
        if auto_remediate and latest_agg.get("degraded_nodes"):
            sse_report = await stream_fleet_remediation_sse_async(
                latest_agg["degraded_nodes"],
                backend=norm_backend,
                model=model,
                endpoint=endpoint,
                max_turns=max_turns,
                live_probe=live_probe,
                allow_lan=allow_lan,
                progress_token=progress_token,
                turn_transport=turn_transport,
                tool_dispatcher=tool_dispatcher,
            )
            if sse_report["remediations"]:
                fleet_ledger.record_remediations(
                    round_seq=round_receipts[-1]["seq"],
                    round_id=round_receipts[-1]["round_id"],
                    remediations=sse_report["remediations"],
                )

        chain_status = fleet_ledger.verify_chain()
        drift_report = detect_fleet_longitudinal_drift(fleet_ledger)
        bundle_export = export_signed_fleet_ledger_bundle(
            fleet_ledger,
            operator_private_key_pem=kp_operator["private_key_pem"],
            fleet_id="kdn-3os-fleet",
        )
        bundle_verify = verify_signed_fleet_ledger_bundle(
            base64.b64decode(bundle_export["zip_bytes_b64"]),
            pinned_pubkey_pem=kp_operator["public_key_pem"],
        )
        prom_text = render_v450_fleet_drift_prometheus(drift_report, chain_status)
        _LAST_V450_PROMETHEUS_TEXT = prom_text
    finally:
        fleet_ledger.close()

    return {
        "ok": bool(chain_status["ok"] and bundle_verify["ok"] and sse_report["ok"]),
        "version": kdn.__version__,
        "milestone": "v4.5.0-fleet-ledger-store-sse",
        "supported_os": list(SUPPORTED_OS),
        "os_ledger_paths": OS_FLEET_LEDGER_PATHS,
        "scenario": scenario,
        "operator_key_id": kp_operator["key_id"],
        "rounds_recorded": len(round_receipts),
        "round_receipts": round_receipts,
        "chain_verification": chain_status,
        "longitudinal_drift": drift_report,
        "signed_bundle": {
            "fleet_id": bundle_export["fleet_id"],
            "zip_sha256": bundle_export["zip_sha256"],
            "zip_bytes_len": bundle_export["zip_bytes_len"],
            "manifest": bundle_export["manifest"],
            "verification": bundle_verify,
        },
        "remediation_sse": {
            "ok": sse_report["ok"],
            "protocol_version": sse_report["protocol_version"],
            "progress_token": sse_report["progress_token"],
            "hosts_remediated": sse_report["hosts_remediated"],
            "sse_frame_count": sse_report["sse_frame_count"],
            "stream_closed": sse_report["stream_closed"],
            "remediations": sse_report["remediations"],
            "sse_frames": sse_report["sse_frames"],
        },
        "prometheus_metrics": prom_text,
        "references": V450_REFERENCES,
    }


def run_v450_fleet_ledger_store(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(run_v450_fleet_ledger_store_async(**kwargs))


__all__ = [
    "FLEET_LEDGER_BUNDLE_SCHEMA",
    "OS_FLEET_LEDGER_PATHS",
    "V450_REFERENCES",
    "FleetQuorumLedger",
    "verify_fleet_round_chain",
    "detect_fleet_longitudinal_drift",
    "export_signed_fleet_ledger_bundle",
    "verify_signed_fleet_ledger_bundle",
    "render_v450_fleet_drift_prometheus",
    "get_last_v450_prometheus_metrics",
    "stream_fleet_remediation_sse_async",
    "run_v450_fleet_ledger_store_async",
    "run_v450_fleet_ledger_store",
]
