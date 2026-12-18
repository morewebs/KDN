"""
Project KDN v6.3.0 — Air-Gapped Post-Cutover Receipt Return-Channel Bridge &
Closed-Loop Bandit Fleet Reconciler (`kdn.router.v630_airgap_receipt_reconciler`)
=================================================================================

Closes the bidirectional air-gapped control loop (`v6.0.0 -> v6.1.0 -> v6.2.0
-> v6.3.0`) across **Windows, Linux, and Rooted Android (`su`)**:
  - Executes a live `v6.2.0` offline multi-OS atomic staging cutover (supporting
    both all-healthy cutovers and partial-OS post-cutover rollback drills).
  - Packages Ed25519-signed post-cutover receipts (`APPLIED_HEALTHY` /
    `ROLLED_BACK_ON_HEALTH_FAILURE`) into a zlib-compressed air-gap return
    capsule (`kdn.airgap_return_receipt_bundle.v1`) and transports it back to
    the control plane over drop-tolerant Fountain-QR optical droplets with
    automatic Acoustic-FSK WAV failover (`transport_envelope_airgap`).
  - Verifies every returned receipt fail-closed against the pinned node
    Ed25519 public key (`verify_post_cutover_receipt`) and persists reconciled
    receipts in a crash-safe WAL-mode SQLite `ControlPlaneReconciliationStore`
    (`PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `BEGIN IMMEDIATE`,
    `PRAGMA wal_checkpoint(TRUNCATE)`) with anti-replay uniqueness on
    `(node_id, cutover_epoch, target_os)` and a SHA-256 hash-chained audit
    ledger (`verify_chain()`).
  - Applies missingness-aware exponentially discounted bandit penalty updates
    (`gamma=0.75`) strictly to observed rolled-back `(target_asn, carrier_plan,
    target_os)` arms (never mutating unobserved healthy arms) and selects the
    next highest-survival Iran NIN protocol-whitelist fallback carrier.
  - Emits an Ed25519-signed `remediation_epoch = cutover_epoch + 1` targeted
    remediation manifest scoped strictly to the rolled-back OS subset while
    guaranteeing zero churn on healthy OS targets.
  - Enforces 5 fail-closed adversarial reconciliation gates and exports
    Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import shutil
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


REQUIRED_OS_TARGETS: Tuple[str, ...] = ("android-root", "linux", "windows")
GENESIS_CHAIN_HASH: str = "0" * 64

# Ranked Iran NIN / Filternet protocol-whitelist fallback ladder
IRAN_NIN_FALLBACK_LADDER: Tuple[Dict[str, Any], ...] = (
    {
        "carrier": "vless-reality-xhttp",
        "prior_score": 0.90,
        "plane": "https-443",
    },
    {
        "carrier": "vaydns-tcp53-fallback+xhttp-dual",
        "prior_score": 0.88,
        "plane": "dns-tcp53+https-443",
    },
    {
        "carrier": "shadowtls-v3-h2",
        "prior_score": 0.85,
        "plane": "tls13-443",
    },
    {
        "carrier": "vaydns-tcp53-soar",
        "prior_score": 0.82,
        "plane": "dns-tcp53",
    },
    {
        "carrier": "amneziawg-v2-cps-udp",
        "prior_score": 0.78,
        "plane": "udp-obfs",
    },
)

_LAST_V630_PROMETHEUS_METRICS: str = (
    "# HELP kdn_v630_reconciliation_ok Whether the last v6.3.0 air-gap receipt reconciliation succeeded (1=yes, 0=no)\n"
    "# TYPE kdn_v630_reconciliation_ok gauge\n"
    "kdn_v630_reconciliation_ok 0\n"
)


def _canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ControlPlaneReconciliationStore:
    """
    Crash-safe WAL-mode SQLite control-plane reconciliation ledger with
    unique `(node_id, cutover_epoch, target_os)` anti-replay index and
    SHA-256 hash-chained audit rows.
    """

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=5.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_db(self) -> None:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS reconciliation_ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    cutover_epoch INTEGER NOT NULL,
                    target_os TEXT NOT NULL,
                    status TEXT NOT NULL,
                    carrier_plan TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    receipt_sha256 TEXT NOT NULL,
                    row_hash TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    UNIQUE(node_id, cutover_epoch, target_os)
                );
                """
            )
            conn.execute("COMMIT;")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        finally:
            conn.close()

    def get_pragmas(self) -> Dict[str, Any]:
        conn = self._connect()
        try:
            journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            synchronous = conn.execute("PRAGMA synchronous;").fetchone()[0]
            busy_timeout = conn.execute("PRAGMA busy_timeout;").fetchone()[0]
            return {
                "journal_mode": str(journal_mode).lower(),
                "synchronous": int(synchronous),
                "busy_timeout_ms": int(busy_timeout),
            }
        finally:
            conn.close()

    def record_receipt(
        self,
        node_id: str,
        cutover_epoch: int,
        target_os: str,
        status: str,
        carrier_plan: str,
        receipt_sha256: str,
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            existing = conn.execute(
                """
                SELECT seq FROM reconciliation_ledger
                WHERE node_id = ? AND cutover_epoch = ? AND target_os = ?;
                """,
                (node_id, int(cutover_epoch), target_os),
            ).fetchone()
            if existing is not None:
                conn.execute("ROLLBACK;")
                return (
                    False,
                    f"return_receipt_replay_blocked: ({node_id}, epoch={cutover_epoch}, os={target_os}) already recorded at seq={existing[0]}",
                    None,
                )

            row = conn.execute(
                "SELECT row_hash FROM reconciliation_ledger ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
            prev_hash = str(row[0]) if row else GENESIS_CHAIN_HASH
            chain_input = (
                f"{prev_hash}|{node_id}|{cutover_epoch}|{target_os}|{status}|{carrier_plan}|{receipt_sha256}"
            ).encode("utf-8")
            row_hash = _sha256_hex(chain_input)
            cur = conn.execute(
                """
                INSERT INTO reconciliation_ledger
                    (node_id, cutover_epoch, target_os, status, carrier_plan, prev_hash, receipt_sha256, row_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    node_id,
                    int(cutover_epoch),
                    target_os,
                    status,
                    carrier_plan,
                    prev_hash,
                    receipt_sha256,
                    row_hash,
                    time.time(),
                ),
            )
            seq = int(cur.lastrowid)
            conn.execute("COMMIT;")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            return (
                True,
                "ok",
                {"seq": seq, "prev_hash": prev_hash, "row_hash": row_hash},
            )
        finally:
            conn.close()

    def verify_chain(self) -> Tuple[bool, str, int]:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT seq, node_id, cutover_epoch, target_os, status, carrier_plan, prev_hash, receipt_sha256, row_hash
                FROM reconciliation_ledger
                ORDER BY seq ASC;
                """
            ).fetchall()
        finally:
            conn.close()

        expected_prev = GENESIS_CHAIN_HASH
        for seq, node_id, cutover_epoch, target_os, status, carrier_plan, prev_hash, receipt_sha256, stored_hash in rows:
            if prev_hash != expected_prev:
                return (
                    False,
                    f"reconciliation_chain_mismatch at seq={seq}",
                    len(rows),
                )
            chain_input = (
                f"{prev_hash}|{node_id}|{cutover_epoch}|{target_os}|{status}|{carrier_plan}|{receipt_sha256}"
            ).encode("utf-8")
            computed = _sha256_hex(chain_input)
            if computed != stored_hash:
                return (
                    False,
                    f"reconciliation_ledger_tamper_detected at seq={seq}",
                    len(rows),
                )
            expected_prev = stored_hash
        return True, "ok", len(rows)


def _sign_remediation_manifest(
    manifest: Dict[str, Any],
    cp_private_key: Ed25519PrivateKey,
    key_id: str,
) -> Dict[str, Any]:
    canonical = _canonical_json_bytes(manifest)
    sig = cp_private_key.sign(canonical)
    pub_raw = cp_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "schema": "kdn.targeted_remediation_manifest.v1",
        "key_id": key_id,
        "public_key_b64": base64.b64encode(pub_raw).decode("ascii"),
        "manifest": manifest,
        "manifest_sha256": _sha256_hex(canonical),
        "signature_b64": base64.b64encode(sig).decode("ascii"),
    }


def verify_remediation_manifest(
    signed_manifest: Dict[str, Any],
    pinned_cp_public_key_b64: Optional[str] = None,
) -> Tuple[bool, str]:
    try:
        pub_b64 = pinned_cp_public_key_b64 or signed_manifest["public_key_b64"]
        if pinned_cp_public_key_b64 and signed_manifest.get("public_key_b64") != pinned_cp_public_key_b64:
            return False, "remediation_manifest_pubkey_mismatch"
        pub_bytes = base64.b64decode(pub_b64)
        sig_bytes = base64.b64decode(signed_manifest["signature_b64"])
        canonical = _canonical_json_bytes(signed_manifest["manifest"])
        if _sha256_hex(canonical) != signed_manifest.get("manifest_sha256"):
            return False, "remediation_manifest_sha256_mismatch"
        pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub.verify(sig_bytes, canonical)
        return True, "ok"
    except Exception as exc:
        return False, f"remediation_manifest_invalid: {exc}"


def compute_discounted_bandit_replan(
    target_asn: str,
    failed_carrier: str,
    rolled_back_os: List[str],
    gamma: float = 0.75,
) -> Dict[str, Any]:
    """
    Missingness-aware exponentially discounted constrained bandit update:
      - Penalizes ONLY the observed failed carrier arm (`score = prior * gamma * 0.35`).
      - Leaves all unobserved arms at their exact prior scores (zero imputation distortion).
      - Selects the highest-scoring non-failed carrier from the Iran NIN fallback ladder.
    """
    scores: Dict[str, float] = {}
    penalized_arms: List[str] = []
    for entry in IRAN_NIN_FALLBACK_LADDER:
        c_name = str(entry["carrier"])
        base = float(entry["prior_score"])
        if rolled_back_os and c_name == failed_carrier:
            scores[c_name] = round(base * gamma * 0.35, 4)
            penalized_arms.append(c_name)
        else:
            scores[c_name] = round(base, 4)

    if failed_carrier not in scores and rolled_back_os:
        scores[failed_carrier] = round(0.80 * gamma * 0.35, 4)
        penalized_arms.append(failed_carrier)

    ranked = sorted(scores.items(), key=lambda kv: kv[1], reverse=True)
    recommended = ranked[0][0]
    return {
        "target_asn": target_asn,
        "discount_gamma": gamma,
        "missingness_aware": True,
        "failed_carrier": failed_carrier,
        "penalized_arms": penalized_arms,
        "arm_scores": scores,
        "recommended_carrier": recommended,
        "recommended_score": ranked[0][1],
    }


def _build_v630_prometheus_metrics(
    reconciliation_ok: bool,
    acoustic_failover: bool,
    rolled_back_count: int,
    remediation_epoch: int,
    gates_blocked: int,
    duration_ms: float,
) -> str:
    return (
        "# HELP kdn_v630_reconciliation_ok Whether the last v6.3.0 air-gap receipt reconciliation succeeded (1=yes, 0=no)\n"
        "# TYPE kdn_v630_reconciliation_ok gauge\n"
        f"kdn_v630_reconciliation_ok {1 if reconciliation_ok else 0}\n"
        "# HELP kdn_v630_return_channel_acoustic_failover Whether the air-gap return channel failed over to Acoustic-FSK WAV (1=yes, 0=no)\n"
        "# TYPE kdn_v630_return_channel_acoustic_failover gauge\n"
        f"kdn_v630_return_channel_acoustic_failover {1 if acoustic_failover else 0}\n"
        "# HELP kdn_v630_rolled_back_os_targets Count of OS targets that rolled back and received targeted remediation\n"
        "# TYPE kdn_v630_rolled_back_os_targets gauge\n"
        f"kdn_v630_rolled_back_os_targets {rolled_back_count}\n"
        "# HELP kdn_v630_remediation_epoch Next targeted remediation epoch emitted by the closed-loop reconciler\n"
        "# TYPE kdn_v630_remediation_epoch gauge\n"
        f"kdn_v630_remediation_epoch {remediation_epoch}\n"
        "# HELP kdn_v630_security_gates_blocked_total Count of v6.3.0 fail-closed adversarial reconciliation gates enforced\n"
        "# TYPE kdn_v630_security_gates_blocked_total counter\n"
        f"kdn_v630_security_gates_blocked_total {gates_blocked}\n"
        "# HELP kdn_v630_reconciliation_duration_ms End-to-end v6.3.0 air-gap receipt reconciliation duration in milliseconds\n"
        "# TYPE kdn_v630_reconciliation_duration_ms gauge\n"
        f"kdn_v630_reconciliation_duration_ms {duration_ms:.2f}\n"
    )


def get_last_v630_prometheus_metrics() -> str:
    return _LAST_V630_PROMETHEUS_METRICS


async def run_v630_airgap_receipt_reconciler_async(
    cutover_epoch: int = 12,
    revocation_epoch: int = 6,
    initial_device_epoch: int = 11,
    target_asn: str = "AS197207-MCI",
    carrier_plan: str = "vaydns-tcp53-fallback+xhttp-dual",
    simulate_health_failure_os: str = "linux",
    simulate_return_optical_jam: bool = False,
    threshold: int = 2,
    node_id: str = "kdn-field-node-01",
) -> Dict[str, Any]:
    """
    End-to-end v6.3.0 Air-Gapped Post-Cutover Receipt Return-Channel Bridge &
    Closed-Loop Bandit Fleet Reconciler.
    """
    global _LAST_V630_PROMETHEUS_METRICS
    t0 = time.perf_counter()

    # Lazy imports to avoid circular import between kdn.platforms and kdn.evasion
    from ..platforms.v610_airgap_slsa_field_importer import (
        transport_envelope_airgap,
    )
    from ..platforms.v620_atomic_staging_executor import (
        _sign_post_cutover_receipt,
        run_v620_atomic_staging_executor_async,
        verify_post_cutover_receipt,
    )

    # 1. Execute live v6.2.0 atomic multi-OS staging & self-healing rollback
    v620_res = await run_v620_atomic_staging_executor_async(
        cutover_epoch=cutover_epoch,
        revocation_epoch=revocation_epoch,
        initial_device_epoch=initial_device_epoch,
        target_asn=target_asn,
        carrier_plan=carrier_plan,
        simulate_optical_jam=False,
        simulate_health_failure_os=simulate_health_failure_os,
        threshold=threshold,
        node_id=node_id,
    )

    # 2. Sign full field receipts with pinned node Ed25519 key for air-gap return transport
    node_key = Ed25519PrivateKey.generate()
    node_key_id = f"kdn-node-ed25519-{node_id}"
    node_pub_b64 = base64.b64encode(
        node_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    field_receipts: List[Dict[str, Any]] = []
    for target_os in REQUIRED_OS_TARGETS:
        os_exec = v620_res["os_executions"][target_os]
        payload = {
            "node_id": node_id,
            "cutover_epoch": cutover_epoch,
            "target_os": target_os,
            "status": os_exec["status"],
            "carrier_plan": carrier_plan,
            "active_sha256": os_exec.get("active_sha256", ""),
            "rolled_back": bool(os_exec.get("rolled_back", False)),
        }
        field_receipts.append(_sign_post_cutover_receipt(payload, node_key, node_key_id))

    return_bundle: Dict[str, Any] = {
        "schema": "kdn.airgap_return_receipt_bundle.v1",
        "node_id": node_id,
        "cutover_epoch": cutover_epoch,
        "target_asn": target_asn,
        "carrier_plan": carrier_plan,
        "receipts": field_receipts,
    }

    # 3. Transport receipt bundle back across the air gap (Fountain-QR -> Acoustic-FSK failover)
    return_transport = transport_envelope_airgap(
        return_bundle,
        simulate_optical_jam=simulate_return_optical_jam,
    )
    recovered_bundle = return_transport.get("recovered_envelope") or {}
    recovered_receipts = recovered_bundle.get("receipts", [])

    # 4. Control-plane fail-closed verification + WAL SQLite reconciliation ledger
    cp_key = Ed25519PrivateKey.generate()
    cp_key_id = "kdn-control-plane-reconciler-ed25519"
    cp_pub_b64 = base64.b64encode(
        cp_key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    ).decode("ascii")

    with tempfile.TemporaryDirectory(prefix="kdn_v630_recon_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        db_path = tmp_path / "control_plane_reconciliation.sqlite3"
        store = ControlPlaneReconciliationStore(db_path)
        sqlite_pragmas = store.get_pragmas()

        reconciled_records: List[Dict[str, Any]] = []
        healthy_os: List[str] = []
        rolled_back_os: List[str] = []
        quarantined_receipts: List[Dict[str, Any]] = []

        for rec in recovered_receipts:
            sig_ok, sig_msg = verify_post_cutover_receipt(rec, pinned_public_key_b64=node_pub_b64)
            if not sig_ok:
                quarantined_receipts.append({"reason": sig_msg, "receipt": rec})
                continue
            pl = rec["payload"]
            rec_ok, rec_msg, ledger_row = store.record_receipt(
                node_id=str(pl["node_id"]),
                cutover_epoch=int(pl["cutover_epoch"]),
                target_os=str(pl["target_os"]),
                status=str(pl["status"]),
                carrier_plan=str(pl["carrier_plan"]),
                receipt_sha256=str(rec["payload_sha256"]),
            )
            if not rec_ok:
                quarantined_receipts.append({"reason": rec_msg, "receipt": rec})
                continue
            reconciled_records.append(
                {
                    "target_os": pl["target_os"],
                    "status": pl["status"],
                    "ledger": ledger_row,
                }
            )
            if pl["status"] == "APPLIED_HEALTHY":
                healthy_os.append(str(pl["target_os"]))
            elif pl["status"] == "ROLLED_BACK_ON_HEALTH_FAILURE":
                rolled_back_os.append(str(pl["target_os"]))

        chain_ok, chain_msg, chain_len = store.verify_chain()

        # 5. Missingness-aware discounted bandit update + targeted epoch+1 remediation
        bandit_update = compute_discounted_bandit_replan(
            target_asn=target_asn,
            failed_carrier=carrier_plan,
            rolled_back_os=rolled_back_os,
            gamma=0.75,
        )
        remediation_needed = len(rolled_back_os) > 0
        remediation_epoch = cutover_epoch + 1 if remediation_needed else cutover_epoch
        remediation_manifest_payload = {
            "node_id": node_id,
            "target_asn": target_asn,
            "source_cutover_epoch": cutover_epoch,
            "remediation_epoch": remediation_epoch,
            "remediation_needed": remediation_needed,
            "target_os_subset": list(rolled_back_os),
            "untouched_healthy_targets": list(healthy_os),
            "penalized_carrier": carrier_plan if remediation_needed else "",
            "replacement_carrier": bandit_update["recommended_carrier"] if remediation_needed else carrier_plan,
        }
        signed_remediation = _sign_remediation_manifest(
            remediation_manifest_payload, cp_key, cp_key_id
        )
        remediation_sig_ok, _ = verify_remediation_manifest(
            signed_remediation, pinned_cp_public_key_b64=cp_pub_b64
        )

        # ------------------------------------------------------------------
        # 5 Fail-Closed Adversarial Reconciliation Gates
        # ------------------------------------------------------------------
        security_gates: Dict[str, Dict[str, Any]] = {}

        # Gate 1: Mutated return receipt signature quarantined fail-closed
        forged_rec = copy.deepcopy(recovered_receipts[0])
        forged_rec["payload"]["status"] = "FORGED_HEALTHY"
        g1_ok, g1_reason = verify_post_cutover_receipt(forged_rec, pinned_public_key_b64=node_pub_b64)
        security_gates["FORGED_RETURN_RECEIPT_QUARANTINED"] = {
            "blocked": not g1_ok,
            "reason": g1_reason,
        }

        # Gate 2: Replaying an already-reconciled receipt is blocked by WAL SQLite unique index
        replay_pl = recovered_receipts[0]["payload"]
        g2_ok, g2_reason, _ = store.record_receipt(
            node_id=str(replay_pl["node_id"]),
            cutover_epoch=int(replay_pl["cutover_epoch"]),
            target_os=str(replay_pl["target_os"]),
            status=str(replay_pl["status"]),
            carrier_plan=str(replay_pl["carrier_plan"]),
            receipt_sha256=str(recovered_receipts[0]["payload_sha256"]),
        )
        security_gates["RETURN_RECEIPT_REPLAY_BLOCKED"] = {
            "blocked": not g2_ok,
            "reason": g2_reason,
        }

        # Gate 3: Receipt signed by an unpinned rogue Ed25519 key rejected
        rogue_key = Ed25519PrivateKey.generate()
        rogue_rec = _sign_post_cutover_receipt(
            {
                "node_id": node_id,
                "cutover_epoch": cutover_epoch + 5,
                "target_os": "windows",
                "status": "APPLIED_HEALTHY",
                "carrier_plan": carrier_plan,
            },
            rogue_key,
            "rogue-node-key",
        )
        g3_ok, g3_reason = verify_post_cutover_receipt(rogue_rec, pinned_public_key_b64=node_pub_b64)
        security_gates["UNEXPECTED_NODE_KEY_REJECTED"] = {
            "blocked": not g3_ok,
            "reason": g3_reason,
        }

        # Gate 4: Healthy OS targets are strictly excluded from targeted remediation (zero churn)
        overlap = set(remediation_manifest_payload["target_os_subset"]).intersection(
            set(remediation_manifest_payload["untouched_healthy_targets"])
        )
        g4_enforced = len(overlap) == 0 and (
            set(remediation_manifest_payload["target_os_subset"])
            | set(remediation_manifest_payload["untouched_healthy_targets"])
            == set(REQUIRED_OS_TARGETS)
        )
        security_gates["HEALTHY_OS_NO_CHURN_ENFORCED"] = {
            "blocked": g4_enforced,
            "target_os_subset": remediation_manifest_payload["target_os_subset"],
            "untouched_healthy_targets": remediation_manifest_payload["untouched_healthy_targets"],
            "overlap_count": len(overlap),
        }

        # Gate 5: Mutating a persisted row in a cloned reconciliation SQLite DB breaks verify_chain()
        tamper_db = tmp_path / "tampered_reconciliation.sqlite3"
        shutil.copy2(db_path, tamper_db)
        t_conn = sqlite3.connect(str(tamper_db))
        try:
            t_conn.execute("UPDATE reconciliation_ledger SET status = 'TAMPERED' WHERE seq = 1;")
            t_conn.commit()
        finally:
            t_conn.close()
        tampered_store = ControlPlaneReconciliationStore(tamper_db)
        g5_ok, g5_reason, _ = tampered_store.verify_chain()
        security_gates["RECONCILIATION_LEDGER_TAMPER_DETECTED"] = {
            "blocked": not g5_ok,
            "reason": g5_reason,
        }

    gates_blocked = sum(1 for g in security_gates.values() if g.get("blocked"))
    all_gates_ok = gates_blocked == len(security_gates)
    overall_ok = (
        bool(v620_res.get("ok"))
        and bool(return_transport.get("ok"))
        and len(quarantined_receipts) == 0
        and len(reconciled_records) == len(REQUIRED_OS_TARGETS)
        and chain_ok
        and remediation_sig_ok
        and all_gates_ok
    )

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    acoustic_failover = bool(return_transport.get("acoustic_failover"))
    prom_text = _build_v630_prometheus_metrics(
        reconciliation_ok=overall_ok,
        acoustic_failover=acoustic_failover,
        rolled_back_count=len(rolled_back_os),
        remediation_epoch=remediation_epoch,
        gates_blocked=gates_blocked,
        duration_ms=duration_ms,
    )
    _LAST_V630_PROMETHEUS_METRICS = prom_text

    return {
        "ok": overall_ok,
        "version": "6.3.0",
        "milestone": "Air-Gapped Post-Cutover Receipt Return-Channel Bridge & Closed-Loop Bandit Fleet Reconciler",
        "node_id": node_id,
        "target_asn": target_asn,
        "cutover_epoch": cutover_epoch,
        "remediation_epoch": remediation_epoch,
        "upstream_v620_ok": bool(v620_res.get("ok")),
        "return_transport": {
            k: v for k, v in return_transport.items() if k != "recovered_envelope"
        },
        "reconciliation_store": {
            "pragmas": sqlite_pragmas,
            "chain_verified": chain_ok,
            "chain_message": chain_msg,
            "reconciled_count": chain_len,
            "quarantined_count": len(quarantined_receipts),
        },
        "healthy_os_targets": healthy_os,
        "rolled_back_os_targets": rolled_back_os,
        "bandit_update": bandit_update,
        "targeted_remediation": {
            "verified_offline": remediation_sig_ok,
            "schema": signed_remediation["schema"],
            "key_id": signed_remediation["key_id"],
            "manifest_sha256": signed_remediation["manifest_sha256"],
            "manifest": remediation_manifest_payload,
        },
        "security_gates": security_gates,
        "security_gates_enforced": gates_blocked,
        "security_gates_total": len(security_gates),
        "duration_ms": duration_ms,
        "prometheus_metrics": prom_text,
    }


def run_v630_airgap_receipt_reconciler(**kwargs: Any) -> Dict[str, Any]:
    return asyncio.run(run_v630_airgap_receipt_reconciler_async(**kwargs))


__all__ = [
    "REQUIRED_OS_TARGETS",
    "IRAN_NIN_FALLBACK_LADDER",
    "ControlPlaneReconciliationStore",
    "verify_remediation_manifest",
    "compute_discounted_bandit_replan",
    "get_last_v630_prometheus_metrics",
    "run_v630_airgap_receipt_reconciler_async",
    "run_v630_airgap_receipt_reconciler",
]
