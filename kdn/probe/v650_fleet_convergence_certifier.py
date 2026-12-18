"""
Project KDN v6.5.0 — Air-Gapped Convergence Proof Aggregator & Cross-Node
Fleet Certification Packager (`kdn.probe.v650_fleet_convergence_certifier`)
===========================================================================

Closes the multi-node fleet certification loop (`v6.2.0 -> v6.3.0 -> v6.4.0 -> v6.5.0`)
across **Windows, Linux, and Rooted Android (`su`)**:
  - Chains live `v6.4.0` targeted OS delta remediation waves across multiple
    heterogeneous field nodes (e.g., `AS197207-MCI`, `AS44244-Irancell`,
    `AS58224-TCI`) reflecting localized PoP/ISP blackout divergence.
  - Signs each node's `3/3` converged proof (`kdn.node_convergence_proof.v1`)
    with its Ed25519 node identity key and transports proofs back across the
    air gap via `transport_envelope_airgap` (Fountain-QR optical droplets with
    automatic Acoustic-FSK WAV failover).
  - Aggregates verified per-node proofs into a deterministic Merkle-style
    SHA-256 `fleet_proof_root_sha256` and mints a **C2SP-aligned signed
    transparency checkpoint** cosigned by `k`-of-`n` distinct configured
    witnesses (`c2sp.org/tlog-policy` & `draft-smekhov-mnemoward-scitt-00`
    Section 6.4 freshness, anti-future-clock, distinct-witness quorum, and
    monotonic tree-size/root consistency checks).
  - Packages a self-contained **in-toto Statement v1 / SLSA v1.2 DSSE**
    fleet convergence certificate (`predicateType:
    "https://kdn.dev/attestation/fleet-convergence/v1.2"`) pinning exact
    per-node and per-OS `@sha256:` digests for fully offline public-key-only
    verification.
  - Persists certified fleet epochs, checkpoint views, and a SHA-256
    hash-chained `fleet_certification_ledger` in crash-safe WAL-mode SQLite
    (`FleetCertificationLedgerStore`).
  - Enforces 5 fail-closed adversarial certification gates and exports
    Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)


REQUIRED_OS_TARGETS: Tuple[str, ...] = ("android-root", "linux", "windows")
GENESIS_CHAIN_HASH: str = "0" * 64
MAX_WITNESS_FUTURE_SKEW_SECONDS: int = 60
DEFAULT_WITNESS_MAX_AGE_SECONDS: int = 300
IN_TOTO_STATEMENT_TYPE: str = "https://in-toto.io/Statement/v1"
SLSA_FLEET_PREDICATE_TYPE: str = "https://kdn.dev/attestation/fleet-convergence/v1.2"
DSSE_PAYLOAD_TYPE: str = "application/vnd.in-toto+json"

DEFAULT_FLEET_NODE_SPECS: Tuple[Dict[str, str], ...] = (
    {
        "node_id": "kdn-tehran-mci-01",
        "target_asn": "AS197207-MCI",
        "simulate_health_failure_os": "linux",
    },
    {
        "node_id": "kdn-isfahan-irancell-02",
        "target_asn": "AS44244-Irancell",
        "simulate_health_failure_os": "android-root",
    },
    {
        "node_id": "kdn-shiraz-tci-03",
        "target_asn": "AS58224-TCI",
        "simulate_health_failure_os": "windows",
    },
)

DEFAULT_WITNESS_IDS: Tuple[str, ...] = (
    "witness-tehran-relay",
    "witness-frankfurt-audit",
    "witness-amsterdam-mirror",
)

_LAST_V650_PROMETHEUS_METRICS: str = (
    "# HELP kdn_v650_fleet_certified Whether the last v6.5.0 multi-node fleet convergence certificate passed offline verification (1=yes, 0=no)\n"
    "# TYPE kdn_v650_fleet_certified gauge\n"
    "kdn_v650_fleet_certified 0\n"
)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _pubkey_b64(priv: Ed25519PrivateKey) -> str:
    raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(raw).decode("ascii")


def _ed25519_sign_b64(priv: Ed25519PrivateKey, data: bytes) -> str:
    return base64.b64encode(priv.sign(data)).decode("ascii")


def _ed25519_verify_b64(pubkey_b64: str, data: bytes, sig_b64: str) -> bool:
    try:
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(pubkey_b64))
        pub.verify(base64.b64decode(sig_b64), data)
        return True
    except Exception:
        return False


def _dsse_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding (PAE) per secure-systems-lab/dsse."""
    pt_bytes = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_bytes)).encode("ascii")
        + b" "
        + pt_bytes
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


def compute_fleet_merkle_root(proof_digests: Sequence[str]) -> str:
    """Deterministic binary SHA-256 Merkle root over sorted node proof digests."""
    if not proof_digests:
        return GENESIS_CHAIN_HASH
    level = sorted(proof_digests)
    while len(level) > 1:
        nxt: List[str] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if idx + 1 < len(level) else left
            nxt.append(_sha256_hex(f"node:{left}:{right}".encode("utf-8")))
        level = nxt
    return level[0]


def sign_node_convergence_proof(
    node_id: str,
    node_priv: Ed25519PrivateKey,
    v640_result: Dict[str, Any],
    issued_at_unix: Optional[int] = None,
) -> Dict[str, Any]:
    """Package and Ed25519-sign a per-node `kdn.node_convergence_proof.v1`."""
    now_ts = int(issued_at_unix if issued_at_unix is not None else time.time())
    os_digests: Dict[str, Dict[str, Any]] = {}
    os_wave_results = v640_result.get("os_wave_results", {})
    for target_os in REQUIRED_OS_TARGETS:
        entry = os_wave_results.get(target_os, {})
        action = str(entry.get("action", "UNKNOWN"))
        os_digests[target_os] = {
            "status": action,
            "active_epoch": int(entry.get("active_epoch", 0)),
            "active_carrier": str(entry.get("active_carrier", "")),
            "config_sha256": str(entry.get("active_sha256", "")),
            "zero_touch_preserved": bool(entry.get("zero_touch_verified", False)),
            "remediated": action == "DELTA_APPLIED_HEALTHY",
        }

    payload = {
        "schema": "kdn.node_convergence_proof.v1",
        "node_id": node_id,
        "target_asn": str(v640_result.get("target_asn", "")),
        "source_cutover_epoch": int(v640_result.get("source_cutover_epoch", 0)),
        "remediation_epoch": int(v640_result.get("remediation_epoch", 0)),
        "replacement_carrier": str(v640_result.get("replacement_carrier", "")),
        "converged_os_count": int(v640_result.get("converged_os_count", 0)),
        "total_os_targets": int(v640_result.get("total_os_targets", len(REQUIRED_OS_TARGETS))),
        "zero_touch_all_verified": bool(v640_result.get("zero_touch_all_verified", False)),
        "delta_wave_payload_sha256": str(
            v640_result.get("delta_wave_bundle", {}).get("payload_sha256", "")
        ),
        "os_states": os_digests,
        "issued_at_unix": now_ts,
    }
    payload_bytes = _canonical_json_bytes(payload)
    payload_sha256 = _sha256_hex(payload_bytes)
    pub_b64 = _pubkey_b64(node_priv)
    return {
        "schema": "kdn.node_convergence_proof.v1",
        "node_id": node_id,
        "node_pubkey_b64": pub_b64,
        "payload": payload,
        "payload_sha256": payload_sha256,
        "signature_b64": _ed25519_sign_b64(node_priv, payload_bytes),
    }


def verify_node_convergence_proof(
    proof: Dict[str, Any],
    trusted_node_pubkeys: Dict[str, str],
    expected_remediation_epoch: Optional[int] = None,
) -> Tuple[bool, str]:
    """Fail-closed offline verification of a per-node convergence proof."""
    if not isinstance(proof, dict) or proof.get("schema") != "kdn.node_convergence_proof.v1":
        return False, "INVALID_NODE_PROOF_SCHEMA"

    node_id = str(proof.get("node_id", ""))
    expected_pub = trusted_node_pubkeys.get(node_id)
    if not expected_pub:
        return False, f"UNTRUSTED_NODE_KEY:{node_id}"
    if proof.get("node_pubkey_b64") != expected_pub:
        return False, f"NODE_PUBKEY_MISMATCH:{node_id}"

    payload = proof.get("payload")
    if not isinstance(payload, dict):
        return False, "MISSING_NODE_PROOF_PAYLOAD"

    payload_bytes = _canonical_json_bytes(payload)
    computed_sha = _sha256_hex(payload_bytes)
    if computed_sha != proof.get("payload_sha256"):
        return False, "NODE_PROOF_SHA256_MISMATCH"

    if not _ed25519_verify_b64(expected_pub, payload_bytes, str(proof.get("signature_b64", ""))):
        return False, "NODE_PROOF_SIGNATURE_INVALID"

    if payload.get("node_id") != node_id:
        return False, "NODE_ID_BINDING_MISMATCH"

    if int(payload.get("converged_os_count", 0)) < len(REQUIRED_OS_TARGETS):
        return False, "UNCONVERGED_NODE_SMUGGLING_BLOCKED:converged_os_count<3"

    if not bool(payload.get("zero_touch_all_verified", False)):
        return False, "UNCONVERGED_NODE_SMUGGLING_BLOCKED:zero_touch_unverified"

    os_states = payload.get("os_states", {})
    for target_os in REQUIRED_OS_TARGETS:
        st = os_states.get(target_os)
        if not isinstance(st, dict) or not st.get("config_sha256"):
            return False, f"UNCONVERGED_NODE_SMUGGLING_BLOCKED:missing_{target_os}_digest"
        if str(st.get("status", "")) not in {"DELTA_APPLIED_HEALTHY", "ZERO_TOUCH_PRESERVED"}:
            return False, f"UNCONVERGED_NODE_SMUGGLING_BLOCKED:{target_os}_not_healthy"

    if (
        expected_remediation_epoch is not None
        and int(payload.get("remediation_epoch", -1)) != expected_remediation_epoch
    ):
        return False, "NODE_REMEDIATION_EPOCH_MISMATCH"

    return True, "NODE_PROOF_VERIFIED"


def mint_c2sp_witnessed_checkpoint(
    origin: str,
    tree_size: int,
    fleet_epoch: int,
    root_hash: str,
    log_priv: Ed25519PrivateKey,
    witness_signers: Sequence[Tuple[str, Ed25519PrivateKey, Optional[int]]],
    now_unix: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Create a C2SP-aligned signed checkpoint (`origin`, `tree_size`, `fleet_epoch`,
    `root_hash`) signed by the log key and cosigned by witnesses with timestamps.
    """
    ts = int(now_unix if now_unix is not None else time.time())
    body = {
        "origin": origin,
        "tree_size": int(tree_size),
        "fleet_epoch": int(fleet_epoch),
        "root_hash": root_hash,
    }
    body_bytes = _canonical_json_bytes(body)
    cosignatures: List[Dict[str, Any]] = []
    for witness_id, w_priv, custom_ts in witness_signers:
        w_ts = int(custom_ts if custom_ts is not None else ts)
        cosign_msg = _canonical_json_bytes(
            {
                "cosignature_v1": True,
                "witness_id": witness_id,
                "timestamp_unix": w_ts,
                "checkpoint_sha256": _sha256_hex(body_bytes),
            }
        )
        cosignatures.append(
            {
                "witness_id": witness_id,
                "witness_pubkey_b64": _pubkey_b64(w_priv),
                "timestamp_unix": w_ts,
                "signature_b64": _ed25519_sign_b64(w_priv, cosign_msg),
            }
        )

    return {
        "schema": "kdn.c2sp_witnessed_checkpoint.v1",
        "body": body,
        "checkpoint_sha256": _sha256_hex(body_bytes),
        "log_pubkey_b64": _pubkey_b64(log_priv),
        "log_signature_b64": _ed25519_sign_b64(log_priv, body_bytes),
        "cosignatures": cosignatures,
    }


def verify_c2sp_witnessed_checkpoint(
    checkpoint: Dict[str, Any],
    trusted_log_pubkey_b64: str,
    trusted_witness_pubkeys: Dict[str, str],
    witness_quorum: int,
    now_unix: Optional[int] = None,
    max_age_seconds: int = DEFAULT_WITNESS_MAX_AGE_SECONDS,
    last_verified_view: Optional[Dict[str, Any]] = None,
) -> Tuple[bool, str, int]:
    """
    Verify a C2SP-aligned checkpoint per `c2sp.org/tlog-policy` and
    `draft-smekhov-mnemoward-scitt-00` Section 6.4.
    """
    now_ts = int(now_unix if now_unix is not None else time.time())
    if not isinstance(checkpoint, dict) or checkpoint.get("schema") != "kdn.c2sp_witnessed_checkpoint.v1":
        return False, "INVALID_CHECKPOINT_SCHEMA", 0

    body = checkpoint.get("body")
    if not isinstance(body, dict):
        return False, "MISSING_CHECKPOINT_BODY", 0

    body_bytes = _canonical_json_bytes(body)
    computed_sha = _sha256_hex(body_bytes)
    if computed_sha != checkpoint.get("checkpoint_sha256"):
        return False, "CHECKPOINT_SHA256_MISMATCH", 0

    if checkpoint.get("log_pubkey_b64") != trusted_log_pubkey_b64:
        return False, "UNTRUSTED_LOG_KEY", 0
    if not _ed25519_verify_b64(
        trusted_log_pubkey_b64, body_bytes, str(checkpoint.get("log_signature_b64", ""))
    ):
        return False, "LOG_SIGNATURE_INVALID", 0

    # Enforce monotonic checkpoint consistency against last verified view
    if last_verified_view is not None:
        prev_size = int(last_verified_view.get("tree_size", 0))
        prev_epoch = int(last_verified_view.get("fleet_epoch", 0))
        prev_root = str(last_verified_view.get("root_hash", ""))
        cur_size = int(body.get("tree_size", 0))
        cur_epoch = int(body.get("fleet_epoch", 0))
        cur_root = str(body.get("root_hash", ""))
        if cur_size < prev_size or cur_epoch < prev_epoch:
            return False, "SPLIT_VIEW_CHECKPOINT_ROLLBACK_BLOCKED:monotonic_regression", 0
        if cur_size == prev_size and cur_root != prev_root:
            return False, "SPLIT_VIEW_CHECKPOINT_ROLLBACK_BLOCKED:conflicting_root_at_same_size", 0

    # Verify witness cosignatures: distinct configured keys, valid sigs, no future timestamps > 60s
    valid_witness_pubkeys: set[str] = set()
    for cosig in checkpoint.get("cosignatures", []):
        if not isinstance(cosig, dict):
            return False, "MALFORMED_WITNESS_COSIGNATURE", len(valid_witness_pubkeys)
        w_id = str(cosig.get("witness_id", ""))
        expected_w_pub = trusted_witness_pubkeys.get(w_id)
        if not expected_w_pub:
            return False, f"UNTRUSTED_WITNESS_KEY:{w_id}", len(valid_witness_pubkeys)
        if cosig.get("witness_pubkey_b64") != expected_w_pub:
            return False, f"WITNESS_PUBKEY_MISMATCH:{w_id}", len(valid_witness_pubkeys)

        w_ts = int(cosig.get("timestamp_unix", 0))
        if w_ts > now_ts + MAX_WITNESS_FUTURE_SKEW_SECONDS:
            return False, f"FUTURE_TIMESTAMP_WITNESS_BLOCKED:{w_id}", len(valid_witness_pubkeys)
        if (now_ts - w_ts) > max_age_seconds:
            return False, f"STALE_WITNESS_COSIGNATURE:{w_id}", len(valid_witness_pubkeys)

        cosign_msg = _canonical_json_bytes(
            {
                "cosignature_v1": True,
                "witness_id": w_id,
                "timestamp_unix": w_ts,
                "checkpoint_sha256": computed_sha,
            }
        )
        if not _ed25519_verify_b64(expected_w_pub, cosign_msg, str(cosig.get("signature_b64", ""))):
            return False, f"INVALID_WITNESS_SIGNATURE:{w_id}", len(valid_witness_pubkeys)

        # Deduplicate by underlying public key per c2sp.org/tlog-policy
        valid_witness_pubkeys.add(expected_w_pub)

    if len(valid_witness_pubkeys) < witness_quorum:
        return (
            False,
            f"INSUFFICIENT_WITNESS_QUORUM_BLOCKED:{len(valid_witness_pubkeys)}<{witness_quorum}",
            len(valid_witness_pubkeys),
        )

    return True, "C2SP_CHECKPOINT_VERIFIED", len(valid_witness_pubkeys)


def package_slsa_fleet_dsse_certificate(
    fleet_id: str,
    fleet_epoch: int,
    verified_node_proofs: Sequence[Dict[str, Any]],
    witnessed_checkpoint: Dict[str, Any],
    certifier_priv: Ed25519PrivateKey,
    certifier_key_id: str = "kdn-fleet-certifier-ed25519-v650",
) -> Dict[str, Any]:
    """
    Package an offline-verifiable in-toto Statement v1 / SLSA v1.2 DSSE
    fleet convergence certificate pinning every node and OS `@sha256:` digest.
    """
    subjects: List[Dict[str, Any]] = []
    node_summaries: List[Dict[str, Any]] = []
    for proof in sorted(verified_node_proofs, key=lambda p: str(p["node_id"])):
        p = proof["payload"]
        subjects.append(
            {
                "name": f"kdn-node://{p['node_id']}@{p['target_asn']}",
                "digest": {"sha256": proof["payload_sha256"]},
            }
        )
        for target_os in REQUIRED_OS_TARGETS:
            os_sha = p["os_states"][target_os]["config_sha256"]
            subjects.append(
                {
                    "name": f"kdn-os://{p['node_id']}/{target_os}",
                    "digest": {"sha256": os_sha},
                }
            )
        node_summaries.append(
            {
                "node_id": p["node_id"],
                "target_asn": p["target_asn"],
                "source_cutover_epoch": p["source_cutover_epoch"],
                "remediation_epoch": p["remediation_epoch"],
                "replacement_carrier": p["replacement_carrier"],
                "converged_os_count": p["converged_os_count"],
                "zero_touch_all_verified": p["zero_touch_all_verified"],
                "proof_sha256": proof["payload_sha256"],
            }
        )

    statement = {
        "_type": IN_TOTO_STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": SLSA_FLEET_PREDICATE_TYPE,
        "predicate": {
            "fleet_id": fleet_id,
            "fleet_epoch": int(fleet_epoch),
            "platform_scope": list(REQUIRED_OS_TARGETS),
            "certified_node_count": len(verified_node_proofs),
            "certified_os_targets_total": len(verified_node_proofs) * len(REQUIRED_OS_TARGETS),
            "c2sp_checkpoint": witnessed_checkpoint,
            "nodes": node_summaries,
        },
    }
    payload_bytes = _canonical_json_bytes(statement)
    pae_bytes = _dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    return {
        "schema": "kdn.slsa_fleet_convergence_certificate.v1",
        "payloadType": DSSE_PAYLOAD_TYPE,
        "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
        "payload_sha256": _sha256_hex(payload_bytes),
        "signatures": [
            {
                "keyid": certifier_key_id,
                "pubkey_b64": _pubkey_b64(certifier_priv),
                "sig_b64": _ed25519_sign_b64(certifier_priv, pae_bytes),
            }
        ],
    }


def verify_slsa_fleet_dsse_certificate(
    dsse_cert: Dict[str, Any],
    trusted_certifier_pubkey_b64: str,
    trusted_log_pubkey_b64: str,
    trusted_witness_pubkeys: Dict[str, str],
    witness_quorum: int,
    now_unix: Optional[int] = None,
) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
    """
    Fully offline, public-key-only verification of the in-toto / SLSA v1.2
    DSSE fleet convergence certificate and its embedded C2SP checkpoint.
    """
    if not isinstance(dsse_cert, dict) or dsse_cert.get("schema") != "kdn.slsa_fleet_convergence_certificate.v1":
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:invalid_schema", None
    if dsse_cert.get("payloadType") != DSSE_PAYLOAD_TYPE:
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:invalid_payload_type", None

    try:
        payload_bytes = base64.b64decode(str(dsse_cert.get("payload_b64", "")))
        statement = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:malformed_payload", None

    if _sha256_hex(payload_bytes) != dsse_cert.get("payload_sha256"):
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:payload_sha256_mismatch", None

    sigs = dsse_cert.get("signatures", [])
    if not isinstance(sigs, list) or not sigs:
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:missing_signatures", None

    pae_bytes = _dsse_pae(DSSE_PAYLOAD_TYPE, payload_bytes)
    sig_ok = any(
        isinstance(s, dict)
        and s.get("pubkey_b64") == trusted_certifier_pubkey_b64
        and _ed25519_verify_b64(trusted_certifier_pubkey_b64, pae_bytes, str(s.get("sig_b64", "")))
        for s in sigs
    )
    if not sig_ok:
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:invalid_dsse_signature", None

    if statement.get("_type") != IN_TOTO_STATEMENT_TYPE or statement.get("predicateType") != SLSA_FLEET_PREDICATE_TYPE:
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:invalid_statement_types", None

    predicate = statement.get("predicate", {})
    checkpoint = predicate.get("c2sp_checkpoint")
    ckpt_ok, ckpt_msg, _ = verify_c2sp_witnessed_checkpoint(
        checkpoint=checkpoint,
        trusted_log_pubkey_b64=trusted_log_pubkey_b64,
        trusted_witness_pubkeys=trusted_witness_pubkeys,
        witness_quorum=witness_quorum,
        now_unix=now_unix,
    )
    if not ckpt_ok:
        return False, f"DSSE_CHECKPOINT_FAILED:{ckpt_msg}", None

    # Verify Merkle root matches embedded node proof digests
    node_digests = [str(n.get("proof_sha256", "")) for n in predicate.get("nodes", [])]
    expected_root = compute_fleet_merkle_root(node_digests)
    if checkpoint.get("body", {}).get("root_hash") != expected_root:
        return False, "DSSE_CERTIFICATE_TAMPER_REJECTED:merkle_root_mismatch", None

    return True, "SLSA_FLEET_CERTIFICATE_VERIFIED", statement


class FleetCertificationLedgerStore:
    """
    Crash-safe WAL-mode SQLite store persisting verified C2SP checkpoint views
    and a SHA-256 hash-chained `fleet_certification_ledger`.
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
                CREATE TABLE IF NOT EXISTS checkpoint_views (
                    origin TEXT PRIMARY KEY,
                    tree_size INTEGER NOT NULL,
                    fleet_epoch INTEGER NOT NULL,
                    root_hash TEXT NOT NULL,
                    witness_count INTEGER NOT NULL,
                    updated_at REAL NOT NULL
                );
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS fleet_certification_ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    fleet_id TEXT NOT NULL,
                    fleet_epoch INTEGER NOT NULL,
                    tree_size INTEGER NOT NULL,
                    root_hash TEXT NOT NULL,
                    cert_sha256 TEXT NOT NULL,
                    witness_count INTEGER NOT NULL,
                    prev_hash TEXT NOT NULL,
                    row_hash TEXT NOT NULL,
                    created_at REAL NOT NULL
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
            jm = conn.execute("PRAGMA journal_mode;").fetchone()[0]
            sync = conn.execute("PRAGMA synchronous;").fetchone()[0]
            return {"journal_mode": str(jm).lower(), "synchronous": int(sync)}
        finally:
            conn.close()

    def get_last_checkpoint_view(self, origin: str) -> Optional[Dict[str, Any]]:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT origin, tree_size, fleet_epoch, root_hash, witness_count "
                "FROM checkpoint_views WHERE origin = ?;",
                (origin,),
            ).fetchone()
            if not row:
                return None
            return {
                "origin": row[0],
                "tree_size": int(row[1]),
                "fleet_epoch": int(row[2]),
                "root_hash": row[3],
                "witness_count": int(row[4]),
            }
        finally:
            conn.close()

    def record_certified_fleet(
        self,
        fleet_id: str,
        origin: str,
        fleet_epoch: int,
        tree_size: int,
        root_hash: str,
        cert_sha256: str,
        witness_count: int,
    ) -> str:
        conn = self._connect()
        now_f = time.time()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            last_row = conn.execute(
                "SELECT row_hash FROM fleet_certification_ledger ORDER BY seq DESC LIMIT 1;"
            ).fetchone()
            prev_hash = last_row[0] if last_row else GENESIS_CHAIN_HASH
            row_payload = _canonical_json_bytes(
                {
                    "fleet_id": fleet_id,
                    "fleet_epoch": int(fleet_epoch),
                    "tree_size": int(tree_size),
                    "root_hash": root_hash,
                    "cert_sha256": cert_sha256,
                    "witness_count": int(witness_count),
                    "prev_hash": prev_hash,
                }
            )
            row_hash = _sha256_hex(row_payload)
            conn.execute(
                """
                INSERT INTO checkpoint_views
                    (origin, tree_size, fleet_epoch, root_hash, witness_count, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(origin) DO UPDATE SET
                    tree_size=excluded.tree_size,
                    fleet_epoch=excluded.fleet_epoch,
                    root_hash=excluded.root_hash,
                    witness_count=excluded.witness_count,
                    updated_at=excluded.updated_at;
                """,
                (origin, int(tree_size), int(fleet_epoch), root_hash, int(witness_count), now_f),
            )
            conn.execute(
                """
                INSERT INTO fleet_certification_ledger
                    (fleet_id, fleet_epoch, tree_size, root_hash, cert_sha256,
                     witness_count, prev_hash, row_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);
                """,
                (
                    fleet_id,
                    int(fleet_epoch),
                    int(tree_size),
                    root_hash,
                    cert_sha256,
                    int(witness_count),
                    prev_hash,
                    row_hash,
                    now_f,
                ),
            )
            conn.execute("COMMIT;")
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            return row_hash
        finally:
            conn.close()

    def verify_chain(self) -> Tuple[bool, str, int]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT fleet_id, fleet_epoch, tree_size, root_hash, cert_sha256, "
                "witness_count, prev_hash, row_hash "
                "FROM fleet_certification_ledger ORDER BY seq ASC;"
            ).fetchall()
            expected_prev = GENESIS_CHAIN_HASH
            for idx, r in enumerate(rows, start=1):
                if r[6] != expected_prev:
                    return False, f"CHAIN_LINK_BROKEN_AT_SEQ_{idx}", len(rows)
                recomputed = _sha256_hex(
                    _canonical_json_bytes(
                        {
                            "fleet_id": r[0],
                            "fleet_epoch": int(r[1]),
                            "tree_size": int(r[2]),
                            "root_hash": r[3],
                            "cert_sha256": r[4],
                            "witness_count": int(r[5]),
                            "prev_hash": r[6],
                        }
                    )
                )
                if recomputed != r[7]:
                    return False, f"ROW_HASH_TAMPERED_AT_SEQ_{idx}", len(rows)
                expected_prev = r[7]
            return True, "FLEET_LEDGER_CHAIN_VERIFIED", len(rows)
        finally:
            conn.close()


def _build_v650_prometheus_metrics(
    fleet_certified: bool,
    certified_nodes: int,
    certified_os_targets: int,
    valid_witnesses: int,
    acoustic_failover_nodes: int,
    gates_blocked: int,
    duration_ms: float,
) -> str:
    lines = [
        "# HELP kdn_v650_fleet_certified Whether the last v6.5.0 multi-node fleet convergence certificate passed offline verification (1=yes, 0=no)",
        "# TYPE kdn_v650_fleet_certified gauge",
        f"kdn_v650_fleet_certified {1 if fleet_certified else 0}",
        "# HELP kdn_v650_certified_nodes_total Number of heterogeneous field nodes certified at 3/3 OS convergence",
        "# TYPE kdn_v650_certified_nodes_total gauge",
        f"kdn_v650_certified_nodes_total {certified_nodes}",
        "# HELP kdn_v650_certified_os_targets_total Total OS targets (Windows/Linux/Rooted Android) pinned in the SLSA fleet certificate",
        "# TYPE kdn_v650_certified_os_targets_total gauge",
        f"kdn_v650_certified_os_targets_total {certified_os_targets}",
        "# HELP kdn_v650_witness_cosignatures_valid Number of valid distinct C2SP witness cosignatures on the fleet checkpoint",
        "# TYPE kdn_v650_witness_cosignatures_valid gauge",
        f"kdn_v650_witness_cosignatures_valid {valid_witnesses}",
        "# HELP kdn_v650_return_acoustic_failover_nodes Number of field nodes whose convergence proof fell back to Acoustic-FSK WAV",
        "# TYPE kdn_v650_return_acoustic_failover_nodes gauge",
        f"kdn_v650_return_acoustic_failover_nodes {acoustic_failover_nodes}",
        "# HELP kdn_v650_security_gates_blocked_total Count of fail-closed adversarial certification gates enforced in the last run",
        "# TYPE kdn_v650_security_gates_blocked_total gauge",
        f"kdn_v650_security_gates_blocked_total {gates_blocked}",
        "# HELP kdn_v650_certification_duration_ms End-to-end multi-node fleet convergence certification runtime in milliseconds",
        "# TYPE kdn_v650_certification_duration_ms gauge",
        f"kdn_v650_certification_duration_ms {duration_ms:.2f}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v650_prometheus_metrics() -> str:
    return _LAST_V650_PROMETHEUS_METRICS


async def run_v650_fleet_convergence_certifier_async(
    fleet_id: str = "kdn-iran-nin-fleet-alpha",
    cutover_epoch: int = 12,
    revocation_epoch: int = 6,
    initial_device_epoch: int = 11,
    carrier_plan: str = "vaydns-tcp53-fallback+xhttp-dual",
    node_count: int = 3,
    witness_quorum: int = 2,
    simulate_return_optical_jam: bool = False,
    threshold: int = 2,
    node_specs: Optional[Sequence[Dict[str, str]]] = None,
) -> Dict[str, Any]:
    """
    Execute the full v6.5.0 Air-Gapped Convergence Proof Aggregator & Cross-Node
    Fleet Certification Packager across heterogeneous Windows/Linux/Rooted Android
    field nodes.
    """
    global _LAST_V650_PROMETHEUS_METRICS
    t0 = time.perf_counter()

    # Lazy intra-function imports to preserve repo import order
    import kdn.evasion  # noqa: F401
    from ..platforms.v640_remediation_wave_dispatcher import (
        run_v640_remediation_wave_dispatcher_async,
    )
    from ..platforms.v610_airgap_slsa_field_importer import transport_envelope_airgap

    active_specs = list(node_specs) if node_specs else list(DEFAULT_FLEET_NODE_SPECS[: max(1, min(3, int(node_count)))])
    witness_quorum = max(1, min(len(DEFAULT_WITNESS_IDS), int(witness_quorum)))
    now_ts = int(time.time())

    # 1. Run live v6.4.0 targeted OS delta remediation waves across all field nodes concurrently
    v640_coros = [
        run_v640_remediation_wave_dispatcher_async(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            initial_device_epoch=initial_device_epoch,
            target_asn=spec["target_asn"],
            carrier_plan=carrier_plan,
            simulate_health_failure_os=spec.get("simulate_health_failure_os", "linux"),
            simulate_wave_optical_jam=False,
            threshold=threshold,
            node_id=spec["node_id"],
        )
        for spec in active_specs
    ]
    v640_results: List[Dict[str, Any]] = list(await asyncio.gather(*v640_coros))

    # 2. Mint per-node Ed25519 keys, sign convergence proofs, transport over air-gap return channel
    trusted_node_pubkeys: Dict[str, str] = {}
    node_privkeys: Dict[str, Ed25519PrivateKey] = {}
    verified_proofs: List[Dict[str, Any]] = []
    node_reports: List[Dict[str, Any]] = []
    acoustic_failover_nodes = 0
    expected_remediation_epoch = cutover_epoch + 1

    for idx, (spec, v640_res) in enumerate(zip(active_specs, v640_results)):
        n_id = spec["node_id"]
        n_priv = Ed25519PrivateKey.generate()
        node_privkeys[n_id] = n_priv
        trusted_node_pubkeys[n_id] = _pubkey_b64(n_priv)

        signed_proof = sign_node_convergence_proof(
            node_id=n_id,
            node_priv=n_priv,
            v640_result=v640_res,
            issued_at_unix=now_ts,
        )
        # Simulate optical jam on the first node when requested to exercise Acoustic-FSK failover
        jam_this_node = bool(simulate_return_optical_jam and idx == 0)
        transport_res = transport_envelope_airgap(
            envelope=signed_proof,
            simulate_optical_jam=jam_this_node,
        )
        if transport_res.get("acoustic_failover"):
            acoustic_failover_nodes += 1

        recovered_proof = transport_res.get("recovered_envelope", {})
        proof_ok, proof_msg = verify_node_convergence_proof(
            proof=recovered_proof,
            trusted_node_pubkeys=trusted_node_pubkeys,
            expected_remediation_epoch=expected_remediation_epoch,
        )
        if proof_ok:
            verified_proofs.append(recovered_proof)

        node_reports.append(
            {
                "node_id": n_id,
                "target_asn": spec["target_asn"],
                "wave1_rollback_os": spec.get("simulate_health_failure_os", ""),
                "upstream_v640_ok": bool(v640_res.get("ok")),
                "remediation_epoch": int(v640_res.get("remediation_epoch", 0)),
                "replacement_carrier": str(v640_res.get("replacement_carrier", "")),
                "converged_os_count": int(v640_res.get("converged_os_count", 0)),
                "zero_touch_all_verified": bool(v640_res.get("zero_touch_all_verified", False)),
                "return_transport_mode": str(transport_res.get("channel_used", "")),
                "return_acoustic_failover": bool(transport_res.get("acoustic_failover", False)),
                "proof_verified_offline": proof_ok,
                "proof_verify_message": proof_msg,
                "proof_sha256": str(recovered_proof.get("payload_sha256", "")),
            }
        )

    # 3. Mint C2SP-aligned witnessed checkpoint & SLSA v1.2 / in-toto DSSE fleet certificate
    log_priv = Ed25519PrivateKey.generate()
    log_pub_b64 = _pubkey_b64(log_priv)
    certifier_priv = Ed25519PrivateKey.generate()
    certifier_pub_b64 = _pubkey_b64(certifier_priv)

    witness_privs: Dict[str, Ed25519PrivateKey] = {
        w_id: Ed25519PrivateKey.generate() for w_id in DEFAULT_WITNESS_IDS
    }
    trusted_witness_pubkeys: Dict[str, str] = {
        w_id: _pubkey_b64(w_priv) for w_id, w_priv in witness_privs.items()
    }

    fleet_root = compute_fleet_merkle_root([p["payload_sha256"] for p in verified_proofs])
    origin = f"kdn.dev/fleet-log/{fleet_id}"
    fleet_epoch = expected_remediation_epoch
    tree_size = len(verified_proofs)

    witnessed_checkpoint = mint_c2sp_witnessed_checkpoint(
        origin=origin,
        tree_size=tree_size,
        fleet_epoch=fleet_epoch,
        root_hash=fleet_root,
        log_priv=log_priv,
        witness_signers=[(w_id, witness_privs[w_id], now_ts) for w_id in DEFAULT_WITNESS_IDS],
        now_unix=now_ts,
    )

    ckpt_ok, ckpt_msg, valid_witness_count = verify_c2sp_witnessed_checkpoint(
        checkpoint=witnessed_checkpoint,
        trusted_log_pubkey_b64=log_pub_b64,
        trusted_witness_pubkeys=trusted_witness_pubkeys,
        witness_quorum=witness_quorum,
        now_unix=now_ts,
    )

    dsse_cert = package_slsa_fleet_dsse_certificate(
        fleet_id=fleet_id,
        fleet_epoch=fleet_epoch,
        verified_node_proofs=verified_proofs,
        witnessed_checkpoint=witnessed_checkpoint,
        certifier_priv=certifier_priv,
    )
    cert_ok, cert_msg, decoded_statement = verify_slsa_fleet_dsse_certificate(
        dsse_cert=dsse_cert,
        trusted_certifier_pubkey_b64=certifier_pub_b64,
        trusted_log_pubkey_b64=log_pub_b64,
        trusted_witness_pubkeys=trusted_witness_pubkeys,
        witness_quorum=witness_quorum,
        now_unix=now_ts,
    )

    # 4. Persist to crash-safe WAL-mode SQLite FleetCertificationLedgerStore & run 5 adversarial gates
    with tempfile.TemporaryDirectory(prefix="kdn_v650_fleet_") as tmp_dir:
        store = FleetCertificationLedgerStore(Path(tmp_dir) / "fleet_cert_ledger.sqlite3")
        sqlite_pragmas = store.get_pragmas()
        ledger_row_hash = store.record_certified_fleet(
            fleet_id=fleet_id,
            origin=origin,
            fleet_epoch=fleet_epoch,
            tree_size=tree_size,
            root_hash=fleet_root,
            cert_sha256=dsse_cert["payload_sha256"],
            witness_count=valid_witness_count,
        )
        chain_ok, chain_msg, chain_len = store.verify_chain()
        last_view = store.get_last_checkpoint_view(origin)

        # Adversarial Gate 1: Insufficient witness quorum (duplicate key stuffing / k-1 witnesses)
        single_w_id = DEFAULT_WITNESS_IDS[0]
        dup_ckpt = mint_c2sp_witnessed_checkpoint(
            origin=origin,
            tree_size=tree_size,
            fleet_epoch=fleet_epoch,
            root_hash=fleet_root,
            log_priv=log_priv,
            witness_signers=[
                (single_w_id, witness_privs[single_w_id], now_ts),
                (single_w_id, witness_privs[single_w_id], now_ts),
            ],
            now_unix=now_ts,
        )
        g1_ok, g1_msg, _ = verify_c2sp_witnessed_checkpoint(
            checkpoint=dup_ckpt,
            trusted_log_pubkey_b64=log_pub_b64,
            trusted_witness_pubkeys=trusted_witness_pubkeys,
            witness_quorum=max(2, witness_quorum),
            now_unix=now_ts,
        )

        # Adversarial Gate 2: Future-dated witness cosignature (>60s clock skew)
        future_ckpt = mint_c2sp_witnessed_checkpoint(
            origin=origin,
            tree_size=tree_size,
            fleet_epoch=fleet_epoch,
            root_hash=fleet_root,
            log_priv=log_priv,
            witness_signers=[
                (DEFAULT_WITNESS_IDS[0], witness_privs[DEFAULT_WITNESS_IDS[0]], now_ts + 180),
                (DEFAULT_WITNESS_IDS[1], witness_privs[DEFAULT_WITNESS_IDS[1]], now_ts),
            ],
            now_unix=now_ts,
        )
        g2_ok, g2_msg, _ = verify_c2sp_witnessed_checkpoint(
            checkpoint=future_ckpt,
            trusted_log_pubkey_b64=log_pub_b64,
            trusted_witness_pubkeys=trusted_witness_pubkeys,
            witness_quorum=witness_quorum,
            now_unix=now_ts,
        )

        # Adversarial Gate 3: Split-view / rollback checkpoint at same tree_size with different root
        split_ckpt = mint_c2sp_witnessed_checkpoint(
            origin=origin,
            tree_size=tree_size,
            fleet_epoch=fleet_epoch,
            root_hash=_sha256_hex(b"evil-split-view-root"),
            log_priv=log_priv,
            witness_signers=[(w_id, witness_privs[w_id], now_ts) for w_id in DEFAULT_WITNESS_IDS],
            now_unix=now_ts,
        )
        g3_ok, g3_msg, _ = verify_c2sp_witnessed_checkpoint(
            checkpoint=split_ckpt,
            trusted_log_pubkey_b64=log_pub_b64,
            trusted_witness_pubkeys=trusted_witness_pubkeys,
            witness_quorum=witness_quorum,
            now_unix=now_ts,
            last_verified_view=last_view,
        )

        # Adversarial Gate 4: Unconverged node smuggling (2/3 OS targets claiming certification)
        smuggled_v640 = copy.deepcopy(v640_results[0])
        smuggled_v640["converged_os_count"] = 2
        smuggled_node_id = active_specs[0]["node_id"]
        smuggled_proof = sign_node_convergence_proof(
            node_id=smuggled_node_id,
            node_priv=node_privkeys[smuggled_node_id],
            v640_result=smuggled_v640,
            issued_at_unix=now_ts,
        )
        g4_ok, g4_msg = verify_node_convergence_proof(
            proof=smuggled_proof,
            trusted_node_pubkeys=trusted_node_pubkeys,
            expected_remediation_epoch=expected_remediation_epoch,
        )

        # Adversarial Gate 5: DSSE fleet certificate payload tamper
        tampered_cert = copy.deepcopy(dsse_cert)
        raw_stmt = json.loads(base64.b64decode(tampered_cert["payload_b64"]).decode("utf-8"))
        raw_stmt["predicate"]["fleet_epoch"] = fleet_epoch + 99
        tampered_bytes = _canonical_json_bytes(raw_stmt)
        tampered_cert["payload_b64"] = base64.b64encode(tampered_bytes).decode("ascii")
        tampered_cert["payload_sha256"] = _sha256_hex(tampered_bytes)
        g5_ok, g5_msg, _ = verify_slsa_fleet_dsse_certificate(
            dsse_cert=tampered_cert,
            trusted_certifier_pubkey_b64=certifier_pub_b64,
            trusted_log_pubkey_b64=log_pub_b64,
            trusted_witness_pubkeys=trusted_witness_pubkeys,
            witness_quorum=witness_quorum,
            now_unix=now_ts,
        )

        security_gates = {
            "INSUFFICIENT_WITNESS_QUORUM_BLOCKED": {"blocked": not g1_ok, "reason": g1_msg},
            "FUTURE_TIMESTAMP_WITNESS_BLOCKED": {"blocked": not g2_ok, "reason": g2_msg},
            "SPLIT_VIEW_CHECKPOINT_ROLLBACK_BLOCKED": {"blocked": not g3_ok, "reason": g3_msg},
            "UNCONVERGED_NODE_SMUGGLING_BLOCKED": {"blocked": not g4_ok, "reason": g4_msg},
            "DSSE_CERTIFICATE_TAMPER_REJECTED": {"blocked": not g5_ok, "reason": g5_msg},
        }

    gates_blocked = sum(1 for g in security_gates.values() if g["blocked"])
    all_gates_ok = gates_blocked == len(security_gates)
    certified_os_total = len(verified_proofs) * len(REQUIRED_OS_TARGETS)

    fleet_certified = (
        len(verified_proofs) == len(active_specs)
        and all(r["upstream_v640_ok"] for r in node_reports)
        and ckpt_ok
        and cert_ok
        and chain_ok
        and all_gates_ok
    )

    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    prom_text = _build_v650_prometheus_metrics(
        fleet_certified=fleet_certified,
        certified_nodes=len(verified_proofs),
        certified_os_targets=certified_os_total,
        valid_witnesses=valid_witness_count,
        acoustic_failover_nodes=acoustic_failover_nodes,
        gates_blocked=gates_blocked,
        duration_ms=duration_ms,
    )
    _LAST_V650_PROMETHEUS_METRICS = prom_text

    return {
        "ok": fleet_certified,
        "version": "6.5.0",
        "milestone": "Air-Gapped Convergence Proof Aggregator & Cross-Node Fleet Certification Packager",
        "fleet_id": fleet_id,
        "source_cutover_epoch": cutover_epoch,
        "fleet_epoch": fleet_epoch,
        "platform_scope": list(REQUIRED_OS_TARGETS),
        "certified_node_count": len(verified_proofs),
        "total_node_count": len(active_specs),
        "certified_os_targets_total": certified_os_total,
        "return_acoustic_failover_nodes": acoustic_failover_nodes,
        "node_reports": node_reports,
        "c2sp_checkpoint": {
            "origin": origin,
            "tree_size": tree_size,
            "fleet_epoch": fleet_epoch,
            "root_hash": fleet_root,
            "witness_quorum_required": witness_quorum,
            "witness_cosignatures_valid": valid_witness_count,
            "verified_offline": ckpt_ok,
            "verify_message": ckpt_msg,
        },
        "slsa_dsse_certificate": {
            "schema": dsse_cert["schema"],
            "payloadType": dsse_cert["payloadType"],
            "predicateType": SLSA_FLEET_PREDICATE_TYPE,
            "payload_sha256": dsse_cert["payload_sha256"],
            "subject_count": len(decoded_statement.get("subject", [])) if decoded_statement else 0,
            "verified_offline": cert_ok,
            "verify_message": cert_msg,
            "envelope": dsse_cert,
        },
        "certification_ledger": {
            "pragmas": sqlite_pragmas,
            "chain_verified": chain_ok,
            "chain_message": chain_msg,
            "ledger_entries": chain_len,
            "latest_row_hash": ledger_row_hash,
        },
        "security_gates": security_gates,
        "security_gates_enforced": gates_blocked,
        "security_gates_total": len(security_gates),
        "duration_ms": duration_ms,
        "prometheus_metrics": prom_text,
    }


def run_v650_fleet_convergence_certifier(**kwargs: Any) -> Dict[str, Any]:
    return asyncio.run(run_v650_fleet_convergence_certifier_async(**kwargs))


__all__ = [
    "REQUIRED_OS_TARGETS",
    "DEFAULT_FLEET_NODE_SPECS",
    "DEFAULT_WITNESS_IDS",
    "IN_TOTO_STATEMENT_TYPE",
    "SLSA_FLEET_PREDICATE_TYPE",
    "DSSE_PAYLOAD_TYPE",
    "compute_fleet_merkle_root",
    "sign_node_convergence_proof",
    "verify_node_convergence_proof",
    "mint_c2sp_witnessed_checkpoint",
    "verify_c2sp_witnessed_checkpoint",
    "package_slsa_fleet_dsse_certificate",
    "verify_slsa_fleet_dsse_certificate",
    "FleetCertificationLedgerStore",
    "get_last_v650_prometheus_metrics",
    "run_v650_fleet_convergence_certifier_async",
    "run_v650_fleet_convergence_certifier",
]
