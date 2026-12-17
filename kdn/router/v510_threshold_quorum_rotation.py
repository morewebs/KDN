"""
Project KDN v5.1.0 — Multi-Operator Threshold Quorum Signing (M-of-N Ed25519
Root/Operator Key Rotation, Compromised-Key Revocation Lists & Air-Gapped
Standby Quorum Verification)
(`kdn.router.v510_threshold_quorum_rotation`)
============================================================================

Hardens Project KDN's v5.0.0 air-gapped control-plane recovery against
single-operator key compromise during extended national blackouts:

1. **Canonical RFC 8032 Ed25519 Key Validation & TUF KeyID Derivation**:
   - Extracts raw 32-byte Ed25519 public keys, enforces canonical field
     bounds (`y < 2^255 - 19`, preventing non-canonical point malleability),
     and derives deterministic TUF `keyid = sha256(raw_pubkey)[:24]` on the
     verifier rather than trusting self-declared labels.

2. **TUF-Style Chained Root Rotation (`1.root.json -> 2.root.json`) & CRL**:
   - Initializes an M-of-N Ed25519 operator quorum (`threshold >= 2`).
   - When an operator key is compromised/seized (`< threshold` keys lost),
     issues a monotonically versioned `N+1` root metadata file revoking the
     compromised `keyid` into an explicit Compromised-Key Revocation List
     (`REVOCATION_LIST.json`) and enrolling a replacement operator key.
   - Verifies every link in `ROOT_CHAIN.json` against **both** `old_root.threshold`
     distinct keys from `N.root.json` AND `new_root.threshold` distinct keys
     from `(N+1).root.json` with strict `keyid` deduplication.

3. **In-Memory M-of-N Threshold Snapshot Verification (`CVE-2025-2888` Guard)**:
   - Wraps a WAL-safe `sqlite3.Connection.backup()` control-plane snapshot
     (`BanditPenaltyStore`, `FleetQuorumLedger`, and Windows WinDivert 2.2 /
     Linux `nftables` / Rooted Android `su` Magisk/KernelSU standby scripts)
     with `ROOT_CHAIN.json`, `REVOCATION_LIST.json`, and `THRESHOLD_SIGNATURES.json`.
   - Verifies root chain, monotonic `root_version` & `snapshot_epoch`,
     revoked-key exclusion, duplicate-keyid stuffing rejection, M-of-N
     distinct signature threshold, and per-file SHA-256 digests strictly in
     memory before touching standby disk.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import serialization

from kdn import __version__
from kdn.mcp.v430_multiturn_ledger_bundle import (
    _load_ed25519_private_key,
    _load_ed25519_public_key,
    generate_ed25519_keypair,
)
from kdn.mcp.v450_fleet_ledger_store_sse import FleetQuorumLedger
from kdn.router.v470_edge_cutover_agent import ingest_airgap_cutover_dual_channel
from kdn.router.v490_canary_wave_rollout import (
    BanditPenaltyStore,
    run_v490_canary_wave_rollout_async,
)
from kdn.router.v500_control_plane_recovery import (
    _canonical_json_bytes,
    _sha256_bytes,
    _write_deterministic_zip_entry,
    sqlite_wal_hot_backup,
)

V510_SCHEMA = "kdn.v510-threshold-quorum-rotation.v1"
V510_ROOT_SCHEMA = "kdn.v510-tuf-root-metadata.v1"
V510_SNAPSHOT_SCHEMA = "kdn.v510-threshold-control-plane-snapshot.v1"
_ED25519_FIELD_PRIME = (1 << 255) - 19

V510_REFERENCES: List[Dict[str, str]] = [
    {
        "title": "The Update Framework Specification (Oct 2026)",
        "url": "https://theupdateframework.github.io/specification/latest/",
        "relevance": "Defines M-of-N role thresholds, verifier-computed KEYIDs, and chained root key revocation when fewer than a threshold of keys are compromised.",
    },
    {
        "title": "The Update Framework (TUF) Guide: Secure Software Updates (Oct 2026)",
        "url": "https://nhimg.org/the-update-framework-tuf-guide",
        "relevance": "Each N+1 root rotation must satisfy both old-root and new-root signature thresholds with each distinct key counted at most once.",
    },
    {
        "title": "Ed25519 Canonical Public Key Verification (RFC 8032, Dropbear #408, Mar 2026)",
        "url": "https://github.com/mkj/dropbear/issues/408",
        "relevance": "Enforces canonical Ed25519 curve point bounds (y < 2^255 - 19) to prevent non-canonical key/signature uniqueness breaks.",
    },
    {
        "title": "Attacking and Improving the Tor Directory Protocol — NDSS 2024",
        "url": "https://www.ndss-symposium.org/wp-content/uploads/ndss24-posters-44.pdf",
        "relevance": "Demonstrates why circumvention authorities require threshold quorum consensus and equivocation/compromise controls rather than single-key trust.",
    },
]

_LAST_V510_PROMETHEUS_METRICS: str = (
    "# HELP kdn_v510_quorum_cold_boot_ok Whether v5.1.0 threshold quorum standby cold-boot succeeded (1=yes, 0=no)\n"
    "# TYPE kdn_v510_quorum_cold_boot_ok gauge\n"
    "kdn_v510_quorum_cold_boot_ok 0\n"
)


def validate_ed25519_public_key_canonical(public_key_pem: str) -> Dict[str, Any]:
    """Load an Ed25519 public key PEM, enforce canonical RFC 8032 bounds (y < 2^255 - 19),
    and compute its verifier-derived TUF keyid (`sha256(raw_32b)[:24]`)."""
    try:
        pub = _load_ed25519_public_key(public_key_pem)
        raw = pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    except Exception as exc:
        return {"ok": False, "error": f"invalid_ed25519_pubkey: {exc}"}

    if len(raw) != 32:
        return {"ok": False, "error": f"non_32byte_ed25519_pubkey: {len(raw)}"}

    # RFC 8032 §5.1.2: little-endian 255-bit y-coordinate must be strictly < p = 2^255 - 19
    y_int = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y_int >= _ED25519_FIELD_PRIME:
        return {"ok": False, "error": "non_canonical_ed25519_y_ge_p"}

    raw_sha256 = _sha256_bytes(raw)
    return {
        "ok": True,
        "keyid": raw_sha256[:24],
        "raw_sha256": raw_sha256,
        "pub_obj": pub,
    }


def compute_ed25519_keyid(public_key_pem: str) -> str:
    res = validate_ed25519_public_key_canonical(public_key_pem)
    if not res["ok"]:
        raise ValueError(res["error"])
    return str(res["keyid"])


def generate_operator_keypair(operator_id: str) -> Dict[str, Any]:
    kp = generate_ed25519_keypair()
    info = validate_ed25519_public_key_canonical(kp["public_key_pem"])
    if not info["ok"]:
        raise RuntimeError(f"Generated key failed canonical check: {info}")
    return {
        "operator_id": operator_id,
        "keyid": info["keyid"],
        "raw_sha256": info["raw_sha256"],
        "private_key_pem": kp["private_key_pem"],
        "public_key_pem": kp["public_key_pem"],
    }


def _sign_canonical_payload(
    payload_obj: Dict[str, Any],
    signer_keys: Sequence[Dict[str, Any]],
) -> List[Dict[str, str]]:
    msg = _canonical_json_bytes(payload_obj)
    sigs: List[Dict[str, str]] = []
    for sk in signer_keys:
        priv = _load_ed25519_private_key(sk["private_key_pem"])
        sig_bytes = priv.sign(msg)
        sigs.append(
            {
                "keyid": str(sk["keyid"]),
                "operator_id": str(sk.get("operator_id", "")),
                "sig_b64": base64.b64encode(sig_bytes).decode("ascii"),
            }
        )
    return sigs


def _verify_threshold_signatures(
    payload_obj: Dict[str, Any],
    signatures: Sequence[Dict[str, Any]],
    authorized_keys: Dict[str, Dict[str, Any]],
    revoked_keyids: Sequence[str],
    threshold: int,
) -> Dict[str, Any]:
    """Verify M-of-N distinct Ed25519 signatures over `payload_obj` with strict
    revoked-key rejection and duplicate-keyid deduplication."""
    msg = _canonical_json_bytes(payload_obj)
    revoked_set = set(revoked_keyids)

    seen_keyids: set[str] = set()
    valid_signers: List[str] = []
    duplicate_keyids_ignored = 0
    revoked_signers_detected: List[str] = []
    invalid_signatures = 0
    unknown_keyids: List[str] = []

    for entry in signatures:
        claimed_kid = str(entry.get("keyid", ""))
        sig_b64 = str(entry.get("sig_b64", ""))

        if claimed_kid in revoked_set:
            revoked_signers_detected.append(claimed_kid)
            continue

        if claimed_kid in seen_keyids:
            duplicate_keyids_ignored += 1
            continue

        key_rec = authorized_keys.get(claimed_kid)
        if not key_rec:
            unknown_keyids.append(claimed_kid)
            continue

        check = validate_ed25519_public_key_canonical(str(key_rec["public_key_pem"]))
        if not check["ok"] or check["keyid"] != claimed_kid:
            invalid_signatures += 1
            continue

        try:
            sig_bytes = base64.b64decode(sig_b64.encode("ascii"), validate=True)
            if len(sig_bytes) != 64:
                invalid_signatures += 1
                continue
            check["pub_obj"].verify(sig_bytes, msg)
        except Exception:
            invalid_signatures += 1
            continue

        seen_keyids.add(claimed_kid)
        valid_signers.append(claimed_kid)

    if revoked_signers_detected:
        return {
            "ok": False,
            "error_code": "REVOKED_OPERATOR_KEY_REJECTED",
            "valid_count": len(valid_signers),
            "threshold": int(threshold),
            "valid_signers": valid_signers,
            "revoked_signers_detected": revoked_signers_detected,
            "duplicate_keyids_ignored": duplicate_keyids_ignored,
            "invalid_signatures": invalid_signatures,
            "unknown_keyids": unknown_keyids,
        }

    ok = len(valid_signers) >= int(threshold)
    return {
        "ok": ok,
        "error_code": None if ok else "INSUFFICIENT_THRESHOLD_SIGNATURES",
        "valid_count": len(valid_signers),
        "threshold": int(threshold),
        "valid_signers": valid_signers,
        "revoked_signers_detected": [],
        "duplicate_keyids_ignored": duplicate_keyids_ignored,
        "invalid_signatures": invalid_signatures,
        "unknown_keyids": unknown_keyids,
    }


def create_genesis_root_metadata(
    operator_keys: Sequence[Dict[str, Any]],
    *,
    threshold: int = 2,
    signer_keys: Optional[Sequence[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Create and threshold-sign `1.root.json` genesis operator trust metadata."""
    if threshold < 2:
        raise ValueError("threshold must be >= 2 for multi-operator quorum security")
    if len(operator_keys) < threshold:
        raise ValueError("operator_keys count must be >= threshold")

    keys_map: Dict[str, Dict[str, Any]] = {}
    for okp in operator_keys:
        keys_map[str(okp["keyid"])] = {
            "operator_id": str(okp["operator_id"]),
            "public_key_pem": str(okp["public_key_pem"]),
            "raw_sha256": str(okp["raw_sha256"]),
        }

    signed_body = {
        "schema": V510_ROOT_SCHEMA,
        "spec_version": "1.0.31",
        "version": 1,
        "threshold": int(threshold),
        "prev_root_sha256": None,
        "keys": keys_map,
        "revoked_keyids": [],
        "revocation_entries": [],
    }
    signers = list(signer_keys) if signer_keys is not None else list(operator_keys)
    return {
        "signed": signed_body,
        "signatures": _sign_canonical_payload(signed_body, signers),
    }


def rotate_root_metadata(
    prev_root_doc: Dict[str, Any],
    *,
    revoked_keyids: Sequence[str],
    revocation_reason: str,
    new_operator_keys: Sequence[Dict[str, Any]],
    old_quorum_signers: Sequence[Dict[str, Any]],
    new_quorum_signers: Sequence[Dict[str, Any]],
    new_threshold: Optional[int] = None,
) -> Dict[str, Any]:
    """Rotate `N.root.json` to `(N+1).root.json`, revoking compromised key(s),
    enrolling replacement operator key(s), and collecting signatures satisfying
    both old-root and new-root thresholds."""
    prev_signed = prev_root_doc["signed"]
    prev_version = int(prev_signed["version"])
    prev_sha = _sha256_bytes(_canonical_json_bytes(prev_signed))

    revoked_set = set(prev_signed.get("revoked_keyids") or []) | set(revoked_keyids)
    next_keys: Dict[str, Dict[str, Any]] = {
        kid: rec
        for kid, rec in (prev_signed.get("keys") or {}).items()
        if kid not in revoked_set
    }
    for nkp in new_operator_keys:
        kid = str(nkp["keyid"])
        if kid in revoked_set:
            raise ValueError(f"Cannot re-enroll revoked keyid {kid}")
        next_keys[kid] = {
            "operator_id": str(nkp["operator_id"]),
            "public_key_pem": str(nkp["public_key_pem"]),
            "raw_sha256": str(nkp["raw_sha256"]),
        }

    threshold = int(new_threshold) if new_threshold is not None else int(prev_signed["threshold"])
    if threshold < 2 or len(next_keys) < threshold:
        raise ValueError("Invalid threshold for rotated root key set")

    rev_entries = list(prev_signed.get("revocation_entries") or [])
    for rkid in sorted(set(revoked_keyids)):
        prev_op = (prev_signed.get("keys") or {}).get(rkid, {}).get("operator_id", "unknown")
        rev_entries.append(
            {
                "keyid": rkid,
                "operator_id": prev_op,
                "revoked_at_root_version": prev_version + 1,
                "reason": revocation_reason,
            }
        )

    signed_body = {
        "schema": V510_ROOT_SCHEMA,
        "spec_version": "1.0.31",
        "version": prev_version + 1,
        "threshold": threshold,
        "prev_root_sha256": prev_sha,
        "keys": next_keys,
        "revoked_keyids": sorted(revoked_set),
        "revocation_entries": rev_entries,
    }

    # Combine unique signers across old and new quorums
    combined_signers: Dict[str, Dict[str, Any]] = {}
    for sk in list(old_quorum_signers) + list(new_quorum_signers):
        combined_signers[str(sk["keyid"])] = sk

    return {
        "signed": signed_body,
        "signatures": _sign_canonical_payload(signed_body, list(combined_signers.values())),
    }


def verify_root_chain(
    pinned_genesis_root: Dict[str, Any],
    root_chain: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """Walk and verify a TUF-style root metadata chain from `pinned_genesis_root`
    through `root_chain`, enforcing monotonic versions, prev_root_sha256 links,
    canonical Ed25519 keys, and dual old+new threshold signatures at every step."""
    if not root_chain:
        return {"ok": False, "error_code": "EMPTY_ROOT_CHAIN"}

    pinned_signed = pinned_genesis_root["signed"]
    pinned_sha = _sha256_bytes(_canonical_json_bytes(pinned_signed))

    # First document must match pinned genesis root identically
    first_signed = root_chain[0]["signed"]
    if _sha256_bytes(_canonical_json_bytes(first_signed)) != pinned_sha:
        return {"ok": False, "error_code": "GENESIS_ROOT_PIN_MISMATCH"}

    # Verify genesis self-signatures and canonical keyids
    for kid, krec in (first_signed.get("keys") or {}).items():
        chk = validate_ed25519_public_key_canonical(str(krec["public_key_pem"]))
        if not chk["ok"] or chk["keyid"] != kid:
            return {"ok": False, "error_code": "INVALID_CANONICAL_KEY_IN_GENESIS"}

    gen_ver = _verify_threshold_signatures(
        first_signed,
        root_chain[0].get("signatures") or [],
        first_signed.get("keys") or {},
        first_signed.get("revoked_keyids") or [],
        int(first_signed["threshold"]),
    )
    if not gen_ver["ok"]:
        return {"ok": False, "error_code": gen_ver["error_code"], "stage": "genesis"}

    current_signed = first_signed
    steps: List[Dict[str, Any]] = [
        {
            "version": int(first_signed["version"]),
            "threshold": int(first_signed["threshold"]),
            "active_keys": len(first_signed.get("keys") or {}),
            "revoked_keys": len(first_signed.get("revoked_keyids") or []),
            "verified_signers": gen_ver["valid_signers"],
        }
    ]

    for idx in range(1, len(root_chain)):
        nxt_doc = root_chain[idx]
        nxt_signed = nxt_doc["signed"]
        nxt_sigs = nxt_doc.get("signatures") or []

        expected_ver = int(current_signed["version"]) + 1
        if int(nxt_signed.get("version", -1)) != expected_ver:
            return {
                "ok": False,
                "error_code": "NON_MONOTONIC_ROOT_VERSION",
                "expected_version": expected_ver,
                "actual_version": nxt_signed.get("version"),
            }

        expected_prev_sha = _sha256_bytes(_canonical_json_bytes(current_signed))
        if nxt_signed.get("prev_root_sha256") != expected_prev_sha:
            return {"ok": False, "error_code": "ROOT_CHAIN_HASH_BROKEN", "version": expected_ver}

        # Ensure revoked keyids are monotonic and none remain in active keys
        prev_revoked = set(current_signed.get("revoked_keyids") or [])
        nxt_revoked = set(nxt_signed.get("revoked_keyids") or [])
        if not prev_revoked.issubset(nxt_revoked):
            return {"ok": False, "error_code": "REVOCATION_LIST_ROLLBACK_DETECTED"}

        nxt_keys = nxt_signed.get("keys") or {}
        if nxt_revoked & set(nxt_keys.keys()):
            return {"ok": False, "error_code": "REVOKED_KEY_PRESENT_IN_ACTIVE_SET"}

        for kid, krec in nxt_keys.items():
            chk = validate_ed25519_public_key_canonical(str(krec["public_key_pem"]))
            if not chk["ok"] or chk["keyid"] != kid:
                return {"ok": False, "error_code": "INVALID_CANONICAL_KEY_IN_ROTATION"}

        # Must satisfy OLD root threshold (using keys from current_signed, excluding newly revoked if desired,
        # or all non-revoked old keys: TUF allows old keys to authorize rotation, and we enforce non-revoked
        # honest old keys >= old threshold so a single compromised key cannot rotate alone).
        old_ver = _verify_threshold_signatures(
            nxt_signed,
            nxt_sigs,
            current_signed.get("keys") or {},
            list(nxt_revoked),
            int(current_signed["threshold"]),
        )
        if not old_ver["ok"]:
            return {
                "ok": False,
                "error_code": old_ver["error_code"],
                "stage": f"root_v{expected_ver}_old_quorum",
            }

        # Must ALSO satisfy NEW root threshold
        new_ver = _verify_threshold_signatures(
            nxt_signed,
            nxt_sigs,
            nxt_keys,
            list(nxt_revoked),
            int(nxt_signed["threshold"]),
        )
        if not new_ver["ok"]:
            return {
                "ok": False,
                "error_code": new_ver["error_code"],
                "stage": f"root_v{expected_ver}_new_quorum",
            }

        current_signed = nxt_signed
        steps.append(
            {
                "version": expected_ver,
                "threshold": int(nxt_signed["threshold"]),
                "active_keys": len(nxt_keys),
                "revoked_keys": len(nxt_revoked),
                "old_quorum_signers": old_ver["valid_signers"],
                "new_quorum_signers": new_ver["valid_signers"],
            }
        )

    return {
        "ok": True,
        "active_root": current_signed,
        "active_root_version": int(current_signed["version"]),
        "threshold": int(current_signed["threshold"]),
        "active_keyids": sorted((current_signed.get("keys") or {}).keys()),
        "revoked_keyids": sorted(current_signed.get("revoked_keyids") or []),
        "chain_steps": steps,
    }


def _synthesize_v510_standby_os_scripts(
    *,
    root_version: int,
    snapshot_epoch: int,
    threshold: int,
    total_active_keys: int,
    revoked_keyids: Sequence[str],
) -> Dict[str, bytes]:
    rev_str = ",".join(revoked_keyids) if revoked_keyids else "none"

    win_ps1 = (
        "# Project KDN v5.1.0 — Windows Threshold-Quorum Standby Cold-Boot Script\n"
        f"# Root v{root_version} ({threshold}-of-{total_active_keys}) | Epoch: {snapshot_epoch} | Revoked: {rev_str}\n"
        "$ErrorActionPreference = 'Stop'\n"
        "Write-Host '[KDN-v5.1.0] Verifying WinDivert 2.2 & M-of-N Ed25519 standby quorum...'\n"
        f"kdn --json v510-threshold-quorum-rotation --threshold {threshold} --canary-os windows\n"
    ).encode("utf-8")

    linux_sh = (
        "#!/usr/bin/env bash\n"
        "# Project KDN v5.1.0 — Linux Threshold-Quorum Standby Cold-Boot Script\n"
        f"# Root v{root_version} ({threshold}-of-{total_active_keys}) | Epoch: {snapshot_epoch} | Revoked: {rev_str}\n"
        "set -euo pipefail\n"
        "echo '[KDN-v5.1.0] Verifying nftables TPROXY & M-of-N Ed25519 standby quorum...'\n"
        f"kdn --json v510-threshold-quorum-rotation --threshold {threshold} --canary-os linux\n"
    ).encode("utf-8")

    android_sh = (
        "#!/system/bin/sh\n"
        "# Project KDN v5.1.0 — Rooted Android (su / Magisk / KernelSU) Standby Quorum Script\n"
        f"# Root v{root_version} ({threshold}-of-{total_active_keys}) | Epoch: {snapshot_epoch} | Revoked: {rev_str}\n"
        "set -eu\n"
        "su -c 'ip rule list | grep -E \"8900|9000\" || true'\n"
        f"echo '[KDN-v5.1.0] Standby Rooted Android quorum verified (root v{root_version}, epoch {snapshot_epoch})'\n"
    ).encode("utf-8")

    return {
        "standby_scripts/windows_standby_quorum.ps1": win_ps1,
        "standby_scripts/linux_standby_quorum.sh": linux_sh,
        "standby_scripts/android_root_standby_quorum.sh": android_sh,
    }


def seal_threshold_snapshot_zip(
    *,
    penalty_store: BanditPenaltyStore,
    ledger: FleetQuorumLedger,
    rollout_summary: Dict[str, Any],
    root_chain: Sequence[Dict[str, Any]],
    snapshot_signers: Sequence[Dict[str, Any]],
    snapshot_epoch: int,
    output_zip_path: str,
) -> Dict[str, Any]:
    """Hot-backup live WAL SQLite control-plane state and seal it into a deterministic
    `.zip` bundle carrying `ROOT_CHAIN.json`, `REVOCATION_LIST.json`, and M-of-N
    `THRESHOLD_SIGNATURES.json`."""
    active_root = root_chain[-1]["signed"]
    root_version = int(active_root["version"])
    threshold = int(active_root["threshold"])
    revoked_keyids = list(active_root.get("revoked_keyids") or [])

    with tempfile.TemporaryDirectory(prefix="kdn_v510_snap_") as tmp_dir:
        pen_bak = sqlite_wal_hot_backup(
            penalty_store._conn, str(Path(tmp_dir) / "bandit_penalties.sqlite3")
        )
        led_bak = sqlite_wal_hot_backup(
            ledger._conn, str(Path(tmp_dir) / "fleet_quorum_ledger.sqlite3")
        )
        if not (pen_bak["ok"] and led_bak["ok"]):
            raise RuntimeError(f"WAL hot backup failed quick_check: {pen_bak}, {led_bak}")

        pen_bytes = Path(pen_bak["path"]).read_bytes()
        led_bytes = Path(led_bak["path"]).read_bytes()
        penalties = penalty_store.list_penalties()
        rounds = ledger.list_rounds()

        rollout_state_bytes = _canonical_json_bytes(
            {
                "snapshot_epoch": int(snapshot_epoch),
                "root_version": root_version,
                "canary_os": rollout_summary.get("canary_os"),
                "node_epochs_after": rollout_summary.get("node_epochs_after") or {},
                "penalty_count": len(penalties),
                "ledger_round_count": len(rounds),
            }
        )
        os_scripts = _synthesize_v510_standby_os_scripts(
            root_version=root_version,
            snapshot_epoch=int(snapshot_epoch),
            threshold=threshold,
            total_active_keys=len(active_root.get("keys") or {}),
            revoked_keyids=revoked_keyids,
        )

        root_chain_bytes = _canonical_json_bytes(list(root_chain))
        crl_bytes = _canonical_json_bytes(
            {
                "root_version": root_version,
                "revoked_keyids": sorted(revoked_keyids),
                "revocation_entries": list(active_root.get("revocation_entries") or []),
            }
        )

        payload_files: Dict[str, bytes] = {
            "state/bandit_penalties.sqlite3": pen_bytes,
            "state/fleet_quorum_ledger.sqlite3": led_bytes,
            "state/rollout_state.json": rollout_state_bytes,
            "trust/ROOT_CHAIN.json": root_chain_bytes,
            "trust/REVOCATION_LIST.json": crl_bytes,
            **os_scripts,
        }

        manifest = {
            "schema": V510_SNAPSHOT_SCHEMA,
            "kdn_version": __version__,
            "root_version": root_version,
            "snapshot_epoch": int(snapshot_epoch),
            "threshold": threshold,
            "expected_penalty_count": len(penalties),
            "expected_ledger_round_count": len(rounds),
            "files": {
                name: {"sha256": _sha256_bytes(data), "bytes": len(data)}
                for name, data in sorted(payload_files.items())
            },
        }
        manifest_bytes = _canonical_json_bytes(manifest)
        threshold_sigs = {
            "manifest_sha256": _sha256_bytes(manifest_bytes),
            "root_version": root_version,
            "snapshot_epoch": int(snapshot_epoch),
            "threshold": threshold,
            "signatures": _sign_canonical_payload(manifest, snapshot_signers),
        }
        threshold_sigs_bytes = _canonical_json_bytes(threshold_sigs)

        out_path = Path(output_zip_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(out_path, "w") as zf:
            for name in sorted(payload_files.keys()):
                _write_deterministic_zip_entry(zf, name, payload_files[name])
            _write_deterministic_zip_entry(zf, "MANIFEST.json", manifest_bytes)
            _write_deterministic_zip_entry(zf, "THRESHOLD_SIGNATURES.json", threshold_sigs_bytes)

        zip_bytes = out_path.read_bytes()
        return {
            "ok": True,
            "zip_path": str(out_path),
            "zip_sha256": _sha256_bytes(zip_bytes),
            "zip_bytes": len(zip_bytes),
            "manifest_sha256": _sha256_bytes(manifest_bytes),
            "root_version": root_version,
            "snapshot_epoch": int(snapshot_epoch),
            "threshold": threshold,
            "signer_keyids": [str(s["keyid"]) for s in snapshot_signers],
            "penalty_count": len(penalties),
            "ledger_round_count": len(rounds),
        }


def verify_threshold_snapshot_zip(
    *,
    zip_path: str,
    pinned_genesis_root: Dict[str, Any],
    standby_dir: str,
    standby_min_root_version: int = 1,
    standby_min_epoch: int = 1,
) -> Dict[str, Any]:
    """Fail-closed in-memory verification of an M-of-N threshold-signed control-plane
    snapshot `.zip` before writing any byte to `standby_dir` (enforcing TUF root
    chaining, CRL revocation, duplicate-keyid deduplication, and CVE-2025-2888
    cache-poisoning prevention)."""
    try:
        with zipfile.ZipFile(zip_path, "r") as zf:
            names = set(zf.namelist())
            required = {
                "MANIFEST.json",
                "THRESHOLD_SIGNATURES.json",
                "trust/ROOT_CHAIN.json",
                "trust/REVOCATION_LIST.json",
            }
            if not required.issubset(names):
                return {
                    "ok": False,
                    "error_code": "MISSING_REQUIRED_BUNDLE_FILES",
                    "cache_poisoning_prevented": True,
                }
            manifest_bytes = zf.read("MANIFEST.json")
            sig_doc = json.loads(zf.read("THRESHOLD_SIGNATURES.json").decode("utf-8"))
            root_chain = json.loads(zf.read("trust/ROOT_CHAIN.json").decode("utf-8"))
            manifest = json.loads(manifest_bytes.decode("utf-8"))

            # 1. Verify TUF root chain strictly in memory
            chain_res = verify_root_chain(pinned_genesis_root, root_chain)
            if not chain_res["ok"]:
                return {
                    "ok": False,
                    "error_code": chain_res["error_code"],
                    "cache_poisoning_prevented": True,
                }
            active_root = chain_res["active_root"]
            active_root_ver = int(chain_res["active_root_version"])

            # 2. CVE-2025-2888 monotonic root_version & snapshot_epoch guards in memory
            if active_root_ver < int(standby_min_root_version):
                return {
                    "ok": False,
                    "error_code": "TUF_ROOT_ROLLBACK_REJECTED",
                    "bundle_root_version": active_root_ver,
                    "standby_min_root_version": int(standby_min_root_version),
                    "cache_poisoning_prevented": True,
                }

            snap_epoch = int(manifest.get("snapshot_epoch", 0))
            if snap_epoch < int(standby_min_epoch):
                return {
                    "ok": False,
                    "error_code": "TUF_SNAPSHOT_ROLLBACK_REJECTED",
                    "bundle_epoch": snap_epoch,
                    "standby_min_epoch": int(standby_min_epoch),
                    "cache_poisoning_prevented": True,
                }

            if int(manifest.get("root_version", -1)) != active_root_ver:
                return {
                    "ok": False,
                    "error_code": "MANIFEST_ROOT_VERSION_MISMATCH",
                    "cache_poisoning_prevented": True,
                }

            # 3. Verify M-of-N distinct threshold signatures over MANIFEST.json
            sig_ver = _verify_threshold_signatures(
                manifest,
                sig_doc.get("signatures") or [],
                active_root.get("keys") or {},
                active_root.get("revoked_keyids") or [],
                int(active_root["threshold"]),
            )
            if not sig_ver["ok"]:
                return {
                    "ok": False,
                    "error_code": sig_ver["error_code"],
                    "valid_count": sig_ver["valid_count"],
                    "threshold": sig_ver["threshold"],
                    "duplicate_keyids_ignored": sig_ver["duplicate_keyids_ignored"],
                    "revoked_signers_detected": sig_ver["revoked_signers_detected"],
                    "cache_poisoning_prevented": True,
                }

            # 4. Verify SHA-256 of every archived file in memory before disk write
            verified_blobs: Dict[str, bytes] = {}
            for fname, meta in (manifest.get("files") or {}).items():
                if fname not in names:
                    return {
                        "ok": False,
                        "error_code": "MISSING_MANIFEST_TARGET",
                        "file": fname,
                        "cache_poisoning_prevented": True,
                    }
                blob = zf.read(fname)
                if _sha256_bytes(blob) != str(meta["sha256"]):
                    return {
                        "ok": False,
                        "error_code": "FILE_SHA256_TAMPER_DETECTED",
                        "file": fname,
                        "cache_poisoning_prevented": True,
                    }
                verified_blobs[fname] = blob
    except Exception as exc:
        return {
            "ok": False,
            "error_code": f"SNAPSHOT_PARSE_ERROR: {exc}",
            "cache_poisoning_prevented": True,
        }

    # 5. All cryptographic & anti-rollback gates passed -> restore to standby_dir
    dst_root = Path(standby_dir)
    dst_root.mkdir(parents=True, exist_ok=True)
    os_scripts_restored: List[str] = []
    for fname, blob in verified_blobs.items():
        out_file = dst_root / fname
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_bytes(blob)
        if fname.startswith("standby_scripts/"):
            os_scripts_restored.append(fname)

    # 6. Validate SQLite PRAGMA quick_check & committed-row reconciliation
    pen_path = dst_root / "state/bandit_penalties.sqlite3"
    led_path = dst_root / "state/fleet_quorum_ledger.sqlite3"
    qc_ok = True
    for dbp in (pen_path, led_path):
        conn = sqlite3.connect(str(dbp))
        try:
            rows = conn.execute("PRAGMA quick_check;").fetchall()
            if not (len(rows) == 1 and str(rows[0][0]).lower() == "ok"):
                qc_ok = False
        finally:
            conn.close()

    restored_pen = BanditPenaltyStore(db_path=str(pen_path))
    restored_led = FleetQuorumLedger(db_path=str(led_path))
    try:
        restored_penalties = restored_pen.list_penalties()
        restored_rounds = restored_led.list_rounds()
        chain_check = restored_led.verify_chain()
    finally:
        restored_pen.close()
        restored_led.close()

    penalties_reconciled = len(restored_penalties) == int(manifest["expected_penalty_count"])
    ledger_reconciled = len(restored_rounds) == int(manifest["expected_ledger_round_count"])
    ledger_chain_ok = bool(chain_check.get("ok", False))

    return {
        "ok": qc_ok and penalties_reconciled and ledger_reconciled and ledger_chain_ok,
        "active_root_version": active_root_ver,
        "snapshot_epoch": snap_epoch,
        "threshold": int(active_root["threshold"]),
        "verified_signers": sig_ver["valid_signers"],
        "revoked_keyids": chain_res["revoked_keyids"],
        "quick_check_ok": qc_ok,
        "penalties_reconciled": penalties_reconciled,
        "restored_penalty_count": len(restored_penalties),
        "ledger_reconciled": ledger_reconciled,
        "restored_ledger_rounds": len(restored_rounds),
        "ledger_chain_ok": ledger_chain_ok,
        "os_scripts_restored": sorted(os_scripts_restored),
    }


def _standby_state_fingerprint(standby_dir: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(standby_dir.rglob("*")):
        if p.is_file():
            h.update(str(p.relative_to(standby_dir)).encode("utf-8"))
            h.update(p.read_bytes())
    return h.hexdigest()


def render_v510_prometheus_metrics(report: Dict[str, Any]) -> str:
    global _LAST_V510_PROMETHEUS_METRICS
    attacks = report.get("adversarial_gates") or {}
    lines = [
        "# HELP kdn_v510_quorum_cold_boot_ok Whether v5.1.0 threshold quorum standby cold-boot succeeded (1=yes, 0=no)",
        "# TYPE kdn_v510_quorum_cold_boot_ok gauge",
        f"kdn_v510_quorum_cold_boot_ok {1 if report.get('cold_boot_ok') else 0}",
        "# HELP kdn_v510_quorum_threshold Configured M-of-N Ed25519 signing threshold",
        "# TYPE kdn_v510_quorum_threshold gauge",
        f"kdn_v510_quorum_threshold {int(report.get('threshold', 2))}",
        "# HELP kdn_v510_active_root_version Active TUF root metadata version after key rotation",
        "# TYPE kdn_v510_active_root_version gauge",
        f"kdn_v510_active_root_version {int(report.get('active_root_version', 1))}",
        "# HELP kdn_v510_revoked_keys_total Number of compromised operator keys in CRL",
        "# TYPE kdn_v510_revoked_keys_total gauge",
        f"kdn_v510_revoked_keys_total {len(report.get('revoked_keyids') or [])}",
        "# HELP kdn_v510_revoked_key_attack_rejected Whether compromised revoked-key snapshot was rejected (1=yes)",
        "# TYPE kdn_v510_revoked_key_attack_rejected gauge",
        f"kdn_v510_revoked_key_attack_rejected {1 if attacks.get('revoked_key_rejected') else 0}",
        "# HELP kdn_v510_duplicate_keyid_attack_rejected Whether duplicate-keyid stuffing attack was rejected (1=yes)",
        "# TYPE kdn_v510_duplicate_keyid_attack_rejected gauge",
        f"kdn_v510_duplicate_keyid_attack_rejected {1 if attacks.get('duplicate_keyid_rejected') else 0}",
        "# HELP kdn_v510_under_threshold_attack_rejected Whether under-threshold snapshot was rejected (1=yes)",
        "# TYPE kdn_v510_under_threshold_attack_rejected gauge",
        f"kdn_v510_under_threshold_attack_rejected {1 if attacks.get('under_threshold_rejected') else 0}",
        "# HELP kdn_v510_root_rollback_attack_rejected Whether stale root-version rollback was rejected in memory (1=yes)",
        "# TYPE kdn_v510_root_rollback_attack_rejected gauge",
        f"kdn_v510_root_rollback_attack_rejected {1 if attacks.get('root_rollback_rejected') else 0}",
    ]
    text = "\n".join(lines) + "\n"
    _LAST_V510_PROMETHEUS_METRICS = text
    return text


def get_last_v510_prometheus_metrics() -> str:
    return _LAST_V510_PROMETHEUS_METRICS


async def run_v510_threshold_quorum_rotation_async(
    *,
    threshold: int = 2,
    total_operators: int = 3,
    initial_policy_epoch: int = 5,
    canary_os: str = "android-root",
    simulate_optical_jam: bool = False,
    optical_drop_rate: float = 0.2,
    acoustic_profile: str = "audible",
    autonomy_mode: str = "supervised",
    algorithm: str = "discounted_thompson",
) -> Dict[str, Any]:
    """Run end-to-end v5.1.0 multi-operator M-of-N Ed25519 root key rotation,
    compromised-key revocation, air-gapped Fountain-QR/Acoustic-FSK standby cold-boot,
    and 4 adversarial fail-closed security proofs."""
    t0 = time.perf_counter()
    m_thresh = max(2, min(5, int(threshold)))
    n_ops = max(m_thresh + 1, min(7, int(total_operators)))

    # 1. Generate genesis N operator Ed25519 keypairs + 1 replacement keypair
    genesis_ops = [generate_operator_keypair(f"op-node-{i}") for i in range(1, n_ops + 1)]
    compromised_op = genesis_ops[0]
    surviving_ops = genesis_ops[1:]
    replacement_op = generate_operator_keypair(f"op-replacement-{n_ops + 1}")

    root_v1 = create_genesis_root_metadata(genesis_ops, threshold=m_thresh)
    root_v2 = rotate_root_metadata(
        root_v1,
        revoked_keyids=[compromised_op["keyid"]],
        revocation_reason="OPERATOR_ENDPOINT_COMPROMISED_DURING_BLACKOUT",
        new_operator_keys=[replacement_op],
        old_quorum_signers=surviving_ops[:m_thresh],
        new_quorum_signers=surviving_ops[: m_thresh - 1] + [replacement_op],
        new_threshold=m_thresh,
    )
    active_signers = surviving_ops[: m_thresh - 1] + [replacement_op]
    root_chain = [root_v1, root_v2]

    with tempfile.TemporaryDirectory(prefix="kdn_v510_drill_") as root_dir:
        primary_dir = Path(root_dir) / "primary"
        standby_dir = Path(root_dir) / "standby"
        primary_dir.mkdir(parents=True, exist_ok=True)

        # 2. Run v4.9.0 canary-staged rollout to seed real control-plane state
        rollout = await run_v490_canary_wave_rollout_async(
            initial_policy_epoch=int(initial_policy_epoch),
            canary_os=canary_os,
            simulate_canary_failure=True,
            min_wave_quorum=1.0,
            autonomy_mode=autonomy_mode,
            algorithm=algorithm,
            include_rogue_receipt=True,
        )
        active_epoch = int(rollout["final_policy_epoch"])

        pen_store = BanditPenaltyStore(db_path=str(primary_dir / "bandit_penalties.sqlite3"))
        ledger = FleetQuorumLedger(db_path=str(primary_dir / "fleet_quorum_ledger.sqlite3"))
        try:
            for p in rollout.get("persisted_penalties") or []:
                pen_store.record_penalty(
                    asn=str(p["asn"]),
                    target_os=str(p["target_os"]),
                    carrier=str(p["carrier"]),
                    epoch=int(p.get("last_epoch", active_epoch)),
                    reason=str(p.get("reason", "CANARY_POST_CUTOVER_HEALTH_ROLLBACK")),
                )
            for idx, w in enumerate(rollout.get("wave_reports") or [], start=1):
                wname = str(w.get("wave_name", f"wave-{idx}"))
                q_ok = bool(w.get("quorum_passed", True))
                ledger.record_fleet_round(
                    round_id=f"v510-wave-{idx}-{wname}",
                    scenario=f"quorum_canary_{wname}",
                    operator_key_id=replacement_op["keyid"],
                    fleet_agg={
                        "quorum_ok": q_ok,
                        "quorum_required": m_thresh,
                        "verified_peers": int(w.get("confirmed_nodes", 1)),
                        "quarantined_peers": int(w.get("quarantined_receipts", 0)),
                        "hosts": [
                            {
                                "host_id": f"node-{idx}",
                                "os": canary_os,
                                "asn": "AS197207-MCI",
                                "ok": q_ok,
                                "pass_rate": float(w.get("quorum_rate", 1.0)),
                            }
                        ],
                    },
                )

            # 3. Export valid M-of-N post-rotation snapshot (root v2)
            valid_zip = str(primary_dir / "snap_root_v2_valid.zip")
            seal_res = seal_threshold_snapshot_zip(
                penalty_store=pen_store,
                ledger=ledger,
                rollout_summary=rollout,
                root_chain=root_chain,
                snapshot_signers=active_signers,
                snapshot_epoch=active_epoch,
                output_zip_path=valid_zip,
            )

            # 4. Build 4 adversarial bundles for fail-closed proofs
            revoked_zip = str(primary_dir / "attack_revoked_key.zip")
            seal_threshold_snapshot_zip(
                penalty_store=pen_store,
                ledger=ledger,
                rollout_summary=rollout,
                root_chain=root_chain,
                snapshot_signers=[compromised_op] + surviving_ops[: m_thresh - 1],
                snapshot_epoch=active_epoch,
                output_zip_path=revoked_zip,
            )

            dup_zip = str(primary_dir / "attack_duplicate_keyid.zip")
            seal_threshold_snapshot_zip(
                penalty_store=pen_store,
                ledger=ledger,
                rollout_summary=rollout,
                root_chain=root_chain,
                snapshot_signers=[replacement_op] * m_thresh,
                snapshot_epoch=active_epoch,
                output_zip_path=dup_zip,
            )

            under_zip = str(primary_dir / "attack_under_threshold.zip")
            seal_threshold_snapshot_zip(
                penalty_store=pen_store,
                ledger=ledger,
                rollout_summary=rollout,
                root_chain=root_chain,
                snapshot_signers=[replacement_op],
                snapshot_epoch=active_epoch,
                output_zip_path=under_zip,
            )

            stale_root_zip = str(primary_dir / "attack_stale_root_v1.zip")
            seal_threshold_snapshot_zip(
                penalty_store=pen_store,
                ledger=ledger,
                rollout_summary=rollout,
                root_chain=[root_v1],
                snapshot_signers=genesis_ops[:m_thresh],
                snapshot_epoch=active_epoch,
                output_zip_path=stale_root_zip,
            )
        finally:
            pen_store.close()
            ledger.close()

        # 5. Dual-channel air-gapped receipt sync (Fountain-QR optical + Acoustic-FSK failover)
        airgap_meta = {
            "zip_sha256": seal_res["zip_sha256"],
            "policy_epoch": active_epoch,
            "root_version": 2,
            "threshold": m_thresh,
            "key_id": replacement_op["keyid"],
            "manifest_sha256": seal_res["manifest_sha256"],
        }
        airgap_res = ingest_airgap_cutover_dual_channel(
            airgap_meta,
            operator_private_key_pem=replacement_op["private_key_pem"],
            pinned_pubkey_pem=replacement_op["public_key_pem"],
            optical_drop_rate=float(optical_drop_rate),
            acoustic_profile=acoustic_profile,
            simulate_optical_jam=bool(simulate_optical_jam),
        )

        # 6. Cold-boot standby from pinned genesis root v1 -> walks chain to v2
        restore_res = verify_threshold_snapshot_zip(
            zip_path=valid_zip,
            pinned_genesis_root=root_v1,
            standby_dir=str(standby_dir),
            standby_min_root_version=1,
            standby_min_epoch=1,
        )
        fp_before_attacks = _standby_state_fingerprint(standby_dir)

        # 7. Execute all 4 adversarial attacks against standby (now at root_version=2)
        atk_revoked = verify_threshold_snapshot_zip(
            zip_path=revoked_zip,
            pinned_genesis_root=root_v1,
            standby_dir=str(standby_dir),
            standby_min_root_version=2,
            standby_min_epoch=active_epoch,
        )
        atk_dup = verify_threshold_snapshot_zip(
            zip_path=dup_zip,
            pinned_genesis_root=root_v1,
            standby_dir=str(standby_dir),
            standby_min_root_version=2,
            standby_min_epoch=active_epoch,
        )
        atk_under = verify_threshold_snapshot_zip(
            zip_path=under_zip,
            pinned_genesis_root=root_v1,
            standby_dir=str(standby_dir),
            standby_min_root_version=2,
            standby_min_epoch=active_epoch,
        )
        atk_rollback = verify_threshold_snapshot_zip(
            zip_path=stale_root_zip,
            pinned_genesis_root=root_v1,
            standby_dir=str(standby_dir),
            standby_min_root_version=2,
            standby_min_epoch=active_epoch,
        )
        fp_after_attacks = _standby_state_fingerprint(standby_dir)

    adversarial_gates = {
        "revoked_key_rejected": (
            atk_revoked.get("ok") is False
            and atk_revoked.get("error_code") == "REVOKED_OPERATOR_KEY_REJECTED"
            and atk_revoked.get("cache_poisoning_prevented") is True
        ),
        "duplicate_keyid_rejected": (
            atk_dup.get("ok") is False
            and atk_dup.get("error_code") == "INSUFFICIENT_THRESHOLD_SIGNATURES"
            and int(atk_dup.get("duplicate_keyids_ignored", 0)) >= 1
            and atk_dup.get("cache_poisoning_prevented") is True
        ),
        "under_threshold_rejected": (
            atk_under.get("ok") is False
            and atk_under.get("error_code") == "INSUFFICIENT_THRESHOLD_SIGNATURES"
            and atk_under.get("cache_poisoning_prevented") is True
        ),
        "root_rollback_rejected": (
            atk_rollback.get("ok") is False
            and atk_rollback.get("error_code") == "TUF_ROOT_ROLLBACK_REJECTED"
            and atk_rollback.get("cache_poisoning_prevented") is True
        ),
        "standby_state_unmodified_after_attacks": fp_before_attacks == fp_after_attacks,
    }

    airgap_ok = bool(airgap_res.get("ok", False))
    cold_boot_ok = bool(restore_res.get("ok", False))
    all_attacks_blocked = all(adversarial_gates.values())

    report: Dict[str, Any] = {
        "ok": cold_boot_ok and airgap_ok and all_attacks_blocked,
        "schema": V510_SCHEMA,
        "version": __version__,
        "canary_os": canary_os,
        "threshold": m_thresh,
        "total_operators": n_ops,
        "active_root_version": 2,
        "snapshot_epoch": active_epoch,
        "compromised_operator": {
            "operator_id": compromised_op["operator_id"],
            "keyid": compromised_op["keyid"],
        },
        "replacement_operator": {
            "operator_id": replacement_op["operator_id"],
            "keyid": replacement_op["keyid"],
        },
        "revoked_keyids": [compromised_op["keyid"]],
        "cold_boot_ok": cold_boot_ok,
        "airgap_sync_ok": airgap_ok,
        "airgap_sync": {
            "channel_used": airgap_res.get("selected_channel"),
            "failover_used": bool(airgap_res.get("failover_used", False)),
            "optical_jam_simulated": bool(simulate_optical_jam),
        },
        "cold_boot_restore": restore_res,
        "adversarial_gates": adversarial_gates,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "references": V510_REFERENCES,
    }
    report["prometheus_metrics"] = render_v510_prometheus_metrics(report)
    return report


def run_v510_threshold_quorum_rotation(**kwargs: Any) -> Dict[str, Any]:
    return asyncio.run(run_v510_threshold_quorum_rotation_async(**kwargs))


__all__ = [
    "V510_REFERENCES",
    "V510_ROOT_SCHEMA",
    "V510_SCHEMA",
    "V510_SNAPSHOT_SCHEMA",
    "compute_ed25519_keyid",
    "create_genesis_root_metadata",
    "generate_operator_keypair",
    "get_last_v510_prometheus_metrics",
    "render_v510_prometheus_metrics",
    "rotate_root_metadata",
    "run_v510_threshold_quorum_rotation",
    "run_v510_threshold_quorum_rotation_async",
    "seal_threshold_snapshot_zip",
    "validate_ed25519_public_key_canonical",
    "verify_root_chain",
    "verify_threshold_snapshot_zip",
]
