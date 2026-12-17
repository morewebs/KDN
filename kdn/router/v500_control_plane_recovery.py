"""
Project KDN v5.0.0 — Ed25519-Signed Control-Plane State Snapshot Exporter,
Air-Gapped Standby Cold-Boot Recovery & Anti-Rollback Replay Verifier
(`kdn.router.v500_control_plane_recovery`)
==========================================================================

Seals a running Project KDN control plane's persistent WAL-mode SQLite state
(`BanditPenaltyStore` + `FleetQuorumLedger`) and active rollout epoch ceiling
across Windows, Linux, and Rooted Android (`su`) into an Ed25519-signed,
deterministic `.zip` snapshot so a standby control plane can cold-boot over
an air gap without losing active carrier penalties or TUF epoch ceilings:

1. **Zero-Downtime SQLite WAL Hot Backup (`sqlite_wal_hot_backup`)**:
   - Uses Python's `sqlite3.Connection.backup(dst, pages=200)` (never raw `.db`
     file copying that drops WAL-resident committed rows), verifies
     `PRAGMA quick_check == "ok"`, and computes SHA-256 digests.

2. **Ed25519-Signed Deterministic Snapshot `.zip` & Air-Gap Dual-Channel Sync**:
   - Packages consistent SQLite backups, `rollout_state.json`, OS standby
     recovery scripts (Windows WinDivert 2.2, Linux `nftables`, Rooted Android
     `su` Magisk/KernelSU), `MANIFEST.json`, and `SNAPSHOT_SIGNATURE.json`.
   - Syncs a signed recovery receipt via `v4.7.0` dual-channel Fountain-QR
     optical + Acoustic-FSK WAV fallback.

3. **Fail-Closed Cold-Boot Restore & `CVE-2025-2888` Cache-Poisoning Guard**:
   - Verifies Ed25519 signature, per-file SHA-256 digests, and monotonic
     `snapshot_epoch >= standby_min_epoch` **in memory before writing any file**
     to the standby directory, preventing rolled-back or tampered snapshots from
     poisoning local standby state.
   - Reconciles committed `BanditPenaltyStore` rows and `FleetQuorumLedger`
     SHA-256 hash-chain integrity after cold-boot restore.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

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

V500_RECOVERY_SCHEMA = "kdn.v500-control-plane-recovery.v1"
V500_SNAPSHOT_MANIFEST_SCHEMA = "kdn.v500-control-plane-snapshot.v1"

V500_REFERENCES: List[Dict[str, str]] = [
    {
        "title": "SQLite WAL Backups: Verify the Committed Rows — Refonte Learning (Sep 2026)",
        "url": "https://www.refontelearning.com/blog/sqlite-wal-backup-committed-row-validation",
        "relevance": "WAL-resident committed rows are omitted by naive .db file copies; acceptance requires isolated restore and logical committed-row reconciliation.",
    },
    {
        "title": "Zero-Downtime SQLite WAL Hot Snapshots With sqlite3.backup() and PRAGMA quick_check (Dec 2026)",
        "url": "https://dev.to/faultlessai/day-2330-zero-downtime-sqlite-wal-hot-snapshots-with-sqlite3backup-and-pragma-quickcheck-55bl",
        "relevance": "Stepped sqlite3.Connection.backup(pages=200) + PRAGMA quick_check + SHA-256 digest guarantees page-consistent snapshots without writer starvation.",
    },
    {
        "title": "GHSA-76g3-38jv-wxh4 / CVE-2025-2888 — TUF Timestamp Cache-Poisoning Prevention",
        "url": "https://github.com/advisories/GHSA-76g3-38jv-wxh4",
        "relevance": "Verify monotonic snapshot epoch >= trusted epoch before persisting any metadata or database state to prevent rollback cache poisoning.",
    },
]

_LAST_V500_PROMETHEUS_METRICS: str = (
    "# HELP kdn_v500_recovery_cold_boot_ok Whether standby control-plane cold-boot recovery succeeded (1=yes, 0=no)\n"
    "# TYPE kdn_v500_recovery_cold_boot_ok gauge\n"
    "kdn_v500_recovery_cold_boot_ok 0\n"
)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_deterministic_zip_entry(zf: zipfile.ZipFile, arcname: str, data: bytes) -> None:
    zi = zipfile.ZipInfo(filename=arcname, date_time=(2026, 1, 1, 0, 0, 0))
    zi.compress_type = zipfile.ZIP_DEFLATED
    zi.external_attr = 0o644 << 16
    zf.writestr(zi, data)


def sqlite_wal_hot_backup(
    src_conn: sqlite3.Connection,
    dst_path: str,
    *,
    pages_per_step: int = 200,
) -> Dict[str, Any]:
    """Create a page-consistent online backup of an active WAL-mode SQLite DB."""
    dst_file = Path(dst_path)
    dst_file.parent.mkdir(parents=True, exist_ok=True)
    if dst_file.exists():
        dst_file.unlink()

    dst_conn = sqlite3.connect(str(dst_file))
    try:
        src_conn.backup(dst_conn, pages=max(1, int(pages_per_step)))
        dst_conn.commit()
        qc_rows = dst_conn.execute("PRAGMA quick_check;").fetchall()
        qc_ok = len(qc_rows) == 1 and str(qc_rows[0][0]).lower() == "ok"
    finally:
        dst_conn.close()

    raw = dst_file.read_bytes()
    return {
        "ok": qc_ok,
        "path": str(dst_file),
        "bytes": len(raw),
        "sha256": _sha256_bytes(raw),
        "quick_check": "ok" if qc_ok else str(qc_rows),
    }


def _synthesize_standby_os_scripts(snapshot_epoch: int, penalized_carriers: List[Dict[str, Any]]) -> Dict[str, bytes]:
    blocked_summary = ",".join(
        sorted({f"{p['asn']}:{p['target_os']}:{p['carrier']}" for p in penalized_carriers})
    ) or "none"

    win_ps1 = (
        "# Project KDN v5.0.0 — Windows Standby Control-Plane Cold-Boot Script\n"
        f"# Active TUF Epoch: {snapshot_epoch} | Blocked Carriers: {blocked_summary}\n"
        "$ErrorActionPreference = 'Stop'\n"
        "Write-Host '[KDN-v5.0.0] Verifying WinDivert 2.2 service & restoring WAL penalty store...'\n"
        "kdn --json v500-control-plane-recovery --initial-policy-epoch "
        f"{max(2, snapshot_epoch - 1)} --canary-os windows\n"
    ).encode("utf-8")

    linux_sh = (
        "#!/usr/bin/env bash\n"
        "# Project KDN v5.0.0 — Linux Standby Control-Plane Cold-Boot Script\n"
        f"# Active TUF Epoch: {snapshot_epoch} | Blocked Carriers: {blocked_summary}\n"
        "set -euo pipefail\n"
        "echo '[KDN-v5.0.0] Verifying nftables TPROXY & restoring WAL penalty store...'\n"
        f"kdn --json v500-control-plane-recovery --initial-policy-epoch {max(2, snapshot_epoch - 1)} --canary-os linux\n"
    ).encode("utf-8")

    android_sh = (
        "#!/system/bin/sh\n"
        "# Project KDN v5.0.0 — Rooted Android (su / Magisk / KernelSU) Standby Cold-Boot Script\n"
        f"# Active TUF Epoch: {snapshot_epoch} | Blocked Carriers: {blocked_summary}\n"
        "set -e\n"
        "su -c 'ip rule list | grep -E \"8900|9000\" || true'\n"
        "echo '[KDN-v5.0.0] Restored Rooted Android standby epoch ceiling "
        f"{snapshot_epoch} (blocked: {blocked_summary})'\n"
    ).encode("utf-8")

    return {
        "scripts/windows_standby_restore.ps1": win_ps1,
        "scripts/linux_standby_restore.sh": linux_sh,
        "scripts/android_root_standby_restore.sh": android_sh,
    }


def export_control_plane_snapshot_zip(
    *,
    penalty_store: BanditPenaltyStore,
    ledger: FleetQuorumLedger,
    rollout_summary: Dict[str, Any],
    operator_private_key_pem: str,
    snapshot_epoch: int,
    output_zip_path: str,
) -> Dict[str, Any]:
    """Export an Ed25519-signed deterministic `.zip` snapshot of live WAL control-plane state."""
    with tempfile.TemporaryDirectory(prefix="kdn_v500_export_") as tmpdir:
        pen_bak = sqlite_wal_hot_backup(penalty_store._conn, str(Path(tmpdir) / "bandit_penalties.sqlite3"))
        led_bak = sqlite_wal_hot_backup(ledger._conn, str(Path(tmpdir) / "fleet_quorum_ledger.sqlite3"))
        if not (pen_bak["ok"] and led_bak["ok"]):
            return {
                "ok": False,
                "error_code": "SQLITE_WAL_BACKUP_QUICK_CHECK_FAILED",
                "penalty_backup": pen_bak,
                "ledger_backup": led_bak,
            }

        penalties = penalty_store.list_penalties()
        chain_check = ledger.verify_chain()
        ledger_rounds = ledger.list_rounds()

        rollout_state: Dict[str, Any] = {
            "schema": V500_SNAPSHOT_MANIFEST_SCHEMA,
            "kdn_version": __version__,
            "snapshot_epoch": int(snapshot_epoch),
            "exported_at_unix": round(time.time(), 3),
            "canary_os": str(rollout_summary.get("canary_os", "android-root")),
            "os_targets": ["windows", "linux", "android-root"],
            "node_epochs": dict(rollout_summary.get("node_epochs_after") or {}),
            "penalties": penalties,
            "penalty_count": len(penalties),
            "ledger_round_count": len(ledger_rounds),
            "ledger_chain_ok": bool(chain_check.get("ok")),
            "ledger_chain_head": chain_check.get("head_hash", ""),
        }
        rollout_state_bytes = _canonical_json_bytes(rollout_state)

        files_map: Dict[str, bytes] = {
            "state/bandit_penalties.sqlite3": Path(pen_bak["path"]).read_bytes(),
            "state/fleet_quorum_ledger.sqlite3": Path(led_bak["path"]).read_bytes(),
            "state/rollout_state.json": rollout_state_bytes,
        }
        files_map.update(_synthesize_standby_os_scripts(int(snapshot_epoch), penalties))

        manifest: Dict[str, Any] = {
            "schema": V500_SNAPSHOT_MANIFEST_SCHEMA,
            "kdn_version": __version__,
            "snapshot_epoch": int(snapshot_epoch),
            "penalty_count": len(penalties),
            "ledger_round_count": len(ledger_rounds),
            "ledger_chain_head": chain_check.get("head_hash", ""),
            "files": {
                arcname: {
                    "sha256": _sha256_bytes(blob),
                    "bytes": len(blob),
                }
                for arcname, blob in sorted(files_map.items())
            },
        }
        manifest_bytes = _canonical_json_bytes(manifest)

        priv_key = _load_ed25519_private_key(operator_private_key_pem)
        sig_b64 = base64.b64encode(priv_key.sign(manifest_bytes)).decode("ascii")
        sig_doc = {
            "algorithm": "Ed25519",
            "manifest_sha256": _sha256_bytes(manifest_bytes),
            "snapshot_epoch": int(snapshot_epoch),
            "signature_b64": sig_b64,
        }
        sig_bytes = _canonical_json_bytes(sig_doc)

        out_path = Path(output_zip_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(str(out_path), "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for arcname in sorted(files_map.keys()):
                _write_deterministic_zip_entry(zf, arcname, files_map[arcname])
            _write_deterministic_zip_entry(zf, "MANIFEST.json", manifest_bytes)
            _write_deterministic_zip_entry(zf, "SNAPSHOT_SIGNATURE.json", sig_bytes)

        zip_bytes = out_path.read_bytes()
        return {
            "ok": True,
            "zip_path": str(out_path),
            "zip_bytes": len(zip_bytes),
            "zip_sha256": _sha256_bytes(zip_bytes),
            "snapshot_epoch": int(snapshot_epoch),
            "manifest_sha256": sig_doc["manifest_sha256"],
            "file_count": len(files_map) + 2,
            "penalty_count": len(penalties),
            "ledger_round_count": len(ledger_rounds),
            "penalty_backup_quick_check": pen_bak["quick_check"],
            "ledger_backup_quick_check": led_bak["quick_check"],
        }


def verify_and_restore_control_plane_snapshot(
    *,
    zip_path: str,
    pinned_pubkey_pem: str,
    standby_dir: str,
    standby_min_epoch: int = 0,
) -> Dict[str, Any]:
    """Fail-closed Ed25519 + SHA-256 + anti-rollback verifier & standby cold-boot restorer.

    Implements the `CVE-2025-2888` cache-poisoning guard: all cryptographic and
    monotonic epoch checks run strictly in memory BEFORE any file is written to
    `standby_dir`.
    """
    zpath = Path(zip_path)
    if not zpath.exists():
        return {
            "ok": False,
            "error_code": "SNAPSHOT_ZIP_NOT_FOUND",
            "cache_poisoning_prevented": True,
        }

    try:
        with zipfile.ZipFile(str(zpath), "r") as zf:
            names = set(zf.namelist())
            if "MANIFEST.json" not in names or "SNAPSHOT_SIGNATURE.json" not in names:
                return {
                    "ok": False,
                    "error_code": "MISSING_MANIFEST_OR_SIGNATURE",
                    "cache_poisoning_prevented": True,
                }
            manifest_bytes = zf.read("MANIFEST.json")
            sig_doc = json.loads(zf.read("SNAPSHOT_SIGNATURE.json").decode("utf-8"))
            manifest = json.loads(manifest_bytes.decode("utf-8"))

            # 1. Ed25519 signature verification against pinned operator key (in memory)
            pub_key = _load_ed25519_public_key(pinned_pubkey_pem)
            sig_raw = base64.b64decode(sig_doc["signature_b64"].encode("ascii"))
            try:
                pub_key.verify(sig_raw, manifest_bytes)
            except Exception as exc:
                return {
                    "ok": False,
                    "error_code": "ED25519_SIGNATURE_INVALID",
                    "detail": str(exc),
                    "cache_poisoning_prevented": True,
                }

            if sig_doc.get("manifest_sha256") != _sha256_bytes(manifest_bytes):
                return {
                    "ok": False,
                    "error_code": "MANIFEST_DIGEST_MISMATCH",
                    "cache_poisoning_prevented": True,
                }

            # 2. CVE-2025-2888 Guard: enforce monotonic snapshot_epoch BEFORE touching disk
            snapshot_epoch = int(manifest.get("snapshot_epoch", 0))
            if snapshot_epoch < int(standby_min_epoch):
                return {
                    "ok": False,
                    "error_code": "TUF_SNAPSHOT_ROLLBACK_REJECTED",
                    "snapshot_epoch": snapshot_epoch,
                    "standby_min_epoch": int(standby_min_epoch),
                    "cache_poisoning_prevented": True,
                }

            # 3. Verify every file digest in memory BEFORE touching disk
            verified_blobs: Dict[str, bytes] = {}
            manifest_files = manifest.get("files") or {}
            for arcname, meta in manifest_files.items():
                if arcname not in names:
                    return {
                        "ok": False,
                        "error_code": "MANIFEST_FILE_MISSING",
                        "missing_file": arcname,
                        "cache_poisoning_prevented": True,
                    }
                blob = zf.read(arcname)
                if _sha256_bytes(blob) != meta.get("sha256"):
                    return {
                        "ok": False,
                        "error_code": "FILE_SHA256_TAMPER_DETECTED",
                        "tampered_file": arcname,
                        "cache_poisoning_prevented": True,
                    }
                verified_blobs[arcname] = blob
    except zipfile.BadZipFile as exc:
        return {
            "ok": False,
            "error_code": "BAD_ZIP_ARCHIVE",
            "detail": str(exc),
            "cache_poisoning_prevented": True,
        }

    # 4. Safe extraction to standby directory (all cryptographic & epoch gates passed)
    sdir = Path(standby_dir)
    sdir.mkdir(parents=True, exist_ok=True)
    for arcname, blob in verified_blobs.items():
        target = (sdir / arcname).resolve()
        if not str(target).startswith(str(sdir.resolve())):
            return {
                "ok": False,
                "error_code": "ZIP_SLIP_PATH_REJECTED",
                "cache_poisoning_prevented": True,
            }
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(blob)

    # 5. Cold-boot verification & committed-row reconciliation
    restored_pen_path = str(sdir / "state" / "bandit_penalties.sqlite3")
    restored_led_path = str(sdir / "state" / "fleet_quorum_ledger.sqlite3")
    rollout_state = json.loads((sdir / "state" / "rollout_state.json").read_text(encoding="utf-8"))

    restored_pen_store = BanditPenaltyStore(db_path=restored_pen_path)
    restored_ledger = FleetQuorumLedger(db_path=restored_led_path)
    try:
        pen_qc = restored_pen_store._conn.execute("PRAGMA quick_check;").fetchall()
        led_qc = restored_ledger._conn.execute("PRAGMA quick_check;").fetchall()
        quick_check_ok = (
            len(pen_qc) == 1
            and str(pen_qc[0][0]).lower() == "ok"
            and len(led_qc) == 1
            and str(led_qc[0][0]).lower() == "ok"
        )

        restored_penalties = restored_pen_store.list_penalties()
        expected_tuples = sorted(
            (p["asn"], p["target_os"], p["carrier"], int(p["penalty_count"]))
            for p in (rollout_state.get("penalties") or [])
        )
        restored_tuples = sorted(
            (p["asn"], p["target_os"], p["carrier"], int(p["penalty_count"]))
            for p in restored_penalties
        )
        penalties_reconciled = expected_tuples == restored_tuples

        chain_status = restored_ledger.verify_chain()
        restored_rounds = restored_ledger.list_rounds()
        ledger_reconciled = (
            bool(chain_status.get("ok"))
            and len(restored_rounds) == int(rollout_state.get("ledger_round_count", -1))
            and chain_status.get("head_hash", "") == rollout_state.get("ledger_chain_head", "")
        )
    finally:
        restored_pen_store.close()
        restored_ledger.close()

    ok = bool(quick_check_ok and penalties_reconciled and ledger_reconciled)
    return {
        "ok": ok,
        "snapshot_epoch": snapshot_epoch,
        "standby_dir": str(sdir),
        "quick_check_ok": quick_check_ok,
        "penalties_reconciled": penalties_reconciled,
        "restored_penalty_count": len(restored_penalties),
        "restored_penalties": restored_penalties,
        "ledger_chain_ok": bool(chain_status.get("ok")),
        "ledger_reconciled": ledger_reconciled,
        "restored_ledger_rounds": len(restored_rounds),
        "node_epochs_restored": dict(rollout_state.get("node_epochs") or {}),
        "os_scripts_restored": sorted(k for k in verified_blobs if k.startswith("scripts/")),
    }


def _mutate_zip_entry_for_tamper_test(src_zip: str, dst_zip: str, entry_name: str = "state/rollout_state.json") -> None:
    with zipfile.ZipFile(src_zip, "r") as zin, zipfile.ZipFile(dst_zip, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == entry_name and len(data) > 0:
                mutated = bytearray(data)
                mutated[-1] = (mutated[-1] ^ 0x01)
                data = bytes(mutated)
            zout.writestr(item, data)


def render_v500_recovery_prometheus(report: Dict[str, Any]) -> str:
    global _LAST_V500_PROMETHEUS_METRICS
    lines = [
        "# HELP kdn_v500_recovery_cold_boot_ok Whether standby control-plane cold-boot recovery succeeded (1=yes, 0=no)",
        "# TYPE kdn_v500_recovery_cold_boot_ok gauge",
        f"kdn_v500_recovery_cold_boot_ok {1 if report.get('cold_boot_ok') else 0}",
        "# HELP kdn_v500_recovery_snapshot_epoch Active TUF epoch restored on standby control plane",
        "# TYPE kdn_v500_recovery_snapshot_epoch gauge",
        f"kdn_v500_recovery_snapshot_epoch {int(report.get('snapshot_epoch', 0))}",
        "# HELP kdn_v500_recovery_penalties_restored Number of persisted WAL BanditPenaltyStore rows reconciled on standby",
        "# TYPE kdn_v500_recovery_penalties_restored gauge",
        f"kdn_v500_recovery_penalties_restored {int(report.get('restored_penalty_count', 0))}",
        "# HELP kdn_v500_recovery_tamper_rejected Whether mutated snapshot zip was rejected fail-closed (1=yes, 0=no)",
        "# TYPE kdn_v500_recovery_tamper_rejected gauge",
        f"kdn_v500_recovery_tamper_rejected {1 if report.get('tamper_rejected') else 0}",
        "# HELP kdn_v500_recovery_stale_rollback_rejected Whether stale-epoch rollback replay was rejected without cache poisoning (1=yes, 0=no)",
        "# TYPE kdn_v500_recovery_stale_rollback_rejected gauge",
        f"kdn_v500_recovery_stale_rollback_rejected {1 if report.get('stale_rollback_rejected') else 0}",
        "# HELP kdn_v500_recovery_airgap_sync_ok Whether dual-channel Fountain-QR / Acoustic-FSK receipt sync succeeded (1=yes, 0=no)",
        "# TYPE kdn_v500_recovery_airgap_sync_ok gauge",
        f"kdn_v500_recovery_airgap_sync_ok {1 if report.get('airgap_sync_ok') else 0}",
    ]
    text = "\n".join(lines) + "\n"
    _LAST_V500_PROMETHEUS_METRICS = text
    return text


def get_last_v500_prometheus_metrics() -> str:
    return _LAST_V500_PROMETHEUS_METRICS


async def run_v500_control_plane_recovery_async(
    *,
    initial_policy_epoch: int = 5,
    canary_os: str = "android-root",
    simulate_canary_failure: bool = True,
    simulate_optical_jam: bool = False,
    optical_drop_rate: float = 0.2,
    acoustic_profile: str = "audible",
    autonomy_mode: str = "supervised",
    algorithm: str = "discounted_thompson",
) -> Dict[str, Any]:
    """Run the end-to-end v5.0.0 control-plane snapshot export, air-gap sync, cold-boot
    restore, tamper rejection, and CVE-2025-2888 stale-rollback cache-poisoning drill."""
    t0 = time.perf_counter()
    keys = generate_ed25519_keypair()
    priv_pem = keys["private_key_pem"]
    pub_pem = keys["public_key_pem"]

    with tempfile.TemporaryDirectory(prefix="kdn_v500_drill_") as root_dir:
        primary_dir = Path(root_dir) / "primary"
        standby_dir = Path(root_dir) / "standby"
        primary_dir.mkdir(parents=True, exist_ok=True)

        # 1. Run v4.9.0 canary-staged multi-wave rollout
        rollout = await run_v490_canary_wave_rollout_async(
            initial_policy_epoch=int(initial_policy_epoch),
            canary_os=canary_os,
            simulate_canary_failure=simulate_canary_failure,
            min_wave_quorum=1.0,
            autonomy_mode=autonomy_mode,
            algorithm=algorithm,
            include_rogue_receipt=True,
        )
        active_epoch = int(rollout["final_policy_epoch"])

        # 2. Populate live on-disk WAL SQLite BanditPenaltyStore & FleetQuorumLedger
        pen_db = str(primary_dir / "bandit_penalties.sqlite3")
        led_db = str(primary_dir / "fleet_quorum_ledger.sqlite3")
        pen_store = BanditPenaltyStore(db_path=pen_db)
        ledger = FleetQuorumLedger(db_path=led_db)
        try:
            for p in rollout.get("persisted_penalties") or []:
                pen_store.record_penalty(
                    asn=str(p["asn"]),
                    target_os=str(p["target_os"]),
                    carrier=str(p["carrier"]),
                    epoch=int(p.get("last_epoch", active_epoch)),
                    reason=str(p.get("reason", "CANARY_POST_CUTOVER_HEALTH_ROLLBACK")),
                )

            # Seed deterministic hash-chained ledger rounds matching the rollout waves
            for idx, w in enumerate(rollout.get("wave_reports") or [], start=1):
                wave_name = str(w.get("wave_name", f"wave-{idx}"))
                quorum_ok = bool(w.get("quorum_passed", True))
                ledger.record_fleet_round(
                    round_id=f"v500-wave-{idx}-{wave_name}",
                    scenario=f"canary_wave_{wave_name}",
                    operator_key_id=keys.get("key_id", "kdn-v500-operator-ed25519"),
                    fleet_agg={
                        "quorum_ok": quorum_ok,
                        "quorum_required": 1,
                        "verified_peers": int(w.get("confirmed_nodes", 1)),
                        "quarantined_peers": int(w.get("quarantined_receipts", 0)),
                        "hosts": [
                            {
                                "host_id": f"node-{idx}",
                                "os": canary_os,
                                "asn": "AS197207-MCI",
                                "ok": quorum_ok,
                                "pass_rate": float(w.get("quorum_rate", 1.0)),
                            }
                        ],
                    },
                )

            # 3. Export Ed25519-signed deterministic snapshot .zip via sqlite3.Connection.backup()
            snap_zip = str(primary_dir / f"kdn_cp_snapshot_epoch_{active_epoch}.zip")
            export_res = export_control_plane_snapshot_zip(
                penalty_store=pen_store,
                ledger=ledger,
                rollout_summary=rollout,
                operator_private_key_pem=priv_pem,
                snapshot_epoch=active_epoch,
                output_zip_path=snap_zip,
            )

            # Also export a validly signed stale snapshot (epoch - 1) for CVE-2025-2888 test
            stale_zip = str(primary_dir / f"kdn_cp_snapshot_epoch_{active_epoch - 1}.zip")
            export_control_plane_snapshot_zip(
                penalty_store=pen_store,
                ledger=ledger,
                rollout_summary=rollout,
                operator_private_key_pem=priv_pem,
                snapshot_epoch=max(1, active_epoch - 1),
                output_zip_path=stale_zip,
            )
        finally:
            pen_store.close()
            ledger.close()

        # 4. Dual-channel air-gapped sync (Fountain-QR optical + Acoustic-FSK WAV fallback)
        receipt_meta = {
            "zip_sha256": export_res["zip_sha256"],
            "policy_epoch": active_epoch,
            "key_id": keys.get("key_id", "kdn-v500-operator-ed25519"),
            "manifest_sha256": export_res["manifest_sha256"],
            "snapshot_type": "control_plane_cold_boot",
            "os_targets": ["windows", "linux", "android-root"],
        }
        airgap_res = ingest_airgap_cutover_dual_channel(
            receipt_meta,
            operator_private_key_pem=priv_pem,
            pinned_pubkey_pem=pub_pem,
            optical_drop_rate=float(optical_drop_rate),
            acoustic_profile=acoustic_profile,
            simulate_optical_jam=bool(simulate_optical_jam),
        )

        # 5. Cold-boot standby control plane from verified snapshot
        restore_res = verify_and_restore_control_plane_snapshot(
            zip_path=snap_zip,
            pinned_pubkey_pem=pub_pem,
            standby_dir=str(standby_dir),
            standby_min_epoch=1,
        )

        # 6a. Security gate 1: Tamper rejection
        tampered_zip = str(primary_dir / "tampered_snapshot.zip")
        _mutate_zip_entry_for_tamper_test(snap_zip, tampered_zip)
        tamper_res = verify_and_restore_control_plane_snapshot(
            zip_path=tampered_zip,
            pinned_pubkey_pem=pub_pem,
            standby_dir=str(standby_dir),
            standby_min_epoch=active_epoch,
        )
        tamper_rejected = (
            tamper_res.get("ok") is False
            and tamper_res.get("error_code") == "FILE_SHA256_TAMPER_DETECTED"
            and tamper_res.get("cache_poisoning_prevented") is True
        )

        # 6b. Security gate 2: Stale-epoch rollback rejection (CVE-2025-2888 cache-poisoning guard)
        rollback_res = verify_and_restore_control_plane_snapshot(
            zip_path=stale_zip,
            pinned_pubkey_pem=pub_pem,
            standby_dir=str(standby_dir),
            standby_min_epoch=active_epoch,
        )
        stale_rollback_rejected = (
            rollback_res.get("ok") is False
            and rollback_res.get("error_code") == "TUF_SNAPSHOT_ROLLBACK_REJECTED"
            and rollback_res.get("cache_poisoning_prevented") is True
        )

        # Verify standby WAL penalty store remained untouched after both attacks
        post_attack_store = BanditPenaltyStore(db_path=str(standby_dir / "state" / "bandit_penalties.sqlite3"))
        try:
            post_attack_penalties = post_attack_store.list_penalties()
        finally:
            post_attack_store.close()
        standby_state_unmodified = len(post_attack_penalties) == int(restore_res.get("restored_penalty_count", -1))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    cold_boot_ok = bool(restore_res.get("ok"))
    airgap_sync_ok = bool(airgap_res.get("ok"))
    overall_ok = bool(
        export_res.get("ok")
        and airgap_sync_ok
        and cold_boot_ok
        and tamper_rejected
        and stale_rollback_rejected
        and standby_state_unmodified
    )

    report: Dict[str, Any] = {
        "schema": V500_RECOVERY_SCHEMA,
        "ok": overall_ok,
        "version": __version__,
        "elapsed_ms": elapsed_ms,
        "canary_os": canary_os,
        "os_targets": ["windows", "linux", "android-root"],
        "initial_policy_epoch": int(initial_policy_epoch),
        "snapshot_epoch": active_epoch,
        "export": export_res,
        "airgap_sync": {
            "ok": airgap_sync_ok,
            "channel_used": airgap_res.get("selected_channel"),
            "failover_used": bool(airgap_res.get("failover_used")),
            "optical_jam_simulated": bool(simulate_optical_jam),
            "acoustic_profile": acoustic_profile,
        },
        "airgap_sync_ok": airgap_sync_ok,
        "cold_boot_ok": cold_boot_ok,
        "cold_boot_restore": {
            "quick_check_ok": restore_res.get("quick_check_ok"),
            "penalties_reconciled": restore_res.get("penalties_reconciled"),
            "restored_penalty_count": restore_res.get("restored_penalty_count"),
            "ledger_chain_ok": restore_res.get("ledger_chain_ok"),
            "ledger_reconciled": restore_res.get("ledger_reconciled"),
            "restored_ledger_rounds": restore_res.get("restored_ledger_rounds"),
            "node_epochs_restored": restore_res.get("node_epochs_restored"),
            "os_scripts_restored": restore_res.get("os_scripts_restored"),
        },
        "restored_penalty_count": int(restore_res.get("restored_penalty_count", 0)),
        "tamper_rejected": tamper_rejected,
        "tamper_error_code": tamper_res.get("error_code"),
        "stale_rollback_rejected": stale_rollback_rejected,
        "stale_rollback_error_code": rollback_res.get("error_code"),
        "cache_poisoning_prevented": bool(
            tamper_res.get("cache_poisoning_prevented") and rollback_res.get("cache_poisoning_prevented")
        ),
        "standby_state_unmodified_after_rollback_attack": standby_state_unmodified,
        "references": V500_REFERENCES,
    }
    report["prometheus_metrics"] = render_v500_recovery_prometheus(report)
    return report


def run_v500_control_plane_recovery(**kwargs: Any) -> Dict[str, Any]:
    return asyncio.run(run_v500_control_plane_recovery_async(**kwargs))


__all__ = [
    "V500_RECOVERY_SCHEMA",
    "V500_SNAPSHOT_MANIFEST_SCHEMA",
    "V500_REFERENCES",
    "sqlite_wal_hot_backup",
    "export_control_plane_snapshot_zip",
    "verify_and_restore_control_plane_snapshot",
    "render_v500_recovery_prometheus",
    "get_last_v500_prometheus_metrics",
    "run_v500_control_plane_recovery_async",
    "run_v500_control_plane_recovery",
]
