"""
Project KDN v5.5.0 — Hardware-Attested Pre-Blackout Operator Kit Air-Gap
Field Importer & Multi-Device Enrollment Synchronizer
(`kdn.router.v550_operator_kit_importer`)
========================================================================

Completes the field-deployment loop for Project KDN v5.4.0's Ed25519-signed
Pre-Blackout Operator Kit `.zip` across **Windows (TPM 2.0 / CNG)**,
**Linux (YubiKey PIV slot `9c`/`f9`)**, and **Rooted Android (`su`
StrongBox / KeyMint HAL)**:

1. **Air-Gap Kit Receipt Transport (`sync_operator_kit_airgap`)**:
   - Builds a deterministic, epoch-numbered Ed25519-signed Operator Kit `.zip`
     carrying 3-OS enrollment scripts, pinned multi-root attestation CAs
     (including Android's April 2026 RKP ECDSA root alongside legacy
     factory-provisioned offline fallback root), and a live host probe report.
   - Transports the compact `kdn.v550.kit-transfer-receipt.v1` capsule over
     **Fountain-QR optical droplets** with automatic **Acoustic-FSK WAV**
     failover (`audible` or `ultrasound`) on optical jam.

2. **Persistent Hash-Chained WAL-Mode SQLite Roster (`EnrollmentRosterStore`)**:
   - Tracks monotonic `kit_epoch` per standby host (`windows`, `linux`,
     `android-root`) and binds hardware-attested operator identities
     (`operator_id`, `host_os`, `backend`, `hardware_serial`,
     `leaf_cert_sha256`, `keyid`) in a sequential SHA-256 hash chain with
     offline `verify_chain()` tamper detection.

3. **5 Fail-Closed Field-Import & Roster-Binding Security Gates**:
   - `KIT_EPOCH_ROLLBACK_BLOCKED` (replaying `kit_epoch <= last_imported_epoch`)
   - `ACTIVE_ROLLOUT_WAVE_LOCK_BLOCKED` (modifying enrollment roster during an
     active rollout wave)
   - `DUPLICATE_HARDWARE_SERIAL_CLONE_BLOCKED` (binding two distinct operators
     to the same physical YubiKey/TPM/StrongBox serial)
   - `REVOKED_ANDROID_KEYBOX_BLOCKED` (enrolling a revoked Android keybox leaf
     fingerprint even if syntactically chained)
   - `TAMPERED_KIT_MANIFEST_REJECTED` (mutating any file inside the signed
     `.zip` before offline import)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import sqlite3
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import kdn
from ..carriers.oob_rendezvous import (
    AcousticFSKModem,
    FountainQRDecoder,
    FountainQREncoder,
)
from .v510_threshold_quorum_rotation import generate_operator_keypair
from .v530_hardware_signer_attestation import (
    ANDROID_SL_STRONGBOX,
    PIV_PIN_ONCE,
    PIV_TOUCH_ALWAYS,
    mint_hardware_attestation_chain,
    provision_hardware_attestation_ca,
    verify_hardware_attestation_chain,
)
from .v540_hardware_driver_bridge import (
    FIXED_ZIP_DATE,
    build_operator_kit_driver_plan,
    probe_host_hardware_signers,
    verify_operator_kit_zip,
)

V550_SCHEMA_VERSION = "kdn.v550.operator-kit-importer.v1"
V550_RECEIPT_SCHEMA = "kdn.v550.kit-transfer-receipt.v1"

_LAST_V550_METRICS: str = ""


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_ed25519(priv_pem: str, payload: bytes) -> str:
    priv = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    return base64.b64encode(priv.sign(payload)).decode("ascii")


def build_epoch_operator_kit_zip(
    *,
    kit_epoch: int,
    signing_keypair: Dict[str, Any],
    pinned_roots: Dict[str, Any],
    live_probe_report: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Build a deterministic epoch-stamped Ed25519-signed Operator Kit ZIP."""
    probe = live_probe_report or probe_host_hardware_signers(target_os="auto", live_probe=False)
    os_plans = {
        "windows": build_operator_kit_driver_plan("windows", operator_id="op-win-tpm2"),
        "linux": build_operator_kit_driver_plan("linux", operator_id="op-lin-yk9c", slot="9c", require_touch=True),
        "android-root": build_operator_kit_driver_plan("android-root", operator_id="op-and-sb"),
    }
    members: Dict[str, bytes] = {
        "host_probe_report.json": _canonical_json(probe),
        "pinned_attestation_roots.json": _canonical_json(pinned_roots),
        "kit_metadata.json": _canonical_json(
            {
                "schema": V550_SCHEMA_VERSION,
                "kdn_version": kdn.__version__,
                "kit_epoch": int(kit_epoch),
                "signer_keyid": signing_keypair["keyid"],
            }
        ),
    }
    for plan in os_plans.values():
        members[plan["script_name"]] = plan["script_body"].encode("utf-8")

    file_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(members.items())}
    manifest = {
        "schema": V550_SCHEMA_VERSION,
        "kdn_version": kdn.__version__,
        "kit_epoch": int(kit_epoch),
        "signer_keyid": signing_keypair["keyid"],
        "file_count": len(file_hashes),
        "files_sha256": file_hashes,
    }
    manifest_bytes = _canonical_json(manifest)
    sig_b64 = _sign_ed25519(signing_keypair["private_key_pem"], manifest_bytes)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name in sorted(members.keys()):
            zi = zipfile.ZipInfo(name, date_time=FIXED_ZIP_DATE)
            zf.writestr(zi, members[name])
        zf.writestr(zipfile.ZipInfo("MANIFEST.json", date_time=FIXED_ZIP_DATE), manifest_bytes)
        zf.writestr(zipfile.ZipInfo("MANIFEST.sig", date_time=FIXED_ZIP_DATE), sig_b64.encode("ascii"))

    zip_bytes = buf.getvalue()
    return {
        "kit_epoch": int(kit_epoch),
        "zip_bytes": zip_bytes,
        "zip_sha256": hashlib.sha256(zip_bytes).hexdigest(),
        "zip_bytes_len": len(zip_bytes),
        "manifest_file_count": len(file_hashes),
        "signer_keyid": signing_keypair["keyid"],
    }


def sync_operator_kit_airgap(
    *,
    kit_epoch: int,
    zip_sha256: str,
    signer_keyid: str,
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
) -> Dict[str, Any]:
    """Transport compact Operator Kit transfer receipt over Fountain-QR with Acoustic-FSK failover."""
    receipt = {
        "schema": V550_RECEIPT_SCHEMA,
        "kit_epoch": int(kit_epoch),
        "zip_sha256": zip_sha256,
        "signer_keyid": signer_keyid,
    }
    payload_bytes = _canonical_json(receipt)

    if not simulate_optical_jam:
        enc = FountainQREncoder(payload_bytes, block_size=48)
        stream = enc.generate_stream(overhead=3.5)
        dec = FountainQRDecoder()
        # Simulate 25% dropped optical frames to verify rateless resilience
        for idx, uri in enumerate(stream):
            if idx % 4 == 3:
                continue
            dec.feed_uri(uri)
            if dec.is_complete:
                break
        if dec.is_complete:
            recovered = dec.reconstruct()
            if recovered == payload_bytes:
                return {
                    "ok": True,
                    "channel_used": "fountain_qr_optical",
                    "failover_triggered": False,
                    "droplets_generated": len(stream),
                    "receipt": json.loads(recovered.decode("utf-8")),
                }

    # Acoustic-FSK WAV failover (or fallback if optical jammed)
    prof = acoustic_profile if acoustic_profile in ("audible", "ultrasound") else "audible"
    modem = AcousticFSKModem(profile=prof)
    frames = modem.packetize(payload_bytes)
    decoded_frames: List[bytes] = []
    total_wav_bytes = 0
    for frame in frames:
        wav_bytes = modem.modulate_frame_to_wav(frame)
        total_wav_bytes += len(wav_bytes)
        demod = modem.demodulate_wav_to_frame(wav_bytes)
        if demod is not None:
            decoded_frames.append(demod)
    unpacked = modem.unpack_frames(decoded_frames) if len(decoded_frames) == len(frames) else (None, {})
    recovered_fsk = unpacked[0] if isinstance(unpacked, tuple) else unpacked
    if recovered_fsk != payload_bytes:
        return {
            "ok": False,
            "channel_used": f"acoustic_fsk_{prof}",
            "failover_triggered": True,
            "error_code": "AIRGAP_ACOUSTIC_DEMOD_FAILED",
        }
    return {
        "ok": True,
        "channel_used": f"acoustic_fsk_{prof}",
        "failover_triggered": True,
        "frames_transferred": len(frames),
        "wav_bytes": total_wav_bytes,
        "receipt": json.loads(recovered_fsk.decode("utf-8")),
    }


class EnrollmentRosterStore:
    """WAL-mode hash-chained SQLite store for standby kit epochs & attested hardware operators."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._conn = sqlite3.connect(db_path)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS imported_kits (
                host_os TEXT PRIMARY KEY,
                last_kit_epoch INTEGER NOT NULL,
                zip_sha256 TEXT NOT NULL,
                imported_at REAL NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS enrolled_operators (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                operator_id TEXT NOT NULL UNIQUE,
                host_os TEXT NOT NULL,
                backend TEXT NOT NULL,
                hardware_serial TEXT NOT NULL UNIQUE,
                leaf_cert_sha256 TEXT NOT NULL,
                keyid TEXT NOT NULL,
                kit_epoch INTEGER NOT NULL,
                prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def get_last_epoch(self, host_os: str) -> int:
        row = self._conn.execute(
            "SELECT last_kit_epoch FROM imported_kits WHERE host_os = ?",
            (host_os,),
        ).fetchone()
        return int(row[0]) if row else 0

    def record_kit_import(self, host_os: str, kit_epoch: int, zip_sha256: str) -> None:
        self._conn.execute(
            """
            INSERT INTO imported_kits (host_os, last_kit_epoch, zip_sha256, imported_at)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(host_os) DO UPDATE SET
                last_kit_epoch=excluded.last_kit_epoch,
                zip_sha256=excluded.zip_sha256,
                imported_at=excluded.imported_at
            """,
            (host_os, int(kit_epoch), zip_sha256, time.time()),
        )
        self._conn.commit()

    def has_hardware_serial(self, hardware_serial: str) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM enrolled_operators WHERE hardware_serial = ?",
            (hardware_serial,),
        ).fetchone()
        return row is not None

    def append_enrolled_operator(
        self,
        *,
        operator_id: str,
        host_os: str,
        backend: str,
        hardware_serial: str,
        leaf_cert_sha256: str,
        keyid: str,
        kit_epoch: int,
    ) -> Dict[str, Any]:
        last = self._conn.execute(
            "SELECT row_hash FROM enrolled_operators ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(last[0]) if last else ("0" * 64)
        payload = _canonical_json(
            {
                "operator_id": operator_id,
                "host_os": host_os,
                "backend": backend,
                "hardware_serial": hardware_serial,
                "leaf_cert_sha256": leaf_cert_sha256,
                "keyid": keyid,
                "kit_epoch": int(kit_epoch),
                "prev_hash": prev_hash,
            }
        )
        row_hash = hashlib.sha256(payload).hexdigest()
        self._conn.execute(
            """
            INSERT INTO enrolled_operators
                (operator_id, host_os, backend, hardware_serial, leaf_cert_sha256, keyid, kit_epoch, prev_hash, row_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                operator_id,
                host_os,
                backend,
                hardware_serial,
                leaf_cert_sha256,
                keyid,
                int(kit_epoch),
                prev_hash,
                row_hash,
            ),
        )
        self._conn.commit()
        return {"operator_id": operator_id, "row_hash": row_hash, "prev_hash": prev_hash}

    def list_enrolled(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT seq, operator_id, host_os, backend, hardware_serial, leaf_cert_sha256, keyid, kit_epoch, prev_hash, row_hash
            FROM enrolled_operators ORDER BY seq ASC
            """
        ).fetchall()
        return [
            {
                "seq": r[0],
                "operator_id": r[1],
                "host_os": r[2],
                "backend": r[3],
                "hardware_serial": r[4],
                "leaf_cert_sha256": r[5],
                "keyid": r[6],
                "kit_epoch": r[7],
                "prev_hash": r[8],
                "row_hash": r[9],
            }
            for r in rows
        ]

    def verify_chain(self) -> bool:
        expected_prev = "0" * 64
        for row in self.list_enrolled():
            if row["prev_hash"] != expected_prev:
                return False
            payload = _canonical_json(
                {
                    "operator_id": row["operator_id"],
                    "host_os": row["host_os"],
                    "backend": row["backend"],
                    "hardware_serial": row["hardware_serial"],
                    "leaf_cert_sha256": row["leaf_cert_sha256"],
                    "keyid": row["keyid"],
                    "kit_epoch": int(row["kit_epoch"]),
                    "prev_hash": row["prev_hash"],
                }
            )
            calc = hashlib.sha256(payload).hexdigest()
            if calc != row["row_hash"]:
                return False
            expected_prev = row["row_hash"]
        return True


def import_and_stage_operator_kit(
    *,
    host_os: str,
    zip_bytes: bytes,
    pinned_pubkey_pem: str,
    store: EnrollmentRosterStore,
    active_rollout_wave: bool = False,
) -> Dict[str, Any]:
    """Verify Ed25519-signed Operator Kit in memory before recording monotonic epoch."""
    if active_rollout_wave:
        return {
            "ok": False,
            "host_os": host_os,
            "error_code": "ACTIVE_ROLLOUT_WAVE_LOCK_BLOCKED",
            "detail": "Cannot import Operator Kit or mutate roster while an active rollout wave is in progress",
        }

    # 1. Verify Ed25519 signature + per-file SHA-256 in memory BEFORE touching SQLite
    chk = verify_operator_kit_zip(zip_bytes, pinned_pubkey_pem)
    if not chk["ok"]:
        return {
            "ok": False,
            "host_os": host_os,
            "error_code": "TAMPERED_KIT_MANIFEST_REJECTED",
            "inner_error_code": chk.get("error_code"),
        }

    # 2. Extract kit_epoch and pinned roots from verified ZIP
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
        manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        pinned_roots = json.loads(zf.read("pinned_attestation_roots.json").decode("utf-8"))
    kit_epoch = int(manifest.get("kit_epoch", 0))
    last_epoch = store.get_last_epoch(host_os)
    if kit_epoch <= last_epoch:
        return {
            "ok": False,
            "host_os": host_os,
            "error_code": "KIT_EPOCH_ROLLBACK_BLOCKED",
            "kit_epoch": kit_epoch,
            "last_imported_epoch": last_epoch,
        }

    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    store.record_kit_import(host_os, kit_epoch, zip_sha256)
    return {
        "ok": True,
        "host_os": host_os,
        "kit_epoch": kit_epoch,
        "zip_sha256": zip_sha256,
        "pinned_roots": pinned_roots,
    }


def enroll_hardware_device_to_roster(
    *,
    operator_id: str,
    host_os: str,
    hardware_serial: str,
    keypair: Dict[str, Any],
    attestation_bundle: Dict[str, Any],
    ceremony_nonce: str,
    pinned_roots: Dict[str, Any],
    kit_epoch: int,
    store: EnrollmentRosterStore,
    revoked_keybox_sha256: Optional[Set[str]] = None,
    active_rollout_wave: bool = False,
) -> Dict[str, Any]:
    """Verify real X.509 hardware attestation against pinned multi-root store and bind to SQLite roster."""
    if active_rollout_wave:
        return {
            "ok": False,
            "operator_id": operator_id,
            "error_code": "ACTIVE_ROLLOUT_WAVE_LOCK_BLOCKED",
        }

    if store.has_hardware_serial(hardware_serial):
        return {
            "ok": False,
            "operator_id": operator_id,
            "error_code": "DUPLICATE_HARDWARE_SERIAL_CLONE_BLOCKED",
            "hardware_serial": hardware_serial,
        }

    leaf_pem = str(attestation_bundle.get("leaf_cert_pem", ""))
    leaf_sha256 = hashlib.sha256(leaf_pem.encode("utf-8")).hexdigest()
    if revoked_keybox_sha256 and leaf_sha256 in revoked_keybox_sha256:
        return {
            "ok": False,
            "operator_id": operator_id,
            "error_code": "REVOKED_ANDROID_KEYBOX_BLOCKED",
            "leaf_cert_sha256": leaf_sha256,
        }

    # Support multi-root trust per backend (e.g. Android 2026 RKP ECDSA root + legacy factory root)
    backend = str(attestation_bundle.get("backend", ""))
    candidate_roots = pinned_roots.get(backend, [])
    if isinstance(candidate_roots, str):
        candidate_roots = [candidate_roots]

    ver_ok: Optional[Dict[str, Any]] = None
    last_ver: Dict[str, Any] = {"ok": False, "error_code": "NO_TRUSTED_ROOT_FOR_BACKEND"}
    for root_pem in candidate_roots:
        res = verify_hardware_attestation_chain(
            attestation_bundle=attestation_bundle,
            expected_pubkey_pem=keypair["public_key_pem"],
            expected_nonce=ceremony_nonce,
            trusted_roots_by_backend={backend: root_pem},
            require_yubikey_touch=True,
            require_yubikey_pin=True,
            min_android_security_level=1,
            allow_rooted_unlocked_bootloader=True,
        )
        if res.get("ok"):
            ver_ok = res
            break
        last_ver = res

    if ver_ok is None:
        return {
            "ok": False,
            "operator_id": operator_id,
            "error_code": last_ver.get("error_code", "ATTESTATION_CHAIN_INVALID"),
        }

    rec = store.append_enrolled_operator(
        operator_id=operator_id,
        host_os=host_os,
        backend=backend,
        hardware_serial=hardware_serial,
        leaf_cert_sha256=leaf_sha256,
        keyid=keypair["keyid"],
        kit_epoch=kit_epoch,
    )
    return {
        "ok": True,
        "operator_id": operator_id,
        "host_os": host_os,
        "backend": backend,
        "hardware_serial": hardware_serial,
        "leaf_cert_sha256": leaf_sha256,
        "row_hash": rec["row_hash"],
    }


def render_v550_prometheus_metrics(result: Dict[str, Any]) -> str:
    gates = result.get("security_gates", {})
    blocked = sum(1 for v in gates.values() if bool(v))
    roster = result.get("fleet_roster", {})
    airgap = result.get("airgap_sync", {})
    lines = [
        "# HELP kdn_v550_importer_ok Whether the v5.5.0 air-gap operator kit importer & roster sync succeeded (1=ok).",
        "# TYPE kdn_v550_importer_ok gauge",
        f"kdn_v550_importer_ok {1 if result.get('ok') else 0}",
        "# HELP kdn_v550_enrolled_hardware_devices Count of hardware-attested operator devices bound into the SQLite quorum roster.",
        "# TYPE kdn_v550_enrolled_hardware_devices gauge",
        f"kdn_v550_enrolled_hardware_devices {int(roster.get('enrolled_devices', 0))}",
        "# HELP kdn_v550_quorum_ready Whether enrolled hardware devices satisfy the M-of-N quorum threshold (1=ready).",
        "# TYPE kdn_v550_quorum_ready gauge",
        f"kdn_v550_quorum_ready {1 if roster.get('quorum_satisfied') else 0}",
        "# HELP kdn_v550_security_gates_blocked_total Count of fail-closed field-import and roster-binding attacks blocked.",
        "# TYPE kdn_v550_security_gates_blocked_total gauge",
        f"kdn_v550_security_gates_blocked_total {blocked}",
        "# HELP kdn_v550_roster_chain_valid Whether the WAL-mode SQLite enrollment roster SHA-256 hash chain verified cleanly (1=valid).",
        "# TYPE kdn_v550_roster_chain_valid gauge",
        f"kdn_v550_roster_chain_valid {1 if roster.get('chain_verified') else 0}",
        "# HELP kdn_v550_airgap_failover_active Whether air-gap kit sync failed over from Fountain-QR optical to Acoustic-FSK WAV (1=yes).",
        "# TYPE kdn_v550_airgap_failover_active gauge",
        f"kdn_v550_airgap_failover_active {1 if airgap.get('failover_triggered') else 0}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v550_prometheus_metrics() -> str:
    global _LAST_V550_METRICS
    if not _LAST_V550_METRICS:
        run_v550_operator_kit_importer(simulate_optical_jam=False)
    return _LAST_V550_METRICS


async def run_v550_operator_kit_importer_async(
    *,
    kit_epoch: int = 2,
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
    threshold: int = 2,
) -> Dict[str, Any]:
    """Run end-to-end v5.5.0 air-gap Operator Kit import, 3-OS hardware-attested
    quorum roster synchronization, and 5 fail-closed security proofs.
    """
    global _LAST_V550_METRICS
    t0 = time.monotonic()

    # 1. Provision 3-OS Hardware Attestation CAs (including dual-root Android 2026 RKP + legacy factory root)
    win_ca = provision_hardware_attestation_ca("windows_tpm2_cng")
    lin_ca = provision_hardware_attestation_ca("yubikey_piv_f9")
    and_rkp_ca = provision_hardware_attestation_ca("android_strongbox")
    and_legacy_ca = provision_hardware_attestation_ca("android_strongbox")

    pinned_roots = {
        "windows_tpm2_cng": [win_ca["root_cert_pem"]],
        "yubikey_piv_f9": [lin_ca["root_cert_pem"]],
        "android_strongbox": [and_rkp_ca["root_cert_pem"], and_legacy_ca["root_cert_pem"]],
    }

    # 2. Build epoch-stamped Ed25519-signed Operator Kit ZIP
    kit_signer = generate_operator_keypair("kdn-v550-kit-signer")
    kit = build_epoch_operator_kit_zip(
        kit_epoch=kit_epoch,
        signing_keypair=kit_signer,
        pinned_roots=pinned_roots,
    )

    # 3. Sync transfer receipt over Fountain-QR (or Acoustic-FSK WAV on optical jam)
    airgap_sync = sync_operator_kit_airgap(
        kit_epoch=kit_epoch,
        zip_sha256=kit["zip_sha256"],
        signer_keyid=kit["signer_keyid"],
        simulate_optical_jam=simulate_optical_jam,
        acoustic_profile=acoustic_profile,
    )

    # 4. Import kit onto 3 standby OS hosts & enroll hardware-attested operators into SQLite WAL roster
    with tempfile.TemporaryDirectory(prefix="kdn_v550_") as tmpdir:
        db_path = str(Path(tmpdir) / "enrollment_roster.sqlite3")
        store = EnrollmentRosterStore(db_path)
        try:
            os_imports = {}
            for host_os in ("windows", "linux", "android-root"):
                os_imports[host_os] = import_and_stage_operator_kit(
                    host_os=host_os,
                    zip_bytes=kit["zip_bytes"],
                    pinned_pubkey_pem=kit_signer["public_key_pem"],
                    store=store,
                    active_rollout_wave=False,
                )

            nonce = f"kdn-v550-enroll-epoch-{kit_epoch}"
            op_win = generate_operator_keypair("op-win-tpm2")
            op_lin = generate_operator_keypair("op-lin-yk9c")
            op_and = generate_operator_keypair("op-and-sb")

            att_win = mint_hardware_attestation_chain(
                win_ca,
                op_win["public_key_pem"],
                nonce,
                windows_non_exportable=True,
                windows_ekcert_verified=True,
            )
            att_lin = mint_hardware_attestation_chain(
                lin_ca,
                op_lin["public_key_pem"],
                nonce,
                slot_or_alias="9c",
                firmware_version=(5, 7, 4),
                serial_number=29481022,
                pin_policy=PIV_PIN_ONCE,
                touch_policy=PIV_TOUCH_ALWAYS,
            )
            # Test dual-root offline fallback: Android device attested by pinned legacy factory root
            att_and = mint_hardware_attestation_chain(
                and_legacy_ca,
                op_and["public_key_pem"],
                nonce,
                android_security_level=ANDROID_SL_STRONGBOX,
                android_device_locked=False,
                android_user_presence_required=True,
            )

            enrollments = {
                "windows": enroll_hardware_device_to_roster(
                    operator_id="op-win-tpm2",
                    host_os="windows",
                    hardware_serial="TPM2-EK-WIN-001",
                    keypair=op_win,
                    attestation_bundle=att_win,
                    ceremony_nonce=nonce,
                    pinned_roots=pinned_roots,
                    kit_epoch=kit_epoch,
                    store=store,
                ),
                "linux": enroll_hardware_device_to_roster(
                    operator_id="op-lin-yk9c",
                    host_os="linux",
                    hardware_serial="YK5-29481022",
                    keypair=op_lin,
                    attestation_bundle=att_lin,
                    ceremony_nonce=nonce,
                    pinned_roots=pinned_roots,
                    kit_epoch=kit_epoch,
                    store=store,
                ),
                "android-root": enroll_hardware_device_to_roster(
                    operator_id="op-and-sb",
                    host_os="android-root",
                    hardware_serial="ANDROID-SB-9941",
                    keypair=op_and,
                    attestation_bundle=att_and,
                    ceremony_nonce=nonce,
                    pinned_roots=pinned_roots,
                    kit_epoch=kit_epoch,
                    store=store,
                ),
            }

            # 5. Prove 5 fail-closed field-import & roster-binding security gates
            # Gate 1: Replaying stale or equal kit_epoch
            atk_rollback = import_and_stage_operator_kit(
                host_os="linux",
                zip_bytes=kit["zip_bytes"],
                pinned_pubkey_pem=kit_signer["public_key_pem"],
                store=store,
            )

            # Gate 2: Active rollout wave lock
            atk_wavelock = import_and_stage_operator_kit(
                host_os="windows",
                zip_bytes=kit["zip_bytes"],
                pinned_pubkey_pem=kit_signer["public_key_pem"],
                store=store,
                active_rollout_wave=True,
            )

            # Gate 3: Duplicate hardware serial clone
            op_clone = generate_operator_keypair("op-lin-clone")
            att_clone = mint_hardware_attestation_chain(
                lin_ca,
                op_clone["public_key_pem"],
                nonce,
                firmware_version=(5, 7, 4),
                serial_number=29481022,
                pin_policy=PIV_PIN_ONCE,
                touch_policy=PIV_TOUCH_ALWAYS,
            )
            atk_dup_serial = enroll_hardware_device_to_roster(
                operator_id="op-lin-clone",
                host_os="linux",
                hardware_serial="YK5-29481022",
                keypair=op_clone,
                attestation_bundle=att_clone,
                ceremony_nonce=nonce,
                pinned_roots=pinned_roots,
                kit_epoch=kit_epoch,
                store=store,
            )

            # Gate 4: Revoked Android keybox leaf fingerprint
            op_revoked = generate_operator_keypair("op-and-revoked")
            att_revoked = mint_hardware_attestation_chain(
                and_rkp_ca,
                op_revoked["public_key_pem"],
                nonce,
                android_security_level=ANDROID_SL_STRONGBOX,
                android_user_presence_required=True,
            )
            revoked_fp = hashlib.sha256(att_revoked["leaf_cert_pem"].encode("utf-8")).hexdigest()
            atk_revoked_kb = enroll_hardware_device_to_roster(
                operator_id="op-and-revoked",
                host_os="android-root",
                hardware_serial="ANDROID-SB-REVOKED-7",
                keypair=op_revoked,
                attestation_bundle=att_revoked,
                ceremony_nonce=nonce,
                pinned_roots=pinned_roots,
                kit_epoch=kit_epoch,
                store=store,
                revoked_keybox_sha256={revoked_fp},
            )

            # Gate 5: Tampered kit ZIP rejected in memory before SQLite write
            tampered_buf = io.BytesIO()
            with zipfile.ZipFile(io.BytesIO(kit["zip_bytes"]), "r") as zin, zipfile.ZipFile(
                tampered_buf, "w", compression=zipfile.ZIP_DEFLATED
            ) as zout:
                for info in zin.infolist():
                    data = zin.read(info.filename)
                    if info.filename == "scripts/windows_tpm2_enroll.ps1":
                        data = data + b"\n# TAMPERED\n"
                    zout.writestr(info, data)
            atk_tamper = import_and_stage_operator_kit(
                host_os="windows",
                zip_bytes=tampered_buf.getvalue(),
                pinned_pubkey_pem=kit_signer["public_key_pem"],
                store=store,
            )

            enrolled_rows = store.list_enrolled()
            chain_ok = store.verify_chain()
        finally:
            store.close()

    security_gates = {
        "kit_epoch_rollback_blocked": (not atk_rollback["ok"])
        and atk_rollback.get("error_code") == "KIT_EPOCH_ROLLBACK_BLOCKED",
        "active_rollout_wave_lock_blocked": (not atk_wavelock["ok"])
        and atk_wavelock.get("error_code") == "ACTIVE_ROLLOUT_WAVE_LOCK_BLOCKED",
        "duplicate_hardware_serial_clone_blocked": (not atk_dup_serial["ok"])
        and atk_dup_serial.get("error_code") == "DUPLICATE_HARDWARE_SERIAL_CLONE_BLOCKED",
        "revoked_android_keybox_blocked": (not atk_revoked_kb["ok"])
        and atk_revoked_kb.get("error_code") == "REVOKED_ANDROID_KEYBOX_BLOCKED",
        "tampered_kit_manifest_rejected": (not atk_tamper["ok"])
        and atk_tamper.get("error_code") == "TAMPERED_KIT_MANIFEST_REJECTED",
    }

    enrolled_count = len(enrolled_rows)
    quorum_satisfied = enrolled_count >= int(threshold)
    all_imports_ok = all(r["ok"] for r in os_imports.values())
    all_enroll_ok = all(r["ok"] for r in enrollments.values())
    all_gates_ok = all(security_gates.values())

    ok = bool(
        airgap_sync.get("ok")
        and all_imports_ok
        and all_enroll_ok
        and all_gates_ok
        and quorum_satisfied
        and chain_ok
    )

    result: Dict[str, Any] = {
        "ok": ok,
        "schema": V550_SCHEMA_VERSION,
        "version": kdn.__version__,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "kit_epoch": int(kit_epoch),
        "kit_sha256": kit["zip_sha256"],
        "airgap_sync": airgap_sync,
        "os_kit_imports": {
            os_name: {
                "ok": v["ok"],
                "kit_epoch": v.get("kit_epoch"),
                "zip_sha256": v.get("zip_sha256"),
            }
            for os_name, v in os_imports.items()
        },
        "device_enrollments": enrollments,
        "security_gates": security_gates,
        "fleet_roster": {
            "enrolled_devices": enrolled_count,
            "quorum_threshold": int(threshold),
            "quorum_satisfied": quorum_satisfied,
            "chain_verified": chain_ok,
            "dual_root_android_fallback_verified": enrollments["android-root"]["ok"],
            "operators": [
                {
                    "operator_id": r["operator_id"],
                    "host_os": r["host_os"],
                    "backend": r["backend"],
                    "hardware_serial": r["hardware_serial"],
                }
                for r in enrolled_rows
            ],
        },
    }
    prom = render_v550_prometheus_metrics(result)
    result["prometheus_metrics"] = prom
    _LAST_V550_METRICS = prom
    return result


def run_v550_operator_kit_importer(
    *,
    kit_epoch: int = 2,
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
    threshold: int = 2,
) -> Dict[str, Any]:
    return asyncio.run(
        run_v550_operator_kit_importer_async(
            kit_epoch=kit_epoch,
            simulate_optical_jam=simulate_optical_jam,
            acoustic_profile=acoustic_profile,
            threshold=threshold,
        )
    )


__all__ = [
    "V550_SCHEMA_VERSION",
    "V550_RECEIPT_SCHEMA",
    "EnrollmentRosterStore",
    "build_epoch_operator_kit_zip",
    "sync_operator_kit_airgap",
    "import_and_stage_operator_kit",
    "enroll_hardware_device_to_roster",
    "render_v550_prometheus_metrics",
    "get_last_v550_prometheus_metrics",
    "run_v550_operator_kit_importer_async",
    "run_v550_operator_kit_importer",
]
