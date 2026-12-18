"""
Project KDN v5.6.0 — Hardware-Attested Quorum-Signed Emergency Cutover &
Compromised-Device Revocation Synchronizer
(`kdn.router.v560_quorum_emergency_cutover`)
========================================================================

Wires Project KDN v5.5.0's WAL-mode hash-chained `EnrollmentRosterStore`
into an M-of-N hardware-attested emergency blackout cutover & device
revocation synchronizer across **Windows (TPM 2.0 / CNG)**,
**Linux (YubiKey PIV slot `9c`/`f9`)**, and **Rooted Android (`su`
StrongBox / KeyMint HAL)**:

1. **Revocation-Aware Hash-Chained WAL-Mode SQLite Store (`QuorumCutoverRosterStore`)**:
   - Extends `EnrollmentRosterStore` with append-only SHA-256 hash-chained
     `revoked_hardware_devices` and `emergency_cutovers` tables plus
     `verify_all_chains()` offline tamper detection.
   - Binds enrolled operator public keys alongside physical hardware serials
     and attestation leaf SHA-256 digests so revoked or unenrolled signers
     can never participate in an M-of-N emergency cutover.

2. **Transaction-ID Bound Zero-Private-Key Quorum Aggregation**:
   - Domain-separated canonical JSON signing (`KDN-V560-EMERGENCY-CUTOVER-V1:`
     and `KDN-V560-DEVICE-REVOCATION-V1:`) bound to `transaction_id`,
     monotonic `cutover_epoch`, `ceremony_nonce`, and `expires_at`.
   - Aggregates isolated partial Ed25519 signatures from Windows, Linux, and
     Rooted Android (`su`) hardware operators without holding any private key.

3. **Air-Gapped Dual-Channel Receipt Transport (`sync_emergency_cutover_airgap`)**:
   - Transports the compact `kdn.v560.quorum-cutover-receipt.v1` capsule over
     drop-tolerant **Fountain-QR** optical droplets (25% drop resilient) with
     automatic **Acoustic-FSK WAV** failover (`audible` or `ultrasound`).

4. **5 Fail-Closed Quorum Cutover & Revocation Security Gates**:
   - `REVOKED_HARDWARE_SIGNER_BLOCKED` (revoked YubiKey/TPM/StrongBox serial
     attempting to co-sign a post-revocation cutover)
   - `UNENROLLED_ROGUE_SIGNER_BLOCKED` (external Ed25519 key not in SQLite roster)
   - `DUPLICATE_SERIAL_QUORUM_STUFFING_BLOCKED` (same physical hardware serial
     submitting multiple signatures to fake M-of-N quorum)
   - `CUTOVER_EPOCH_ROLLBACK_BLOCKED` (replaying `cutover_epoch <= last_epoch`)
   - `EXPIRED_OR_MISMATCHED_TXN_REJECTED` (expired ceremony or wrong `transaction_id`)
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import sqlite3
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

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
)
from .v550_operator_kit_importer import (
    EnrollmentRosterStore,
    build_epoch_operator_kit_zip,
    enroll_hardware_device_to_roster,
    import_and_stage_operator_kit,
)

V560_SCHEMA_VERSION = "kdn.v560.quorum-emergency-cutover.v1"
V560_RECEIPT_SCHEMA = "kdn.v560.quorum-cutover-receipt.v1"
DOMAIN_EMERGENCY_CUTOVER = b"KDN-V560-EMERGENCY-CUTOVER-V1:"
DOMAIN_DEVICE_REVOCATION = b"KDN-V560-DEVICE-REVOCATION-V1:"

_LAST_V560_METRICS: str = ""


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sign_domain(priv_pem: str, domain: bytes, obj: Dict[str, Any]) -> str:
    priv = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    sig = priv.sign(domain + _canonical_json(obj))
    return base64.b64encode(sig).decode("ascii")


def _verify_domain(pub_pem: str, domain: bytes, obj: Dict[str, Any], sig_b64: str) -> bool:
    try:
        pub = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
        assert isinstance(pub, Ed25519PublicKey)
        pub.verify(base64.b64decode(sig_b64.encode("ascii")), domain + _canonical_json(obj))
        return True
    except (InvalidSignature, ValueError, TypeError, AssertionError):
        return False


class QuorumCutoverRosterStore(EnrollmentRosterStore):
    """Revocation-aware, triple-hash-chained WAL-mode SQLite store for hardware quorum cutovers."""

    def __init__(self, db_path: str) -> None:
        super().__init__(db_path)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS operator_pubkeys (
                operator_id TEXT PRIMARY KEY,
                hardware_serial TEXT NOT NULL UNIQUE,
                public_key_pem TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS revoked_hardware_devices (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                hardware_serial TEXT NOT NULL UNIQUE,
                operator_id TEXT NOT NULL,
                leaf_cert_sha256 TEXT NOT NULL,
                reason TEXT NOT NULL,
                revocation_epoch INTEGER NOT NULL,
                quorum_signers_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS emergency_cutovers (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                cutover_epoch INTEGER NOT NULL UNIQUE,
                transaction_id TEXT NOT NULL UNIQUE,
                target_asn TEXT NOT NULL,
                carrier_plan TEXT NOT NULL,
                quorum_signers_json TEXT NOT NULL,
                bundle_sha256 TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                row_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def register_operator_pubkey(
        self, operator_id: str, hardware_serial: str, public_key_pem: str
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO operator_pubkeys (operator_id, hardware_serial, public_key_pem)
            VALUES (?, ?, ?)
            ON CONFLICT(operator_id) DO UPDATE SET
                hardware_serial=excluded.hardware_serial,
                public_key_pem=excluded.public_key_pem
            """,
            (operator_id, hardware_serial, public_key_pem),
        )
        self._conn.commit()

    def get_active_hardware_roster(self) -> Dict[str, Dict[str, Any]]:
        revoked = self.get_revoked_serials()
        rows = self._conn.execute(
            """
            SELECT e.operator_id, e.host_os, e.backend, e.hardware_serial,
                   e.leaf_cert_sha256, e.keyid, p.public_key_pem
            FROM enrolled_operators e
            JOIN operator_pubkeys p ON e.operator_id = p.operator_id
            ORDER BY e.seq ASC
            """
        ).fetchall()
        out: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            serial = str(r[3])
            out[str(r[0])] = {
                "operator_id": str(r[0]),
                "host_os": str(r[1]),
                "backend": str(r[2]),
                "hardware_serial": serial,
                "leaf_cert_sha256": str(r[4]),
                "keyid": str(r[5]),
                "public_key_pem": str(r[6]),
                "revoked": serial in revoked,
            }
        return out

    def get_revoked_serials(self) -> Set[str]:
        rows = self._conn.execute("SELECT hardware_serial FROM revoked_hardware_devices").fetchall()
        return {str(r[0]) for r in rows}

    def get_last_cutover_epoch(self) -> int:
        row = self._conn.execute(
            "SELECT MAX(cutover_epoch) FROM emergency_cutovers"
        ).fetchone()
        return int(row[0]) if row and row[0] is not None else 0

    def append_revocation(
        self,
        *,
        hardware_serial: str,
        operator_id: str,
        leaf_cert_sha256: str,
        reason: str,
        revocation_epoch: int,
        quorum_signers: List[str],
    ) -> Dict[str, Any]:
        last = self._conn.execute(
            "SELECT row_hash FROM revoked_hardware_devices ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(last[0]) if last else ("0" * 64)
        signers_json = json.dumps(sorted(quorum_signers), separators=(",", ":"))
        payload = _canonical_json(
            {
                "hardware_serial": hardware_serial,
                "operator_id": operator_id,
                "leaf_cert_sha256": leaf_cert_sha256,
                "reason": reason,
                "revocation_epoch": int(revocation_epoch),
                "quorum_signers_json": signers_json,
                "prev_hash": prev_hash,
            }
        )
        row_hash = hashlib.sha256(payload).hexdigest()
        self._conn.execute(
            """
            INSERT INTO revoked_hardware_devices
                (hardware_serial, operator_id, leaf_cert_sha256, reason, revocation_epoch, quorum_signers_json, prev_hash, row_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                hardware_serial,
                operator_id,
                leaf_cert_sha256,
                reason,
                int(revocation_epoch),
                signers_json,
                prev_hash,
                row_hash,
            ),
        )
        self._conn.commit()
        return {"hardware_serial": hardware_serial, "row_hash": row_hash}

    def append_cutover(
        self,
        *,
        cutover_epoch: int,
        transaction_id: str,
        target_asn: str,
        carrier_plan: str,
        quorum_signers: List[str],
        bundle_sha256: str,
    ) -> Dict[str, Any]:
        last = self._conn.execute(
            "SELECT row_hash FROM emergency_cutovers ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = str(last[0]) if last else ("0" * 64)
        signers_json = json.dumps(sorted(quorum_signers), separators=(",", ":"))
        payload = _canonical_json(
            {
                "cutover_epoch": int(cutover_epoch),
                "transaction_id": transaction_id,
                "target_asn": target_asn,
                "carrier_plan": carrier_plan,
                "quorum_signers_json": signers_json,
                "bundle_sha256": bundle_sha256,
                "prev_hash": prev_hash,
            }
        )
        row_hash = hashlib.sha256(payload).hexdigest()
        self._conn.execute(
            """
            INSERT INTO emergency_cutovers
                (cutover_epoch, transaction_id, target_asn, carrier_plan, quorum_signers_json, bundle_sha256, prev_hash, row_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                int(cutover_epoch),
                transaction_id,
                target_asn,
                carrier_plan,
                signers_json,
                bundle_sha256,
                prev_hash,
                row_hash,
            ),
        )
        self._conn.commit()
        return {"cutover_epoch": int(cutover_epoch), "transaction_id": transaction_id, "row_hash": row_hash}

    def verify_revocation_chain(self) -> bool:
        expected_prev = "0" * 64
        rows = self._conn.execute(
            """
            SELECT hardware_serial, operator_id, leaf_cert_sha256, reason, revocation_epoch,
                   quorum_signers_json, prev_hash, row_hash
            FROM revoked_hardware_devices ORDER BY seq ASC
            """
        ).fetchall()
        for r in rows:
            if str(r[6]) != expected_prev:
                return False
            payload = _canonical_json(
                {
                    "hardware_serial": str(r[0]),
                    "operator_id": str(r[1]),
                    "leaf_cert_sha256": str(r[2]),
                    "reason": str(r[3]),
                    "revocation_epoch": int(r[4]),
                    "quorum_signers_json": str(r[5]),
                    "prev_hash": str(r[6]),
                }
            )
            if hashlib.sha256(payload).hexdigest() != str(r[7]):
                return False
            expected_prev = str(r[7])
        return True

    def verify_cutover_chain(self) -> bool:
        expected_prev = "0" * 64
        rows = self._conn.execute(
            """
            SELECT cutover_epoch, transaction_id, target_asn, carrier_plan,
                   quorum_signers_json, bundle_sha256, prev_hash, row_hash
            FROM emergency_cutovers ORDER BY seq ASC
            """
        ).fetchall()
        for r in rows:
            if str(r[6]) != expected_prev:
                return False
            payload = _canonical_json(
                {
                    "cutover_epoch": int(r[0]),
                    "transaction_id": str(r[1]),
                    "target_asn": str(r[2]),
                    "carrier_plan": str(r[3]),
                    "quorum_signers_json": str(r[4]),
                    "bundle_sha256": str(r[5]),
                    "prev_hash": str(r[6]),
                }
            )
            if hashlib.sha256(payload).hexdigest() != str(r[7]):
                return False
            expected_prev = str(r[7])
        return True

    def verify_all_chains(self) -> Dict[str, bool]:
        e_ok = self.verify_chain()
        r_ok = self.verify_revocation_chain()
        c_ok = self.verify_cutover_chain()
        return {
            "enrollment_chain_ok": e_ok,
            "revocation_chain_ok": r_ok,
            "cutover_chain_ok": c_ok,
            "all_ok": bool(e_ok and r_ok and c_ok),
        }


def build_emergency_cutover_proposal(
    *,
    cutover_epoch: int,
    transaction_id: str,
    target_asn: str,
    carrier_plan: str,
    ceremony_nonce: str,
    expires_at: float,
) -> Dict[str, Any]:
    """Build a canonical transaction-ID-bound emergency carrier cutover proposal for 3 OS targets."""
    return {
        "schema": V560_SCHEMA_VERSION,
        "action": "EMERGENCY_CARRIER_CUTOVER",
        "cutover_epoch": int(cutover_epoch),
        "transaction_id": transaction_id,
        "target_asn": target_asn,
        "carrier_plan": carrier_plan,
        "ceremony_nonce": ceremony_nonce,
        "expires_at": int(expires_at),
        "os_directives": {
            "windows": "windivert-2.2-sni-split + nrpt-pin",
            "linux": "nftables-tproxy-fwmark-0x1 + vaydns-tcp53-fallback",
            "android-root": "su-magisk-netd-pref-8900-9000 + strongbox-verify",
        },
    }


def sign_proposal_with_hardware_operator(
    *,
    operator_id: str,
    hardware_serial: str,
    keypair: Dict[str, Any],
    proposal: Dict[str, Any],
    domain: bytes = DOMAIN_EMERGENCY_CUTOVER,
) -> Dict[str, Any]:
    """Produce an isolated single-operator hardware-bound Ed25519 partial signature."""
    return {
        "operator_id": operator_id,
        "hardware_serial": hardware_serial,
        "keyid": keypair["keyid"],
        "transaction_id": proposal["transaction_id"],
        "signature_b64": _sign_domain(keypair["private_key_pem"], domain, proposal),
    }


def aggregate_hardware_quorum_signatures(
    *,
    proposal: Dict[str, Any],
    partial_signatures: List[Dict[str, Any]],
    store: QuorumCutoverRosterStore,
    threshold: int = 2,
    domain: bytes = DOMAIN_EMERGENCY_CUTOVER,
    now_ts: Optional[float] = None,
    enforce_cutover_epoch: bool = True,
) -> Dict[str, Any]:
    """Verify and aggregate M-of-N partial signatures strictly from enrolled, non-revoked hardware serials."""
    now = time.time() if now_ts is None else float(now_ts)
    if now > float(proposal.get("expires_at", 0)):
        return {
            "ok": False,
            "error_code": "EXPIRED_OR_MISMATCHED_TXN_REJECTED",
            "detail": "Emergency ceremony proposal has expired",
        }

    if enforce_cutover_epoch:
        epoch = int(proposal.get("cutover_epoch", 0))
        last_epoch = store.get_last_cutover_epoch()
        if epoch <= last_epoch:
            return {
                "ok": False,
                "error_code": "CUTOVER_EPOCH_ROLLBACK_BLOCKED",
                "cutover_epoch": epoch,
                "last_cutover_epoch": last_epoch,
            }

    roster = store.get_active_hardware_roster()
    revoked_serials = store.get_revoked_serials()

    seen_serials: Set[str] = set()
    valid_signers: List[Dict[str, Any]] = []

    for ps in partial_signatures:
        op_id = str(ps.get("operator_id", ""))
        serial = str(ps.get("hardware_serial", ""))
        txn = str(ps.get("transaction_id", ""))

        if txn != str(proposal.get("transaction_id", "")):
            return {
                "ok": False,
                "error_code": "EXPIRED_OR_MISMATCHED_TXN_REJECTED",
                "operator_id": op_id,
            }

        if serial in revoked_serials:
            return {
                "ok": False,
                "error_code": "REVOKED_HARDWARE_SIGNER_BLOCKED",
                "operator_id": op_id,
                "hardware_serial": serial,
            }

        entry = roster.get(op_id)
        if entry is None or entry["hardware_serial"] != serial:
            return {
                "ok": False,
                "error_code": "UNENROLLED_ROGUE_SIGNER_BLOCKED",
                "operator_id": op_id,
                "hardware_serial": serial,
            }

        if entry["revoked"]:
            return {
                "ok": False,
                "error_code": "REVOKED_HARDWARE_SIGNER_BLOCKED",
                "operator_id": op_id,
                "hardware_serial": serial,
            }

        if serial in seen_serials:
            return {
                "ok": False,
                "error_code": "DUPLICATE_SERIAL_QUORUM_STUFFING_BLOCKED",
                "operator_id": op_id,
                "hardware_serial": serial,
            }

        if not _verify_domain(entry["public_key_pem"], domain, proposal, str(ps.get("signature_b64", ""))):
            return {
                "ok": False,
                "error_code": "INVALID_ED25519_PARTIAL_SIGNATURE",
                "operator_id": op_id,
            }

        seen_serials.add(serial)
        valid_signers.append(
            {
                "operator_id": op_id,
                "host_os": entry["host_os"],
                "hardware_serial": serial,
                "keyid": entry["keyid"],
            }
        )

    if len(valid_signers) < int(threshold):
        return {
            "ok": False,
            "error_code": "QUORUM_THRESHOLD_NOT_MET",
            "valid_count": len(valid_signers),
            "threshold": int(threshold),
        }

    bundle_sha256 = hashlib.sha256(
        _canonical_json({"proposal": proposal, "signers": valid_signers})
    ).hexdigest()

    return {
        "ok": True,
        "transaction_id": proposal["transaction_id"],
        "valid_signers": valid_signers,
        "valid_count": len(valid_signers),
        "threshold": int(threshold),
        "bundle_sha256": bundle_sha256,
    }


def sync_emergency_cutover_airgap(
    *,
    cutover_epoch: int,
    transaction_id: str,
    bundle_sha256: str,
    revoked_serials: List[str],
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
) -> Dict[str, Any]:
    """Transport compact quorum-signed emergency cutover + revocation receipt over Fountain-QR / Acoustic-FSK."""
    receipt = {
        "schema": V560_RECEIPT_SCHEMA,
        "cutover_epoch": int(cutover_epoch),
        "transaction_id": transaction_id,
        "bundle_sha256": bundle_sha256,
        "revoked_serials": sorted(revoked_serials),
    }
    payload_bytes = _canonical_json(receipt)

    if not simulate_optical_jam:
        enc = FountainQREncoder(payload_bytes, block_size=48)
        stream = enc.generate_stream(overhead=3.5)
        dec = FountainQRDecoder()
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


def render_v560_prometheus_metrics(result: Dict[str, Any]) -> str:
    gates = result.get("security_gates", {})
    blocked = sum(1 for v in gates.values() if bool(v))
    chains = result.get("ledger_chains", {})
    airgap = result.get("airgap_sync", {})
    rev = result.get("device_revocation", {})
    cut = result.get("emergency_cutover", {})
    lines = [
        "# HELP kdn_v560_quorum_cutover_ok Whether the v5.6.0 hardware-attested quorum emergency cutover & revocation sync succeeded (1=ok).",
        "# TYPE kdn_v560_quorum_cutover_ok gauge",
        f"kdn_v560_quorum_cutover_ok {1 if result.get('ok') else 0}",
        "# HELP kdn_v560_active_hardware_signers Count of currently active non-revoked hardware operators in the SQLite roster.",
        "# TYPE kdn_v560_active_hardware_signers gauge",
        f"kdn_v560_active_hardware_signers {int(result.get('active_hardware_signers', 0))}",
        "# HELP kdn_v560_revoked_hardware_devices Count of quorum-revoked compromised hardware serials.",
        "# TYPE kdn_v560_revoked_hardware_devices gauge",
        f"kdn_v560_revoked_hardware_devices {len(rev.get('revoked_serials', []))}",
        "# HELP kdn_v560_cutover_quorum_signers Count of distinct hardware operators that signed the emergency cutover.",
        "# TYPE kdn_v560_cutover_quorum_signers gauge",
        f"kdn_v560_cutover_quorum_signers {int(cut.get('valid_count', 0))}",
        "# HELP kdn_v560_security_gates_blocked_total Count of fail-closed quorum cutover and revocation attacks blocked.",
        "# TYPE kdn_v560_security_gates_blocked_total gauge",
        f"kdn_v560_security_gates_blocked_total {blocked}",
        "# HELP kdn_v560_ledger_chains_valid Whether all 3 WAL-mode SQLite SHA-256 hash chains verified cleanly (1=valid).",
        "# TYPE kdn_v560_ledger_chains_valid gauge",
        f"kdn_v560_ledger_chains_valid {1 if chains.get('all_ok') else 0}",
        "# HELP kdn_v560_airgap_failover_active Whether air-gap cutover sync failed over from Fountain-QR optical to Acoustic-FSK WAV (1=yes).",
        "# TYPE kdn_v560_airgap_failover_active gauge",
        f"kdn_v560_airgap_failover_active {1 if airgap.get('failover_triggered') else 0}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v560_prometheus_metrics() -> str:
    global _LAST_V560_METRICS
    if not _LAST_V560_METRICS:
        run_v560_quorum_emergency_cutover(simulate_optical_jam=False)
    return _LAST_V560_METRICS


async def run_v560_quorum_emergency_cutover_async(
    *,
    cutover_epoch: int = 5,
    target_asn: str = "AS197207-MCI",
    carrier_plan: str = "vaydns-tcp53-fallback+xhttp-dual",
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
    threshold: int = 2,
) -> Dict[str, Any]:
    """Run end-to-end v5.6.0 hardware-attested quorum emergency cutover, compromised-device
    revocation, air-gap receipt sync, and 5 fail-closed security proofs.
    """
    global _LAST_V560_METRICS
    t0 = time.monotonic()

    # 1. Bootstrap 3 hardware-attested operators (Windows TPM2, Linux YubiKey PIV, Rooted Android StrongBox)
    win_ca = provision_hardware_attestation_ca("windows_tpm2_cng")
    lin_ca = provision_hardware_attestation_ca("yubikey_piv_f9")
    and_ca = provision_hardware_attestation_ca("android_strongbox")
    pinned_roots = {
        "windows_tpm2_cng": [win_ca["root_cert_pem"]],
        "yubikey_piv_f9": [lin_ca["root_cert_pem"]],
        "android_strongbox": [and_ca["root_cert_pem"]],
    }
    kit_signer = generate_operator_keypair("kdn-v560-kit-signer")
    kit = build_epoch_operator_kit_zip(
        kit_epoch=1,
        signing_keypair=kit_signer,
        pinned_roots=pinned_roots,
    )

    with tempfile.TemporaryDirectory(prefix="kdn_v560_") as tmpdir:
        db_path = str(Path(tmpdir) / "quorum_cutover_roster.sqlite3")
        store = QuorumCutoverRosterStore(db_path)
        try:
            for host_os in ("windows", "linux", "android-root"):
                imp = import_and_stage_operator_kit(
                    host_os=host_os,
                    zip_bytes=kit["zip_bytes"],
                    pinned_pubkey_pem=kit_signer["public_key_pem"],
                    store=store,
                )
                assert imp["ok"]

            enroll_nonce = "kdn-v560-enroll-init"
            op_win = generate_operator_keypair("op-win-tpm2")
            op_lin = generate_operator_keypair("op-lin-yk9c")
            op_and = generate_operator_keypair("op-and-sb")

            att_win = mint_hardware_attestation_chain(
                win_ca, op_win["public_key_pem"], enroll_nonce,
                windows_non_exportable=True, windows_ekcert_verified=True,
            )
            att_lin = mint_hardware_attestation_chain(
                lin_ca, op_lin["public_key_pem"], enroll_nonce,
                slot_or_alias="9c", firmware_version=(5, 7, 4), serial_number=29481022,
                pin_policy=PIV_PIN_ONCE, touch_policy=PIV_TOUCH_ALWAYS,
            )
            att_and = mint_hardware_attestation_chain(
                and_ca, op_and["public_key_pem"], enroll_nonce,
                android_security_level=ANDROID_SL_STRONGBOX,
                android_device_locked=False, android_user_presence_required=True,
            )

            e_win = enroll_hardware_device_to_roster(
                operator_id="op-win-tpm2", host_os="windows", hardware_serial="TPM2-EK-WIN-001",
                keypair=op_win, attestation_bundle=att_win, ceremony_nonce=enroll_nonce,
                pinned_roots=pinned_roots, kit_epoch=1, store=store,
            )
            e_lin = enroll_hardware_device_to_roster(
                operator_id="op-lin-yk9c", host_os="linux", hardware_serial="YK5-29481022",
                keypair=op_lin, attestation_bundle=att_lin, ceremony_nonce=enroll_nonce,
                pinned_roots=pinned_roots, kit_epoch=1, store=store,
            )
            e_and = enroll_hardware_device_to_roster(
                operator_id="op-and-sb", host_os="android-root", hardware_serial="ANDROID-SB-9941",
                keypair=op_and, attestation_bundle=att_and, ceremony_nonce=enroll_nonce,
                pinned_roots=pinned_roots, kit_epoch=1, store=store,
            )
            assert e_win["ok"] and e_lin["ok"] and e_and["ok"]

            store.register_operator_pubkey("op-win-tpm2", "TPM2-EK-WIN-001", op_win["public_key_pem"])
            store.register_operator_pubkey("op-lin-yk9c", "YK5-29481022", op_lin["public_key_pem"])
            store.register_operator_pubkey("op-and-sb", "ANDROID-SB-9941", op_and["public_key_pem"])

            now = time.time()
            # 2. Quorum-signed emergency revocation of compromised Linux YubiKey (signed by Windows TPM2 + Android StrongBox)
            rev_txn = f"REV-{cutover_epoch}-YK5-29481022"
            rev_proposal = {
                "schema": V560_SCHEMA_VERSION,
                "action": "REVOKE_COMPROMISED_HARDWARE_DEVICE",
                "transaction_id": rev_txn,
                "revocation_epoch": int(cutover_epoch),
                "target_operator_id": "op-lin-yk9c",
                "target_hardware_serial": "YK5-29481022",
                "reason": "PHYSICAL_TOKEN_STOLEN_OR_COMPROMISED",
                "expires_at": int(now + 600),
            }
            rev_sigs = [
                sign_proposal_with_hardware_operator(
                    operator_id="op-win-tpm2", hardware_serial="TPM2-EK-WIN-001",
                    keypair=op_win, proposal=rev_proposal, domain=DOMAIN_DEVICE_REVOCATION,
                ),
                sign_proposal_with_hardware_operator(
                    operator_id="op-and-sb", hardware_serial="ANDROID-SB-9941",
                    keypair=op_and, proposal=rev_proposal, domain=DOMAIN_DEVICE_REVOCATION,
                ),
            ]
            rev_agg = aggregate_hardware_quorum_signatures(
                proposal=rev_proposal,
                partial_signatures=rev_sigs,
                store=store,
                threshold=threshold,
                domain=DOMAIN_DEVICE_REVOCATION,
                now_ts=now,
                enforce_cutover_epoch=False,
            )
            assert rev_agg["ok"]
            rev_rec = store.append_revocation(
                hardware_serial="YK5-29481022",
                operator_id="op-lin-yk9c",
                leaf_cert_sha256=e_lin["leaf_cert_sha256"],
                reason="PHYSICAL_TOKEN_STOLEN_OR_COMPROMISED",
                revocation_epoch=cutover_epoch,
                quorum_signers=[s["operator_id"] for s in rev_agg["valid_signers"]],
            )

            # 3. Quorum-signed emergency carrier cutover (signed by remaining 2 active hardware operators)
            cut_txn = f"CUTOVER-EP{cutover_epoch}-{target_asn}"
            cut_proposal = build_emergency_cutover_proposal(
                cutover_epoch=cutover_epoch,
                transaction_id=cut_txn,
                target_asn=target_asn,
                carrier_plan=carrier_plan,
                ceremony_nonce=f"nonce-ep-{cutover_epoch}",
                expires_at=now + 600,
            )
            cut_sigs = [
                sign_proposal_with_hardware_operator(
                    operator_id="op-win-tpm2", hardware_serial="TPM2-EK-WIN-001",
                    keypair=op_win, proposal=cut_proposal, domain=DOMAIN_EMERGENCY_CUTOVER,
                ),
                sign_proposal_with_hardware_operator(
                    operator_id="op-and-sb", hardware_serial="ANDROID-SB-9941",
                    keypair=op_and, proposal=cut_proposal, domain=DOMAIN_EMERGENCY_CUTOVER,
                ),
            ]
            cut_agg = aggregate_hardware_quorum_signatures(
                proposal=cut_proposal,
                partial_signatures=cut_sigs,
                store=store,
                threshold=threshold,
                domain=DOMAIN_EMERGENCY_CUTOVER,
                now_ts=now,
                enforce_cutover_epoch=True,
            )
            assert cut_agg["ok"]
            cut_rec = store.append_cutover(
                cutover_epoch=cutover_epoch,
                transaction_id=cut_txn,
                target_asn=target_asn,
                carrier_plan=carrier_plan,
                quorum_signers=[s["operator_id"] for s in cut_agg["valid_signers"]],
                bundle_sha256=cut_agg["bundle_sha256"],
            )

            # 4. Sync quorum-signed cutover + revocation receipt over Fountain-QR (or Acoustic-FSK failover)
            revoked_list = sorted(store.get_revoked_serials())
            airgap_sync = sync_emergency_cutover_airgap(
                cutover_epoch=cutover_epoch,
                transaction_id=cut_txn,
                bundle_sha256=cut_agg["bundle_sha256"],
                revoked_serials=revoked_list,
                simulate_optical_jam=simulate_optical_jam,
                acoustic_profile=acoustic_profile,
            )

            # 5. Prove 5 fail-closed quorum cutover & revocation security gates
            next_prop = build_emergency_cutover_proposal(
                cutover_epoch=cutover_epoch + 1,
                transaction_id=f"CUTOVER-EP{cutover_epoch + 1}-TEST",
                target_asn=target_asn,
                carrier_plan=carrier_plan,
                ceremony_nonce=f"nonce-ep-{cutover_epoch + 1}",
                expires_at=now + 600,
            )

            # Gate 1: Revoked Linux YubiKey tries to co-sign next cutover
            atk_revoked = aggregate_hardware_quorum_signatures(
                proposal=next_prop,
                partial_signatures=[
                    sign_proposal_with_hardware_operator(
                        operator_id="op-lin-yk9c", hardware_serial="YK5-29481022",
                        keypair=op_lin, proposal=next_prop,
                    ),
                    sign_proposal_with_hardware_operator(
                        operator_id="op-win-tpm2", hardware_serial="TPM2-EK-WIN-001",
                        keypair=op_win, proposal=next_prop,
                    ),
                ],
                store=store, threshold=threshold, now_ts=now,
            )

            # Gate 2: Unenrolled rogue Ed25519 signer
            op_rogue = generate_operator_keypair("op-rogue-external")
            atk_rogue = aggregate_hardware_quorum_signatures(
                proposal=next_prop,
                partial_signatures=[
                    sign_proposal_with_hardware_operator(
                        operator_id="op-rogue-external", hardware_serial="ROGUE-9999",
                        keypair=op_rogue, proposal=next_prop,
                    ),
                    sign_proposal_with_hardware_operator(
                        operator_id="op-win-tpm2", hardware_serial="TPM2-EK-WIN-001",
                        keypair=op_win, proposal=next_prop,
                    ),
                ],
                store=store, threshold=threshold, now_ts=now,
            )

            # Gate 3: Duplicate hardware serial quorum stuffing
            win_sig = sign_proposal_with_hardware_operator(
                operator_id="op-win-tpm2", hardware_serial="TPM2-EK-WIN-001",
                keypair=op_win, proposal=next_prop,
            )
            atk_dup_serial = aggregate_hardware_quorum_signatures(
                proposal=next_prop,
                partial_signatures=[win_sig, dict(win_sig)],
                store=store, threshold=threshold, now_ts=now,
            )

            # Gate 4: Replaying stale/equal cutover_epoch
            atk_rollback = aggregate_hardware_quorum_signatures(
                proposal=cut_proposal,
                partial_signatures=cut_sigs,
                store=store, threshold=threshold, now_ts=now,
            )

            # Gate 5: Expired ceremony or mismatched transaction_id
            expired_prop = build_emergency_cutover_proposal(
                cutover_epoch=cutover_epoch + 2,
                transaction_id=f"CUTOVER-EP{cutover_epoch + 2}-EXPIRED",
                target_asn=target_asn,
                carrier_plan=carrier_plan,
                ceremony_nonce="nonce-expired",
                expires_at=now - 10,
            )
            atk_expired = aggregate_hardware_quorum_signatures(
                proposal=expired_prop,
                partial_signatures=[
                    sign_proposal_with_hardware_operator(
                        operator_id="op-win-tpm2", hardware_serial="TPM2-EK-WIN-001",
                        keypair=op_win, proposal=expired_prop,
                    ),
                    sign_proposal_with_hardware_operator(
                        operator_id="op-and-sb", hardware_serial="ANDROID-SB-9941",
                        keypair=op_and, proposal=expired_prop,
                    ),
                ],
                store=store, threshold=threshold, now_ts=now,
            )

            chains = store.verify_all_chains()
            active_roster = store.get_active_hardware_roster()
            active_count = sum(1 for v in active_roster.values() if not v["revoked"])
        finally:
            store.close()

    security_gates = {
        "revoked_hardware_signer_blocked": (not atk_revoked["ok"])
        and atk_revoked.get("error_code") == "REVOKED_HARDWARE_SIGNER_BLOCKED",
        "unenrolled_rogue_signer_blocked": (not atk_rogue["ok"])
        and atk_rogue.get("error_code") == "UNENROLLED_ROGUE_SIGNER_BLOCKED",
        "duplicate_serial_quorum_stuffing_blocked": (not atk_dup_serial["ok"])
        and atk_dup_serial.get("error_code") == "DUPLICATE_SERIAL_QUORUM_STUFFING_BLOCKED",
        "cutover_epoch_rollback_blocked": (not atk_rollback["ok"])
        and atk_rollback.get("error_code") == "CUTOVER_EPOCH_ROLLBACK_BLOCKED",
        "expired_or_mismatched_txn_rejected": (not atk_expired["ok"])
        and atk_expired.get("error_code") == "EXPIRED_OR_MISMATCHED_TXN_REJECTED",
    }

    ok = bool(
        rev_agg["ok"]
        and cut_agg["ok"]
        and airgap_sync.get("ok")
        and chains["all_ok"]
        and all(security_gates.values())
        and active_count >= int(threshold)
    )

    result: Dict[str, Any] = {
        "ok": ok,
        "schema": V560_SCHEMA_VERSION,
        "version": kdn.__version__,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "cutover_epoch": int(cutover_epoch),
        "target_asn": target_asn,
        "carrier_plan": carrier_plan,
        "active_hardware_signers": active_count,
        "device_revocation": {
            "ok": rev_agg["ok"],
            "transaction_id": rev_txn,
            "revoked_serials": revoked_list,
            "row_hash": rev_rec["row_hash"],
            "quorum_signers": [s["operator_id"] for s in rev_agg["valid_signers"]],
        },
        "emergency_cutover": {
            "ok": cut_agg["ok"],
            "transaction_id": cut_txn,
            "valid_count": cut_agg["valid_count"],
            "threshold": int(threshold),
            "bundle_sha256": cut_agg["bundle_sha256"],
            "row_hash": cut_rec["row_hash"],
            "quorum_signers": cut_agg["valid_signers"],
        },
        "airgap_sync": airgap_sync,
        "ledger_chains": chains,
        "security_gates": security_gates,
    }
    prom = render_v560_prometheus_metrics(result)
    result["prometheus_metrics"] = prom
    _LAST_V560_METRICS = prom
    return result


def run_v560_quorum_emergency_cutover(
    *,
    cutover_epoch: int = 5,
    target_asn: str = "AS197207-MCI",
    carrier_plan: str = "vaydns-tcp53-fallback+xhttp-dual",
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
    threshold: int = 2,
) -> Dict[str, Any]:
    return asyncio.run(
        run_v560_quorum_emergency_cutover_async(
            cutover_epoch=cutover_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_optical_jam=simulate_optical_jam,
            acoustic_profile=acoustic_profile,
            threshold=threshold,
        )
    )


__all__ = [
    "V560_SCHEMA_VERSION",
    "V560_RECEIPT_SCHEMA",
    "DOMAIN_EMERGENCY_CUTOVER",
    "DOMAIN_DEVICE_REVOCATION",
    "QuorumCutoverRosterStore",
    "build_emergency_cutover_proposal",
    "sign_proposal_with_hardware_operator",
    "aggregate_hardware_quorum_signatures",
    "sync_emergency_cutover_airgap",
    "render_v560_prometheus_metrics",
    "get_last_v560_prometheus_metrics",
    "run_v560_quorum_emergency_cutover_async",
    "run_v560_quorum_emergency_cutover",
]
