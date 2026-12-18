"""
Project KDN v6.1.0 — Air-Gapped SLSA Release Attestation Verifier & Multi-OS
Watchdog Field-Import Gate (`kdn.platforms.v610_airgap_slsa_field_importer`)
============================================================================

Closes the operational loop between the v6.0.0 Autonomous Blackout Control-Plane
Meta-Certifier (which produces Ed25519-signed SLSA Provenance v1.0 / in-toto v1
DSSE release attestations over v5.9.0 multi-OS watchdog bundles) and offline
field devices operating inside a total national internet blackout.

Design grounded in 2026 air-gapped supply-chain & covert OOB practices:
  - Single-parse DSSEv1 PAE verification: verifies Ed25519 signature over the
    canonical Pre-Authentication Encoding before parsing the in-toto payload
    once, preventing parser-differential attacks.
  - Pinned Trusted-Root & Offline Revocation Discipline: verifies against an
    offline pinned Ed25519 trusted root and checks a local key-revocation list
    without any live network calls or ignore-verification flags.
  - Anti-Rollback Monotonic Epoch Store: persists/tracks `last_staged_epoch`
    per edge device and blocks stale or replayed release attestations
    (`cutover_epoch <= last_staged_epoch`).
  - Covert Air-Gap Capsule Transfer: transports the zlib-compressed DSSE
    attestation capsule across an air gap via drop-tolerant Fountain-QR optical
    droplets (`FountainQREncoder`/`FountainQRDecoder`), automatically failing
    over to `AcousticFSKModem` WAV audio frames when optical jamming or mixed-
    session droplet corruption is detected.
  - Strict Multi-OS Scope: binds SHA-256 digests for all three supported KDN
    field targets — **Rooted Android (`su` Magisk/KernelSU)**, **Linux
    (`systemd` + `nftables`)**, and **Windows (Task Scheduler 1.2 + WinDivert
    2.2)** — and synthesizes per-OS atomic staging plans.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import time
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


REQUIRED_OS_TARGETS: Tuple[str, ...] = ("android-root", "linux", "windows")

_OS_STAGING_SPECS: Dict[str, Dict[str, str]] = {
    "android-root": {
        "os_label": "Rooted Android (su Magisk/KernelSU)",
        "staging_dir": "/data/adb/modules/kdn_watchdog/staged",
        "bundle_filename": "kdn_v590_android-root.zip",
        "apply_command": (
            "su -c 'sh /data/adb/modules/kdn_watchdog/staged/apply_cutover.sh "
            "--verify-sha256'"
        ),
        "health_check": "su -c 'pidof kdn-watchdog && iptables -t nat -L KDN_BYPASS -n'",
    },
    "linux": {
        "os_label": "Linux (systemd + nftables)",
        "staging_dir": "/var/lib/kdn/watchdog/staged",
        "bundle_filename": "kdn_v590_linux.zip",
        "apply_command": (
            "systemctl stop kdn-watchdog.service && "
            "nft -f /var/lib/kdn/watchdog/staged/kdn_killswitch.nft && "
            "systemctl restart kdn-watchdog.service"
        ),
        "health_check": "systemctl is-active kdn-watchdog.service && nft list table inet kdn",
    },
    "windows": {
        "os_label": "Windows (Task Scheduler 1.2 + WinDivert 2.2)",
        "staging_dir": r"C:\ProgramData\KDN\Watchdog\Staged",
        "bundle_filename": "kdn_v590_windows.zip",
        "apply_command": (
            r"schtasks /Run /TN \KDN\WatchdogStageCutover && "
            r"sc query WinDivert"
        ),
        "health_check": (
            r"schtasks /Query /TN \KDN\WatchdogCutover /FO LIST && "
            r"sc query WinDivert"
        ),
    },
}

_LAST_V610_PROMETHEUS_METRICS: str = (
    "# HELP kdn_v610_field_import_ok Whether the last v6.1.0 air-gapped SLSA field import succeeded (1=yes, 0=no)\n"
    "# TYPE kdn_v610_field_import_ok gauge\n"
    "kdn_v610_field_import_ok 0\n"
)


@dataclass
class EdgeEpochStore:
    """In-memory monotonic anti-rollback epoch store for offline field nodes."""

    last_staged_epoch: int = 0
    staged_history: List[Dict[str, Any]] = field(default_factory=list)

    def check_monotonic(self, incoming_epoch: int) -> Tuple[bool, str]:
        if incoming_epoch <= self.last_staged_epoch:
            return (
                False,
                f"epoch_rollback_blocked: incoming={incoming_epoch} <= last_staged={self.last_staged_epoch}",
            )
        return True, "ok"

    def commit(self, incoming_epoch: int, envelope_sha256: str) -> None:
        self.last_staged_epoch = incoming_epoch
        self.staged_history.append(
            {
                "cutover_epoch": incoming_epoch,
                "envelope_sha256": envelope_sha256,
            }
        )


def _canonical_json_bytes(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _extract_bundle_subjects(statement: Dict[str, Any]) -> Dict[str, str]:
    """Extract `os_target -> sha256` from the in-toto statement's `subject[]` list."""
    out: Dict[str, str] = {}
    for subj in statement.get("subject", []):
        name = str(subj.get("name", ""))
        digest = str(subj.get("digest", {}).get("sha256", ""))
        if name.startswith("bundle:") and digest:
            parts = name.split(":")
            if len(parts) >= 2:
                out[parts[1]] = digest
    return out


def transport_envelope_airgap(
    envelope: Dict[str, Any],
    *,
    simulate_optical_jam: bool = False,
    optical_drop_every_n: int = 5,
    inject_mixed_session_corruption: bool = False,
    allow_acoustic_failover: bool = True,
) -> Dict[str, Any]:
    """
    Transport a DSSE release attestation envelope across an air gap using
    drop-tolerant Fountain-QR optical droplets, with automatic failover to
    Acoustic-FSK WAV audio frames if optical transport is jammed or corrupted.
    """
    from kdn.carriers.oob_rendezvous import (
        AcousticFSKModem,
        FountainQRDecoder,
        FountainQREncoder,
    )

    raw_json = _canonical_json_bytes(envelope)
    compressed = zlib.compress(raw_json, level=9)
    capsule_sha256 = hashlib.sha256(compressed).hexdigest()

    optical_attempted = not simulate_optical_jam
    optical_ok = False
    optical_error: Optional[str] = None
    optical_droplets_emitted = 0
    optical_droplets_received = 0

    if optical_attempted:
        encoder = FountainQREncoder(compressed, block_size=96)
        stream = encoder.generate_stream(overhead=2.8)
        optical_droplets_emitted = len(stream)

        # Simulate realistic camera frame drops (e.g. every Nth QR frame missed)
        received: List[str] = []
        for idx, uri in enumerate(stream):
            if optical_drop_every_n > 1 and (idx + 1) % optical_drop_every_n == 0:
                continue
            received.append(uri)

        if inject_mixed_session_corruption:
            # Corrupt the session tag and CRC of incoming droplets to simulate
            # an adversary injecting mixed-session or spoofed optical frames.
            corrupted: List[str] = []
            for idx, uri in enumerate(received):
                if idx % 2 == 0:
                    corrupted.append(uri.replace("kdn-qr://v1/", "kdn-qr://v1/evil9999/", 1))
                else:
                    corrupted.append(uri[:-4] + "0000")
            received = corrupted

        optical_droplets_received = len(received)
        decoder = FountainQRDecoder(expected_sha256=capsule_sha256)
        try:
            for uri in received:
                status = decoder.feed_uri(uri)
                if status.get("complete"):
                    break
            reconstructed = decoder.reconstruct()
            if hashlib.sha256(reconstructed).hexdigest() == capsule_sha256:
                recovered_envelope = json.loads(zlib.decompress(reconstructed).decode("utf-8"))
                optical_ok = True
                return {
                    "ok": True,
                    "channel_used": "fountain_qr_optical",
                    "acoustic_failover": False,
                    "raw_bytes": len(raw_json),
                    "compressed_bytes": len(compressed),
                    "capsule_sha256": capsule_sha256,
                    "optical_droplets_emitted": optical_droplets_emitted,
                    "optical_droplets_received": optical_droplets_received,
                    "optical_error": None,
                    "acoustic_frames": 0,
                    "recovered_envelope": recovered_envelope,
                }
            optical_error = "optical_sha256_mismatch"
        except Exception as exc:
            optical_error = f"optical_decode_failed:{exc}"
    else:
        optical_error = "optical_channel_jammed"

    if not allow_acoustic_failover:
        return {
            "ok": False,
            "channel_used": "fountain_qr_optical",
            "acoustic_failover": False,
            "raw_bytes": len(raw_json),
            "compressed_bytes": len(compressed),
            "capsule_sha256": capsule_sha256,
            "optical_droplets_emitted": optical_droplets_emitted,
            "optical_droplets_received": optical_droplets_received,
            "optical_error": optical_error,
            "acoustic_frames": 0,
            "recovered_envelope": None,
        }

    # Automatic failover to Acoustic-FSK WAV audio modem
    modem = AcousticFSKModem(profile="audible")
    frames = modem.packetize(compressed, msg_id=61)
    demod_frames: List[bytes] = []
    total_wav_bytes = 0
    for idx, frame in enumerate(frames):
        wav = modem.modulate_frame_to_wav(frame, noise_stddev=0.01, seed=610 + idx)
        total_wav_bytes += len(wav)
        demod_frames.append(modem.demodulate_wav_to_frame(wav))

    unpacked, meta = modem.unpack_frames(demod_frames)
    if hashlib.sha256(unpacked).hexdigest() != capsule_sha256:
        return {
            "ok": False,
            "channel_used": "acoustic_fsk_wav",
            "acoustic_failover": True,
            "raw_bytes": len(raw_json),
            "compressed_bytes": len(compressed),
            "capsule_sha256": capsule_sha256,
            "optical_droplets_emitted": optical_droplets_emitted,
            "optical_droplets_received": optical_droplets_received,
            "optical_error": optical_error,
            "acoustic_frames": len(frames),
            "acoustic_wav_bytes": total_wav_bytes,
            "acoustic_meta": meta,
            "recovered_envelope": None,
        }

    recovered_envelope = json.loads(zlib.decompress(unpacked).decode("utf-8"))
    return {
        "ok": True,
        "channel_used": "acoustic_fsk_wav",
        "acoustic_failover": True,
        "raw_bytes": len(raw_json),
        "compressed_bytes": len(compressed),
        "capsule_sha256": capsule_sha256,
        "optical_droplets_emitted": optical_droplets_emitted,
        "optical_droplets_received": optical_droplets_received,
        "optical_error": optical_error,
        "acoustic_frames": len(frames),
        "acoustic_wav_bytes": total_wav_bytes,
        "acoustic_meta": meta,
        "recovered_envelope": recovered_envelope,
    }


def verify_airgap_slsa_field_import(
    envelope: Dict[str, Any],
    *,
    trusted_pubkeys_hex: Sequence[str],
    observed_bundle_digests: Dict[str, str],
    epoch_store: EdgeEpochStore,
    revoked_keyids: Sequence[str] = (),
    commit_epoch: bool = True,
) -> Dict[str, Any]:
    """
    Fail-closed offline field verifier for a transported v6.0.0 SLSA/in-toto
    DSSE release attestation envelope and local v5.9.0 OS watchdog bundles.
    """
    from kdn.probe.v600_control_plane_meta_certifier import (
        verify_v600_release_attestation,
    )

    sigs = envelope.get("signatures") or []
    if not sigs:
        return {"ok": False, "reason": "missing_dsse_signatures", "staged_targets": []}

    signer_keyid = str(sigs[0].get("keyid", ""))
    signer_pubkey_hex = str(sigs[0].get("pubkey_hex", ""))

    # 1. Offline revocation check (before accepting any signature)
    if signer_keyid in set(revoked_keyids):
        return {
            "ok": False,
            "reason": f"revoked_certifier_key:{signer_keyid}",
            "signer_keyid": signer_keyid,
            "staged_targets": [],
        }

    # 2. Pinned trusted-root key check
    trusted_set = {k.lower() for k in trusted_pubkeys_hex}
    if signer_pubkey_hex.lower() not in trusted_set:
        return {
            "ok": False,
            "reason": f"untrusted_certifier_key:{signer_keyid}",
            "signer_keyid": signer_keyid,
            "staged_targets": [],
        }

    # 3. Single-parse DSSEv1 PAE Ed25519 signature verification
    dsse_res = verify_v600_release_attestation(
        envelope,
        expected_pubkey_hex=signer_pubkey_hex,
    )
    if not dsse_res.get("verified"):
        reasons = dsse_res.get("reasons") or ["unknown"]
        return {
            "ok": False,
            "reason": f"dsse_verification_failed:{','.join(str(r) for r in reasons)}",
            "signer_keyid": signer_keyid,
            "staged_targets": [],
        }

    # 4. Decode the verified payload bytes exactly once
    payload_bytes = base64.b64decode(envelope["payload_b64"])
    statement = json.loads(payload_bytes.decode("utf-8"))
    ext_params = (
        statement.get("predicate", {})
        .get("buildDefinition", {})
        .get("externalParameters", {})
    )
    incoming_epoch = int(ext_params.get("cutover_epoch", 0))
    target_asn = str(ext_params.get("target_asn", ""))
    carrier_plan = str(ext_params.get("carrier_plan", ""))

    # 5. Anti-rollback monotonic local epoch check
    mono_ok, mono_reason = epoch_store.check_monotonic(incoming_epoch)
    if not mono_ok:
        return {
            "ok": False,
            "reason": mono_reason,
            "signer_keyid": signer_keyid,
            "cutover_epoch": incoming_epoch,
            "staged_targets": [],
        }

    # 6. Subject SHA-256 binding check across all 3 required OS targets
    attested_bundles = _extract_bundle_subjects(statement)
    for os_target in REQUIRED_OS_TARGETS:
        expected_sha = attested_bundles.get(os_target)
        observed_sha = observed_bundle_digests.get(os_target)
        if not expected_sha or not observed_sha or expected_sha != observed_sha:
            return {
                "ok": False,
                "reason": (
                    f"subject_digest_mismatch:{os_target}:"
                    f"expected={expected_sha or 'missing'}:"
                    f"observed={observed_sha or 'missing'}"
                ),
                "signer_keyid": signer_keyid,
                "cutover_epoch": incoming_epoch,
                "staged_targets": [],
            }

    # 7. Commit monotonic epoch watermark and synthesize multi-OS staging plans
    env_sha256 = hashlib.sha256(_canonical_json_bytes(envelope)).hexdigest()
    if commit_epoch:
        epoch_store.commit(incoming_epoch, env_sha256)

    staging_plans: Dict[str, Dict[str, Any]] = {}
    for os_target in REQUIRED_OS_TARGETS:
        spec = _OS_STAGING_SPECS[os_target]
        staging_plans[os_target] = {
            "os_target": os_target,
            "os_label": spec["os_label"],
            "bundle_filename": spec["bundle_filename"],
            "verified_sha256": attested_bundles[os_target],
            "staging_dir": spec["staging_dir"],
            "apply_command": spec["apply_command"],
            "health_check": spec["health_check"],
            "cutover_epoch": incoming_epoch,
            "target_asn": target_asn,
            "carrier_plan": carrier_plan,
        }

    return {
        "ok": True,
        "reason": "verified_and_staged",
        "signer_keyid": signer_keyid,
        "signer_pubkey_hex": signer_pubkey_hex,
        "cutover_epoch": incoming_epoch,
        "target_asn": target_asn,
        "carrier_plan": carrier_plan,
        "envelope_sha256": env_sha256,
        "staged_targets": list(REQUIRED_OS_TARGETS),
        "staging_plans": staging_plans,
    }


def _sign_envelope_with_foreign_key(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Re-sign a DSSE envelope with a freshly generated untrusted Ed25519 key."""
    rogue_priv = Ed25519PrivateKey.generate()
    rogue_pub_hex = rogue_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    rogue_keyid = f"ed25519:{rogue_pub_hex[:16]}"

    payload_type = str(envelope["payloadType"])
    payload_bytes = base64.b64decode(envelope["payload_b64"])
    pae = (
        f"DSSEv1 {len(payload_type)} {payload_type} {len(payload_bytes)} ".encode("utf-8")
        + payload_bytes
    )
    sig_hex = rogue_priv.sign(pae).hex()

    tampered = copy.deepcopy(envelope)
    tampered["signatures"] = [
        {
            "keyid": rogue_keyid,
            "pubkey_hex": rogue_pub_hex,
            "sig_hex": sig_hex,
        }
    ]
    return tampered


def format_v610_prometheus_metrics(report: Dict[str, Any]) -> str:
    """Export Prometheus 0.0.4 exposition text for the v6.1.0 field importer."""
    ok_val = 1 if report.get("ok") else 0
    acoustic_val = 1 if report.get("airgap_transport", {}).get("acoustic_failover") else 0
    gates = report.get("security_gates", {})
    blocked_total = sum(1 for g in gates.values() if isinstance(g, dict) and g.get("blocked"))
    staged_count = len(report.get("field_verification", {}).get("staged_targets", []))
    duration_ms = float(report.get("duration_ms", 0.0))

    lines = [
        "# HELP kdn_v610_field_import_ok Whether the v6.1.0 air-gapped SLSA field import passed (1=yes, 0=no)",
        "# TYPE kdn_v610_field_import_ok gauge",
        f"kdn_v610_field_import_ok {ok_val}",
        "# HELP kdn_v610_airgap_channel_acoustic_failover Whether air-gap transport failed over to Acoustic-FSK WAV (1=yes, 0=no)",
        "# TYPE kdn_v610_airgap_channel_acoustic_failover gauge",
        f"kdn_v610_airgap_channel_acoustic_failover {acoustic_val}",
        "# HELP kdn_v610_security_gates_blocked_total Count of adversarial field-import security gates enforced and blocked",
        "# TYPE kdn_v610_security_gates_blocked_total gauge",
        f"kdn_v610_security_gates_blocked_total {blocked_total}",
        "# HELP kdn_v610_staged_os_targets Number of verified OS watchdog targets staged (Windows, Linux, Rooted Android)",
        "# TYPE kdn_v610_staged_os_targets gauge",
        f"kdn_v610_staged_os_targets {staged_count}",
        "# HELP kdn_v610_import_duration_ms End-to-end air-gapped SLSA field-import and adversarial gate duration in ms",
        "# TYPE kdn_v610_import_duration_ms gauge",
        f"kdn_v610_import_duration_ms {duration_ms:.2f}",
        "",
    ]
    return "\n".join(lines)


def get_last_v610_prometheus_metrics() -> str:
    return _LAST_V610_PROMETHEUS_METRICS


async def run_v610_airgap_slsa_field_importer_async(
    *,
    cutover_epoch: int = 10,
    revocation_epoch: int = 6,
    initial_device_epoch: int = 9,
    target_asn: str = "AS197207-MCI",
    carrier_plan: str = "vaydns-tcp53-fallback+xhttp-dual",
    simulate_optical_jam: bool = False,
    threshold: int = 2,
) -> Dict[str, Any]:
    """
    End-to-end v6.1.0 Air-Gapped SLSA Release Attestation Verifier & Multi-OS
    Watchdog Field-Import Gate:
      1. Generates a live v6.0.0 Ed25519-signed SLSA/in-toto DSSE release
         attestation envelope over v5.9.0 Windows, Linux, and Rooted Android
         watchdog bundles.
      2. Transports the compressed DSSE capsule across an air gap via
         Fountain-QR optical droplets (or Acoustic-FSK WAV failover when
         `simulate_optical_jam=True`).
      3. Runs fail-closed offline verification against the pinned trusted root,
         revocation list, monotonic local `EdgeEpochStore`, and OS bundle
         SHA-256 subject bindings, producing per-OS staging plans.
      4. Executes and asserts all 5 fail-closed adversarial field-import gates.
      5. Emits Prometheus 0.0.4 metrics.
    """
    global _LAST_V610_PROMETHEUS_METRICS
    t0 = time.perf_counter()

    from kdn.probe.v600_control_plane_meta_certifier import (
        run_v600_control_plane_meta_certifier_async,
    )

    meta = await run_v600_control_plane_meta_certifier_async(
        cutover_epoch=cutover_epoch,
        revocation_epoch=revocation_epoch,
        target_asn=target_asn,
        carrier_plan=carrier_plan,
        simulate_optical_jam=False,
        threshold=threshold,
    )

    env_wrap = meta["slsa_in_toto_envelope"]
    envelope = env_wrap["envelope"]
    trusted_pubkey_hex = str(env_wrap["pubkey_hex"])
    certifier_keyid = str(env_wrap["keyid"])

    # Extract true OS bundle digests from the certified in-toto statement
    statement = json.loads(base64.b64decode(envelope["payload_b64"]).decode("utf-8"))
    observed_digests = _extract_bundle_subjects(statement)

    # Step 1: Air-gap transport (Fountain-QR with automatic Acoustic-FSK failover)
    transport = transport_envelope_airgap(
        envelope,
        simulate_optical_jam=simulate_optical_jam,
        optical_drop_every_n=5,
        inject_mixed_session_corruption=False,
        allow_acoustic_failover=True,
    )
    recovered_envelope = transport["recovered_envelope"]

    # Step 2: Offline fail-closed field verification & multi-OS staging
    device_store = EdgeEpochStore(last_staged_epoch=initial_device_epoch)
    field_verif = (
        verify_airgap_slsa_field_import(
            recovered_envelope,
            trusted_pubkeys_hex=[trusted_pubkey_hex],
            observed_bundle_digests=observed_digests,
            epoch_store=device_store,
            revoked_keyids=(),
            commit_epoch=True,
        )
        if transport["ok"] and recovered_envelope is not None
        else {"ok": False, "reason": "airgap_transport_failed", "staged_targets": []}
    )

    # Step 3: 5 Fail-Closed Adversarial Field-Import Security Gates
    # Gate 1: Untrusted certifier key rejected
    rogue_env = _sign_envelope_with_foreign_key(envelope)
    g1_store = EdgeEpochStore(last_staged_epoch=initial_device_epoch)
    g1_res = verify_airgap_slsa_field_import(
        rogue_env,
        trusted_pubkeys_hex=[trusted_pubkey_hex],
        observed_bundle_digests=observed_digests,
        epoch_store=g1_store,
        commit_epoch=False,
    )
    gate1_blocked = (not g1_res["ok"]) and str(g1_res.get("reason", "")).startswith(
        "untrusted_certifier_key"
    )

    # Gate 2: Revoked certifier key rejected
    g2_store = EdgeEpochStore(last_staged_epoch=initial_device_epoch)
    g2_res = verify_airgap_slsa_field_import(
        envelope,
        trusted_pubkeys_hex=[trusted_pubkey_hex],
        observed_bundle_digests=observed_digests,
        epoch_store=g2_store,
        revoked_keyids=[certifier_keyid],
        commit_epoch=False,
    )
    gate2_blocked = (not g2_res["ok"]) and str(g2_res.get("reason", "")).startswith(
        "revoked_certifier_key"
    )

    # Gate 3: Tampered OS watchdog bundle SHA-256 subject mismatch blocked
    tampered_digests = dict(observed_digests)
    tampered_digests["android-root"] = "0" * 64
    g3_store = EdgeEpochStore(last_staged_epoch=initial_device_epoch)
    g3_res = verify_airgap_slsa_field_import(
        envelope,
        trusted_pubkeys_hex=[trusted_pubkey_hex],
        observed_bundle_digests=tampered_digests,
        epoch_store=g3_store,
        commit_epoch=False,
    )
    gate3_blocked = (not g3_res["ok"]) and str(g3_res.get("reason", "")).startswith(
        "subject_digest_mismatch:android-root"
    )

    # Gate 4: Local monotonic epoch rollback blocked (replaying same cutover_epoch)
    g4_res = verify_airgap_slsa_field_import(
        envelope,
        trusted_pubkeys_hex=[trusted_pubkey_hex],
        observed_bundle_digests=observed_digests,
        epoch_store=device_store,  # already advanced to cutover_epoch
        commit_epoch=False,
    )
    gate4_blocked = (not g4_res["ok"]) and str(g4_res.get("reason", "")).startswith(
        "epoch_rollback_blocked"
    )

    # Gate 5: Optical mixed-session droplet corruption blocked (no silent accept)
    g5_transport = transport_envelope_airgap(
        envelope,
        simulate_optical_jam=False,
        optical_drop_every_n=5,
        inject_mixed_session_corruption=True,
        allow_acoustic_failover=False,
    )
    gate5_blocked = (not g5_transport["ok"]) and bool(g5_transport.get("optical_error"))

    security_gates = {
        "UNTRUSTED_CERTIFIER_KEY_REJECTED": {
            "blocked": gate1_blocked,
            "reason": g1_res.get("reason"),
        },
        "REVOKED_CERTIFIER_KEY_REJECTED": {
            "blocked": gate2_blocked,
            "reason": g2_res.get("reason"),
        },
        "SUBJECT_DIGEST_MISMATCH_BLOCKED": {
            "blocked": gate3_blocked,
            "reason": g3_res.get("reason"),
        },
        "LOCAL_EPOCH_ROLLBACK_BLOCKED": {
            "blocked": gate4_blocked,
            "reason": g4_res.get("reason"),
        },
        "OPTICAL_MIXED_SESSION_CORRUPTION_BLOCKED": {
            "blocked": gate5_blocked,
            "reason": g5_transport.get("optical_error"),
        },
    }

    all_gates_ok = all(g["blocked"] for g in security_gates.values())
    overall_ok = bool(meta.get("ok") and transport["ok"] and field_verif["ok"] and all_gates_ok)
    duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    # Omit duplicate large envelope copy from transport summary
    transport_summary = {k: v for k, v in transport.items() if k != "recovered_envelope"}

    report: Dict[str, Any] = {
        "ok": overall_ok,
        "version": "6.1.0",
        "import_verdict": "STAGED_FOR_CUTOVER" if overall_ok else "REJECTED_FAIL_CLOSED",
        "target_asn": target_asn,
        "cutover_epoch": cutover_epoch,
        "initial_device_epoch": initial_device_epoch,
        "post_import_device_epoch": device_store.last_staged_epoch,
        "certified_os_targets": list(REQUIRED_OS_TARGETS),
        "airgap_transport": transport_summary,
        "field_verification": field_verif,
        "security_gates": security_gates,
        "duration_ms": duration_ms,
    }
    prom_text = format_v610_prometheus_metrics(report)
    _LAST_V610_PROMETHEUS_METRICS = prom_text
    report["prometheus_metrics"] = prom_text
    return report


def run_v610_airgap_slsa_field_importer(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and script callers."""
    return asyncio.run(run_v610_airgap_slsa_field_importer_async(**kwargs))


__all__ = [
    "REQUIRED_OS_TARGETS",
    "EdgeEpochStore",
    "transport_envelope_airgap",
    "verify_airgap_slsa_field_import",
    "format_v610_prometheus_metrics",
    "get_last_v610_prometheus_metrics",
    "run_v610_airgap_slsa_field_importer_async",
    "run_v610_airgap_slsa_field_importer",
]
