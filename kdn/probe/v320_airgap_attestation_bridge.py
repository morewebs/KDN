"""
Project KDN v3.2.0 — Air-Gapped Fountain-QR & Acoustic-FSK Transport Bridge
for Ed25519-Signed Grand Readiness Attestation Bundles
(`kdn.probe.v320_airgap_attestation_bridge`)
===========================================================================

Bridges `v3.1.0` Ed25519-signed Grand Readiness Attestation `.zip` bundles into
completely air-gapped **Fountain-QR optical droplets** (Luby Transform XOR
erasure coding resilient to 25%+ frame drops and mixed-session injection) and
**Acoustic-FSK data-over-sound WAV capsules** (16-tone 4-bit FSK over audible
1.8–3.9 kHz or near-ultrasound 15.2–18.2 kHz with CRC-8 framing and Goertzel
DFT demodulation), verifying Ed25519 signatures and supply-chain anti-trojan
hygiene end-to-end on the receiving device with zero network or SMS dependency
across **Windows, Linux, and Rooted Android (`su`)**.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import random
import tempfile
import zlib
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from kdn import __version__
from kdn.carriers.oob_rendezvous import (
    ACOUSTIC_PROFILES,
    AcousticFSKModem,
    FountainQRDecoder,
    FountainQREncoder,
    render_droplet_svg,
)
from kdn.probe.v300_blackout_orchestrator import (
    SUPPORTED_TARGET_OS,
    SUPPORTED_V300_PROFILES,
)
from kdn.probe.v310_attestation_packager import (
    DEFAULT_OPERATOR_SEED,
    build_and_verify_v310_attestation_bundle_async,
    derive_ed25519_keypair,
    verify_v310_attestation_bundle_bytes,
)

AIRGAP_BRIDGE_SCHEMA_VERSION = "3.2.0"
SUPPORTED_AIRGAP_CHANNELS: Tuple[str, ...] = ("both", "fountain-qr", "acoustic-fsk")


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_signed_airgap_capsule(
    v310_result: Dict[str, Any],
    operator_seed: str = DEFAULT_OPERATOR_SEED,
) -> bytes:
    """Create a compact zlib-compressed Ed25519-signed air-gap capsule for acoustic FSK."""
    priv_key, pub_hex = derive_ed25519_keypair(operator_seed)
    payload = {
        "v": AIRGAP_BRIDGE_SCHEMA_VERSION,
        "p": v310_result["profile"],
        "os": v310_result["target_os"],
        "sc": v310_result["grand_readiness_score"],
        "vd": v310_result["deployment_verdict"],
        "sha": v310_result["bundle_sha256"],
        "clean": bool(v310_result["supply_chain_hygiene"]["passed"]),
    }
    sig_hex = priv_key.sign(_canonical_json(payload)).hex()
    envelope = {
        "alg": "Ed25519",
        "pub": pub_hex,
        "sig": sig_hex,
        "pay": payload,
    }
    return zlib.compress(_canonical_json(envelope), level=9)


def verify_signed_airgap_capsule(
    capsule_bytes: bytes,
    expected_pubkey_hex: str,
    expected_bundle_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Decompress and offline-verify an Ed25519-signed air-gap acoustic capsule."""
    errors: List[str] = []
    try:
        raw = zlib.decompress(capsule_bytes)
        env = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return {"verified": False, "errors": [f"Capsule decode/decompress failed: {exc}"]}

    pub_hex = str(env.get("pub", ""))
    sig_hex = str(env.get("sig", ""))
    payload = env.get("pay")
    if not isinstance(payload, dict):
        return {"verified": False, "errors": ["Missing capsule payload"]}

    if expected_pubkey_hex and pub_hex != expected_pubkey_hex:
        errors.append("Ed25519 public key mismatch")

    sig_valid = False
    try:
        pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
        pub_key.verify(bytes.fromhex(sig_hex), _canonical_json(payload))
        sig_valid = True
    except (ValueError, InvalidSignature):
        errors.append("Ed25519 signature verification failed on air-gap capsule")

    if expected_bundle_sha256 and payload.get("sha") != expected_bundle_sha256:
        errors.append("Capsule bundle_sha256 does not match Fountain-QR bundle")

    if not payload.get("clean", False):
        errors.append("Capsule indicates supply-chain hygiene failure")

    return {
        "verified": len(errors) == 0,
        "signature_valid": sig_valid,
        "bundle_sha256": payload.get("sha"),
        "deployment_verdict": payload.get("vd"),
        "grand_readiness_score": payload.get("sc"),
        "profile": payload.get("p"),
        "target_os": payload.get("os"),
        "errors": errors,
    }


def _build_os_airgap_instructions(target_os: str, profile: str, pub_hex: str) -> List[str]:
    if target_os == "windows":
        return [
            f"kdn v320-airgap-attestation --profile {profile} --target-os windows --channel both",
            f"Verify operator Ed25519 pubkey out-of-band: {pub_hex[:24]}...",
            "Extract verified ZIP and execute os\\windows\\deploy_v310_windows.ps1 as Administrator",
        ]
    if target_os == "android-root":
        return [
            f"su -c 'kdn v320-airgap-attestation --profile {profile} --target-os android-root --channel both'",
            f"Verify operator Ed25519 pubkey out-of-band: {pub_hex[:24]}...",
            "Extract verified ZIP and run su -c 'sh os/android-root/deploy_v310_android_su.sh'",
        ]
    return [
        f"kdn v320-airgap-attestation --profile {profile} --target-os linux --channel both",
        f"Verify operator Ed25519 pubkey out-of-band: {pub_hex[:24]}...",
        "Extract verified ZIP and run sudo bash os/linux/deploy_v310_linux.sh",
    ]


async def run_v320_airgap_attestation_bridge_async(
    profile: str = "iran-nin-tiered-failover",
    target_os: str = "linux",
    channel: str = "both",
    acoustic_profile: str = "audible",
    drop_rate: float = 0.25,
    noise_stddev: float = 0.04,
    operator_seed: str = DEFAULT_OPERATOR_SEED,
) -> Dict[str, Any]:
    """
    Build a v3.1.0 Ed25519 attestation bundle and transport + verify it over
    lossy Fountain-QR optical droplets and noisy Acoustic-FSK WAV audio.
    """
    norm_os = str(target_os).strip().lower()
    if norm_os not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Choose from {SUPPORTED_TARGET_OS}.")
    norm_profile = str(profile).strip().lower()
    if norm_profile not in SUPPORTED_V300_PROFILES:
        raise ValueError(f"Unsupported profile '{profile}'. Choose from {SUPPORTED_V300_PROFILES}.")
    norm_channel = str(channel).strip().lower()
    if norm_channel not in SUPPORTED_AIRGAP_CHANNELS:
        raise ValueError(f"Unsupported channel '{channel}'. Choose from {SUPPORTED_AIRGAP_CHANNELS}.")
    norm_acoustic = str(acoustic_profile).strip().lower()
    if norm_acoustic not in ACOUSTIC_PROFILES:
        raise ValueError(
            f"Unsupported acoustic_profile '{acoustic_profile}'. Choose from {sorted(ACOUSTIC_PROFILES)}."
        )
    clamped_drop = max(0.0, min(0.45, float(drop_rate)))
    clamped_noise = max(0.0, min(0.15, float(noise_stddev)))

    with tempfile.TemporaryDirectory(prefix="kdn_v320_") as tmp_dir:
        zip_path = Path(tmp_dir) / "v310_attestation.zip"
        v310 = await build_and_verify_v310_attestation_bundle_async(
            profile=norm_profile,
            target_os=norm_os,
            operator_seed=operator_seed,
            out_zip_path=str(zip_path),
            run_tamper_selftest=False,
        )
        zip_bytes = zip_path.read_bytes()

    pub_hex = v310["ed25519_pubkey_hex"]
    bundle_sha256 = v310["bundle_sha256"]

    fountain_report: Optional[Dict[str, Any]] = None
    acoustic_report: Optional[Dict[str, Any]] = None

    # 1. Fountain-QR Optical Transport (full v3.1.0 Ed25519-signed ZIP)
    if norm_channel in ("both", "fountain-qr"):
        encoder = FountainQREncoder(zip_bytes, block_size=240)
        max_droplets = max(encoder.k * 8, 120)
        rng = random.Random(3202026)

        # Inject a rogue mixed-session droplet to verify rejection
        rogue_encoder = FountainQREncoder(b"rogue-trojan-session-payload-12345678", block_size=32)
        rogue_uri = rogue_encoder.droplet(0).to_uri()

        decoder = FountainQRDecoder(expected_sha256=bundle_sha256)
        stream: List[str] = []
        # Seed session with systematic droplet 0, then inject rogue mixed-session droplet
        d0 = encoder.droplet(0).to_uri()
        stream.append(d0)
        first_res = decoder.feed_uri(d0)
        rogue_res = decoder.feed_uri(rogue_uri)

        # Stream rateless droplets in batches with out-of-order capture & simulated drop_rate
        seq = 1
        while not decoder.is_complete and seq < max_droplets:
            batch_end = min(max_droplets, seq + max(8, encoder.k))
            batch = [encoder.droplet(i).to_uri() for i in range(seq, batch_end)]
            stream.extend(batch)
            seq = batch_end
            surviving = [uri for uri in batch if rng.random() >= clamped_drop]
            rng.shuffle(surviving)
            for uri in surviving:
                if decoder.is_complete:
                    break
                decoder.feed_uri(uri)

        reconstructed = decoder.reconstruct()
        qr_offline_verify = verify_v310_attestation_bundle_bytes(
            zip_bytes=reconstructed,
            expected_pubkey_hex=pub_hex,
            require_go_verdict=True,
        )
        svg_preview = render_droplet_svg(stream[0], grid_size=21, cell_px=6)

        fountain_report = {
            "passed": bool(
                first_res.get("accepted")
                and (not rogue_res.get("accepted"))
                and rogue_res.get("reason") == "mixed_session_tag"
                and reconstructed == zip_bytes
                and qr_offline_verify["verified"]
            ),
            "source_blocks_k": encoder.k,
            "droplets_generated": len(stream),
            "simulated_drop_rate": clamped_drop,
            "frames_received": decoder.frames_received,
            "rogue_droplet_rejected": (not rogue_res.get("accepted"))
            and rogue_res.get("reason") == "mixed_session_tag",
            "reconstructed_sha256": hashlib.sha256(reconstructed).hexdigest(),
            "ed25519_zip_verified": qr_offline_verify["verified"],
            "sample_droplet_svg_bytes": len(svg_preview.encode("utf-8")),
        }

    # 2. Acoustic-FSK Data-Over-Sound Transport (compact Ed25519-signed capsule)
    if norm_channel in ("both", "acoustic-fsk"):
        capsule_bytes = build_signed_airgap_capsule(v310, operator_seed=operator_seed)
        modem = AcousticFSKModem(profile=norm_acoustic)
        tx_frames = modem.packetize(capsule_bytes, msg_id=320)

        rx_frames: List[bytes] = []
        total_wav_bytes = 0
        for idx, frame in enumerate(tx_frames):
            wav_bytes = modem.modulate_frame_to_wav(
                frame,
                noise_stddev=clamped_noise,
                seed=3200 + idx,
            )
            total_wav_bytes += len(wav_bytes)
            rx_frames.append(modem.demodulate_wav_to_frame(wav_bytes))

        rebuilt_capsule, unpack_meta = modem.unpack_frames(rx_frames)
        capsule_verify = verify_signed_airgap_capsule(
            rebuilt_capsule,
            expected_pubkey_hex=pub_hex,
            expected_bundle_sha256=bundle_sha256,
        )

        # Negative tamper gate: mutate 1 byte inside compressed envelope
        tampered = bytearray(rebuilt_capsule)
        tampered[-1] ^= 0xFF
        tamper_res = verify_signed_airgap_capsule(bytes(tampered), expected_pubkey_hex=pub_hex)

        acoustic_report = {
            "passed": bool(
                rebuilt_capsule == capsule_bytes
                and capsule_verify["verified"]
                and (not tamper_res["verified"])
                and unpack_meta["crc_failures"] == 0
            ),
            "acoustic_profile": norm_acoustic,
            "sample_rate_hz": modem.sample_rate,
            "noise_stddev": clamped_noise,
            "capsule_bytes": len(capsule_bytes),
            "acoustic_frames": len(tx_frames),
            "total_wav_bytes": total_wav_bytes,
            "crc_failures": unpack_meta["crc_failures"],
            "ed25519_capsule_verified": capsule_verify["verified"],
            "tampered_capsule_rejected": not tamper_res["verified"],
        }

    channel_checks = [
        r["passed"] for r in (fountain_report, acoustic_report) if r is not None
    ]
    overall_passed = bool(v310["overall_passed"] and channel_checks and all(channel_checks))

    return {
        "version": __version__,
        "schema_version": AIRGAP_BRIDGE_SCHEMA_VERSION,
        "profile": norm_profile,
        "target_os": norm_os,
        "channel": norm_channel,
        "grand_readiness_score": v310["grand_readiness_score"],
        "deployment_verdict": v310["deployment_verdict"],
        "ed25519_pubkey_hex": pub_hex,
        "v310_bundle_sha256": bundle_sha256,
        "v310_bundle_size_bytes": len(zip_bytes),
        "fountain_qr": fountain_report,
        "acoustic_fsk": acoustic_report,
        "os_airgap_instructions": _build_os_airgap_instructions(norm_os, norm_profile, pub_hex),
        "overall_passed": overall_passed,
    }


def run_v320_airgap_attestation_bridge(
    profile: str = "iran-nin-tiered-failover",
    target_os: str = "linux",
    channel: str = "both",
    acoustic_profile: str = "audible",
    drop_rate: float = 0.25,
    noise_stddev: float = 0.04,
    operator_seed: str = DEFAULT_OPERATOR_SEED,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and non-async callers."""
    return asyncio.run(
        run_v320_airgap_attestation_bridge_async(
            profile=profile,
            target_os=target_os,
            channel=channel,
            acoustic_profile=acoustic_profile,
            drop_rate=drop_rate,
            noise_stddev=noise_stddev,
            operator_seed=operator_seed,
        )
    )


__all__ = [
    "AIRGAP_BRIDGE_SCHEMA_VERSION",
    "SUPPORTED_AIRGAP_CHANNELS",
    "build_signed_airgap_capsule",
    "verify_signed_airgap_capsule",
    "run_v320_airgap_attestation_bridge_async",
    "run_v320_airgap_attestation_bridge",
]
