"""
Project KDN v3.1.0 — Ed25519-Signed Grand Readiness Attestation, Supply-Chain
Anti-Trojan Verifier & Offline Deployment Packager (`kdn.probe.v310_attestation_packager`)
==========================================================================================

Packages the 6-tier `v3.0.0` Grand Blackout Readiness Meta-Orchestrator scorecard,
active multi-tier failover cascade, OTP-free OOB recovery manifest, supply-chain
anti-trojan hygiene audit (defending against 2026 Iran blackout `encryption=none`
configs, `.ir` domestic exit traps, and trojanized APK lures), and OS-specific
deployment scripts for **Windows, Linux, and Rooted Android (`su`)** into a
deterministic `.zip` archive sealed with an **asymmetric Ed25519 signature**.

Unlike symmetric HMAC-only bundles, recipients can verify bundle authenticity
offline using only the operator's Ed25519 public key (no shared secret stored on
field devices).
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from kdn import __version__
from kdn.probe.v300_blackout_orchestrator import (
    SUPPORTED_TARGET_OS,
    SUPPORTED_V300_PROFILES,
    run_v300_blackout_orchestrator_async,
)

ATTESTATION_SCHEMA_VERSION = "3.1.0"
DEFAULT_OPERATOR_SEED = "kdn-v310-ed25519-operator-attestation-seed"
FIXED_ZIP_DATE_TIME: Tuple[int, int, int, int, int, int] = (2026, 12, 16, 0, 0, 0)

FORBIDDEN_SUPPLY_CHAIN_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("encryption=none", "Unencrypted proxy config (encryption=none) exposes plaintext traffic"),
    ("10.10.34.34", "Iran DNS sinkhole IP 10.10.34.34 detected"),
    ("10.10.34.35", "Iran DNS sinkhole IP 10.10.34.35 detected"),
    ("10.10.34.36", "Iran DNS sinkhole IP 10.10.34.36 detected"),
    ("starlink_vpn", "Known trojanized Android VPN APK lure signature detected"),
    (".ir:443", "Domestic .ir exit endpoint exposes traffic to domestic surveillance"),
)


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def derive_ed25519_keypair(operator_seed: str = DEFAULT_OPERATOR_SEED) -> Tuple[Ed25519PrivateKey, str]:
    """Deterministically derive an Ed25519 signing keypair from an operator seed."""
    seed_bytes = hashlib.sha256((operator_seed or DEFAULT_OPERATOR_SEED).encode("utf-8")).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed_bytes)
    pub_hex = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    return priv, pub_hex


def _build_os_deployment_files(target_os: str, profile: str, pub_hex: str) -> Dict[str, bytes]:
    if target_os == "windows":
        ps1 = (
            "# Project KDN v3.1.0 — Windows Ed25519-Verified Pre-Blackout Deployer\n"
            f"# Profile: {profile}\n"
            f"# Operator Ed25519 PubKey: {pub_hex}\n"
            "$ErrorActionPreference = 'Stop'\n"
            f"kdn v300-blackout-orchestrator --profile {profile} --target-os windows\n"
            "kdn windivert-live --desync wrong-seq --split-pos 2 --block-doh-leak\n"
        )
        return {"os/windows/deploy_v310_windows.ps1": ps1.encode("utf-8")}

    if target_os == "android-root":
        sh = (
            "#!/system/bin/sh\n"
            "set -eu\n"
            "# Project KDN v3.1.0 — Rooted Android (su / Magisk / KernelSU) Deployer\n"
            f"# Profile: {profile}\n"
            f"# Operator Ed25519 PubKey: {pub_hex}\n"
            f"su -c 'kdn v300-blackout-orchestrator --profile {profile} --target-os android-root'\n"
            "su -c 'ip rule add fwmark 0x2026 lookup 2026 pref 100 || true'\n"
            "su -c 'iptables -I OUTPUT ! -o tun0 -p udp --dport 53 -j REJECT'\n"
        )
        return {"os/android-root/deploy_v310_android_su.sh": sh.encode("utf-8")}

    sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "# Project KDN v3.1.0 — Linux nftables & Failover Watchdog Deployer\n"
        f"# Profile: {profile}\n"
        f"# Operator Ed25519 PubKey: {pub_hex}\n"
        f"kdn v300-blackout-orchestrator --profile {profile} --target-os linux\n"
        "sudo nft add rule inet kdn_guard output meta mark != 0x2026 udp dport 53 reject\n"
    )
    return {"os/linux/deploy_v310_linux.sh": sh.encode("utf-8")}


def _scan_supply_chain_hygiene(files_map: Dict[str, bytes]) -> Dict[str, Any]:
    """Audit all text artifacts in the bundle for 2026 Iran blackout trojan/downgrade traps."""
    violations: List[Dict[str, str]] = []
    for rel_path, content in sorted(files_map.items()):
        try:
            text = content.decode("utf-8", errors="ignore").lower()
        except Exception:
            continue
        for pat, reason in FORBIDDEN_SUPPLY_CHAIN_PATTERNS:
            if pat.lower() in text:
                violations.append({"file": rel_path, "pattern": pat, "reason": reason})
    return {
        "passed": len(violations) == 0,
        "checked_files": len(files_map),
        "violations": violations,
    }


def _write_deterministic_zip(files_map: Dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path in sorted(files_map.keys()):
            zi = zipfile.ZipInfo(filename=rel_path, date_time=FIXED_ZIP_DATE_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, files_map[rel_path])
    return buf.getvalue()


def verify_v310_attestation_bundle_bytes(
    zip_bytes: bytes,
    expected_pubkey_hex: str,
    require_go_verdict: bool = True,
) -> Dict[str, Any]:
    """Offline zero-network verifier for an Ed25519-signed v3.1.0 attestation `.zip`."""
    errors: List[str] = []
    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        return {"verified": False, "errors": [f"Invalid ZIP archive: {exc}"]}

    with zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            errors.append(f"ZIP CRC failure on member: {bad_member}")

        names = set(zf.namelist())
        if "V310_ATTESTATION.json" not in names:
            return {"verified": False, "errors": ["Missing V310_ATTESTATION.json"]}

        try:
            att = json.loads(zf.read("V310_ATTESTATION.json").decode("utf-8"))
        except Exception as exc:
            return {"verified": False, "errors": [f"Corrupt V310_ATTESTATION.json: {exc}"]}

        pub_hex = str(att.get("ed25519_pubkey_hex", ""))
        sig_hex = str(att.get("ed25519_signature_hex", ""))
        unsigned_payload = att.get("payload")
        if not isinstance(unsigned_payload, dict):
            return {"verified": False, "errors": ["Attestation payload missing or malformed"]}

        if expected_pubkey_hex and pub_hex != expected_pubkey_hex:
            errors.append("Ed25519 public key mismatch against trusted operator key")

        # Verify Ed25519 signature
        sig_valid = False
        try:
            pub_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
            pub_key.verify(bytes.fromhex(sig_hex), _canonical_json(unsigned_payload))
            sig_valid = True
        except (ValueError, InvalidSignature):
            errors.append("Ed25519 signature verification failed (tampered attestation)")

        # Verify exact file inventory & per-file SHA-256 digests
        manifest_files = unsigned_payload.get("file_sha256", {})
        actual_payload_files = names - {"V310_ATTESTATION.json"}
        expected_payload_files = set(manifest_files.keys())

        missing = sorted(expected_payload_files - actual_payload_files)
        extra = sorted(actual_payload_files - expected_payload_files)
        if missing:
            errors.append(f"Missing attested files: {missing}")
        if extra:
            errors.append(f"Unexpected unattested files injected: {extra}")

        content_map: Dict[str, bytes] = {}
        for rel_path in sorted(actual_payload_files):
            raw = zf.read(rel_path)
            content_map[rel_path] = raw
            if rel_path in manifest_files and _sha256_hex(raw) != manifest_files[rel_path]:
                errors.append(f"SHA-256 digest mismatch on {rel_path}")

        supply_chain = _scan_supply_chain_hygiene(content_map)
        if not supply_chain["passed"]:
            errors.append(f"Supply-chain anti-trojan violations: {supply_chain['violations']}")

        verdict = str(unsigned_payload.get("deployment_verdict", ""))
        if require_go_verdict and not verdict.startswith("GO_"):
            errors.append(f"Deployment verdict '{verdict}' does not satisfy GO gate")

    return {
        "verified": len(errors) == 0,
        "signature_valid": sig_valid,
        "supply_chain_passed": supply_chain["passed"],
        "deployment_verdict": verdict,
        "grand_readiness_score": unsigned_payload.get("grand_readiness_score"),
        "profile": unsigned_payload.get("profile"),
        "target_os": unsigned_payload.get("target_os"),
        "ed25519_pubkey_hex": pub_hex,
        "verified_file_count": len(manifest_files),
        "errors": errors,
    }


async def build_and_verify_v310_attestation_bundle_async(
    profile: str = "iran-nin-tiered-failover",
    target_os: str = "linux",
    operator_seed: str = DEFAULT_OPERATOR_SEED,
    out_zip_path: Optional[str] = None,
    run_tamper_selftest: bool = True,
) -> Dict[str, Any]:
    """Run v3.0.0 orchestrator, pack Ed25519-signed ZIP bundle, and verify integrity + tamper rejection."""
    norm_os = str(target_os).strip().lower()
    if norm_os not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Choose from {SUPPORTED_TARGET_OS}.")
    norm_profile = str(profile).strip().lower()
    if norm_profile not in SUPPORTED_V300_PROFILES:
        raise ValueError(f"Unsupported profile '{profile}'. Choose from {SUPPORTED_V300_PROFILES}.")

    orch = await run_v300_blackout_orchestrator_async(profile=norm_profile, target_os=norm_os)
    priv_key, pub_hex = derive_ed25519_keypair(operator_seed)

    files_map: Dict[str, bytes] = {
        "v300_grand_scorecard.json": json.dumps(orch, indent=2, sort_keys=True).encode("utf-8"),
        "v300_grand_scorecard.md": orch["markdown_scorecard"].encode("utf-8"),
        "failover_cascade.json": json.dumps(
            {
                "profile": norm_profile,
                "target_os": norm_os,
                "otp_free_oob_recovery": True,
                "cascade_order": orch["failover_cascade_order"],
            },
            indent=2,
            sort_keys=True,
        ).encode("utf-8"),
    }
    files_map.update(_build_os_deployment_files(norm_os, norm_profile, pub_hex))

    supply_chain = _scan_supply_chain_hygiene(files_map)
    files_map["supply_chain_hygiene.json"] = json.dumps(
        supply_chain, indent=2, sort_keys=True
    ).encode("utf-8")

    file_sha256 = {k: _sha256_hex(v) for k, v in sorted(files_map.items())}
    unsigned_payload = {
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "kdn_version": __version__,
        "profile": norm_profile,
        "target_os": norm_os,
        "grand_readiness_score": orch["grand_readiness_score"],
        "grade": orch["grade"],
        "deployment_verdict": orch["deployment_verdict"],
        "v300_grand_digest_sha256": orch["grand_digest_sha256"],
        "supply_chain_clean": supply_chain["passed"],
        "file_sha256": file_sha256,
    }
    sig_hex = priv_key.sign(_canonical_json(unsigned_payload)).hex()

    attestation_doc = {
        "algorithm": "Ed25519",
        "ed25519_pubkey_hex": pub_hex,
        "ed25519_signature_hex": sig_hex,
        "payload": unsigned_payload,
    }
    all_files = dict(files_map)
    all_files["V310_ATTESTATION.json"] = json.dumps(attestation_doc, indent=2, sort_keys=True).encode("utf-8")
    zip_bytes = _write_deterministic_zip(all_files)
    bundle_sha256 = _sha256_hex(zip_bytes)

    if out_zip_path:
        p = Path(out_zip_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(zip_bytes)

    verification = verify_v310_attestation_bundle_bytes(
        zip_bytes=zip_bytes,
        expected_pubkey_hex=pub_hex,
        require_go_verdict=True,
    )

    tamper_gate_passed = True
    tamper_details: Dict[str, Any] = {}
    if run_tamper_selftest:
        # Gate 1: Mutate failover_cascade.json with encryption=none trojan downgrade
        tampered_files = dict(all_files)
        tampered_files["failover_cascade.json"] = (
            all_files["failover_cascade.json"] + b"\n# injected encryption=none"
        )
        tampered_zip = _write_deterministic_zip(tampered_files)
        t_res = verify_v310_attestation_bundle_bytes(tampered_zip, expected_pubkey_hex=pub_hex)

        # Gate 2: Wrong Ed25519 operator public key
        _, wrong_pub_hex = derive_ed25519_keypair("untrusted-attacker-key")
        w_res = verify_v310_attestation_bundle_bytes(zip_bytes, expected_pubkey_hex=wrong_pub_hex)

        tamper_gate_passed = (not t_res["verified"]) and (not w_res["verified"])
        tamper_details = {
            "trojan_downgrade_rejected": not t_res["verified"],
            "wrong_operator_pubkey_rejected": not w_res["verified"],
        }

    overall_passed = bool(
        orch["overall_passed"]
        and supply_chain["passed"]
        and verification["verified"]
        and tamper_gate_passed
    )

    return {
        "version": __version__,
        "schema_version": ATTESTATION_SCHEMA_VERSION,
        "profile": norm_profile,
        "target_os": norm_os,
        "grand_readiness_score": orch["grand_readiness_score"],
        "deployment_verdict": orch["deployment_verdict"],
        "ed25519_pubkey_hex": pub_hex,
        "ed25519_signature_hex": sig_hex,
        "bundle_sha256": bundle_sha256,
        "bundle_size_bytes": len(zip_bytes),
        "attested_files": sorted(file_sha256.keys()),
        "supply_chain_hygiene": supply_chain,
        "offline_verification": verification,
        "tamper_selftest": tamper_details,
        "tamper_gate_passed": tamper_gate_passed,
        "overall_passed": overall_passed,
        "out_zip_path": out_zip_path,
    }


def build_and_verify_v310_attestation_bundle(
    profile: str = "iran-nin-tiered-failover",
    target_os: str = "linux",
    operator_seed: str = DEFAULT_OPERATOR_SEED,
    out_zip_path: Optional[str] = None,
    run_tamper_selftest: bool = True,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and non-async callers."""
    return asyncio.run(
        build_and_verify_v310_attestation_bundle_async(
            profile=profile,
            target_os=target_os,
            operator_seed=operator_seed,
            out_zip_path=out_zip_path,
            run_tamper_selftest=run_tamper_selftest,
        )
    )


__all__ = [
    "ATTESTATION_SCHEMA_VERSION",
    "DEFAULT_OPERATOR_SEED",
    "FORBIDDEN_SUPPLY_CHAIN_PATTERNS",
    "derive_ed25519_keypair",
    "verify_v310_attestation_bundle_bytes",
    "build_and_verify_v310_attestation_bundle_async",
    "build_and_verify_v310_attestation_bundle",
]
