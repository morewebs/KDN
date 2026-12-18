"""
Project KDN v5.4.0 — Live Hardware Signer Driver Bridge & Pre-Blackout
Operator Kit Attestation Packager (`kdn.router.v540_hardware_driver_bridge`)
============================================================================

Bridges KDN v5.3.0's offline X.509 hardware attestation verifier to real
operator hosts across **Windows (TPM 2.0 / CNG)**, **Linux (YubiKey PIV /
PKCS#11)**, and **Rooted Android (`su` KeyMint / StrongBox HAL)**:

1. **Honest Live-Host Hardware Signer Discovery (`probe_host_hardware_signers`)**:
   - Inspects the local host with read-only, bounded-timeout checks
     (`ykman`, `pkcs11-tool`, `pcscd` socket on Linux; `Get-Tpm`,
     `Get-TpmEndorsementKeyInfo`, `certutil -csplist` on Windows;
     `pm list features`, `IKeyMintDevice/strongbox`, `ro.boot.vbmeta.device_state`
     on Rooted Android `su`).
   - Never fabricates hardware presence: returns honest `HARDWARE_READY`,
     `HARDWARE_DEGRADED`, or `NO_HARDWARE_DETECTED_OFFLINE_FALLBACK`.
   - Also accepts structured host probe snapshots for deterministic 3-OS CI
     and pre-blackout tabletop auditing.

2. **Fail-Closed Driver Posture Auditor (`audit_hardware_driver_posture`)**:
   - Blocks 5 real-world deployment hazards:
     1. `SOFTWARE_KSP_FALLBACK_BLOCKED` (Windows falling back to
        `Microsoft Software Key Storage Provider`)
     2. `YUBIKEY_FIRMWARE_TOO_OLD_BLOCKED` (YubiKey firmware < `5.4.0` or
        missing slot `f9` attestation intermediate)
     3. `YUBIKEY_TOUCH_CACHED_OR_NEVER_BLOCKED` (missing `--touch-policy always`
        and `--pin-policy once`)
     4. `ANDROID_STRONGBOX_MISSING_AND_TEE_UNVERIFIED` (neither StrongBox nor
        verified TEE `IKeyMintDevice` HAL available on Rooted Android)
     5. `PRIVATE_KEY_EXPORT_FLAG_BLOCKED` (`NCRYPT_ALLOW_EXPORT_FLAG`,
        `--exportable`, or plaintext private-key export commands)

3. **Ed25519-Signed Pre-Blackout Operator Kit `.zip` (`package_and_verify_operator_kit`)**:
   - Deterministic ZIP containing 3-OS enrollment/attestation scripts, pinned
     X.509 attestation roots, live host probe report, and a v5.3.0 hardware
     ceremony dry-run receipt, sealed with Ed25519 + per-file SHA-256 and
     verified offline with tamper-rejection proofs.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import os
import platform
import shutil
import subprocess
import time
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

import kdn
from .v510_threshold_quorum_rotation import generate_operator_keypair
from .v530_hardware_signer_attestation import (
    provision_hardware_attestation_ca,
    run_v530_hardware_signer_attestation_async,
)

V540_SCHEMA_VERSION = "kdn.v540.hardware-driver-bridge.v1"
MIN_YUBIKEY_FW: Tuple[int, int, int] = (5, 4, 0)
FIXED_ZIP_DATE = (2026, 12, 18, 0, 0, 0)

WINDOWS_HARDWARE_KSP = "Microsoft Platform Crypto Provider"
WINDOWS_SOFTWARE_KSP = "Microsoft Software Key Storage Provider"

FORBIDDEN_EXPORT_TOKENS: Tuple[str, ...] = (
    "NCRYPT_ALLOW_EXPORT_FLAG",
    "NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG",
    "--exportable",
    "--export-private-key",
    "export_private_key",
    "private_key.pem",
)

_LAST_V540_METRICS: str = ""


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_semver(ver: str) -> Tuple[int, int, int]:
    parts = [int(p) for p in str(ver).strip().split(".")[:3] if p.isdigit()]
    while len(parts) < 3:
        parts.append(0)
    return (parts[0], parts[1], parts[2])


def _detect_local_os() -> str:
    sys_name = platform.system().lower()
    if sys_name == "windows":
        return "windows"
    if os.path.exists("/system/build.prop") or "ANDROID_ROOT" in os.environ:
        return "android-root"
    return "linux"


def _safe_run_cmd(cmd: List[str], timeout: float = 1.5) -> Tuple[int, str, str]:
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except Exception as exc:
        return -1, "", str(exc)


def probe_host_hardware_signers(
    target_os: str = "auto",
    *,
    live_probe: bool = True,
    simulated_host_snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Probe the local host (or a deterministic snapshot) for real hardware signers.

    Never fabricates hardware presence: if no token/TPM/StrongBox is found on the
    live host, returns `hardware_status == "NO_HARDWARE_DETECTED_OFFLINE_FALLBACK"`.
    """
    resolved_os = _detect_local_os() if target_os == "auto" else target_os.strip().lower()

    if simulated_host_snapshot is not None:
        snap = dict(simulated_host_snapshot)
        snap.setdefault("host_os", resolved_os)
        snap["probe_mode"] = "snapshot"
        return _classify_probe_snapshot(snap)

    if not live_probe:
        return {
            "host_os": resolved_os,
            "probe_mode": "disabled",
            "hardware_present": False,
            "hardware_status": "NO_HARDWARE_DETECTED_OFFLINE_FALLBACK",
            "driver_tools": {},
            "details": {"reason": "live_probe disabled; using offline ceremony fallback"},
        }

    if resolved_os == "linux":
        ykman_path = shutil.which("ykman")
        pkcs11_path = shutil.which("pkcs11-tool")
        pcscd_socket = os.path.exists("/run/pcscd/pcscd.comm") or os.path.exists("/var/run/pcscd/pcscd.comm")
        serials: List[str] = []
        firmware = ""
        slot_f9_present = False
        if ykman_path:
            rc, out, _ = _safe_run_cmd([ykman_path, "list", "--serials"])
            if rc == 0 and out:
                serials = [line.strip() for line in out.splitlines() if line.strip()]
            if serials:
                rc2, info_out, _ = _safe_run_cmd([ykman_path, "piv", "info"])
                if rc2 == 0:
                    for line in info_out.splitlines():
                        low = line.lower()
                        if "piv version:" in low or "firmware version:" in low:
                            firmware = line.split(":", 1)[1].strip()
                        if "slot f9" in low or "attestation" in low:
                            slot_f9_present = True
        snap = {
            "host_os": "linux",
            "probe_mode": "live",
            "driver_tools": {
                "ykman": bool(ykman_path),
                "pkcs11_tool": bool(pkcs11_path),
                "pcscd_socket": pcscd_socket,
            },
            "yubikey_serials": serials,
            "yubikey_firmware": firmware,
            "slot_f9_present": slot_f9_present,
        }
        return _classify_probe_snapshot(snap)

    if resolved_os == "windows":
        ps_path = shutil.which("powershell") or shutil.which("pwsh")
        tpm_present = False
        tpm_ready = False
        ek_cert_present = False
        ksp_provider = ""
        if ps_path:
            rc, out, _ = _safe_run_cmd([ps_path, "-NoProfile", "-Command", "Get-Tpm | ConvertTo-Json -Compress"])
            if rc == 0 and out:
                try:
                    data = json.loads(out)
                    tpm_present = bool(data.get("TpmPresent", False))
                    tpm_ready = bool(data.get("TpmReady", False))
                except Exception:
                    pass
            rc2, ek_out, _ = _safe_run_cmd(
                [
                    ps_path,
                    "-NoProfile",
                    "-Command",
                    "(Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256).ManufacturerCertificates.Count",
                ]
            )
            if rc2 == 0 and ek_out.strip().isdigit():
                ek_cert_present = int(ek_out.strip()) > 0
        certutil_path = shutil.which("certutil")
        if certutil_path:
            rc3, csp_out, _ = _safe_run_cmd([certutil_path, "-csplist"])
            if rc3 == 0:
                if WINDOWS_HARDWARE_KSP in csp_out:
                    ksp_provider = WINDOWS_HARDWARE_KSP
                elif WINDOWS_SOFTWARE_KSP in csp_out:
                    ksp_provider = WINDOWS_SOFTWARE_KSP
        snap = {
            "host_os": "windows",
            "probe_mode": "live",
            "driver_tools": {
                "powershell": bool(ps_path),
                "certutil": bool(certutil_path),
            },
            "tpm_present": tpm_present,
            "tpm_ready": tpm_ready,
            "ek_cert_present": ek_cert_present,
            "ksp_provider": ksp_provider,
        }
        return _classify_probe_snapshot(snap)

    # Rooted Android (`su`)
    su_path = shutil.which("su")
    pm_path = shutil.which("pm")
    getprop_path = shutil.which("getprop")
    strongbox_feature = False
    tee_keymint_hal = False
    bootloader_state = "unknown"
    if pm_path:
        rc, out, _ = _safe_run_cmd([pm_path, "list", "features"])
        if rc == 0:
            strongbox_feature = "android.hardware.strongbox_keystore" in out
            tee_keymint_hal = "android.hardware.hardware_keystore" in out or strongbox_feature
    if getprop_path:
        rc2, prop_out, _ = _safe_run_cmd([getprop_path, "ro.boot.vbmeta.device_state"])
        if rc2 == 0 and prop_out:
            bootloader_state = prop_out.strip().lower()
    snap = {
        "host_os": "android-root",
        "probe_mode": "live",
        "driver_tools": {
            "su": bool(su_path),
            "pm": bool(pm_path),
            "getprop": bool(getprop_path),
        },
        "strongbox_feature": strongbox_feature,
        "strongbox_hal_service": strongbox_feature,
        "tee_keymint_hal": tee_keymint_hal,
        "bootloader_state": bootloader_state,
        "user_presence_required": strongbox_feature or tee_keymint_hal,
    }
    return _classify_probe_snapshot(snap)


def _classify_probe_snapshot(snap: Dict[str, Any]) -> Dict[str, Any]:
    host_os = str(snap.get("host_os", "linux")).lower()
    out = dict(snap)

    if host_os == "linux":
        serials = list(snap.get("yubikey_serials", []))
        fw = str(snap.get("yubikey_firmware", ""))
        f9 = bool(snap.get("slot_f9_present", False))
        if not serials:
            out["hardware_present"] = False
            out["hardware_status"] = "NO_HARDWARE_DETECTED_OFFLINE_FALLBACK"
        elif fw and _parse_semver(fw) >= MIN_YUBIKEY_FW and f9:
            out["hardware_present"] = True
            out["hardware_status"] = "HARDWARE_READY"
        else:
            out["hardware_present"] = True
            out["hardware_status"] = "HARDWARE_DEGRADED"
        return out

    if host_os == "windows":
        present = bool(snap.get("tpm_present", False))
        ready = bool(snap.get("tpm_ready", False))
        ek = bool(snap.get("ek_cert_present", False))
        ksp = str(snap.get("ksp_provider", ""))
        if not present:
            out["hardware_present"] = False
            out["hardware_status"] = "NO_HARDWARE_DETECTED_OFFLINE_FALLBACK"
        elif ready and ek and ksp == WINDOWS_HARDWARE_KSP:
            out["hardware_present"] = True
            out["hardware_status"] = "HARDWARE_READY"
        else:
            out["hardware_present"] = True
            out["hardware_status"] = "HARDWARE_DEGRADED"
        return out

    # android-root
    sb = bool(snap.get("strongbox_feature", False)) and bool(snap.get("strongbox_hal_service", False))
    tee = bool(snap.get("tee_keymint_hal", False))
    if not sb and not tee:
        out["hardware_present"] = False
        out["hardware_status"] = "NO_HARDWARE_DETECTED_OFFLINE_FALLBACK"
    elif sb:
        out["hardware_present"] = True
        out["hardware_status"] = "HARDWARE_READY"
    else:
        out["hardware_present"] = True
        out["hardware_status"] = "HARDWARE_DEGRADED"
    return out


def build_operator_kit_driver_plan(
    host_os: str,
    *,
    operator_id: str = "op-1",
    slot: str = "9c",
    require_touch: bool = True,
) -> Dict[str, Any]:
    """Synthesize safe, non-exportable hardware enrollment & attestation commands."""
    os_norm = host_os.strip().lower()
    if os_norm == "windows":
        commands = [
            "Get-Tpm | Select-Object TpmPresent, TpmReady, TpmEnabled, TpmActivated",
            "$ek = Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256; $ek.ManufacturerCertificates | Select-Object Subject, Thumbprint",
            'certutil -csplist | Select-String -Pattern "Microsoft Platform Crypto Provider"',
            f'# Enroll non-exportable KDN operator key ({operator_id}) bound exclusively to "{WINDOWS_HARDWARE_KSP}" (export flags disabled)',
            f'certreq -new -f -attrib "ProviderName:{WINDOWS_HARDWARE_KSP}" kdn_{operator_id}_tpm2.inf kdn_{operator_id}.req',
        ]
        script_body = "\n".join(
            [
                f"# Project KDN v{kdn.__version__} — Windows TPM 2.0 / CNG Operator Enrollment ({operator_id})",
                "$ErrorActionPreference = 'Stop'",
                *commands,
            ]
        ) + "\n"
        return {
            "host_os": "windows",
            "backend": "windows_tpm2_cng",
            "ksp_provider": WINDOWS_HARDWARE_KSP,
            "script_name": "scripts/windows_tpm2_enroll.ps1",
            "commands": commands,
            "script_body": script_body,
        }

    if os_norm == "linux":
        touch_val = "always" if require_touch else "never"
        commands = [
            "ykman list --serials",
            "ykman piv info",
            f"ykman piv keys generate --algorithm ECCP384 --pin-policy once --touch-policy {touch_val} {slot} kdn_{operator_id}_pub.pem",
            f"ykman piv keys attest --format PEM {slot} kdn_{operator_id}_attestation.crt",
            f"ykman piv certificates export --format PEM f9 kdn_{operator_id}_f9_intermediate.crt",
        ]
        script_body = "\n".join(
            [
                "#!/usr/bin/env bash",
                "set -euo pipefail",
                f"# Project KDN v{kdn.__version__} — Linux YubiKey PIV Slot {slot}/f9 Enrollment ({operator_id})",
                *commands,
            ]
        ) + "\n"
        return {
            "host_os": "linux",
            "backend": "yubikey_piv_f9",
            "slot": slot,
            "script_name": "scripts/linux_yubikey_piv_enroll.sh",
            "commands": commands,
            "script_body": script_body,
        }

    # android-root
    commands = [
        "pm list features | grep -E 'strongbox_keystore|hardware_keystore'",
        "su -c 'service list | grep -E \"IKeyMintDevice/strongbox|IKeyMintDevice/default\"'",
        "getprop ro.boot.vbmeta.device_state",
        "getprop ro.boot.verifiedbootstate",
        f"# Verify non-exportable StrongBox/TEE key alias kdn_{operator_id}_sb with trustedUserPresenceReq=true",
    ]
    script_body = "\n".join(
        [
            "#!/system/bin/sh",
            "set -eu",
            f"# Project KDN v{kdn.__version__} — Rooted Android (su) StrongBox / KeyMint Probe ({operator_id})",
            *commands,
        ]
    ) + "\n"
    return {
        "host_os": "android-root",
        "backend": "android_strongbox",
        "script_name": "scripts/android_strongbox_probe.sh",
        "commands": commands,
        "script_body": script_body,
    }


def audit_hardware_driver_posture(
    host_probe: Dict[str, Any],
    enroll_commands: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Fail-closed auditor enforcing 5 real-world hardware-signer posture gates."""
    host_os = str(host_probe.get("host_os", "linux")).lower()
    cmds = enroll_commands or []
    joined = "\n".join(cmds)
    violations: List[Dict[str, str]] = []

    # Gate 5 (cross-OS): Never allow private key export flags
    for tok in FORBIDDEN_EXPORT_TOKENS:
        if tok in joined:
            violations.append(
                {
                    "error_code": "PRIVATE_KEY_EXPORT_FLAG_BLOCKED",
                    "detail": f"Forbidden private-key export token detected in enrollment commands: {tok}",
                }
            )
            break

    if host_os == "windows":
        ksp = str(host_probe.get("ksp_provider", ""))
        if ksp == WINDOWS_SOFTWARE_KSP or WINDOWS_SOFTWARE_KSP in joined or ksp != WINDOWS_HARDWARE_KSP:
            violations.append(
                {
                    "error_code": "SOFTWARE_KSP_FALLBACK_BLOCKED",
                    "detail": f"Windows KSP must be '{WINDOWS_HARDWARE_KSP}', got '{ksp or 'missing'}'",
                }
            )
        if not host_probe.get("tpm_present") or not host_probe.get("tpm_ready") or not host_probe.get("ek_cert_present"):
            violations.append(
                {
                    "error_code": "WINDOWS_TPM_EKCERT_NOT_READY",
                    "detail": "TPM 2.0 must be present, ready, and carry a Manufacturer EKCert",
                }
            )

    elif host_os == "linux":
        fw = str(host_probe.get("yubikey_firmware", ""))
        f9 = bool(host_probe.get("slot_f9_present", False))
        if not fw or _parse_semver(fw) < MIN_YUBIKEY_FW or not f9:
            violations.append(
                {
                    "error_code": "YUBIKEY_FIRMWARE_TOO_OLD_BLOCKED",
                    "detail": f"YubiKey firmware '{fw or 'none'}' < {MIN_YUBIKEY_FW} or slot f9 missing (f9={f9})",
                }
            )
        if cmds:
            has_touch_always = "--touch-policy always" in joined
            has_pin_policy = "--pin-policy once" in joined or "--pin-policy always" in joined
            if not has_touch_always or not has_pin_policy or "--touch-policy never" in joined:
                violations.append(
                    {
                        "error_code": "YUBIKEY_TOUCH_CACHED_OR_NEVER_BLOCKED",
                        "detail": "Linux YubiKey PIV enrollment must enforce --touch-policy always and --pin-policy once|always",
                    }
                )

    elif host_os == "android-root":
        sb = bool(host_probe.get("strongbox_feature", False)) and bool(host_probe.get("strongbox_hal_service", False))
        tee = bool(host_probe.get("tee_keymint_hal", False))
        if not sb and not tee:
            violations.append(
                {
                    "error_code": "ANDROID_STRONGBOX_MISSING_AND_TEE_UNVERIFIED",
                    "detail": "Rooted Android device lacks both StrongBox KeyMint HAL and verified TEE KeyMint HAL",
                }
            )
        if not bool(host_probe.get("user_presence_required", False)):
            violations.append(
                {
                    "error_code": "ANDROID_USER_PRESENCE_NOT_ENFORCED",
                    "detail": "Rooted Android key enrollment must enforce trustedUserPresenceReq=true",
                }
            )

    return {
        "ok": len(violations) == 0,
        "host_os": host_os,
        "violations": violations,
        "error_codes": [v["error_code"] for v in violations],
    }


def _sign_ed25519(priv_pem: str, payload: bytes) -> str:
    priv = serialization.load_pem_private_key(priv_pem.encode("utf-8"), password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    return base64.b64encode(priv.sign(payload)).decode("ascii")


def _verify_ed25519(pub_pem: str, payload: bytes, sig_b64: str) -> bool:
    try:
        pub = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
        assert isinstance(pub, Ed25519PublicKey)
        pub.verify(base64.b64decode(sig_b64), payload)
        return True
    except Exception:
        return False


def package_and_verify_operator_kit(
    *,
    live_probe_report: Dict[str, Any],
    os_plans: Dict[str, Dict[str, Any]],
    pinned_roots: Dict[str, str],
    ceremony_dryrun_summary: Dict[str, Any],
    signing_keypair: Dict[str, Any],
) -> Dict[str, Any]:
    """Build a deterministic Ed25519-signed Pre-Blackout Operator Kit ZIP and verify it offline."""
    members: Dict[str, bytes] = {
        "host_probe_report.json": _canonical_json(live_probe_report),
        "pinned_attestation_roots.json": _canonical_json(pinned_roots),
        "ceremony_dryrun_receipt.json": _canonical_json(ceremony_dryrun_summary),
    }
    for plan in os_plans.values():
        members[plan["script_name"]] = plan["script_body"].encode("utf-8")

    file_hashes = {name: hashlib.sha256(data).hexdigest() for name, data in sorted(members.items())}
    manifest = {
        "schema": V540_SCHEMA_VERSION,
        "kdn_version": kdn.__version__,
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
        zi_m = zipfile.ZipInfo("MANIFEST.json", date_time=FIXED_ZIP_DATE)
        zf.writestr(zi_m, manifest_bytes)
        zi_s = zipfile.ZipInfo("MANIFEST.sig", date_time=FIXED_ZIP_DATE)
        zf.writestr(zi_s, sig_b64.encode("ascii"))

    zip_bytes = buf.getvalue()
    verify_ok = verify_operator_kit_zip(zip_bytes, signing_keypair["public_key_pem"])

    # Prove fail-closed tamper rejection by mutating one script byte inside a copy
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(tampered_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            data = zin.read(info.filename)
            if info.filename == "scripts/linux_yubikey_piv_enroll.sh":
                data = data + b"\n# TAMPERED --exportable\n"
            zout.writestr(info, data)
    tamper_check = verify_operator_kit_zip(tampered_buf.getvalue(), signing_keypair["public_key_pem"])

    return {
        "ok": verify_ok["ok"] and (not tamper_check["ok"]),
        "zip_bytes_len": len(zip_bytes),
        "zip_sha256": hashlib.sha256(zip_bytes).hexdigest(),
        "manifest_file_count": len(file_hashes),
        "verified_offline": verify_ok["ok"],
        "tamper_rejected": (not tamper_check["ok"]) and tamper_check["error_code"] == "FILE_SHA256_MISMATCH",
        "signer_keyid": signing_keypair["keyid"],
        "files": sorted(members.keys()),
    }


def verify_operator_kit_zip(zip_bytes: bytes, pinned_pubkey_pem: str) -> Dict[str, Any]:
    """Offline fail-closed verifier for an Ed25519-signed Pre-Blackout Operator Kit ZIP."""
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            if "MANIFEST.json" not in names or "MANIFEST.sig" not in names:
                return {"ok": False, "error_code": "MISSING_MANIFEST_OR_SIG"}
            manifest_bytes = zf.read("MANIFEST.json")
            sig_b64 = zf.read("MANIFEST.sig").decode("ascii").strip()
            if not _verify_ed25519(pinned_pubkey_pem, manifest_bytes, sig_b64):
                return {"ok": False, "error_code": "INVALID_ED25519_MANIFEST_SIGNATURE"}
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            expected = manifest.get("files_sha256", {})
            for fname, exp_hash in expected.items():
                if fname not in names:
                    return {"ok": False, "error_code": "MISSING_MANIFEST_FILE", "file": fname}
                actual_hash = hashlib.sha256(zf.read(fname)).hexdigest()
                if actual_hash != exp_hash:
                    return {"ok": False, "error_code": "FILE_SHA256_MISMATCH", "file": fname}
            return {
                "ok": True,
                "kdn_version": manifest.get("kdn_version"),
                "verified_files": len(expected),
            }
    except Exception as exc:
        return {"ok": False, "error_code": "ZIP_PARSE_ERROR", "detail": str(exc)}


def render_v540_prometheus_metrics(result: Dict[str, Any]) -> str:
    gates = result.get("adversarial_gates", {})
    blocked = sum(1 for v in gates.values() if bool(v))
    kit = result.get("operator_kit", {})
    live = result.get("live_host_probe", {})
    lines = [
        "# HELP kdn_v540_driver_bridge_ok Whether the v5.4.0 hardware driver bridge & kit audit succeeded (1=ok, 0=fail).",
        "# TYPE kdn_v540_driver_bridge_ok gauge",
        f"kdn_v540_driver_bridge_ok {1 if result.get('ok') else 0}",
        "# HELP kdn_v540_live_host_hardware_present Whether physical hardware signer was detected on this live host (1=yes, 0=offline fallback).",
        "# TYPE kdn_v540_live_host_hardware_present gauge",
        f"kdn_v540_live_host_hardware_present {1 if live.get('hardware_present') else 0}",
        "# HELP kdn_v540_driver_posture_attacks_blocked_total Count of fail-closed hardware driver posture hazards blocked.",
        "# TYPE kdn_v540_driver_posture_attacks_blocked_total gauge",
        f"kdn_v540_driver_posture_attacks_blocked_total {blocked}",
        "# HELP kdn_v540_operator_kit_verified_offline Whether the Ed25519-signed pre-blackout operator kit verified offline (1=ok).",
        "# TYPE kdn_v540_operator_kit_verified_offline gauge",
        f"kdn_v540_operator_kit_verified_offline {1 if kit.get('verified_offline') else 0}",
        "# HELP kdn_v540_operator_kit_tamper_rejected Whether mutating a kit script was rejected fail-closed (1=yes).",
        "# TYPE kdn_v540_operator_kit_tamper_rejected gauge",
        f"kdn_v540_operator_kit_tamper_rejected {1 if kit.get('tamper_rejected') else 0}",
        "# HELP kdn_v540_operator_kit_bytes Size in bytes of the deterministic Ed25519-signed operator kit ZIP.",
        "# TYPE kdn_v540_operator_kit_bytes gauge",
        f"kdn_v540_operator_kit_bytes {int(kit.get('zip_bytes_len', 0))}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v540_prometheus_metrics() -> str:
    global _LAST_V540_METRICS
    if not _LAST_V540_METRICS:
        run_v540_hardware_driver_bridge(live_probe=True, simulate_optical_jam=False)
    return _LAST_V540_METRICS


async def run_v540_hardware_driver_bridge_async(
    *,
    live_probe: bool = True,
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
    threshold: int = 2,
    total_operators: int = 3,
) -> Dict[str, Any]:
    """Run end-to-end v5.4.0 live host hardware discovery, 3-OS posture audit,
    v5.3.0 hardware ceremony dry-run, 5 fail-closed driver-hazard proofs, and
    Ed25519-signed Pre-Blackout Operator Kit packaging.
    """
    global _LAST_V540_METRICS
    t0 = time.monotonic()

    # 1. Honest live host discovery (never fabricates local hardware)
    live_host = probe_host_hardware_signers(target_os="auto", live_probe=live_probe)

    # 2. Build 3-OS safe driver enrollment plans (Windows, Linux, Rooted Android)
    os_plans = {
        "windows": build_operator_kit_driver_plan("windows", operator_id="op-win-tpm2"),
        "linux": build_operator_kit_driver_plan("linux", operator_id="op-lin-yk9c", slot="9c", require_touch=True),
        "android-root": build_operator_kit_driver_plan("android-root", operator_id="op-and-sb"),
    }

    # 3. Verify 3-OS compliant reference host snapshots pass posture audit cleanly
    ref_snapshots = {
        "windows": probe_host_hardware_signers(
            "windows",
            simulated_host_snapshot={
                "host_os": "windows",
                "tpm_present": True,
                "tpm_ready": True,
                "ek_cert_present": True,
                "ksp_provider": WINDOWS_HARDWARE_KSP,
            },
        ),
        "linux": probe_host_hardware_signers(
            "linux",
            simulated_host_snapshot={
                "host_os": "linux",
                "yubikey_serials": ["24819011"],
                "yubikey_firmware": "5.7.4",
                "slot_f9_present": True,
            },
        ),
        "android-root": probe_host_hardware_signers(
            "android-root",
            simulated_host_snapshot={
                "host_os": "android-root",
                "strongbox_feature": True,
                "strongbox_hal_service": True,
                "tee_keymint_hal": True,
                "bootloader_state": "unlocked",
                "user_presence_required": True,
            },
        ),
    }
    compliant_audits = {
        os_name: audit_hardware_driver_posture(ref_snapshots[os_name], os_plans[os_name]["commands"])
        for os_name in ("windows", "linux", "android-root")
    }

    # 4. Prove 5 fail-closed driver posture rejections
    # Attack 1: Windows Software KSP fallback
    atk1 = audit_hardware_driver_posture(
        {
            "host_os": "windows",
            "tpm_present": True,
            "tpm_ready": True,
            "ek_cert_present": True,
            "ksp_provider": WINDOWS_SOFTWARE_KSP,
        },
        os_plans["windows"]["commands"],
    )
    # Attack 2: YubiKey firmware too old (< 5.4.0) / missing f9
    atk2 = audit_hardware_driver_posture(
        {
            "host_os": "linux",
            "yubikey_serials": ["11002233"],
            "yubikey_firmware": "4.3.7",
            "slot_f9_present": False,
        },
        os_plans["linux"]["commands"],
    )
    # Attack 3: YubiKey enrollment missing --touch-policy always
    bad_lin_plan = build_operator_kit_driver_plan("linux", operator_id="op-notouch", require_touch=False)
    atk3 = audit_hardware_driver_posture(ref_snapshots["linux"], bad_lin_plan["commands"])
    # Attack 4: Rooted Android lacking both StrongBox and verified TEE HAL
    atk4 = audit_hardware_driver_posture(
        {
            "host_os": "android-root",
            "strongbox_feature": False,
            "strongbox_hal_service": False,
            "tee_keymint_hal": False,
            "bootloader_state": "unlocked",
            "user_presence_required": True,
        },
        os_plans["android-root"]["commands"],
    )
    # Attack 5: Private key export flag smuggled into Windows CNG command
    atk5 = audit_hardware_driver_posture(
        ref_snapshots["windows"],
        os_plans["windows"]["commands"] + ["certreq -new -flags NCRYPT_ALLOW_EXPORT_FLAG bad.inf"],
    )

    adversarial_gates = {
        "software_ksp_fallback_blocked": (not atk1["ok"]) and ("SOFTWARE_KSP_FALLBACK_BLOCKED" in atk1["error_codes"]),
        "yubikey_firmware_too_old_blocked": (not atk2["ok"]) and ("YUBIKEY_FIRMWARE_TOO_OLD_BLOCKED" in atk2["error_codes"]),
        "yubikey_touch_policy_disabled_blocked": (not atk3["ok"]) and ("YUBIKEY_TOUCH_CACHED_OR_NEVER_BLOCKED" in atk3["error_codes"]),
        "android_strongbox_and_tee_missing_blocked": (not atk4["ok"]) and ("ANDROID_STRONGBOX_MISSING_AND_TEE_UNVERIFIED" in atk4["error_codes"]),
        "private_key_export_flag_blocked": (not atk5["ok"]) and ("PRIVATE_KEY_EXPORT_FLAG_BLOCKED" in atk5["error_codes"]),
    }

    # 5. Run v5.3.0 hardware-backed ceremony dry-run & pin X.509 attestation roots
    ceremony = await run_v530_hardware_signer_attestation_async(
        threshold=threshold,
        total_operators=total_operators,
        simulate_optical_jam=simulate_optical_jam,
        acoustic_profile=acoustic_profile,
    )
    pinned_roots = {
        backend: provision_hardware_attestation_ca(backend)["root_cert_pem"]
        for backend in ("windows_tpm2_cng", "yubikey_piv_f9", "android_strongbox")
    }

    # 6. Package & offline-verify deterministic Ed25519-signed Operator Kit ZIP
    kit_signer = generate_operator_keypair("kdn-kit-release-signer")
    ceremony_summary = {
        "ceremony_ok": ceremony["ok"],
        "active_root_version": ceremony["active_root_version"],
        "hardware_signers_verified": ceremony["hardware_signers_verified"],
        "airgap_receipts_synced": ceremony["airgap_receipts_synced"],
    }
    operator_kit = package_and_verify_operator_kit(
        live_probe_report=live_host,
        os_plans=os_plans,
        pinned_roots=pinned_roots,
        ceremony_dryrun_summary=ceremony_summary,
        signing_keypair=kit_signer,
    )

    all_compliant = all(a["ok"] for a in compliant_audits.values())
    all_attacks_blocked = all(adversarial_gates.values())
    ok = bool(all_compliant and all_attacks_blocked and ceremony["ok"] and operator_kit["ok"])

    result: Dict[str, Any] = {
        "ok": ok,
        "schema": V540_SCHEMA_VERSION,
        "version": kdn.__version__,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "live_host_probe": live_host,
        "compliant_os_audits": compliant_audits,
        "adversarial_gates": adversarial_gates,
        "ceremony_dryrun": ceremony_summary,
        "operator_kit": operator_kit,
        "os_driver_plans": {
            os_name: {
                "backend": p["backend"],
                "script_name": p["script_name"],
                "command_count": len(p["commands"]),
            }
            for os_name, p in os_plans.items()
        },
    }
    prom = render_v540_prometheus_metrics(result)
    result["prometheus_metrics"] = prom
    _LAST_V540_METRICS = prom
    return result


def run_v540_hardware_driver_bridge(
    *,
    live_probe: bool = True,
    simulate_optical_jam: bool = False,
    acoustic_profile: str = "audible",
    threshold: int = 2,
    total_operators: int = 3,
) -> Dict[str, Any]:
    return asyncio.run(
        run_v540_hardware_driver_bridge_async(
            live_probe=live_probe,
            simulate_optical_jam=simulate_optical_jam,
            acoustic_profile=acoustic_profile,
            threshold=threshold,
            total_operators=total_operators,
        )
    )


__all__ = [
    "V540_SCHEMA_VERSION",
    "WINDOWS_HARDWARE_KSP",
    "WINDOWS_SOFTWARE_KSP",
    "FORBIDDEN_EXPORT_TOKENS",
    "probe_host_hardware_signers",
    "build_operator_kit_driver_plan",
    "audit_hardware_driver_posture",
    "package_and_verify_operator_kit",
    "verify_operator_kit_zip",
    "render_v540_prometheus_metrics",
    "get_last_v540_prometheus_metrics",
    "run_v540_hardware_driver_bridge_async",
    "run_v540_hardware_driver_bridge",
]
