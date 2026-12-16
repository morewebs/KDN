"""
Project KDN v2.79.0 — Offline Pre-Blackout Deployment Bundle & Signed Readiness
Attestation Exporter (`kdn.probe.readiness_bundle_exporter`)
===============================================================================

Packages the 6-pillar v2.78.0 Master Blackout Readiness Rollup scorecard,
operator Markdown checklist, compiled split-tunnel & sidecar parity configs,
target-OS deployment artifacts (Windows WinDivert PowerShell helper, Linux
nftables script, or Rooted Android flashable Magisk/KernelSU module ZIP), and
air-gapped OOB handoff metadata into a deterministic `.zip` archive sealed with
an HMAC-SHA256-signed `ATTESTATION.json`.

Provides a zero-network offline verifier (`verify_readiness_bundle`) that
validates ZIP CRC integrity, per-file SHA-256 digests, extra/missing file
detection, HMAC-SHA256 attestation signature authenticity, and Go/No-Go verdict
gating before deployment.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import io
import json
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__


BUNDLE_SCHEMA_VERSION = "2.79.0"
SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")
DEFAULT_SIGNING_KEY = "kdn-v279-default-attestation-key"
FIXED_ZIP_DATE_TIME: Tuple[int, int, int, int, int, int] = (2026, 12, 15, 0, 0, 0)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sign_attestation(unsigned_payload: Dict[str, Any], signing_key: str) -> str:
    key_bytes = (signing_key or DEFAULT_SIGNING_KEY).encode("utf-8")
    msg_bytes = _canonical_json_bytes(unsigned_payload)
    return hmac.new(key_bytes, msg_bytes, hashlib.sha256).hexdigest()


def _build_os_artifacts(target_os: str) -> Dict[str, bytes]:
    import kdn.evasion  # noqa: F401  # ensure evasion initializes before windows_windivert

    artifacts: Dict[str, bytes] = {}
    if target_os == "windows":
        from kdn.platforms.windows_windivert import generate_windivert_ps1_script

        ps1 = generate_windivert_ps1_script(target_port=443, fake_ttl=4)
        artifacts["os/windows/apply_windivert.ps1"] = ps1.encode("utf-8")
        artifacts["os/windows/deploy_windows.md"] = (
            "# Project KDN — Windows Pre-Blackout Deployment\n\n"
            "1. Verify `ATTESTATION.json` offline before applying rules.\n"
            "2. Run `kdn --json windivert-live --simulate` to dry-run packet splitting.\n"
            "3. Launch `os/windows/apply_windivert.ps1` from an elevated PowerShell prompt.\n"
            "4. Apply `configs/split_tunnel_policy.json` NRPT/Firewall rules.\n"
        ).encode("utf-8")
    elif target_os == "android-root":
        from kdn.platforms.android_magisk import package_magisk_zip

        with tempfile.TemporaryDirectory(prefix="kdn_v279_magisk_") as tmpdir:
            magisk_zip_path = Path(tmpdir) / "kdn-magisk-module.zip"
            pkg_meta = package_magisk_zip(magisk_zip_path)
            artifacts["os/android-root/kdn-magisk-module.zip"] = magisk_zip_path.read_bytes()
            artifacts["os/android-root/magisk_manifest.json"] = (
                json.dumps(pkg_meta, indent=2, sort_keys=True).encode("utf-8")
            )
        artifacts["os/android-root/deploy_android_root.md"] = (
            "# Project KDN — Rooted Android (su / Magisk / KernelSU) Deployment\n\n"
            "1. Verify `ATTESTATION.json` offline.\n"
            "2. Flash `os/android-root/kdn-magisk-module.zip` in Magisk or KernelSU.\n"
            "3. Confirm `ip rule pref 8900/9000` preempts Android `netd` and excludes KDN UID.\n"
            "4. Reboot and verify via `kdn --json android-adb --mode audit`.\n"
        ).encode("utf-8")
    elif target_os == "linux":
        linux_script = (
            "#!/usr/bin/env bash\n"
            "set -euo pipefail\n"
            "# Project KDN v2.79.0 — Linux Pre-Blackout nftables / TPROXY Dry-Run Helper\n"
            "echo \"[KDN] Verify ATTESTATION.json before applying kernel hooks.\"\n"
            "echo \"[KDN] Dry-run command: kdn --json os-hook --os linux --op tproxy\"\n"
            "echo \"[KDN] Sidecar config: configs/sidecar_parity_audit.json\"\n"
        )
        artifacts["os/linux/deploy_linux_nftables.sh"] = linux_script.encode("utf-8")
        artifacts["os/linux/deploy_linux.md"] = (
            "# Project KDN — Linux Pre-Blackout Deployment\n\n"
            "1. Verify `ATTESTATION.json` offline.\n"
            "2. Inspect `configs/split_tunnel_policy.json` (`nftables` cgroupv2/skuid rules).\n"
            "3. Start sidecar or KDN client using `configs/sidecar_parity_audit.json`.\n"
        ).encode("utf-8")
    else:
        artifacts["os/unsupported/README.txt"] = (
            f"Unsupported target_os '{target_os}'. Supported: windows, linux, android-root.\n"
        ).encode("utf-8")
    return artifacts


def _write_deterministic_zip(file_map: Dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for path in sorted(file_map.keys()):
            info = zipfile.ZipInfo(filename=path, date_time=FIXED_ZIP_DATE_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            if path.endswith(".sh"):
                info.external_attr = 0o755 << 16
            zf.writestr(info, file_map[path])
    return buf.getvalue()


def verify_readiness_bundle(
    zip_bytes: bytes,
    *,
    signing_key: str = DEFAULT_SIGNING_KEY,
    require_go_verdict: bool = True,
) -> Dict[str, Any]:
    """Verify a signed KDN v2.79.0 pre-blackout deployment `.zip` bundle offline."""
    bundle_zip_sha256 = _sha256_hex(zip_bytes)
    findings: List[str] = []
    tampered_files: List[str] = []
    missing_files: List[str] = []
    extra_files: List[str] = []

    try:
        zf_ctx = zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        return {
            "ok": False,
            "valid": False,
            "version": BUNDLE_SCHEMA_VERSION,
            "evidence_type": "local_signed_readiness_bundle_verification",
            "signature_valid": False,
            "verdict_gate_passed": False,
            "files_verified": 0,
            "total_files": 0,
            "tampered_files": [],
            "missing_files": ["ATTESTATION.json"],
            "extra_files": [],
            "bundle_zip_sha256": bundle_zip_sha256,
            "findings": [f"Invalid ZIP archive: {exc}"],
        }

    with zf_ctx as zf:
        bad_member = zf.testzip()
        if bad_member is not None:
            findings.append(f"ZIP CRC check failed for member: {bad_member}")

        names = set(zf.namelist())
        if "ATTESTATION.json" not in names:
            findings.append("Missing ATTESTATION.json in deployment bundle.")
            return {
                "ok": True,
                "valid": False,
                "version": BUNDLE_SCHEMA_VERSION,
                "evidence_type": "local_signed_readiness_bundle_verification",
                "signature_valid": False,
                "verdict_gate_passed": False,
                "files_verified": 0,
                "total_files": 0,
                "tampered_files": [],
                "missing_files": ["ATTESTATION.json"],
                "extra_files": sorted(names),
                "bundle_zip_sha256": bundle_zip_sha256,
                "findings": findings,
            }

        try:
            att = json.loads(zf.read("ATTESTATION.json").decode("utf-8"))
        except Exception as exc:
            findings.append(f"Corrupt ATTESTATION.json: {exc}")
            return {
                "ok": True,
                "valid": False,
                "version": BUNDLE_SCHEMA_VERSION,
                "evidence_type": "local_signed_readiness_bundle_verification",
                "signature_valid": False,
                "verdict_gate_passed": False,
                "files_verified": 0,
                "total_files": 0,
                "tampered_files": ["ATTESTATION.json"],
                "missing_files": [],
                "extra_files": [],
                "bundle_zip_sha256": bundle_zip_sha256,
                "findings": findings,
            }

        recorded_sig = str(att.get("attestation_hmac_sha256", ""))
        unsigned_payload = {k: v for k, v in att.items() if k != "attestation_hmac_sha256"}
        expected_sig = _sign_attestation(unsigned_payload, signing_key)
        signature_valid = bool(recorded_sig) and hmac.compare_digest(recorded_sig, expected_sig)
        if not signature_valid:
            findings.append("HMAC-SHA256 attestation signature mismatch (wrong key or tampered ATTESTATION.json).")

        manifest_files = att.get("files", [])
        expected_paths = set()
        files_verified = 0
        for entry in manifest_files:
            rel_path = str(entry.get("path", ""))
            expected_paths.add(rel_path)
            if rel_path not in names:
                missing_files.append(rel_path)
                findings.append(f"Missing attested file: {rel_path}")
                continue
            raw = zf.read(rel_path)
            actual_sha = _sha256_hex(raw)
            actual_size = len(raw)
            if actual_sha != entry.get("sha256") or actual_size != entry.get("size_bytes"):
                tampered_files.append(rel_path)
                findings.append(
                    f"Integrity mismatch for {rel_path}: expected sha256={entry.get('sha256')}, got {actual_sha}."
                )
            else:
                files_verified += 1

        unlisted = sorted(names - expected_paths - {"ATTESTATION.json"})
        if unlisted:
            extra_files.extend(unlisted)
            findings.append(f"Unattested extra files present in archive: {', '.join(unlisted)}")

    readiness_verdict = str(att.get("readiness_verdict", "UNKNOWN"))
    all_pillars_passed = bool(att.get("all_pillars_passed", False))
    verdict_gate_passed = (
        (readiness_verdict == "GO_BLACKOUT_READY" and all_pillars_passed)
        if require_go_verdict
        else True
    )
    if require_go_verdict and not verdict_gate_passed:
        findings.append(
            f"Go/No-Go deployment gate failed: verdict={readiness_verdict}, all_pillars_passed={all_pillars_passed}."
        )

    valid = (
        signature_valid
        and not tampered_files
        and not missing_files
        and not extra_files
        and verdict_gate_passed
        and not findings
    )

    return {
        "ok": True,
        "valid": valid,
        "version": BUNDLE_SCHEMA_VERSION,
        "evidence_type": "local_signed_readiness_bundle_verification",
        "target_os": att.get("target_os"),
        "master_readiness_score": att.get("master_readiness_score"),
        "grade": att.get("grade"),
        "readiness_verdict": readiness_verdict,
        "all_pillars_passed": all_pillars_passed,
        "rollup_sha256": att.get("rollup_sha256"),
        "signature_valid": signature_valid,
        "verdict_gate_passed": verdict_gate_passed,
        "files_verified": files_verified,
        "total_files": len(manifest_files),
        "tampered_files": tampered_files,
        "missing_files": missing_files,
        "extra_files": extra_files,
        "bundle_zip_sha256": bundle_zip_sha256,
        "findings": findings,
    }


async def export_readiness_bundle_async(
    *,
    target_os: str = "linux",
    signing_key: str = DEFAULT_SIGNING_KEY,
    traffic_profile: str = "aparat_hls_video",
    dpi_scenario: str = "mci-rst-injection",
    cdn_scenario: str = "iran-nov2026-cf-throttle",
    block_dot_853: bool = True,
    block_webrtc_stun: bool = True,
    min_go_score: float = 90.0,
    require_go_verdict: bool = False,
    include_zip_base64: bool = False,
    output_zip_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the 6-pillar Master Readiness Rollup and seal a signed deployment `.zip`."""
    from kdn.carriers.sidecar_auditor import audit_sidecar_parity_suite
    from kdn.probe.master_readiness_auditor import audit_master_readiness_async
    from kdn.router.split_tunnel import run_split_tunnel_compile_only

    os_norm = (target_os or "linux").strip().lower()

    rollup = await audit_master_readiness_async(
        target_os=os_norm,
        traffic_profile=traffic_profile,
        dpi_scenario=dpi_scenario,
        cdn_scenario=cdn_scenario,
        block_dot_853=block_dot_853,
        block_webrtc_stun=block_webrtc_stun,
        min_go_score=min_go_score,
    )

    if require_go_verdict and (
        rollup.get("readiness_verdict") != "GO_BLACKOUT_READY"
        or not rollup.get("all_pillars_passed", False)
    ):
        return {
            "ok": False,
            "version": BUNDLE_SCHEMA_VERSION,
            "package_version": __version__,
            "evidence_type": "local_signed_readiness_bundle",
            "target_os": os_norm,
            "master_readiness_score": rollup["master_readiness_score"],
            "grade": rollup["grade"],
            "readiness_verdict": rollup["readiness_verdict"],
            "all_pillars_passed": rollup["all_pillars_passed"],
            "rollup_sha256": rollup["rollup_sha256"],
            "blocked_reason": (
                f"Export blocked by require_go_verdict=True: "
                f"verdict={rollup['readiness_verdict']}, score={rollup['master_readiness_score']}"
            ),
            "aggregated_findings": rollup.get("aggregated_findings", []),
        }

    file_map: Dict[str, bytes] = {}
    file_map["master_readiness_report.json"] = (
        json.dumps(rollup, indent=2, sort_keys=True).encode("utf-8")
    )
    file_map["READINESS_CHECKLIST.md"] = str(rollup["markdown_report"]).encode("utf-8")

    # Compile split-tunnel policy & sidecar parity configs
    effective_os = os_norm if os_norm in SUPPORTED_TARGET_OS else "linux"
    split_cfg = run_split_tunnel_compile_only(
        scenario="iran-nin-banking-direct",
        target_os=effective_os,
    )
    file_map["configs/split_tunnel_policy.json"] = (
        json.dumps(split_cfg, indent=2, sort_keys=True).encode("utf-8")
    )

    sidecar_cfg = audit_sidecar_parity_suite(target_os=effective_os)
    file_map["configs/sidecar_parity_audit.json"] = (
        json.dumps(sidecar_cfg, indent=2, sort_keys=True).encode("utf-8")
    )

    # Target-OS artifacts
    file_map.update(_build_os_artifacts(os_norm))

    # Air-gapped OOB handoff manifest
    oob_manifest = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "target_os": os_norm,
        "readiness_verdict": rollup["readiness_verdict"],
        "master_readiness_score": rollup["master_readiness_score"],
        "rollup_sha256": rollup["rollup_sha256"],
        "recommended_oob_channels": [
            "fountain-qr-animated",
            "acoustic-fsk-wav",
            "lan-udp-x25519-sas",
        ],
    }
    file_map["oob/oob_handoff_manifest.json"] = (
        json.dumps(oob_manifest, indent=2, sort_keys=True).encode("utf-8")
    )

    # Build signed ATTESTATION.json
    file_entries = [
        {
            "path": path,
            "size_bytes": len(file_map[path]),
            "sha256": _sha256_hex(file_map[path]),
        }
        for path in sorted(file_map.keys())
    ]
    unsigned_attestation = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "package_version": __version__,
        "evidence_type": "local_signed_readiness_bundle",
        "target_os": os_norm,
        "master_readiness_score": rollup["master_readiness_score"],
        "grade": rollup["grade"],
        "readiness_verdict": rollup["readiness_verdict"],
        "all_pillars_passed": rollup["all_pillars_passed"],
        "rollup_sha256": rollup["rollup_sha256"],
        "file_count": len(file_entries),
        "files": file_entries,
    }
    sig_hex = _sign_attestation(unsigned_attestation, signing_key)
    attestation = dict(unsigned_attestation)
    attestation["attestation_hmac_sha256"] = sig_hex
    file_map["ATTESTATION.json"] = (
        json.dumps(attestation, indent=2, sort_keys=True).encode("utf-8")
    )

    zip_bytes = _write_deterministic_zip(file_map)
    bundle_zip_sha256 = _sha256_hex(zip_bytes)
    bundle_filename = f"kdn-readiness-bundle-{os_norm}-v{BUNDLE_SCHEMA_VERSION}.zip"

    saved_path: Optional[str] = None
    if output_zip_path:
        out_p = Path(output_zip_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(zip_bytes)
        saved_path = str(out_p)

    self_verif = verify_readiness_bundle(
        zip_bytes,
        signing_key=signing_key,
        require_go_verdict=False,
    )

    res: Dict[str, Any] = {
        "ok": True,
        "version": BUNDLE_SCHEMA_VERSION,
        "package_version": __version__,
        "evidence_type": "local_signed_readiness_bundle",
        "target_os": os_norm,
        "master_readiness_score": rollup["master_readiness_score"],
        "grade": rollup["grade"],
        "readiness_verdict": rollup["readiness_verdict"],
        "all_pillars_passed": rollup["all_pillars_passed"],
        "rollup_sha256": rollup["rollup_sha256"],
        "attestation_hmac_sha256": sig_hex,
        "bundle_filename": bundle_filename,
        "bundle_zip_sha256": bundle_zip_sha256,
        "bundle_zip_size_bytes": len(zip_bytes),
        "file_count": len(file_entries),
        "bundled_files": [e["path"] for e in file_entries],
        "self_verification": self_verif,
    }
    if saved_path is not None:
        res["output_zip_path"] = saved_path
    if include_zip_base64:
        res["bundle_zip_base64"] = base64.b64encode(zip_bytes).decode("ascii")
    return res


def export_readiness_bundle(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper around `export_readiness_bundle_async`."""
    return asyncio.run(export_readiness_bundle_async(**kwargs))


__all__ = [
    "BUNDLE_SCHEMA_VERSION",
    "DEFAULT_SIGNING_KEY",
    "SUPPORTED_TARGET_OS",
    "export_readiness_bundle",
    "export_readiness_bundle_async",
    "verify_readiness_bundle",
]
