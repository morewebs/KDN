"""
Project KDN v2.67.0 — Rooted Android Magisk/KernelSU Module Integrity &
`netd`/TPROXY Policy Auditor (`kdn.platforms.android_module_auditor`)
=========================================================================

Audits flashable Magisk / KernelSU `.zip` bundles and `service.sh` /
`kdn-boot.conf` / `uninstall.sh` scripts offline for:
1. ZIP CRC integrity, required Magisk/KernelSU entries, Unix LF line endings,
   `#!/system/bin/sh` shebangs, executable `0o755` permissions, and `module.prop`.
2. `netd` fwmark preemption (`ip rule pref <= 9000`, 32-bit normalized fwmark),
   loopback `table` routing, and symmetric `uninstall.sh` teardown.
3. Per-UID TPROXY loop-prevention (`--uid-owner ... -j RETURN` before `TPROXY`),
   RFC1918/loopback bypass, `TTL --ttl-set 64` normalization, hotspot gateway
   `REDIRECT`, and Iran `10.10.34.34-36` DNS sinkhole hygiene.

Honest provenance: emits `evidence_type: "local_android_module_audit"`.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List

from .android_magisk import (
    REQUIRED_MAGISK_ZIP_ENTRIES,
    REQUIRED_MODULE_PROP_KEYS,
    MagiskModuleConfig,
    package_magisk_zip,
)
from .android_netd import normalize_fwmark_32bit

ANDROID_MODULE_AUDIT_SCHEMA_VERSION = "kdn.android_module_audit.v1"
VALID_TARGET_OSES = ("windows", "linux", "android-root")
IRAN_SINKHOLE_IPS = ("10.10.34.34", "10.10.34.35", "10.10.34.36")

_PREF_RE = re.compile(r"ip\s+rule\s+add\s+pref\s+(\d+)")


def _grade_score(score: int) -> str:
    if score >= 92:
        return "A_MODULE_VERIFIED"
    if score >= 80:
        return "B_MINOR_WARNINGS"
    if score >= 60:
        return "C_POLICY_RISK"
    return "F_MODULE_FAULT"


def _parse_kv_conf(conf_text: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    for line in conf_text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" in s:
            k, v = s.split("=", 1)
            kv[k.strip()] = v.strip()
    return kv


def audit_netd_tproxy_policy(
    service_sh_text: str,
    boot_conf_text: str,
    uninstall_sh_text: str = "",
) -> Dict[str, Any]:
    """Audit Rooted Android `service.sh`, `kdn-boot.conf`, and `uninstall.sh` policies."""
    score = 100
    findings: List[str] = []
    checks: Dict[str, bool] = {}

    combined = f"{boot_conf_text}\n{service_sh_text}\n{uninstall_sh_text}"
    sinkholes = [ip for ip in IRAN_SINKHOLE_IPS if ip in combined]
    checks["no_iran_sinkhole_ips"] = not sinkholes
    if sinkholes:
        score -= 35
        findings.append(f"Poisoned Iran DNS sinkhole IP(s) detected: {', '.join(sinkholes)}")

    kv = _parse_kv_conf(boot_conf_text)
    fwmark_raw = kv.get("KDN_FWMARK", "")
    try:
        _, fwmark_norm = normalize_fwmark_32bit(fwmark_raw)
        fwmark_ok = True
    except (ValueError, TypeError):
        fwmark_norm = ""
        fwmark_ok = False
    checks["fwmark_32bit_valid"] = fwmark_ok
    if not fwmark_ok:
        score -= 20
        findings.append(f"Invalid or missing 32-bit KDN_FWMARK in kdn-boot.conf: '{fwmark_raw}'.")

    pref_match = _PREF_RE.search(service_sh_text)
    pref_val = int(pref_match.group(1)) if pref_match else 99999
    checks["netd_pref_preempts_9000"] = pref_match is not None and pref_val <= 9000
    if not checks["netd_pref_preempts_9000"]:
        score -= 20
        findings.append("Missing `ip rule add pref <= 9000` to preempt Android netd routing.")

    checks["loopback_table_route_present"] = "ip route replace local 0.0.0.0/0 dev lo table" in service_sh_text
    if not checks["loopback_table_route_present"]:
        score -= 15
        findings.append("Missing loopback `ip route replace local 0.0.0.0/0 dev lo table` rule.")

    uid_pos = service_sh_text.find("--uid-owner")
    return_pos = service_sh_text.find("-j RETURN", uid_pos if uid_pos >= 0 else 0)
    tproxy_pos = service_sh_text.find("-j TPROXY")
    checks["uid_loop_exclusion_before_tproxy"] = (
        uid_pos >= 0 and return_pos > uid_pos and tproxy_pos > return_pos
    )
    if not checks["uid_loop_exclusion_before_tproxy"]:
        score -= 25
        findings.append("Missing `--uid-owner ... -j RETURN` loop-prevention rule before `TPROXY`.")

    checks["private_subnet_bypass"] = (
        "127.0.0.0/8 -j RETURN" in service_sh_text and "10.0.0.0/8 -j RETURN" in service_sh_text
    )
    if not checks["private_subnet_bypass"]:
        score -= 10
        findings.append("Missing RFC1918/loopback `-j RETURN` bypass rules in TPROXY chain.")

    checks["ttl_normalization_present"] = "--ttl-set" in service_sh_text
    if not checks["ttl_normalization_present"]:
        score -= 8
        findings.append("Missing outbound `TTL --ttl-set` normalization against tethering DPI.")

    hotspot_enabled = kv.get("KDN_HOTSPOT_ENABLE", "0") == "1"
    if hotspot_enabled:
        checks["hotspot_redirect_present"] = (
            "KDN_HOTSPOT" in service_sh_text and "--dport 53 -j REDIRECT" in service_sh_text
        )
        if not checks["hotspot_redirect_present"]:
            score -= 10
            findings.append("Hotspot gateway enabled in kdn-boot.conf but DNS/TCP REDIRECT rules missing.")
    else:
        checks["hotspot_redirect_present"] = True

    checks["symmetric_uninstall_cleanup"] = (
        "ip rule del" in uninstall_sh_text and "KDN_ANDROID" in uninstall_sh_text
    )
    if not checks["symmetric_uninstall_cleanup"]:
        score -= 8
        findings.append("uninstall.sh missing symmetric `ip rule del` / `KDN_ANDROID` cleanup.")

    score = max(0, score)
    return {
        "valid": score >= 80 and checks["no_iran_sinkhole_ips"] and checks["uid_loop_exclusion_before_tproxy"],
        "score": score,
        "grade": _grade_score(score),
        "fwmark_normalized": fwmark_norm,
        "netd_rule_pref": pref_val if pref_match else None,
        "checks": checks,
        "findings": findings or ["All Rooted Android netd, TPROXY loop-exclusion, and TTL checks passed."],
    }


def audit_magisk_zip_bytes(zip_bytes: bytes) -> Dict[str, Any]:
    """Audit raw bytes of a Magisk / KernelSU `.zip` archive offline."""
    errors: List[str] = []
    warnings: List[str] = []
    module_prop_parsed: Dict[str, str] = {}
    extracted: Dict[str, str] = {}

    sha256_hex = hashlib.sha256(zip_bytes).hexdigest()

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            bad_crc = zf.testzip()
            if bad_crc is not None:
                errors.append(f"Corrupt ZIP entry CRC: {bad_crc}")

            names = set(zf.namelist())
            for req in REQUIRED_MAGISK_ZIP_ENTRIES:
                if req not in names:
                    errors.append(f"Missing required Magisk entry: {req}")

            for info in zf.infolist():
                if info.is_dir():
                    continue
                data = zf.read(info.filename)
                if info.filename.endswith((".sh", ".prop", ".conf")) or info.filename.endswith(
                    ("update-binary", "updater-script")
                ):
                    if b"\r\n" in data:
                        errors.append(f"Windows CRLF detected in {info.filename} (must be Unix LF)")

                if info.filename.endswith(".sh"):
                    if not data.startswith(b"#!/system/bin/sh\n"):
                        errors.append(f"Missing #!/system/bin/sh shebang in {info.filename}")
                    unix_mode = (info.external_attr >> 16) & 0o777
                    if unix_mode and (unix_mode & 0o111) == 0:
                        warnings.append(f"Non-executable Unix mode {oct(unix_mode)} on {info.filename}")

                if info.filename in ("service.sh", "kdn-boot.conf", "uninstall.sh"):
                    extracted[info.filename] = data.decode("utf-8", errors="replace")

                if info.filename == "module.prop":
                    for line in data.decode("utf-8", errors="replace").splitlines():
                        if "=" in line:
                            k, v = line.split("=", 1)
                            module_prop_parsed[k.strip()] = v.strip()
                    for key in REQUIRED_MODULE_PROP_KEYS:
                        if not module_prop_parsed.get(key):
                            errors.append(f"module.prop missing required key: {key}")

                if info.filename == "META-INF/com/google/android/updater-script":
                    if b"#MAGISK" not in data:
                        errors.append("updater-script must contain #MAGISK marker")

            file_count = len([i for i in zf.infolist() if not i.is_dir()])
    except zipfile.BadZipFile as exc:
        return {
            "zip_valid": False,
            "errors": [f"Invalid ZIP archive: {exc}"],
            "warnings": [],
            "file_count": 0,
            "sha256": sha256_hex,
            "module_prop": {},
            "policy_audit": {
                "valid": False,
                "score": 0,
                "grade": "F_MODULE_FAULT",
                "checks": {},
                "findings": ["Archive unreadable."],
            },
        }

    policy_audit = audit_netd_tproxy_policy(
        service_sh_text=extracted.get("service.sh", ""),
        boot_conf_text=extracted.get("kdn-boot.conf", ""),
        uninstall_sh_text=extracted.get("uninstall.sh", ""),
    )

    zip_valid = len(errors) == 0
    if not zip_valid:
        policy_audit["score"] = max(0, policy_audit["score"] - 25 * len(errors))
        policy_audit["grade"] = _grade_score(policy_audit["score"])
        policy_audit["valid"] = False

    return {
        "zip_valid": zip_valid,
        "errors": errors,
        "warnings": warnings,
        "file_count": file_count,
        "sha256": sha256_hex,
        "module_prop": module_prop_parsed,
        "policy_audit": policy_audit,
    }


def build_android_module_audit_os_commands(target_os: str = "android-root") -> Dict[str, Any]:
    os_norm = target_os.strip().lower()
    if os_norm not in VALID_TARGET_OSES:
        raise ValueError(f"Unsupported target_os '{target_os}'. Choose from {VALID_TARGET_OSES}.")

    if os_norm == "windows":
        return {
            "target_os": "windows",
            "commands": [
                "kdn android-module-audit --target-os windows",
                "kdn magisk-zip --out-zip kdn-magisk.zip",
                "adb push kdn-magisk.zip /data/local/tmp/kdn-magisk.zip",
            ],
            "notes": "Build, audit, and ADB-stage Magisk/KernelSU module from a Windows host.",
        }
    if os_norm == "linux":
        return {
            "target_os": "linux",
            "commands": [
                "kdn android-module-audit --target-os linux",
                "kdn magisk-zip --out-zip kdn-magisk.zip",
                "adb push kdn-magisk.zip /data/local/tmp/kdn-magisk.zip",
            ],
            "notes": "Build, audit, and ADB-stage Magisk/KernelSU module from a Linux host.",
        }
    return {
        "target_os": "android-root",
        "commands": [
            "kdn android-module-audit --target-os android-root",
            'su -c "magisk --install-module /data/local/tmp/kdn-magisk.zip || ksud module install /data/local/tmp/kdn-magisk.zip"',
        ],
        "notes": "On-device Rooted Android (su) Magisk / KernelSU module audit and installation plan.",
    }


def audit_android_module_suite(
    kdn_uid: int = 10250,
    tproxy_port: int = 12345,
    dns_port: int = 5353,
    fwmark: str = "0x2000",
    route_table: int = 200,
    enable_hotspot_gateway: bool = True,
    hotspot_iface: str = "wlan1",
    normalize_ttl: int = 64,
    target_os: str = "android-root",
) -> Dict[str, Any]:
    """
    Package a flashable Magisk/KernelSU `.zip` in a temporary directory and run
    full ZIP structural + `netd`/TPROXY policy verification offline.
    """
    os_plan = build_android_module_audit_os_commands(target_os=target_os)

    cfg = MagiskModuleConfig(
        kdn_uid=int(kdn_uid),
        tproxy_port=int(tproxy_port),
        dns_port=int(dns_port),
        fwmark=str(fwmark),
        route_table=int(route_table),
        enable_hotspot_gateway=bool(enable_hotspot_gateway),
        hotspot_iface=str(hotspot_iface),
        normalize_ttl=int(normalize_ttl),
    )

    with tempfile.TemporaryDirectory(prefix="kdn_mod_audit_") as tmpdir:
        zip_path = Path(tmpdir) / "kdn-magisk-audit.zip"
        pkg_info = package_magisk_zip(zip_path, cfg=cfg)
        audit_res = audit_magisk_zip_bytes(zip_path.read_bytes())

    core_payload = {
        "schema_version": ANDROID_MODULE_AUDIT_SCHEMA_VERSION,
        "evidence_type": "local_android_module_audit",
        "zip_sha256": audit_res["sha256"],
        "zip_size_bytes": pkg_info["size_bytes"],
        "file_count": audit_res["file_count"],
        "zip_valid": audit_res["zip_valid"],
        "zip_errors": audit_res["errors"],
        "zip_warnings": audit_res["warnings"],
        "module_prop": audit_res["module_prop"],
        "policy_audit": audit_res["policy_audit"],
    }
    audit_sha256 = hashlib.sha256(
        json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        **core_payload,
        "os_plan": os_plan,
        "audit_sha256": audit_sha256,
    }


__all__ = [
    "ANDROID_MODULE_AUDIT_SCHEMA_VERSION",
    "IRAN_SINKHOLE_IPS",
    "VALID_TARGET_OSES",
    "audit_android_module_suite",
    "audit_magisk_zip_bytes",
    "audit_netd_tproxy_policy",
    "build_android_module_audit_os_commands",
]
