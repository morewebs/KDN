"""
Project KDN v2.58.0 — Rooted Android Magisk / KernelSU Unattended Field-Study
Collector Module Builder & Verifier (`kdn.platforms.android_study_module`)
=============================================================================

Generates a self-contained, flashable Magisk / KernelSU / APatch `.zip` module
that periodically captures sanitized, zero-PII cellular ISP censorship snapshots
(Iran MCI / Irancell / Rightel / Shatel Mobile or custom ISP labels) and writes
MANIFEST-signed study bundles to `/sdcard/Download/kdn_study_bundles/` for direct
drag-and-drop into `/supervised` Section 5 (`kdn study-import`) & Section 6
(`kdn paper-build`).

Privacy & Safety Guarantees:
  - Strictly maps public MCC+MNC operator codes (`43211`, `43235`, `43220`,
    `43219`) to generic ISP labels (`ir-mci`, `ir-irancell`, `ir-rightel`,
    `ir-shatel-mobile`) without ever reading IMEI, IMSI, ICCID, phone numbers,
    device serials, or Wi-Fi BSSIDs.
  - Enforces a battery-percentage floor (`min_battery_pct`, default 25%) and
    cooldown interval (`interval_sec`, default 3600s) to protect device battery.
  - Auto-verifies LF line endings, POSIX shebangs, required Magisk entries,
    `PROVENANCE` SHA-256 digests, and zero-PII script compliance.
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .. import __version__


REQUIRED_STUDY_MODULE_ENTRIES: Tuple[str, ...] = (
    "META-INF/com/google/android/update-binary",
    "META-INF/com/google/android/updater-script",
    "module.prop",
    "customize.sh",
    "service.sh",
    "action.sh",
    "uninstall.sh",
    "kdn-study.conf",
    "collect_snapshot.sh",
    "MANIFEST.json",
)

# Strictly public MCC+MNC -> generic ISP label map (zero subscriber identifiers)
PUBLIC_MCC_MNC_ISP_MAP: Dict[str, str] = {
    "43211": "ir-mci",
    "43235": "ir-irancell",
    "43220": "ir-rightel",
    "43219": "ir-shatel-mobile",
    "43232": "ir-taliya",
}

# Forbidden PII-harvesting commands/properties that must NEVER appear in generated scripts
FORBIDDEN_PII_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("imei", r"(?i)(ro\.ril\.oem\.imei|service\s+call\s+iphonesubinfo|\bimei\b)"),
    ("imsi", r"(?i)(gsm\.sim\.imsi|\bimsi\b)"),
    ("iccid", r"(?i)(gsm\.sim\.iccid|\biccid\b)"),
    ("serialno", r"(?i)(ro\.serialno|ro\.boot\.serialno)"),
    ("android_id", r"(?i)(settings\s+get\s+secure\s+android_id)"),
)


@dataclass
class AndroidStudyModuleConfig:
    module_id: str = "kdn_field_study_collector"
    module_name: str = "Project KDN Unattended ISP Field-Study Collector"
    isp_label: str = "auto"
    interval_sec: int = 3600
    min_battery_pct: int = 25
    max_bundles_retained: int = 48
    output_dir: str = "/sdcard/Download/kdn_study_bundles"
    kdn_repo_dir: str = "/data/local/tmp/KDN"
    python_bin: str = "/data/data/com.termux/files/usr/bin/python3"
    only_on_cellular: bool = False
    dry_run_demo: bool = False


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sanitize_label(label: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9._-]+", "-", label.strip()).strip("-")
    return cleaned or "auto"


def _render_module_files(cfg: AndroidStudyModuleConfig) -> Dict[str, str]:
    ver_code = __version__.replace(".", "")
    isp_safe = _sanitize_label(cfg.isp_label)
    interval = max(300, int(cfg.interval_sec))
    min_batt = max(10, min(90, int(cfg.min_battery_pct)))
    max_ret = max(4, min(500, int(cfg.max_bundles_retained)))

    update_binary = """#!/sbin/sh
#################
# Initialization
#################
umask 022
OUTFD=$2
ZIPFILE=$3
mount /data 2>/dev/null
[ -f /data/adb/magisk/util_functions.sh ] && . /data/adb/magisk/util_functions.sh
[ -f /data/adb/ksu/bin/busybox ] && export PATH="/data/adb/ksu/bin:$PATH"
install_module
exit 0
"""

    updater_script = "#MAGISK\n"

    module_prop = (
        f"id={cfg.module_id}\n"
        f"name={cfg.module_name}\n"
        f"version=v{__version__}\n"
        f"versionCode={ver_code}\n"
        f"author=Project KDN Contributors\n"
        f"description=Unattended zero-PII multi-day ISP censorship drift collector writing SHA-256 MANIFEST bundles to {cfg.output_dir}\n"
    )

    customize_sh = f"""#!/system/bin/sh
SKIPUNZIP=0
ui_print "- Installing {cfg.module_name} v{__version__}"
if [ "${{API:-30}}" -lt 26 ]; then
  abort "! Android 8.0+ (API 26+) required"
fi
mkdir -p "{cfg.output_dir}" 2>/dev/null || true
set_perm_recursive "$MODPATH" 0 0 0755 0644
set_perm "$MODPATH/service.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755
set_perm "$MODPATH/collect_snapshot.sh" 0 0 0755
ui_print "- Output dir: {cfg.output_dir}"
ui_print "- Zero-PII mode enabled (no subscriber/hardware IDs read)"
"""

    conf_file = (
        f"# Project KDN v{__version__} Unattended Field-Study Collector Configuration\n"
        f"KDN_ISP_LABEL=\"{isp_safe}\"\n"
        f"KDN_INTERVAL_SEC={interval}\n"
        f"KDN_MIN_BATTERY_PCT={min_batt}\n"
        f"KDN_MAX_BUNDLES_RETAINED={max_ret}\n"
        f"KDN_OUTPUT_DIR=\"{cfg.output_dir}\"\n"
        f"KDN_REPO_DIR=\"{cfg.kdn_repo_dir}\"\n"
        f"KDN_PYTHON_BIN=\"{cfg.python_bin}\"\n"
        f"KDN_ONLY_ON_CELLULAR={1 if cfg.only_on_cellular else 0}\n"
        f"KDN_DRY_RUN_DEMO={1 if cfg.dry_run_demo else 0}\n"
    )

    collect_snapshot_sh = """#!/system/bin/sh
# Project KDN Unattended Zero-PII Snapshot Collector (POSIX sh, Magisk/KernelSU)
MODDIR="${0%/*}"
[ -f "$MODDIR/kdn-study.conf" ] && . "$MODDIR/kdn-study.conf"

LOGFILE="$KDN_OUTPUT_DIR/kdn_collector.log"
mkdir -p "$KDN_OUTPUT_DIR" 2>/dev/null || exit 0

# 1. Battery floor guard
BATT=100
if [ -r /sys/class/power_supply/battery/capacity ]; then
  BATT="$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || echo 100)"
fi
if [ "$BATT" -lt "${KDN_MIN_BATTERY_PCT:-25}" ]; then
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) skip: battery=${BATT}% < ${KDN_MIN_BATTERY_PCT}%" >> "$LOGFILE"
  exit 0
fi

# 2. Optional cellular-only guard (check rmnet/ccmni default route)
if [ "${KDN_ONLY_ON_CELLULAR:-0}" -eq 1 ]; then
  if ! ip route get 1.1.1.1 2>/dev/null | grep -Eq 'rmnet|ccmni|wwan|seth_lte'; then
    echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) skip: not on cellular interface" >> "$LOGFILE"
    exit 0
  fi
fi

# 3. Map public MCC+MNC operator code to generic ISP label (zero subscriber IDs)
ISP_TAG="${KDN_ISP_LABEL:-auto}"
if [ "$ISP_TAG" = "auto" ]; then
  OP_NUM="$(getprop gsm.operator.numeric 2>/dev/null | cut -d',' -f1)"
  case "$OP_NUM" in
    43211) ISP_TAG="ir-mci" ;;
    43235) ISP_TAG="ir-irancell" ;;
    43220) ISP_TAG="ir-rightel" ;;
    43219) ISP_TAG="ir-shatel-mobile" ;;
    43232) ISP_TAG="ir-taliya" ;;
    *)     ISP_TAG="android-isp-unknown" ;;
  esac
fi

TS="$(date -u +%Y%m%dT%H%M%SZ)"
OUT_ZIP="$KDN_OUTPUT_DIR/kdn_study_${ISP_TAG}_${TS}.zip"
PYBIN="${KDN_PYTHON_BIN:-python3}"
[ ! -x "$PYBIN" ] && PYBIN="$(command -v python3 2>/dev/null || echo python3)"

if [ "${KDN_DRY_RUN_DEMO:-0}" -eq 1 ]; then
  MODE_ARG="selftest"
else
  MODE_ARG="live"
fi

if [ -d "$KDN_REPO_DIR" ] && [ -x "$PYBIN" ]; then
  PYTHONPATH="$KDN_REPO_DIR" "$PYBIN" -m kdn field-study \
    --mode "$MODE_ARG" \
    --isp-label "$ISP_TAG" \
    --out-zip "$OUT_ZIP" \
    --target-os android-root >> "$LOGFILE" 2>&1
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) collected isp=${ISP_TAG} mode=${MODE_ARG} zip=${OUT_ZIP}" >> "$LOGFILE"
else
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) warn: python or KDN repo missing at ${KDN_REPO_DIR}" >> "$LOGFILE"
fi

# 4. Enforce rolling retention cap
MAX_KEEP="${KDN_MAX_BUNDLES_RETAINED:-48}"
ls -1t "$KDN_OUTPUT_DIR"/kdn_study_*.zip 2>/dev/null | tail -n +"$((MAX_KEEP + 1))" | while read -r oldf; do
  rm -f "$oldf"
done
"""

    service_sh = """#!/system/bin/sh
# Project KDN Late-Boot Unattended Field-Study Loop Daemon
MODDIR="${0%/*}"
[ -f "$MODDIR/kdn-study.conf" ] && . "$MODDIR/kdn-study.conf"

# Wait for Android boot completion
while [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ]; do
  sleep 5
done
sleep 20

PIDFILE="/data/local/tmp/kdn_field_study.pid"
echo "$$" > "$PIDFILE"

while true; do
  sh "$MODDIR/collect_snapshot.sh"
  sleep "${KDN_INTERVAL_SEC:-3600}"
done
"""

    action_sh = """#!/system/bin/sh
# Magisk 28+ / KernelSU One-Tap Immediate Field-Study Snapshot Trigger
MODDIR="${0%/*}"
echo "Project KDN: Triggering immediate zero-PII ISP snapshot..."
sh "$MODDIR/collect_snapshot.sh"
echo "Done. Check /sdcard/Download/kdn_study_bundles/ for newest ZIP."
"""

    uninstall_sh = """#!/system/bin/sh
PIDFILE="/data/local/tmp/kdn_field_study.pid"
if [ -f "$PIDFILE" ]; then
  kill "$(cat "$PIDFILE")" 2>/dev/null || true
  rm -f "$PIDFILE"
fi
"""

    return {
        "META-INF/com/google/android/update-binary": update_binary,
        "META-INF/com/google/android/updater-script": updater_script,
        "module.prop": module_prop,
        "customize.sh": customize_sh,
        "service.sh": service_sh,
        "action.sh": action_sh,
        "uninstall.sh": uninstall_sh,
        "kdn-study.conf": conf_file,
        "collect_snapshot.sh": collect_snapshot_sh,
    }


def audit_study_module_scripts_pii(files: Dict[str, str]) -> Dict[str, Any]:
    """Ensure no generated Android shell script reads subscriber/hardware PII."""
    findings: List[Dict[str, str]] = []
    for fname, content in sorted(files.items()):
        for cat, pat in FORBIDDEN_PII_PATTERNS:
            if re.search(pat, content):
                findings.append({"file": fname, "category": cat})
    return {"clean": len(findings) == 0, "findings": findings}


def build_android_study_module_zip(
    cfg: Optional[AndroidStudyModuleConfig] = None,
    out_zip_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Build a deterministic, flashable Magisk / KernelSU `.zip` module for
    unattended multi-day ISP field-study collection on Rooted Android (`su`).
    """
    config = cfg or AndroidStudyModuleConfig()
    files = _render_module_files(config)
    pii_audit = audit_study_module_scripts_pii(files)

    buf = io.BytesIO()
    file_hashes: Dict[str, str] = {}
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in sorted(files.keys()):
            # Enforce LF line endings for Android shell compatibility
            raw = files[fname].replace("\r\n", "\n").encode("utf-8")
            file_hashes[fname] = _sha256_bytes(raw)
            zi = zipfile.ZipInfo(fname, date_time=(2026, 1, 1, 0, 0, 0))
            zi.external_attr = 0o100755 << 16 if fname.endswith(".sh") or fname.endswith("update-binary") else 0o100644 << 16
            zf.writestr(zi, raw)

        manifest = {
            "schema_version": "kdn-android-study-module-v1",
            "kdn_version": __version__,
            "module_id": config.module_id,
            "zero_pii_verified": pii_audit["clean"],
            "files_sha256": file_hashes,
        }
        m_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
        zi_m = zipfile.ZipInfo("MANIFEST.json", date_time=(2026, 1, 1, 0, 0, 0))
        zf.writestr(zi_m, m_bytes)

    raw_zip = buf.getvalue()
    zip_sha256 = _sha256_bytes(raw_zip)
    verification = verify_android_study_module_zip_bytes(raw_zip)

    written_path: Optional[str] = None
    if out_zip_path is not None:
        out_zip_path.parent.mkdir(parents=True, exist_ok=True)
        out_zip_path.write_bytes(raw_zip)
        written_path = str(out_zip_path)

    return {
        "ok": bool(verification["verified"] and pii_audit["clean"]),
        "kdn_version": __version__,
        "config": asdict(config),
        "public_mcc_mnc_map": PUBLIC_MCC_MNC_ISP_MAP,
        "script_pii_audit": pii_audit,
        "verification": verification,
        "module_zip_sha256": zip_sha256,
        "module_zip_size_bytes": len(raw_zip),
        "out_zip_path": written_path,
        "_module_zip_bytes": raw_zip,
    }


def verify_android_study_module_zip_bytes(zip_bytes: bytes) -> Dict[str, Any]:
    """Verify structure, LF line endings, POSIX shebangs, zero-PII, and MANIFEST SHA-256."""
    errors: List[str] = []
    verified_entries: List[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            for req in REQUIRED_STUDY_MODULE_ENTRIES:
                if req not in names:
                    errors.append(f"missing required entry: {req}")

            if "MANIFEST.json" in names:
                manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
                expected_hashes = manifest.get("files_sha256") or {}
                for fname, exp_sha in sorted(expected_hashes.items()):
                    if fname not in names:
                        errors.append(f"manifest entry missing in zip: {fname}")
                        continue
                    data = zf.read(fname)
                    actual_sha = _sha256_bytes(data)
                    if actual_sha != exp_sha:
                        errors.append(f"sha256 mismatch for {fname}")
                        continue
                    text = data.decode("utf-8", errors="replace")
                    if "\r\n" in text:
                        errors.append(f"CRLF line ending detected in {fname}")
                    if fname.endswith(".sh") and not text.startswith("#!/"):
                        errors.append(f"missing POSIX shebang in {fname}")
                    for cat, pat in FORBIDDEN_PII_PATTERNS:
                        if re.search(pat, text):
                            errors.append(f"forbidden PII pattern ({cat}) in {fname}")
                    verified_entries.append(fname)
    except Exception as exc:
        return {
            "ok": False,
            "verified": False,
            "errors": [f"invalid_zip({exc})"],
            "verified_entries": [],
            "archive_sha256": _sha256_bytes(zip_bytes),
        }

    ok = len(errors) == 0 and len(verified_entries) >= len(REQUIRED_STUDY_MODULE_ENTRIES) - 1
    return {
        "ok": ok,
        "verified": ok,
        "errors": errors,
        "verified_entries": verified_entries,
        "archive_sha256": _sha256_bytes(zip_bytes),
    }


def build_android_study_module_os_plan(target_os: str = "linux") -> Dict[str, Any]:
    """Cross-platform ADB / Rooted Android commands to flash and pull study bundles."""
    t = target_os.lower().strip()
    if t == "windows":
        return {
            "target_os": "windows",
            "shell": "PowerShell",
            "build_zip": "python -m kdn android-study-module --interval-sec 3600 --out-zip .\\kdn-field-study-magisk.zip",
            "adb_push_and_flash": "adb push .\\kdn-field-study-magisk.zip /sdcard/Download/ ; adb shell \"su -c 'magisk --install-module /sdcard/Download/kdn-field-study-magisk.zip'\"",
            "adb_pull_bundles": "adb pull /sdcard/Download/kdn_study_bundles .\\pulled_study_bundles",
        }
    if t in ("android-root", "android"):
        return {
            "target_os": "android-root",
            "shell": "su (Magisk / KernelSU)",
            "build_zip": "su -c 'python3 -m kdn android-study-module --interval-sec 3600 --out-zip /sdcard/Download/kdn-field-study-magisk.zip'",
            "flash_local": "su -c 'magisk --install-module /sdcard/Download/kdn-field-study-magisk.zip || ksud module install /sdcard/Download/kdn-field-study-magisk.zip'",
            "trigger_now": "su -c 'sh /data/adb/modules/kdn_field_study_collector/action.sh'",
        }
    return {
        "target_os": "linux",
        "shell": "bash",
        "build_zip": "kdn android-study-module --interval-sec 3600 --out-zip ./kdn-field-study-magisk.zip",
        "adb_push_and_flash": "adb push ./kdn-field-study-magisk.zip /sdcard/Download/ && adb shell \"su -c 'magisk --install-module /sdcard/Download/kdn-field-study-magisk.zip'\"",
        "adb_pull_bundles": "adb pull /sdcard/Download/kdn_study_bundles ./pulled_study_bundles",
    }


__all__ = [
    "AndroidStudyModuleConfig",
    "FORBIDDEN_PII_PATTERNS",
    "PUBLIC_MCC_MNC_ISP_MAP",
    "REQUIRED_STUDY_MODULE_ENTRIES",
    "audit_study_module_scripts_pii",
    "build_android_study_module_os_plan",
    "build_android_study_module_zip",
    "verify_android_study_module_zip_bytes",
]
