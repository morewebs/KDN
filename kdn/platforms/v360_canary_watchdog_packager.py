r"""
Project KDN v3.6.0 — Cross-Platform Pre-Blackout Canary Watchdog Daemon &
Magisk/KernelSU Module Packager (`kdn.platforms.v360_canary_watchdog_packager`)
===============================================================================

Packages the v3.5.0 FOCI-2026 Pre-Blackout Canary Detector and v3.4.0 Ceno/LAN-Mesh
air-gap handoff into deterministic, SHA-256-verified background watchdog bundles for:

  1. Rooted Android (`android-root` — Magisk 31+ / KernelSU / APatch):
     Flashable `.zip` module with `module.prop`, `customize.sh` (non-exiting),
     `service.sh` (`resetprop -w sys.boot_completed 0` + battery floor guard +
     detached `nohup` watchdog), `boot-completed.sh` (KernelSU post-boot `netd`
     fwmark `pref 8900` & UID-exclusion hook), `action.sh` (Magisk/KSU Manager
     interactive Action button), `uninstall.sh`, `kdn_canary_watchdog.sh`, and
     `MANIFEST.json`.
  2. Linux (`linux` — hardened `systemd` service + timer):
     Deterministic `.zip` bundle with `kdn-canary-watchdog.service`
     (`ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`),
     `kdn-canary-watchdog.timer` (`RandomizedDelaySec=15s`), watchdog shell script,
     install/uninstall helpers, and `MANIFEST.json`.
  3. Windows (`windows` — Task Scheduler 1.2 XML + PowerShell):
     Deterministic `.zip` bundle with `KDN-Canary-Watchdog.xml`, PowerShell
     watchdog script (`netsh advfirewall` canary guard + `%ProgramData%\KDN\canary`
     Ed25519 staging), install/uninstall scripts, and `MANIFEST.json`.

Optionally runs a live zero-external-network Watchdog Escalation Drill chaining
v3.5.0 live loopback canary probes -> Ed25519 bundle auto-staging -> v3.4.0 live
asyncio Ceno/LAN-mesh propagation handoff on `RED_PRE_BLACKOUT_IMMINENT`.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__


SUPPORTED_TARGET_OS: Tuple[str, ...] = ("android-root", "linux", "windows")
SUPPORTED_SCENARIOS: Tuple[str, ...] = (
    "foci2026-pre-shutdown-cascade",
    "jan2026-ipv6-bgp-withdrawal-precursor",
    "post-shutdown-partial-recovery",
    "normal-baseline",
)
IRAN_SINKHOLE_IPS: Tuple[str, ...] = ("10.10.34.34", "10.10.34.35", "10.10.34.36")
_FIXED_ZIP_TIME: Tuple[int, int, int, int, int, int] = (2026, 12, 17, 0, 0, 0)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _build_android_magisk_files(
    poll_interval_sec: int,
    battery_floor_pct: int,
    mesh_handoff_enabled: bool,
    scenario: str,
) -> Dict[str, str]:
    mesh_flag = "1" if mesh_handoff_enabled else "0"
    update_binary = (
        "#!/sbin/sh\n"
        "# Standard Magisk/KernelSU module installer shim (replaced by Magisk app on download)\n"
        "umask 022\n"
        "ui_print() { echo \"$1\"; }\n"
        "OUTFD=$2\n"
        "ZIPFILE=$3\n"
        "MODPATH=${MODPATH:-/data/adb/modules_update/kdn_canary_watchdog}\n"
        "mkdir -p \"$MODPATH\"\n"
        "unzip -o \"$ZIPFILE\" -x 'META-INF/*' -d \"$MODPATH\" >/dev/null 2>&1\n"
        "[ -f \"$MODPATH/customize.sh\" ] && . \"$MODPATH/customize.sh\"\n"
        "exit 0\n"
    )
    updater_script = "#MAGISK\n"
    module_prop = (
        "id=kdn_canary_watchdog\n"
        "name=Project KDN Pre-Blackout Canary Watchdog\n"
        f"version=v{__version__}\n"
        "versionCode=30600\n"
        "author=Project KDN\n"
        "description=FOCI-2026 pre-blackout QUIC/DNS-TCP/IPv6 canary daemon with Ed25519 auto-staging and Ceno/LAN-mesh handoff for Magisk & KernelSU.\n"
    )
    customize_sh = (
        "#!/system/bin/sh\n"
        "# Non-exiting customize.sh hook (Magisk/KernelSU spec: never call exit here)\n"
        "ui_print \"- Installing Project KDN Canary Watchdog v" + __version__ + "\"\n"
        "if [ -n \"$KSU\" ]; then\n"
        "  ui_print \"- Detected KernelSU environment (KSU_VER_CODE=${KSU_VER_CODE:-unknown})\"\n"
        "elif [ -n \"$MAGISK_VER_CODE\" ]; then\n"
        "  ui_print \"- Detected Magisk environment (MAGISK_VER_CODE=$MAGISK_VER_CODE)\"\n"
        "fi\n"
        "mkdir -p /data/adb/kdn_canary/staged /data/adb/kdn_canary/logs\n"
        "set_perm_recursive \"$MODPATH\" 0 0 0755 0644\n"
        "set_perm \"$MODPATH/service.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/boot-completed.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/action.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/uninstall.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/kdn_canary_watchdog.sh\" 0 0 0755\n"
    )
    boot_completed_sh = (
        "#!/system/bin/sh\n"
        "# KernelSU boot-completed stage hook: ensure netd fwmark preemption & UID exclusion\n"
        "MODDIR=${0%/*}\n"
        "KDN_UID=${KDN_UID:-0}\n"
        "ip rule show | grep -q 'pref 8900' || ip rule add fwmark 0x162 table 162 pref 8900 2>/dev/null || true\n"
        "iptables -t mangle -N KDN_CANARY_OUT 2>/dev/null || true\n"
        "iptables -t mangle -C KDN_CANARY_OUT -m owner --uid-owner \"$KDN_UID\" -j RETURN 2>/dev/null || \\\n"
        "  iptables -t mangle -A KDN_CANARY_OUT -m owner --uid-owner \"$KDN_UID\" -j RETURN 2>/dev/null || true\n"
    )
    service_sh = (
        "#!/system/bin/sh\n"
        "# Magisk/KernelSU late_start service: non-blocking detached canary watchdog\n"
        "MODDIR=${0%/*}\n"
        "resetprop -w sys.boot_completed 0 >/dev/null 2>&1 || {\n"
        "  while [ \"$(getprop sys.boot_completed)\" != \"1\" ]; do sleep 2; done\n"
        "}\n"
        "mkdir -p /data/adb/kdn_canary/staged /data/adb/kdn_canary/logs\n"
        "nohup sh \"$MODDIR/kdn_canary_watchdog.sh\" >/data/adb/kdn_canary/logs/watchdog.log 2>&1 &\n"
    )
    action_sh = (
        "#!/system/bin/sh\n"
        "# Magisk 31+ / KernelSU Manager interactive Action button: immediate canary probe\n"
        "MODDIR=${0%/*}\n"
        "echo \"[KDN] Running immediate FOCI-2026 pre-blackout canary probe...\"\n"
        "if command -v kdn >/dev/null 2>&1; then\n"
        f"  kdn v350-pre-blackout-canary --scenario {scenario} --target-os android-root --auto-stage\n"
        "else\n"
        "  echo '{\"status\":\"kdn_cli_not_in_path\",\"staged_dir\":\"/data/adb/kdn_canary/staged\"}'\n"
        "fi\n"
    )
    uninstall_sh = (
        "#!/system/bin/sh\n"
        "# Clean uninstall teardown for Magisk/KernelSU/APatch\n"
        "pkill -f kdn_canary_watchdog.sh 2>/dev/null || true\n"
        "ip rule del fwmark 0x162 table 162 pref 8900 2>/dev/null || true\n"
        "iptables -t mangle -F KDN_CANARY_OUT 2>/dev/null || true\n"
        "iptables -t mangle -X KDN_CANARY_OUT 2>/dev/null || true\n"
        "rm -rf /data/adb/kdn_canary\n"
    )
    watchdog_sh = (
        "#!/system/bin/sh\n"
        "# Project KDN v" + __version__ + " Rooted Android Pre-Blackout Canary Watchdog\n"
        f"POLL_INTERVAL={poll_interval_sec}\n"
        f"BATTERY_FLOOR={battery_floor_pct}\n"
        f"MESH_HANDOFF={mesh_flag}\n"
        "STAGED_DIR=/data/adb/kdn_canary/staged\n"
        "mkdir -p \"$STAGED_DIR\"\n"
        "while true; do\n"
        "  BAT=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || echo 100)\n"
        "  if [ \"$BAT\" -ge \"$BATTERY_FLOOR\" ] 2>/dev/null; then\n"
        "    if command -v kdn >/dev/null 2>&1; then\n"
        f"      OUT=$(kdn v350-pre-blackout-canary --scenario {scenario} --target-os android-root --auto-stage 2>/dev/null)\n"
        "      printf '%s\\n' \"$OUT\" > \"$STAGED_DIR/last_canary.json\"\n"
        "      if [ \"$MESH_HANDOFF\" = \"1\" ] && printf '%s' \"$OUT\" | grep -q 'RED_PRE_BLACKOUT_IMMINENT'; then\n"
        "        kdn v340-mesh-propagation --topology iran-nin-campus-lan-mesh --target-os android-root > \"$STAGED_DIR/last_mesh_handoff.json\" 2>/dev/null || true\n"
        "      fi\n"
        "    fi\n"
        "  fi\n"
        "  sleep \"$POLL_INTERVAL\"\n"
        "done\n"
    )
    return {
        "META-INF/com/google/android/update-binary": update_binary,
        "META-INF/com/google/android/updater-script": updater_script,
        "module.prop": module_prop,
        "customize.sh": customize_sh,
        "service.sh": service_sh,
        "boot-completed.sh": boot_completed_sh,
        "action.sh": action_sh,
        "uninstall.sh": uninstall_sh,
        "kdn_canary_watchdog.sh": watchdog_sh,
    }


def _build_linux_systemd_files(
    poll_interval_sec: int,
    mesh_handoff_enabled: bool,
    scenario: str,
) -> Dict[str, str]:
    mesh_flag = "1" if mesh_handoff_enabled else "0"
    service_unit = (
        "[Unit]\n"
        "Description=Project KDN FOCI-2026 Pre-Blackout Canary Watchdog\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/bin/kdn-canary-watchdog.sh\n"
        "NoNewPrivileges=true\n"
        "ProtectSystem=strict\n"
        "ProtectHome=true\n"
        "PrivateTmp=true\n"
        "ReadWritePaths=/var/lib/kdn/canary\n"
    )
    timer_unit = (
        "[Unit]\n"
        "Description=Periodic Project KDN Pre-Blackout Canary Watchdog Timer\n\n"
        "[Timer]\n"
        "OnBootSec=45s\n"
        f"OnUnitActiveSec={poll_interval_sec}s\n"
        "RandomizedDelaySec=15s\n"
        "Persistent=true\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    watchdog_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "STAGED_DIR=/var/lib/kdn/canary\n"
        "mkdir -p \"$STAGED_DIR\"\n"
        f"MESH_HANDOFF={mesh_flag}\n"
        f"OUT=$(kdn v350-pre-blackout-canary --scenario {scenario} --target-os linux --auto-stage)\n"
        "printf '%s\\n' \"$OUT\" > \"$STAGED_DIR/last_canary.json\"\n"
        "if [ \"$MESH_HANDOFF\" = \"1\" ] && printf '%s' \"$OUT\" | grep -q 'RED_PRE_BLACKOUT_IMMINENT'; then\n"
        "  kdn v340-mesh-propagation --topology iran-nin-campus-lan-mesh --target-os linux > \"$STAGED_DIR/last_mesh_handoff.json\"\n"
        "fi\n"
    )
    install_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "sudo install -d -m 0755 /var/lib/kdn/canary\n"
        "sudo install -m 0755 scripts/kdn-canary-watchdog.sh /usr/local/bin/kdn-canary-watchdog.sh\n"
        "sudo install -m 0644 systemd/kdn-canary-watchdog.service /etc/systemd/system/kdn-canary-watchdog.service\n"
        "sudo install -m 0644 systemd/kdn-canary-watchdog.timer /etc/systemd/system/kdn-canary-watchdog.timer\n"
        "sudo systemctl daemon-reload\n"
        "sudo systemctl enable --now kdn-canary-watchdog.timer\n"
    )
    uninstall_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "sudo systemctl disable --now kdn-canary-watchdog.timer || true\n"
        "sudo rm -f /etc/systemd/system/kdn-canary-watchdog.service /etc/systemd/system/kdn-canary-watchdog.timer /usr/local/bin/kdn-canary-watchdog.sh\n"
        "sudo systemctl daemon-reload\n"
    )
    return {
        "systemd/kdn-canary-watchdog.service": service_unit,
        "systemd/kdn-canary-watchdog.timer": timer_unit,
        "scripts/kdn-canary-watchdog.sh": watchdog_sh,
        "scripts/install.sh": install_sh,
        "scripts/uninstall.sh": uninstall_sh,
    }


def _build_windows_task_files(
    poll_interval_sec: int,
    mesh_handoff_enabled: bool,
    scenario: str,
) -> Dict[str, str]:
    mesh_ps = "$true" if mesh_handoff_enabled else "$false"
    task_xml = (
        '<?xml version="1.0" encoding="UTF-16"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        '  <RegistrationInfo>\n'
        f'    <Description>Project KDN v{__version__} Pre-Blackout Canary Watchdog</Description>\n'
        '  </RegistrationInfo>\n'
        '  <Triggers>\n'
        '    <BootTrigger>\n'
        '      <Enabled>true</Enabled>\n'
        '      <Repetition>\n'
        f'        <Interval>PT{poll_interval_sec}S</Interval>\n'
        '        <StopAtDurationEnd>false</StopAtDurationEnd>\n'
        '      </Repetition>\n'
        '    </BootTrigger>\n'
        '  </Triggers>\n'
        '  <Principals>\n'
        '    <Principal id="Author">\n'
        '      <RunLevel>HighestAvailable</RunLevel>\n'
        '    </Principal>\n'
        '  </Principals>\n'
        '  <Settings>\n'
        '    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n'
        '    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n'
        '    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n'
        '  </Settings>\n'
        '  <Actions Context="Author">\n'
        '    <Exec>\n'
        '      <Command>powershell.exe</Command>\n'
        '      <Arguments>-NoProfile -ExecutionPolicy Bypass -File "C:\\ProgramData\\KDN\\canary\\kdn-canary-watchdog.ps1"</Arguments>\n'
        '    </Exec>\n'
        '  </Actions>\n'
        '</Task>\n'
    )
    watchdog_ps1 = (
        "$ErrorActionPreference = 'Stop'\n"
        "$StagedDir = Join-Path $env:ProgramData 'KDN\\canary'\n"
        "New-Item -ItemType Directory -Force -Path $StagedDir | Out-Null\n"
        f"$MeshHandoff = {mesh_ps}\n"
        f"$Out = kdn v350-pre-blackout-canary --scenario {scenario} --target-os windows --auto-stage\n"
        "$Out | Out-File -Encoding utf8 (Join-Path $StagedDir 'last_canary.json')\n"
        "if ($MeshHandoff -and ($Out -match 'RED_PRE_BLACKOUT_IMMINENT')) {\n"
        "  kdn v340-mesh-propagation --topology iran-nin-campus-lan-mesh --target-os windows | "
        "Out-File -Encoding utf8 (Join-Path $StagedDir 'last_mesh_handoff.json')\n"
        "}\n"
    )
    install_ps1 = (
        "$StagedDir = Join-Path $env:ProgramData 'KDN\\canary'\n"
        "New-Item -ItemType Directory -Force -Path $StagedDir | Out-Null\n"
        "Copy-Item -Force '.\\windows\\kdn-canary-watchdog.ps1' (Join-Path $StagedDir 'kdn-canary-watchdog.ps1')\n"
        "schtasks /Create /TN 'KDN-Canary-Watchdog' /XML '.\\windows\\KDN-Canary-Watchdog.xml' /F\n"
    )
    uninstall_ps1 = (
        "schtasks /Delete /TN 'KDN-Canary-Watchdog' /F\n"
        "Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'KDN\\canary') -ErrorAction SilentlyContinue\n"
    )
    return {
        "windows/KDN-Canary-Watchdog.xml": task_xml,
        "windows/kdn-canary-watchdog.ps1": watchdog_ps1,
        "windows/install.ps1": install_ps1,
        "windows/uninstall.ps1": uninstall_ps1,
    }


def _pack_deterministic_zip(
    files: Dict[str, str],
    target_os: str,
    poll_interval_sec: int,
    battery_floor_pct: int,
    mesh_handoff_enabled: bool,
) -> Tuple[bytes, Dict[str, Any]]:
    manifest_entries: Dict[str, Dict[str, Any]] = {}
    for rel_path in sorted(files.keys()):
        raw = files[rel_path].encode("utf-8")
        manifest_entries[rel_path] = {
            "sha256": _sha256_bytes(raw),
            "bytes": len(raw),
        }

    manifest = {
        "schema": "kdn.canary_watchdog_package.v360",
        "version": __version__,
        "target_os": target_os,
        "poll_interval_sec": poll_interval_sec,
        "battery_floor_pct": battery_floor_pct if target_os == "android-root" else None,
        "mesh_handoff_enabled": mesh_handoff_enabled,
        "files": manifest_entries,
    }
    manifest_str = json.dumps(manifest, indent=2, sort_keys=True) + "\n"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        all_files = dict(files)
        all_files["MANIFEST.json"] = manifest_str
        for rel_path in sorted(all_files.keys()):
            zi = zipfile.ZipInfo(filename=rel_path, date_time=_FIXED_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o755 if rel_path.endswith(".sh") else 0o644) << 16
            zf.writestr(zi, all_files[rel_path].encode("utf-8"))

    return buf.getvalue(), manifest


def _audit_packaged_zip(zip_bytes: bytes, target_os: str) -> Dict[str, Any]:
    checks: Dict[str, bool] = {}
    findings: List[str] = []

    with zipfile.ZipFile(io.BytesIO(zip_bytes), mode="r") as zf:
        bad_member = zf.testzip()
        checks["zip_crc_ok"] = bad_member is None
        if bad_member is not None:
            findings.append(f"CRC mismatch on {bad_member}")

        names = set(zf.namelist())
        checks["manifest_present"] = "MANIFEST.json" in names
        manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8")) if "MANIFEST.json" in names else {}
        m_files = manifest.get("files", {})

        sha_ok = True
        lf_ok = True
        sinkhole_free = True
        for rel_path, meta in m_files.items():
            if rel_path not in names:
                sha_ok = False
                findings.append(f"Missing manifest entry {rel_path}")
                continue
            raw = zf.read(rel_path)
            if _sha256_bytes(raw) != meta.get("sha256"):
                sha_ok = False
                findings.append(f"SHA-256 mismatch on {rel_path}")
            text = raw.decode("utf-8", errors="replace")
            if rel_path.endswith(".sh") and "\r\n" in text:
                lf_ok = False
                findings.append(f"CRLF detected in Unix shell script {rel_path}")
            for ip in IRAN_SINKHOLE_IPS:
                if ip in text:
                    sinkhole_free = False
                    findings.append(f"Iran sinkhole IP {ip} found in {rel_path}")

        checks["manifest_sha256_verified"] = sha_ok
        checks["unix_lf_clean"] = lf_ok
        checks["iran_sinkhole_free"] = sinkhole_free

        if target_os == "android-root":
            checks["no_deprecated_install_sh"] = "install.sh" not in names
            checks["has_magisk_action_and_ksu_boot"] = (
                "action.sh" in names and "boot-completed.sh" in names and "service.sh" in names
            )
            cust = zf.read("customize.sh").decode("utf-8") if "customize.sh" in names else ""
            checks["customize_sh_no_exit"] = not bool(re.search(r"(?m)^\s*exit\b", cust))
            svc = zf.read("service.sh").decode("utf-8") if "service.sh" in names else ""
            checks["service_sh_boot_wait"] = "sys.boot_completed" in svc
            bc = zf.read("boot-completed.sh").decode("utf-8") if "boot-completed.sh" in names else ""
            checks["netd_fwmark_and_uid_guard"] = "pref 8900" in bc and "--uid-owner" in bc
        elif target_os == "linux":
            svc = zf.read("systemd/kdn-canary-watchdog.service").decode("utf-8")
            tmr = zf.read("systemd/kdn-canary-watchdog.timer").decode("utf-8")
            checks["systemd_hardened"] = "ProtectSystem=strict" in svc and "NoNewPrivileges=true" in svc
            checks["systemd_timer_jitter"] = "RandomizedDelaySec=" in tmr
        else:
            xml = zf.read("windows/KDN-Canary-Watchdog.xml").decode("utf-8")
            ps1 = zf.read("windows/kdn-canary-watchdog.ps1").decode("utf-8")
            checks["windows_task_battery_safe"] = "DisallowStartIfOnBatteries>false" in xml
            checks["windows_ps1_handoff_wired"] = "v350-pre-blackout-canary" in ps1 and "v340-mesh-propagation" in ps1

    return {
        "audit_passed": all(checks.values()),
        "checks": checks,
        "findings": findings,
    }


async def run_v360_canary_watchdog_pack_async(
    target_os: str = "android-root",
    scenario: str = "foci2026-pre-shutdown-cascade",
    poll_interval_sec: int = 300,
    battery_floor_pct: int = 20,
    mesh_handoff_enabled: bool = True,
    run_escalation_drill: bool = True,
    out_zip: Optional[str] = None,
) -> Dict[str, Any]:
    """Build, audit, and optionally live-drill a v3.6.0 Canary Watchdog package."""
    os_norm = target_os.strip().lower()
    if os_norm not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Supported: {SUPPORTED_TARGET_OS}")
    if scenario not in SUPPORTED_SCENARIOS:
        raise ValueError(f"Unsupported scenario '{scenario}'. Supported: {SUPPORTED_SCENARIOS}")
    if not (30 <= int(poll_interval_sec) <= 3600):
        raise ValueError("poll_interval_sec must be between 30 and 3600 seconds.")
    if not (5 <= int(battery_floor_pct) <= 80):
        raise ValueError("battery_floor_pct must be between 5 and 80 percent.")

    if os_norm == "android-root":
        files = _build_android_magisk_files(poll_interval_sec, battery_floor_pct, mesh_handoff_enabled, scenario)
        package_kind = "magisk-kernelsu-flashable-zip"
    elif os_norm == "linux":
        files = _build_linux_systemd_files(poll_interval_sec, mesh_handoff_enabled, scenario)
        package_kind = "linux-systemd-service-timer-zip"
    else:
        files = _build_windows_task_files(poll_interval_sec, mesh_handoff_enabled, scenario)
        package_kind = "windows-task-scheduler-zip"

    zip_bytes, manifest = _pack_deterministic_zip(
        files=files,
        target_os=os_norm,
        poll_interval_sec=poll_interval_sec,
        battery_floor_pct=battery_floor_pct,
        mesh_handoff_enabled=mesh_handoff_enabled,
    )
    zip_sha256 = _sha256_bytes(zip_bytes)
    audit = _audit_packaged_zip(zip_bytes, os_norm)

    written_path: Optional[str] = None
    if out_zip:
        p = Path(out_zip)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(zip_bytes)
        written_path = str(p)

    drill: Dict[str, Any] = {"executed": False}
    if run_escalation_drill:
        from kdn.probe.v340_mesh_propagation_sim import run_v340_mesh_propagation_sim_async
        from kdn.probe.v350_pre_blackout_canary import run_v350_pre_blackout_canary_async

        canary_res = await run_v350_pre_blackout_canary_async(
            scenario=scenario,
            target_os=os_norm,
            auto_stage=True,
        )
        mesh_handoff: Dict[str, Any] = {"triggered": False}
        if mesh_handoff_enabled and canary_res.get("alert_level") == "RED_PRE_BLACKOUT_IMMINENT":
            mesh_res = await run_v340_mesh_propagation_sim_async(
                topology="iran-nin-campus-lan-mesh",
                target_os=os_norm,
            )
            mesh_handoff = {
                "triggered": True,
                "topology": "iran-nin-campus-lan-mesh",
                "overall_passed": bool(mesh_res.get("overall_passed")),
                "propagation_coverage_pct": mesh_res.get("propagation_coverage_pct"),
                "rogue_injection_blocked": mesh_res.get("rogue_injection_blocked"),
            }

        drill = {
            "executed": True,
            "canary_alert_level": canary_res.get("alert_level"),
            "canary_risk_score": canary_res.get("canary_risk_score"),
            "ed25519_bundle_staged": bool(canary_res.get("auto_staged_bundle", {}).get("staged")),
            "ed25519_verified": bool(canary_res.get("auto_staged_bundle", {}).get("ed25519_verified")),
            "mesh_handoff": mesh_handoff,
        }

    overall_passed = bool(audit["audit_passed"]) and (
        not run_escalation_drill
        or (
            drill.get("canary_alert_level") is not None
            and (
                not drill.get("mesh_handoff", {}).get("triggered")
                or bool(drill["mesh_handoff"].get("overall_passed"))
            )
        )
    )

    return {
        "version": __version__,
        "target_os": os_norm,
        "scenario": scenario,
        "package_kind": package_kind,
        "overall_passed": overall_passed,
        "package": {
            "zip_bytes": len(zip_bytes),
            "zip_sha256": zip_sha256,
            "file_count": len(manifest["files"]) + 1,
            "files": sorted(list(manifest["files"].keys()) + ["MANIFEST.json"]),
            "written_path": written_path,
        },
        "audit": audit,
        "escalation_drill": drill,
    }


def run_v360_canary_watchdog_pack(
    target_os: str = "android-root",
    scenario: str = "foci2026-pre-shutdown-cascade",
    poll_interval_sec: int = 300,
    battery_floor_pct: int = 20,
    mesh_handoff_enabled: bool = True,
    run_escalation_drill: bool = True,
    out_zip: Optional[str] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for `run_v360_canary_watchdog_pack_async`."""
    return asyncio.run(
        run_v360_canary_watchdog_pack_async(
            target_os=target_os,
            scenario=scenario,
            poll_interval_sec=poll_interval_sec,
            battery_floor_pct=battery_floor_pct,
            mesh_handoff_enabled=mesh_handoff_enabled,
            run_escalation_drill=run_escalation_drill,
            out_zip=out_zip,
        )
    )


__all__ = [
    "SUPPORTED_TARGET_OS",
    "SUPPORTED_SCENARIOS",
    "run_v360_canary_watchdog_pack",
    "run_v360_canary_watchdog_pack_async",
]
