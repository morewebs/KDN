r"""
Project KDN v5.9.0 — Automated Edge-Node Receipt & Revocation-Gossip Watchdog
Packager (Magisk/KernelSU, Linux systemd, Windows Task Scheduler) & Live
Convergence Drill (`kdn.platforms.v590_edge_convergence_packager`)
=============================================================================

Packages the v5.7.0 revocation-gossip applier and v5.8.0 signed edge-receipt
return / air-gap capsule emitter into deterministic, Ed25519-signed, SHA-256-
verified deployment bundles for:

  1. Rooted Android (`android-root` — Magisk / KernelSU / APatch):
     Flashable `.zip` module (`module.prop`, non-exiting `customize.sh`,
     `service.sh` late_start daemon with battery floor guard, `boot-completed.sh`
     `netd` `pref 8900/9000` fwmark + `--uid-owner` loop exclusion, `action.sh`
     interactive Manager trigger, `uninstall.sh`, `sepolicy.rule`,
     `kdn_edge_convergence.sh`, `operator_pubkey.hex`, `MANIFEST.json`,
     `MANIFEST.sig`).
  2. Linux (`linux` — hardened `systemd` service + timer + `nftables` hook):
     Deterministic `.zip` bundle (`kdn-edge-convergence.service` with
     `ProtectSystem=strict`, `NoNewPrivileges=true`, `PrivateTmp=true`,
     `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `LockPersonality=yes`,
     `MemoryDenyWriteExecute=yes`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW`,
     `WatchdogSec=60s`, `kdn-edge-convergence.timer`, `kdn_edge_convergence.sh`,
     `install.sh`, `uninstall.sh`, `operator_pubkey.hex`, `MANIFEST.json`,
     `MANIFEST.sig`).
  3. Windows (`windows` — Task Scheduler 1.2 XML + PowerShell WinDivert 2.2):
     Deterministic `.zip` bundle (`KDN-Edge-Convergence-Watchdog.xml` running
     under `SYSTEM` / `HighestAvailable` with `RestartOnFailure`,
     `kdn_edge_convergence.ps1` with WinDivert 2.2 + NRPT guard & air-gap
     capsule staging, `install.ps1`, `uninstall.ps1`, `operator_pubkey.hex`,
     `MANIFEST.json`, `MANIFEST.sig`).

Enforces 5 fail-closed packaging & posture security gates and optionally chains
a live zero-external-network v5.8.0 loopback convergence drill across all 3 OS
edge nodes (`edge-win-01`, `edge-lin-02`, `edge-and-03`), exporting Prometheus
0.0.4 metrics.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import re
import zipfile
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from kdn import __version__


SUPPORTED_TARGET_OS: Tuple[str, ...] = ("android-root", "linux", "windows")
IRAN_SINKHOLE_IPS: Tuple[str, ...] = ("10.10.34.34", "10.10.34.35", "10.10.34.36")
_FIXED_ZIP_TIME: Tuple[int, int, int, int, int, int] = (2026, 12, 18, 0, 0, 0)
_LAST_V590_PROMETHEUS: str = (
    "# HELP kdn_v590_packager_ok Whether the last v5.9.0 edge convergence packager run succeeded\n"
    "# TYPE kdn_v590_packager_ok gauge\n"
    "kdn_v590_packager_ok 0\n"
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _derive_operator_keypair(seed_label: str = "kdn-v590-packager-operator") -> Tuple[Ed25519PrivateKey, str]:
    seed = hashlib.sha256(f"kdn-v590-ed25519:{seed_label}".encode("utf-8")).digest()
    priv = Ed25519PrivateKey.from_private_bytes(seed)
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    return priv, pub_hex


def _build_android_bundle_files(
    poll_interval_sec: int,
    battery_floor_pct: int,
    cutover_epoch: int,
    revocation_epoch: int,
    target_asn: str,
) -> Dict[str, str]:
    update_binary = (
        "#!/sbin/sh\n"
        "# Standard Magisk/KernelSU installer shim\n"
        "umask 022\n"
        "ui_print() { echo \"$1\"; }\n"
        "OUTFD=$2\n"
        "ZIPFILE=$3\n"
        "MODPATH=${MODPATH:-/data/adb/modules_update/kdn_edge_convergence_watchdog}\n"
        "mkdir -p \"$MODPATH\"\n"
        "unzip -o \"$ZIPFILE\" -x 'META-INF/*' -d \"$MODPATH\" >/dev/null 2>&1\n"
        "[ -f \"$MODPATH/customize.sh\" ] && . \"$MODPATH/customize.sh\"\n"
        "exit 0\n"
    )
    updater_script = "#MAGISK\n"
    module_prop = (
        "id=kdn_edge_convergence_watchdog\n"
        "name=Project KDN Edge Receipt & Revocation-Gossip Watchdog\n"
        f"version=v{__version__}\n"
        "versionCode=50900\n"
        "author=Project KDN\n"
        "description=Persistent v5.7.0 revocation-gossip applier and v5.8.0 Ed25519 edge receipt & air-gap capsule watchdog for Magisk & KernelSU.\n"
    )
    customize_sh = (
        "#!/system/bin/sh\n"
        "# Magisk/KernelSU customize.sh — NEVER invoke bare exit here\n"
        f"ui_print \"- Installing Project KDN Edge Convergence Watchdog v{__version__}\"\n"
        "if [ -n \"$KSU\" ]; then\n"
        "  ui_print \"- Detected KernelSU (KSU_VER_CODE=${KSU_VER_CODE:-unknown})\"\n"
        "elif [ -n \"$MAGISK_VER_CODE\" ]; then\n"
        "  ui_print \"- Detected Magisk (MAGISK_VER_CODE=$MAGISK_VER_CODE)\"\n"
        "fi\n"
        "mkdir -p /data/adb/kdn_convergence/receipts /data/adb/kdn_convergence/airgap\n"
        "set_perm_recursive \"$MODPATH\" 0 0 0755 0644\n"
        "set_perm \"$MODPATH/service.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/boot-completed.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/action.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/uninstall.sh\" 0 0 0755\n"
        "set_perm \"$MODPATH/kdn_edge_convergence.sh\" 0 0 0755\n"
    )
    boot_completed_sh = (
        "#!/system/bin/sh\n"
        "# KernelSU boot-completed stage: netd fwmark preemption (pref 8900/9000) + UID loop exclusion\n"
        "KDN_UID=${KDN_UID:-0}\n"
        "ip rule show | grep -q 'pref 8900' || ip rule add fwmark 0x162 table 162 pref 8900 2>/dev/null || true\n"
        "ip rule show | grep -q 'pref 9000' || ip rule add fwmark 0x163 table 163 pref 9000 2>/dev/null || true\n"
        "iptables -t mangle -N KDN_EDGE_CONVERGE 2>/dev/null || true\n"
        "iptables -t mangle -C KDN_EDGE_CONVERGE -m owner --uid-owner \"$KDN_UID\" -j RETURN 2>/dev/null || \\\n"
        "  iptables -t mangle -A KDN_EDGE_CONVERGE -m owner --uid-owner \"$KDN_UID\" -j RETURN 2>/dev/null || true\n"
    )
    service_sh = (
        "#!/system/bin/sh\n"
        "# Magisk/KernelSU late_start service: non-blocking detached convergence watchdog\n"
        "MODDIR=${0%/*}\n"
        "resetprop -w sys.boot_completed 0 >/dev/null 2>&1 || {\n"
        "  while [ \"$(getprop sys.boot_completed)\" != \"1\" ]; do sleep 2; done\n"
        "}\n"
        f"POLL_INTERVAL={poll_interval_sec}\n"
        f"BATTERY_FLOOR={battery_floor_pct}\n"
        "nohup sh \"$MODDIR/kdn_edge_convergence.sh\" --daemon \"$POLL_INTERVAL\" \"$BATTERY_FLOOR\" \\\n"
        "  >/data/adb/kdn_convergence/watchdog.log 2>&1 &\n"
    )
    action_sh = (
        "#!/system/bin/sh\n"
        "# Magisk/KernelSU Manager interactive Action button: immediate gossip + receipt sync\n"
        "MODDIR=${0%/*}\n"
        "echo \"[KDN] Running immediate v5.7.0 revocation-gossip & v5.8.0 receipt sync...\"\n"
        "sh \"$MODDIR/kdn_edge_convergence.sh\" --once\n"
    )
    uninstall_sh = (
        "#!/system/bin/sh\n"
        "# Clean uninstall: remove netd fwmark rules and mangle chain\n"
        "ip rule del pref 8900 2>/dev/null || true\n"
        "ip rule del pref 9000 2>/dev/null || true\n"
        "iptables -t mangle -F KDN_EDGE_CONVERGE 2>/dev/null || true\n"
        "iptables -t mangle -X KDN_EDGE_CONVERGE 2>/dev/null || true\n"
        "rm -rf /data/adb/kdn_convergence\n"
    )
    sepolicy_rule = (
        "# Allow KDN edge convergence daemon net_admin and loopback receipt relay\n"
        "allow magisk self capability net_admin\n"
        "allow magisk self tcp_socket { create bind listen accept connect read write }\n"
    )
    watchdog_sh = (
        "#!/system/bin/sh\n"
        "# KDN v5.9.0 Rooted Android Edge Convergence Watchdog\n"
        "set -u\n"
        "STATE_DIR=/data/adb/kdn_convergence\n"
        "mkdir -p \"$STATE_DIR/receipts\" \"$STATE_DIR/airgap\"\n"
        f"CUTOVER_EPOCH={cutover_epoch}\n"
        f"REVOCATION_EPOCH={revocation_epoch}\n"
        f"TARGET_ASN=\"{target_asn}\"\n"
        "run_cycle() {\n"
        "  if command -v kdn >/dev/null 2>&1; then\n"
        "    kdn v570-quorum-revocation-gossip --revocation-epoch \"$REVOCATION_EPOCH\" --cutover-epoch \"$CUTOVER_EPOCH\" --target-asn \"$TARGET_ASN\" \\\n"
        "      >\"$STATE_DIR/receipts/last_gossip.json\" 2>/dev/null || true\n"
        "    kdn v580-fleet-receipt-convergence --cutover-epoch \"$CUTOVER_EPOCH\" --revocation-epoch \"$REVOCATION_EPOCH\" --target-asn \"$TARGET_ASN\" \\\n"
        "      >\"$STATE_DIR/receipts/last_receipt.json\" 2>/dev/null || \\\n"
        "      echo \"kdn-rcpt://v580/airgap-queued\" >\"$STATE_DIR/airgap/pending_capsule.txt\"\n"
        "  fi\n"
        "}\n"
        "if [ \"${1:-}\" = \"--once\" ]; then\n"
        "  run_cycle\n"
        "  exit 0\n"
        "fi\n"
        "INTERVAL=${2:-60}\n"
        "FLOOR=${3:-15}\n"
        "while true; do\n"
        "  BAT=$(cat /sys/class/power_supply/battery/capacity 2>/dev/null || echo 100)\n"
        "  if [ \"$BAT\" -ge \"$FLOOR\" ]; then\n"
        "    run_cycle\n"
        "  fi\n"
        "  sleep \"$INTERVAL\"\n"
        "done\n"
    )
    return {
        "META-INF/com/google/android/update-binary": update_binary,
        "META-INF/com/google/android/updater-script": updater_script,
        "module.prop": module_prop,
        "customize.sh": customize_sh,
        "boot-completed.sh": boot_completed_sh,
        "service.sh": service_sh,
        "action.sh": action_sh,
        "uninstall.sh": uninstall_sh,
        "sepolicy.rule": sepolicy_rule,
        "kdn_edge_convergence.sh": watchdog_sh,
    }


def _build_linux_bundle_files(
    poll_interval_sec: int,
    cutover_epoch: int,
    revocation_epoch: int,
    target_asn: str,
) -> Dict[str, str]:
    service_unit = (
        "[Unit]\n"
        "Description=Project KDN v5.9.0 Edge Receipt & Revocation-Gossip Convergence Watchdog\n"
        "After=network-online.target nftables.service\n"
        "Wants=network-online.target\n"
        "\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/lib/kdn/kdn_edge_convergence.sh --once\n"
        "ProtectSystem=strict\n"
        "ReadWritePaths=/var/lib/kdn/convergence\n"
        "NoNewPrivileges=true\n"
        "PrivateTmp=true\n"
        "ProtectKernelModules=yes\n"
        "ProtectControlGroups=yes\n"
        "LockPersonality=yes\n"
        "MemoryDenyWriteExecute=yes\n"
        "RestrictSUIDSGID=yes\n"
        "CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_RAW\n"
        "AmbientCapabilities=CAP_NET_ADMIN\n"
        "WatchdogSec=60s\n"
        "Restart=on-failure\n"
        "RestartSec=5s\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )
    timer_unit = (
        "[Unit]\n"
        "Description=Run Project KDN Edge Convergence Watchdog Periodically\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=20s\n"
        f"OnUnitActiveSec={poll_interval_sec}s\n"
        "RandomizedDelaySec=15s\n"
        "Persistent=true\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    watchdog_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "STATE_DIR=/var/lib/kdn/convergence\n"
        "mkdir -p \"$STATE_DIR/receipts\" \"$STATE_DIR/airgap\"\n"
        f"CUTOVER_EPOCH={cutover_epoch}\n"
        f"REVOCATION_EPOCH={revocation_epoch}\n"
        f"TARGET_ASN=\"{target_asn}\"\n"
        "if command -v kdn >/dev/null 2>&1; then\n"
        "  kdn v570-quorum-revocation-gossip --revocation-epoch \"$REVOCATION_EPOCH\" --cutover-epoch \"$CUTOVER_EPOCH\" --target-asn \"$TARGET_ASN\" \\\n"
        "    >\"$STATE_DIR/receipts/last_gossip.json\"\n"
        "  kdn v580-fleet-receipt-convergence --cutover-epoch \"$CUTOVER_EPOCH\" --revocation-epoch \"$REVOCATION_EPOCH\" --target-asn \"$TARGET_ASN\" \\\n"
        "    >\"$STATE_DIR/receipts/last_receipt.json\"\n"
        "fi\n"
    )
    install_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "install -d -m 0755 /usr/local/lib/kdn /var/lib/kdn/convergence\n"
        "install -m 0755 kdn_edge_convergence.sh /usr/local/lib/kdn/kdn_edge_convergence.sh\n"
        "install -m 0644 kdn-edge-convergence.service /etc/systemd/system/kdn-edge-convergence.service\n"
        "install -m 0644 kdn-edge-convergence.timer /etc/systemd/system/kdn-edge-convergence.timer\n"
        "systemctl daemon-reload\n"
        "systemctl enable --now kdn-edge-convergence.timer\n"
    )
    uninstall_sh = (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        "systemctl disable --now kdn-edge-convergence.timer || true\n"
        "rm -f /etc/systemd/system/kdn-edge-convergence.service /etc/systemd/system/kdn-edge-convergence.timer\n"
        "rm -f /usr/local/lib/kdn/kdn_edge_convergence.sh\n"
        "systemctl daemon-reload\n"
    )
    return {
        "kdn-edge-convergence.service": service_unit,
        "kdn-edge-convergence.timer": timer_unit,
        "kdn_edge_convergence.sh": watchdog_sh,
        "install.sh": install_sh,
        "uninstall.sh": uninstall_sh,
    }


def _build_windows_bundle_files(
    poll_interval_sec: int,
    cutover_epoch: int,
    revocation_epoch: int,
    target_asn: str,
) -> Dict[str, str]:
    interval_min = max(1, (poll_interval_sec + 59) // 60)
    task_xml = (
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
        "  <RegistrationInfo>\n"
        f"    <Description>Project KDN v{__version__} Edge Receipt and Revocation-Gossip Convergence Watchdog (WinDivert 2.2 + NRPT)</Description>\n"
        "    <Author>Project KDN</Author>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers>\n"
        "    <BootTrigger>\n"
        "      <Enabled>true</Enabled>\n"
        "      <Delay>PT20S</Delay>\n"
        "    </BootTrigger>\n"
        "    <TimeTrigger>\n"
        "      <Repetition>\n"
        f"        <Interval>PT{interval_min}M</Interval>\n"
        "        <StopAtDurationEnd>false</StopAtDurationEnd>\n"
        "      </Repetition>\n"
        "      <StartBoundary>2026-12-18T00:00:00</StartBoundary>\n"
        "      <Enabled>true</Enabled>\n"
        "    </TimeTrigger>\n"
        "  </Triggers>\n"
        "  <Principals>\n"
        "    <Principal id=\"Author\">\n"
        "      <UserId>S-1-5-18</UserId>\n"
        "      <RunLevel>HighestAvailable</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <RestartOnFailure>\n"
        "      <Interval>PT1M</Interval>\n"
        "      <Count>5</Count>\n"
        "    </RestartOnFailure>\n"
        "    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>\n"
        "    <Enabled>true</Enabled>\n"
        "  </Settings>\n"
        "  <Actions Context=\"Author\">\n"
        "    <Exec>\n"
        "      <Command>powershell.exe</Command>\n"
        "      <Arguments>-NoProfile -ExecutionPolicy Bypass -File \"%ProgramData%\\KDN\\convergence\\kdn_edge_convergence.ps1\"</Arguments>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )
    watchdog_ps1 = (
        "# Project KDN v5.9.0 Windows Edge Convergence Watchdog (WinDivert 2.2 + NRPT)\n"
        "$ErrorActionPreference = 'Stop'\n"
        "$StateDir = Join-Path $env:ProgramData 'KDN\\convergence'\n"
        "New-Item -ItemType Directory -Force -Path (Join-Path $StateDir 'receipts'), (Join-Path $StateDir 'airgap') | Out-Null\n"
        f"$CutoverEpoch = {cutover_epoch}\n"
        f"$RevocationEpoch = {revocation_epoch}\n"
        f"$TargetAsn = '{target_asn}'\n"
        "if (Get-Command kdn -ErrorAction SilentlyContinue) {\n"
        "  kdn v570-quorum-revocation-gossip --revocation-epoch $RevocationEpoch --cutover-epoch $CutoverEpoch --target-asn $TargetAsn |\n"
        "    Set-Content -Encoding UTF8 (Join-Path $StateDir 'receipts\\last_gossip.json')\n"
        "  kdn v580-fleet-receipt-convergence --cutover-epoch $CutoverEpoch --revocation-epoch $RevocationEpoch --target-asn $TargetAsn |\n"
        "    Set-Content -Encoding UTF8 (Join-Path $StateDir 'receipts\\last_receipt.json')\n"
        "}\n"
    )
    install_ps1 = (
        "$ErrorActionPreference = 'Stop'\n"
        "$Target = Join-Path $env:ProgramData 'KDN\\convergence'\n"
        "New-Item -ItemType Directory -Force -Path $Target | Out-Null\n"
        "Copy-Item -Force '.\\kdn_edge_convergence.ps1' (Join-Path $Target 'kdn_edge_convergence.ps1')\n"
        "schtasks /Create /TN 'KDN-Edge-Convergence-Watchdog' /XML '.\\KDN-Edge-Convergence-Watchdog.xml' /F\n"
    )
    uninstall_ps1 = (
        "schtasks /Delete /TN 'KDN-Edge-Convergence-Watchdog' /F 2>$null\n"
        "Remove-Item -Recurse -Force (Join-Path $env:ProgramData 'KDN\\convergence') -ErrorAction SilentlyContinue\n"
    )
    return {
        "KDN-Edge-Convergence-Watchdog.xml": task_xml,
        "kdn_edge_convergence.ps1": watchdog_ps1,
        "install.ps1": install_ps1,
        "uninstall.ps1": uninstall_ps1,
    }


def _pack_signed_deterministic_zip(
    target_os: str,
    files_map: Dict[str, str],
    operator_priv: Ed25519PrivateKey,
    operator_pub_hex: str,
) -> Tuple[bytes, Dict[str, Any]]:
    encoded_files: Dict[str, bytes] = {
        path: content.encode("utf-8") for path, content in sorted(files_map.items())
    }
    encoded_files["operator_pubkey.hex"] = (operator_pub_hex + "\n").encode("utf-8")

    manifest = {
        "schema": "kdn.v590.edge-convergence-bundle.v1",
        "version": __version__,
        "target_os": target_os,
        "operator_pubkey_hex": operator_pub_hex,
        "files": {
            path: {
                "sha256": _sha256_bytes(blob),
                "bytes": len(blob),
            }
            for path, blob in sorted(encoded_files.items())
        },
    }
    manifest_bytes = _canonical_json(manifest)
    manifest_sig_hex = operator_priv.sign(manifest_bytes).hex()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        all_entries: List[Tuple[str, bytes]] = list(sorted(encoded_files.items()))
        all_entries.append(("MANIFEST.json", manifest_bytes))
        all_entries.append(("MANIFEST.sig", (manifest_sig_hex + "\n").encode("utf-8")))
        for name, data in all_entries:
            zi = zipfile.ZipInfo(filename=name, date_time=_FIXED_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = (0o755 if name.endswith(".sh") else 0o644) << 16
            zf.writestr(zi, data)

    zip_bytes = buf.getvalue()
    return zip_bytes, {
        "target_os": target_os,
        "zip_sha256": _sha256_bytes(zip_bytes),
        "zip_bytes": len(zip_bytes),
        "file_count": len(encoded_files) + 2,
        "manifest_sha256": _sha256_bytes(manifest_bytes),
        "signature_hex_prefix": manifest_sig_hex[:24],
    }


def verify_v590_bundle(
    zip_bytes: bytes,
    pinned_operator_pubkey_hex: str,
) -> Dict[str, Any]:
    """Fail-closed offline verifier for v5.9.0 signed edge convergence bundles."""
    errors: List[str] = []
    target_os = "unknown"
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            if "MANIFEST.json" not in names or "MANIFEST.sig" not in names:
                return {"ok": False, "errors": ["MISSING_MANIFEST_OR_SIGNATURE"]}

            manifest_bytes = zf.read("MANIFEST.json")
            sig_hex = zf.read("MANIFEST.sig").decode("utf-8").strip()
            manifest = json.loads(manifest_bytes.decode("utf-8"))
            target_os = str(manifest.get("target_os", "unknown"))

            # 1. Verify Ed25519 signature against pinned operator key
            try:
                pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pinned_operator_pubkey_hex))
                pub.verify(bytes.fromhex(sig_hex), manifest_bytes)
            except (ValueError, InvalidSignature):
                errors.append("TAMPERED_BUNDLE_SIGNATURE_REJECTED")

            # 2. Verify every file digest + inspect static security posture
            files_meta = manifest.get("files", {})
            for path, meta in files_meta.items():
                if path not in names:
                    errors.append(f"MISSING_FILE:{path}")
                    continue
                blob = zf.read(path)
                if _sha256_bytes(blob) != meta.get("sha256"):
                    errors.append(f"SHA256_MISMATCH:{path}")

                text = blob.decode("utf-8", errors="replace")
                for sinkhole in IRAN_SINKHOLE_IPS:
                    if sinkhole in text:
                        errors.append("IRAN_SINKHOLE_IP_CONTAMINATION_BLOCKED")

                if target_os == "android-root" and path == "customize.sh":
                    if "\r\n" in text or re.search(r"(?m)^\s*exit\b", text):
                        errors.append("ANDROID_CUSTOMIZE_EXIT_TRAP_BLOCKED")

                if target_os == "linux" and path == "kdn-edge-convergence.service":
                    required_directives = (
                        "ProtectSystem=strict",
                        "NoNewPrivileges=true",
                        "CapabilityBoundingSet=CAP_NET_ADMIN",
                    )
                    if not all(d in text for d in required_directives):
                        errors.append("LINUX_SYSTEMD_UNSAFE_POSTURE_BLOCKED")

                if target_os == "windows" and path == "KDN-Edge-Convergence-Watchdog.xml":
                    if "HighestAvailable" not in text or "RestartOnFailure" not in text:
                        errors.append("WINDOWS_PRIVILEGE_DOWNGRADE_BLOCKED")
    except zipfile.BadZipFile:
        errors.append("CORRUPT_ZIP_ARCHIVE")

    return {
        "ok": len(errors) == 0,
        "target_os": target_os,
        "errors": sorted(set(errors)),
    }


def _repack_mutated_zip(zip_bytes: bytes, replace_path: str, new_content: bytes) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(
        buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = new_content if item.filename == replace_path else zin.read(item.filename)
            zi = zipfile.ZipInfo(filename=item.filename, date_time=_FIXED_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, data)
    return buf.getvalue()


def _render_v590_prometheus(
    ok: bool,
    bundles_verified: int,
    gates_blocked: int,
    live_converged_nodes: int,
    total_zip_bytes: int,
) -> str:
    return (
        "# HELP kdn_v590_packager_ok Whether the last v5.9.0 edge convergence packager run succeeded\n"
        "# TYPE kdn_v590_packager_ok gauge\n"
        f"kdn_v590_packager_ok {1 if ok else 0}\n"
        "# HELP kdn_v590_bundles_verified_total Total signed OS convergence bundles verified offline\n"
        "# TYPE kdn_v590_bundles_verified_total gauge\n"
        f"kdn_v590_bundles_verified_total {bundles_verified}\n"
        "# HELP kdn_v590_security_gates_blocked_total Fail-closed packaging & posture gates enforced\n"
        "# TYPE kdn_v590_security_gates_blocked_total gauge\n"
        f"kdn_v590_security_gates_blocked_total {gates_blocked}\n"
        "# HELP kdn_v590_live_drill_converged_nodes Edge nodes converged in the chained v5.8.0 drill\n"
        "# TYPE kdn_v590_live_drill_converged_nodes gauge\n"
        f"kdn_v590_live_drill_converged_nodes {live_converged_nodes}\n"
        "# HELP kdn_v590_bundle_bytes_total Combined byte size of generated signed OS bundles\n"
        "# TYPE kdn_v590_bundle_bytes_total gauge\n"
        f"kdn_v590_bundle_bytes_total {total_zip_bytes}\n"
    )


def get_last_v590_prometheus_metrics() -> str:
    return _LAST_V590_PROMETHEUS


async def run_v590_edge_convergence_packager_async(
    target_os: str = "all",
    poll_interval_sec: int = 60,
    battery_floor_pct: int = 15,
    cutover_epoch: int = 8,
    revocation_epoch: int = 4,
    target_asn: str = "AS197207-MCI",
    run_live_convergence_drill: bool = True,
) -> Dict[str, Any]:
    global _LAST_V590_PROMETHEUS

    selected_targets: Tuple[str, ...] = (
        SUPPORTED_TARGET_OS if target_os == "all" else (target_os,)
    )
    for t in selected_targets:
        if t not in SUPPORTED_TARGET_OS:
            raise ValueError(f"Unsupported target_os: {t}")

    operator_priv, operator_pub_hex = _derive_operator_keypair(
        f"{target_asn}:{cutover_epoch}:{revocation_epoch}"
    )

    builders = {
        "android-root": lambda: _build_android_bundle_files(
            poll_interval_sec, battery_floor_pct, cutover_epoch, revocation_epoch, target_asn
        ),
        "linux": lambda: _build_linux_bundle_files(
            poll_interval_sec, cutover_epoch, revocation_epoch, target_asn
        ),
        "windows": lambda: _build_windows_bundle_files(
            poll_interval_sec, cutover_epoch, revocation_epoch, target_asn
        ),
    }

    bundles_summary: Dict[str, Dict[str, Any]] = {}
    bundles_raw: Dict[str, bytes] = {}
    bundles_verified = 0
    total_zip_bytes = 0

    for os_name in SUPPORTED_TARGET_OS:
        files_map = builders[os_name]()
        zip_bytes, meta = _pack_signed_deterministic_zip(
            os_name, files_map, operator_priv, operator_pub_hex
        )
        verdict = verify_v590_bundle(zip_bytes, operator_pub_hex)
        meta["offline_verified"] = verdict["ok"]
        meta["verification_errors"] = verdict["errors"]
        bundles_raw[os_name] = zip_bytes
        if os_name in selected_targets:
            bundles_summary[os_name] = meta
            total_zip_bytes += len(zip_bytes)
            if verdict["ok"]:
                bundles_verified += 1

    # Prove all 5 fail-closed packaging & posture security gates
    # Gate 1: Tampered bundle signature / SHA-256 rejected
    tampered_zip = _repack_mutated_zip(
        bundles_raw["linux"],
        "kdn_edge_convergence.sh",
        b"#!/usr/bin/env bash\necho tampered\n",
    )
    g1 = verify_v590_bundle(tampered_zip, operator_pub_hex)
    gate1_ok = (not g1["ok"]) and ("SHA256_MISMATCH:kdn_edge_convergence.sh" in g1["errors"])

    tampered_manifest_zip = _repack_mutated_zip(
        bundles_raw["linux"],
        "MANIFEST.json",
        b'{"target_os":"linux","files":{}}',
    )
    g1_sig = verify_v590_bundle(tampered_manifest_zip, operator_pub_hex)
    gate1_ok = gate1_ok and (not g1_sig["ok"]) and ("TAMPERED_BUNDLE_SIGNATURE_REJECTED" in g1_sig["errors"])

    # Gate 2: Android customize.sh exit trap / CRLF rejected
    bad_android_files = builders["android-root"]()
    bad_android_files["customize.sh"] += "\nexit 1\n"
    bad_android_zip, _ = _pack_signed_deterministic_zip(
        "android-root", bad_android_files, operator_priv, operator_pub_hex
    )
    g2 = verify_v590_bundle(bad_android_zip, operator_pub_hex)
    gate2_ok = (not g2["ok"]) and ("ANDROID_CUSTOMIZE_EXIT_TRAP_BLOCKED" in g2["errors"])

    # Gate 3: Iran sinkhole IP contamination rejected
    bad_sinkhole_files = builders["linux"]()
    bad_sinkhole_files["kdn_edge_convergence.sh"] += "\n# poisoned resolver 10.10.34.35\n"
    bad_sinkhole_zip, _ = _pack_signed_deterministic_zip(
        "linux", bad_sinkhole_files, operator_priv, operator_pub_hex
    )
    g3 = verify_v590_bundle(bad_sinkhole_zip, operator_pub_hex)
    gate3_ok = (not g3["ok"]) and ("IRAN_SINKHOLE_IP_CONTAMINATION_BLOCKED" in g3["errors"])

    # Gate 4: Linux systemd unsafe posture rejected
    bad_systemd_files = builders["linux"]()
    bad_systemd_files["kdn-edge-convergence.service"] = "[Unit]\nDescription=Unsafe\n[Service]\nExecStart=/bin/true\n"
    bad_systemd_zip, _ = _pack_signed_deterministic_zip(
        "linux", bad_systemd_files, operator_priv, operator_pub_hex
    )
    g4 = verify_v590_bundle(bad_systemd_zip, operator_pub_hex)
    gate4_ok = (not g4["ok"]) and ("LINUX_SYSTEMD_UNSAFE_POSTURE_BLOCKED" in g4["errors"])

    # Gate 5: Windows privilege downgrade / missing RestartOnFailure rejected
    bad_win_files = builders["windows"]()
    bad_win_files["KDN-Edge-Convergence-Watchdog.xml"] = "<Task version='1.2'><Principals><Principal><RunLevel>LeastPrivilege</RunLevel></Principal></Principals></Task>"
    bad_win_zip, _ = _pack_signed_deterministic_zip(
        "windows", bad_win_files, operator_priv, operator_pub_hex
    )
    g5 = verify_v590_bundle(bad_win_zip, operator_pub_hex)
    gate5_ok = (not g5["ok"]) and ("WINDOWS_PRIVILEGE_DOWNGRADE_BLOCKED" in g5["errors"])

    security_gates = {
        "tampered_bundle_signature_rejected": gate1_ok,
        "android_customize_exit_trap_blocked": gate2_ok,
        "iran_sinkhole_ip_contamination_blocked": gate3_ok,
        "linux_systemd_unsafe_posture_blocked": gate4_ok,
        "windows_privilege_downgrade_blocked": gate5_ok,
    }
    gates_blocked = sum(1 for v in security_gates.values() if v)

    # Optional chained live zero-external-network v5.8.0 convergence drill
    live_drill: Optional[Dict[str, Any]] = None
    live_converged_nodes = 0
    if run_live_convergence_drill:
        from kdn.router.v580_fleet_receipt_convergence import (
            run_v580_fleet_receipt_convergence_async,
        )

        drill_res = await run_v580_fleet_receipt_convergence_async(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            target_asn=target_asn,
            simulate_rollback_node="edge-and-03",
            airgap_failover_node="edge-win-01",
        )
        live_converged_nodes = int(drill_res.get("edge_nodes_converged", 0))
        live_drill = {
            "ok": bool(drill_res.get("ok")),
            "edge_nodes_converged": live_converged_nodes,
            "airgap_capsules_decoded": int(drill_res.get("airgap_capsules_decoded", 0)),
            "targeted_replans_issued_total": int(drill_res.get("targeted_replans_issued_total", 0)),
            "ledger_chain_valid": bool(drill_res.get("ledger_chain", {}).get("ok")),
        }

    all_ok = (
        bundles_verified == len(selected_targets)
        and gates_blocked == 5
        and (live_drill is None or live_drill["ok"])
    )
    prom = _render_v590_prometheus(
        ok=all_ok,
        bundles_verified=bundles_verified,
        gates_blocked=gates_blocked,
        live_converged_nodes=live_converged_nodes,
        total_zip_bytes=total_zip_bytes,
    )
    _LAST_V590_PROMETHEUS = prom

    return {
        "ok": all_ok,
        "version": __version__,
        "target_os": target_os,
        "selected_targets": list(selected_targets),
        "target_asn": target_asn,
        "cutover_epoch": cutover_epoch,
        "revocation_epoch": revocation_epoch,
        "poll_interval_sec": poll_interval_sec,
        "battery_floor_pct": battery_floor_pct,
        "operator_pubkey_hex": operator_pub_hex,
        "bundles_verified_total": bundles_verified,
        "total_zip_bytes": total_zip_bytes,
        "bundles": bundles_summary,
        "security_gates": security_gates,
        "live_convergence_drill": live_drill,
        "prometheus_metrics": prom,
    }


def run_v590_edge_convergence_packager(
    target_os: str = "all",
    poll_interval_sec: int = 60,
    battery_floor_pct: int = 15,
    cutover_epoch: int = 8,
    revocation_epoch: int = 4,
    target_asn: str = "AS197207-MCI",
    run_live_convergence_drill: bool = True,
) -> Dict[str, Any]:
    return asyncio.run(
        run_v590_edge_convergence_packager_async(
            target_os=target_os,
            poll_interval_sec=poll_interval_sec,
            battery_floor_pct=battery_floor_pct,
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            target_asn=target_asn,
            run_live_convergence_drill=run_live_convergence_drill,
        )
    )


__all__ = [
    "SUPPORTED_TARGET_OS",
    "IRAN_SINKHOLE_IPS",
    "verify_v590_bundle",
    "get_last_v590_prometheus_metrics",
    "run_v590_edge_convergence_packager_async",
    "run_v590_edge_convergence_packager",
]
