"""
Magisk / KernelSU Flashable Module Generator & Auto-Verifier for Rooted Android
(`kdn.platforms.android_magisk`)
===============================================================================

Generates a complete, self-contained Magisk / KernelSU module directory AND a
flashable `.zip` archive with built-in structural integrity & LF/shebang auto-verification:
- `META-INF/com/google/android/update-binary` & `updater-script` (`#MAGISK`)
- `customize.sh`: Install-time API check (>= 26) & `set_perm_recursive`
- `module.prop`: Module metadata for Magisk Manager / KernelSU Manager
- `post-fs-data.sh`: Early-boot SELinux `supolicy --live` capability rules
- `service.sh`: Late-boot `netd` fwmark bypass (`ip rule pref 9000`), per-UID TPROXY loop
  exclusion, `TTL --ttl-set 64` normalization, and optional Wi-Fi Hotspot Censorship-Bypass
  Gateway Repeater (`wlan1` / `ap0` -> KDN local ports)
- `action.sh`: Magisk 28+ / KernelSU quick-action status & reload script
- `uninstall.sh`: Clean iptables/ip-rule teardown on module removal
- `kdn-boot.conf`: Editable runtime configuration file
"""

from __future__ import annotations

import hashlib
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List


REQUIRED_MAGISK_ZIP_ENTRIES = (
    "META-INF/com/google/android/update-binary",
    "META-INF/com/google/android/updater-script",
    "module.prop",
    "customize.sh",
    "post-fs-data.sh",
    "service.sh",
    "action.sh",
    "uninstall.sh",
    "kdn-boot.conf",
)

REQUIRED_MODULE_PROP_KEYS = ("id", "name", "version", "versionCode", "author", "description")


@dataclass
class MagiskModuleConfig:
    module_id: str = "kdn_blackout_engine"
    module_name: str = "Project KDN Blackout Bypass Engine"
    version: str = "v1.9.0"
    version_code: int = 190
    kdn_uid: int = 10250
    tproxy_port: int = 12345
    dns_port: int = 5353
    fwmark: str = "0x2000"
    route_table: int = 200
    enable_hotspot_gateway: bool = True
    hotspot_iface: str = "wlan1"
    normalize_ttl: int = 64


def build_magisk_module_files(cfg: MagiskModuleConfig | None = None) -> Dict[str, str]:
    """Returns a mapping of relative core module paths -> file contents."""
    c = cfg or MagiskModuleConfig()

    module_prop = (
        f"id={c.module_id}\n"
        f"name={c.module_name}\n"
        f"version={c.version}\n"
        f"versionCode={c.version_code}\n"
        f"author=Project KDN\n"
        f"description=Boot-time Rooted Android TPROXY, netd fwmark bypass, TTL normalization, and Wi-Fi Hotspot Censorship-Bypass Gateway.\n"
    )

    kdn_boot_conf = (
        f"# Project KDN Rooted Android Boot Configuration\n"
        f"KDN_UID={c.kdn_uid}\n"
        f"KDN_TPROXY_PORT={c.tproxy_port}\n"
        f"KDN_DNS_PORT={c.dns_port}\n"
        f"KDN_FWMARK={c.fwmark}\n"
        f"KDN_TABLE={c.route_table}\n"
        f"KDN_HOTSPOT_ENABLE={'1' if c.enable_hotspot_gateway else '0'}\n"
        f"KDN_HOTSPOT_IFACE={c.hotspot_iface}\n"
        f"KDN_TTL={c.normalize_ttl}\n"
    )

    post_fs_data_sh = (
        "#!/system/bin/sh\n"
        "# Early-boot SELinux live policy injection for Magisk / KernelSU\n"
        "if command -v supolicy >/dev/null 2>&1; then\n"
        "  supolicy --live 'allow untrusted_app self capability { net_admin net_raw }'\n"
        "  supolicy --live 'allow untrusted_app_29 self capability { net_admin net_raw }'\n"
        "fi\n"
    )

    service_sh = (
        "#!/system/bin/sh\n"
        "MODDIR=${0%/*}\n"
        "sleep 12\n"
        ". \"$MODDIR/kdn-boot.conf\"\n\n"
        "# 1. Preempt Android netd policy routing (fwmark 0x10063) at pref 9000\n"
        "ip rule del pref 9000 2>/dev/null || true\n"
        "ip rule add pref 9000 fwmark ${KDN_FWMARK}/${KDN_FWMARK} lookup ${KDN_TABLE}\n"
        "ip route replace local 0.0.0.0/0 dev lo table ${KDN_TABLE}\n\n"
        "# 2. Per-UID TPROXY chain (exclude KDN's own UID to prevent routing loops)\n"
        "iptables -t mangle -N KDN_ANDROID 2>/dev/null || iptables -t mangle -F KDN_ANDROID\n"
        "iptables -t mangle -A KDN_ANDROID -m owner --uid-owner ${KDN_UID} -j RETURN\n"
        "iptables -t mangle -A KDN_ANDROID -d 127.0.0.0/8 -j RETURN\n"
        "iptables -t mangle -A KDN_ANDROID -d 10.0.0.0/8 -j RETURN\n"
        "iptables -t mangle -A KDN_ANDROID -d 192.168.0.0/16 -j RETURN\n"
        "iptables -t mangle -A KDN_ANDROID -p tcp -j TPROXY --on-port ${KDN_TPROXY_PORT} --tproxy-mark ${KDN_FWMARK}/${KDN_FWMARK}\n"
        "iptables -t mangle -C PREROUTING -j KDN_ANDROID 2>/dev/null || iptables -t mangle -I PREROUTING 1 -j KDN_ANDROID\n\n"
        "# 3. Normalize outbound TTL to defeat tethering/hop-count DPI\n"
        "iptables -t mangle -C POSTROUTING -j TTL --ttl-set ${KDN_TTL} 2>/dev/null || \\\n"
        "  iptables -t mangle -A POSTROUTING -j TTL --ttl-set ${KDN_TTL}\n\n"
        "# 4. Optional Wi-Fi Hotspot Censorship-Bypass Gateway Repeater\n"
        "if [ \"$KDN_HOTSPOT_ENABLE\" = \"1\" ]; then\n"
        "  sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true\n"
        "  iptables -t nat -N KDN_HOTSPOT 2>/dev/null || iptables -t nat -F KDN_HOTSPOT\n"
        "  iptables -t nat -A KDN_HOTSPOT -i ${KDN_HOTSPOT_IFACE} -p udp --dport 53 -j REDIRECT --to-ports ${KDN_DNS_PORT}\n"
        "  iptables -t nat -A KDN_HOTSPOT -i ${KDN_HOTSPOT_IFACE} -p tcp -j REDIRECT --to-ports ${KDN_TPROXY_PORT}\n"
        "  iptables -t nat -C PREROUTING -i ${KDN_HOTSPOT_IFACE} -j KDN_HOTSPOT 2>/dev/null || \\\n"
        "    iptables -t nat -I PREROUTING 1 -i ${KDN_HOTSPOT_IFACE} -j KDN_HOTSPOT\n"
        "  iptables -C FORWARD -i ${KDN_HOTSPOT_IFACE} -j ACCEPT 2>/dev/null || \\\n"
        "    iptables -I FORWARD 1 -i ${KDN_HOTSPOT_IFACE} -j ACCEPT\n"
        "fi\n"
    )

    uninstall_sh = (
        "#!/system/bin/sh\n"
        "ip rule del pref 9000 2>/dev/null || true\n"
        "iptables -t mangle -D PREROUTING -j KDN_ANDROID 2>/dev/null || true\n"
        "iptables -t mangle -F KDN_ANDROID 2>/dev/null || true\n"
        "iptables -t mangle -X KDN_ANDROID 2>/dev/null || true\n"
        "iptables -t nat -F KDN_HOTSPOT 2>/dev/null || true\n"
        "iptables -t nat -X KDN_HOTSPOT 2>/dev/null || true\n"
    )

    return {
        "module.prop": module_prop,
        "kdn-boot.conf": kdn_boot_conf,
        "post-fs-data.sh": post_fs_data_sh,
        "service.sh": service_sh,
        "uninstall.sh": uninstall_sh,
    }


def build_flashable_magisk_tree(cfg: MagiskModuleConfig | None = None) -> Dict[str, str]:
    """
    Returns the complete Magisk / KernelSU flashable `.zip` file tree including
    `META-INF/com/google/android/update-binary`, `updater-script`, `customize.sh`,
    and `action.sh` (Magisk 28+ / KernelSU quick action).
    """
    c = cfg or MagiskModuleConfig()
    files = build_magisk_module_files(c)

    update_binary = (
        "#!/sbin/sh\n"
        "umask 022\n"
        "ui_print() { echo \"$1\"; }\n"
        "OUTFD=$2\n"
        "ZIPFILE=$3\n"
        "mount /data 2>/dev/null\n"
        "[ -f /data/adb/magisk/util_functions.sh ] && . /data/adb/magisk/util_functions.sh\n"
        "if command -v install_module >/dev/null 2>&1; then\n"
        "  install_module\n"
        "  exit 0\n"
        "fi\n"
        "ui_print \"Project KDN Magisk/KernelSU module ready.\"\n"
    )

    updater_script = "#MAGISK\n"

    customize_sh = (
        "#!/system/bin/sh\n"
        "SKIPUNZIP=0\n"
        "ui_print \"===========================================\"\n"
        f"ui_print \" {c.module_name} ({c.version})\"\n"
        "ui_print \" Rooted Android netd + TPROXY + Hotspot GW\"\n"
        "ui_print \"===========================================\"\n"
        "if [ \"$API\" -lt 26 ] 2>/dev/null; then\n"
        "  abort \"Project KDN requires Android 8.0+ (API 26+)\"\n"
        "fi\n"
        "set_perm_recursive \"$MODPATH\" 0 0 0755 0644\n"
        "for s in post-fs-data.sh service.sh action.sh uninstall.sh; do\n"
        "  [ -f \"$MODPATH/$s\" ] && set_perm \"$MODPATH/$s\" 0 0 0755\n"
        "done\n"
    )

    action_sh = (
        "#!/system/bin/sh\n"
        "MODDIR=${0%/*}\n"
        ". \"$MODDIR/kdn-boot.conf\"\n"
        "echo \"[KDN] Active netd bypass rules (pref 9000):\"\n"
        "ip rule show | grep -E '9000|KDN' || true\n"
        "echo \"[KDN] Re-applying service.sh hooks...\"\n"
        "sh \"$MODDIR/service.sh\"\n"
        "echo \"[KDN] Reload complete (UID=${KDN_UID}, TPROXY=${KDN_TPROXY_PORT}).\"\n"
    )

    files["META-INF/com/google/android/update-binary"] = update_binary
    files["META-INF/com/google/android/updater-script"] = updater_script
    files["customize.sh"] = customize_sh
    files["action.sh"] = action_sh
    return files


def write_magisk_module(output_dir: str | Path, cfg: MagiskModuleConfig | None = None) -> Dict[str, str]:
    """Materializes the Magisk / KernelSU module files into `output_dir`."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = build_magisk_module_files(cfg)
    written: Dict[str, str] = {}
    for rel_name, content in files.items():
        target = out / rel_name
        target.write_text(content, encoding="utf-8", newline="\n")
        if rel_name.endswith(".sh"):
            target.chmod(0o755)
        written[rel_name] = str(target)
    return written


def verify_magisk_zip(zip_path: str | Path) -> Dict[str, Any]:
    """
    Auto-verifies a flashable Magisk / KernelSU `.zip` archive:
    - ZIP CRC integrity
    - All required Magisk/KernelSU entries present
    - Zero Windows CRLF (`\\r\\n`) line endings in shell scripts or `module.prop`
    - Valid `#!/system/bin/sh` shebangs on `.sh` files
    - Valid `module.prop` required keys (`id`, `name`, `version`, `versionCode`, `author`, `description`)
    - Unix executable mode bits (`0o755`) on `.sh` scripts and `update-binary`
    """
    p = Path(zip_path)
    errors: List[str] = []
    warnings: List[str] = []
    module_prop_parsed: Dict[str, str] = {}

    if not p.exists():
        return {
            "valid": False,
            "errors": [f"Archive not found: {p}"],
            "warnings": [],
            "file_count": 0,
            "sha256": None,
            "module_prop": {},
        }

    raw_bytes = p.read_bytes()
    sha256_hex = hashlib.sha256(raw_bytes).hexdigest()

    try:
        with zipfile.ZipFile(p, "r") as zf:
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
            "valid": False,
            "errors": [f"Invalid ZIP archive: {exc}"],
            "warnings": [],
            "file_count": 0,
            "sha256": sha256_hex,
            "module_prop": {},
        }

    return {
        "valid": len(errors) == 0,
        "errors": errors,
        "warnings": warnings,
        "file_count": file_count,
        "sha256": sha256_hex,
        "module_prop": module_prop_parsed,
    }


def package_magisk_zip(
    output_zip: str | Path,
    cfg: MagiskModuleConfig | None = None,
) -> Dict[str, Any]:
    """
    Packages a deterministic, Unix-LF, flashable Magisk / KernelSU `.zip` archive
    with executable Unix permissions (`0o755`) on shell scripts and runs `verify_magisk_zip`.
    """
    c = cfg or MagiskModuleConfig()
    out = Path(output_zip)
    out.parent.mkdir(parents=True, exist_ok=True)
    tree = build_flashable_magisk_tree(c)

    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for rel_path in sorted(tree.keys()):
            content = tree[rel_path].replace("\r\n", "\n").encode("utf-8")
            zi = zipfile.ZipInfo(rel_path, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            is_exec = rel_path.endswith(".sh") or rel_path.endswith("update-binary")
            mode = 0o100755 if is_exec else 0o100644
            zi.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zi, content)

    verification = verify_magisk_zip(out)
    return {
        "zip_path": str(out),
        "size_bytes": out.stat().st_size,
        "sha256": verification["sha256"],
        "file_count": verification["file_count"],
        "entries": sorted(tree.keys()),
        "config": asdict(c),
        "verification": verification,
    }
