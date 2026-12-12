"""
Magisk / KernelSU Flashable Module Generator for Rooted Android (`kdn.platforms.android_magisk`)
================================================================================================

Generates a complete, self-contained Magisk / KernelSU module directory that boots Project KDN's
low-level networking hooks automatically on rooted Android devices:
- `module.prop`: Module metadata for Magisk Manager / KernelSU Manager
- `post-fs-data.sh`: Early-boot SELinux `supolicy --live` capability rules
- `service.sh`: Late-boot `netd` fwmark bypass (`ip rule pref 9000`), per-UID TPROXY loop
  exclusion, `TTL --ttl-set 64` normalization, and optional Wi-Fi Hotspot Censorship-Bypass
  Gateway Repeater (`wlan1` / `ap0` -> KDN local ports)
- `uninstall.sh`: Clean iptables/ip-rule teardown on module removal
- `kdn-boot.conf`: Editable runtime configuration file
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Dict


@dataclass
class MagiskModuleConfig:
    module_id: str = "kdn_blackout_engine"
    module_name: str = "Project KDN Blackout Bypass Engine"
    version: str = "v1.1.0"
    version_code: int = 110
    kdn_uid: int = 10250
    tproxy_port: int = 12345
    dns_port: int = 5353
    fwmark: str = "0x2000"
    route_table: int = 200
    enable_hotspot_gateway: bool = True
    hotspot_iface: str = "wlan1"
    normalize_ttl: int = 64


def build_magisk_module_files(cfg: MagiskModuleConfig | None = None) -> Dict[str, str]:
    """Returns a mapping of relative module paths -> file contents."""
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


def write_magisk_module(output_dir: str | Path, cfg: MagiskModuleConfig | None = None) -> Dict[str, str]:
    """Materializes the Magisk / KernelSU module files into `output_dir`."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    files = build_magisk_module_files(cfg)
    written: Dict[str, str] = {}
    for rel_name, content in files.items():
        target = out / rel_name
        target.write_text(content, encoding="utf-8")
        if rel_name.endswith(".sh"):
            target.chmod(0o755)
        written[rel_name] = str(target)
    return written
