"""
Rooted Android Termux + su/tsu Bootstrap & IPv6 Leak Guard (`kdn.platforms.android_termux`)
===========================================================================================

Provides Termux + root (`su`/`tsu`) bootstrap script generation, Android Doze whitelisting,
wakelock management, `ip6tables` IPv6 leak blocking (preventing unproxied IPv6 DNS/HTTPS leaks
during NIN blackouts), and `/proc/net/arp` + `ip neigh` hotspot client parsing.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List


@dataclass
class AndroidTermuxConfig:
    termux_package: str = "com.termux"
    kdn_uid: int = 10250
    socks_port: int = 1080
    tproxy_port: int = 12345
    dns_port: int = 5353
    kdn_command: str = "kdn start --profile iran-blackout"
    acquire_wakelock: bool = True
    block_ipv6_leaks: bool = True
    use_tsu: bool = True
    log_file: str = "$HOME/kdn-termux.log"


def generate_ipv6_leak_guard_commands(kdn_uid: int = 10250) -> List[str]:
    """
    Returns root `ip6tables` commands that block unproxied IPv6 DNS, DoT, HTTPS/QUIC,
    and general outbound/forwarded IPv6 traffic during NIN blackouts while preserving
    loopback (`lo`) and KDN's own UID (`kdn_uid`).
    """
    return [
        "ip6tables -N KDN_IPV6_GUARD 2>/dev/null || ip6tables -F KDN_IPV6_GUARD",
        "ip6tables -A KDN_IPV6_GUARD -o lo -j RETURN",
        f"ip6tables -A KDN_IPV6_GUARD -m owner --uid-owner {kdn_uid} -j RETURN",
        "ip6tables -A KDN_IPV6_GUARD -p udp --dport 53 -j DROP",
        "ip6tables -A KDN_IPV6_GUARD -p tcp --dport 53 -j DROP",
        "ip6tables -A KDN_IPV6_GUARD -p tcp --dport 853 -j DROP",
        "ip6tables -A KDN_IPV6_GUARD -p tcp --dport 443 -j DROP",
        "ip6tables -A KDN_IPV6_GUARD -p udp --dport 443 -j DROP",
        "ip6tables -A KDN_IPV6_GUARD -j DROP",
        "ip6tables -C OUTPUT -j KDN_IPV6_GUARD 2>/dev/null || ip6tables -I OUTPUT 1 -j KDN_IPV6_GUARD",
        "ip6tables -C FORWARD -j KDN_IPV6_GUARD 2>/dev/null || ip6tables -I FORWARD 1 -j KDN_IPV6_GUARD",
    ]


def generate_termux_bootstrap_script(cfg: AndroidTermuxConfig | None = None) -> str:
    """
    Generates a ready-to-run Termux + `su`/`tsu` shell script that:
    - Whitelists Termux from Android Doze (`dumpsys deviceidle whitelist`)
    - Acquires `termux-wake-lock` (with automatic unlock on exit)
    - Configures `ip6tables` IPv6 leak blocking (when enabled)
    - Launches `kdn`
    """
    c = cfg or AndroidTermuxConfig()

    root_helper = (
        'run_root() {\n'
        '  if command -v tsu >/dev/null 2>&1; then\n'
        '    tsu -c "$1"\n'
        '  else\n'
        '    su -c "$1"\n'
        '  fi\n'
        '}'
        if c.use_tsu
        else 'run_root() {\n  su -c "$1"\n}'
    )

    wakelock_block = (
        "# 2. Acquire Termux wake-lock so Android does not suspend KDN in background\n"
        "if command -v termux-wake-lock >/dev/null 2>&1; then\n"
        "  termux-wake-lock\n"
        "  trap 'termux-wake-unlock 2>/dev/null || true' EXIT INT TERM\n"
        "fi\n"
        if c.acquire_wakelock
        else "# 2. Wake-lock disabled by config\n"
    )

    if c.block_ipv6_leaks:
        ip6_cmds = "\n".join(f'run_root "{cmd}"' for cmd in generate_ipv6_leak_guard_commands(c.kdn_uid))
        ipv6_block = (
            "# 3. Configure ip6tables IPv6 leak guard (blocks unproxied IPv6 DNS/HTTPS during NIN blackouts)\n"
            f"{ip6_cmds}\n"
        )
    else:
        ipv6_block = "# 3. IPv6 leak guard disabled by config\n"

    return (
        "#!/data/data/com.termux/files/usr/bin/bash\n"
        "set -euo pipefail\n\n"
        "# Project KDN — Rooted Android Termux Bootstrap Script\n"
        f"KDN_UID={c.kdn_uid}\n"
        f"KDN_SOCKS_PORT={c.socks_port}\n"
        f"KDN_TPROXY_PORT={c.tproxy_port}\n"
        f"KDN_DNS_PORT={c.dns_port}\n"
        f'KDN_LOG_FILE="{c.log_file}"\n\n'
        f"{root_helper}\n\n"
        "# 1. Whitelist Termux from Android Doze / App Standby\n"
        f'run_root "dumpsys deviceidle whitelist +{c.termux_package}"\n\n'
        f"{wakelock_block}\n"
        f"{ipv6_block}\n"
        "# 4. Launch Project KDN\n"
        'echo "[KDN-Termux] Launching Project KDN (UID=${KDN_UID}, TPROXY=${KDN_TPROXY_PORT}, DNS=${KDN_DNS_PORT})..."\n'
        f'exec {c.kdn_command} --socks-port "${{KDN_SOCKS_PORT}}" --tproxy-port "${{KDN_TPROXY_PORT}}" --dns-port "${{KDN_DNS_PORT}}" >> "${{KDN_LOG_FILE}}" 2>&1\n'
    )


_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}$")
_ZERO_MAC = "00:00:00:00:00:00"
_INACTIVE_STATES = {"FAILED", "INCOMPLETE"}


def parse_hotspot_arp_neighbors(arp_output: str) -> List[Dict[str, str]]:
    """
    Parses either `/proc/net/arp` table output or `ip neigh` output into a normalized list
    of connected Wi-Fi Hotspot client dicts: `{"ip", "mac", "interface", "state"}`.

    Entries with missing/zero MAC addresses or `FAILED`/`INCOMPLETE` states are skipped.
    """
    neighbors: List[Dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for raw_line in arp_output.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("ip address"):
            continue

        parts = line.split()
        ip_addr = ""
        mac = ""
        iface = ""
        state = ""

        # Format A: `ip neigh` -> "<ip> dev <iface> [lladdr <mac>] [router] <STATE>"
        if "dev" in parts:
            ip_addr = parts[0]
            try:
                dev_idx = parts.index("dev")
                iface = parts[dev_idx + 1]
            except (ValueError, IndexError):
                continue

            if "lladdr" in parts:
                ll_idx = parts.index("lladdr")
                if ll_idx + 1 < len(parts):
                    mac = parts[ll_idx + 1].lower()
            state = parts[-1].upper()

        # Format B: `/proc/net/arp` -> "<ip> <hw_type> <flags> <hw_addr> <mask> <device>"
        elif len(parts) >= 6:
            ip_addr = parts[0]
            flags = parts[2].lower()
            mac = parts[3].lower()
            iface = parts[5]
            if flags == "0x0":
                state = "INCOMPLETE"
            elif flags == "0x2":
                state = "REACHABLE"
            elif flags == "0x6":
                state = "PERMANENT"
            else:
                state = f"FLAGS_{flags}"
        else:
            continue

        if not ip_addr or not iface:
            continue
        if not _MAC_RE.match(mac) or mac == _ZERO_MAC:
            continue
        if state in _INACTIVE_STATES:
            continue

        key = (ip_addr, mac, iface)
        if key in seen:
            continue
        seen.add(key)

        neighbors.append(
            {
                "ip": ip_addr,
                "mac": mac,
                "interface": iface,
                "state": state,
            }
        )

    return neighbors
