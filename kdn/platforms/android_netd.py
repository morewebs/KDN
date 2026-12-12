"""
Rooted Android `netd` Exact-fwmark Routing & Termux CA Bundle Helper (`kdn.platforms.android_netd`)
==================================================================================================

Clean-room helpers for rooted Android networking under `netd`:
- 32-bit unsigned fwmark normalization (preventing 32-bit ARM overflow bugs)
- Parsing `ip rule show` tables and detecting the active egress routing table
- Building symmetric apply/teardown root commands for exact-fwmark policy routing
  and `mangle OUTPUT` NFQUEUE bypass (avoiding "network unreachable" and re-entry loops)
- Resolving CA certificate bundles across Termux, Android system stores, and Linux defaults
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

TERMUX_CA_BUNDLE_PATH = "/data/data/com.termux/files/usr/etc/tls/cert.pem"
ANDROID_SYSTEM_CACERTS_DIR = "/system/etc/security/cacerts"

STANDARD_LINUX_CA_PATHS: Tuple[str, ...] = (
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs",
)

_NON_EGRESS_TABLES = frozenset(
    {
        "local",
        "main",
        "default",
        "legacy_system",
        "legacy_network",
        "local_network",
        "dummy0",
        "lo",
        "unspec",
    }
)

_RULE_PREFIX_RE = re.compile(r"^(\d+):\s*(.+)$")
_LOOKUP_RE = re.compile(r"\blookup\s+(\S+)")
_FWMARK_RE = re.compile(r"\bfwmark\s+(\S+)")
_IIF_RE = re.compile(r"\biif\s+(\S+)")
_TABLE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


@dataclass
class AndroidRouteTableInfo:
    """Structured representation of a single `ip rule show` entry with a routing table."""

    priority: int
    table_name: str
    fwmark: Optional[str]
    iif: Optional[str]
    raw_rule: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "priority": self.priority,
            "table_name": self.table_name,
            "fwmark": self.fwmark,
            "iif": self.iif,
            "raw_rule": self.raw_rule,
        }


def normalize_fwmark_32bit(fwmark: int | str) -> Tuple[int, str]:
    """
    Parse a hex or decimal `int`/`str` fwmark, mask it to unsigned 32-bit (`& 0xFFFFFFFF`),
    reject zero, and return `(int_val, f"0x{int_val:x}")`.

    Prevents 32-bit ARM Android fwmark overflow bugs where values > 0xFFFFFFFF are
    rejected by `ip rule` / `iptables` or truncated unpredictably.
    """
    if isinstance(fwmark, bool):
        raise ValueError("fwmark must be an int or str, not bool")

    if isinstance(fwmark, int):
        raw_val = fwmark
    elif isinstance(fwmark, str):
        text = fwmark.strip()
        if not text:
            raise ValueError("fwmark string must not be empty")
        lowered = text.lower()
        if lowered.startswith(("0x", "+0x", "-0x")):
            raw_val = int(text, 16)
        else:
            raw_val = int(text, 10)
    else:
        raise TypeError(f"Unsupported fwmark type: {type(fwmark).__name__}")

    int_val = raw_val & 0xFFFFFFFF
    if int_val == 0:
        raise ValueError("fwmark must be non-zero after 32-bit masking")

    return int_val, f"0x{int_val:x}"


def parse_android_ip_rule_tables(ip_rule_output: str) -> List[AndroidRouteTableInfo]:
    """
    Parse Android `ip rule show` output into structured `AndroidRouteTableInfo` entries
    sorted by ascending rule priority. Rules without a `lookup <table>` target
    (such as `unreachable` or `blackhole`) are skipped.
    """
    entries: List[AndroidRouteTableInfo] = []
    if not ip_rule_output:
        return entries

    for line in ip_rule_output.splitlines():
        stripped = line.strip()
        if not stripped:
            continue

        prefix_match = _RULE_PREFIX_RE.match(stripped)
        if not prefix_match:
            continue

        priority = int(prefix_match.group(1))
        body = prefix_match.group(2)

        lookup_match = _LOOKUP_RE.search(body)
        if not lookup_match:
            continue

        fwmark_match = _FWMARK_RE.search(body)
        iif_match = _IIF_RE.search(body)

        entries.append(
            AndroidRouteTableInfo(
                priority=priority,
                table_name=lookup_match.group(1),
                fwmark=fwmark_match.group(1) if fwmark_match else None,
                iif=iif_match.group(1) if iif_match else None,
                raw_rule=stripped,
            )
        )

    entries.sort(key=lambda item: item.priority)
    return entries


def detect_active_egress_table(
    ip_rule_output: str,
    preferred_ifaces: Tuple[str, ...] = ("wlan0", "rmnet_data0", "eth0"),
) -> Optional[str]:
    """
    Select the active egress routing table from Android `ip rule show` output.

    Preference order:
    1. First matching interface in `preferred_ifaces` present among non-system tables.
    2. Default-network `netd` rule (`fwmark 0x0/0xffff`) pointing to a non-system table.
    3. First non-system routing table in ascending priority order.
    """
    entries = parse_android_ip_rule_tables(ip_rule_output)
    egress_entries = [e for e in entries if e.table_name not in _NON_EGRESS_TABLES]
    if not egress_entries:
        return None

    available_tables = {e.table_name for e in egress_entries}
    for iface in preferred_ifaces:
        if iface in available_tables:
            return iface

    for entry in egress_entries:
        if entry.fwmark and entry.fwmark.lower() == "0x0/0xffff":
            return entry.table_name

    return egress_entries[0].table_name


def build_exact_fwmark_bypass_commands(
    fwmark: int | str,
    active_table: str,
    pref: int = 8900,
    nfqueue_num: int = 200,
) -> Dict[str, List[str]]:
    """
    Build root `apply` and `teardown` commands for exact-fwmark policy routing and
    `mangle OUTPUT` NFQUEUE exclusion on rooted Android.

    Ensures injected packets carrying `fwmark` route directly via `active_table`
    (avoiding `netd` "network unreachable") and never re-enter `NFQUEUE`.
    """
    _, mark_hex = normalize_fwmark_32bit(fwmark)

    table = active_table.strip()
    if not table or not _TABLE_NAME_RE.match(table):
        raise ValueError(f"Invalid routing table name: {active_table!r}")

    if isinstance(pref, bool) or not isinstance(pref, int) or not (0 <= pref <= 32766):
        raise ValueError(f"Invalid ip rule priority pref: {pref!r}")

    if (
        isinstance(nfqueue_num, bool)
        or not isinstance(nfqueue_num, int)
        or not (0 <= nfqueue_num <= 65535)
    ):
        raise ValueError(f"Invalid NFQUEUE number: {nfqueue_num!r}")

    mark_spec = f"{mark_hex}/{mark_hex}"

    apply_cmds = [
        f"ip rule add pref {pref} fwmark {mark_spec} lookup {table}",
        f"iptables -t mangle -I OUTPUT 1 -m mark --mark {mark_spec} -j RETURN",
        (
            f"iptables -t mangle -A OUTPUT -m mark ! --mark {mark_spec} "
            f"-j NFQUEUE --queue-num {nfqueue_num} --queue-bypass"
        ),
    ]

    teardown_cmds = [
        (
            f"iptables -t mangle -D OUTPUT -m mark ! --mark {mark_spec} "
            f"-j NFQUEUE --queue-num {nfqueue_num} --queue-bypass"
        ),
        f"iptables -t mangle -D OUTPUT -m mark --mark {mark_spec} -j RETURN",
        f"ip rule del pref {pref} fwmark {mark_spec} lookup {table}",
    ]

    return {"apply": apply_cmds, "teardown": teardown_cmds}


def resolve_termux_ca_bundle(
    env: Optional[Dict[str, str]] = None,
    extra_paths: Optional[List[str]] = None,
) -> Optional[str]:
    """
    Resolve the first existing CA certificate bundle file or directory across:
    1. `SSL_CERT_FILE` environment variable
    2. `SSL_CERT_DIR` environment variable
    3. Caller-supplied `extra_paths`
    4. Termux CA bundle (`/data/data/com.termux/files/usr/etc/tls/cert.pem`)
    5. Android system certs (`/system/etc/security/cacerts`)
    6. Standard Linux CA bundle paths
    """
    source_env = os.environ if env is None else env

    candidates: List[str] = []
    for key in ("SSL_CERT_FILE", "SSL_CERT_DIR"):
        val = source_env.get(key)
        if val:
            candidates.append(val)

    if extra_paths:
        candidates.extend(p for p in extra_paths if p)

    candidates.append(TERMUX_CA_BUNDLE_PATH)
    candidates.append(ANDROID_SYSTEM_CACERTS_DIR)
    candidates.extend(STANDARD_LINUX_CA_PATHS)

    for path in candidates:
        if os.path.exists(path):
            return path

    return None
