"""
Live Rooted Android (`su`) ADB & Magisk/KernelSU Runtime Verification Bridge
(`kdn.platforms.android_adb_bridge`)
===========================================================================

Project KDN v2.14.0 milestone module bridging Windows/Linux hosts (via ADB)
and on-device Termux `su` environments to Rooted Android (`Magisk`, `KernelSU`,
`APatch`) transparent proxy and hotspot censorship-bypass runtimes:

1. **ADB Device Discovery & Root/Kernel Capability Audit**:
   - Parses `adb devices -l` (USB & wireless TCP serials, authorization state)
   - Detects root manager (`Magisk`, `KernelSU / ksud`, `APatch / apd`) and `uid=0`
   - Audits Android API level, SELinux enforcement + `supolicy`, `iptables`
     backend (`nf_tables` vs `legacy`), and kernel netfilter support for
     `TPROXY`, `MARK`, `TTL`, `owner`, and `socket`
   - Detects real-world DNS leak vectors: Android Private DNS (`DoT:853`) and
     unprotected IPv6 default routes bypassing port-53 `REDIRECT`

2. **Live `netd` Policy-Routing Drift Detection & Auto-Healing**:
   - Verifies `ip rule pref <= 9000` fwmark preemption over Android `netd`
     (`0x10063`), loopback routing table, per-UID `KDN_ANDROID` loop exclusion,
     `TTL --ttl-set 64` normalization, and optional `KDN_HOTSPOT` gateway NAT
   - Detects rule drift caused by Wi-Fi <-> Cellular network switches and
     generates or executes exact symmetric remediation commands (`auto_heal`)

3. **Flashable Magisk/KernelSU `.zip` Staging & ADB USB Reverse/Forward Bridge**:
   - Packages and SHA-256-verifies the flashable module via `package_magisk_zip`
     and `verify_magisk_zip`, stages it to `/data/local/tmp/`, and emits/runs
     the root-manager-specific installer (`magisk --install-module`,
     `ksud module install`, or `apd module install`)
   - Configures and verifies bidirectional ADB USB tunnels (`adb reverse` for
     SOCKS5/DNS and `adb forward` for KDN Mesh/GUI telemetry)
   - Publishes real-time telemetry events to `FailoverEventBus`
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple

from kdn.platforms.android_magisk import (
    MagiskModuleConfig,
    package_magisk_zip,
    verify_magisk_zip,
)
from kdn.platforms.android_netd import (
    detect_active_egress_table,
    normalize_fwmark_32bit,
    parse_android_ip_rule_tables,
)


ANDROID_ADB_SCENARIOS: Tuple[str, ...] = (
    "healthy-magisk-hotspot",
    "netd-drift-private-dns-leak",
    "unrooted-or-missing-tproxy",
)

REQUIRED_NETFILTER_TARGETS: Tuple[str, ...] = ("TPROXY", "MARK", "TTL")
REQUIRED_NETFILTER_MATCHES: Tuple[str, ...] = ("owner", "socket")

DEFAULT_REVERSE_PORTS: Tuple[Tuple[int, int], ...] = (
    (1080, 1080),
    (5353, 5353),
)
DEFAULT_FORWARD_PORTS: Tuple[Tuple[int, int], ...] = (
    (49190, 49190),
)


@dataclass
class CommandResult:
    cmd: List[str]
    returncode: int
    stdout: str = ""
    stderr: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AdbDeviceInfo:
    serial: str
    state: str
    product: str = ""
    model: str = ""
    device: str = ""
    transport_id: str = ""
    is_tcp: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AndroidRootCapabilities:
    serial: str
    connected: bool
    root_granted: bool
    root_framework: str
    root_version: str
    api_level: int
    selinux_mode: str
    supolicy_available: bool
    iptables_backend: str
    supported_targets: List[str]
    supported_matches: List[str]
    missing_kernel_features: List[str]
    private_dns_mode: str
    private_dns_specifier: str
    ipv6_default_route_present: bool
    dns_leak_risks: List[str]
    ready_for_tproxy: bool
    recommended_mode: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AndroidRuntimeCheck:
    name: str
    passed: bool
    detail: str
    remediation_commands: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AndroidRuntimeVerification:
    serial: str
    healthy: bool
    drift_detected: bool
    active_egress_table: Optional[str]
    checks: List[AndroidRuntimeCheck]
    remediation_commands: List[str]
    applied_remediation: bool = False
    post_heal_healthy: Optional[bool] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "serial": self.serial,
            "healthy": self.healthy,
            "drift_detected": self.drift_detected,
            "active_egress_table": self.active_egress_table,
            "checks": [c.to_dict() for c in self.checks],
            "remediation_commands": list(self.remediation_commands),
            "applied_remediation": self.applied_remediation,
            "post_heal_healthy": self.post_heal_healthy,
        }


@dataclass
class AndroidMagiskDeployResult:
    serial: str
    root_framework: str
    zip_path: str
    remote_zip_path: str
    sha256: str
    size_bytes: int
    verified: bool
    install_command: str
    executed: bool
    dry_run: bool
    status: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AndroidAdbTunnelStatus:
    serial: str
    reverse_mappings: List[str]
    forward_mappings: List[str]
    active_reverses: List[Dict[str, str]]
    active_forwards: List[Dict[str, str]]
    verified: bool
    dry_run: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AdbCommandExecutor(Protocol):
    """Abstraction over real `adb` subprocess execution and simulated root devices."""

    def run(self, args: List[str], timeout_sec: float = 8.0) -> CommandResult:
        ...


class SubprocessAdbExecutor:
    """Executes real `adb` commands (or local Termux `su -c` when `local_su=True`)."""

    def __init__(self, adb_binary: str = "adb", local_su: bool = False) -> None:
        self.adb_binary = adb_binary
        self.local_su = local_su

    def run(self, args: List[str], timeout_sec: float = 8.0) -> CommandResult:
        cmd = [self.adb_binary, *args] if not self.local_su else list(args)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                check=False,
            )
            return CommandResult(
                cmd=cmd,
                returncode=proc.returncode,
                stdout=proc.stdout,
                stderr=proc.stderr,
            )
        except FileNotFoundError:
            return CommandResult(
                cmd=cmd,
                returncode=127,
                stdout="",
                stderr=f"Binary not found: {cmd[0]}",
            )
        except subprocess.TimeoutExpired:
            return CommandResult(
                cmd=cmd,
                returncode=124,
                stdout="",
                stderr=f"Command timed out after {timeout_sec}s",
            )


def parse_adb_devices_output(output: str) -> List[AdbDeviceInfo]:
    """Parse `adb devices -l` output into structured `AdbDeviceInfo` entries."""
    devices: List[AdbDeviceInfo] = []
    if not output:
        return devices

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        kv: Dict[str, str] = {}
        for token in parts[2:]:
            if ":" in token:
                k, v = token.split(":", 1)
                kv[k] = v
        devices.append(
            AdbDeviceInfo(
                serial=serial,
                state=state,
                product=kv.get("product", ""),
                model=kv.get("model", ""),
                device=kv.get("device", ""),
                transport_id=kv.get("transport_id", ""),
                is_tcp=":" in serial,
            )
        )
    return devices


def parse_adb_port_list(output: str) -> List[Dict[str, str]]:
    """Parse `adb reverse --list` or `adb forward --list` output."""
    entries: List[Dict[str, str]] = []
    if not output:
        return entries
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 3:
            entries.append(
                {
                    "serial": parts[0],
                    "local": parts[1],
                    "remote": parts[2],
                }
            )
    return entries


def detect_root_framework(
    magisk_out: str = "",
    ksud_out: str = "",
    apd_out: str = "",
) -> Tuple[str, str]:
    """Identify the active Android root manager from version probe outputs."""
    m = (magisk_out or "").strip()
    if m and "not found" not in m.lower():
        return "magisk", m.splitlines()[0].strip()
    k = (ksud_out or "").strip()
    if k and "not found" not in k.lower():
        return "kernelsu", k.splitlines()[0].strip()
    a = (apd_out or "").strip()
    if a and "not found" not in a.lower():
        return "apatch", a.splitlines()[0].strip()
    return "none", ""


def assess_dns_leak_risks(
    private_dns_mode: str,
    private_dns_specifier: str,
    ipv6_route_out: str,
    nat_rules: str,
    mangle_rules: str,
) -> List[str]:
    """Detect real-world Android DNS leak vectors (Private DNS DoT:853 & IPv6 DNS)."""
    risks: List[str] = []
    mode = (private_dns_mode or "").strip().lower()
    if mode in {"opportunistic", "hostname"}:
        # Check if TCP/UDP 853 is explicitly dropped/redirected
        combined = f"{nat_rules}\n{mangle_rules}"
        if "--dport 853" not in combined:
            spec = f" ({private_dns_specifier.strip()})" if private_dns_specifier.strip() else ""
            risks.append(
                f"Android Private DNS is '{mode}'{spec} without a port-853 DoT block/redirect; "
                "queries can bypass KDN local DNS."
            )

    if ipv6_route_out and "default" in ipv6_route_out:
        combined = f"{nat_rules}\n{mangle_rules}"
        if "KDN_IPV6_DNS" not in combined and "ip6tables" not in combined:
            risks.append(
                "Active IPv6 default route detected without an ip6tables port-53/853 leak guard."
            )
    return risks


class SimulatedAndroidRootDevice:
    """
    Stateful in-memory simulator for a Rooted Android device accessed via ADB.

    Supports deterministic verification across realistic blackout scenarios and
    mutates its kernel/netd/iptables/ADB tunnel state when remediation, deploy,
    or tunnel commands are executed.
    """

    def __init__(
        self,
        scenario: str = "netd-drift-private-dns-leak",
        serial: str = "emulator-5554",
        kdn_uid: int = 10250,
        tproxy_port: int = 12345,
        dns_port: int = 5353,
        fwmark: str = "0x2000",
        route_table: int = 200,
        hotspot_iface: str = "wlan1",
    ) -> None:
        if scenario not in ANDROID_ADB_SCENARIOS:
            raise ValueError(
                f"Unknown Android ADB scenario '{scenario}'. Expected one of: {ANDROID_ADB_SCENARIOS}"
            )
        self.scenario = scenario
        self.serial = serial
        self.kdn_uid = kdn_uid
        self.tproxy_port = tproxy_port
        self.dns_port = dns_port
        _, self.fwmark = normalize_fwmark_32bit(fwmark)
        self.route_table = route_table
        self.hotspot_iface = hotspot_iface

        self.executed_commands: List[List[str]] = []
        self.pushed_files: Dict[str, str] = {}
        self.installed_modules: List[str] = []
        self.reverses: List[Tuple[str, str]] = []
        self.forwards: List[Tuple[str, str]] = []

        if scenario == "healthy-magisk-hotspot":
            self.device_state = "device"
            self.model = "Pixel_7"
            self.root_granted = True
            self.root_framework = "magisk"
            self.root_version = "28.1:MAGISK"
            self.api_level = 35
            self.selinux_mode = "Enforcing"
            self.supolicy_available = True
            self.iptables_version = "iptables v1.8.10 (nf_tables)"
            self.targets = ["TPROXY", "MARK", "TTL", "REDIRECT", "MASQUERADE", "RETURN"]
            self.matches = ["owner", "socket", "tcp", "udp", "mark"]
            self.private_dns_mode = "off"
            self.private_dns_specifier = ""
            self.ipv6_default_route = ""
            self.ip_forward = "1"
            self.ip_rules = [
                "0:\tfrom all lookup local",
                f"9000:\tfrom all fwmark {self.fwmark}/{self.fwmark} lookup {self.route_table}",
                "10000:\tfrom all fwmark 0xc0000/0xd0000 lookup legacy_system",
                "13000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0",
                "32000:\tfrom all unreachable",
            ]
            self.table_routes = [f"local default dev lo scope host"]
            self.mangle_rules = [
                "-N KDN_ANDROID",
                f"-A PREROUTING -j KDN_ANDROID",
                f"-A KDN_ANDROID -m owner --uid-owner {self.kdn_uid} -j RETURN",
                "-A KDN_ANDROID -d 127.0.0.0/8 -j RETURN",
                f"-A KDN_ANDROID -p tcp -j TPROXY --on-port {self.tproxy_port} --tproxy-mark {self.fwmark}/{self.fwmark}",
                "-A POSTROUTING -j TTL --ttl-set 64",
            ]
            self.nat_rules = [
                "-N KDN_HOTSPOT",
                f"-A PREROUTING -i {self.hotspot_iface} -j KDN_HOTSPOT",
                f"-A KDN_HOTSPOT -i {self.hotspot_iface} -p udp --dport 53 -j REDIRECT --to-ports {self.dns_port}",
                f"-A KDN_HOTSPOT -i {self.hotspot_iface} -p tcp -j REDIRECT --to-ports {self.tproxy_port}",
            ]
        elif scenario == "netd-drift-private-dns-leak":
            # Simulates a KernelSU phone after a Wi-Fi -> 5G switch:
            # netd flushed pref 9000 ip rule, Private DNS is opportunistic (DoT leak),
            # IPv6 default route is active, and ip_forward / TTL=64 dropped.
            self.device_state = "device"
            self.model = "Pixel_8_Pro"
            self.root_granted = True
            self.root_framework = "kernelsu"
            self.root_version = "ksud 1.0.2"
            self.api_level = 34
            self.selinux_mode = "Enforcing"
            self.supolicy_available = True
            self.iptables_version = "iptables v1.8.9 (nf_tables)"
            self.targets = ["TPROXY", "MARK", "TTL", "REDIRECT", "MASQUERADE", "RETURN"]
            self.matches = ["owner", "socket", "tcp", "udp", "mark"]
            self.private_dns_mode = "opportunistic"
            self.private_dns_specifier = "dns.google"
            self.ipv6_default_route = "default via fe80::1 dev rmnet_data0 proto ra metric 1024"
            self.ip_forward = "0"
            self.ip_rules = [
                "0:\tfrom all lookup local",
                "10000:\tfrom all fwmark 0xc0000/0xd0000 lookup legacy_system",
                "13000:\tfrom all fwmark 0x10064/0x1ffff iif lo lookup rmnet_data0",
                "32000:\tfrom all unreachable",
            ]
            self.table_routes = []
            self.mangle_rules = [
                "-N KDN_ANDROID",
                f"-A KDN_ANDROID -m owner --uid-owner {self.kdn_uid} -j RETURN",
            ]
            self.nat_rules = []
        else:
            # unrooted-or-missing-tproxy: device connected, no root / missing xt_TPROXY
            self.device_state = "device"
            self.model = "Galaxy_A54"
            self.root_granted = False
            self.root_framework = "none"
            self.root_version = ""
            self.api_level = 34
            self.selinux_mode = "Enforcing"
            self.supolicy_available = False
            self.iptables_version = "iptables v1.8.9 (legacy)"
            self.targets = ["MARK", "REDIRECT", "RETURN"]
            self.matches = ["tcp", "udp"]
            self.private_dns_mode = "opportunistic"
            self.private_dns_specifier = ""
            self.ipv6_default_route = "default via fe80::1 dev wlan0"
            self.ip_forward = "0"
            self.ip_rules = [
                "0:\tfrom all lookup local",
                "13000:\tfrom all fwmark 0x10063/0x1ffff iif lo lookup wlan0",
                "32000:\tfrom all unreachable",
            ]
            self.table_routes = []
            self.mangle_rules = []
            self.nat_rules = []

    def _apply_shell_mutation(self, shell_cmd: str) -> CommandResult:
        cmd_str = shell_cmd.strip()
        if "ip rule add" in cmd_str:
            rule_line = f"9000:\tfrom all fwmark {self.fwmark}/{self.fwmark} lookup {self.route_table}"
            if rule_line not in self.ip_rules:
                self.ip_rules.insert(1, rule_line)
            return CommandResult([cmd_str], 0, "")
        if "ip route replace local 0.0.0.0/0" in cmd_str:
            self.table_routes = ["local default dev lo scope host"]
            return CommandResult([cmd_str], 0, "")
        if "sysctl -w net.ipv4.ip_forward=1" in cmd_str:
            self.ip_forward = "1"
            return CommandResult([cmd_str], 0, "net.ipv4.ip_forward = 1\n")
        if "settings put global private_dns_mode off" in cmd_str:
            self.private_dns_mode = "off"
            self.private_dns_specifier = ""
            return CommandResult([cmd_str], 0, "")
        if "iptables -t mangle" in cmd_str:
            if "--uid-owner" in cmd_str:
                rule = f"-A KDN_ANDROID -m owner --uid-owner {self.kdn_uid} -j RETURN"
                if rule not in self.mangle_rules:
                    self.mangle_rules.append(rule)
            if "-j TPROXY" in cmd_str:
                rule = (
                    f"-A KDN_ANDROID -p tcp -j TPROXY --on-port {self.tproxy_port} "
                    f"--tproxy-mark {self.fwmark}/{self.fwmark}"
                )
                if rule not in self.mangle_rules:
                    self.mangle_rules.append(rule)
            if "PREROUTING" in cmd_str and "KDN_ANDROID" in cmd_str:
                rule = "-A PREROUTING -j KDN_ANDROID"
                if rule not in self.mangle_rules:
                    self.mangle_rules.append(rule)
            if "TTL --ttl-set" in cmd_str:
                rule = "-A POSTROUTING -j TTL --ttl-set 64"
                if rule not in self.mangle_rules:
                    self.mangle_rules.append(rule)
            return CommandResult([cmd_str], 0, "")
        if "iptables -t nat" in cmd_str:
            if "--dport 53" in cmd_str:
                rule = (
                    f"-A KDN_HOTSPOT -i {self.hotspot_iface} -p udp --dport 53 "
                    f"-j REDIRECT --to-ports {self.dns_port}"
                )
                if rule not in self.nat_rules:
                    self.nat_rules.append(rule)
            if "-p tcp -j REDIRECT" in cmd_str:
                rule = (
                    f"-A KDN_HOTSPOT -i {self.hotspot_iface} -p tcp "
                    f"-j REDIRECT --to-ports {self.tproxy_port}"
                )
                if rule not in self.nat_rules:
                    self.nat_rules.append(rule)
            if "PREROUTING" in cmd_str and "KDN_HOTSPOT" in cmd_str:
                rule = f"-A PREROUTING -i {self.hotspot_iface} -j KDN_HOTSPOT"
                if rule not in self.nat_rules:
                    self.nat_rules.append(rule)
            return CommandResult([cmd_str], 0, "")
        if "ip6tables" in cmd_str:
            rule = "-A KDN_IPV6_DNS -p udp --dport 53 -j DROP # ip6tables"
            if rule not in self.mangle_rules:
                self.mangle_rules.append(rule)
            return CommandResult([cmd_str], 0, "")
        if "magisk --install-module" in cmd_str or "ksud module install" in cmd_str or "apd module install" in cmd_str:
            self.installed_modules.append(cmd_str)
            return CommandResult([cmd_str], 0, "- Installing KDN module...\n- Done\n")
        return CommandResult([cmd_str], 0, "")

    def run(self, args: List[str], timeout_sec: float = 8.0) -> CommandResult:
        self.executed_commands.append(list(args))
        # Strip optional -s <serial> prefix
        tokens = list(args)
        if len(tokens) >= 2 and tokens[0] == "-s":
            tokens = tokens[2:]

        if not tokens:
            return CommandResult(args, 1, "", "Empty adb command")

        if tokens[:2] == ["devices", "-l"]:
            line = (
                f"{self.serial}\t{self.device_state} "
                f"product:kdn_target model:{self.model} device:kdn transport_id:1\n"
            )
            return CommandResult(args, 0, f"List of devices attached\n{line}\n")

        if tokens[0] == "push" and len(tokens) >= 3:
            self.pushed_files[tokens[2]] = tokens[1]
            return CommandResult(args, 0, f"{tokens[1]}: 1 file pushed.\n")

        if tokens[0] == "reverse":
            if len(tokens) == 2 and tokens[1] == "--list":
                out = "\n".join(f"{self.serial} {loc} {rem}" for loc, rem in self.reverses)
                return CommandResult(args, 0, out + ("\n" if out else ""))
            if len(tokens) >= 3:
                pair = (tokens[1], tokens[2])
                if pair not in self.reverses:
                    self.reverses.append(pair)
                return CommandResult(args, 0, "")

        if tokens[0] == "forward":
            if len(tokens) == 2 and tokens[1] == "--list":
                out = "\n".join(f"{self.serial} {loc} {rem}" for loc, rem in self.forwards)
                return CommandResult(args, 0, out + ("\n" if out else ""))
            if len(tokens) >= 3:
                pair = (tokens[1], tokens[2])
                if pair not in self.forwards:
                    self.forwards.append(pair)
                return CommandResult(args, 0, "")

        if tokens[0] == "shell":
            shell_cmd = " ".join(tokens[1:]).strip()
            if shell_cmd.startswith("getprop ro.build.version.sdk"):
                return CommandResult(args, 0, f"{self.api_level}\n")
            if shell_cmd.startswith("getenforce"):
                return CommandResult(args, 0, f"{self.selinux_mode}\n")
            if shell_cmd.startswith("settings get global private_dns_mode"):
                return CommandResult(args, 0, f"{self.private_dns_mode}\n")
            if shell_cmd.startswith("settings get global private_dns_specifier"):
                return CommandResult(args, 0, f"{self.private_dns_specifier}\n")
            if shell_cmd.startswith("ip -6 route show default"):
                return CommandResult(args, 0, f"{self.ipv6_default_route}\n")
            if shell_cmd.startswith("su -c"):
                if not self.root_granted:
                    return CommandResult(args, 1, "", "su: permission denied")
                inner = shell_cmd[len("su -c") :].strip().strip("'\"")
                if inner == "id":
                    return CommandResult(args, 0, "uid=0(root) gid=0(root) groups=0(root)\n")
                if inner.startswith("magisk -v"):
                    out = self.root_version if self.root_framework == "magisk" else ""
                    return CommandResult(args, 0 if out else 127, f"{out}\n" if out else "", "")
                if inner.startswith("ksud -V"):
                    out = self.root_version if self.root_framework == "kernelsu" else ""
                    return CommandResult(args, 0 if out else 127, f"{out}\n" if out else "", "")
                if inner.startswith("apd -V"):
                    out = self.root_version if self.root_framework == "apatch" else ""
                    return CommandResult(args, 0 if out else 127, f"{out}\n" if out else "", "")
                if inner.startswith("command -v supolicy"):
                    return CommandResult(
                        args,
                        0 if self.supolicy_available else 1,
                        "/system/bin/supolicy\n" if self.supolicy_available else "",
                    )
                if inner.startswith("iptables --version"):
                    return CommandResult(args, 0, f"{self.iptables_version}\n")
                if inner.startswith("cat /proc/net/ip_tables_targets"):
                    return CommandResult(args, 0, "\n".join(self.targets) + "\n")
                if inner.startswith("cat /proc/net/ip_tables_matches"):
                    return CommandResult(args, 0, "\n".join(self.matches) + "\n")
                if inner.startswith("ip rule show"):
                    return CommandResult(args, 0, "\n".join(self.ip_rules) + "\n")
                if inner.startswith(f"ip route show table {self.route_table}"):
                    return CommandResult(args, 0, "\n".join(self.table_routes) + "\n")
                if inner.startswith("iptables -t mangle -S"):
                    return CommandResult(args, 0, "\n".join(self.mangle_rules) + "\n")
                if inner.startswith("iptables -t nat -S"):
                    return CommandResult(args, 0, "\n".join(self.nat_rules) + "\n")
                if inner.startswith("cat /proc/sys/net/ipv4/ip_forward"):
                    return CommandResult(args, 0, f"{self.ip_forward}\n")
                return self._apply_shell_mutation(inner)

        return CommandResult(args, 0, "")


class AndroidAdbBridge:
    """
    Orchestrates live Rooted Android (`su`) capability auditing, `netd`/TPROXY
    runtime verification & auto-healing, Magisk/KernelSU `.zip` deployment, and
    ADB USB reverse/forward tunnel management.
    """

    def __init__(
        self,
        executor: Optional[AdbCommandExecutor] = None,
        serial: Optional[str] = None,
        kdn_uid: int = 10250,
        tproxy_port: int = 12345,
        dns_port: int = 5353,
        fwmark: str = "0x2000",
        route_table: int = 200,
        hotspot_iface: str = "wlan1",
        enable_hotspot_gateway: bool = True,
        event_bus: Optional[Any] = None,
    ) -> None:
        self.executor: AdbCommandExecutor = executor or SubprocessAdbExecutor()
        self.serial = serial
        self.kdn_uid = int(kdn_uid)
        self.tproxy_port = int(tproxy_port)
        self.dns_port = int(dns_port)
        _, self.fwmark = normalize_fwmark_32bit(fwmark)
        self.route_table = int(route_table)
        self.hotspot_iface = hotspot_iface
        self.enable_hotspot_gateway = bool(enable_hotspot_gateway)
        self.event_bus = event_bus

    def _emit(self, event_type: str, payload: Dict[str, Any]) -> None:
        if self.event_bus is not None:
            self.event_bus.publish({"type": event_type, **payload})

    def _adb(self, args: List[str], serial: Optional[str] = None) -> CommandResult:
        target = serial or self.serial
        full_args = ["-s", target, *args] if target else list(args)
        return self.executor.run(full_args)

    def _su(self, inner_cmd: str, serial: Optional[str] = None) -> CommandResult:
        return self._adb(["shell", f"su -c '{inner_cmd}'"], serial=serial)

    def list_devices(self) -> List[AdbDeviceInfo]:
        res = self.executor.run(["devices", "-l"])
        if res.returncode != 0:
            return []
        return parse_adb_devices_output(res.stdout)

    def _resolve_serial(self, serial: Optional[str] = None) -> Optional[str]:
        if serial or self.serial:
            return serial or self.serial
        devices = self.list_devices()
        for dev in devices:
            if dev.state == "device":
                return dev.serial
        return devices[0].serial if devices else None

    def audit_device(self, serial: Optional[str] = None) -> AndroidRootCapabilities:
        devices = self.list_devices()
        target_serial = self._resolve_serial(serial)
        matched = next((d for d in devices if d.serial == target_serial), None)

        if not target_serial or (matched is not None and matched.state != "device"):
            caps = AndroidRootCapabilities(
                serial=target_serial or "none",
                connected=False,
                root_granted=False,
                root_framework="none",
                root_version="",
                api_level=0,
                selinux_mode="unknown",
                supolicy_available=False,
                iptables_backend="unknown",
                supported_targets=[],
                supported_matches=[],
                missing_kernel_features=list(REQUIRED_NETFILTER_TARGETS + REQUIRED_NETFILTER_MATCHES),
                private_dns_mode="unknown",
                private_dns_specifier="",
                ipv6_default_route_present=False,
                dns_leak_risks=[],
                ready_for_tproxy=False,
                recommended_mode=(
                    "adb-authorization-required"
                    if matched and matched.state == "unauthorized"
                    else "no-adb-device-connected"
                ),
            )
            self._emit("android_adb_audit", caps.to_dict())
            return caps

        sdk_res = self._adb(["shell", "getprop ro.build.version.sdk"], serial=target_serial)
        api_level = int(sdk_res.stdout.strip()) if sdk_res.stdout.strip().isdigit() else 0

        selinux_res = self._adb(["shell", "getenforce"], serial=target_serial)
        selinux_mode = selinux_res.stdout.strip() or "unknown"

        pdns_mode_res = self._adb(["shell", "settings get global private_dns_mode"], serial=target_serial)
        private_dns_mode = pdns_mode_res.stdout.strip() or "off"
        pdns_spec_res = self._adb(["shell", "settings get global private_dns_specifier"], serial=target_serial)
        private_dns_specifier = pdns_spec_res.stdout.strip()
        if private_dns_specifier.lower() == "null":
            private_dns_specifier = ""

        ipv6_res = self._adb(["shell", "ip -6 route show default"], serial=target_serial)
        ipv6_route_out = ipv6_res.stdout.strip()

        id_res = self._su("id", serial=target_serial)
        root_granted = id_res.returncode == 0 and "uid=0" in id_res.stdout

        root_framework, root_version = "none", ""
        supolicy_available = False
        iptables_backend = "unknown"
        supported_targets: List[str] = []
        supported_matches: List[str] = []
        nat_rules = ""
        mangle_rules = ""

        if root_granted:
            m_res = self._su("magisk -v", serial=target_serial)
            k_res = self._su("ksud -V", serial=target_serial)
            a_res = self._su("apd -V", serial=target_serial)
            root_framework, root_version = detect_root_framework(
                m_res.stdout if m_res.returncode == 0 else "",
                k_res.stdout if k_res.returncode == 0 else "",
                a_res.stdout if a_res.returncode == 0 else "",
            )
            sup_res = self._su("command -v supolicy", serial=target_serial)
            supolicy_available = sup_res.returncode == 0 and bool(sup_res.stdout.strip())

            ipt_ver = self._su("iptables --version", serial=target_serial).stdout.strip()
            if "nf_tables" in ipt_ver:
                iptables_backend = "nf_tables"
            elif "legacy" in ipt_ver:
                iptables_backend = "legacy"

            tgt_out = self._su("cat /proc/net/ip_tables_targets", serial=target_serial).stdout
            supported_targets = sorted({line.strip() for line in tgt_out.splitlines() if line.strip()})
            mat_out = self._su("cat /proc/net/ip_tables_matches", serial=target_serial).stdout
            supported_matches = sorted({line.strip() for line in mat_out.splitlines() if line.strip()})

            nat_rules = self._su("iptables -t nat -S", serial=target_serial).stdout
            mangle_rules = self._su("iptables -t mangle -S", serial=target_serial).stdout

        missing_targets = [t for t in REQUIRED_NETFILTER_TARGETS if t not in supported_targets]
        missing_matches = [m for m in REQUIRED_NETFILTER_MATCHES if m not in supported_matches]
        missing_features = missing_targets + missing_matches

        dns_leak_risks = assess_dns_leak_risks(
            private_dns_mode=private_dns_mode,
            private_dns_specifier=private_dns_specifier,
            ipv6_route_out=ipv6_route_out,
            nat_rules=nat_rules,
            mangle_rules=mangle_rules,
        )

        ready_for_tproxy = bool(root_granted and not missing_features)
        if ready_for_tproxy:
            recommended_mode = (
                f"{root_framework}-tproxy" if root_framework != "none" else "su-tproxy"
            )
        else:
            recommended_mode = "termux-userspace-adb-reverse"

        caps = AndroidRootCapabilities(
            serial=target_serial,
            connected=True,
            root_granted=root_granted,
            root_framework=root_framework,
            root_version=root_version,
            api_level=api_level,
            selinux_mode=selinux_mode,
            supolicy_available=supolicy_available,
            iptables_backend=iptables_backend,
            supported_targets=supported_targets,
            supported_matches=supported_matches,
            missing_kernel_features=missing_features,
            private_dns_mode=private_dns_mode,
            private_dns_specifier=private_dns_specifier,
            ipv6_default_route_present=bool("default" in ipv6_route_out),
            dns_leak_risks=dns_leak_risks,
            ready_for_tproxy=ready_for_tproxy,
            recommended_mode=recommended_mode,
        )
        self._emit("android_adb_audit", caps.to_dict())
        return caps

    def _run_runtime_checks(self, target_serial: str) -> AndroidRuntimeVerification:
        ip_rule_out = self._su("ip rule show", serial=target_serial).stdout
        table_route_out = self._su(f"ip route show table {self.route_table}", serial=target_serial).stdout
        mangle_out = self._su("iptables -t mangle -S", serial=target_serial).stdout
        nat_out = self._su("iptables -t nat -S", serial=target_serial).stdout
        ip_fwd_out = self._su("cat /proc/sys/net/ipv4/ip_forward", serial=target_serial).stdout.strip()
        pdns_mode = self._adb(["shell", "settings get global private_dns_mode"], serial=target_serial).stdout.strip()
        pdns_spec = self._adb(["shell", "settings get global private_dns_specifier"], serial=target_serial).stdout.strip()
        ipv6_out = self._adb(["shell", "ip -6 route show default"], serial=target_serial).stdout.strip()

        parsed_rules = parse_android_ip_rule_tables(ip_rule_out)
        active_egress_table = detect_active_egress_table(ip_rule_out)

        checks: List[AndroidRuntimeCheck] = []
        all_remediations: List[str] = []

        # 1. netd fwmark preemption rule at pref <= 9000
        fwmark_rule_ok = any(
            r.priority <= 9000
            and r.table_name == str(self.route_table)
            and r.fwmark is not None
            and self.fwmark.lower() in r.fwmark.lower()
            for r in parsed_rules
        )
        rem_rule = [
            f"ip rule add pref 9000 fwmark {self.fwmark}/{self.fwmark} lookup {self.route_table}"
        ]
        checks.append(
            AndroidRuntimeCheck(
                name="netd_fwmark_preemption",
                passed=fwmark_rule_ok,
                detail=(
                    f"pref<=9000 fwmark {self.fwmark} -> table {self.route_table} active"
                    if fwmark_rule_ok
                    else f"Missing pref<=9000 fwmark {self.fwmark} -> table {self.route_table} (netd drift detected)"
                ),
                remediation_commands=[] if fwmark_rule_ok else rem_rule,
            )
        )
        if not fwmark_rule_ok:
            all_remediations.extend(rem_rule)

        # 2. Local loopback route in custom table
        loopback_ok = "local" in table_route_out and "dev lo" in table_route_out
        rem_route = [f"ip route replace local 0.0.0.0/0 dev lo table {self.route_table}"]
        checks.append(
            AndroidRuntimeCheck(
                name="tproxy_loopback_route",
                passed=loopback_ok,
                detail=(
                    f"table {self.route_table} has local loopback delivery route"
                    if loopback_ok
                    else f"table {self.route_table} missing local 0.0.0.0/0 dev lo route"
                ),
                remediation_commands=[] if loopback_ok else rem_route,
            )
        )
        if not loopback_ok:
            all_remediations.extend(rem_route)

        # 3. KDN_ANDROID mangle chain (UID exclusion + TPROXY)
        uid_excluded = f"--uid-owner {self.kdn_uid}" in mangle_out
        tproxy_present = f"-j TPROXY --on-port {self.tproxy_port}" in mangle_out
        prerouting_hooked = "-A PREROUTING -j KDN_ANDROID" in mangle_out
        tproxy_ok = uid_excluded and tproxy_present and prerouting_hooked
        rem_tproxy = [
            f"iptables -t mangle -A KDN_ANDROID -m owner --uid-owner {self.kdn_uid} -j RETURN",
            f"iptables -t mangle -A KDN_ANDROID -p tcp -j TPROXY --on-port {self.tproxy_port} --tproxy-mark {self.fwmark}/{self.fwmark}",
            "iptables -t mangle -I PREROUTING 1 -j KDN_ANDROID",
        ]
        checks.append(
            AndroidRuntimeCheck(
                name="tproxy_mangle_chain",
                passed=tproxy_ok,
                detail=(
                    f"KDN_ANDROID UID {self.kdn_uid} loop-guard & TPROXY:{self.tproxy_port} verified"
                    if tproxy_ok
                    else "KDN_ANDROID mangle chain incomplete (UID guard, TPROXY rule, or PREROUTING hook missing)"
                ),
                remediation_commands=[] if tproxy_ok else rem_tproxy,
            )
        )
        if not tproxy_ok:
            all_remediations.extend(rem_tproxy)

        # 4. TTL=64 tethering/DPI normalization
        ttl_ok = "TTL --ttl-set 64" in mangle_out
        rem_ttl = ["iptables -t mangle -A POSTROUTING -j TTL --ttl-set 64"]
        checks.append(
            AndroidRuntimeCheck(
                name="ttl_normalization",
                passed=ttl_ok,
                detail="Outbound TTL=64 normalization active" if ttl_ok else "Outbound TTL=64 rule missing",
                remediation_commands=[] if ttl_ok else rem_ttl,
            )
        )
        if not ttl_ok:
            all_remediations.extend(rem_ttl)

        # 5. Optional Wi-Fi Hotspot Gateway NAT + ip_forward
        if self.enable_hotspot_gateway:
            hotspot_ok = (
                ip_fwd_out == "1"
                and f"--dport 53 -j REDIRECT --to-ports {self.dns_port}" in nat_out
                and f"-p tcp -j REDIRECT --to-ports {self.tproxy_port}" in nat_out
                and f"-A PREROUTING -i {self.hotspot_iface} -j KDN_HOTSPOT" in nat_out
            )
            rem_hotspot = [
                "sysctl -w net.ipv4.ip_forward=1",
                f"iptables -t nat -A KDN_HOTSPOT -i {self.hotspot_iface} -p udp --dport 53 -j REDIRECT --to-ports {self.dns_port}",
                f"iptables -t nat -A KDN_HOTSPOT -i {self.hotspot_iface} -p tcp -j REDIRECT --to-ports {self.tproxy_port}",
                f"iptables -t nat -I PREROUTING 1 -i {self.hotspot_iface} -j KDN_HOTSPOT",
            ]
            checks.append(
                AndroidRuntimeCheck(
                    name="hotspot_gateway_nat",
                    passed=hotspot_ok,
                    detail=(
                        f"Hotspot gateway ({self.hotspot_iface}) NAT + ip_forward=1 active"
                        if hotspot_ok
                        else f"Hotspot gateway ({self.hotspot_iface}) NAT or ip_forward=1 missing"
                    ),
                    remediation_commands=[] if hotspot_ok else rem_hotspot,
                )
            )
            if not hotspot_ok:
                all_remediations.extend(rem_hotspot)

        # 6. DNS leak guard (Private DNS DoT:853 & IPv6 DNS)
        dns_risks = assess_dns_leak_risks(
            private_dns_mode=pdns_mode,
            private_dns_specifier=pdns_spec,
            ipv6_route_out=ipv6_out,
            nat_rules=nat_out,
            mangle_rules=mangle_out,
        )
        dns_leak_ok = len(dns_risks) == 0
        rem_dns: List[str] = []
        if not dns_leak_ok:
            if pdns_mode.lower() in {"opportunistic", "hostname"}:
                rem_dns.append("settings put global private_dns_mode off")
            if "default" in ipv6_out:
                rem_dns.append("ip6tables -I OUTPUT 1 -p udp --dport 53 -j DROP")
                rem_dns.append("ip6tables -I OUTPUT 1 -p tcp --dport 853 -j DROP")
        checks.append(
            AndroidRuntimeCheck(
                name="dns_leak_guard",
                passed=dns_leak_ok,
                detail="Zero Private DNS / IPv6 DNS leak risks" if dns_leak_ok else "; ".join(dns_risks),
                remediation_commands=rem_dns,
            )
        )
        if not dns_leak_ok:
            all_remediations.extend(rem_dns)

        healthy = all(c.passed for c in checks)
        return AndroidRuntimeVerification(
            serial=target_serial,
            healthy=healthy,
            drift_detected=not healthy,
            active_egress_table=active_egress_table,
            checks=checks,
            remediation_commands=all_remediations,
        )

    def verify_runtime(
        self,
        serial: Optional[str] = None,
        auto_heal: bool = False,
        dry_run: bool = True,
    ) -> AndroidRuntimeVerification:
        target_serial = self._resolve_serial(serial) or "none"
        result = self._run_runtime_checks(target_serial)

        if result.drift_detected:
            self._emit(
                "android_tproxy_drift",
                {
                    "serial": target_serial,
                    "failed_checks": [c.name for c in result.checks if not c.passed],
                    "remediation_count": len(result.remediation_commands),
                },
            )

        if result.drift_detected and auto_heal and not dry_run:
            for cmd in result.remediation_commands:
                self._su(cmd, serial=target_serial)
            result.applied_remediation = True
            post = self._run_runtime_checks(target_serial)
            result.post_heal_healthy = post.healthy
            result.healthy = post.healthy
            result.checks = post.checks
            self._emit(
                "android_tproxy_healed",
                {
                    "serial": target_serial,
                    "post_heal_healthy": post.healthy,
                    "commands_applied": len(result.remediation_commands),
                },
            )

        return result

    def deploy_magisk_module(
        self,
        output_dir: Optional[str] = None,
        serial: Optional[str] = None,
        dry_run: bool = True,
        root_framework: Optional[str] = None,
    ) -> AndroidMagiskDeployResult:
        target_serial = self._resolve_serial(serial) or "none"
        framework = root_framework
        if not framework:
            caps = self.audit_device(serial=target_serial)
            framework = caps.root_framework if caps.root_framework != "none" else "magisk"

        base_dir = Path(output_dir) if output_dir else Path(tempfile.mkdtemp(prefix="kdn_magisk_adb_"))
        zip_path = base_dir / "kdn_blackout_engine_magisk.zip"
        cfg = MagiskModuleConfig(
            version="v2.14.0",
            version_code=2140,
            kdn_uid=self.kdn_uid,
            tproxy_port=self.tproxy_port,
            dns_port=self.dns_port,
            fwmark=self.fwmark,
            route_table=self.route_table,
            enable_hotspot_gateway=self.enable_hotspot_gateway,
            hotspot_iface=self.hotspot_iface,
        )
        pkg_meta = package_magisk_zip(str(zip_path), cfg)
        ver_meta = verify_magisk_zip(str(zip_path))

        remote_zip = "/data/local/tmp/kdn_blackout_engine_magisk.zip"
        if framework == "kernelsu":
            install_cmd = f"ksud module install {remote_zip}"
        elif framework == "apatch":
            install_cmd = f"apd module install {remote_zip}"
        else:
            install_cmd = f"magisk --install-module {remote_zip}"

        executed = False
        status = "dry_run_planned"
        zip_ok = bool(ver_meta.get("valid", ver_meta.get("passed")))
        if not dry_run and zip_ok:
            push_res = self._adb(["push", str(zip_path), remote_zip], serial=target_serial)
            if push_res.returncode == 0:
                inst_res = self._su(install_cmd, serial=target_serial)
                executed = inst_res.returncode == 0
                status = "installed_reboot_recommended" if executed else f"install_failed: {inst_res.stderr.strip()}"
            else:
                status = f"adb_push_failed: {push_res.stderr.strip()}"

        deploy_res = AndroidMagiskDeployResult(
            serial=target_serial,
            root_framework=framework,
            zip_path=str(zip_path),
            remote_zip_path=remote_zip,
            sha256=str(pkg_meta["sha256"]),
            size_bytes=int(pkg_meta["size_bytes"]),
            verified=zip_ok,
            install_command=install_cmd,
            executed=executed,
            dry_run=dry_run,
            status=status,
        )
        self._emit("android_magisk_deployed", deploy_res.to_dict())
        return deploy_res

    def configure_adb_tunnels(
        self,
        serial: Optional[str] = None,
        reverse_ports: Sequence[Tuple[int, int]] = DEFAULT_REVERSE_PORTS,
        forward_ports: Sequence[Tuple[int, int]] = DEFAULT_FORWARD_PORTS,
        dry_run: bool = True,
    ) -> AndroidAdbTunnelStatus:
        target_serial = self._resolve_serial(serial) or "none"
        rev_strs = [f"tcp:{r} -> tcp:{l}" for r, l in reverse_ports]
        fwd_strs = [f"tcp:{l} -> tcp:{r}" for l, r in forward_ports]

        active_reverses: List[Dict[str, str]] = []
        active_forwards: List[Dict[str, str]] = []
        verified = False

        if not dry_run:
            for remote_port, local_port in reverse_ports:
                self._adb(["reverse", f"tcp:{remote_port}", f"tcp:{local_port}"], serial=target_serial)
            for local_port, remote_port in forward_ports:
                self._adb(["forward", f"tcp:{local_port}", f"tcp:{remote_port}"], serial=target_serial)
            active_reverses = parse_adb_port_list(
                self._adb(["reverse", "--list"], serial=target_serial).stdout
            )
            active_forwards = parse_adb_port_list(
                self._adb(["forward", "--list"], serial=target_serial).stdout
            )
            rev_ok = all(
                any(e["local"] == f"tcp:{r}" and e["remote"] == f"tcp:{l}" for e in active_reverses)
                for r, l in reverse_ports
            )
            fwd_ok = all(
                any(e["local"] == f"tcp:{l}" and e["remote"] == f"tcp:{r}" for e in active_forwards)
                for l, r in forward_ports
            )
            verified = rev_ok and fwd_ok

        status = AndroidAdbTunnelStatus(
            serial=target_serial,
            reverse_mappings=rev_strs,
            forward_mappings=fwd_strs,
            active_reverses=active_reverses,
            active_forwards=active_forwards,
            verified=verified,
            dry_run=dry_run,
        )
        self._emit("android_adb_tunnel_bound", status.to_dict())
        return status


def run_android_adb_bridge_verification(
    scenario: str = "netd-drift-private-dns-leak",
    auto_heal: bool = True,
    deploy_module: bool = True,
    bind_tunnels: bool = True,
    kdn_uid: int = 10250,
    tproxy_port: int = 12345,
    dns_port: int = 5353,
    hotspot_iface: str = "wlan1",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    End-to-end deterministic verification of the Rooted Android (`su`) ADB &
    Magisk/KernelSU Runtime Bridge against a stateful simulated device.
    """
    t0 = time.perf_counter()
    if event_bus is None:
        from kdn.router.live_runtime import FailoverEventBus
        bus = FailoverEventBus()
    else:
        bus = event_bus
    sim = SimulatedAndroidRootDevice(
        scenario=scenario,
        kdn_uid=kdn_uid,
        tproxy_port=tproxy_port,
        dns_port=dns_port,
        hotspot_iface=hotspot_iface,
    )
    bridge = AndroidAdbBridge(
        executor=sim,
        serial=sim.serial,
        kdn_uid=kdn_uid,
        tproxy_port=tproxy_port,
        dns_port=dns_port,
        hotspot_iface=hotspot_iface,
        event_bus=bus,
    )

    devices = bridge.list_devices()
    capabilities = bridge.audit_device(serial=sim.serial)

    runtime_verification: Optional[AndroidRuntimeVerification] = None
    deploy_result: Optional[AndroidMagiskDeployResult] = None
    tunnel_status: Optional[AndroidAdbTunnelStatus] = None

    if capabilities.ready_for_tproxy:
        runtime_verification = bridge.verify_runtime(
            serial=sim.serial,
            auto_heal=auto_heal,
            dry_run=False,
        )
        if deploy_module:
            with tempfile.TemporaryDirectory(prefix="kdn_v214_magisk_") as tmpdir:
                deploy_result = bridge.deploy_magisk_module(
                    output_dir=tmpdir,
                    serial=sim.serial,
                    dry_run=False,
                    root_framework=capabilities.root_framework,
                )

    if bind_tunnels:
        tunnel_status = bridge.configure_adb_tunnels(
            serial=sim.serial,
            dry_run=False,
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    if scenario == "unrooted-or-missing-tproxy":
        passed = (
            capabilities.connected
            and not capabilities.ready_for_tproxy
            and capabilities.recommended_mode == "termux-userspace-adb-reverse"
            and (tunnel_status is None or tunnel_status.verified)
        )
    else:
        passed = (
            capabilities.ready_for_tproxy
            and runtime_verification is not None
            and runtime_verification.healthy
            and (deploy_result is None or (deploy_result.verified and deploy_result.executed))
            and (tunnel_status is None or tunnel_status.verified)
        )

    return {
        "passed": passed,
        "scenario": scenario,
        "elapsed_ms": elapsed_ms,
        "devices": [d.to_dict() for d in devices],
        "capabilities": capabilities.to_dict(),
        "runtime_verification": runtime_verification.to_dict() if runtime_verification else None,
        "magisk_deploy": deploy_result.to_dict() if deploy_result else None,
        "adb_tunnels": tunnel_status.to_dict() if tunnel_status else None,
        "events_published": len(bus.recent(limit=50)) if hasattr(bus, "recent") else 0,
        "cli_hint": (
            f"kdn android-adb --scenario {scenario} --auto-heal"
            if scenario != "unrooted-or-missing-tproxy"
            else "kdn android-adb --scenario unrooted-or-missing-tproxy --bind-tunnels"
        ),
    }


def run_live_android_adb_inspect(
    serial: Optional[str] = None,
    auto_heal: bool = False,
    dry_run: bool = True,
    kdn_uid: int = 10250,
    tproxy_port: int = 12345,
    dns_port: int = 5353,
    hotspot_iface: str = "wlan1",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run a live read-only (or auto-heal) ADB audit against a physically connected Android device."""
    t0 = time.perf_counter()
    bridge = AndroidAdbBridge(
        executor=SubprocessAdbExecutor(),
        serial=serial,
        kdn_uid=kdn_uid,
        tproxy_port=tproxy_port,
        dns_port=dns_port,
        hotspot_iface=hotspot_iface,
        event_bus=event_bus,
    )
    devices = bridge.list_devices()
    capabilities = bridge.audit_device(serial=serial)
    runtime_verification = (
        bridge.verify_runtime(serial=capabilities.serial, auto_heal=auto_heal, dry_run=dry_run)
        if capabilities.ready_for_tproxy
        else None
    )
    return {
        "mode": "live_adb",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "devices": [d.to_dict() for d in devices],
        "capabilities": capabilities.to_dict(),
        "runtime_verification": runtime_verification.to_dict() if runtime_verification else None,
    }
