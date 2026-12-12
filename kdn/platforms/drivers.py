"""Cross-Platform Low-Level OS Drivers (`kdn.platforms.drivers`)."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import List


@dataclass
class CommandPlan:
    platform: str
    operation: str
    requires_privilege: str
    commands: List[str]
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "platform": self.platform,
            "operation": self.operation,
            "requires_privilege": self.requires_privilege,
            "commands": self.commands,
            "notes": self.notes,
        }


def detect_host_environment() -> dict:
    sys_name = platform.system().lower()
    is_android = os.path.exists("/system/build.prop") or "ANDROID_ROOT" in os.environ
    su_path = shutil.which("su") or ("/system/xbin/su" if os.path.exists("/system/xbin/su") else None)
    magisk = shutil.which("magisk") is not None or os.path.exists("/data/adb/magisk")
    kernelsu = os.path.exists("/data/adb/ksu")
    return {
        "os": "android" if is_android else sys_name,
        "arch": platform.machine(),
        "is_root": (os.geteuid() == 0) if hasattr(os, "geteuid") else False,
        "is_android": is_android,
        "android_su_path": su_path,
        "magisk_detected": magisk,
        "kernelsu_detected": kernelsu,
        "has_iptables": shutil.which("iptables") is not None,
        "has_nft": shutil.which("nft") is not None,
        "has_ip": shutil.which("ip") is not None,
        "has_netsh": shutil.which("netsh") is not None,
        "has_adb": shutil.which("adb") is not None,
    }


def execute_plan(plan: CommandPlan, dry_run: bool = True, use_android_su: bool = False) -> dict:
    if dry_run:
        return {"executed": False, "dry_run": True, "plan": plan.to_dict()}
    results = []
    for cmd in plan.commands:
        run_cmd = ["su", "-c", cmd] if use_android_su else cmd
        shell_flag = not use_android_su
        try:
            proc = subprocess.run(run_cmd, shell=shell_flag, capture_output=True, text=True, timeout=15)
            results.append({
                "command": cmd,
                "exit_code": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            })
        except Exception as exc:
            results.append({"command": cmd, "exit_code": -1, "stdout": "", "stderr": str(exc)})
    return {"executed": True, "dry_run": False, "plan": plan.to_dict(), "results": results}


class LinuxPlatformDriver:
    @staticmethod
    def build_tproxy_plan(tproxy_port: int = 12345, fwmark: str = "0x1", route_table: int = 100) -> CommandPlan:
        return CommandPlan(
            platform="linux",
            operation="tproxy_transparent_intercept",
            requires_privilege="root (CAP_NET_ADMIN)",
            commands=[
                f"ip rule add fwmark {fwmark} lookup {route_table} pref 100",
                f"ip route add local 0.0.0.0/0 dev lo table {route_table}",
                "nft add table inet kdn_tproxy",
                "nft 'add chain inet kdn_tproxy prerouting { type filter hook prerouting priority mangle; policy accept; }'",
                "nft 'add rule inet kdn_tproxy prerouting ip daddr { 127.0.0.0/8, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } return'",
                f"nft 'add rule inet kdn_tproxy prerouting meta l4proto {{ tcp, udp }} tproxy to :{tproxy_port} meta mark set {fwmark} accept'",
            ],
            notes=["Requires kernel modules nf_tproxy_ipv4 / nft_tproxy."],
        )

    @staticmethod
    def build_chinvat_dns_bridge_plan(stealth_port: int = 2053, datacenter_resolver_ip: str = "2.188.21.20") -> CommandPlan:
        return CommandPlan(
            platform="linux",
            operation="chinvat_domestic_dns_nat_bridge",
            requires_privilege="root",
            commands=[
                "sysctl -w net.ipv4.ip_forward=1",
                "sysctl -w net.netfilter.nf_conntrack_max=262144",
                "sysctl -w net.netfilter.nf_conntrack_udp_timeout=15",
                "iptables -t nat -N KDN_CHINVAT 2>/dev/null || iptables -t nat -F KDN_CHINVAT",
                f"iptables -t nat -A PREROUTING -p udp --dport {stealth_port} -j KDN_CHINVAT",
                f"iptables -t nat -A KDN_CHINVAT -p udp --dport {stealth_port} -j DNAT --to-destination {datacenter_resolver_ip}:53",
                f"iptables -t nat -A POSTROUTING -p udp -d {datacenter_resolver_ip} --dport 53 -j MASQUERADE",
            ],
            notes=["Run on a domestic Iranian datacenter VPS whose internal resolver retains upstream delegation."],
        )

    @staticmethod
    def build_mss_ttl_evasion_plan(iface: str = "eth0", mss: int = 1280, ttl: int = 64) -> CommandPlan:
        return CommandPlan(
            platform="linux",
            operation="mss_clamp_and_ttl_mangle",
            requires_privilege="root",
            commands=[
                f"iptables -t mangle -A POSTROUTING -o {iface} -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss {mss}",
                f"iptables -t mangle -A POSTROUTING -o {iface} -j TTL --ttl-set {ttl}",
            ],
            notes=["Clamps TCP MSS to avoid fragmentation drops and normalizes IP TTL."],
        )


class WindowsPlatformDriver:
    @staticmethod
    def build_system_proxy_plan(socks_host: str = "127.0.0.1", http_port: int = 8118) -> CommandPlan:
        return CommandPlan(
            platform="windows",
            operation="windows_system_proxy_enable",
            requires_privilege="Administrator (for WinHTTP)",
            commands=[
                'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyEnable /t REG_DWORD /d 1 /f',
                f'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyServer /t REG_SZ /d "{socks_host}:{http_port}" /f',
                f"netsh winhttp set proxy {socks_host}:{http_port}",
            ],
            notes=["Routes WinINet, Edge, Chrome, and WinHTTP apps through KDN HTTP CONNECT proxy."],
        )

    @staticmethod
    def build_windivert_dpi_evasion_plan(sni_split_bytes: int = 3, fake_ttl: int = 5) -> CommandPlan:
        filter_expr = "outbound and tcp and tcp.DstPort == 443 and tcp.PayloadLength > 40"
        return CommandPlan(
            platform="windows",
            operation="windows_windivert_dpi_evasion",
            requires_privilege="Administrator (WinDivert64.sys signed driver)",
            commands=[
                "powershell -Command \"Set-NetIPInterface -InterfaceAlias 'Wi-Fi' -NlMtuBytes 1380\"",
                "powershell -Command \"Set-NetTCPSetting -SettingName InternetCustom -AutoTuningLevelLocal normal -Timestamps Disabled\"",
                f'# WinDivert Filter Expression: "{filter_expr}" (split={sni_split_bytes}B, decoy_ttl={fake_ttl})',
            ],
            notes=["Disables TCP timestamps and clamps Wi-Fi MTU to 1380."],
        )

    @staticmethod
    def build_nrpt_dns_pin_plan(dns_server: str = "127.0.0.1", namespace: str = ".") -> CommandPlan:
        return CommandPlan(
            platform="windows",
            operation="windows_nrpt_dns_pin",
            requires_privilege="Administrator",
            commands=[
                f"powershell -Command \"Add-DnsClientNrptRule -Namespace '{namespace}' -NameServers '{dns_server}' -Comment 'KDN-DNS-Pin'\"",
                "ipconfig /flushdns",
            ],
            notes=["Forces all Windows DNS queries through KDN local FakeIP/DNS tunnel without ISP leaks."],
        )


class AndroidRootPlatformDriver:
    @staticmethod
    def build_per_uid_tproxy_plan(
        kdn_uid: int = 10250,
        tproxy_port: int = 12345,
        fwmark: str = "0x2000",
        route_table: int = 200,
    ) -> CommandPlan:
        return CommandPlan(
            platform="android-root",
            operation="android_root_per_uid_tproxy_and_netd_bypass",
            requires_privilege="Android Root (Magisk / KernelSU `su`)",
            commands=[
                'supolicy --live "allow untrusted_app self capability { net_admin net_raw }"',
                f"ip rule del fwmark {fwmark}/{fwmark} lookup {route_table} 2>/dev/null || true",
                f"ip rule add pref 9000 fwmark {fwmark}/{fwmark} lookup {route_table}",
                f"ip route replace local 0.0.0.0/0 dev lo table {route_table}",
                "iptables -t mangle -N KDN_ANDROID 2>/dev/null || iptables -t mangle -F KDN_ANDROID",
                f"iptables -t mangle -A KDN_ANDROID -m owner --uid-owner {kdn_uid} -j RETURN",
                "iptables -t mangle -A KDN_ANDROID -d 127.0.0.0/8 -j RETURN",
                "iptables -t mangle -A KDN_ANDROID -d 10.0.0.0/8 -j RETURN",
                "iptables -t mangle -A KDN_ANDROID -d 192.168.0.0/16 -j RETURN",
                f"iptables -t mangle -A KDN_ANDROID -p tcp -j TPROXY --on-port {tproxy_port} --tproxy-mark {fwmark}/{fwmark}",
                f"iptables -t mangle -A KDN_ANDROID -p udp -j TPROXY --on-port {tproxy_port} --tproxy-mark {fwmark}/{fwmark}",
                "iptables -t mangle -A PREROUTING -j KDN_ANDROID",
                "iptables -t mangle -A POSTROUTING -j TTL --ttl-set 64",
            ],
            notes=[
                "Uses `ip rule pref 9000` to preempt Android netd fwmark rules (0x10063).",
                f"Excludes KDN UID ({kdn_uid}) via `-m owner --uid-owner` to avoid tunnel loops.",
            ],
        )

    @staticmethod
    def build_hotspot_gateway_repeater_plan(
        hotspot_iface: str = "wlan1",
        kdn_redirect_port: int = 12345,
        kdn_dns_port: int = 5353,
    ) -> CommandPlan:
        return CommandPlan(
            platform="android-root",
            operation="android_root_hotspot_gateway_repeater",
            requires_privilege="Android Root (Magisk / KernelSU `su`)",
            commands=[
                "sysctl -w net.ipv4.ip_forward=1",
                "iptables -t nat -N KDN_HOTSPOT 2>/dev/null || iptables -t nat -F KDN_HOTSPOT",
                f"iptables -t nat -A KDN_HOTSPOT -i {hotspot_iface} -p udp --dport 53 -j REDIRECT --to-ports {kdn_dns_port}",
                f"iptables -t nat -A KDN_HOTSPOT -i {hotspot_iface} -p tcp -j REDIRECT --to-ports {kdn_redirect_port}",
                f"iptables -t nat -I PREROUTING 1 -i {hotspot_iface} -j KDN_HOTSPOT",
                "iptables -t mangle -A POSTROUTING -j TTL --ttl-set 64",
                f"iptables -I FORWARD 1 -i {hotspot_iface} -j ACCEPT",
            ],
            notes=["Nearby unrooted phones/laptops join this Android phone's Wi-Fi hotspot with zero client config."],
        )

    @staticmethod
    def build_wifi_p2p_mesh_and_adb_plan(socks_port: int = 1080, mesh_port: int = 49190) -> CommandPlan:
        return CommandPlan(
            platform="android-root",
            operation="android_wifi_direct_mesh_and_adb_usb_bridge",
            requires_privilege="Android Root (`wpa_cli`) / Host ADB",
            commands=[
                "wpa_cli -i p2p0 p2p_group_add",
                "wpa_cli -i p2p0 p2p_find",
                f"adb reverse tcp:{socks_port} tcp:{socks_port}",
                f"adb forward tcp:{mesh_port} tcp:{mesh_port}",
            ],
            notes=["Enables direct phone-to-phone Wi-Fi Direct KDN-Mesh and USB cable ADB reverse SOCKS5."],
        )
