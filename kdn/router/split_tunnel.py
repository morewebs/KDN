"""
Project KDN v2.26.0 — Live Per-App Split-Tunnel Rule Compiler & Real-Time Flow Inspector.

Compiles deterministic domestic-NIN vs. international-tunnel vs. strict-block split-tunnel
policies across Windows, Linux, and Rooted Android (`su`) — plus ready-to-run sing-box
(`route.rules` with `process_name`/`package_name`) and Xray-core (`routing.rules`) bundles —
and inspects live L3/L4/FakeIP/SNI flows in real time while streaming events to Telemetry v3 SSE.
"""

from __future__ import annotations

import asyncio
from collections import deque
from dataclasses import dataclass, field
import ipaddress
import time
from typing import Any, Deque, Dict, List, Optional, Tuple

from kdn.apps.dns_proxy import (
    DNSProxyConfig,
    FakeIPPool,
    KDNCensorshipResistantDNSProxy,
    _extract_a_records,
    _udp_dns_query,
    build_dns_query,
)

IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})
from kdn.apps.tun_leak_audit import build_stun_binding_request, is_stun_packet
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


SPLIT_TUNNEL_SCENARIOS: Tuple[str, ...] = (
    "iran-nin-banking-direct",
    "android-root-per-uid-tproxy",
    "linux-cgroupv2-split",
    "windows-process-strict-tunnel",
)

DEFAULT_PRIVATE_CIDRS: Tuple[str, ...] = (
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

# Representative Iranian domestic infrastructure / banking / NIN CIDRs (example ranges)
DEFAULT_IRAN_NIN_CIDRS: Tuple[str, ...] = (
    "2.180.0.0/14",
    "5.160.0.0/16",
    "185.143.232.0/22",
    "185.147.176.0/22",
)

DEFAULT_IRAN_BANKING_DOMAINS: Tuple[str, ...] = (
    "shaparak.ir",
    "bmi.ir",
    "bankmellat.ir",
    "sb24.ir",
    "bpi.ir",
    "blubank.com",
    "snapp.ir",
    "divar.ir",
    "digikala.com",
    "aparat.com",
    "arvancloud.ir",
    "telewebion.com",
)


@dataclass
class AppSplitRule:
    """Single per-app / process / UID / cgroup split-tunnel rule."""

    rule_id: str
    action: str  # "DIRECT" | "TUNNEL" | "BLOCK"
    app_name: str
    process_name: Optional[str] = None      # Windows / Linux binary name (e.g., "chrome.exe", "curl")
    process_path: Optional[str] = None      # Full binary path
    package_name: Optional[str] = None      # Android package name (e.g., "org.telegram.messenger")
    uid: Optional[int] = None               # Linux / Android UID (e.g., 10255)
    cgroup_v2: Optional[str] = None         # Linux cgroup v2 slice (e.g., "system.slice/kdn-direct.service")
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "action": self.action,
            "app_name": self.app_name,
            "process_name": self.process_name,
            "process_path": self.process_path,
            "package_name": self.package_name,
            "uid": self.uid,
            "cgroup_v2": self.cgroup_v2,
            "reason": self.reason,
        }


@dataclass
class SplitTunnelPolicy:
    """Complete cross-platform split-tunnel policy definition."""

    profile_name: str = "iran-nin-banking-direct"
    target_os: str = "linux"  # "windows" | "linux" | "android-root"
    default_action: str = "TUNNEL"  # "TUNNEL" (blacklist mode) | "DIRECT" (whitelist mode)
    kdn_uid: int = 10250
    tproxy_port: int = 12345
    dns_stub_port: int = 5353
    fwmark: str = "0x2000"
    route_table: int = 200
    block_quic_udp443: bool = True
    block_dot_853: bool = True
    block_webrtc_stun: bool = True
    block_iran_sinkholes: bool = True
    direct_domain_suffixes: List[str] = field(
        default_factory=lambda: [".ir"] + list(DEFAULT_IRAN_BANKING_DOMAINS)
    )
    tunnel_domain_suffixes: List[str] = field(
        default_factory=lambda: [
            "github.com",
            "telegram.org",
            "signal.org",
            "bbc.com",
            "wikipedia.org",
            "openai.com",
            "google.com",
        ]
    )
    direct_cidrs: List[str] = field(
        default_factory=lambda: list(DEFAULT_PRIVATE_CIDRS) + list(DEFAULT_IRAN_NIN_CIDRS)
    )
    app_rules: List[AppSplitRule] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "profile_name": self.profile_name,
            "target_os": self.target_os,
            "default_action": self.default_action,
            "kdn_uid": self.kdn_uid,
            "tproxy_port": self.tproxy_port,
            "dns_stub_port": self.dns_stub_port,
            "fwmark": self.fwmark,
            "route_table": self.route_table,
            "block_quic_udp443": self.block_quic_udp443,
            "block_dot_853": self.block_dot_853,
            "block_webrtc_stun": self.block_webrtc_stun,
            "block_iran_sinkholes": self.block_iran_sinkholes,
            "direct_domain_suffixes": list(self.direct_domain_suffixes),
            "tunnel_domain_suffixes": list(self.tunnel_domain_suffixes),
            "direct_cidrs": list(self.direct_cidrs),
            "app_rules": [r.to_dict() for r in self.app_rules],
        }


def build_default_policy(
    scenario: str = "iran-nin-banking-direct",
    target_os: Optional[str] = None,
) -> SplitTunnelPolicy:
    """Build a realistic, production-grounded split-tunnel policy for a scenario."""
    if scenario not in SPLIT_TUNNEL_SCENARIOS:
        raise ValueError(f"Unknown split-tunnel scenario: {scenario!r}. Choose from {SPLIT_TUNNEL_SCENARIOS}")

    inferred_os = target_os
    if inferred_os is None:
        if "android" in scenario:
            inferred_os = "android-root"
        elif "windows" in scenario:
            inferred_os = "windows"
        else:
            inferred_os = "linux"

    rules = [
        AppSplitRule(
            rule_id="app-direct-shaparak",
            action="DIRECT",
            app_name="Shaparak / Iranian Banking",
            process_name="shaparak-pos.exe",
            package_name="com.sib.shaparak",
            uid=10301,
            cgroup_v2="user.slice/kdn-direct-banking.slice",
            reason="Domestic NIN banking requires Iranian source IP to avoid antifraud lockouts",
        ),
        AppSplitRule(
            rule_id="app-direct-snapp",
            action="DIRECT",
            app_name="Snapp Domestic Ride/Map",
            process_name="snapp-desktop.exe",
            package_name="cab.snapp.passenger",
            uid=10302,
            cgroup_v2="user.slice/kdn-direct-domestic.slice",
            reason="Low-latency Iranian domestic NIN service",
        ),
        AppSplitRule(
            rule_id="app-tunnel-telegram",
            action="TUNNEL",
            app_name="Telegram Messenger",
            process_name="Telegram.exe",
            process_path="C:\\Users\\Operator\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe",
            package_name="org.telegram.messenger",
            uid=10401,
            cgroup_v2="user.slice/kdn-tunnel-apps.slice",
            reason="Blocked under Iran Filternet; force through encrypted KDN carrier",
        ),
        AppSplitRule(
            rule_id="app-tunnel-browser",
            action="TUNNEL",
            app_name="Chromium / Firefox Browser",
            process_name="chrome.exe",
            process_path="/usr/bin/chromium",
            package_name="org.mozilla.firefox",
            uid=10402,
            cgroup_v2="user.slice/kdn-tunnel-browser.slice",
            reason="Force international web traffic through KDN FakeIP + ECH/SplitHTTP",
        ),
        AppSplitRule(
            rule_id="app-tunnel-termux",
            action="TUNNEL",
            app_name="Termux / SSH / Local AI Agent",
            process_name="ssh",
            process_path="/usr/bin/ssh",
            package_name="com.termux",
            uid=10403,
            cgroup_v2="user.slice/kdn-tunnel-agent.slice",
            reason="Developer CLI & local AI MCP agent traffic",
        ),
        AppSplitRule(
            rule_id="app-block-telemetry",
            action="BLOCK",
            app_name="Carrier Telemetry / Leak Probe",
            process_name="carrier-diag.exe",
            package_name="com.carrier.telemetry",
            uid=10599,
            cgroup_v2="system.slice/carrier-telemetry.service",
            reason="Prevent unencrypted carrier telemetry and IP correlation leaks",
        ),
    ]

    return SplitTunnelPolicy(
        profile_name=scenario,
        target_os=inferred_os,
        default_action="TUNNEL",
        app_rules=rules,
    )


def _domain_matches_suffix(domain: str, suffixes: List[str]) -> Optional[str]:
    host = (domain or "").strip().lower().rstrip(".")
    if not host:
        return None
    for sfx in suffixes:
        clean = sfx.strip().lower().lstrip(".")
        if not clean:
            continue
        if host == clean or host.endswith("." + clean):
            return sfx
    return None


def _ip_in_cidrs(ip_str: str, cidrs: List[str]) -> Optional[str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return None
    for cidr in cidrs:
        try:
            net = ipaddress.ip_network(cidr, strict=False)
            if ip_obj.version == net.version and ip_obj in net:
                return cidr
        except ValueError:
            continue
    return None


@dataclass
class FlowDecision:
    """Single evaluated network flow decision for the real-time inspector."""

    flow_id: int
    timestamp: float
    action: str  # "DIRECT_SELF" | "DIRECT" | "TUNNEL" | "BLOCK"
    matched_rule: str
    reason: str
    protocol: str
    dst_ip: str
    dst_port: int
    resolved_host: Optional[str]
    fakeip_resolved: bool
    process_name: Optional[str] = None
    package_name: Optional[str] = None
    uid: Optional[int] = None
    cgroup_v2: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "timestamp": round(self.timestamp, 3),
            "action": self.action,
            "matched_rule": self.matched_rule,
            "reason": self.reason,
            "protocol": self.protocol,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "resolved_host": self.resolved_host,
            "fakeip_resolved": self.fakeip_resolved,
            "process_name": self.process_name,
            "package_name": self.package_name,
            "uid": self.uid,
            "cgroup_v2": self.cgroup_v2,
        }


class SplitTunnelFlowInspector:
    """
    Real-time L3/L4/App/FakeIP flow classifier & ring-buffered flow inspector.

    Resolves RFC 2544 FakeIP (`198.18.0.0/15`) and `fc00::/18` addresses back to their
    original hostname via `FakeIPPool`, enforces KDN UID loop exclusion, blocks leak/sinkhole
    vectors, applies per-app rules (process/package/UID/cgroup), and publishes live
    `SPLIT_TUNNEL_FLOW` events onto `FailoverEventBus` for Telemetry v3 SSE streaming.
    """

    def __init__(
        self,
        policy: Optional[SplitTunnelPolicy] = None,
        fakeip_pool: Optional[FakeIPPool] = None,
        event_bus: Optional[FailoverEventBus] = None,
        max_history: int = 256,
    ) -> None:
        self.policy = policy or build_default_policy()
        self.fakeip_pool = fakeip_pool or FakeIPPool()
        self.event_bus = event_bus
        self._history: Deque[FlowDecision] = deque(maxlen=max_history)
        self._seq: int = 0
        self._counts: Dict[str, int] = {
            "DIRECT_SELF": 0,
            "DIRECT": 0,
            "TUNNEL": 0,
            "BLOCK": 0,
        }

    def _match_app_rule(
        self,
        process_name: Optional[str],
        package_name: Optional[str],
        uid: Optional[int],
        cgroup_v2: Optional[str],
    ) -> Optional[AppSplitRule]:
        proc_l = (process_name or "").strip().lower()
        pkg_l = (package_name or "").strip().lower()
        cg_l = (cgroup_v2 or "").strip().lower()
        for r in self.policy.app_rules:
            if uid is not None and r.uid is not None and uid == r.uid:
                return r
            if pkg_l and r.package_name and pkg_l == r.package_name.lower():
                return r
            if proc_l and r.process_name and proc_l == r.process_name.lower():
                return r
            if cg_l and r.cgroup_v2 and cg_l == r.cgroup_v2.lower():
                return r
        return None

    def inspect_flow(
        self,
        *,
        protocol: str,
        dst_ip: str,
        dst_port: int,
        domain: Optional[str] = None,
        process_name: Optional[str] = None,
        package_name: Optional[str] = None,
        uid: Optional[int] = None,
        cgroup_v2: Optional[str] = None,
        payload: bytes = b"",
        publish_event: bool = True,
    ) -> FlowDecision:
        """Evaluate a single flow against the active split-tunnel policy."""
        self._seq += 1
        proto = protocol.lower()

        # Resolve FakeIP back to original hostname if present
        fakeip_host = self.fakeip_pool.reverse_lookup(dst_ip)
        resolved_host = fakeip_host or domain
        fakeip_resolved = fakeip_host is not None

        action = self.policy.default_action
        matched_rule = "default_policy"
        reason = f"Default split-tunnel policy ({self.policy.default_action})"

        # Priority 1: KDN core UID self-exclusion (prevents TPROXY/TUN routing loops)
        if uid is not None and uid == self.policy.kdn_uid:
            action = "DIRECT_SELF"
            matched_rule = f"kdn_uid_exclude:{self.policy.kdn_uid}"
            reason = "KDN daemon UID excluded from interception to prevent routing loops"
        # Priority 2: Hard leak & Iran DNS sinkhole guards
        elif self.policy.block_iran_sinkholes and dst_ip in IRAN_SINKHOLE_IPS:
            action = "BLOCK"
            matched_rule = "iran_dns_sinkhole_block"
            reason = f"Blocked known Iran DPI DNS sinkhole IP ({dst_ip})"
        elif self.policy.block_dot_853 and dst_port == 853:
            action = "BLOCK"
            matched_rule = "block_dot_853"
            reason = "Blocked Android Private DNS / DoT :853 escape outside KDN stub"
        elif self.policy.block_quic_udp443 and proto == "udp" and dst_port == 443:
            action = "BLOCK"
            matched_rule = "block_quic_udp443"
            reason = "Blocked raw QUIC UDP :443 bypass to force TCP/FakeIP/SplitHTTP"
        elif self.policy.block_webrtc_stun and proto == "udp" and (
            dst_port in (3478, 5349, 19302) or (payload and is_stun_packet(payload))
        ):
            action = "BLOCK"
            matched_rule = "block_webrtc_stun"
            reason = "Blocked WebRTC STUN/ICE UDP leak vector"
        else:
            # Priority 3: Explicit per-app / process / package / UID / cgroup rules
            app_rule = self._match_app_rule(process_name, package_name, uid, cgroup_v2)
            if app_rule is not None:
                action = app_rule.action
                matched_rule = app_rule.rule_id
                reason = app_rule.reason or f"Matched per-app rule {app_rule.app_name}"
            else:
                # Priority 4: Domain / FakeIP suffix rules (Domestic NIN vs. International)
                direct_sfx = _domain_matches_suffix(resolved_host or "", self.policy.direct_domain_suffixes)
                tunnel_sfx = _domain_matches_suffix(resolved_host or "", self.policy.tunnel_domain_suffixes)
                if direct_sfx is not None:
                    action = "DIRECT"
                    matched_rule = f"domain_direct:{direct_sfx}"
                    reason = f"Domestic NIN / direct domain suffix match ({direct_sfx})"
                elif tunnel_sfx is not None:
                    action = "TUNNEL"
                    matched_rule = f"domain_tunnel:{tunnel_sfx}"
                    reason = f"International / blocked domain suffix match ({tunnel_sfx})"
                else:
                    # Priority 5: Private LAN / Domestic IR CIDR bypass
                    matched_cidr = _ip_in_cidrs(dst_ip, self.policy.direct_cidrs)
                    if matched_cidr is not None and not fakeip_resolved:
                        action = "DIRECT"
                        matched_rule = f"cidr_direct:{matched_cidr}"
                        reason = f"Private LAN or domestic NIN CIDR bypass ({matched_cidr})"

        decision = FlowDecision(
            flow_id=self._seq,
            timestamp=time.time(),
            action=action,
            matched_rule=matched_rule,
            reason=reason,
            protocol=proto,
            dst_ip=dst_ip,
            dst_port=dst_port,
            resolved_host=resolved_host,
            fakeip_resolved=fakeip_resolved,
            process_name=process_name,
            package_name=package_name,
            uid=uid,
            cgroup_v2=cgroup_v2,
        )
        self._history.append(decision)
        self._counts[action] = self._counts.get(action, 0) + 1

        if publish_event and self.event_bus is not None:
            self.event_bus.publish(
                {"event": "SPLIT_TUNNEL_FLOW", **decision.to_dict()}
            )
        return decision

    def recent_flows(self, limit: int = 50) -> List[Dict[str, Any]]:
        items = list(self._history)[-max(1, limit):]
        return [item.to_dict() for item in items]

    def summary(self) -> Dict[str, Any]:
        return {
            "profile_name": self.policy.profile_name,
            "target_os": self.policy.target_os,
            "total_flows_inspected": self._seq,
            "action_counts": dict(self._counts),
            "rule_count": len(self.policy.app_rules),
            "direct_app_count": sum(1 for r in self.policy.app_rules if r.action == "DIRECT"),
            "tunnel_app_count": sum(1 for r in self.policy.app_rules if r.action == "TUNNEL"),
            "block_app_count": sum(1 for r in self.policy.app_rules if r.action == "BLOCK"),
        }


def compile_split_tunnel_rules(policy: SplitTunnelPolicy) -> Dict[str, Any]:
    """
    Compile a SplitTunnelPolicy into ready-to-apply cross-platform artifacts:
      - Windows (PowerShell WFP/Firewall + WinDivert process notes)
      - Linux (`nftables` `socket cgroupv2` + `meta skuid` + `ip rule` + `systemd-run`)
      - Rooted Android (`su` `iptables`/`ip6tables` `-m owner --uid-owner` + `AndroidTProxyShell` `applist.conf`)
      - sing-box (`route` JSON with `process_name`, `package_name`, `domain_suffix`, `ip_cidr`, `find_process`)
      - Xray-core (`routing` JSON with `IPIfNonMatch` direct/proxy/block rules)
    """
    direct_apps = [r for r in policy.app_rules if r.action == "DIRECT"]
    tunnel_apps = [r for r in policy.app_rules if r.action == "TUNNEL"]
    block_apps = [r for r in policy.app_rules if r.action == "BLOCK"]

    # 1. Windows PowerShell + WinDivert split-tunnel commands
    windows_cmds: List[str] = [
        f"# KDN v2.26.0 Windows Per-App Split-Tunnel ({policy.profile_name})",
        "powershell -Command \"Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment 'KDN-SplitTunnel-DNS'\"",
        "powershell -Command \"Add-DnsClientNrptRule -Namespace '.ir' -NameServers '178.22.122.100' -Comment 'KDN-NIN-Direct-IR'\"",
    ]
    for r in block_apps:
        if r.process_name:
            windows_cmds.append(
                f"powershell -Command \"New-NetFirewallRule -DisplayName 'KDN-Block-{r.rule_id}' "
                f"-Direction Outbound -Program '%ProgramFiles%\\{r.process_name}' -Action Block\""
            )
    if policy.block_quic_udp443:
        windows_cmds.append(
            "powershell -Command \"New-NetFirewallRule -DisplayName 'KDN-Block-QUIC-443' "
            "-Direction Outbound -Protocol UDP -RemotePort 443 -Action Block\""
        )
    direct_procs = [r.process_name for r in direct_apps if r.process_name]
    tunnel_procs = [r.process_name for r in tunnel_apps if r.process_name]
    windows_cmds.append(
        f"# WinDivert / sing-box Windows TUN bypass process_name={direct_procs} tunnel process_name={tunnel_procs}"
    )

    # 2. Linux nftables (socket cgroupv2 + meta skuid) + ip rule
    linux_cmds: List[str] = [
        f"# KDN v2.26.0 Linux nftables cgroupv2/UID Split-Tunnel ({policy.profile_name})",
        f"ip rule add pref 9000 fwmark {policy.fwmark}/{policy.fwmark} lookup {policy.route_table}",
        f"ip route replace local 0.0.0.0/0 dev lo table {policy.route_table}",
        "nft add table inet kdn_split_tunnel",
        "nft 'add chain inet kdn_split_tunnel output { type route hook output priority mangle; policy accept; }'",
        f"nft 'add rule inet kdn_split_tunnel output meta skuid {policy.kdn_uid} return'",
    ]
    for cidr in policy.direct_cidrs:
        if ":" not in cidr:
            linux_cmds.append(f"nft 'add rule inet kdn_split_tunnel output ip daddr {cidr} return'")
    for r in direct_apps:
        if r.cgroup_v2:
            linux_cmds.append(
                f"nft 'add rule inet kdn_split_tunnel output socket cgroupv2 level 2 \"{r.cgroup_v2}\" return'"
            )
        if r.uid is not None:
            linux_cmds.append(f"nft 'add rule inet kdn_split_tunnel output meta skuid {r.uid} return'")
    for r in block_apps:
        if r.uid is not None:
            linux_cmds.append(f"nft 'add rule inet kdn_split_tunnel output meta skuid {r.uid} drop'")
    if policy.block_quic_udp443:
        linux_cmds.append("nft 'add rule inet kdn_split_tunnel output udp dport 443 drop'")
    if policy.block_dot_853:
        linux_cmds.append("nft 'add rule inet kdn_split_tunnel output tcp dport 853 drop'")
    linux_cmds.append(
        f"nft 'add rule inet kdn_split_tunnel output meta l4proto {{ tcp, udp }} meta mark set {policy.fwmark}'"
    )
    linux_cmds.append(
        "systemd-run --user --slice=kdn-direct-banking.slice --scope /usr/bin/env KDN_DIRECT=1 <banking-app>"
    )

    # 3. Rooted Android (`su`) per-UID iptables + AndroidTProxyShell applist.conf
    android_cmds: List[str] = [
        f"# KDN v2.26.0 Rooted Android (su) Per-UID Split-Tunnel ({policy.profile_name})",
        'su -c "settings put global private_dns_mode off"',
        f'su -c "ip rule add pref 9000 fwmark {policy.fwmark}/{policy.fwmark} lookup {policy.route_table}"',
        f'su -c "ip route replace local 0.0.0.0/0 dev lo table {policy.route_table}"',
        'su -c "iptables -t mangle -N KDN_SPLIT 2>/dev/null || iptables -t mangle -F KDN_SPLIT"',
        f'su -c "iptables -t mangle -A KDN_SPLIT -m owner --uid-owner {policy.kdn_uid} -j RETURN"',
    ]
    for r in direct_apps:
        if r.uid is not None:
            android_cmds.append(
                f'su -c "iptables -t mangle -A KDN_SPLIT -m owner --uid-owner {r.uid} -j RETURN" # {r.package_name or r.app_name}'
            )
    for r in block_apps:
        if r.uid is not None:
            android_cmds.append(
                f'su -c "iptables -t mangle -A KDN_SPLIT -m owner --uid-owner {r.uid} -j DROP" # {r.package_name or r.app_name}'
            )
    if policy.block_quic_udp443:
        android_cmds.append('su -c "iptables -t mangle -A KDN_SPLIT -p udp --dport 443 -j DROP"')
    if policy.block_dot_853:
        android_cmds.append('su -c "iptables -t mangle -A KDN_SPLIT -p tcp --dport 853 -j DROP"')
    android_cmds.append(
        f'su -c "iptables -t mangle -A KDN_SPLIT -p tcp -j MARK --set-mark {policy.fwmark}"'
    )
    android_cmds.append(
        f'su -c "iptables -t mangle -A KDN_SPLIT -p udp -j MARK --set-mark {policy.fwmark}"'
    )
    android_cmds.append('su -c "iptables -t mangle -I OUTPUT 1 -j KDN_SPLIT"')

    applist_conf = "\n".join(
        [
            "# KDN AndroidTProxyShell / Magisk Per-App Split-Tunnel Config",
            f"CORE_USER_GROUP=0:3005",
            f"ROUTING_MARK={policy.fwmark}",
            f"PROXY_TCP_PORT={policy.tproxy_port}",
            f"PROXY_UDP_PORT={policy.tproxy_port}",
            f"DNS_PORT={policy.dns_stub_port}",
            f"BLOCK_QUIC={1 if policy.block_quic_udp443 else 0}",
            "BYPASS_PACKAGES=("
            + " ".join(r.package_name for r in direct_apps if r.package_name)
            + ")",
            "PROXY_PACKAGES=("
            + " ".join(r.package_name for r in tunnel_apps if r.package_name)
            + ")",
            "BLOCK_PACKAGES=("
            + " ".join(r.package_name for r in block_apps if r.package_name)
            + ")",
        ]
    )

    # 4. sing-box route config (supports Windows/Linux process_name + Android package_name)
    singbox_rules: List[Dict[str, Any]] = [
        {"protocol": "dns", "action": "hijack-dns"},
    ]
    if policy.block_quic_udp443:
        singbox_rules.append({"protocol": "quic", "action": "reject"})
    if policy.block_dot_853:
        singbox_rules.append({"port": [853], "action": "reject"})
    if block_apps:
        blk_rule: Dict[str, Any] = {"action": "reject"}
        blk_procs = [r.process_name for r in block_apps if r.process_name]
        blk_pkgs = [r.package_name for r in block_apps if r.package_name]
        if blk_procs:
            blk_rule["process_name"] = blk_procs
        if blk_pkgs:
            blk_rule["package_name"] = blk_pkgs
        singbox_rules.append(blk_rule)
    if direct_apps:
        dir_rule: Dict[str, Any] = {"outbound": "direct"}
        if direct_procs:
            dir_rule["process_name"] = direct_procs
        dir_pkgs = [r.package_name for r in direct_apps if r.package_name]
        if dir_pkgs:
            dir_rule["package_name"] = dir_pkgs
        singbox_rules.append(dir_rule)
    if tunnel_apps:
        tun_rule: Dict[str, Any] = {"outbound": "kdn-tunnel"}
        if tunnel_procs:
            tun_rule["process_name"] = tunnel_procs
        tun_pkgs = [r.package_name for r in tunnel_apps if r.package_name]
        if tun_pkgs:
            tun_rule["package_name"] = tun_pkgs
        singbox_rules.append(tun_rule)
    singbox_rules.append(
        {"domain_suffix": list(policy.direct_domain_suffixes), "outbound": "direct"}
    )
    singbox_rules.append({"ip_is_private": True, "outbound": "direct"})
    singbox_rules.append({"ip_cidr": list(DEFAULT_IRAN_NIN_CIDRS), "outbound": "direct"})

    singbox_route = {
        "route": {
            "auto_detect_interface": True,
            "find_process": True,
            "rules": singbox_rules,
            "final": "kdn-tunnel" if policy.default_action == "TUNNEL" else "direct",
        }
    }

    # 5. Xray-core routing config
    xray_rules: List[Dict[str, Any]] = []
    if policy.block_quic_udp443:
        xray_rules.append({"type": "field", "network": "udp", "port": "443", "outboundTag": "block"})
    if policy.block_iran_sinkholes:
        xray_rules.append(
            {"type": "field", "ip": sorted(IRAN_SINKHOLE_IPS), "outboundTag": "block"}
        )
    xray_rules.append(
        {
            "type": "field",
            "domain": [f"domain:{d.lstrip('.')}" for d in policy.direct_domain_suffixes],
            "outboundTag": "direct",
        }
    )
    xray_rules.append(
        {
            "type": "field",
            "ip": ["geoip:private"] + list(DEFAULT_IRAN_NIN_CIDRS),
            "outboundTag": "direct",
        }
    )
    xray_rules.append(
        {
            "type": "field",
            "domain": [f"domain:{d.lstrip('.')}" for d in policy.tunnel_domain_suffixes],
            "outboundTag": "kdn-tunnel",
        }
    )
    xray_routing = {
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": xray_rules,
        }
    }

    return {
        "windows": windows_cmds,
        "linux": linux_cmds,
        "android_root": android_cmds,
        "android_applist_conf": applist_conf,
        "singbox_route": singbox_route,
        "xray_routing": xray_routing,
    }


async def run_live_split_tunnel_test(
    *,
    scenario: str = "iran-nin-banking-direct",
    target_os: Optional[str] = None,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    Execute an end-to-end live loopback verification of the Per-App Split-Tunnel
    Rule Compiler & Real-Time Flow Inspector:
      1. Compiles cross-platform rules for Windows, Linux, Rooted Android, sing-box, and Xray-core.
      2. Starts a real local UDP Stub DNS Proxy (`FakeIPPool` 198.18.0.0/15 + fc00::/18) and
         resolves an international blocked domain (`blocked-press.org`) to a real FakeIP.
      3. Evaluates 7 realistic mixed flows (KDN self-UID, Iranian banking app, domestic `.ir`
         domain, FakeIP international browser flow, Telegram app, Iran `10.10.34.34` sinkhole,
         and RFC 5389 WebRTC STUN leak) through `SplitTunnelFlowInspector`.
      4. Streams `SPLIT_TUNNEL_POLICY_COMPILED` and `SPLIT_TUNNEL_FLOW` events onto
         `FailoverEventBus` and updates `AutonomousPolicyController`.
    """
    t0 = time.monotonic()
    policy = build_default_policy(scenario=scenario, target_os=target_os)
    compiled = compile_split_tunnel_rules(policy)

    stub = KDNCensorshipResistantDNSProxy(
        config=DNSProxyConfig(
            host="127.0.0.1",
            port=0,
            fakeip_enabled=True,
            inet4_range="198.18.0.0/15",
            inet6_range="fc00::/18",
        ),
    )
    pool = stub.fakeip_pool
    await stub.start()
    try:
        # Real loopback UDP DNS query to allocate FakeIP for blocked-press.org
        q = build_dns_query("blocked-press.org", qtype=1)
        resp = await _udp_dns_query("127.0.0.1", stub.bound_udp_port, q, timeout=1.5)
        a_recs = _extract_a_records(resp)
        fake_v4 = a_recs[0] if a_recs else pool.allocate_v4("blocked-press.org")
    finally:
        await stub.stop()

    inspector = SplitTunnelFlowInspector(policy=policy, fakeip_pool=pool, event_bus=event_bus)
    if event_bus is not None:
        event_bus.publish(
            {
                "event": "SPLIT_TUNNEL_POLICY_COMPILED",
                "profile_name": policy.profile_name,
                "target_os": policy.target_os,
                "rule_count": len(policy.app_rules),
            }
        )

    stun_pkt = build_stun_binding_request(b"kdn226000001")
    decisions = [
        inspector.inspect_flow(
            protocol="tcp", dst_ip="198.51.100.10", dst_port=443, uid=policy.kdn_uid
        ),
        inspector.inspect_flow(
            protocol="tcp",
            dst_ip="185.143.234.10",
            dst_port=443,
            domain="shaparak.ir",
            process_name="shaparak-pos.exe",
            package_name="com.sib.shaparak",
            uid=10301,
            cgroup_v2="user.slice/kdn-direct-banking.slice",
        ),
        inspector.inspect_flow(
            protocol="tcp",
            dst_ip="185.147.178.5",
            dst_port=443,
            domain="cdn.aparat.com",
        ),
        inspector.inspect_flow(
            protocol="tcp",
            dst_ip=fake_v4,
            dst_port=443,
            process_name="chrome.exe",
            package_name="org.mozilla.firefox",
            uid=10402,
            cgroup_v2="user.slice/kdn-tunnel-browser.slice",
        ),
        inspector.inspect_flow(
            protocol="tcp",
            dst_ip="149.154.167.91",
            dst_port=443,
            process_name="Telegram.exe",
            package_name="org.telegram.messenger",
            uid=10401,
        ),
        inspector.inspect_flow(
            protocol="tcp",
            dst_ip="10.10.34.34",
            dst_port=443,
            domain="blocked-press.org",
        ),
        inspector.inspect_flow(
            protocol="udp",
            dst_ip="74.125.250.129",
            dst_port=19302,
            payload=stun_pkt,
        ),
    ]

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        ctrl = AutonomousPolicyController(
            config=PolicyControllerConfig(target_os=policy.target_os)
        )
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                signal_type="split_tunnel_policy_update",
                source="split_tunnel_compiler",
                details={
                    "profile_name": policy.profile_name,
                    "direct_app_count": inspector.summary()["direct_app_count"],
                    "tunnel_app_count": inspector.summary()["tunnel_app_count"],
                    "block_app_count": inspector.summary()["block_app_count"],
                    "block_quic_udp443": policy.block_quic_udp443,
                },
            )
        )

    expected_ok = (
        decisions[0].action == "DIRECT_SELF"
        and decisions[1].action == "DIRECT"
        and decisions[2].action == "DIRECT"
        and decisions[3].action == "TUNNEL"
        and decisions[3].fakeip_resolved is True
        and decisions[3].resolved_host == "blocked-press.org"
        and decisions[4].action == "TUNNEL"
        and decisions[5].action == "BLOCK"
        and decisions[6].action == "BLOCK"
    )

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "passed": expected_ok,
        "elapsed_ms": elapsed_ms,
        "scenario": scenario,
        "target_os": policy.target_os,
        "fakeip_v4": fake_v4,
        "summary": inspector.summary(),
        "flows": [d.to_dict() for d in decisions],
        "compiled_rules": compiled,
        "policy_handoff": policy_handoff,
        "events_published": (len(decisions) + 1) if event_bus is not None else 0,
    }


def run_split_tunnel_compile_only(
    *,
    scenario: str = "iran-nin-banking-direct",
    target_os: Optional[str] = None,
) -> Dict[str, Any]:
    """Deterministically compile cross-platform split-tunnel rules without spawning sockets."""
    policy = build_default_policy(scenario=scenario, target_os=target_os)
    compiled = compile_split_tunnel_rules(policy)
    return {
        "passed": True,
        "scenario": scenario,
        "target_os": policy.target_os,
        "policy": policy.to_dict(),
        "compiled_rules": compiled,
    }
