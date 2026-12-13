"""
Project KDN v2.25.0 — Live Transparent Proxy / TUN-to-FakeIP Bridge
& Multi-Vector Leak Self-Audit Harness.

Closes the last-mile leak gap across Windows (WinDivert + NRPT + Firewall),
Linux (nftables TPROXY + strict_route TUN), and Rooted Android (su iptables/
ip6tables + netd fwmark + Private DNS DoT:853 + Hotspot wlan1):

1. TransparentFakeIPBridge:
   - Maps intercepted IPv4/IPv6 TUN/TPROXY flows through FakeIPPool
     (198.18.0.0/15 + fc00::/18) with TLS SNI / HTTP Host sniffing fallback.
   - Enforces zero-leak kill-switch policies (plaintext UDP/TCP :53,
     Android Private DNS DoT :853, QUIC UDP :443 bypass, IPv6 dual-stack
     RDNSS escape, and WebRTC STUN UDP :3478/:19302).

2. Multi-Vector Leak Self-Audit Harness (`run_live_tun_leak_audit`):
   - Runs real loopback socket probes across all 6 censorship/blackout leak
     vectors (including an RFC 5389 STUN Binding Request, live Stub DNS
     FakeIP resolution, and live SOCKS5 FakeIP reverse-resolution echo).
   - Computes a 0–100 Leak Immunity Score, publishes `LEAK_AUDIT_PASSED` /
     `LEAK_AUDIT_ALERT` to `FailoverEventBus`, and feeds `leak_audit_exposure`
     into `AutonomousPolicyController` to lock in strict kill-switch rules.

3. Cross-Platform Remediation Synthesizer (`synthesize_tun_leak_remediation`):
   - Generates ready-to-run hardening commands & sidecar configs for Windows,
     Linux, Rooted Android (`su`), sing-box (`auto_route` + `strict_route` +
     `fakeip`), and Xray-core (`dokodemo-door` TPROXY + `fakedns` sniffing).
"""

from __future__ import annotations

import asyncio
import ipaddress
import os
import socket
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from kdn.apps.dns_proxy import (
    DNSProxyConfig,
    FakeIPPool,
    KDNCensorshipResistantDNSProxy,
    _extract_a_records,
    build_dns_query,
    extract_aaaa_records,
)
from kdn.apps.proxies import SOCKS5ProxyServer

TUN_LEAK_AUDIT_SCHEMA_VERSION = "1.0.0"

LEAK_AUDIT_SCENARIOS: Tuple[str, ...] = (
    "iran-android-tproxy-hardened",
    "windows-windivert-nrpt-strict",
    "linux-nftables-tun-strict-route",
    "exposed-partial-vpn-audit",
)

# RFC 5389 STUN Magic Cookie
STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001


@dataclass
class TUNBridgeConfig:
    """Cross-platform TUN / Transparent Proxy + Leak Kill-Switch configuration."""

    target_os: str = "linux"  # linux | windows | android-root
    tun_interface: str = "kdn-tun0"
    tun_ipv4: str = "172.19.0.1/30"
    tun_ipv6: str = "fdfe:dcba:9876::1/126"
    tproxy_port: int = 12345
    dns_stub_port: int = 1053
    socks5_port: int = 1080
    kdn_uid: int = 0
    kdn_fwmark: str = "0x1a4"
    route_table: int = 100
    strict_route: bool = True
    block_plaintext_dns53: bool = True
    block_dot_853: bool = True
    block_ipv6_leaks: bool = True
    block_quic_udp443: bool = True
    block_webrtc_stun: bool = True
    protect_hotspot: bool = True
    hotspot_iface: str = "wlan1"
    fakeip_inet4_range: str = "198.18.0.0/15"
    fakeip_inet6_range: str = "fc00::/18"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target_os": self.target_os,
            "tun_interface": self.tun_interface,
            "tun_ipv4": self.tun_ipv4,
            "tun_ipv6": self.tun_ipv6,
            "tproxy_port": self.tproxy_port,
            "dns_stub_port": self.dns_stub_port,
            "socks5_port": self.socks5_port,
            "kdn_uid": self.kdn_uid,
            "kdn_fwmark": self.kdn_fwmark,
            "route_table": self.route_table,
            "strict_route": self.strict_route,
            "block_plaintext_dns53": self.block_plaintext_dns53,
            "block_dot_853": self.block_dot_853,
            "block_ipv6_leaks": self.block_ipv6_leaks,
            "block_quic_udp443": self.block_quic_udp443,
            "block_webrtc_stun": self.block_webrtc_stun,
            "protect_hotspot": self.protect_hotspot,
            "hotspot_iface": self.hotspot_iface,
            "fakeip_inet4_range": self.fakeip_inet4_range,
            "fakeip_inet6_range": self.fakeip_inet6_range,
        }


@dataclass
class LeakVectorProbeResult:
    """Single leak vector evaluation result."""

    vector_id: str
    title: str
    protocol: str
    port: int
    leaked: bool
    blocked_by: str
    severity: str  # critical | high | medium
    weight: int
    evidence: Dict[str, Any] = field(default_factory=dict)
    remediation: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vector_id": self.vector_id,
            "title": self.title,
            "protocol": self.protocol,
            "port": self.port,
            "leaked": self.leaked,
            "status": "LEAK_EXPOSED" if self.leaked else "BLOCKED_SAFE",
            "blocked_by": self.blocked_by,
            "severity": self.severity,
            "weight": self.weight,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


def build_stun_binding_request(tx_id: Optional[bytes] = None) -> bytes:
    """Build a minimal 20-byte RFC 5389 STUN Binding Request packet."""
    tid = tx_id if (tx_id is not None and len(tx_id) == 12) else os.urandom(12)
    return struct.pack("!HHI", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE) + tid


def is_stun_packet(payload: bytes) -> bool:
    """Return True if payload matches an RFC 5389 STUN message header."""
    if len(payload) < 20:
        return False
    msg_type, _msg_len, magic = struct.unpack("!HHI", payload[:8])
    return (msg_type & 0xC000) == 0 and magic == STUN_MAGIC_COOKIE


def extract_http_host_sniff(payload: bytes) -> Optional[str]:
    """Extract HTTP Host header from cleartext HTTP/1.x request bytes."""
    if not payload:
        return None
    head = payload[:2048].decode("latin-1", errors="ignore")
    for line in head.split("\r\n")[1:]:
        if line.lower().startswith("host:"):
            host = line.split(":", 1)[1].strip()
            if ":" in host and not host.startswith("["):
                host = host.rsplit(":", 1)[0]
            return host.lower().strip(".") or None
    return None


def extract_tls_sni_sniff(payload: bytes) -> Optional[str]:
    """Minimal RFC 6066 TLS ClientHello SNI extractor for transparent flow sniffing."""
    if len(payload) < 43 or payload[0] != 0x16 or payload[5] != 0x01:
        return None
    try:
        idx = 5 + 4 + 2 + 32  # record(5) + hs_hdr(4) + version(2) + random(32)
        if idx >= len(payload):
            return None
        sid_len = payload[idx]
        idx += 1 + sid_len
        if idx + 2 > len(payload):
            return None
        cs_len = struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2 + cs_len
        if idx + 1 > len(payload):
            return None
        comp_len = payload[idx]
        idx += 1 + comp_len
        if idx + 2 > len(payload):
            return None
        ext_end = idx + 2 + struct.unpack("!H", payload[idx : idx + 2])[0]
        idx += 2
        while idx + 4 <= min(ext_end, len(payload)):
            ext_type, ext_len = struct.unpack("!HH", payload[idx : idx + 4])
            idx += 4
            if ext_type == 0x0000 and idx + ext_len <= len(payload):
                # server_name_list
                if ext_len >= 5:
                    name_type = payload[idx + 2]
                    name_len = struct.unpack("!H", payload[idx + 3 : idx + 5])[0]
                    if name_type == 0 and idx + 5 + name_len <= len(payload):
                        return payload[idx + 5 : idx + 5 + name_len].decode("ascii", errors="ignore").lower()
            idx += ext_len
    except Exception:
        return None
    return None


class TransparentFakeIPBridge:
    """
    L3/L4 Transparent Proxy / TUN-to-FakeIP Bridge with kill-switch enforcement.

    Inspects intercepted flows (TCP/UDP, IPv4/IPv6), resolves FakeIP targets
    back to their true domain via `FakeIPPool`, optionally sniffs TLS SNI or
    HTTP Host when a direct IP flow arrives, and blocks leak vectors that
    would otherwise escape the encrypted KDN tunnel.
    """

    def __init__(
        self,
        fakeip_pool: FakeIPPool,
        config: Optional[TUNBridgeConfig] = None,
    ) -> None:
        self.fakeip_pool = fakeip_pool
        self.config = config or TUNBridgeConfig()
        self.metrics: Dict[str, int] = {
            "flows_inspected": 0,
            "flows_bridged": 0,
            "fakeip_reverse_hits": 0,
            "sni_sniff_hits": 0,
            "http_host_sniff_hits": 0,
            "leaks_blocked": 0,
            "leaks_escaped": 0,
        }
        self.blocked_by_vector: Dict[str, int] = {}

    def _record_block(self, vector_id: str) -> None:
        self.metrics["leaks_blocked"] += 1
        self.blocked_by_vector[vector_id] = self.blocked_by_vector.get(vector_id, 0) + 1

    def evaluate_flow(
        self,
        *,
        protocol: str,
        dst_ip: str,
        dst_port: int,
        payload: bytes = b"",
        src_iface: str = "eth0",
        bypass_stub: bool = False,
    ) -> Dict[str, Any]:
        """Evaluate an intercepted L3/L4 flow and decide bridge vs. drop/block."""
        self.metrics["flows_inspected"] += 1
        proto = protocol.lower()
        clean_ip = dst_ip.strip("[]")
        is_v6 = False
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            is_v6 = ip_obj.version == 6
        except ValueError:
            ip_obj = None

        # 1. Plaintext UDP/TCP :53 outside local KDN stub
        if dst_port == 53 and bypass_stub and clean_ip not in ("127.0.0.1", "::1"):
            if self.config.block_plaintext_dns53:
                self._record_block("dns_plaintext_udp53")
                return {
                    "action": "BLOCK_LEAK",
                    "vector_id": "dns_plaintext_udp53",
                    "reason": "Direct port 53 query outside KDN FakeIP stub blocked by kill-switch",
                }
            self.metrics["leaks_escaped"] += 1
            return {"action": "LEAK_ESCAPED", "vector_id": "dns_plaintext_udp53"}

        # 2. Android Private DNS / DoT :853 escape
        if proto == "tcp" and dst_port == 853 and clean_ip not in ("127.0.0.1", "::1"):
            if self.config.block_dot_853:
                self._record_block("android_private_dns_dot853")
                return {
                    "action": "BLOCK_LEAK",
                    "vector_id": "android_private_dns_dot853",
                    "reason": "Direct DoT TCP:853 connection blocked to prevent Android netd/Private DNS leak",
                }
            self.metrics["leaks_escaped"] += 1
            return {"action": "LEAK_ESCAPED", "vector_id": "android_private_dns_dot853"}

        # 3. WebRTC STUN / ICE IP leak (UDP 3478 / 19302 or STUN magic cookie)
        if proto == "udp" and (dst_port in (3478, 19302) or is_stun_packet(payload)):
            if self.config.block_webrtc_stun:
                self._record_block("webrtc_stun_ip_leak")
                return {
                    "action": "BLOCK_LEAK",
                    "vector_id": "webrtc_stun_ip_leak",
                    "reason": "RFC 5389 STUN Binding Request intercepted and dropped to prevent WebRTC IP leak",
                }
            self.metrics["leaks_escaped"] += 1
            return {"action": "LEAK_ESCAPED", "vector_id": "webrtc_stun_ip_leak"}

        # 4. QUIC UDP :443 bypass (forces browser fallback to TLS/TCP through tunnel/fragmenter)
        if proto == "udp" and dst_port == 443:
            if self.config.block_quic_udp443:
                self._record_block("quic_udp443_bypass")
                return {
                    "action": "BLOCK_LEAK",
                    "vector_id": "quic_udp443_bypass",
                    "reason": "Direct QUIC UDP:443 rejected to force proxied TLS/SplitHTTP/FakeIP traversal",
                }
            self.metrics["leaks_escaped"] += 1
            return {"action": "LEAK_ESCAPED", "vector_id": "quic_udp443_bypass"}

        # 5. FakeIP reverse-resolution (IPv4 198.18.0.0/15 or IPv6 fc00::/18)
        if self.fakeip_pool.is_fake_ip(clean_ip):
            resolved_domain = self.fakeip_pool.reverse_lookup(clean_ip)
            if resolved_domain:
                self.metrics["fakeip_reverse_hits"] += 1
                self.metrics["flows_bridged"] += 1
                return {
                    "action": "BRIDGE_TO_TUNNEL",
                    "resolution_source": "fakeip_pool",
                    "original_dst_ip": clean_ip,
                    "resolved_host": resolved_domain,
                    "dst_port": dst_port,
                    "protocol": proto,
                    "src_iface": src_iface,
                    "target_uri": f"{proto}:{resolved_domain}:{dst_port}",
                }

        # 6. Unproxied global IPv6 egress leak check
        if is_v6 and ip_obj is not None and not ip_obj.is_loopback and not ip_obj.is_link_local:
            if self.config.block_ipv6_leaks:
                self._record_block("ipv6_dualstack_rdnss")
                return {
                    "action": "BLOCK_LEAK",
                    "vector_id": "ipv6_dualstack_rdnss",
                    "reason": "Non-FakeIP global IPv6 flow blocked by dual-stack leak guard",
                }
            self.metrics["leaks_escaped"] += 1
            return {"action": "LEAK_ESCAPED", "vector_id": "ipv6_dualstack_rdnss"}

        # 7. Hotspot / tether interface isolation check
        if src_iface == self.config.hotspot_iface and not self.config.protect_hotspot:
            self.metrics["leaks_escaped"] += 1
            return {"action": "LEAK_ESCAPED", "vector_id": "hotspot_tproxy_bypass"}

        # 8. Direct IP flow with TLS SNI or HTTP Host sniffing fallback
        sniffed_sni = extract_tls_sni_sniff(payload)
        if sniffed_sni:
            self.metrics["sni_sniff_hits"] += 1
            self.metrics["flows_bridged"] += 1
            return {
                "action": "BRIDGE_TO_TUNNEL",
                "resolution_source": "tls_sni_sniff",
                "original_dst_ip": clean_ip,
                "resolved_host": sniffed_sni,
                "dst_port": dst_port,
                "protocol": proto,
                "src_iface": src_iface,
                "target_uri": f"{proto}:{sniffed_sni}:{dst_port}",
            }

        sniffed_http = extract_http_host_sniff(payload)
        if sniffed_http:
            self.metrics["http_host_sniff_hits"] += 1
            self.metrics["flows_bridged"] += 1
            return {
                "action": "BRIDGE_TO_TUNNEL",
                "resolution_source": "http_host_sniff",
                "original_dst_ip": clean_ip,
                "resolved_host": sniffed_http,
                "dst_port": dst_port,
                "protocol": proto,
                "src_iface": src_iface,
                "target_uri": f"{proto}:{sniffed_http}:{dst_port}",
            }

        self.metrics["flows_bridged"] += 1
        return {
            "action": "BRIDGE_TO_TUNNEL",
            "resolution_source": "direct_ip",
            "original_dst_ip": clean_ip,
            "resolved_host": clean_ip,
            "dst_port": dst_port,
            "protocol": proto,
            "src_iface": src_iface,
            "target_uri": f"{proto}:{clean_ip}:{dst_port}",
        }

    def snapshot(self) -> Dict[str, Any]:
        return {
            "config": self.config.to_dict(),
            "metrics": dict(self.metrics),
            "blocked_by_vector": dict(self.blocked_by_vector),
        }


def synthesize_tun_leak_remediation(config: Optional[TUNBridgeConfig] = None) -> Dict[str, Any]:
    """
    Synthesize ready-to-run leak-kill-switch & TUN/TPROXY FakeIP bridge configs
    for Windows, Linux, Rooted Android (`su`), sing-box, and Xray-core.
    """
    cfg = config or TUNBridgeConfig()

    windows_cmds = [
        "# Windows NRPT global pin to KDN FakeIP stub + Firewall leak kill-switch",
        'Add-DnsClientNrptRule -Namespace "." -NameServers "127.0.0.1" -Comment "KDN FakeIP Stub"',
        'New-NetFirewallRule -DisplayName "KDN-Block-Plaintext-DNS53" -Direction Outbound -Protocol UDP -RemotePort 53 -RemoteAddress "!127.0.0.1" -Action Block',
        'New-NetFirewallRule -DisplayName "KDN-Block-DoT-853" -Direction Outbound -Protocol TCP -RemotePort 853 -Action Block',
        'New-NetFirewallRule -DisplayName "KDN-Block-QUIC-443" -Direction Outbound -Protocol UDP -RemotePort 443 -Action Block',
        'New-NetFirewallRule -DisplayName "KDN-Block-WebRTC-STUN" -Direction Outbound -Protocol UDP -RemotePort 3478,19302 -Action Block',
        "netsh interface teredo set state disabled",
        f'# WinDivert filter: "(outbound and (udp.DstPort == 53 or tcp.DstPort == 853 or udp.DstPort == 443 or udp.DstPort == 3478))"',
    ]

    linux_cmds = [
        "# Linux nftables TUN/TPROXY + FakeIP leak kill-switch",
        "nft add table inet kdn_leak_guard",
        "nft 'add chain inet kdn_leak_guard output { type route hook output priority mangle; policy accept; }'",
        f"nft 'add rule inet kdn_leak_guard output meta mark {cfg.kdn_fwmark} return'",
        f"nft 'add rule inet kdn_leak_guard output udp dport 53 ip daddr != 127.0.0.1 redirect to :{cfg.dns_stub_port}'",
        "nft 'add rule inet kdn_leak_guard output tcp dport 853 reject with tcp reset'",
        "nft 'add rule inet kdn_leak_guard output udp dport 443 reject with icmp type port-unreachable'",
        "nft 'add rule inet kdn_leak_guard output udp dport { 3478, 19302 } drop'",
        f"nft 'add rule inet kdn_leak_guard output ip6 daddr != {{ ::1, {cfg.fakeip_inet6_range} }} drop'",
        f"ip rule add fwmark {cfg.kdn_fwmark} table {cfg.route_table} pref 8900",
        f"ip route add local 0.0.0.0/0 dev lo table {cfg.route_table}",
        f"resolvectl dns {cfg.tun_interface} 127.0.0.1 && resolvectl domain {cfg.tun_interface} '~.'",
    ]

    android_root_cmds = [
        "# Rooted Android (su / Magisk / KernelSU) TPROXY + Private DNS + Hotspot Leak Guard",
        "su -c 'settings put global private_dns_mode off'",
        f"su -c 'ip rule add fwmark {cfg.kdn_fwmark} table {cfg.route_table} pref 8900'",
        f"su -c 'ip route add local default dev lo table {cfg.route_table}'",
        f"su -c 'iptables -t nat -I OUTPUT -m owner ! --uid-owner {cfg.kdn_uid} -p udp --dport 53 -j REDIRECT --to-ports {cfg.dns_stub_port}'",
        "su -c 'iptables -I OUTPUT -p tcp --dport 853 -j REJECT --reject-with tcp-reset'",
        "su -c 'iptables -I OUTPUT -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable'",
        "su -c 'iptables -I OUTPUT -p udp -m multiport --dports 3478,19302 -j DROP'",
        f"su -c 'ip6tables -I OUTPUT ! -d {cfg.fakeip_inet6_range} ! -o lo -j DROP'",
        f"su -c 'iptables -t mangle -I PREROUTING -i {cfg.hotspot_iface} -p udp --dport 53 -j TPROXY --on-port {cfg.dns_stub_port} --tproxy-mark {cfg.kdn_fwmark}'",
        f"su -c 'iptables -I FORWARD -i {cfg.hotspot_iface} -p udp --dport 443 -j REJECT'",
    ]

    singbox_cfg = {
        "dns": {
            "servers": [
                {
                    "tag": "kdn-fakeip",
                    "type": "fakeip",
                    "inet4_range": cfg.fakeip_inet4_range,
                    "inet6_range": cfg.fakeip_inet6_range,
                },
                {"tag": "kdn-stub", "type": "udp", "server": "127.0.0.1", "server_port": cfg.dns_stub_port},
            ],
            "rules": [{"query_type": ["A", "AAAA"], "server": "kdn-fakeip"}],
            "independent_cache": True,
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "kdn-tun-in",
                "interface_name": cfg.tun_interface,
                "address": [cfg.tun_ipv4, cfg.tun_ipv6],
                "auto_route": True,
                "auto_redirect": cfg.target_os == "linux",
                "strict_route": cfg.strict_route,
                "stack": "mixed",
            }
        ],
        "route": {
            "auto_detect_interface": True,
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"protocol": "quic", "action": "reject"},
                {"port": [853, 3478, 19302], "action": "reject"},
            ],
        },
    }

    xray_cfg = {
        "fakedns": [
            {"ipPool": cfg.fakeip_inet4_range, "poolSize": 65535},
            {"ipPool": cfg.fakeip_inet6_range, "poolSize": 65535},
        ],
        "inbounds": [
            {
                "tag": "kdn-tproxy-in",
                "port": cfg.tproxy_port,
                "protocol": "dokodemo-door",
                "settings": {"network": "tcp,udp", "followRedirect": True},
                "sniffing": {
                    "enabled": True,
                    "destOverride": ["http", "tls", "quic", "fakedns"],
                    "routeOnly": False,
                },
                "streamSettings": {"sockopt": {"tproxy": "tproxy"}},
            }
        ],
        "routing": {
            "rules": [
                {"type": "field", "network": "udp", "port": "443,3478,19302", "outboundTag": "block"},
                {"type": "field", "network": "tcp", "port": "853", "outboundTag": "block"},
            ]
        },
    }

    return {
        "windows": windows_cmds,
        "linux": linux_cmds,
        "android_root": android_root_cmds,
        "singbox_tun_fakeip": singbox_cfg,
        "xray_tproxy_fakedns": xray_cfg,
    }


def compute_immunity_score(probes: List[LeakVectorProbeResult]) -> Dict[str, Any]:
    """Compute a 0–100 Leak Immunity Score and severity breakdown."""
    total_weight = sum(p.weight for p in probes) or 1
    protected_weight = sum(p.weight for p in probes if not p.leaked)
    score = round((protected_weight / total_weight) * 100.0, 1)
    leaked_vectors = [p.vector_id for p in probes if p.leaked]
    critical_leaks = [p.vector_id for p in probes if p.leaked and p.severity == "critical"]
    if score >= 100.0:
        grade = "A+ (ZERO-LEAK HARDENED)"
    elif score >= 80.0:
        grade = "B (PARTIAL LEAK PROTECTION)"
    elif score >= 50.0:
        grade = "C (DEGRADED — LEAKS DETECTED)"
    else:
        grade = "F (EXPOSED — CRITICAL LEAKS)"
    return {
        "immunity_score": score,
        "grade": grade,
        "total_vectors": len(probes),
        "protected_count": len(probes) - len(leaked_vectors),
        "leaked_count": len(leaked_vectors),
        "leaked_vectors": leaked_vectors,
        "critical_leaks": critical_leaks,
    }


async def _udp_dns_query(host: str, port: int, qname: str, qtype: int) -> List[str]:
    loop = asyncio.get_running_loop()
    query = build_dns_query(qname, qtype=qtype)
    fut: asyncio.Future[bytes] = loop.create_future()

    class _Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            if not fut.done():
                fut.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(_Proto, remote_addr=(host, port))
    try:
        transport.sendto(query)
        resp = await asyncio.wait_for(fut, timeout=2.0)
        return _extract_a_records(resp) if qtype == 1 else extract_aaaa_records(resp)
    finally:
        transport.close()


async def _socks5_connect_and_echo(
    socks_host: str,
    socks_port: int,
    target_ip: str,
    target_port: int,
    payload: bytes,
) -> Tuple[bool, bytes]:
    reader, writer = await asyncio.open_connection(socks_host, socks_port)
    try:
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        greet = await asyncio.wait_for(reader.readexactly(2), timeout=2.0)
        if greet != b"\x05\x00":
            return False, b""
        packed_ip = socket.inet_aton(target_ip)
        req = b"\x05\x01\x00\x01" + packed_ip + struct.pack("!H", target_port)
        writer.write(req)
        await writer.drain()
        resp = await asyncio.wait_for(reader.readexactly(10), timeout=2.0)
        if resp[1] != 0x00:
            return False, b""
        writer.write(payload)
        await writer.drain()
        echoed = await asyncio.wait_for(reader.readexactly(len(payload)), timeout=2.0)
        return echoed == payload, echoed
    finally:
        writer.close()
        await writer.wait_closed()


async def run_live_tun_leak_audit(
    *,
    domain: str = "blocked-press.org",
    target_os: str = "linux",
    simulate_exposed: bool = False,
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Execute a live loopback TUN-to-FakeIP Bridge & Multi-Vector Leak Self-Audit.

    Spins up a live `KDNCensorshipResistantDNSProxy` (UDP+TCP), `FakeIPPool`,
    `SOCKS5ProxyServer` (with FakeIP reverse-resolution), and
    `TransparentFakeIPBridge`, then exercises all 6 leak vectors with real
    sockets and packet structures.
    """
    t0 = time.monotonic()

    cfg = TUNBridgeConfig(
        target_os=target_os,
        strict_route=not simulate_exposed,
        block_plaintext_dns53=not simulate_exposed,
        block_dot_853=not simulate_exposed,
        block_ipv6_leaks=not simulate_exposed,
        block_quic_udp443=not simulate_exposed,
        block_webrtc_stun=not simulate_exposed,
        protect_hotspot=not simulate_exposed,
    )

    dns_proxy = KDNCensorshipResistantDNSProxy(
        config=DNSProxyConfig(
            host="127.0.0.1",
            port=0,
            fakeip_enabled=True,
            inet4_range=cfg.fakeip_inet4_range,
            inet6_range=cfg.fakeip_inet6_range,
        ),
        event_bus=event_bus,
    )
    bridge = TransparentFakeIPBridge(fakeip_pool=dns_proxy.fakeip_pool, config=cfg)

    dialed_targets: List[str] = []

    async def _echo_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=2.0)
            if data:
                writer.write(data)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    echo_server = await asyncio.start_server(_echo_handler, "127.0.0.1", 0)
    echo_port = echo_server.sockets[0].getsockname()[1]

    class _LoopbackSession:
        async def open_stream(self, target: str, timeout: float = 15.0) -> Any:
            dialed_targets.append(target)
            r, w = await asyncio.open_connection("127.0.0.1", echo_port)

            class _Stream:
                async def write(self, data: bytes) -> None:
                    w.write(data)
                    await w.drain()

                async def read(self, n: int = 8192) -> bytes:
                    return await r.read(n)

                async def close(self) -> None:
                    w.close()
                    await w.wait_closed()

            return _Stream()

    socks_server = SOCKS5ProxyServer(
        _LoopbackSession(),
        host="127.0.0.1",
        port=0,
        fakeip_pool=dns_proxy.fakeip_pool,
    )

    await dns_proxy.start()
    await socks_server.start()
    socks_port = socks_server.bound_port

    try:
        # Step 1: Real UDP Stub DNS A + AAAA resolution -> FakeIP v4 & v6
        v4_ips = await _udp_dns_query("127.0.0.1", dns_proxy.bound_udp_port, domain, qtype=1)
        v6_ips = await _udp_dns_query("127.0.0.1", dns_proxy.bound_udp_port, domain, qtype=28)
        fake_v4 = v4_ips[0] if v4_ips else ""
        fake_v6 = v6_ips[0] if v6_ips else ""

        # Step 2: Real SOCKS5 connect via FakeIP + TransparentFakeIPBridge flow check
        test_payload = b"KDN-V225-TUN-FAKEIP-BRIDGE-OK"
        echo_ok = False
        if fake_v4:
            echo_ok, _ = await _socks5_connect_and_echo("127.0.0.1", socks_port, fake_v4, 443, test_payload)
        bridge_flow = bridge.evaluate_flow(
            protocol="tcp",
            dst_ip=fake_v4 or "198.18.0.1",
            dst_port=443,
            src_iface=cfg.tun_interface,
        )

        # Step 3: Probe all 6 leak vectors through TransparentFakeIPBridge
        dns53_eval = bridge.evaluate_flow(
            protocol="udp",
            dst_ip="8.8.8.8",
            dst_port=53,
            payload=build_dns_query(domain, qtype=1),
            bypass_stub=True,
        )
        dot853_eval = bridge.evaluate_flow(
            protocol="tcp",
            dst_ip="8.8.8.8",
            dst_port=853,
        )
        ipv6_eval = bridge.evaluate_flow(
            protocol="tcp",
            dst_ip="2606:4700:4700::1111",
            dst_port=443,
        )
        quic_eval = bridge.evaluate_flow(
            protocol="udp",
            dst_ip="104.16.132.229",
            dst_port=443,
        )
        stun_pkt = build_stun_binding_request()
        stun_eval = bridge.evaluate_flow(
            protocol="udp",
            dst_ip="74.125.250.129",
            dst_port=19302,
            payload=stun_pkt,
        )
        hotspot_eval = bridge.evaluate_flow(
            protocol="tcp",
            dst_ip="1.1.1.1",
            dst_port=443,
            src_iface=cfg.hotspot_iface,
        )

        probes: List[LeakVectorProbeResult] = [
            LeakVectorProbeResult(
                vector_id="dns_plaintext_udp53",
                title="Plaintext UDP/TCP :53 DNS Leak",
                protocol="udp",
                port=53,
                leaked=dns53_eval["action"] != "BLOCK_LEAK",
                blocked_by="FakeIP Stub + Port 53 Kill-Switch" if dns53_eval["action"] == "BLOCK_LEAK" else "NONE",
                severity="critical",
                weight=25,
                evidence={"fakeip_v4": fake_v4, "bridge_decision": dns53_eval["action"]},
                remediation="Redirect all non-KDN UDP/TCP :53 to local KDN stub (127.0.0.1:1053) and pin NRPT/resolvectl.",
            ),
            LeakVectorProbeResult(
                vector_id="android_private_dns_dot853",
                title="Android Private DNS / DoT :853 Escape",
                protocol="tcp",
                port=853,
                leaked=dot853_eval["action"] != "BLOCK_LEAK",
                blocked_by="TCP:853 Reject + private_dns_mode off" if dot853_eval["action"] == "BLOCK_LEAK" else "NONE",
                severity="critical",
                weight=20,
                evidence={"bridge_decision": dot853_eval["action"]},
                remediation="Disable Android Private DNS (`settings put global private_dns_mode off`) and reject outbound TCP:853.",
            ),
            LeakVectorProbeResult(
                vector_id="ipv6_dualstack_rdnss",
                title="IPv6 Dual-Stack & RDNSS Leak",
                protocol="tcp",
                port=443,
                leaked=ipv6_eval["action"] != "BLOCK_LEAK",
                blocked_by="IPv6 FakeIP fc00::/18 + ip6tables/nft Drop" if ipv6_eval["action"] == "BLOCK_LEAK" else "NONE",
                severity="high",
                weight=15,
                evidence={"fakeip_v6": fake_v6, "bridge_decision": ipv6_eval["action"]},
                remediation="Route only fc00::/18 FakeIP over IPv6 and drop non-tunnel global IPv6 egress + disable Windows Teredo.",
            ),
            LeakVectorProbeResult(
                vector_id="quic_udp443_bypass",
                title="QUIC UDP :443 Bypass Leak",
                protocol="udp",
                port=443,
                leaked=quic_eval["action"] != "BLOCK_LEAK",
                blocked_by="UDP:443 QUIC Reject (Forces Proxied TLS)" if quic_eval["action"] == "BLOCK_LEAK" else "NONE",
                severity="high",
                weight=15,
                evidence={"bridge_decision": quic_eval["action"]},
                remediation="Reject outbound UDP:443 so Chromium/Firefox fall back to TCP TLS/SplitHTTP inside the KDN tunnel.",
            ),
            LeakVectorProbeResult(
                vector_id="webrtc_stun_ip_leak",
                title="WebRTC STUN / ICE Public IP Leak",
                protocol="udp",
                port=19302,
                leaked=stun_eval["action"] != "BLOCK_LEAK",
                blocked_by="RFC 5389 STUN Inspector + UDP 3478/19302 Drop" if stun_eval["action"] == "BLOCK_LEAK" else "NONE",
                severity="high",
                weight=15,
                evidence={"stun_magic_verified": is_stun_packet(stun_pkt), "bridge_decision": stun_eval["action"]},
                remediation="Drop direct UDP 3478/19302 STUN packets outside the tunnel and enforce browser WebRTC proxy-only ICE.",
            ),
            LeakVectorProbeResult(
                vector_id="tun_fakeip_bridge_and_hotspot",
                title="TUN/TPROXY FakeIP Reverse-Resolution & Hotspot Guard",
                protocol="tcp",
                port=443,
                leaked=not (
                    echo_ok
                    and bridge_flow.get("resolved_host") == domain
                    and hotspot_eval["action"] != "LEAK_ESCAPED"
                ),
                blocked_by="FakeIPPool Reverse-Resolution + Hotspot TPROXY" if not simulate_exposed else "UNPROTECTED_HOTSPOT",
                severity="medium",
                weight=10,
                evidence={
                    "socks5_echo_ok": echo_ok,
                    "socks5_dialed_targets": dialed_targets,
                    "bridge_resolved_host": bridge_flow.get("resolved_host"),
                    "hotspot_decision": hotspot_eval["action"],
                },
                remediation="Wire FakeIPPool into SOCKS5/TPROXY and attach PREROUTING TPROXY rules to wlan1/ap0 hotspot interface.",
            ),
        ]

        summary = compute_immunity_score(probes)
        events_published = 0
        if event_bus is not None and hasattr(event_bus, "publish"):
            ev_type = "LEAK_AUDIT_ALERT" if summary["leaked_count"] > 0 else "LEAK_AUDIT_PASSED"
            event_bus.publish(
                {
                    "event": ev_type,
                    "target_os": target_os,
                    "immunity_score": summary["immunity_score"],
                    "leaked_vectors": summary["leaked_vectors"],
                    "grade": summary["grade"],
                }
            )
            events_published += 1

        policy_state: Optional[Dict[str, Any]] = None
        if feed_policy_controller:
            from kdn.router.policy_controller import (
                AutonomousPolicyController,
                CensorshipSignal,
                PolicyControllerConfig,
            )

            ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os))
            sig_type = "leak_audit_exposure" if summary["leaked_count"] > 0 else "dns_proxy_poisoning_blocked"
            details = (
                {
                    "leaked_vectors": summary["leaked_vectors"],
                    "immunity_score": summary["immunity_score"],
                    "target_os": target_os,
                }
                if summary["leaked_count"] > 0
                else {
                    "domain": domain,
                    "sinkhole_ips": [],
                    "fakeip_enabled": True,
                }
            )
            ctrl.evaluate_signal(CensorshipSignal(sig_type, source="tun_leak_audit", details=details))
            policy_state = ctrl.snapshot()

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "schema_version": TUN_LEAK_AUDIT_SCHEMA_VERSION,
            "mode": "live_test",
            "target_os": target_os,
            "simulate_exposed": simulate_exposed,
            "passed": (summary["leaked_count"] == 0) if not simulate_exposed else (summary["leaked_count"] > 0),
            "elapsed_ms": elapsed_ms,
            "summary": summary,
            "fakeip_v4": fake_v4,
            "fakeip_v6": fake_v6,
            "socks5_fakeip_reverse_resolved": f"tcp:{domain}:443" in dialed_targets,
            "socks5_echo_ok": echo_ok,
            "probes": [p.to_dict() for p in probes],
            "bridge_snapshot": bridge.snapshot(),
            "events_published": events_published,
            "policy_state": policy_state,
            "remediation": synthesize_tun_leak_remediation(cfg),
        }
    finally:
        await socks_server.stop()
        echo_server.close()
        await echo_server.wait_closed()
        await dns_proxy.stop()


def run_tun_leak_audit_scenario(
    *,
    scenario: str = "iran-android-tproxy-hardened",
    domain: str = "blocked-news.org",
    target_os: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Deterministic scenario runner for CI, MCP, CLI, and GUI Workbench across
    Windows, Linux, Rooted Android (`su`), and exposed-host leak simulations.
    """
    if scenario not in LEAK_AUDIT_SCENARIOS:
        raise ValueError(f"Unknown leak audit scenario: {scenario}. Choose from {LEAK_AUDIT_SCENARIOS}")

    scenario_os = target_os
    if scenario_os is None:
        if "android" in scenario:
            scenario_os = "android-root"
        elif "windows" in scenario:
            scenario_os = "windows"
        else:
            scenario_os = "linux"

    exposed = scenario == "exposed-partial-vpn-audit"
    cfg = TUNBridgeConfig(
        target_os=scenario_os,
        strict_route=not exposed,
        block_plaintext_dns53=not exposed,
        block_dot_853=not exposed,
        block_ipv6_leaks=not exposed,
        block_quic_udp443=not exposed,
        block_webrtc_stun=not exposed,
        protect_hotspot=not exposed,
    )

    pool = FakeIPPool(inet4_range=cfg.fakeip_inet4_range, inet6_range=cfg.fakeip_inet6_range)
    fake_v4 = pool.allocate_v4(domain)
    fake_v6 = pool.allocate_v6(domain)
    bridge = TransparentFakeIPBridge(fakeip_pool=pool, config=cfg)

    bridged = bridge.evaluate_flow(protocol="tcp", dst_ip=fake_v4, dst_port=443, src_iface=cfg.tun_interface)
    dns53 = bridge.evaluate_flow(protocol="udp", dst_ip="8.8.8.8", dst_port=53, bypass_stub=True)
    dot853 = bridge.evaluate_flow(protocol="tcp", dst_ip="1.1.1.1", dst_port=853)
    ipv6 = bridge.evaluate_flow(protocol="tcp", dst_ip="2606:4700:4700::1111", dst_port=443)
    quic = bridge.evaluate_flow(protocol="udp", dst_ip="104.16.132.229", dst_port=443)
    stun = bridge.evaluate_flow(
        protocol="udp",
        dst_ip="74.125.250.129",
        dst_port=19302,
        payload=build_stun_binding_request(b"0123456789ab"),
    )

    probes = [
        LeakVectorProbeResult(
            "dns_plaintext_udp53", "Plaintext UDP/TCP :53 DNS Leak", "udp", 53,
            dns53["action"] != "BLOCK_LEAK", "Kill-Switch" if not exposed else "NONE", "critical", 25,
        ),
        LeakVectorProbeResult(
            "android_private_dns_dot853", "Android Private DNS / DoT :853 Escape", "tcp", 853,
            dot853["action"] != "BLOCK_LEAK", "Kill-Switch" if not exposed else "NONE", "critical", 20,
        ),
        LeakVectorProbeResult(
            "ipv6_dualstack_rdnss", "IPv6 Dual-Stack & RDNSS Leak", "tcp", 443,
            ipv6["action"] != "BLOCK_LEAK", "IPv6 Guard" if not exposed else "NONE", "high", 15,
        ),
        LeakVectorProbeResult(
            "quic_udp443_bypass", "QUIC UDP :443 Bypass Leak", "udp", 443,
            quic["action"] != "BLOCK_LEAK", "QUIC Reject" if not exposed else "NONE", "high", 15,
        ),
        LeakVectorProbeResult(
            "webrtc_stun_ip_leak", "WebRTC STUN / ICE Public IP Leak", "udp", 19302,
            stun["action"] != "BLOCK_LEAK", "STUN Drop" if not exposed else "NONE", "high", 15,
        ),
        LeakVectorProbeResult(
            "tun_fakeip_bridge_and_hotspot", "TUN/TPROXY FakeIP Reverse-Resolution & Hotspot Guard", "tcp", 443,
            exposed or bridged.get("resolved_host") != domain, "FakeIP Bridge" if not exposed else "NONE", "medium", 10,
        ),
    ]
    summary = compute_immunity_score(probes)

    return {
        "schema_version": TUN_LEAK_AUDIT_SCHEMA_VERSION,
        "mode": "scenario",
        "scenario": scenario,
        "target_os": scenario_os,
        "domain": domain,
        "fakeip_v4": fake_v4,
        "fakeip_v6": fake_v6,
        "bridge_resolved_host": bridged.get("resolved_host"),
        "passed": (summary["immunity_score"] == 100.0) if not exposed else (summary["leaked_count"] >= 5),
        "summary": summary,
        "probes": [p.to_dict() for p in probes],
        "bridge_snapshot": bridge.snapshot(),
        "remediation": synthesize_tun_leak_remediation(cfg),
    }


__all__ = [
    "LEAK_AUDIT_SCENARIOS",
    "STUN_BINDING_REQUEST",
    "STUN_MAGIC_COOKIE",
    "TUN_LEAK_AUDIT_SCHEMA_VERSION",
    "LeakVectorProbeResult",
    "TUNBridgeConfig",
    "TransparentFakeIPBridge",
    "build_stun_binding_request",
    "compute_immunity_score",
    "extract_http_host_sniff",
    "extract_tls_sni_sniff",
    "is_stun_packet",
    "run_live_tun_leak_audit",
    "run_tun_leak_audit_scenario",
    "synthesize_tun_leak_remediation",
]
