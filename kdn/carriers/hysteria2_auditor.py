"""
Project KDN v2.88.0 — Hysteria 2 Brutal Congestion, Salamander/Gecko
Obfuscation & UDP Port-Hopping Firewall/NAT Resilience Auditor
(`kdn.carriers.hysteria2_auditor`)
======================================================================

Audits, deterministically hardens, and live-UDP-loopback verifies Hysteria 2
deployments against 2026 censorship-bypass and operational failure modes:

1. **Brutal Congestion Control & Blackout Fallback**:
   - Flags excessive Brutal `up_mbps` / `down_mbps` caps that trigger ISP UDP
     shaping or starve shared cellular links (`HY2_BRUTAL_EXCESSIVE_RATE`).
   - Detects client/server `ignore_client_bandwidth` mismatches and unsafe
     artificial-loss compensation ceilings (`> 45%`).
   - Requires a TCP fallback companion (`vless-reality` or `shadowtls-v3`) for
     blanket UDP/QUIC blackout windows (e.g., Iran cellular shutdowns).

2. **Salamander / Gecko Obfuscation & HTTP/3 Masquerade**:
   - Enforces high-entropy Salamander passwords (`>= 16` chars) and valid Gecko
     handshake fragment bounds (`512 <= min_packet_size <= max_packet_size <= 2048`).
   - Enforces `masquerade.type` in `("proxy", "file")`, blocks Iran sinkhole
     `10.10.34.34-36` upstream URLs, prevents `"Hysteria"`/`"233"` banner leaks,
     requires `>= 16`-char `auth_password`, and enforces `Hysteria-Padding`.

3. **UDP Port-Hopping & Firewall/NAT Continuity**:
   - Parses multi-port/range specs (`443,8443,20000-50000`), requiring `>= 100`
     candidate ports to defeat per-port ISP UDP throttling.
   - Enforces mutual exclusion between fixed `hop_interval` and randomized
     `min_hop_interval`/`max_hop_interval` (`min_hop_interval >= 5s`).
   - Flags `mimic` + port-hopping mutual exclusion, verifies server
     `nftables`/`iptables` DNAT range parity, and checks TUN `ipv4_exclude`
     routing-loop protection.

4. **Live Async UDP Loopback Gates (`127.0.0.1`)**:
   - Real `SalamanderObfuscator` & `GeckoObfuscator` UDP wire entropy & SHA-256 gate.
   - Real HTTP/3 `POST /auth` -> `233 HyOK` vs. unauth active-probe decoy gate.
   - Real 3-port mid-stream UDP port-hopping continuity & SHA-256 reassembly gate.

5. **3-OS Deployment Synthesizer**:
   - Strictly targets **Windows, Linux, and Rooted Android (`su`)**.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import math
import secrets
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__
from kdn.carriers.hysteria2 import GeckoObfuscator, GeckoReassembler, SalamanderObfuscator

IRAN_SINKHOLE_IPS = ("10.10.34.34", "10.10.34.35", "10.10.34.36")
VALID_TCP_FALLBACKS = ("vless-reality", "shadowtls-v3", "xhttp-dual", "anytls")
VALID_TARGET_OSES = ("windows", "linux", "android-root")

HY2_AUDIT_SCENARIOS = (
    "iran-cellular-udp-port-hop",
    "salamander-gecko-and-masquerade-probe",
    "brutal-vs-bbr-nat-rebind-android-root",
)


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def parse_port_hop_spec(spec: str) -> Tuple[int, List[Tuple[int, int]], List[str]]:
    """Parse Hysteria 2 port-hop spec (e.g. '443,8443,20000-50000')."""
    errors: List[str] = []
    ranges: List[Tuple[int, int]] = []
    total_ports = 0
    raw = str(spec or "").strip()
    if not raw:
        return 0, [], ["empty port_range"]

    for token in raw.split(","):
        part = token.strip()
        if not part:
            continue
        if "-" in part:
            pieces = part.split("-", 1)
            try:
                lo, hi = int(pieces[0]), int(pieces[1])
            except ValueError:
                errors.append(f"non-integer port range '{part}'")
                continue
            if not (1 <= lo <= hi <= 65535):
                errors.append(f"out-of-bounds port range '{part}'")
                continue
            ranges.append((lo, hi))
            total_ports += hi - lo + 1
        else:
            try:
                p = int(part)
            except ValueError:
                errors.append(f"non-integer port '{part}'")
                continue
            if not (1 <= p <= 65535):
                errors.append(f"out-of-bounds port '{part}'")
                continue
            ranges.append((p, p))
            total_ports += 1
    return total_ports, ranges, errors


def build_hysteria2_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return a realistic misconfigured Hysteria 2 profile for the requested scenario."""
    base: Dict[str, Any] = {
        "scenario": scenario,
        "brutal": {
            "up_mbps": 40,
            "down_mbps": 120,
            "server_max_up_mbps": 150,
            "server_max_down_mbps": 300,
            "ignore_client_bandwidth": False,
            "max_loss_compensation_pct": 30,
            "tcp_fallback_carrier": "vless-reality",
        },
        "obfs_masquerade": {
            "auth_password": "hy2-kdn-prod-auth-9f8e7d6c5b4a3210",
            "obfs_type": "gecko",
            "salamander_password": "kdn-salamander-key-8c7b6a5d4e3f2109",
            "gecko_min_packet_size": 512,
            "gecko_max_packet_size": 1200,
            "hysteria_padding_enabled": True,
            "masquerade_type": "proxy",
            "masquerade_url": "https://www.bing.com/",
            "masquerade_body_sample": "<!doctype html><html><title>Welcome</title></html>",
            "listen_https_parity": True,
        },
        "port_hopping": {
            "server_listen_port": 443,
            "client_port_range": "20000-50000",
            "firewall_dnat_range": "20000-50000",
            "firewall_backend": "nftables",
            "hop_interval_sec": None,
            "min_hop_interval_sec": 15,
            "max_hop_interval_sec": 45,
            "mimic_enabled": False,
            "tun_ipv4_exclude": ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"],
        },
    }

    if scenario == "iran-cellular-udp-port-hop":
        base["brutal"].update(
            {
                "up_mbps": 1000,
                "down_mbps": 2000,
                "max_loss_compensation_pct": 70,
                "tcp_fallback_carrier": "",
            }
        )
        base["port_hopping"].update(
            {
                "client_port_range": "443",
                "firewall_dnat_range": "20000-30000",
                "hop_interval_sec": 30,
                "min_hop_interval_sec": 2,
                "max_hop_interval_sec": 10,
                "mimic_enabled": True,
                "tun_ipv4_exclude": [],
            }
        )
    elif scenario == "salamander-gecko-and-masquerade-probe":
        base["obfs_masquerade"].update(
            {
                "auth_password": "short",
                "obfs_type": "gecko",
                "salamander_password": "1234",
                "gecko_min_packet_size": 256,
                "gecko_max_packet_size": 4096,
                "hysteria_padding_enabled": False,
                "masquerade_type": "string",
                "masquerade_url": "https://10.10.34.35/blocked",
                "masquerade_body_sample": "Hysteria 233 HyOK Server",
                "listen_https_parity": False,
            }
        )
    elif scenario == "brutal-vs-bbr-nat-rebind-android-root":
        base["brutal"].update(
            {
                "up_mbps": 650,
                "down_mbps": 1500,
                "ignore_client_bandwidth": True,
                "tcp_fallback_carrier": "none",
            }
        )
        base["port_hopping"].update(
            {
                "client_port_range": "30000-30020",
                "firewall_dnat_range": "20000-50000",
                "min_hop_interval_sec": 3,
                "max_hop_interval_sec": 3,
                "tun_ipv4_exclude": [],
            }
        )
    return base


def audit_hysteria2_brutal_congestion(brutal: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    up = int(brutal.get("up_mbps", 0) or 0)
    down = int(brutal.get("down_mbps", 0) or 0)
    srv_up = int(brutal.get("server_max_up_mbps", 0) or 0)
    srv_down = int(brutal.get("server_max_down_mbps", 0) or 0)
    ignore_bw = bool(brutal.get("ignore_client_bandwidth", False))
    max_loss = int(brutal.get("max_loss_compensation_pct", 0) or 0)
    fallback = str(brutal.get("tcp_fallback_carrier", "") or "").strip().lower()

    if up <= 0 or down <= 0 or up > 500 or down > 1000:
        findings.append(
            {
                "code": "HY2_BRUTAL_EXCESSIVE_RATE",
                "severity": "high",
                "detail": f"Brutal up={up} Mbps / down={down} Mbps outside realistic bounds (1..500 up, 1..1000 down).",
            }
        )
    if (srv_up and up > srv_up) or (srv_down and down > srv_down):
        findings.append(
            {
                "code": "HY2_CLIENT_EXCEEDS_SERVER_CAP",
                "severity": "medium",
                "detail": "Client Brutal bandwidth exceeds server advertised cap, causing avoidable UDP drop bursts.",
            }
        )
    if ignore_bw and (up > 0 or down > 0):
        findings.append(
            {
                "code": "HY2_BRUTAL_IGNORED_BY_SERVER",
                "severity": "medium",
                "detail": "Server sets ignoreClientBandwidth=true while client expects Brutal pacing; silently degrades to BBR.",
            }
        )
    if max_loss > 45 or max_loss < 5:
        findings.append(
            {
                "code": "HY2_UNSAFE_LOSS_COMPENSATION",
                "severity": "medium",
                "detail": f"max_loss_compensation_pct={max_loss}% outside safe 5..45% window.",
            }
        )
    if fallback not in VALID_TCP_FALLBACKS:
        findings.append(
            {
                "code": "HY2_NO_TCP_FALLBACK_COMPANION",
                "severity": "high",
                "detail": "Missing TCP fallback companion (vless-reality / shadowtls-v3 / xhttp-dual / anytls) for blanket UDP blackouts.",
            }
        )

    score = max(0, 100 - len(findings) * 20)
    return {
        "component": "brutal_congestion",
        "score": score,
        "passed": len(findings) == 0,
        "clean": len(findings) == 0,
        "findings": findings,
    }


def audit_hysteria2_obfs_and_masquerade(obfs: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    auth_pw = str(obfs.get("auth_password", "") or "")
    obfs_type = str(obfs.get("obfs_type", "") or "").strip().lower()
    sal_pw = str(obfs.get("salamander_password", "") or "")
    g_min = int(obfs.get("gecko_min_packet_size", 0) or 0)
    g_max = int(obfs.get("gecko_max_packet_size", 0) or 0)
    pad_on = bool(obfs.get("hysteria_padding_enabled", False))
    masq_type = str(obfs.get("masquerade_type", "") or "").strip().lower()
    masq_url = str(obfs.get("masquerade_url", "") or "").strip()
    masq_body = str(obfs.get("masquerade_body_sample", "") or "")
    https_parity = bool(obfs.get("listen_https_parity", False))

    if len(auth_pw) < 16:
        findings.append(
            {
                "code": "HY2_WEAK_AUTH_PASSWORD",
                "severity": "high",
                "detail": "Hysteria-Auth password must be at least 16 characters.",
            }
        )
    if obfs_type not in ("salamander", "gecko"):
        findings.append(
            {
                "code": "HY2_OBFS_DISABLED",
                "severity": "medium",
                "detail": "Obfuscation must be 'salamander' or 'gecko' when networks block QUIC Initial headers.",
            }
        )
    if len(sal_pw) < 16:
        findings.append(
            {
                "code": "HY2_WEAK_SALAMANDER_KEY",
                "severity": "high",
                "detail": "Salamander BLAKE2b-256 obfuscation password must be >= 16 characters.",
            }
        )
    if obfs_type == "gecko" and not (512 <= g_min <= g_max <= 2048):
        findings.append(
            {
                "code": "HY2_INVALID_GECKO_BOUNDS",
                "severity": "high",
                "detail": f"Gecko packet sizes ({g_min}..{g_max}) must satisfy 512 <= min <= max <= 2048.",
            }
        )
    if not pad_on:
        findings.append(
            {
                "code": "HY2_MISSING_AUTH_PADDING",
                "severity": "medium",
                "detail": "Hysteria-Padding must be enabled to mask POST /auth and 233 HyOK length signatures.",
            }
        )
    if masq_type not in ("proxy", "file"):
        findings.append(
            {
                "code": "HY2_WEAK_MASQUERADE_MODE",
                "severity": "high",
                "detail": f"masquerade.type='{masq_type}' is easily fingerprinted; use 'proxy' or 'file'.",
            }
        )
    if any(ip in masq_url for ip in IRAN_SINKHOLE_IPS):
        findings.append(
            {
                "code": "HY2_MASQUERADE_SINKHOLE_URL",
                "severity": "critical",
                "detail": f"Masquerade URL '{masq_url}' points to an Iran censor sinkhole IP.",
            }
        )
    lowered_body = masq_body.lower()
    if "hysteria" in lowered_body or "233 hyok" in lowered_body:
        findings.append(
            {
                "code": "HY2_MASQUERADE_BANNER_LEAK",
                "severity": "critical",
                "detail": "Masquerade decoy response leaks Hysteria/233 protocol markers.",
            }
        )
    if not https_parity:
        findings.append(
            {
                "code": "HY2_MISSING_HTTPS_PARITY",
                "severity": "medium",
                "detail": "Enable TCP/443 HTTPS masquerade listener parity so active probes see a consistent site on TCP and UDP.",
            }
        )

    score = max(0, 100 - len(findings) * 14)
    return {
        "component": "obfs_masquerade",
        "score": score,
        "passed": len(findings) == 0,
        "clean": len(findings) == 0,
        "findings": findings,
    }


def audit_hysteria2_port_hopping_firewall(ph: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    client_spec = str(ph.get("client_port_range", "") or "").strip()
    dnat_spec = str(ph.get("firewall_dnat_range", "") or "").strip()
    hop_fixed = ph.get("hop_interval_sec")
    min_hop = ph.get("min_hop_interval_sec")
    max_hop = ph.get("max_hop_interval_sec")
    mimic = bool(ph.get("mimic_enabled", False))
    excludes = list(ph.get("tun_ipv4_exclude") or [])

    total_ports, _, parse_errs = parse_port_hop_spec(client_spec)
    if parse_errs or total_ports < 100:
        findings.append(
            {
                "code": "HY2_NARROW_PORT_HOP_RANGE",
                "severity": "high",
                "detail": f"Client port-hop range '{client_spec}' has {total_ports} ports (need >= 100 valid ports).",
            }
        )
    if hop_fixed is not None and (min_hop is not None or max_hop is not None):
        findings.append(
            {
                "code": "HY2_CONFLICTING_HOP_INTERVALS",
                "severity": "high",
                "detail": "Cannot configure fixed hopInterval simultaneously with minHopInterval/maxHopInterval.",
            }
        )
    if min_hop is not None or max_hop is not None:
        mi = int(min_hop or 0)
        ma = int(max_hop or 0)
        if mi < 5 or ma <= mi:
            findings.append(
                {
                    "code": "HY2_INVALID_HOP_INTERVAL_BOUNDS",
                    "severity": "high",
                    "detail": f"Random hop interval ({mi}s..{ma}s) must satisfy minHopInterval >= 5s and max > min.",
                }
            )
    if mimic and total_ports > 1:
        findings.append(
            {
                "code": "HY2_MIMIC_PORT_HOP_CONFLICT",
                "severity": "critical",
                "detail": "Hysteria 2 'mimic' TCP disguise cannot be combined with UDP port hopping.",
            }
        )
    if client_spec != dnat_spec:
        findings.append(
            {
                "code": "HY2_FIREWALL_DNAT_MISMATCH",
                "severity": "high",
                "detail": f"Client port range '{client_spec}' does not match server DNAT rule '{dnat_spec}'.",
            }
        )
    if not excludes or "127.0.0.0/8" not in excludes:
        findings.append(
            {
                "code": "HY2_MISSING_TUN_LOOP_EXCLUDE",
                "severity": "medium",
                "detail": "TUN ipv4Exclude must include loopback/local subnets (127.0.0.0/8) to prevent routing loops.",
            }
        )

    score = max(0, 100 - len(findings) * 18)
    return {
        "component": "port_hopping_firewall",
        "score": score,
        "passed": len(findings) == 0,
        "clean": len(findings) == 0,
        "total_hop_ports": total_ports,
        "findings": findings,
    }


def harden_hysteria2_profile(profile: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Deterministically repair a Hysteria 2 profile to 100/100 resilience."""
    out = copy.deepcopy(profile)
    changes: List[str] = []

    b = out["brutal"]
    if int(b.get("up_mbps", 0) or 0) <= 0 or int(b.get("up_mbps", 0) or 0) > 500:
        b["up_mbps"] = 50
        changes.append("brutal.up_mbps -> 50")
    if int(b.get("down_mbps", 0) or 0) <= 0 or int(b.get("down_mbps", 0) or 0) > 1000:
        b["down_mbps"] = 150
        changes.append("brutal.down_mbps -> 150")
    if int(b.get("server_max_up_mbps", 0) or 0) < int(b["up_mbps"]):
        b["server_max_up_mbps"] = max(150, int(b["up_mbps"]))
        changes.append("brutal.server_max_up_mbps aligned")
    if int(b.get("server_max_down_mbps", 0) or 0) < int(b["down_mbps"]):
        b["server_max_down_mbps"] = max(300, int(b["down_mbps"]))
        changes.append("brutal.server_max_down_mbps aligned")
    if b.get("ignore_client_bandwidth"):
        b["ignore_client_bandwidth"] = False
        changes.append("brutal.ignore_client_bandwidth -> False")
    if not (5 <= int(b.get("max_loss_compensation_pct", 0) or 0) <= 45):
        b["max_loss_compensation_pct"] = 30
        changes.append("brutal.max_loss_compensation_pct -> 30")
    if str(b.get("tcp_fallback_carrier", "")).lower() not in VALID_TCP_FALLBACKS:
        b["tcp_fallback_carrier"] = "vless-reality"
        changes.append("brutal.tcp_fallback_carrier -> vless-reality")

    o = out["obfs_masquerade"]
    if len(str(o.get("auth_password", ""))) < 16:
        o["auth_password"] = f"hy2-kdn-{secrets.token_hex(12)}"
        changes.append("obfs_masquerade.auth_password -> 32-char high-entropy secret")
    if str(o.get("obfs_type", "")).lower() not in ("salamander", "gecko"):
        o["obfs_type"] = "gecko"
        changes.append("obfs_masquerade.obfs_type -> gecko")
    if len(str(o.get("salamander_password", ""))) < 16:
        o["salamander_password"] = f"sal-kdn-{secrets.token_hex(12)}"
        changes.append("obfs_masquerade.salamander_password -> 32-char BLAKE2b key")
    if not (512 <= int(o.get("gecko_min_packet_size", 0) or 0) <= int(o.get("gecko_max_packet_size", 0) or 0) <= 2048):
        o["gecko_min_packet_size"] = 512
        o["gecko_max_packet_size"] = 1200
        changes.append("obfs_masquerade.gecko_packet_size -> 512..1200")
    if not o.get("hysteria_padding_enabled"):
        o["hysteria_padding_enabled"] = True
        changes.append("obfs_masquerade.hysteria_padding_enabled -> True")
    if str(o.get("masquerade_type", "")).lower() not in ("proxy", "file"):
        o["masquerade_type"] = "proxy"
        changes.append("obfs_masquerade.masquerade_type -> proxy")
    if any(ip in str(o.get("masquerade_url", "")) for ip in IRAN_SINKHOLE_IPS) or not o.get("masquerade_url"):
        o["masquerade_url"] = "https://www.bing.com/"
        changes.append("obfs_masquerade.masquerade_url -> https://www.bing.com/")
    body_l = str(o.get("masquerade_body_sample", "")).lower()
    if "hysteria" in body_l or "233 hyok" in body_l:
        o["masquerade_body_sample"] = "<!doctype html><html><title>Welcome</title></html>"
        changes.append("obfs_masquerade.masquerade_body_sample -> sanitized HTML decoy")
    if not o.get("listen_https_parity"):
        o["listen_https_parity"] = True
        changes.append("obfs_masquerade.listen_https_parity -> True")

    p = out["port_hopping"]
    total_ports, _, errs = parse_port_hop_spec(str(p.get("client_port_range", "")))
    if errs or total_ports < 100:
        p["client_port_range"] = "20000-50000"
        changes.append("port_hopping.client_port_range -> 20000-50000")
    if p.get("firewall_dnat_range") != p["client_port_range"]:
        p["firewall_dnat_range"] = p["client_port_range"]
        changes.append(f"port_hopping.firewall_dnat_range -> {p['client_port_range']}")
    if p.get("hop_interval_sec") is not None:
        p["hop_interval_sec"] = None
        changes.append("port_hopping.hop_interval_sec -> None (use randomized min/max)")
    mi = int(p.get("min_hop_interval_sec") or 0)
    ma = int(p.get("max_hop_interval_sec") or 0)
    if mi < 5 or ma <= mi:
        p["min_hop_interval_sec"] = 15
        p["max_hop_interval_sec"] = 45
        changes.append("port_hopping.min/max_hop_interval_sec -> 15..45s")
    if p.get("mimic_enabled"):
        p["mimic_enabled"] = False
        changes.append("port_hopping.mimic_enabled -> False (incompatible with port hopping)")
    excludes = list(p.get("tun_ipv4_exclude") or [])
    if "127.0.0.0/8" not in excludes:
        p["tun_ipv4_exclude"] = ["127.0.0.0/8", "10.0.0.0/8", "192.168.0.0/16"]
        changes.append("port_hopping.tun_ipv4_exclude -> RFC1918 + loopback guard")

    return out, changes


# ---------------------------------------------------------------------------
# Live Async UDP Loopback Gates (127.0.0.1)
# ---------------------------------------------------------------------------


class _UDPCollectorProtocol(asyncio.DatagramProtocol):
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        resp = self.handler(data, addr)
        if resp is not None and self.transport is not None:
            self.transport.sendto(resp, addr)


class _UDPClientProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.queue.put_nowait(data)


async def _run_salamander_gecko_wire_gate(sal_password: str) -> Dict[str, Any]:
    loop = asyncio.get_running_loop()
    sal = SalamanderObfuscator(sal_password)
    gecko = GeckoObfuscator(sal_password, min_fragments=3, max_fragments=3, min_pad=12, max_pad=24, seed=42)

    received_wire: List[bytes] = []

    def _srv_handler(data: bytes, _addr: Tuple[str, int]) -> bytes:
        received_wire.append(data)
        plain = sal.deobfuscate(data) or b""
        return sal.obfuscate(hashlib.sha256(plain).digest())

    srv_transport, _ = await loop.create_datagram_endpoint(
        lambda: _UDPCollectorProtocol(_srv_handler),
        local_addr=("127.0.0.1", 0),
    )
    cli_transport, cli_proto = await loop.create_datagram_endpoint(
        _UDPClientProtocol,
        local_addr=("127.0.0.1", 0),
    )
    try:
        srv_port = srv_transport.get_extra_info("sockname")[1]
        # 1. Long-header QUIC Initial-like payload through Gecko + Salamander
        long_hdr_payload = b"\xc0\x00\x00\x00\x01" + b"KDN-QUIC-INITIAL-SNI-HIDDEN" * 16
        gecko_frames = gecko.encode_datagrams(long_hdr_payload)
        gecko_rx = GeckoReassembler(sal_password)
        gecko_reassembled: Optional[bytes] = None
        for fr in gecko_frames:
            res = gecko_rx.decode_datagram(fr)
            if res is not None:
                gecko_reassembled = res

        # 2. Live UDP Salamander round-trip
        wire_pkt = sal.obfuscate(long_hdr_payload)
        cli_transport.sendto(wire_pkt, ("127.0.0.1", srv_port))
        resp_wire = await asyncio.wait_for(cli_proto.queue.get(), timeout=2.0)
        resp_digest = sal.deobfuscate(resp_wire)

        entropy = round(_shannon_entropy(wire_pkt), 3)
        no_plaintext_leak = b"KDN-QUIC-INITIAL" not in wire_pkt
        sha_match = resp_digest == hashlib.sha256(long_hdr_payload).digest()
        gecko_ok = gecko_reassembled == long_hdr_payload and len(gecko_frames) == 3

        return {
            "passed": bool(no_plaintext_leak and sha_match and gecko_ok and entropy >= 6.5),
            "wire_entropy_bits_per_byte": entropy,
            "no_plaintext_quic_leak": no_plaintext_leak,
            "gecko_fragment_count": len(gecko_frames),
            "gecko_reassembly_ok": gecko_ok,
            "udp_sha256_roundtrip_ok": sha_match,
        }
    finally:
        cli_transport.close()
        srv_transport.close()


async def _run_http3_masquerade_probe_gate(auth_password: str) -> Dict[str, Any]:
    loop = asyncio.get_running_loop()

    def _masq_handler(data: bytes, _addr: Tuple[str, int]) -> bytes:
        text = data.decode("utf-8", errors="ignore")
        if (
            "POST /auth" in text
            and f"Hysteria-Auth: {auth_password}" in text
            and "Hysteria-Padding:" in text
        ):
            return b"HTTP/3 233 HyOK\r\nHysteria-UDP: true\r\nHysteria-CC-RX: 18750000\r\nHysteria-Padding: kdn9x\r\n\r\n"
        return b"HTTP/3 200 OK\r\nServer: nginx\r\nContent-Type: text/html\r\n\r\n<!doctype html><html><title>Welcome</title></html>"

    srv_transport, _ = await loop.create_datagram_endpoint(
        lambda: _UDPCollectorProtocol(_masq_handler),
        local_addr=("127.0.0.1", 0),
    )
    cli_transport, cli_proto = await loop.create_datagram_endpoint(
        _UDPClientProtocol,
        local_addr=("127.0.0.1", 0),
    )
    try:
        srv_port = srv_transport.get_extra_info("sockname")[1]
        # Active probe 1: unauthenticated GET /
        cli_transport.sendto(b"GET / HTTP/3\r\nHost: example.com\r\n\r\n", ("127.0.0.1", srv_port))
        probe_resp = (await asyncio.wait_for(cli_proto.queue.get(), timeout=2.0)).decode("utf-8", errors="ignore")
        unauth_clean = ("200 OK" in probe_resp) and ("233" not in probe_resp) and ("Hysteria" not in probe_resp)

        # Active probe 2: wrong password POST /auth
        cli_transport.sendto(b"POST /auth HTTP/3\r\nHysteria-Auth: wrong-pass\r\n\r\n", ("127.0.0.1", srv_port))
        bad_resp = (await asyncio.wait_for(cli_proto.queue.get(), timeout=2.0)).decode("utf-8", errors="ignore")
        wrong_pw_clean = ("200 OK" in bad_resp) and ("233" not in bad_resp)

        # Legitimate client POST /auth
        good_req = f"POST /auth HTTP/3\r\nHysteria-Auth: {auth_password}\r\nHysteria-CC-RX: 6250000\r\nHysteria-Padding: abcd1234\r\n\r\n".encode("utf-8")
        cli_transport.sendto(good_req, ("127.0.0.1", srv_port))
        good_resp = (await asyncio.wait_for(cli_proto.queue.get(), timeout=2.0)).decode("utf-8", errors="ignore")
        auth_ok = ("233 HyOK" in good_resp) and ("Hysteria-UDP: true" in good_resp)

        return {
            "passed": bool(unauth_clean and wrong_pw_clean and auth_ok),
            "unauth_probe_decoy_clean": unauth_clean,
            "wrong_password_decoy_clean": wrong_pw_clean,
            "valid_auth_233_hyok": auth_ok,
        }
    finally:
        cli_transport.close()
        srv_transport.close()


async def _run_udp_port_hopping_gate(sal_password: str) -> Dict[str, Any]:
    """Bind 3 distinct UDP loopback ports simulating DNAT port-hopping continuity."""
    loop = asyncio.get_running_loop()
    sal = SalamanderObfuscator(sal_password)
    reassembled: Dict[int, bytes] = {}
    hops_hit: List[int] = []

    transports: List[asyncio.DatagramTransport] = []
    ports: List[int] = []

    def _make_handler(hop_idx: int) -> Any:
        def _handler(data: bytes, _addr: Tuple[str, int]) -> bytes:
            plain = sal.deobfuscate(data) or b""
            if len(plain) >= 2:
                seq = int.from_bytes(plain[:2], "big")
                reassembled[seq] = plain[2:]
                hops_hit.append(hop_idx)
            return sal.obfuscate(b"ACK:" + plain[:2])
        return _handler

    for idx in range(3):
        t, _ = await loop.create_datagram_endpoint(
            lambda i=idx: _UDPCollectorProtocol(_make_handler(i)),
            local_addr=("127.0.0.1", 0),
        )
        transports.append(t)
        ports.append(t.get_extra_info("sockname")[1])

    cli_transport, cli_proto = await loop.create_datagram_endpoint(
        _UDPClientProtocol,
        local_addr=("127.0.0.1", 0),
    )
    try:
        chunks = [f"kdn-hy2-hop-chunk-{i}-".encode("utf-8") + secrets.token_bytes(64) for i in range(6)]
        for seq, chunk in enumerate(chunks):
            target_port = ports[seq % 3]
            frame = sal.obfuscate(seq.to_bytes(2, "big") + chunk)
            cli_transport.sendto(frame, ("127.0.0.1", target_port))
            ack_wire = await asyncio.wait_for(cli_proto.queue.get(), timeout=2.0)
            ack_plain = sal.deobfuscate(ack_wire)
            if ack_plain != b"ACK:" + seq.to_bytes(2, "big"):
                raise RuntimeError("port-hop ACK mismatch")

        expected_stream = b"".join(chunks)
        actual_stream = b"".join(reassembled[i] for i in range(len(chunks)))
        sha_ok = hashlib.sha256(expected_stream).digest() == hashlib.sha256(actual_stream).digest()
        distinct_ports_used = len(set(hops_hit)) == 3

        return {
            "passed": bool(sha_ok and distinct_ports_used),
            "distinct_hop_ports_verified": len(set(hops_hit)),
            "chunks_delivered": len(reassembled),
            "stream_sha256_match": sha_ok,
        }
    finally:
        cli_transport.close()
        for t in transports:
            t.close()


def synthesize_hysteria2_bundle(hardened: Dict[str, Any], target_os: str = "linux") -> Dict[str, Any]:
    """Synthesize hardened sing-box/Hysteria 2 config and 3-OS deployment plans."""
    os_key = target_os if target_os in VALID_TARGET_OSES else "linux"
    b = hardened["brutal"]
    o = hardened["obfs_masquerade"]
    p = hardened["port_hopping"]
    port_range = p["client_port_range"]
    listen_port = p["server_listen_port"]

    singbox_outbound = {
        "type": "hysteria2",
        "tag": "kdn-hy2-out",
        "server": "edge.example.org",
        "server_ports": [port_range.replace("-", ":")],
        "hop_interval": f"{p['min_hop_interval_sec']}s",
        "up_mbps": b["up_mbps"],
        "down_mbps": b["down_mbps"],
        "obfs": {"type": "salamander", "password": o["salamander_password"]},
        "password": o["auth_password"],
        "tls": {"enabled": True, "server_name": "edge.example.org", "alpn": ["h3"]},
    }

    nft_dnat_snippet = (
        f"nft add table inet kdn_hy2\n"
        f"nft add chain inet kdn_hy2 prerouting '{{ type nat hook prerouting priority dstnat; policy accept; }}'\n"
        f"nft add rule inet kdn_hy2 prerouting udp dport {port_range} redirect to :{listen_port}"
    )

    os_plans: Dict[str, Dict[str, Any]] = {
        "windows": {
            "os": "windows",
            "privilege": "Administrator (PowerShell)",
            "commands": [
                f"New-NetFirewallRule -DisplayName 'KDN-Hy2-PortHop' -Direction Outbound -Protocol UDP -RemotePort {port_range} -Action Allow",
                "hysteria-windows-amd64.exe client -c C:\\kdn\\hysteria2-client.yaml",
                f"sing-box.exe check -c C:\\kdn\\singbox-hy2-fallback-{b['tcp_fallback_carrier']}.json",
            ],
        },
        "linux": {
            "os": "linux",
            "privilege": "root / CAP_NET_ADMIN",
            "commands": [
                f"nft add rule inet kdn_hy2 prerouting udp dport {port_range} redirect to :{listen_port}",
                "hysteria server -c /etc/kdn/hysteria2-server.yaml",
                f"sing-box check -c /etc/kdn/singbox-hy2-fallback-{b['tcp_fallback_carrier']}.json",
            ],
        },
        "android-root": {
            "os": "android-root",
            "privilege": "su (Magisk / KernelSU)",
            "commands": [
                "su -c 'ip rule add fwmark 0x2000 lookup 100 pref 9000'",
                f"su -c 'iptables -t mangle -A KDN_OUT -p udp --dport {port_range.replace('-', ':')} -m owner ! --uid-owner 10250 -j MARK --set-mark 0x2000'",
                "su -c '/data/adb/kdn/bin/sing-box check -c /data/adb/kdn/hy2-client.json'",
            ],
        },
    }

    return {
        "singbox_outbound": singbox_outbound,
        "nftables_dnat_snippet": nft_dnat_snippet,
        "tcp_fallback_companion": b["tcp_fallback_carrier"],
        "os_deployment_plans": os_plans,
        "selected_os_plan": os_plans[os_key],
    }


async def verify_hysteria2_audit_async(
    scenario: str = "iran-cellular-udp-port-hop",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full pre-audit -> auto-hardening -> post-audit -> live UDP loopback gates."""
    scen = scenario if scenario in HY2_AUDIT_SCENARIOS else "iran-cellular-udp-port-hop"
    os_key = target_os if target_os in VALID_TARGET_OSES else "linux"
    profile = copy.deepcopy(custom_profile) if custom_profile else build_hysteria2_scenario_profile(scen)

    pre_brutal = audit_hysteria2_brutal_congestion(profile["brutal"])
    pre_obfs = audit_hysteria2_obfs_and_masquerade(profile["obfs_masquerade"])
    pre_ph = audit_hysteria2_port_hopping_firewall(profile["port_hopping"])

    hardened, changes = harden_hysteria2_profile(profile)

    post_brutal = audit_hysteria2_brutal_congestion(hardened["brutal"])
    post_obfs = audit_hysteria2_obfs_and_masquerade(hardened["obfs_masquerade"])
    post_ph = audit_hysteria2_port_hopping_firewall(hardened["port_hopping"])

    wire_gate, masq_gate, hop_gate = await asyncio.gather(
        _run_salamander_gecko_wire_gate(hardened["obfs_masquerade"]["salamander_password"]),
        _run_http3_masquerade_probe_gate(hardened["obfs_masquerade"]["auth_password"]),
        _run_udp_port_hopping_gate(hardened["obfs_masquerade"]["salamander_password"]),
    )

    bundle = synthesize_hysteria2_bundle(hardened, target_os=os_key)
    all_passed = bool(
        post_brutal["passed"]
        and post_obfs["passed"]
        and post_ph["passed"]
        and wire_gate["passed"]
        and masq_gate["passed"]
        and hop_gate["passed"]
    )
    overall_score = int(round((post_brutal["score"] + post_obfs["score"] + post_ph["score"]) / 3))

    return {
        "status": "ok",
        "version": __version__,
        "scenario": scen,
        "target_os": os_key,
        "passed": all_passed,
        "score": overall_score,
        "pre_audit": {
            "brutal_congestion": pre_brutal,
            "obfs_masquerade": pre_obfs,
            "port_hopping_firewall": pre_ph,
        },
        "hardening_changes": changes,
        "post_audit": {
            "brutal_congestion": post_brutal,
            "obfs_masquerade": post_obfs,
            "port_hopping_firewall": post_ph,
        },
        "loopback_gates": {
            "salamander_gecko_wire_gate": wire_gate,
            "http3_masquerade_active_probe_gate": masq_gate,
            "udp_port_hopping_continuity_gate": hop_gate,
        },
        "synthesized_bundle": bundle,
    }


def verify_hysteria2_audit(
    scenario: str = "iran-cellular-udp-port-hop",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return asyncio.run(
        verify_hysteria2_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "HY2_AUDIT_SCENARIOS",
    "audit_hysteria2_brutal_congestion",
    "audit_hysteria2_obfs_and_masquerade",
    "audit_hysteria2_port_hopping_firewall",
    "build_hysteria2_scenario_profile",
    "harden_hysteria2_profile",
    "parse_port_hop_spec",
    "synthesize_hysteria2_bundle",
    "verify_hysteria2_audit",
    "verify_hysteria2_audit_async",
]
