"""
Project KDN v2.80.0 — Adaptive Short-MTU DNS Tunnel & Multi-Domain Rotation
Optimizer (`kdn.carriers.dns_mtu_optimizer`)
===========================================================================

Grounded in 2026 field findings from national internet blackouts (where
domestic recursive resolvers silently drop DNS queries/responses exceeding
strict wire-length ceilings and rapidly block tunnel apex domains):

1. **Binary-Search DNS Wire-Length & EDNS0 Ceiling Prober**:
   Constructs real RFC 1035 wire-format DNS queries with Base32 cache-busted
   labels and binary-searches the exact maximum surviving QNAME wire length
   and EDNS0 response MTU against a live loopback or custom probe callback.
2. **Burn-Resistant Multi-Domain Rotation Pool (`DNSTunnelDomainPool`)**:
   Tracks per-domain health (`ACTIVE`, `DEGRADED`, `BLOCKED_SINKHOLE`,
   `BURNED_NXDOMAIN`), quarantines Iran `10.10.34.34-36` sinkholes and
   burned apex domains, and rotates active tunnel domains seamlessly.
3. **Cross-Platform Profile Synthesizer**:
   Emits tuned parameters for KDN VayDNS v2 / NoizDNS + Soar, Xray-core XDNS
   short-MTU mode, and Windows, Linux, and Rooted Android (`su`) deployments.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import socket
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from kdn import __version__


DNS_MTU_OPTIMIZER_VERSION = "2.80.0"
SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")
IRAN_SINKHOLE_IPS: Tuple[str, ...] = ("10.10.34.34", "10.10.34.35", "10.10.34.36")

# Preset blackout resolver scenarios modeled on 2026 field reports
DNS_MTU_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "iran-strict-short-mtu-68b": {
        "description": "Domestic recursive resolver silently drops DNS QNAMEs > 68 wire bytes and responses > 320B; primary domain sinkholed to 10.10.34.35.",
        "max_qname_wire_bytes": 68,
        "max_response_bytes": 320,
        "rtt_ms": 62.0,
        "blocked_domains": {"t1.cdn-metrics.example": "10.10.34.35"},
        "nxdomain_domains": set(),
    },
    "iran-moderate-101b-edns512": {
        "description": "ISP resolver enforces classic 101-byte QNAME clamp and 512-byte RFC 1035 UDP ceiling; one apex domain burned via NXDOMAIN.",
        "max_qname_wire_bytes": 101,
        "max_response_bytes": 512,
        "rtt_ms": 48.0,
        "blocked_domains": {},
        "nxdomain_domains": {"t1.cdn-metrics.example"},
    },
    "open-edns-1232b": {
        "description": "Clean recursive resolver supporting 200-byte QNAMEs and 1232-byte EDNS0 payloads with zero domain blocking.",
        "max_qname_wire_bytes": 200,
        "max_response_bytes": 1232,
        "rtt_ms": 24.0,
        "blocked_domains": {},
        "nxdomain_domains": set(),
    },
}


def encode_dns_qname(qname: str) -> bytes:
    """Encode a dotted domain name into RFC 1035 wire-format labels."""
    out = bytearray()
    for label in qname.strip(".").split("."):
        if not label:
            continue
        raw = label.encode("ascii")
        if len(raw) > 63:
            raise ValueError(f"DNS label exceeds 63 bytes: {len(raw)}")
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def build_dns_tunnel_query(
    apex_domain: str,
    target_qname_wire_bytes: int,
    *,
    txid: int = 0x4B44,
    qtype: int = 16,  # TXT
    edns0_udp_size: int = 512,
) -> Tuple[bytes, str, int]:
    """Build a valid RFC 1035 DNS query whose QNAME wire length matches target_qname_wire_bytes."""
    apex_clean = apex_domain.strip(".")
    apex_wire = encode_dns_qname(apex_clean)
    # Subtract apex wire length; reserve room for label length prefixes
    remaining = max(0, target_qname_wire_bytes - len(apex_wire))
    labels: List[str] = []
    seed = hashlib.sha256(f"{apex_clean}:{target_qname_wire_bytes}:{txid}".encode("ascii")).digest()
    b32_stream = base64.b32encode(seed * 8).decode("ascii").rstrip("=").lower()
    cursor = 0
    while remaining >= 2:
        chunk_len = min(50, remaining - 1)
        labels.append(b32_stream[cursor : cursor + chunk_len])
        cursor += chunk_len
        remaining -= chunk_len + 1

    full_qname = ".".join(labels + [apex_clean]) if labels else apex_clean
    qname_wire = encode_dns_qname(full_qname)

    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 1)
    question = qname_wire + struct.pack("!HH", qtype, 1)
    # OPT pseudo-RR (RFC 6891) advertising edns0_udp_size
    opt_rr = b"\x00" + struct.pack("!HHIH", 41, edns0_udp_size & 0xFFFF, 0, 0)
    packet = header + question + opt_rr
    return packet, full_qname, len(qname_wire)


def _extract_qname_from_query(packet: bytes) -> Tuple[str, int]:
    """Parse QNAME string and wire length from an RFC 1035 DNS query packet."""
    if len(packet) < 13:
        return "", 0
    idx = 12
    labels: List[str] = []
    while idx < len(packet):
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        labels.append(packet[idx : idx + length].decode("ascii", errors="ignore"))
        idx += length
    wire_len = idx - 12
    return ".".join(labels), wire_len


def _build_mock_dns_response(
    query: bytes,
    *,
    rcode: int = 0,
    sinkhole_ip: Optional[str] = None,
    txt_payload_len: int = 64,
) -> bytes:
    """Synthesize an RFC 1035 DNS response for loopback MTU probing."""
    txid = struct.unpack("!H", query[:2])[0]
    flags = 0x8180 | (rcode & 0x0F)
    # Extract question section
    idx = 12
    while idx < len(query) and query[idx] != 0:
        idx += 1 + query[idx]
    q_end = min(len(query), idx + 5)
    question = query[12:q_end]

    if rcode != 0:
        return struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0) + question

    if sinkhole_ip:
        rdata = socket.inet_aton(sinkhole_ip)
        answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 30, 4) + rdata
        return struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0) + question + answer

    # Build TXT answer up to txt_payload_len bytes
    chunks: List[bytes] = []
    rem = max(1, txt_payload_len)
    while rem > 0:
        n = min(200, rem)
        chunks.append(bytes([n]) + (b"k" * n))
        rem -= n
    rdata = b"".join(chunks)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 30, len(rdata)) + rdata
    return struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0) + question + answer


class _LoopbackMTUFilterDNSProtocol(asyncio.DatagramProtocol):
    """Local UDP/53 mock resolver simulating length-drop & sinkhole censorship."""

    def __init__(self, scenario: Dict[str, Any]) -> None:
        self.scenario = scenario
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if self.transport is None or len(data) < 12:
            return
        qname, qname_wire_len = _extract_qname_from_query(data)
        max_q = int(self.scenario.get("max_qname_wire_bytes", 101))
        max_r = int(self.scenario.get("max_response_bytes", 512))

        # Check blocked / sinkholed apex domains
        blocked_map: Dict[str, str] = self.scenario.get("blocked_domains", {})
        for apex, sink_ip in blocked_map.items():
            if qname == apex or qname.endswith("." + apex):
                resp = _build_mock_dns_response(data, rcode=0, sinkhole_ip=sink_ip)
                self.transport.sendto(resp, addr)
                return

        nx_set = self.scenario.get("nxdomain_domains", set())
        for apex in nx_set:
            if qname == apex or qname.endswith("." + apex):
                resp = _build_mock_dns_response(data, rcode=3)
                self.transport.sendto(resp, addr)
                return

        # Simulate silent drop if QNAME exceeds resolver wire-length filter
        if qname_wire_len > max_q:
            return

        # Extract requested EDNS0 UDP size from OPT RR if present
        edns_size = 512
        if len(data) >= 11:
            try:
                edns_size = struct.unpack("!H", data[-8:-6])[0]
            except Exception:
                edns_size = 512

        # Build response sized proportionally to requested EDNS0 size; drop if > max_r
        overhead = 12 + qname_wire_len + 4 + 20
        desired_txt = max(16, min(edns_size - overhead, 1000))
        resp = _build_mock_dns_response(data, rcode=0, txt_payload_len=desired_txt)
        if len(resp) > max_r:
            return
        self.transport.sendto(resp, addr)


@dataclass
class DomainHealth:
    domain: str
    status: str = "ACTIVE"  # ACTIVE | DEGRADED | BLOCKED_SINKHOLE | BURNED_NXDOMAIN
    sinkhole_hits: int = 0
    nxdomain_hits: int = 0
    timeout_hits: int = 0
    success_hits: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "domain": self.domain,
            "status": self.status,
            "sinkhole_hits": self.sinkhole_hits,
            "nxdomain_hits": self.nxdomain_hits,
            "timeout_hits": self.timeout_hits,
            "success_hits": self.success_hits,
        }


class DNSTunnelDomainPool:
    """Burn-resistant apex domain pool with automatic sinkhole/NXDOMAIN quarantine."""

    def __init__(self, domains: Sequence[str]) -> None:
        cleaned = [d.strip().lower().strip(".") for d in domains if d and d.strip()]
        if not cleaned:
            cleaned = [
                "t1.cdn-metrics.example",
                "t2.static-sync.example",
                "t3.edge-ntp.example",
            ]
        self._entries: Dict[str, DomainHealth] = {d: DomainHealth(domain=d) for d in cleaned}
        self._order: List[str] = list(cleaned)
        self._cursor: int = 0

    def record_success(self, domain: str) -> None:
        h = self._entries.get(domain)
        if h:
            h.success_hits += 1
            if h.status == "DEGRADED":
                h.status = "ACTIVE"

    def record_sinkhole(self, domain: str, ip: str) -> None:
        h = self._entries.get(domain)
        if h:
            h.sinkhole_hits += 1
            h.status = "BLOCKED_SINKHOLE"

    def record_nxdomain(self, domain: str) -> None:
        h = self._entries.get(domain)
        if h:
            h.nxdomain_hits += 1
            h.status = "BURNED_NXDOMAIN"

    def record_timeout(self, domain: str) -> None:
        h = self._entries.get(domain)
        if h:
            h.timeout_hits += 1
            if h.timeout_hits >= 2 and h.status == "ACTIVE":
                h.status = "DEGRADED"

    def active_domains(self) -> List[str]:
        return [d for d in self._order if self._entries[d].status in ("ACTIVE", "DEGRADED")]

    def next_active_domain(self) -> Optional[str]:
        avail = self.active_domains()
        if not avail:
            return None
        chosen = avail[self._cursor % len(avail)]
        self._cursor += 1
        return chosen

    def summary(self) -> Dict[str, Any]:
        return {
            "total_domains": len(self._order),
            "active_domains": self.active_domains(),
            "quarantined_domains": [
                d for d in self._order if self._entries[d].status in ("BLOCKED_SINKHOLE", "BURNED_NXDOMAIN")
            ],
            "domains": [self._entries[d].to_dict() for d in self._order],
        }


async def _send_udp_dns_probe(
    host: str,
    port: int,
    query: bytes,
    timeout_sec: float = 0.08,
) -> Optional[bytes]:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _ClientProto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Any) -> None:
            if not fut.done():
                fut.set_result(data)

    transport, _ = await loop.create_datagram_endpoint(
        _ClientProto,
        remote_addr=(host, port),
    )
    try:
        transport.sendto(query)
        return await asyncio.wait_for(fut, timeout=timeout_sec)
    except asyncio.TimeoutError:
        return None
    finally:
        transport.close()


def _inspect_dns_response(resp: bytes) -> Tuple[int, Optional[str]]:
    """Return (rcode, ipv4_if_a_record) from a raw DNS response."""
    if len(resp) < 12:
        return 2, None
    flags = struct.unpack("!H", resp[2:4])[0]
    rcode = flags & 0x0F
    ancount = struct.unpack("!H", resp[6:8])[0]
    if rcode != 0 or ancount == 0:
        return rcode, None
    # Skip question
    idx = 12
    while idx < len(resp) and resp[idx] != 0:
        idx += 1 + resp[idx]
    idx += 5
    # Check first answer for A record (type 1, rdlen 4)
    if idx + 12 <= len(resp):
        if resp[idx] & 0xC0 == 0xC0:
            idx += 2
        else:
            while idx < len(resp) and resp[idx] != 0:
                idx += 1 + resp[idx]
            idx += 1
        if idx + 10 <= len(resp):
            rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", resp[idx : idx + 10])
            idx += 10
            if rtype == 1 and rdlen == 4 and idx + 4 <= len(resp):
                ip = socket.inet_ntoa(resp[idx : idx + 4])
                return rcode, ip
    return rcode, None


def synthesize_dns_mtu_profile(
    *,
    safe_qname_wire_bytes: int,
    safe_response_bytes: int,
    active_domains: Sequence[str],
    target_os: str = "linux",
    rtt_ms: float = 50.0,
) -> Dict[str, Any]:
    """Compile tuned VayDNS/NoizDNS, Xray XDNS, and OS-specific DNS tunnel configs."""
    os_norm = (target_os or "linux").strip().lower()
    if safe_qname_wire_bytes <= 72:
        profile_tier = "xdns-ultra-short-mtu"
        recommended_rr_types = ["TXT", "CNAME", "AAAA"]
        target_qps = 8
    elif safe_qname_wire_bytes <= 110:
        profile_tier = "vaydns-short-mtu"
        recommended_rr_types = ["TXT", "CAA", "SRV", "AAAA"]
        target_qps = 14
    else:
        profile_tier = "vaydns-standard-edns"
        recommended_rr_types = ["TXT", "CAA", "SRV", "MX", "NULL"]
        target_qps = 22

    # Base32 encodes 5 bits per char (0.625 bytes/char); reserve ~26B for apex + labels
    usable_qname_chars = max(12, safe_qname_wire_bytes - 26)
    upstream_payload_bytes = max(8, int(usable_qname_chars * 5 // 8))
    downstream_payload_bytes = max(64, safe_response_bytes - 96)
    estimated_downstream_kbps = round((downstream_payload_bytes * target_qps * 8) / 1000.0, 2)

    if os_norm == "windows":
        os_plan = {
            "target_os": "windows",
            "dns_pinning": "Add-DnsClientNrptRule -Namespace '.kdn' -NameServers '127.0.0.1'",
            "firewall_guard": "Block outbound UDP/53 except KDN stub process; allow TCP/53 Soar fallback.",
        }
    elif os_norm == "android-root":
        os_plan = {
            "target_os": "android-root",
            "dns_pinning": "iptables -t nat -I OUTPUT -m owner ! --uid-owner 10250 -p udp --dport 53 -j REDIRECT --to-ports 1053",
            "firewall_guard": "Disable Android Private DNS (DoT:853) and apply ip rule pref 9000 netd bypass.",
        }
    else:
        os_plan = {
            "target_os": "linux",
            "dns_pinning": "nft add rule inet kdn_dns output meta skuid != kdn udp dport 53 redirect to :1053",
            "firewall_guard": "Pin /etc/resolv.conf to 127.0.0.1 and allow Soar RFC 1035 TCP/53 fallback.",
        }

    return {
        "profile_tier": profile_tier,
        "safe_qname_wire_bytes": safe_qname_wire_bytes,
        "safe_edns0_response_bytes": safe_response_bytes,
        "upstream_payload_bytes_per_query": upstream_payload_bytes,
        "downstream_payload_bytes_per_reply": downstream_payload_bytes,
        "recommended_target_qps": target_qps,
        "estimated_downstream_kbps": estimated_downstream_kbps,
        "estimated_rtt_ms": rtt_ms,
        "vaydns_config": {
            "max_qname_bytes": safe_qname_wire_bytes,
            "edns0_udp_size": safe_response_bytes,
            "rr_types": recommended_rr_types,
            "tcp_fallback_soar": safe_response_bytes < 400,
            "active_domain_pool": list(active_domains),
        },
        "xray_xdns_hint": {
            "protocol": "xdns",
            "mtu": upstream_payload_bytes,
            "edns0_payload": safe_response_bytes,
            "domains": list(active_domains),
        },
        "os_deployment_plan": os_plan,
    }


async def optimize_dns_mtu_async(
    *,
    scenario: str = "iran-strict-short-mtu-68b",
    domains: Optional[Sequence[str]] = None,
    target_os: str = "linux",
    min_qname_bytes: int = 36,
    max_qname_bytes: int = 220,
) -> Dict[str, Any]:
    """Run live loopback binary-search DNS MTU probing & domain quarantine."""
    sc_name = scenario if scenario in DNS_MTU_SCENARIOS else "iran-strict-short-mtu-68b"
    sc = DNS_MTU_SCENARIOS[sc_name]
    pool = DNSTunnelDomainPool(
        domains
        or (
            "t1.cdn-metrics.example",
            "t2.static-sync.example",
            "t3.edge-ntp.example",
        )
    )

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        lambda: _LoopbackMTUFilterDNSProtocol(sc),
        local_addr=("127.0.0.1", 0),
    )
    port = transport.get_extra_info("sockname")[1]

    probe_log: List[Dict[str, Any]] = []
    try:
        # Step 1: Audit every apex domain for Iran sinkhole / NXDOMAIN burn
        for dom in list(pool._order):
            pkt, _, qlen = build_dns_tunnel_query(dom, max(min_qname_bytes, len(encode_dns_qname(dom)) + 8))
            resp = await _send_udp_dns_probe("127.0.0.1", port, pkt)
            if resp is None:
                pool.record_timeout(dom)
                probe_log.append({"stage": "domain_audit", "domain": dom, "result": "timeout"})
                continue
            rcode, ip = _inspect_dns_response(resp)
            if ip in IRAN_SINKHOLE_IPS:
                pool.record_sinkhole(dom, ip)
                probe_log.append({"stage": "domain_audit", "domain": dom, "result": f"sinkhole:{ip}"})
            elif rcode == 3:
                pool.record_nxdomain(dom)
                probe_log.append({"stage": "domain_audit", "domain": dom, "result": "nxdomain_burned"})
            elif rcode == 0:
                pool.record_success(dom)
                probe_log.append({"stage": "domain_audit", "domain": dom, "result": "healthy"})
            else:
                pool.record_timeout(dom)
                probe_log.append({"stage": "domain_audit", "domain": dom, "result": f"rcode:{rcode}"})

        probe_domain = pool.next_active_domain()
        if not probe_domain:
            return {
                "ok": False,
                "version": DNS_MTU_OPTIMIZER_VERSION,
                "package_version": __version__,
                "scenario": sc_name,
                "error": "All candidate DNS tunnel domains were quarantined (sinkholed or NXDOMAIN).",
                "domain_pool": pool.summary(),
                "probe_log": probe_log,
            }

        # Step 2: Binary search maximum surviving QNAME wire length
        apex_floor = len(encode_dns_qname(probe_domain)) + 4
        lo = max(min_qname_bytes, apex_floor)
        hi = max(lo, max_qname_bytes)
        best_qname = lo
        while lo <= hi:
            mid = (lo + hi) // 2
            pkt, _, actual_wire = build_dns_tunnel_query(probe_domain, mid, edns0_udp_size=256)
            resp = await _send_udp_dns_probe("127.0.0.1", port, pkt)
            survived = resp is not None and _inspect_dns_response(resp)[0] == 0
            probe_log.append(
                {"stage": "qname_bsearch", "target_bytes": mid, "actual_wire_bytes": actual_wire, "survived": survived}
            )
            if survived:
                best_qname = max(best_qname, actual_wire)
                lo = mid + 1
            else:
                hi = mid - 1

        # Step 3: Probe EDNS0 UDP response ceiling
        edns_candidates = [256, 320, 400, 512, 768, 1024, 1232]
        best_resp = 256
        for cand in edns_candidates:
            pkt, _, _ = build_dns_tunnel_query(probe_domain, best_qname, edns0_udp_size=cand)
            resp = await _send_udp_dns_probe("127.0.0.1", port, pkt)
            survived = resp is not None and _inspect_dns_response(resp)[0] == 0
            probe_log.append({"stage": "edns0_probe", "edns0_bytes": cand, "survived": survived})
            if survived:
                best_resp = cand
            else:
                break
    finally:
        transport.close()

    profile = synthesize_dns_mtu_profile(
        safe_qname_wire_bytes=best_qname,
        safe_response_bytes=best_resp,
        active_domains=pool.active_domains(),
        target_os=target_os,
        rtt_ms=float(sc.get("rtt_ms", 50.0)),
    )

    return {
        "ok": True,
        "version": DNS_MTU_OPTIMIZER_VERSION,
        "package_version": __version__,
        "evidence_type": "local_dns_mtu_loopback_probe",
        "scenario": sc_name,
        "scenario_description": sc["description"],
        "target_os": target_os,
        "discovered_safe_qname_wire_bytes": best_qname,
        "discovered_safe_edns0_bytes": best_resp,
        "domain_pool": pool.summary(),
        "recommended_profile": profile,
        "probe_steps": len(probe_log),
        "probe_log": probe_log,
    }


def optimize_dns_mtu(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper around `optimize_dns_mtu_async`."""
    return asyncio.run(optimize_dns_mtu_async(**kwargs))


__all__ = [
    "DNS_MTU_OPTIMIZER_VERSION",
    "DNS_MTU_SCENARIOS",
    "IRAN_SINKHOLE_IPS",
    "SUPPORTED_TARGET_OS",
    "DNSTunnelDomainPool",
    "DomainHealth",
    "build_dns_tunnel_query",
    "encode_dns_qname",
    "optimize_dns_mtu",
    "optimize_dns_mtu_async",
    "synthesize_dns_mtu_profile",
]
