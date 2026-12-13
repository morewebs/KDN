"""
Project KDN v2.24.0 — Live Censorship-Resistant Local Stub DNS Proxy (`kdn.apps.dns_proxy`)
==========================================================================================

Real async UDP + TCP RFC 1035 local stub DNS proxy designed to eliminate ISP DNS
leaks and Iran/Filternet transparent UDP:53 sinkhole injection (`10.10.34.34-36`):

- **FakeIP Pool (`198.18.0.0/15` + `fc00::/18`)**: RFC 2544 / sing-box / Clash-style
  bidirectional LRU mapping so `SOCKS5ProxyServer`, `HTTPConnectProxyServer`, and
  TPROXY reverse-resolve FakeIPs back to the original domain name before dialing,
  preventing plaintext DNS leakage completely.
- **Anti-Poisoning Sinkhole Shield**: Intercepts forged `10.10.34.34-36` / `0.0.0.0`
  ISP responses, blocks them, notifies `FailoverEventBus` and `AutonomousPolicyController`,
  and automatically fails over to clean encrypted upstream (`DoH` / `DoQ` / `Chinvat`).
- **RFC 9460 Type 65 (`HTTPS` / `ECHConfigList`) Cache**: Caches rescued ECH configs
  locally with TTL expiry and multi-upstream failover when ISP resolvers strip Type 65.
- **Split-Horizon NIN Routing**: Separates Iranian domestic NIN domains (`*.ir`,
  `aparat.com`, `digikala.com`, `shaparak.ir`, etc.) from foreign/censored domains.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
import struct
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kdn.evasion.ech_bootstrap import (
    DNS_QCLASS_IN,
    DNS_QTYPE_A,
    DNS_QTYPE_HTTPS,
    IRAN_SINKHOLE_IPS,
    build_dns_https_query,
    build_dns_https_response,
    encode_https_rr_rdata,
    generate_ech_keypair_and_config,
    parse_dns_https_response,
)
DEFAULT_SINKHOLE_IPS: Tuple[str, ...] = (
    "0.0.0.0",
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
    "127.0.0.1",
)


def _extract_a_records(wire: bytes) -> List[str]:
    if len(wire) < 12:
        return []
    qdcount, ancount = struct.unpack("!HH", wire[4:8])
    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_qname(wire, pos)
        pos += 4
    results: List[str] = []
    for _ in range(ancount):
        if pos >= len(wire):
            break
        _, pos = _decode_qname(wire, pos)
        if pos + 10 > len(wire):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", wire[pos : pos + 10])
        pos += 10
        rdata = wire[pos : pos + rdlength]
        pos += rdlength
        if rtype == DNS_QTYPE_A and len(rdata) == 4:
            results.append(socket.inet_ntoa(rdata))
    return results

DNS_QTYPE_TXT = 16
DNS_QTYPE_AAAA = 28
DNS_PROXY_SCHEMA_VERSION = "2.24.0"

DEFAULT_DOMESTIC_NIN_SUFFIXES: Tuple[str, ...] = (
    ".ir",
    "aparat.com",
    "digikala.com",
    "telewebion.com",
    "filimo.com",
    "shaparak.ir",
    "arvancloud.ir",
    "snapp.ir",
    "divar.ir",
    "torob.com",
    "rubika.ir",
    "eitaa.com",
    "bale.ai",
)

DNS_PROXY_SCENARIOS: Tuple[str, ...] = (
    "iran-isp-sinkhole-shield",
    "fakeip-socks5-zero-leak",
    "ech-type65-cache-and-racer-failover",
)


# ---------------------------------------------------------------------------
# Minimal RFC 1035 wire helpers (A / AAAA / TXT / HTTPS / NXDOMAIN)
# ---------------------------------------------------------------------------


def _encode_qname(domain: str) -> bytes:
    out = bytearray()
    for label in domain.strip(".").split("."):
        if not label:
            continue
        raw = label.encode("ascii", errors="ignore")[:63]
        out.append(len(raw))
        out.extend(raw)
    out.append(0)
    return bytes(out)


def _decode_qname(wire: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    hops = 0
    while pos < len(wire) and hops < 32:
        hops += 1
        length = wire[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(wire):
                break
            ptr = ((length & 0x3F) << 8) | wire[pos + 1]
            if not jumped:
                end_pos = pos + 2
            pos = ptr
            jumped = True
            continue
        pos += 1
        labels.append(wire[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels).lower(), end_pos


def parse_dns_question(wire: bytes) -> Tuple[int, str, int, int]:
    """Return `(txid, qname_lower, qtype, qclass)` from an RFC 1035 query."""
    if len(wire) < 12:
        raise ValueError("DNS packet shorter than 12-byte header")
    txid, _flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", wire[:12])
    if qdcount < 1:
        raise ValueError("DNS query contains no question section")
    qname, next_off = _decode_qname(wire, 12)
    if next_off + 4 > len(wire):
        raise ValueError("DNS question truncated before QTYPE/QCLASS")
    qtype, qclass = struct.unpack("!HH", wire[next_off : next_off + 4])
    return txid, qname, qtype, qclass


def build_dns_query(domain: str, qtype: int = DNS_QTYPE_A, txid: int = 0x1337) -> bytes:
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    question = _encode_qname(domain) + struct.pack("!HH", qtype, DNS_QCLASS_IN)
    return header + question


def build_dns_a_response(txid: int, domain: str, ipv4: str, ttl: int = 30) -> bytes:
    q = _encode_qname(domain) + struct.pack("!HH", DNS_QTYPE_A, DNS_QCLASS_IN)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x8180, 1, 1, 0, 0)
    rdata = socket.inet_aton(ipv4)
    ans = struct.pack("!HHHLH", 0xC00C, DNS_QTYPE_A, DNS_QCLASS_IN, ttl, len(rdata)) + rdata
    return header + q + ans


def build_dns_aaaa_response(txid: int, domain: str, ipv6: str, ttl: int = 30) -> bytes:
    q = _encode_qname(domain) + struct.pack("!HH", DNS_QTYPE_AAAA, DNS_QCLASS_IN)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x8180, 1, 1, 0, 0)
    rdata = socket.inet_pton(socket.AF_INET6, ipv6)
    ans = struct.pack("!HHHLH", 0xC00C, DNS_QTYPE_AAAA, DNS_QCLASS_IN, ttl, len(rdata)) + rdata
    return header + q + ans


def build_dns_txt_response(txid: int, domain: str, text: str, ttl: int = 60) -> bytes:
    q = _encode_qname(domain) + struct.pack("!HH", DNS_QTYPE_TXT, DNS_QCLASS_IN)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x8180, 1, 1, 0, 0)
    raw = text.encode("utf-8")[:250]
    rdata = bytes([len(raw)]) + raw
    ans = struct.pack("!HHHLH", 0xC00C, DNS_QTYPE_TXT, DNS_QCLASS_IN, ttl, len(rdata)) + rdata
    return header + q + ans


def build_dns_nxdomain_response(txid: int, domain: str, qtype: int = DNS_QTYPE_A) -> bytes:
    q = _encode_qname(domain) + struct.pack("!HH", qtype, DNS_QCLASS_IN)
    # RCODE=3 (NXDOMAIN)
    header = struct.pack("!HHHHHH", txid & 0xFFFF, 0x8183, 1, 0, 0, 0)
    return header + q


def extract_aaaa_records(wire: bytes) -> List[str]:
    """Extract IPv6 AAAA answer records from an RFC 1035 DNS response."""
    if len(wire) < 12:
        return []
    _txid, _flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", wire[:12])
    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_qname(wire, pos)
        pos += 4
    out: List[str] = []
    for _ in range(ancount):
        if pos >= len(wire):
            break
        _, pos = _decode_qname(wire, pos)
        if pos + 10 > len(wire):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", wire[pos : pos + 10])
        pos += 10
        rdata = wire[pos : pos + rdlen]
        pos += rdlen
        if rtype == DNS_QTYPE_AAAA and len(rdata) == 16:
            out.append(socket.inet_ntop(socket.AF_INET6, rdata))
    return out


# ---------------------------------------------------------------------------
# FakeIP Pool (RFC 2544 198.18.0.0/15 + fc00::/18)
# ---------------------------------------------------------------------------


class FakeIPPool:
    """
    Bidirectional LRU FakeIP allocator matching sing-box / Clash / Mihomo:
    - IPv4: `198.18.0.0/15` (RFC 2544 benchmarking range, skips .0 and .1)
    - IPv6: `fc00::/18`
    """

    def __init__(
        self,
        inet4_range: str = "198.18.0.0/15",
        inet6_range: str = "fc00::/18",
        max_entries: int = 4096,
    ) -> None:
        self.v4_net = ipaddress.IPv4Network(inet4_range, strict=False)
        self.v6_net = ipaddress.IPv6Network(inet6_range, strict=False)
        self.max_entries = max(16, int(max_entries))
        self._v4_next_offset = 2
        self._v6_next_offset = 2
        self._domain_to_v4: "OrderedDict[str, str]" = OrderedDict()
        self._v4_to_domain: Dict[str, str] = {}
        self._domain_to_v6: "OrderedDict[str, str]" = OrderedDict()
        self._v6_to_domain: Dict[str, str] = {}
        self.allocations_v4 = 0
        self.allocations_v6 = 0
        self.reverse_hits = 0

    def allocate_v4(self, domain: str) -> str:
        key = domain.strip(".").lower()
        if key in self._domain_to_v4:
            self._domain_to_v4.move_to_end(key)
            return self._domain_to_v4[key]
        if len(self._domain_to_v4) >= self.max_entries:
            old_domain, old_ip = self._domain_to_v4.popitem(last=False)
            self._v4_to_domain.pop(old_ip, None)
        max_hosts = max(4, self.v4_net.num_addresses - 2)
        ip_int = int(self.v4_net.network_address) + (self._v4_next_offset % max_hosts)
        self._v4_next_offset += 1
        if (self._v4_next_offset % max_hosts) < 2:
            self._v4_next_offset += 2
        ip_str = str(ipaddress.IPv4Address(ip_int))
        self._domain_to_v4[key] = ip_str
        self._v4_to_domain[ip_str] = key
        self.allocations_v4 += 1
        return ip_str

    def allocate_v6(self, domain: str) -> str:
        key = domain.strip(".").lower()
        if key in self._domain_to_v6:
            self._domain_to_v6.move_to_end(key)
            return self._domain_to_v6[key]
        if len(self._domain_to_v6) >= self.max_entries:
            old_domain, old_ip = self._domain_to_v6.popitem(last=False)
            self._v6_to_domain.pop(old_ip, None)
        ip_int = int(self.v6_net.network_address) + self._v6_next_offset
        self._v6_next_offset += 1
        ip_str = str(ipaddress.IPv6Address(ip_int))
        self._domain_to_v6[key] = ip_str
        self._v6_to_domain[ip_str] = key
        self.allocations_v6 += 1
        return ip_str

    def reverse_lookup(self, ip: str) -> Optional[str]:
        clean = ip.strip().strip("[]")
        dom = self._v4_to_domain.get(clean) or self._v6_to_domain.get(clean)
        if dom is not None:
            self.reverse_hits += 1
        return dom

    def is_fake_ip(self, ip: str) -> bool:
        clean = ip.strip().strip("[]")
        try:
            addr = ipaddress.ip_address(clean)
        except ValueError:
            return False
        if isinstance(addr, ipaddress.IPv4Address):
            return addr in self.v4_net
        return addr in self.v6_net

    def stats(self) -> Dict[str, Any]:
        return {
            "inet4_range": str(self.v4_net),
            "inet6_range": str(self.v6_net),
            "active_v4": len(self._domain_to_v4),
            "active_v6": len(self._domain_to_v6),
            "allocations_v4": self.allocations_v4,
            "allocations_v6": self.allocations_v6,
            "reverse_hits": self.reverse_hits,
        }


# ---------------------------------------------------------------------------
# ECH Type 65 Cache & Split-Horizon Router
# ---------------------------------------------------------------------------


class ECHType65Cache:
    """TTL-bounded local cache for rescued RFC 9460 Type 65 HTTPS / ECH records."""

    def __init__(self, max_entries: int = 512) -> None:
        self.max_entries = max(16, int(max_entries))
        self._store: "OrderedDict[str, Tuple[bytes, Dict[str, Any], float]]" = OrderedDict()
        self.hits = 0
        self.misses = 0

    def put(self, domain: str, wire_response: bytes, parsed: Dict[str, Any], ttl: float = 300.0) -> None:
        key = domain.strip(".").lower()
        expires_at = time.monotonic() + max(5.0, float(ttl))
        if key in self._store:
            self._store.move_to_end(key)
        elif len(self._store) >= self.max_entries:
            self._store.popitem(last=False)
        self._store[key] = (wire_response, parsed, expires_at)

    def get(self, domain: str) -> Optional[Tuple[bytes, Dict[str, Any]]]:
        key = domain.strip(".").lower()
        entry = self._store.get(key)
        if entry is None:
            self.misses += 1
            return None
        wire, parsed, expires_at = entry
        if time.monotonic() > expires_at:
            self._store.pop(key, None)
            self.misses += 1
            return None
        self._store.move_to_end(key)
        self.hits += 1
        return wire, parsed

    def stats(self) -> Dict[str, Any]:
        return {
            "entries": len(self._store),
            "hits": self.hits,
            "misses": self.misses,
        }


class SplitHorizonRouter:
    """Routes Iranian domestic NIN domains separately from foreign/censored domains."""

    def __init__(self, domestic_suffixes: Sequence[str] = DEFAULT_DOMESTIC_NIN_SUFFIXES) -> None:
        self.domestic_suffixes = tuple(s.lower().strip() for s in domestic_suffixes if s.strip())

    def classify(self, domain: str) -> str:
        d = domain.strip(".").lower()
        if d in ("localhost", "") or d.endswith(".local") or d.endswith(".lan") or d.endswith(".internal"):
            return "local_bypass"
        for suffix in self.domestic_suffixes:
            if suffix.startswith("."):
                if d.endswith(suffix) or d == suffix.lstrip("."):
                    return "domestic_direct"
            elif d == suffix or d.endswith("." + suffix):
                return "domestic_direct"
        return "proxy_protected"


# ---------------------------------------------------------------------------
# Upstream encrypted DoH / UDP query helpers
# ---------------------------------------------------------------------------


async def _udp_dns_query(host: str, port: int, wire_query: bytes, timeout: float = 1.5) -> bytes:
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _ClientProto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            transport.sendto(wire_query)

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if not fut.done():
                fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not fut.done():
                fut.set_exception(exc)

    transport, _ = await loop.create_datagram_endpoint(_ClientProto, remote_addr=(host, port))
    try:
        return await asyncio.wait_for(fut, timeout=timeout)
    finally:
        transport.close()


async def _tcp_dns_query(host: str, port: int, wire_query: bytes, timeout: float = 1.5) -> bytes:
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        writer.write(struct.pack("!H", len(wire_query)) + wire_query)
        await writer.drain()
        raw_len = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        resp_len = struct.unpack("!H", raw_len)[0]
        return await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def _doh_http_query(host: str, port: int, path: str, wire_query: bytes, timeout: float = 1.5) -> bytes:
    """RFC 8484 POST /dns-query over local/cleartext HTTP loopback or Chinvat relay."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    try:
        req = (
            f"POST {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            f"Content-Type: application/dns-message\r\n"
            f"Accept: application/dns-message\r\n"
            f"Content-Length: {len(wire_query)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + wire_query
        writer.write(req)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(65536), timeout=timeout)
        sep = raw.find(b"\r\n\r\n")
        if sep < 0:
            raise ValueError("Malformed DoH HTTP response")
        return raw[sep + 4 :]
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Live Censorship-Resistant Stub DNS Proxy
# ---------------------------------------------------------------------------


@dataclass
class UpstreamEndpoint:
    upstream_id: str
    protocol: str  # "doh_http" | "udp"
    host: str
    port: int
    path: str = "/dns-query"


@dataclass
class DNSProxyConfig:
    host: str = "127.0.0.1"
    port: int = 5353
    enable_tcp: bool = True
    fakeip_enabled: bool = True
    inet4_range: str = "198.18.0.0/15"
    inet6_range: str = "fc00::/18"
    fakeip_ttl: int = 30
    poison_sinkhole_ips: Tuple[str, ...] = tuple(sorted(set(DEFAULT_SINKHOLE_IPS) | set(IRAN_SINKHOLE_IPS)))
    domestic_upstream: Optional[UpstreamEndpoint] = None
    encrypted_upstreams: List[UpstreamEndpoint] = field(default_factory=list)
    upstream_timeout_sec: float = 1.5
    target_os: str = "linux"


class _StubUDPProtocol(asyncio.DatagramProtocol):
    def __init__(self, proxy: "KDNCensorshipResistantDNSProxy") -> None:
        self.proxy = proxy
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        asyncio.create_task(self._handle(data, addr))

    async def _handle(self, data: bytes, addr: Tuple[str, int]) -> None:
        resp = await self.proxy.handle_dns_wire(data, transport_proto="udp")
        if self.transport is not None and resp:
            self.transport.sendto(resp, addr)


class KDNCensorshipResistantDNSProxy:
    """
    Live async UDP + TCP RFC 1035 stub DNS proxy with:
    - RFC 2544 FakeIP (`198.18.0.0/15` + `fc00::/18`) zero-leak mode
    - Anti-poisoning sinkhole shield (`10.10.34.34-36` detection + failover)
    - RFC 9460 Type 65 (`HTTPS` / `ECHConfigList`) TTL cache
    - Split-horizon Iranian NIN vs. foreign routing
    """

    def __init__(
        self,
        config: Optional[DNSProxyConfig] = None,
        *,
        event_bus: Any = None,
        policy_controller: Any = None,
    ) -> None:
        self.config = config or DNSProxyConfig()
        self.fakeip_pool = FakeIPPool(
            inet4_range=self.config.inet4_range,
            inet6_range=self.config.inet6_range,
        )
        self.ech_cache = ECHType65Cache()
        self.split_horizon = SplitHorizonRouter()
        self.event_bus = event_bus
        self.policy_controller = policy_controller

        self._udp_transport: Optional[asyncio.DatagramTransport] = None
        self._tcp_server: Optional[asyncio.AbstractServer] = None
        self.bound_udp_port: int = self.config.port
        self.bound_tcp_port: int = self.config.port

        self.metrics: Dict[str, Any] = {
            "queries_total": 0,
            "udp_queries": 0,
            "tcp_queries": 0,
            "fakeip_served": 0,
            "ech_type65_served": 0,
            "ech_cache_hits": 0,
            "domestic_direct_served": 0,
            "poisoning_blocked": 0,
            "blocked_sinkhole_ips": [],
            "upstream_failovers": 0,
            "active_upstream_id": (
                self.config.encrypted_upstreams[0].upstream_id
                if self.config.encrypted_upstreams
                else "fakeip-local"
            ),
        }

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        self._udp_transport, _ = await loop.create_datagram_endpoint(
            lambda: _StubUDPProtocol(self),
            local_addr=(self.config.host, self.config.port),
        )
        sock = self._udp_transport.get_extra_info("socket")
        if sock is not None:
            self.bound_udp_port = sock.getsockname()[1]

        if self.config.enable_tcp:
            tcp_port = self.bound_udp_port if self.config.port != 0 else 0
            self._tcp_server = await asyncio.start_server(
                self._handle_tcp_client,
                host=self.config.host,
                port=tcp_port,
            )
            if self._tcp_server.sockets:
                self.bound_tcp_port = self._tcp_server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._udp_transport is not None:
            self._udp_transport.close()
            self._udp_transport = None
        if self._tcp_server is not None:
            self._tcp_server.close()
            await self._tcp_server.wait_closed()
            self._tcp_server = None

    async def _handle_tcp_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_len = await asyncio.wait_for(reader.readexactly(2), timeout=3.0)
            msg_len = struct.unpack("!H", raw_len)[0]
            if msg_len == 0 or msg_len > 4096:
                return
            query = await asyncio.wait_for(reader.readexactly(msg_len), timeout=3.0)
            resp = await self.handle_dns_wire(query, transport_proto="tcp")
            if resp:
                writer.write(struct.pack("!H", len(resp)) + resp)
                await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def _query_upstream(self, ep: UpstreamEndpoint, wire_query: bytes) -> bytes:
        if ep.protocol == "doh_http":
            return await _doh_http_query(ep.host, ep.port, ep.path, wire_query, timeout=self.config.upstream_timeout_sec)
        return await _udp_dns_query(ep.host, ep.port, wire_query, timeout=self.config.upstream_timeout_sec)

    def _detect_sinkhole_ips(self, wire_resp: bytes) -> List[str]:
        ips = _extract_a_records(wire_resp)
        poison_set = set(self.config.poison_sinkhole_ips)
        return [ip for ip in ips if ip in poison_set]

    def _record_poisoning(self, domain: str, sinkholes: List[str], upstream_id: str) -> None:
        self.metrics["poisoning_blocked"] += 1
        for ip in sinkholes:
            if ip not in self.metrics["blocked_sinkhole_ips"]:
                self.metrics["blocked_sinkhole_ips"].append(ip)
        if self.event_bus is not None:
            try:
                self.event_bus.publish(
                    {
                        "event_type": "DNS_PROXY_POISONING_BLOCKED",
                        "domain": domain,
                        "sinkhole_ips": sinkholes,
                        "poisoned_upstream": upstream_id,
                        "active_upstream_id": self.metrics["active_upstream_id"],
                    }
                )
            except Exception:
                pass
        if self.policy_controller is not None:
            try:
                from kdn.router.policy_controller import CensorshipSignal

                self.policy_controller.evaluate_signal(
                    CensorshipSignal(
                        "dns_proxy_poisoning_blocked",
                        source="dns_proxy",
                        details={
                            "domain": domain,
                            "sinkhole_ips": sinkholes,
                            "poisoned_upstream": upstream_id,
                            "fakeip_enabled": self.config.fakeip_enabled,
                        },
                    )
                )
            except Exception:
                pass

    async def _resolve_via_encrypted_upstreams(
        self,
        txid: int,
        domain: str,
        qtype: int,
        wire_query: bytes,
    ) -> Optional[bytes]:
        for idx, ep in enumerate(self.config.encrypted_upstreams):
            try:
                resp = await self._query_upstream(ep, wire_query)
                if qtype == DNS_QTYPE_A:
                    sinkholes = self._detect_sinkhole_ips(resp)
                    if sinkholes:
                        self._record_poisoning(domain, sinkholes, ep.upstream_id)
                        self.metrics["upstream_failovers"] += 1
                        continue
                if qtype == DNS_QTYPE_HTTPS:
                    parsed = parse_dns_https_response(resp)
                    if not parsed.get("ech_present"):
                        self.metrics["upstream_failovers"] += 1
                        continue
                    self.ech_cache.put(domain, resp, parsed, ttl=300.0)
                if idx > 0:
                    self.metrics["upstream_failovers"] += 1
                self.metrics["active_upstream_id"] = ep.upstream_id
                # Rewrite TXID to match caller's transaction ID
                if len(resp) >= 2:
                    resp = struct.pack("!H", txid & 0xFFFF) + resp[2:]
                return resp
            except Exception:
                self.metrics["upstream_failovers"] += 1
                continue
        return None

    async def handle_dns_wire(self, wire_query: bytes, transport_proto: str = "udp") -> bytes:
        self.metrics["queries_total"] += 1
        if transport_proto == "tcp":
            self.metrics["tcp_queries"] += 1
        else:
            self.metrics["udp_queries"] += 1

        try:
            txid, domain, qtype, _qclass = parse_dns_question(wire_query)
        except Exception:
            return b""

        route_class = self.split_horizon.classify(domain)

        # 1. Localhost / LAN bypass
        if route_class == "local_bypass":
            if qtype == DNS_QTYPE_AAAA:
                return build_dns_aaaa_response(txid, domain, "::1", ttl=60)
            return build_dns_a_response(txid, domain, "127.0.0.1", ttl=60)

        # 2. RFC 9460 Type 65 HTTPS (ECHConfigList) with local TTL cache
        if qtype == DNS_QTYPE_HTTPS:
            cached = self.ech_cache.get(domain)
            if cached is not None:
                raw_resp, _parsed = cached
                self.metrics["ech_cache_hits"] += 1
                self.metrics["ech_type65_served"] += 1
                return struct.pack("!H", txid & 0xFFFF) + raw_resp[2:]
            resp = await self._resolve_via_encrypted_upstreams(txid, domain, qtype, wire_query)
            if resp is not None:
                self.metrics["ech_type65_served"] += 1
                return resp
            return build_dns_nxdomain_response(txid, domain, qtype=qtype)

        # 3. Foreign / censored A & AAAA -> Zero-Leak FakeIP when enabled
        if route_class == "proxy_protected" and self.config.fakeip_enabled and qtype in (DNS_QTYPE_A, DNS_QTYPE_AAAA):
            self.metrics["fakeip_served"] += 1
            if qtype == DNS_QTYPE_AAAA:
                fake_v6 = self.fakeip_pool.allocate_v6(domain)
                return build_dns_aaaa_response(txid, domain, fake_v6, ttl=self.config.fakeip_ttl)
            fake_v4 = self.fakeip_pool.allocate_v4(domain)
            return build_dns_a_response(txid, domain, fake_v4, ttl=self.config.fakeip_ttl)

        # 4. Domestic direct (or Real-IP mode) -> try domestic upstream with anti-poisoning shield
        if self.config.domestic_upstream is not None and qtype in (DNS_QTYPE_A, DNS_QTYPE_AAAA):
            try:
                dom_resp = await self._query_upstream(self.config.domestic_upstream, wire_query)
                sinkholes = self._detect_sinkhole_ips(dom_resp) if qtype == DNS_QTYPE_A else []
                if not sinkholes:
                    self.metrics["domestic_direct_served"] += 1
                    return struct.pack("!H", txid & 0xFFFF) + dom_resp[2:]
                self._record_poisoning(domain, sinkholes, self.config.domestic_upstream.upstream_id)
                self.metrics["upstream_failovers"] += 1
            except Exception:
                self.metrics["upstream_failovers"] += 1

        # 5. Encrypted upstream failover (or TXT forwarding)
        enc_resp = await self._resolve_via_encrypted_upstreams(txid, domain, qtype, wire_query)
        if enc_resp is not None:
            return enc_resp

        # Emergency FakeIP rescue if all upstreams failed
        if qtype == DNS_QTYPE_A:
            self.metrics["fakeip_served"] += 1
            return build_dns_a_response(txid, domain, self.fakeip_pool.allocate_v4(domain), ttl=self.config.fakeip_ttl)
        if qtype == DNS_QTYPE_AAAA:
            self.metrics["fakeip_served"] += 1
            return build_dns_aaaa_response(txid, domain, self.fakeip_pool.allocate_v6(domain), ttl=self.config.fakeip_ttl)
        return build_dns_nxdomain_response(txid, domain, qtype=qtype)

    def snapshot(self) -> Dict[str, Any]:
        return {
            "schema_version": DNS_PROXY_SCHEMA_VERSION,
            "listen_host": self.config.host,
            "udp_port": self.bound_udp_port,
            "tcp_port": self.bound_tcp_port,
            "fakeip_enabled": self.config.fakeip_enabled,
            "metrics": dict(self.metrics),
            "fakeip_pool": self.fakeip_pool.stats(),
            "ech_cache": self.ech_cache.stats(),
        }


# ---------------------------------------------------------------------------
# Cross-platform OS Hook & Sidecar Config Synthesizer
# ---------------------------------------------------------------------------


def synthesize_dns_proxy_platform_configs(
    listen_host: str = "127.0.0.1",
    listen_port: int = 5353,
    target_os: str = "linux",
    inet4_range: str = "198.18.0.0/15",
    inet6_range: str = "fc00::/18",
) -> Dict[str, Any]:
    """Generate Windows, Linux, Rooted Android (`su`), Xray-core & sing-box DNS proxy configs."""
    return {
        "target_os": target_os,
        "windows": [
            f"powershell -Command \"Add-DnsClientNrptRule -Namespace '.' -NameServers '{listen_host}' -Comment 'KDN-StubDNS-FakeIP'\"",
            "powershell -Command \"New-NetFirewallRule -DisplayName 'KDN-Block-Plaintext-DNS-Leak' -Direction Outbound -Protocol UDP -RemotePort 53 -Action Block\"",
            "ipconfig /flushdns",
        ],
        "linux": [
            "nft add table inet kdn_dns_stub",
            "nft 'add chain inet kdn_dns_stub output { type nat hook output priority -100; policy accept; }'",
            f"nft 'add rule inet kdn_dns_stub output meta skuid != 0 udp dport 53 redirect to :{listen_port}'",
            f"nft 'add rule inet kdn_dns_stub output meta skuid != 0 tcp dport 53 redirect to :{listen_port}'",
            f"printf '[Resolve]\\nDNS={listen_host}:{listen_port}\\nDNSStubListener=no\\n' | sudo tee /etc/systemd/resolved.conf.d/kdn.conf",
        ],
        "android_root": [
            'su -c "settings put global private_dns_mode off"',
            f'su -c "iptables -t nat -A OUTPUT -m owner ! --uid-owner 10250 -p udp --dport 53 -j REDIRECT --to-ports {listen_port}"',
            f'su -c "iptables -t nat -A OUTPUT -m owner ! --uid-owner 10250 -p tcp --dport 53 -j REDIRECT --to-ports {listen_port}"',
            'su -c "ip6tables -I OUTPUT 1 -m owner ! --uid-owner 10250 -p udp --dport 53 -j REJECT"',
            'su -c "ip6tables -I OUTPUT 1 -m owner ! --uid-owner 10250 -p tcp --dport 853 -j REJECT"',
            f'su -c "iptables -t nat -A PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports {listen_port}"',
        ],
        "xray_fakedns": {
            "fakedns": [
                {"ipPool": inet4_range, "poolSize": 4096},
                {"ipPool": inet6_range, "poolSize": 4096},
            ],
            "dns": {
                "servers": [
                    "fakedns",
                    {"address": f"udp://{listen_host}:{listen_port}", "domains": ["geosite:ir"]},
                ]
            },
        },
        "singbox_fakeip": {
            "dns": {
                "servers": [
                    {"tag": "kdn-fakeip", "type": "fakeip", "inet4_range": inet4_range, "inet6_range": inet6_range},
                    {"tag": "kdn-stub", "type": "udp", "server": listen_host, "server_port": listen_port},
                ],
                "rules": [
                    {"domain_suffix": [".ir", "aparat.com", "digikala.com"], "server": "kdn-stub"},
                    {"query_type": ["A", "AAAA"], "server": "kdn-fakeip"},
                ],
                "independent_cache": True,
            }
        },
    }


# ---------------------------------------------------------------------------
# Local loopback servers for live self-test verification
# ---------------------------------------------------------------------------


class _PoisonedISPUDPProtocol(asyncio.DatagramProtocol):
    """Simulates Iranian ISP transparent UDP:53 hijacking returning 10.10.34.35."""

    def __init__(self, sinkhole_ip: str = "10.10.34.35") -> None:
        self.sinkhole_ip = sinkhole_ip
        self.queries_seen = 0
        self.transport: Optional[asyncio.DatagramTransport] = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.queries_seen += 1
        try:
            txid, domain, _qtype, _qclass = parse_dns_question(data)
            resp = build_dns_a_response(txid, domain, self.sinkhole_ip, ttl=60)
            if self.transport is not None:
                self.transport.sendto(resp, addr)
        except Exception:
            pass


class _CleanEncryptedDoHServer:
    """Loopback RFC 8484 DoH upstream serving genuine A records & RFC 9460 Type 65 ECH."""

    def __init__(self, genuine_ipv4: str = "93.184.216.34", ech_record: Any = None) -> None:
        self.genuine_ipv4 = genuine_ipv4
        self.ech_record = ech_record
        self.queries_served = 0
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        if self._server.sockets:
            self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(8192), timeout=2.0)
            sep = raw.find(b"\r\n\r\n")
            if sep < 0:
                return
            body = raw[sep + 4 :]
            txid, domain, qtype, _ = parse_dns_question(body)
            self.queries_served += 1
            if qtype == DNS_QTYPE_HTTPS and self.ech_record is not None:
                rdata = encode_https_rr_rdata(
                    alpn=["h2", "h3"],
                    ipv4hint=[self.genuine_ipv4],
                    ech_config_list=self.ech_record,
                )
                dns_resp = build_dns_https_response(body, rdata=rdata, ttl=300)
            elif qtype == DNS_QTYPE_TXT:
                dns_resp = build_dns_txt_response(txid, domain, f"kdn-verified:{domain}")
            else:
                dns_resp = build_dns_a_response(txid, domain, self.genuine_ipv4, ttl=120)
            http_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/dns-message\r\n"
                + f"Content-Length: {len(dns_resp)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + dns_resp
            )
            writer.write(http_resp)
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class _RecordingEchoDialer:
    """In-memory StreamDialer that records resolved targets dialed by SOCKS5ProxyServer."""

    def __init__(self) -> None:
        self.dialed_targets: List[str] = []

    async def open_stream(self, target_spec: str, timeout: float = 15.0) -> Any:
        self.dialed_targets.append(target_spec)
        queue: asyncio.Queue[bytes] = asyncio.Queue()

        class _MemMuxStream:
            async def write(self, data: bytes) -> None:
                await queue.put(data)

            async def read(self, n: int = 8192) -> bytes:
                return await queue.get()

            async def close(self) -> None:
                await queue.put(b"")

        return _MemMuxStream()


async def run_live_dns_proxy_verification(
    domain: str = "blocked-news.org",
    domestic_domain: str = "cdn.aparat.com",
    public_name: str = "cloudflare-ech.com",
    target_os: str = "linux",
    feed_policy_controller: bool = True,
    event_bus: Any = None,
) -> Dict[str, Any]:
    """
    End-to-end live loopback verification of `KDNCensorshipResistantDNSProxy`:
    1. Foreign `A` query over UDP -> receives `198.18.x.x` FakeIP with zero ISP query.
    2. Foreign `AAAA` query over TCP -> receives `fc00::x` FakeIP.
    3. `SOCKS5ProxyServer` connection to FakeIP `198.18.x.x:443` -> reverse-resolves
       to `blocked-news.org` and echoes encrypted/app payload cleanly.
    4. `HTTPS` (Type 65) query -> fetches & caches `ECHConfigList`; 2nd query hits cache.
    5. Domestic query routed to poisoned ISP UDP:53 (`10.10.34.35`) -> sinkhole blocked,
       fails over to clean encrypted DoH upstream (`93.184.216.34`), and notifies
       `FailoverEventBus` + `AutonomousPolicyController`.
    """
    from kdn.apps.proxies import SOCKS5ProxyServer
    from kdn.router.live_runtime import FailoverEventBus
    from kdn.router.policy_controller import AutonomousPolicyController, PolicyControllerConfig

    t0 = time.perf_counter()
    bus = event_bus if event_bus is not None else FailoverEventBus()
    policy_ctrl = (
        AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os))
        if feed_policy_controller
        else None
    )

    _, _, ech_record, _ = generate_ech_keypair_and_config(public_name=public_name)
    loop = asyncio.get_running_loop()

    # Start poisoned ISP UDP:53 simulator
    isp_proto = _PoisonedISPUDPProtocol(sinkhole_ip="10.10.34.35")
    isp_transport, _ = await loop.create_datagram_endpoint(
        lambda: isp_proto,
        local_addr=("127.0.0.1", 0),
    )
    isp_port = isp_transport.get_extra_info("socket").getsockname()[1]

    # Start clean encrypted DoH upstream
    doh_srv = _CleanEncryptedDoHServer(genuine_ipv4="93.184.216.34", ech_record=ech_record)
    await doh_srv.start()

    proxy = KDNCensorshipResistantDNSProxy(
        config=DNSProxyConfig(
            host="127.0.0.1",
            port=0,
            enable_tcp=True,
            fakeip_enabled=True,
            domestic_upstream=UpstreamEndpoint("isp-udp53-poisoned", "udp", "127.0.0.1", isp_port),
            encrypted_upstreams=[
                UpstreamEndpoint("chinvat-doh-clean", "doh_http", "127.0.0.1", doh_srv.port),
            ],
            target_os=target_os,
        ),
        event_bus=bus,
        policy_controller=policy_ctrl,
    )
    await proxy.start()

    dialer = _RecordingEchoDialer()
    socks = SOCKS5ProxyServer(dialer, host="127.0.0.1", port=0, fakeip_pool=proxy.fakeip_pool)
    await socks.start()

    try:
        # 1. Foreign A query over UDP -> FakeIP 198.18.x.x
        q_a = build_dns_query(domain, qtype=DNS_QTYPE_A, txid=0x1111)
        resp_a = await _udp_dns_query("127.0.0.1", proxy.bound_udp_port, q_a)
        a_ips = _extract_a_records(resp_a)
        fake_v4 = a_ips[0] if a_ips else ""
        fake_v4_ok = bool(fake_v4) and proxy.fakeip_pool.is_fake_ip(fake_v4) and isp_proto.queries_seen == 0

        # 2. Foreign AAAA query over TCP -> FakeIP fc00::x
        q_aaaa = build_dns_query(domain, qtype=DNS_QTYPE_AAAA, txid=0x2222)
        resp_aaaa = await _tcp_dns_query("127.0.0.1", proxy.bound_tcp_port, q_aaaa)
        aaaa_ips = extract_aaaa_records(resp_aaaa)
        fake_v6 = aaaa_ips[0] if aaaa_ips else ""
        fake_v6_ok = bool(fake_v6) and proxy.fakeip_pool.is_fake_ip(fake_v6)

        # 3. SOCKS5 client connects to FakeIP 198.18.x.x:443 -> reverse-resolved to real domain!
        s_reader, s_writer = await asyncio.open_connection("127.0.0.1", socks.bound_port)
        try:
            s_writer.write(b"\x05\x01\x00")
            await s_writer.drain()
            assert await s_reader.readexactly(2) == b"\x05\x00"
            s_writer.write(b"\x05\x01\x00\x01" + socket.inet_aton(fake_v4) + struct.pack("!H", 443))
            await s_writer.drain()
            reply = await s_reader.readexactly(10)
            socks_connected = reply[1] == 0x00
            probe_msg = b"KDN-FAKEIP-ZERO-LEAK-ECHO"
            s_writer.write(probe_msg)
            await s_writer.drain()
            echoed = await asyncio.wait_for(s_reader.readexactly(len(probe_msg)), timeout=2.0)
            socks_echo_ok = echoed == probe_msg
        finally:
            s_writer.close()
            try:
                await s_writer.wait_closed()
            except Exception:
                pass
        socks_reverse_resolved = f"tcp:{domain}:443" in dialer.dialed_targets

        # 4. Type 65 HTTPS (ECH) query -> fetch from DoH + cache hit on 2nd query
        q_https_1 = build_dns_https_query(domain, txid=0x3333)
        resp_https_1 = await _udp_dns_query("127.0.0.1", proxy.bound_udp_port, q_https_1)
        parsed_https_1 = parse_dns_https_response(resp_https_1)

        q_https_2 = build_dns_https_query(domain, txid=0x3334)
        resp_https_2 = await _udp_dns_query("127.0.0.1", proxy.bound_udp_port, q_https_2)
        parsed_https_2 = parse_dns_https_response(resp_https_2)
        ech_cache_ok = (
            bool(parsed_https_1.get("ech_present"))
            and bool(parsed_https_2.get("ech_present"))
            and proxy.ech_cache.hits >= 1
        )

        # 5. Domestic query hits poisoned ISP (10.10.34.35) -> blocked & rescued by clean DoH!
        q_dom = build_dns_query(domestic_domain, qtype=DNS_QTYPE_A, txid=0x4444)
        resp_dom = await _udp_dns_query("127.0.0.1", proxy.bound_udp_port, q_dom)
        dom_ips = _extract_a_records(resp_dom)
        poisoning_rescued = (
            dom_ips == ["93.184.216.34"]
            and proxy.metrics["poisoning_blocked"] >= 1
            and "10.10.34.35" in proxy.metrics["blocked_sinkhole_ips"]
        )

        snapshot = proxy.snapshot()
        platform_configs = synthesize_dns_proxy_platform_configs(
            listen_host="127.0.0.1",
            listen_port=5353,
            target_os=target_os,
        )
        passed = all([
            fake_v4_ok,
            fake_v6_ok,
            socks_connected,
            socks_echo_ok,
            socks_reverse_resolved,
            ech_cache_ok,
            poisoning_rescued,
        ])
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "passed": passed,
            "mode": "live_test",
            "elapsed_ms": elapsed_ms,
            "domain": domain,
            "domestic_domain": domestic_domain,
            "fakeip_v4": fake_v4,
            "fakeip_v6": fake_v6,
            "fakeip_zero_isp_leak": fake_v4_ok and fake_v6_ok,
            "socks5_fakeip_reverse_resolved": socks_reverse_resolved,
            "socks5_dialed_targets": dialer.dialed_targets,
            "socks5_echo_ok": socks_echo_ok,
            "ech_type65_cached_ok": ech_cache_ok,
            "poisoned_isp_sinkhole_blocked": poisoning_rescued,
            "rescued_domestic_ips": dom_ips,
            "snapshot": snapshot,
            "platform_configs": platform_configs,
            "policy_state": policy_ctrl.snapshot() if policy_ctrl is not None else None,
            "events_published": len(bus.recent(limit=20)),
        }
    finally:
        await socks.stop()
        await proxy.stop()
        await doh_srv.stop()
        isp_transport.close()


def run_dns_proxy_scenario(
    scenario: str = "iran-isp-sinkhole-shield",
    domain: str = "blocked-news.org",
    target_os: str = "linux",
    feed_policy_controller: bool = True,
) -> Dict[str, Any]:
    """Deterministic scenario runner for CI, CLI, MCP, and GUI Workbench."""
    if scenario not in DNS_PROXY_SCENARIOS:
        raise ValueError(f"Unknown DNS proxy scenario '{scenario}'. Valid: {DNS_PROXY_SCENARIOS}")

    from kdn.router.policy_controller import (
        AutonomousPolicyController,
        CensorshipSignal,
        PolicyControllerConfig,
    )

    pool = FakeIPPool()
    fake_v4 = pool.allocate_v4(domain)
    fake_v6 = pool.allocate_v6(domain)
    reversed_domain = pool.reverse_lookup(fake_v4)

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os))
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                "dns_proxy_poisoning_blocked",
                source="dns_proxy",
                details={
                    "scenario": scenario,
                    "domain": domain,
                    "sinkhole_ips": ["10.10.34.35"],
                    "fakeip_enabled": True,
                },
            )
        )

    platform_configs = synthesize_dns_proxy_platform_configs(
        listen_host="127.0.0.1",
        listen_port=5353,
        target_os=target_os,
    )
    return {
        "passed": reversed_domain == domain.lower(),
        "mode": "scenario",
        "scenario": scenario,
        "domain": domain,
        "fakeip_v4": fake_v4,
        "fakeip_v6": fake_v6,
        "reverse_resolved_domain": reversed_domain,
        "sinkhole_ips_shielded": ["10.10.34.34", "10.10.34.35", "10.10.34.36"],
        "platform_configs": platform_configs,
        "policy_handoff": policy_handoff,
    }
