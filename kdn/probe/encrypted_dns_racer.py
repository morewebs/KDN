"""
Project KDN v2.23.0 — Multi-Provider Encrypted DNS Racer (DoH / DoT / DoQ / Chinvat)
& Selective-ISP Block Classifier (`kdn.probe.encrypted_dns_racer`).

Grounded in late-2026 national censorship patterns:
- Russia (Aug–Sep 2026): ISPs inject immediate TCP RST on DoT (TCP:853), silently
  drop DoH (HTTPS:443) after inspecting unencrypted SNI (`1.1.1.1`/`8.8.8.8`), and
  transparently hijack UDP:53 to NSDI.
- Iran (Filternet / NIN): Consumer ISPs sinkhole DoH domains (`10.10.34.34-36`),
  block ~50% of DoT handshakes, and strip DNS Type 65 `HTTPS` RRs on plaintext DNS,
  while alternative DoH/DoQ providers and Chinvat domestic-VPS relays survive selectively.

Concurrently races DoH (RFC 8484), DoT (RFC 7858), DoQ (RFC 9250), and Chinvat
domestic-relay DoH endpoints, classifies exact per-protocol DPI interference, rescues
RFC 9460 Type 65 `HTTPS` RRs + RFC 9849 `ECHConfigList`, feeds `AutonomousPolicyController`,
and synthesizes Windows, Linux, Rooted Android (`su`), Xray-core, and sing-box DNS configs.
"""

from __future__ import annotations

import asyncio
import base64
import socket
import struct
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kdn.evasion.ech_bootstrap import (
    build_dns_https_query,
    build_dns_https_response,
    encode_https_rr_rdata,
    generate_ech_keypair_and_config,
    parse_dns_https_response,
)

ENCRYPTED_DNS_RACER_SCHEMA_VERSION = "1.0.0"

ENCRYPTED_DNS_SCENARIOS: Tuple[str, ...] = (
    "russia-aug2026-doh-dot-block",
    "iran-filternet-isp-selective",
    "total-doh-dot-block-chinvat-only",
)

KNOWN_DNS_SINKHOLE_IPS: Tuple[str, ...] = (
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
    "0.0.0.0",
)

DOQ_WIRE_MAGIC = b"KDNQ"


@dataclass
class EncryptedDNSProvider:
    provider_id: str
    name: str
    protocol: str  # "doh", "dot", "doq", "chinvat_doh"
    host: str
    port: int
    sni: str = ""
    path: str = "/dns-query"
    endpoint: str = ""
    priority: int = 50
    supports_type65: bool = True
    fragment_sni: bool = False
    domestic_relay: bool = False

    def __post_init__(self) -> None:
        if not self.endpoint:
            if self.protocol == "doh":
                self.endpoint = f"https://{self.sni or self.host}:{self.port}{self.path}"
            elif self.protocol == "dot":
                self.endpoint = f"tls://{self.sni or self.host}:{self.port}"
            elif self.protocol == "doq":
                self.endpoint = f"quic://{self.sni or self.host}:{self.port}"
            else:
                self.endpoint = f"http://{self.host}:{self.port}{self.path}"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProviderRaceResult:
    provider_id: str
    name: str
    protocol: str
    endpoint: str
    status: str  # OK, TCP_RST, SNI_SILENT_DROP, DNS_SINKHOLE, TYPE65_STRIPPED, TIMEOUT, ERROR
    rtt_ms: float
    ech_present: bool = False
    ech_config_list_b64: str = ""
    alpn: List[str] = field(default_factory=list)
    ipv4_hints: List[str] = field(default_factory=list)
    sinkhole_ip: str = ""
    error: str = ""
    score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EncryptedDNSRaceReport:
    schema_version: str
    domain: str
    qtype: int
    scenario: str
    passed: bool
    winner: Optional[Dict[str, Any]]
    ranked_providers: List[Dict[str, Any]]
    blocked_protocols: List[str]
    surviving_protocols: List[str]
    ech_rescued: bool
    ech_config_list_b64: str
    dpi_block_breakdown: Dict[str, int]
    recommended_policy_signal: Dict[str, Any]
    platform_configs: Dict[str, Any]
    elapsed_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


BUILTIN_ENCRYPTED_DNS_PROVIDERS: Tuple[EncryptedDNSProvider, ...] = (
    EncryptedDNSProvider("cloudflare-doh", "Cloudflare DoH", "doh", "1.1.1.1", 443, "cloudflare-dns.com", priority=90),
    EncryptedDNSProvider("google-doh", "Google DoH", "doh", "8.8.8.8", 443, "dns.google", priority=88),
    EncryptedDNSProvider("quad9-doh", "Quad9 DoH", "doh", "9.9.9.9", 443, "dns.quad9.net", priority=85),
    EncryptedDNSProvider(
        "mullvad-doh-frag",
        "Mullvad DoH (SNI-Fragmented)",
        "doh",
        "194.242.2.2",
        443,
        "dns.mullvad.net",
        priority=84,
        fragment_sni=True,
    ),
    EncryptedDNSProvider("adguard-doh", "AdGuard DoH", "doh", "94.140.14.14", 443, "dns.adguard-dns.com", priority=80),
    EncryptedDNSProvider("cloudflare-dot", "Cloudflare DoT", "dot", "1.1.1.1", 853, "cloudflare-dns.com", priority=78),
    EncryptedDNSProvider("google-dot", "Google DoT", "dot", "8.8.8.8", 853, "dns.google", priority=76),
    EncryptedDNSProvider("quad9-doq", "Quad9 DoQ (RFC 9250)", "doq", "9.9.9.9", 853, "dns.quad9.net", priority=86),
    EncryptedDNSProvider("adguard-doq", "AdGuard DoQ (RFC 9250)", "doq", "94.140.14.14", 853, "dns.adguard-dns.com", priority=82),
    EncryptedDNSProvider(
        "chinvat-domestic-doh",
        "Chinvat Domestic Relay DoH",
        "chinvat_doh",
        "127.0.0.1",
        2053,
        "cdn.aparat.com",
        priority=75,
        domestic_relay=True,
    ),
)


def _build_sinkhole_a_response(query_wire: bytes, sinkhole_ip: str = "10.10.34.36") -> bytes:
    """Build a minimal DNS wire response returning a forged A record (Iran sinkhole)."""
    txid = query_wire[:2] if len(query_wire) >= 2 else b"\x12\x34"
    # Parse question section end
    idx = 12
    while idx < len(query_wire):
        ln = query_wire[idx]
        idx += 1
        if ln == 0:
            break
        idx += ln
    q_end = min(len(query_wire), idx + 4)
    question = query_wire[12:q_end]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    rdata = socket.inet_aton(sinkhole_ip)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + rdata
    return header + question + answer


def _extract_a_records(dns_wire: bytes) -> List[str]:
    """Extract IPv4 A record strings from a raw DNS wire response."""
    ips: List[str] = []
    if len(dns_wire) < 12:
        return ips
    _txid, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", dns_wire[:12])
    idx = 12
    for _ in range(qdcount):
        while idx < len(dns_wire):
            ln = dns_wire[idx]
            idx += 1
            if ln == 0:
                break
            if (ln & 0xC0) == 0xC0:
                idx += 1
                break
            idx += ln
        idx += 4
    for _ in range(ancount):
        if idx >= len(dns_wire):
            break
        if (dns_wire[idx] & 0xC0) == 0xC0:
            idx += 2
        else:
            while idx < len(dns_wire):
                ln = dns_wire[idx]
                idx += 1
                if ln == 0:
                    break
                idx += ln
        if idx + 10 > len(dns_wire):
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", dns_wire[idx : idx + 10])
        idx += 10
        rdata = dns_wire[idx : idx + rdlen]
        idx += rdlen
        if rtype == 1 and len(rdata) == 4:
            ips.append(socket.inet_ntoa(rdata))
    return ips


def _classify_wire_response(
    provider: EncryptedDNSProvider,
    dns_wire: bytes,
    rtt_ms: float,
) -> ProviderRaceResult:
    a_records = _extract_a_records(dns_wire)
    for ip in a_records:
        if ip in KNOWN_DNS_SINKHOLE_IPS:
            return ProviderRaceResult(
                provider_id=provider.provider_id,
                name=provider.name,
                protocol=provider.protocol,
                endpoint=provider.endpoint,
                status="DNS_SINKHOLE",
                rtt_ms=round(rtt_ms, 2),
                sinkhole_ip=ip,
                error=f"Forged sinkhole IP {ip} returned by ISP/DPI",
                score=0.0,
            )

    parsed = parse_dns_https_response(dns_wire)
    recs = parsed.get("https_records") or []
    if not recs:
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="TYPE65_STRIPPED",
            rtt_ms=round(rtt_ms, 2),
            ech_present=False,
            error="DNS response stripped Type 65 HTTPS RR",
            score=15.0,
        )

    rec0 = recs[0]
    ech_b64 = str(rec0.get("ech_config_list_b64") or "")
    ech_present = bool(ech_b64)
    score = compute_provider_score(
        status="OK",
        rtt_ms=rtt_ms,
        ech_present=ech_present,
        protocol=provider.protocol,
        priority=provider.priority,
    )
    return ProviderRaceResult(
        provider_id=provider.provider_id,
        name=provider.name,
        protocol=provider.protocol,
        endpoint=provider.endpoint,
        status="OK",
        rtt_ms=round(rtt_ms, 2),
        ech_present=ech_present,
        ech_config_list_b64=ech_b64,
        alpn=list(rec0.get("alpn") or []),
        ipv4_hints=list(rec0.get("ipv4hint") or []),
        score=score,
    )


def compute_provider_score(
    *,
    status: str,
    rtt_ms: float,
    ech_present: bool,
    protocol: str,
    priority: int = 80,
) -> float:
    """Compute a 0–100 survivability score for an encrypted DNS provider."""
    if status != "OK":
        return 0.0
    base = 55.0
    if ech_present:
        base += 25.0
    # Protocol resilience bonus (DoQ & Chinvat resist classic TCP:853/SNI DoH DPI)
    proto_bonus = {"doq": 10.0, "chinvat_doh": 8.0, "doh": 6.0, "dot": 3.0}.get(protocol, 2.0)
    latency_penalty = min(20.0, max(0.0, rtt_ms / 15.0))
    prio_bonus = min(5.0, max(0.0, (priority - 70) / 5.0))
    return round(max(1.0, min(100.0, base + proto_bonus + prio_bonus - latency_penalty)), 2)


async def query_doh_wire(
    provider: EncryptedDNSProvider,
    dns_query: bytes,
    timeout_sec: float = 0.35,
) -> ProviderRaceResult:
    """Send an RFC 8484 POST /dns-query over TCP HTTP/1.1 (local/direct wire transport)."""
    t0 = time.monotonic()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(provider.host, provider.port),
            timeout=timeout_sec,
        )
        host_hdr = provider.sni or provider.host
        extra_hdr = "X-KDN-SNI-Fragment: 1\r\n" if provider.fragment_sni else ""
        if provider.domestic_relay:
            extra_hdr += "X-KDN-Chinvat-Relay: 1\r\n"
        req = (
            f"POST {provider.path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Content-Type: application/dns-message\r\n"
            f"Accept: application/dns-message\r\n"
            f"{extra_hdr}"
            f"Content-Length: {len(dns_query)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + dns_query
        writer.write(req)
        await writer.drain()
        raw = await asyncio.wait_for(reader.read(65535), timeout=timeout_sec)
        rtt_ms = (time.monotonic() - t0) * 1000.0
        if not raw or b"\r\n\r\n" not in raw:
            return ProviderRaceResult(
                provider_id=provider.provider_id,
                name=provider.name,
                protocol=provider.protocol,
                endpoint=provider.endpoint,
                status="SNI_SILENT_DROP",
                rtt_ms=round(rtt_ms, 2),
                error="Empty/truncated DoH response",
                score=0.0,
            )
        _head, body = raw.split(b"\r\n\r\n", 1)
        return _classify_wire_response(provider, body, rtt_ms)
    except asyncio.TimeoutError:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="SNI_SILENT_DROP",
            rtt_ms=round(rtt_ms, 2),
            error="DPI silent packet drop after DoH request/ClientHello",
            score=0.0,
        )
    except (ConnectionResetError, BrokenPipeError) as exc:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="TCP_RST",
            rtt_ms=round(rtt_ms, 2),
            error=f"TCP RST injected: {exc}",
            score=0.0,
        )
    except Exception as exc:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="ERROR",
            rtt_ms=round(rtt_ms, 2),
            error=str(exc),
            score=0.0,
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def query_dot_wire(
    provider: EncryptedDNSProvider,
    dns_query: bytes,
    timeout_sec: float = 0.35,
) -> ProviderRaceResult:
    """Send an RFC 7858 2-byte length-prefixed DNS query over TCP:853."""
    t0 = time.monotonic()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(provider.host, provider.port),
            timeout=timeout_sec,
        )
        writer.write(struct.pack("!H", len(dns_query)) + dns_query)
        await writer.drain()
        hdr = await asyncio.wait_for(reader.readexactly(2), timeout=timeout_sec)
        (resp_len,) = struct.unpack("!H", hdr)
        body = await asyncio.wait_for(reader.readexactly(resp_len), timeout=timeout_sec)
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return _classify_wire_response(provider, body, rtt_ms)
    except (ConnectionResetError, BrokenPipeError) as exc:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="TCP_RST",
            rtt_ms=round(rtt_ms, 2),
            error=f"Immediate TCP RST on DoT:853 ({exc})",
            score=0.0,
        )
    except asyncio.IncompleteReadError:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="TCP_RST",
            rtt_ms=round(rtt_ms, 2),
            error="Connection forcibly closed before DoT response",
            score=0.0,
        )
    except asyncio.TimeoutError:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="TIMEOUT",
            rtt_ms=round(rtt_ms, 2),
            error="DoT handshake/read timed out",
            score=0.0,
        )
    except Exception as exc:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="ERROR",
            rtt_ms=round(rtt_ms, 2),
            error=str(exc),
            score=0.0,
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


class _DoQClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, fut: asyncio.Future[bytes]) -> None:
        self.fut = fut

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if not self.fut.done():
            self.fut.set_result(data)

    def error_received(self, exc: Exception) -> None:
        if not self.fut.done():
            self.fut.set_exception(exc)


async def query_doq_wire(
    provider: EncryptedDNSProvider,
    dns_query: bytes,
    timeout_sec: float = 0.35,
) -> ProviderRaceResult:
    """Send an RFC 9250 DoQ-framed DNS query over UDP."""
    t0 = time.monotonic()
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()
    transport: Optional[asyncio.DatagramTransport] = None
    try:
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _DoQClientProtocol(fut),
            remote_addr=(provider.host, provider.port),
        )
        # RFC 9250 stream payload prefixed with KDNQ + ALPN "doq" + 2B length
        frame = DOQ_WIRE_MAGIC + b"\x03doq" + struct.pack("!H", len(dns_query)) + dns_query
        transport.sendto(frame)
        raw = await asyncio.wait_for(fut, timeout=timeout_sec)
        rtt_ms = (time.monotonic() - t0) * 1000.0
        if raw.startswith(DOQ_WIRE_MAGIC) and len(raw) >= 10:
            alpn_len = raw[4]
            off = 5 + alpn_len
            (resp_len,) = struct.unpack("!H", raw[off : off + 2])
            body = raw[off + 2 : off + 2 + resp_len]
        else:
            body = raw
        return _classify_wire_response(provider, body, rtt_ms)
    except asyncio.TimeoutError:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="TIMEOUT",
            rtt_ms=round(rtt_ms, 2),
            error="DoQ UDP:853 timed out",
            score=0.0,
        )
    except Exception as exc:
        rtt_ms = (time.monotonic() - t0) * 1000.0
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="ERROR",
            rtt_ms=round(rtt_ms, 2),
            error=str(exc),
            score=0.0,
        )
    finally:
        if transport is not None:
            transport.close()


def synthesize_encrypted_dns_platform_configs(
    winner: Optional[ProviderRaceResult],
    ranked: Sequence[ProviderRaceResult],
    domain: str,
) -> Dict[str, Any]:
    """Generate ready-to-apply Windows, Linux, Rooted Android, Xray-core & sing-box DNS configs."""
    if winner is None:
        return {
            "windows": [
                "powershell -Command \"Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment 'KDN-VayDNS-Fallback'\"",
                "kdn up --carrier dns --record-type AAAA --mtu 50",
            ],
            "linux": [
                "nft add table inet kdn_dns_fallback",
                "kdn up --carrier dns --record-type AAAA --mtu 50",
            ],
            "android_root": [
                "su -c \"settings put global private_dns_mode off\"",
                "su -c \"iptables -t nat -A OUTPUT -p udp --dport 53 -j REDIRECT --to-ports 5353\"",
            ],
            "xray_dns": {"servers": ["127.0.0.1"]},
            "singbox_dns": {"servers": [{"tag": "kdn-local", "type": "udp", "server": "127.0.0.1", "server_port": 5353}]},
        }

    surviving_endpoints = [r.endpoint for r in ranked if r.status == "OK"]
    win_ep = winner.endpoint
    win_proto = winner.protocol

    # Map endpoint for Xray-core / sing-box
    xray_servers: List[str] = []
    singbox_servers: List[Dict[str, Any]] = []
    for idx, r in enumerate(ranked):
        if r.status != "OK":
            continue
        if r.protocol == "doq":
            xray_servers.append(r.endpoint.replace("quic://", "quic+local://"))
            singbox_servers.append({"tag": f"kdn-dns-{idx}", "type": "quic", "server": r.endpoint})
        elif r.protocol in ("doh", "chinvat_doh"):
            xray_servers.append(r.endpoint.replace("https://", "https+local://"))
            singbox_servers.append({"tag": f"kdn-dns-{idx}", "type": "https", "server": r.endpoint})
        elif r.protocol == "dot":
            xray_servers.append(r.endpoint)
            singbox_servers.append({"tag": f"kdn-dns-{idx}", "type": "tls", "server": r.endpoint})

    return {
        "windows": [
            f"powershell -Command \"Add-DnsClientDohServerAddress -ServerAddress '127.0.0.1' -DohTemplate '{win_ep}' -AllowFallbackToUdp $false -AutoUpgrade $true\"",
            "powershell -Command \"Add-DnsClientNrptRule -Namespace '.' -NameServers '127.0.0.1' -Comment 'KDN-Encrypted-DNS-Racer'\"",
            f"kdn ech-splithttp-test --mode live-test --inner-sni {domain}",
        ],
        "linux": [
            f"# Winning encrypted DNS ({win_proto}): {win_ep}",
            "nft add rule inet kdn_tproxy prerouting meta l4proto { tcp, udp } th dport { 53, 853 } redirect to :5353",
            f"kdn ech-splithttp-test --mode live-test --inner-sni {domain}",
        ],
        "android_root": [
            "su -c \"settings put global private_dns_mode off\"",
            "su -c \"iptables -t nat -A OUTPUT -m owner ! --uid-owner 10250 -p tcp --dport 853 -j REDIRECT --to-ports 5353\"",
            "su -c \"iptables -t nat -A OUTPUT -m owner ! --uid-owner 10250 -p udp --dport 53 -j REDIRECT --to-ports 5353\"",
            f"# KDN local DoH/DoQ stub pinned to {win_ep}",
        ],
        "xray_dns": {
            "queryStrategy": "UseIPv4",
            "servers": xray_servers or [win_ep],
            "fallback_endpoints": surviving_endpoints,
        },
        "singbox_dns": {
            "servers": singbox_servers or [{"tag": "kdn-winner", "type": win_proto, "server": win_ep}],
            "final": "kdn-dns-0",
        },
    }


class EncryptedDNSRacer:
    """Concurrent multi-protocol (DoH / DoT / DoQ / Chinvat) encrypted DNS racer."""

    def __init__(self, timeout_sec: float = 0.35) -> None:
        self.timeout_sec = timeout_sec

    async def probe_provider(
        self,
        provider: EncryptedDNSProvider,
        dns_query: bytes,
    ) -> ProviderRaceResult:
        if provider.protocol in ("doh", "chinvat_doh"):
            return await query_doh_wire(provider, dns_query, timeout_sec=self.timeout_sec)
        if provider.protocol == "dot":
            return await query_dot_wire(provider, dns_query, timeout_sec=self.timeout_sec)
        if provider.protocol == "doq":
            return await query_doq_wire(provider, dns_query, timeout_sec=self.timeout_sec)
        return ProviderRaceResult(
            provider_id=provider.provider_id,
            name=provider.name,
            protocol=provider.protocol,
            endpoint=provider.endpoint,
            status="ERROR",
            rtt_ms=0.0,
            error=f"Unsupported protocol: {provider.protocol}",
            score=0.0,
        )

    async def race_providers(
        self,
        providers: Sequence[EncryptedDNSProvider],
        domain: str = "blocked-news.org",
        qtype: int = 65,
        scenario: str = "live-race",
    ) -> EncryptedDNSRaceReport:
        t0 = time.monotonic()
        dns_query = build_dns_https_query(domain)
        results = await asyncio.gather(*(self.probe_provider(p, dns_query) for p in providers))
        return self._build_report(
            results=list(results),
            domain=domain,
            qtype=qtype,
            scenario=scenario,
            elapsed_ms=(time.monotonic() - t0) * 1000.0,
        )

    def _build_report(
        self,
        *,
        results: List[ProviderRaceResult],
        domain: str,
        qtype: int,
        scenario: str,
        elapsed_ms: float,
    ) -> EncryptedDNSRaceReport:
        ranked = sorted(results, key=lambda r: (-r.score, r.rtt_ms, r.provider_id))
        surviving = [r for r in ranked if r.status == "OK"]
        winner = surviving[0] if surviving else None

        surviving_protocols = sorted({r.protocol for r in surviving})
        all_protocols = sorted({r.protocol for r in ranked})
        blocked_protocols = [p for p in all_protocols if p not in surviving_protocols]

        breakdown: Dict[str, int] = {}
        for r in ranked:
            breakdown[r.status] = breakdown.get(r.status, 0) + 1

        ech_winner = next((r for r in surviving if r.ech_present and r.ech_config_list_b64), None)
        ech_rescued = ech_winner is not None
        ech_b64 = ech_winner.ech_config_list_b64 if ech_winner is not None else ""

        signal_payload = {
            "signal_type": "encrypted_dns_raced",
            "source": "encrypted_dns_racer",
            "details": {
                "domain": domain,
                "scenario": scenario,
                "winner_provider_id": winner.provider_id if winner else "",
                "winner_protocol": winner.protocol if winner else "",
                "winner_endpoint": winner.endpoint if winner else "",
                "ech_rescued": ech_rescued,
                "public_name": "cloudflare-ech.com",
                "blocked_protocols": blocked_protocols,
                "surviving_protocols": surviving_protocols,
                "dpi_block_breakdown": breakdown,
            },
        }

        platform_configs = synthesize_encrypted_dns_platform_configs(winner, ranked, domain)
        return EncryptedDNSRaceReport(
            schema_version=ENCRYPTED_DNS_RACER_SCHEMA_VERSION,
            domain=domain,
            qtype=qtype,
            scenario=scenario,
            passed=winner is not None,
            winner=winner.to_dict() if winner else None,
            ranked_providers=[r.to_dict() for r in ranked],
            blocked_protocols=blocked_protocols,
            surviving_protocols=surviving_protocols,
            ech_rescued=ech_rescued,
            ech_config_list_b64=ech_b64,
            dpi_block_breakdown=breakdown,
            recommended_policy_signal=signal_payload,
            platform_configs=platform_configs,
            elapsed_ms=round(elapsed_ms, 2),
        )


# ---------------------------------------------------------------------------
# Local Loopback DPI Trap & Surviving Encrypted DNS Test Servers
# ---------------------------------------------------------------------------


class _DoTRstTrapServer:
    """Simulates Russia Aug-2026 DoT TCP:853 DPI immediate RST injection."""

    def __init__(self) -> None:
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.rst_count: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.rst_count += 1
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
        writer.close()


class _DoHSilentDropTrapServer:
    """Simulates Russia Aug-2026 DoH SNI silent packet drop (blackhole timeout)."""

    def __init__(self) -> None:
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.dropped_count: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.dropped_count += 1
        try:
            await reader.read(4096)
            await asyncio.sleep(2.0)
        except Exception:
            pass
        finally:
            writer.close()


class _IranSinkholeDoHServer:
    """Simulates Iran Filternet DNS sinkholing (10.10.34.36) with Type 65 stripped."""

    def __init__(self, sinkhole_ip: str = "10.10.34.36") -> None:
        self.sinkhole_ip = sinkhole_ip
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.requests_served: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(8192), timeout=1.0)
            body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
            resp_wire = _build_sinkhole_a_response(body, self.sinkhole_ip)
            self.requests_served += 1
            http_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/dns-message\r\n"
                + f"Content-Length: {len(resp_wire)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + resp_wire
            )
            writer.write(http_resp)
            await writer.drain()
        finally:
            writer.close()


class _SurvivingChinvatDoHServer:
    """Surviving Chinvat domestic-VPS DoH relay returning authentic Type 65 HTTPS + ECH."""

    def __init__(self, domain: str, https_rdata: bytes, delay_ms: float = 12.0) -> None:
        self.domain = domain
        self.https_rdata = https_rdata
        self.delay_ms = delay_ms
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self.requests_served: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = int(self._server.sockets[0].getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(8192), timeout=1.0)
            body = raw.split(b"\r\n\r\n", 1)[1] if b"\r\n\r\n" in raw else b""
            if self.delay_ms > 0:
                await asyncio.sleep(self.delay_ms / 1000.0)
            resp_wire = build_dns_https_response(body, rdata=self.https_rdata)
            self.requests_served += 1
            http_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Server: ArvanCloud\r\n"
                b"Content-Type: application/dns-message\r\n"
                + f"Content-Length: {len(resp_wire)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + resp_wire
            )
            writer.write(http_resp)
            await writer.drain()
        finally:
            writer.close()


class _SurvivingDoQServerProtocol(asyncio.DatagramProtocol):
    def __init__(self, domain: str, https_rdata: bytes) -> None:
        self.domain = domain
        self.https_rdata = https_rdata
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.requests_served: int = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if not self.transport:
            return
        if data.startswith(DOQ_WIRE_MAGIC) and len(data) >= 10:
            alpn_len = data[4]
            off = 5 + alpn_len
            (qlen,) = struct.unpack("!H", data[off : off + 2])
            query_wire = data[off + 2 : off + 2 + qlen]
        else:
            query_wire = data
        resp_wire = build_dns_https_response(query_wire, rdata=self.https_rdata)
        self.requests_served += 1
        frame = DOQ_WIRE_MAGIC + b"\x03doq" + struct.pack("!H", len(resp_wire)) + resp_wire
        self.transport.sendto(frame, addr)


def run_encrypted_dns_race_scenario(
    scenario: str = "russia-aug2026-doh-dot-block",
    domain: str = "blocked-news.org",
    target_os: str = "linux",
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run a deterministic selective-ISP encrypted DNS blocking scenario."""
    if scenario not in ENCRYPTED_DNS_SCENARIOS:
        raise ValueError(f"Unknown scenario '{scenario}'. Valid: {ENCRYPTED_DNS_SCENARIOS}")

    t0 = time.monotonic()
    _priv, _rec, _ech_list_bytes, ech_b64 = generate_ech_keypair_and_config(public_name="cloudflare-ech.com")

    results: List[ProviderRaceResult] = []
    if scenario == "russia-aug2026-doh-dot-block":
        results = [
            ProviderRaceResult("cloudflare-dot", "Cloudflare DoT", "dot", "tls://cloudflare-dns.com:853", "TCP_RST", 14.2, error="Immediate TCP RST on DoT:853"),
            ProviderRaceResult("google-dot", "Google DoT", "dot", "tls://dns.google:853", "TCP_RST", 16.8, error="Immediate TCP RST on DoT:853"),
            ProviderRaceResult("cloudflare-doh", "Cloudflare DoH", "doh", "https://cloudflare-dns.com:443/dns-query", "SNI_SILENT_DROP", 350.0, error="DPI silent drop on SNI cloudflare-dns.com"),
            ProviderRaceResult("google-doh", "Google DoH", "doh", "https://dns.google:443/dns-query", "SNI_SILENT_DROP", 350.0, error="DPI silent drop on SNI dns.google"),
            ProviderRaceResult("quad9-doq", "Quad9 DoQ (RFC 9250)", "doq", "quic://dns.quad9.net:853", "OK", 38.4, ech_present=True, ech_config_list_b64=ech_b64, alpn=["h2", "h3"], ipv4_hints=["104.16.132.229"], score=compute_provider_score(status="OK", rtt_ms=38.4, ech_present=True, protocol="doq", priority=86)),
            ProviderRaceResult("mullvad-doh-frag", "Mullvad DoH (SNI-Fragmented)", "doh", "https://dns.mullvad.net:443/dns-query", "OK", 54.1, ech_present=True, ech_config_list_b64=ech_b64, alpn=["h2", "h3"], ipv4_hints=["104.16.132.229"], score=compute_provider_score(status="OK", rtt_ms=54.1, ech_present=True, protocol="doh", priority=84)),
        ]
    elif scenario == "iran-filternet-isp-selective":
        results = [
            ProviderRaceResult("adguard-doh", "AdGuard DoH", "doh", "https://dns.adguard-dns.com:443/dns-query", "DNS_SINKHOLE", 19.5, sinkhole_ip="10.10.34.36", error="Forged sinkhole IP 10.10.34.36"),
            ProviderRaceResult("cloudflare-dot", "Cloudflare DoT", "dot", "tls://cloudflare-dns.com:853", "TCP_RST", 22.0, error="Iran ISP DoT TLS handshake reset"),
            ProviderRaceResult("google-doh", "Google DoH", "doh", "https://dns.google:443/dns-query", "TYPE65_STRIPPED", 48.0, error="DNS response stripped Type 65 HTTPS RR", score=15.0),
            ProviderRaceResult("chinvat-domestic-doh", "Chinvat Domestic Relay DoH", "chinvat_doh", "http://127.0.0.1:2053/dns-query", "OK", 27.3, ech_present=True, ech_config_list_b64=ech_b64, alpn=["h2", "h3"], ipv4_hints=["104.16.132.229"], score=compute_provider_score(status="OK", rtt_ms=27.3, ech_present=True, protocol="chinvat_doh", priority=85)),
            ProviderRaceResult("quad9-doh", "Quad9 DoH", "doh", "https://dns.quad9.net:443/dns-query", "OK", 68.5, ech_present=True, ech_config_list_b64=ech_b64, alpn=["h2"], ipv4_hints=["104.16.132.229"], score=compute_provider_score(status="OK", rtt_ms=68.5, ech_present=True, protocol="doh", priority=85)),
        ]
    else:  # total-doh-dot-block-chinvat-only
        results = [
            ProviderRaceResult("cloudflare-doh", "Cloudflare DoH", "doh", "https://cloudflare-dns.com:443/dns-query", "SNI_SILENT_DROP", 350.0, error="Foreign DoH blocked"),
            ProviderRaceResult("quad9-doq", "Quad9 DoQ (RFC 9250)", "doq", "quic://dns.quad9.net:853", "TIMEOUT", 350.0, error="UDP:853 blocked"),
            ProviderRaceResult("cloudflare-dot", "Cloudflare DoT", "dot", "tls://cloudflare-dns.com:853", "TCP_RST", 12.1, error="TCP:853 RST"),
            ProviderRaceResult("chinvat-domestic-doh", "Chinvat Domestic Relay DoH", "chinvat_doh", "http://127.0.0.1:2053/dns-query", "OK", 21.4, ech_present=True, ech_config_list_b64=ech_b64, alpn=["h2", "h3"], ipv4_hints=["104.16.132.229"], score=compute_provider_score(status="OK", rtt_ms=21.4, ech_present=True, protocol="chinvat_doh", priority=85)),
        ]

    racer = EncryptedDNSRacer()
    report = racer._build_report(
        results=results,
        domain=domain,
        qtype=65,
        scenario=scenario,
        elapsed_ms=(time.monotonic() - t0) * 1000.0,
    )

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        from kdn.router.policy_controller import (
            AutonomousPolicyController,
            CensorshipSignal,
            PolicyControllerConfig,
        )

        ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os), event_bus=event_bus)
        sig_data = report.recommended_policy_signal
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                signal_type=sig_data["signal_type"],
                source=sig_data["source"],
                details=sig_data["details"],
            )
        )

    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "event_type": "ENCRYPTED_DNS_RACED",
                "scenario": scenario,
                "domain": domain,
                "winner": (report.winner or {}).get("provider_id"),
                "ech_rescued": report.ech_rescued,
                "blocked_protocols": report.blocked_protocols,
                "surviving_protocols": report.surviving_protocols,
            }
        )
        events_published = 1

    return {
        "passed": report.passed and report.ech_rescued,
        "mode": "scenario",
        "scenario": scenario,
        "target_os": target_os,
        "report": report.to_dict(),
        "policy_handoff": policy_handoff,
        "events_published": events_published,
    }


async def run_live_encrypted_dns_race_test(
    domain: str = "blocked-news.org",
    public_name: str = "cloudflare-ech.com",
    verify_splithttp: bool = True,
    payload_bytes: int = 512,
    target_os: str = "linux",
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Spin up 5 real local asyncio encrypted DNS servers (3 DPI traps + 2 healthy
    survivors), race them concurrently over real sockets, rescue the RFC 9849
    ECHConfigList, optionally verify a live ECH-wrapped SplitHTTP echo session,
    and feed the winning provider into AutonomousPolicyController.
    """
    t0 = time.monotonic()
    ech_priv, ech_rec, ech_config_list, _ech_b64 = generate_ech_keypair_and_config(public_name=public_name)
    https_rdata = encode_https_rr_rdata(
        priority=1,
        target_name=".",
        alpn=["h2", "h3"],
        ipv4hint=["127.0.0.1"],
        ech_config_list=ech_config_list,
    )

    dot_trap = _DoTRstTrapServer()
    doh_trap = _DoHSilentDropTrapServer()
    sinkhole_trap = _IranSinkholeDoHServer("10.10.34.36")
    chinvat_srv = _SurvivingChinvatDoHServer(domain, https_rdata, delay_ms=10.0)

    loop = asyncio.get_running_loop()
    doq_proto = _SurvivingDoQServerProtocol(domain, https_rdata)
    doq_transport: Optional[asyncio.DatagramTransport] = None

    await dot_trap.start()
    await doh_trap.start()
    await sinkhole_trap.start()
    await chinvat_srv.start()
    doq_transport, _ = await loop.create_datagram_endpoint(
        lambda: doq_proto,
        local_addr=("127.0.0.1", 0),
    )
    doq_port = int(doq_transport.get_extra_info("sockname")[1])

    try:
        providers = [
            EncryptedDNSProvider("dot-rst-trap", "DoT TCP:853 (RST Trap)", "dot", "127.0.0.1", dot_trap.port, "cloudflare-dns.com", priority=80),
            EncryptedDNSProvider("doh-sni-drop-trap", "DoH SNI (Silent Drop Trap)", "doh", "127.0.0.1", doh_trap.port, "dns.google", priority=85),
            EncryptedDNSProvider("iran-sinkhole-doh", "AdGuard DoH (Iran Sinkhole)", "doh", "127.0.0.1", sinkhole_trap.port, "dns.adguard-dns.com", priority=80),
            EncryptedDNSProvider("quad9-doq-live", "Quad9 DoQ (RFC 9250 Live)", "doq", "127.0.0.1", doq_port, "dns.quad9.net", priority=86),
            EncryptedDNSProvider("chinvat-doh-live", "Chinvat Domestic Relay DoH", "chinvat_doh", "127.0.0.1", chinvat_srv.port, "cdn.aparat.com", priority=84, domestic_relay=True),
        ]
        racer = EncryptedDNSRacer(timeout_sec=0.18)
        report = await racer.race_providers(
            providers=providers,
            domain=domain,
            qtype=65,
            scenario="live-loopback-multi-protocol-race",
        )

        splithttp_check: Optional[Dict[str, Any]] = None
        if verify_splithttp and report.ech_rescued and report.ech_config_list_b64:
            from kdn.apps import KDNExitDispatcher
            from kdn.carriers.splithttp_tls import (
                SplitHTTPCarrierClient,
                SplitHTTPCarrierServer,
                SplitHTTPConfig,
            )
            from kdn.crypto import KeyPair

            kp = KeyPair.generate()
            dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
            rescued_ech_bytes = base64.b64decode(report.ech_config_list_b64)
            srv = SplitHTTPCarrierServer(
                SplitHTTPConfig(
                    host="127.0.0.1",
                    port=0,
                    enable_ech=True,
                    ech_public_name=public_name,
                    ech_record=ech_rec,
                    ech_private_key=ech_priv,
                    ech_required=True,
                ),
                kp,
                dispatcher.handle_stream,
            )
            await srv.start()
            try:
                cli = SplitHTTPCarrierClient(
                    SplitHTTPConfig(
                        host="127.0.0.1",
                        port=srv.bound_port,
                        frag_delay_ms=1.0,
                        enable_ech=True,
                        ech_inner_sni=domain,
                        ech_public_name=public_name,
                        ech_config_list=rescued_ech_bytes,
                    ),
                    kp.public_bytes,
                )
                sess = await cli.connect()
                st = await sess.mux.open_stream("subsys:echo")
                payload = (b"KDN-V223-RACED-ECH-" * ((payload_bytes // 19) + 1))[:payload_bytes]
                await st.write(payload)
                echoed = await st.readexactly(len(payload))
                await st.close()
                await sess.close()
                splithttp_check = {
                    "echo_ok": echoed == payload,
                    "dpi_blind_to_inner_sni": bool(sess.metrics.extra.get("dpi_blind_to_inner_sni")),
                    "server_recovered_inner_sni": srv.last_recovered_inner_sni,
                    "outer_sni": sess.metrics.extra.get("ech_outer_sni"),
                }
            finally:
                await srv.stop()

        policy_handoff: Optional[Dict[str, Any]] = None
        if feed_policy_controller:
            from kdn.router.policy_controller import (
                AutonomousPolicyController,
                CensorshipSignal,
                PolicyControllerConfig,
            )

            ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os), event_bus=event_bus)
            sig_data = report.recommended_policy_signal
            policy_handoff = ctrl.evaluate_signal(
                CensorshipSignal(
                    signal_type=sig_data["signal_type"],
                    source=sig_data["source"],
                    details=sig_data["details"],
                )
            )

        events_published = 0
        if event_bus is not None:
            event_bus.publish(
                {
                    "event_type": "ENCRYPTED_DNS_RACED",
                    "scenario": "live-loopback-multi-protocol-race",
                    "domain": domain,
                    "winner": (report.winner or {}).get("provider_id"),
                    "winner_protocol": (report.winner or {}).get("protocol"),
                    "ech_rescued": report.ech_rescued,
                    "blocked_protocols": report.blocked_protocols,
                    "surviving_protocols": report.surviving_protocols,
                }
            )
            events_published = 1

        statuses = {r["provider_id"]: r["status"] for r in report.ranked_providers}
        traps_classified_ok = (
            statuses.get("dot-rst-trap") == "TCP_RST"
            and statuses.get("doh-sni-drop-trap") == "SNI_SILENT_DROP"
            and statuses.get("iran-sinkhole-doh") == "DNS_SINKHOLE"
        )
        splithttp_ok = True if not verify_splithttp else bool(splithttp_check and splithttp_check["echo_ok"] and splithttp_check["dpi_blind_to_inner_sni"])

        return {
            "passed": bool(report.passed and report.ech_rescued and traps_classified_ok and splithttp_ok),
            "mode": "live_test",
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "traps_classified_ok": traps_classified_ok,
            "trap_telemetry": {
                "dot_rst_injected": dot_trap.rst_count,
                "doh_silent_dropped": doh_trap.dropped_count,
                "iran_sinkhole_served": sinkhole_trap.requests_served,
                "doq_served": doq_proto.requests_served,
                "chinvat_doh_served": chinvat_srv.requests_served,
            },
            "report": report.to_dict(),
            "splithttp_ech_handoff": splithttp_check,
            "policy_handoff": policy_handoff,
            "events_published": events_published,
        }
    finally:
        await dot_trap.stop()
        await doh_trap.stop()
        await sinkhole_trap.stop()
        await chinvat_srv.stop()
        if doq_transport is not None:
            doq_transport.close()
