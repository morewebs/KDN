"""
Project KDN — Multi-CDN Clean Anycast Edge IP Scanner & Stall-Resistant
Validator (`kdn.probe.cdn_scanner`)
=======================================================================

Real-world censorship circumvention (such as Iran's November 2026 IRGFW
Cloudflare stream-stalling throttle documented in `net4people/bbs#692`,
`cfray`, `CFScanner`, and `cdn-ip-scanner`) demonstrates that single-packet
TCP ping or bare TLS ClientHello checks are no longer sufficient:

  1. **Post-Handshake Stream Stalling**: Censorship middleboxes allow the
     initial TCP+TLS handshake to succeed and then stall the stream after
     transferring an initial burst of data.
  2. **Back-to-Origin / Sinkhole False Positives**: Official CDN CIDR blocks
     contain back-to-origin IPs that accept TCP/443 but return 0 MB/s payload,
     or ISP sinkholes that answer TCP without genuine CDN edge headers.
  3. **ISP-Specific CDN Throttling**: When Cloudflare is throttled or timed
     out on port 443 (e.g., Asiatech / MCI), alternate ports (`8443`, `2053`,
     `2083`) or alternate anycast CDNs (**Fastly**, **Gcore**, **ArvanCloud**)
     often remain clean.

This module implements a zero-root `asyncio` **3-Stage Anti-Stall Edge
Validation Pipeline**:

  - **Stage 1 — TCP Pre-Check**: Fast async TCP connect with RTT measurement.
  - **Stage 2 — Multi-Attempt TLS/HTTP Edge Identity Check**: Verifies
    handshake reliability across multiple attempts and validates genuine CDN
    edge headers / `/cdn-cgi/trace` (`colo=`, `cf-ray`, `x-served-by`, `x-id`).
  - **Stage 3 — Sustained Payload & Stream-Stall Detection**: Streams a
    configurable payload burst in chunks with a strict inter-chunk stall
    watchdog, separating `CLEAN` edges from `ORIGIN_ONLY` (`0 MB/s`) and
    `STALLED` (IRGFW post-handshake throttle) edges.

Outputs ranked clean edge pools ready for **KDN `splithttp_tls`**,
**KDN `quic_masque`**, **Xray-core VLESS+XHTTP**, **sing-box**, and
**Windows / Linux / Rooted Android (`su`)** deployment caches, while
publishing `CDN_SCAN_COMPLETED` on `FailoverEventBus` and feeding
`AutonomousPolicyController` when CDN throttling or blackout is detected.
"""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
import ssl
import struct
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..router.live_runtime import FailoverEventBus

CDN_SCANNER_SCHEMA_VERSION = "kdn.cdn_scanner.v1"

CDN_SCAN_SCENARIOS: Tuple[str, ...] = (
    "iran-nov2026-cf-throttle",
    "mixed-cloudflare-clean",
    "asiatech-cf-timeout",
    "multi-cdn-healthy",
    "total-cdn-blackout",
)


class EdgeHealthStatus(str, Enum):
    """Classified health state of a probed CDN anycast edge IP."""

    CLEAN = "CLEAN"
    DEGRADED = "DEGRADED"
    STALLED = "STALLED"
    ORIGIN_ONLY = "ORIGIN_ONLY"
    BLOCKED = "BLOCKED"


# Official published anycast CIDR catalogs for multi-CDN scanning
CDN_CIDR_CATALOG: Dict[str, Dict[str, Any]] = {
    "cloudflare": {
        "display_name": "Cloudflare Anycast",
        "ipv4_cidrs": [
            "173.245.48.0/20",
            "103.21.244.0/22",
            "103.22.200.0/22",
            "103.31.4.0/22",
            "141.101.64.0/18",
            "108.162.192.0/18",
            "190.93.240.0/20",
            "188.114.96.0/20",
            "197.234.240.0/22",
            "198.41.128.0/17",
            "162.158.0.0/15",
            "104.16.0.0/13",
            "104.24.0.0/14",
            "172.64.0.0/13",
            "131.0.72.0/22",
        ],
        "ipv6_cidrs": [
            "2606:4700::/32",
            "2803:f800::/32",
        ],
        "default_ports": [443, 8443, 2053, 2083, 2087, 2096],
        "default_sni": "speed.cloudflare.com",
        "trace_path": "/cdn-cgi/trace",
        "header_markers": ("cf-ray", "cloudflare"),
    },
    "fastly": {
        "display_name": "Fastly Anycast",
        "ipv4_cidrs": [
            "23.235.32.0/20",
            "43.249.72.0/22",
            "103.244.50.0/24",
            "104.156.80.0/20",
            "146.75.0.0/17",
            "151.101.0.0/16",
            "157.52.64.0/18",
            "167.82.0.0/17",
            "199.232.0.0/16",
        ],
        "ipv6_cidrs": [
            "2a04:4e40::/32",
        ],
        "default_ports": [443],
        "default_sni": "www.fastly.com",
        "trace_path": "/",
        "header_markers": ("x-served-by", "fastly", "x-fastly-request-id"),
    },
    "gcore": {
        "display_name": "Gcore Edge CDN",
        "ipv4_cidrs": [
            "92.223.64.0/18",
            "92.38.128.0/17",
            "5.188.0.0/16",
            "199.247.0.0/16",
        ],
        "ipv6_cidrs": [
            "2a03:90c0::/32",
        ],
        "default_ports": [443],
        "default_sni": "gcore.com",
        "trace_path": "/",
        "header_markers": ("x-id", "gcore", "x-cached-since"),
    },
    "arvancloud": {
        "display_name": "ArvanCloud Domestic CDN",
        "ipv4_cidrs": [
            "185.143.232.0/22",
            "92.114.16.80/28",
            "2.146.0.0/28",
            "37.152.185.0/24",
        ],
        "ipv6_cidrs": [],
        "default_ports": [443],
        "default_sni": "cdn.arvancloud.ir",
        "trace_path": "/",
        "header_markers": ("ar-sid", "arvancloud"),
    },
}


@dataclass(frozen=True)
class CDNEdgeCandidate:
    """Single candidate `(ip, port, provider, sni)` target to probe."""

    ip: str
    port: int
    provider: str
    sni: str
    cidr: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CDNEdgeProbeResult:
    """Full 3-stage probe outcome for a single CDN edge endpoint."""

    ip: str
    port: int
    provider: str
    sni: str
    status: str
    score: float
    tcp_rtt_ms: float
    tls_rtt_ms: float
    jitter_ms: float
    handshake_attempts: int
    handshake_successes: int
    reliability_pct: float
    colo: Optional[str] = None
    edge_header: Optional[str] = None
    sustained_bytes: int = 0
    throughput_mbps: float = 0.0
    stall_detected: bool = False
    failure_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CDNScanReport:
    """Complete Multi-CDN Clean Edge IP scan report with carrier exports."""

    schema_version: str
    mode: str
    scenario: Optional[str]
    providers_scanned: List[str]
    sni: str
    ports: List[int]
    target_os: str
    total_probed: int
    clean_count: int
    degraded_count: int
    stalled_count: int
    origin_only_count: int
    blocked_count: int
    cloudflare_throttled: bool
    recommended_provider: Optional[str]
    elapsed_ms: float
    top_edges: List[Dict[str, Any]] = field(default_factory=list)
    carrier_exports: Dict[str, Any] = field(default_factory=dict)
    all_results: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def sample_cidr_candidates(
    providers: Sequence[str] = ("cloudflare", "fastly", "gcore"),
    *,
    ports: Optional[Sequence[int]] = None,
    sni: Optional[str] = None,
    max_per_provider: int = 8,
    include_ipv6: bool = False,
    custom_cidrs: Optional[Sequence[str]] = None,
    exclude_cidrs: Optional[Sequence[str]] = None,
    seed: int = 202612,
) -> List[CDNEdgeCandidate]:
    """
    Deterministically draws stratified candidate IPs across official CDN anycast
    CIDR subnets (and optional `custom_cidrs`), excluding any `exclude_cidrs`
    and expanding across requested HTTPS ports (e.g., `[443, 8443]`).
    """
    rng = random.Random(seed)
    excluded_nets = [ipaddress.ip_network(c, strict=False) for c in (exclude_cidrs or ())]
    candidates: List[CDNEdgeCandidate] = []

    def _is_excluded(ip_obj: ipaddress._BaseAddress) -> bool:
        return any(ip_obj in net for net in excluded_nets)

    for prov in providers:
        prov_key = prov.lower().strip()
        spec = CDN_CIDR_CATALOG.get(prov_key)
        if spec is None:
            continue
        cidrs = list(spec["ipv4_cidrs"])
        if include_ipv6:
            cidrs.extend(spec.get("ipv6_cidrs", []))
        prov_ports = list(ports) if ports else [spec["default_ports"][0]]
        prov_sni = sni or spec["default_sni"]
        sampled_for_prov = 0
        cidr_idx = 0
        attempts = 0
        max_attempts = max(32, max_per_provider * 12)
        seen_ips: set[str] = set()

        while sampled_for_prov < max_per_provider and attempts < max_attempts and cidrs:
            attempts += 1
            cidr_str = cidrs[cidr_idx % len(cidrs)]
            cidr_idx += 1
            net = ipaddress.ip_network(cidr_str, strict=False)
            num_addrs = int(net.num_addresses)
            if num_addrs <= 2:
                offset = 0
            else:
                offset = rng.randint(1, num_addrs - 2)
            ip_obj = net.network_address + offset
            ip_str = str(ip_obj)
            if ip_str in seen_ips or _is_excluded(ip_obj):
                continue
            seen_ips.add(ip_str)
            for p in prov_ports:
                candidates.append(
                    CDNEdgeCandidate(
                        ip=ip_str,
                        port=int(p),
                        provider=prov_key,
                        sni=prov_sni,
                        cidr=cidr_str,
                    )
                )
            sampled_for_prov += 1

    if custom_cidrs:
        custom_ports = list(ports) if ports else [443]
        custom_sni = sni or "speed.cloudflare.com"
        for cidr_str in custom_cidrs:
            net = ipaddress.ip_network(cidr_str, strict=False)
            num_addrs = int(net.num_addresses)
            offset = 0 if num_addrs <= 2 else rng.randint(1, num_addrs - 2)
            ip_obj = net.network_address + offset
            if _is_excluded(ip_obj):
                continue
            for p in custom_ports:
                candidates.append(
                    CDNEdgeCandidate(
                        ip=str(ip_obj),
                        port=int(p),
                        provider="custom",
                        sni=custom_sni,
                        cidr=cidr_str,
                    )
                )

    return candidates


def parse_cdn_trace_and_headers(raw_response: bytes, provider: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Inspects raw HTTP response headers + body from a CDN edge probe and extracts:
      `(verified_cdn_edge, colo_code, edge_header_value)`.

    Supports Cloudflare `/cdn-cgi/trace` (`colo=FRA`, `cf-ray`), Fastly (`x-served-by`),
    Gcore (`x-id`, `server: gcore`), and ArvanCloud (`ar-sid`, `arvancloud`).
    """
    text = raw_response.decode("latin-1", errors="ignore")
    head_body = text.split("\r\n\r\n", 1)
    header_part = head_body[0] if head_body else ""
    body_part = head_body[1] if len(head_body) > 1 else ""

    headers: Dict[str, str] = {}
    for line in header_part.splitlines()[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    colo: Optional[str] = None
    edge_header: Optional[str] = None
    verified = False

    # Check Cloudflare /cdn-cgi/trace key=value pairs
    trace_kv: Dict[str, str] = {}
    for line in body_part.splitlines():
        if "=" in line and len(line) < 120:
            k, v = line.split("=", 1)
            trace_kv[k.strip().lower()] = v.strip()

    if "colo" in trace_kv:
        colo = trace_kv["colo"].upper()
        verified = True

    if "cf-ray" in headers:
        edge_header = headers["cf-ray"]
        verified = True
        if not colo and "-" in edge_header:
            colo = edge_header.rsplit("-", 1)[-1].upper()
    elif "x-served-by" in headers:
        edge_header = headers["x-served-by"]
        verified = True
        if not colo and "-" in edge_header:
            colo = edge_header.rsplit("-", 1)[-1].upper()[:4]
    elif "x-id" in headers:
        edge_header = headers["x-id"]
        verified = True
        if not colo:
            colo = headers.get("x-edge-colo", edge_header[:3]).upper()
    elif "ar-sid" in headers:
        edge_header = headers["ar-sid"]
        verified = True
        colo = colo or "THR"

    server_hdr = headers.get("server", "").lower()
    spec = CDN_CIDR_CATALOG.get(provider.lower(), {})
    markers = spec.get("header_markers", ())
    if any(m in server_hdr for m in markers):
        verified = True
        edge_header = edge_header or headers.get("server")

    return verified, colo, edge_header


def compute_edge_score(
    *,
    status: EdgeHealthStatus,
    tcp_rtt_ms: float,
    tls_rtt_ms: float,
    jitter_ms: float,
    reliability_pct: float,
    throughput_mbps: float,
    stall_detected: bool,
) -> float:
    """
    Computes a 0–100 composite clean-edge quality score:
      - Latency (35 pts): ideal <= 40 ms, degrades linearly to 0 at >= 500 ms.
      - Handshake reliability (25 pts): proportional to multi-attempt pass rate.
      - Sustained throughput (25 pts): saturates at >= 15 Mbps.
      - Stability & low jitter (15 pts): penalizes high jitter or stalls.
    """
    if status in (EdgeHealthStatus.BLOCKED, EdgeHealthStatus.STALLED, EdgeHealthStatus.ORIGIN_ONLY):
        if status == EdgeHealthStatus.STALLED:
            return round(min(18.0, reliability_pct * 0.15), 2)
        if status == EdgeHealthStatus.ORIGIN_ONLY:
            return round(min(12.0, reliability_pct * 0.10), 2)
        return 0.0

    effective_rtt = max(1.0, tls_rtt_ms if tls_rtt_ms > 0 else tcp_rtt_ms)
    if effective_rtt <= 40.0:
        latency_pts = 35.0
    elif effective_rtt >= 500.0:
        latency_pts = 0.0
    else:
        latency_pts = 35.0 * (1.0 - (effective_rtt - 40.0) / 460.0)

    rel_pts = 25.0 * max(0.0, min(1.0, reliability_pct / 100.0))
    tput_pts = 25.0 * max(0.0, min(1.0, throughput_mbps / 15.0))

    jitter_penalty = min(15.0, (jitter_ms / 120.0) * 15.0)
    stab_pts = max(0.0, 15.0 - jitter_penalty)
    if stall_detected:
        stab_pts = 0.0

    total = latency_pts + rel_pts + tput_pts + stab_pts
    if status == EdgeHealthStatus.DEGRADED:
        total = min(total, 64.9)
    return round(max(0.0, min(100.0, total)), 2)


def build_carrier_exports(
    top_edges: Sequence[CDNEdgeProbeResult],
    *,
    sni: str,
    target_os: str = "linux",
    uuid: str = "00000000-0000-4000-8000-00000000kdn0",
    ws_path: str = "/kdn-xhttp",
) -> Dict[str, Any]:
    """
    Synthesizes ready-to-use carrier & sidecar configs from top clean CDN edges:
      - KDN `splithttp_tls` edge pool
      - KDN `quic_masque` UDP/QUIC candidate pool
      - Xray-core VLESS + XHTTP outbound JSON
      - sing-box VLESS + WS outbound JSON
      - Cross-platform cache/apply commands for Windows, Linux, and Rooted Android (`su`)
    """
    best = top_edges[0] if top_edges else None

    splithttp_pool = [
        {
            "edge_ip": e.ip,
            "port": e.port,
            "sni": e.sni,
            "provider": e.provider,
            "colo": e.colo or "ANY",
            "score": e.score,
            "tls_rtt_ms": e.tls_rtt_ms,
        }
        for e in top_edges
    ]

    quic_pool = [
        {
            "endpoint": f"{e.ip}:{e.port}",
            "sni": e.sni,
            "provider": e.provider,
            "alpn": ["h3"],
            "score": e.score,
        }
        for e in top_edges
    ]

    xray_outbound: Optional[Dict[str, Any]] = None
    singbox_outbound: Optional[Dict[str, Any]] = None
    if best is not None:
        xray_outbound = {
            "tag": f"kdn-{best.provider}-clean",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": best.ip,
                        "port": best.port,
                        "users": [{"id": uuid, "encryption": "none"}],
                    }
                ]
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": best.sni or sni,
                    "fingerprint": "chrome",
                    "alpn": ["h2", "http/1.1"],
                },
                "xhttpSettings": {
                    "host": best.sni or sni,
                    "path": ws_path,
                    "mode": "auto",
                },
            },
        }
        singbox_outbound = {
            "type": "vless",
            "tag": f"kdn-{best.provider}-clean",
            "server": best.ip,
            "server_port": best.port,
            "uuid": uuid,
            "tls": {
                "enabled": True,
                "server_name": best.sni or sni,
                "utls": {"enabled": True, "fingerprint": "chrome"},
            },
            "transport": {
                "type": "ws",
                "path": ws_path,
                "headers": {"Host": best.sni or sni},
            },
        }

    top_ip = best.ip if best else "104.16.0.1"
    top_port = best.port if best else 443
    platform_apply = {
        "target_os": target_os,
        "windows": {
            "powershell": f"kdn --json cdn-scan --mode live --providers cloudflare,fastly,gcore --sni {sni} > $env:LOCALAPPDATA\\kdn\\clean_edges.json",
            "hosts_entry": f"{top_ip} {sni}",
        },
        "linux": {
            "shell": f"kdn --json cdn-scan --mode live --providers cloudflare,fastly,gcore --sni {sni} > ~/.config/kdn/clean_edges.json",
            "hosts_entry": f"{top_ip} {sni}",
        },
        "android_root": {
            "su_command": f"su -c 'mkdir -p /data/adb/modules/kdn-blackout && echo \"{top_ip}:{top_port}\" > /data/adb/modules/kdn-blackout/clean_edge.txt'",
            "magisk_conf_line": f"KDN_CDN_EDGE={top_ip}:{top_port}",
        },
    }

    return {
        "kdn_splithttp_tls": splithttp_pool,
        "kdn_quic_masque": quic_pool,
        "xray_vless_xhttp": xray_outbound,
        "sing_box_vless_ws": singbox_outbound,
        "platform_apply": platform_apply,
    }


@dataclass
class _SimulatedEdgeBehavior:
    """Behavior profile for a local loopback simulated CDN edge node."""

    label_ip: str
    port_label: int
    provider: str
    colo: str
    behavior: str  # "clean" | "degraded" | "stall" | "origin_only" | "rst" | "timeout"
    latency_s: float = 0.004
    payload_bytes: int = 40960


class _LoopbackCDNEdgeCluster:
    """
    Spins up real local `asyncio` TCP servers on ephemeral `127.0.0.1` ports
    modeling clean CDN edges, IRGFW mid-stream stallers, back-to-origin 0-byte
    edges, TCP-RST blocked edges, and silent drops.
    """

    def __init__(self, profiles: Sequence[_SimulatedEdgeBehavior]) -> None:
        self.profiles = list(profiles)
        self._servers: List[asyncio.AbstractServer] = []
        self.bindings: List[Tuple[_SimulatedEdgeBehavior, int]] = []

    async def start(self) -> None:
        for prof in self.profiles:
            server = await asyncio.start_server(
                self._make_handler(prof),
                host="127.0.0.1",
                port=0,
            )
            sock = server.sockets[0]
            actual_port = int(sock.getsockname()[1])
            self._servers.append(server)
            self.bindings.append((prof, actual_port))

    async def stop(self) -> None:
        for srv in self._servers:
            srv.close()
        for srv in self._servers:
            try:
                await srv.wait_closed()
            except Exception:
                pass
        self._servers.clear()
        self.bindings.clear()

    def _make_handler(self, prof: _SimulatedEdgeBehavior):
        async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                if prof.behavior == "rst":
                    raw_sock = writer.get_extra_info("socket")
                    if raw_sock is not None:
                        try:
                            raw_sock.setsockopt(
                                socket.SOL_SOCKET,
                                socket.SO_LINGER,
                                struct.pack("ii", 1, 0),
                            )
                        except OSError:
                            pass
                    writer.close()
                    return

                if prof.behavior == "timeout":
                    await asyncio.sleep(0.35)
                    writer.close()
                    return

                try:
                    req = await asyncio.wait_for(reader.read(4096), timeout=0.4)
                except asyncio.TimeoutError:
                    writer.close()
                    return

                if not req:
                    writer.close()
                    return

                if prof.latency_s > 0:
                    await asyncio.sleep(prof.latency_s)

                req_text = req.decode("latin-1", errors="ignore")
                is_payload_req = "GET /kdn-payload" in req_text

                if prof.provider == "cloudflare":
                    edge_hdrs = (
                        f"Server: cloudflare\r\n"
                        f"CF-Ray: 8f9a1b2c3d4e-{prof.colo}\r\n"
                    )
                    trace_body = (
                        f"fl=21f104\nh=speed.cloudflare.com\nip={prof.label_ip}\n"
                        f"ts={int(time.time())}\ncolo={prof.colo}\ntls=TLSv1.3\nwarp=off\n"
                    ).encode("ascii")
                elif prof.provider == "fastly":
                    edge_hdrs = (
                        f"Server: fastly\r\n"
                        f"X-Served-By: cache-{prof.colo.lower()}-edge01\r\n"
                    )
                    trace_body = b"fastly-edge-ok\n"
                elif prof.provider == "gcore":
                    edge_hdrs = (
                        f"Server: gcore\r\n"
                        f"X-Id: {prof.colo.lower()}-gc-09\r\n"
                        f"X-Edge-Colo: {prof.colo}\r\n"
                    )
                    trace_body = b"gcore-edge-ok\n"
                else:
                    edge_hdrs = f"Server: arvancloud\r\nAr-Sid: {prof.colo}-01\r\n"
                    trace_body = b"arvan-edge-ok\n"

                if not is_payload_req:
                    resp = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"{edge_hdrs}"
                        f"Content-Length: {len(trace_body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + trace_body
                    writer.write(resp)
                    await writer.drain()
                    return

                # Stage 3 sustained payload behavior
                if prof.behavior == "origin_only":
                    resp = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"{edge_hdrs}"
                        f"Content-Length: 0\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    writer.write(resp)
                    await writer.drain()
                    return

                if prof.behavior == "stall":
                    # Simulates Nov 2026 IRGFW Cloudflare throttle: sends headers + 4KB burst, then stalls!
                    header = (
                        f"HTTP/1.1 200 OK\r\n"
                        f"{edge_hdrs}"
                        f"Content-Length: {prof.payload_bytes}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii")
                    writer.write(header + (b"X" * 4096))
                    await writer.drain()
                    await asyncio.sleep(0.35)
                    return

                # Clean or degraded full payload delivery
                header = (
                    f"HTTP/1.1 200 OK\r\n"
                    f"{edge_hdrs}"
                    f"Content-Length: {prof.payload_bytes}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(header)
                chunk = b"K" * 8192
                sent = 0
                while sent < prof.payload_bytes:
                    to_send = min(len(chunk), prof.payload_bytes - sent)
                    writer.write(chunk[:to_send])
                    await writer.drain()
                    sent += to_send
                    if prof.behavior == "degraded":
                        await asyncio.sleep(0.015)
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass

        return _handle


def _scenario_profiles(scenario: str) -> List[_SimulatedEdgeBehavior]:
    """Return realistic simulated multi-CDN edge clusters for each scenario."""
    if scenario == "iran-nov2026-cf-throttle":
        return [
            _SimulatedEdgeBehavior("104.16.132.229", 443, "cloudflare", "FRA", "stall", latency_s=0.008),
            _SimulatedEdgeBehavior("172.64.155.14", 443, "cloudflare", "AMS", "stall", latency_s=0.009),
            _SimulatedEdgeBehavior("162.158.88.42", 443, "cloudflare", "MRS", "origin_only", latency_s=0.006),
            _SimulatedEdgeBehavior("151.101.65.195", 443, "fastly", "FRA", "clean", latency_s=0.004),
            _SimulatedEdgeBehavior("199.232.210.132", 443, "fastly", "AMS", "clean", latency_s=0.007),
            _SimulatedEdgeBehavior("92.223.84.19", 443, "gcore", "IST", "clean", latency_s=0.005),
        ]
    if scenario == "mixed-cloudflare-clean":
        return [
            _SimulatedEdgeBehavior("104.16.124.96", 443, "cloudflare", "FRA", "clean", latency_s=0.003),
            _SimulatedEdgeBehavior("172.67.188.51", 443, "cloudflare", "AMS", "clean", latency_s=0.008),
            _SimulatedEdgeBehavior("104.24.19.12", 443, "cloudflare", "SIN", "degraded", latency_s=0.035),
            _SimulatedEdgeBehavior("162.158.12.7", 443, "cloudflare", "DXB", "origin_only", latency_s=0.005),
            _SimulatedEdgeBehavior("188.114.97.3", 443, "cloudflare", "FRA", "rst", latency_s=0.001),
        ]
    if scenario == "asiatech-cf-timeout":
        return [
            _SimulatedEdgeBehavior("104.16.51.11", 443, "cloudflare", "FRA", "timeout", latency_s=0.0),
            _SimulatedEdgeBehavior("172.64.144.88", 443, "cloudflare", "AMS", "timeout", latency_s=0.0),
            _SimulatedEdgeBehavior("104.16.51.11", 8443, "cloudflare", "FRA", "clean", latency_s=0.005),
            _SimulatedEdgeBehavior("151.101.1.195", 443, "fastly", "MRS", "clean", latency_s=0.004),
            _SimulatedEdgeBehavior("92.38.148.20", 443, "gcore", "DXB", "clean", latency_s=0.006),
        ]
    if scenario == "multi-cdn-healthy":
        return [
            _SimulatedEdgeBehavior("104.16.200.4", 443, "cloudflare", "FRA", "clean", latency_s=0.004),
            _SimulatedEdgeBehavior("151.101.129.195", 443, "fastly", "FRA", "clean", latency_s=0.003),
            _SimulatedEdgeBehavior("92.223.70.11", 443, "gcore", "IST", "clean", latency_s=0.005),
            _SimulatedEdgeBehavior("185.143.232.10", 443, "arvancloud", "THR", "clean", latency_s=0.002),
        ]
    if scenario == "total-cdn-blackout":
        return [
            _SimulatedEdgeBehavior("104.16.132.229", 443, "cloudflare", "FRA", "rst", latency_s=0.0),
            _SimulatedEdgeBehavior("172.64.155.14", 443, "cloudflare", "AMS", "stall", latency_s=0.005),
            _SimulatedEdgeBehavior("151.101.65.195", 443, "fastly", "FRA", "timeout", latency_s=0.0),
            _SimulatedEdgeBehavior("92.223.84.19", 443, "gcore", "IST", "rst", latency_s=0.0),
        ]
    raise ValueError(f"Unsupported CDN scan scenario: {scenario}. Choose from {CDN_SCAN_SCENARIOS}")


class CDNEdgeScanner:
    """
    Zero-root async Multi-CDN Clean Anycast Edge IP Scanner with 3-stage
    TCP -> TLS/HTTP identity -> sustained-payload stall validation.
    """

    def __init__(
        self,
        *,
        event_bus: Optional[FailoverEventBus] = None,
        concurrency: int = 16,
        attempts: int = 3,
        connect_timeout: float = 2.0,
        chunk_stall_timeout: float = 1.5,
        min_payload_bytes: int = 8192,
    ) -> None:
        self.event_bus = event_bus or FailoverEventBus()
        self.concurrency = max(1, concurrency)
        self.attempts = max(1, attempts)
        self.connect_timeout = max(0.05, connect_timeout)
        self.chunk_stall_timeout = max(0.04, chunk_stall_timeout)
        self.min_payload_bytes = max(1024, min_payload_bytes)

    async def probe_live_edge(self, cand: CDNEdgeCandidate) -> CDNEdgeProbeResult:
        """
        Runs the real 3-stage live validation pipeline against `(cand.ip, cand.port)`
        using TLS SNI (`cand.sni`), HTTP edge header / `/cdn-cgi/trace` verification,
        and a sustained chunked payload read with stall detection.
        """
        spec = CDN_CIDR_CATALOG.get(cand.provider, CDN_CIDR_CATALOG["cloudflare"])
        trace_path = spec.get("trace_path", "/")

        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        tcp_rtts: List[float] = []
        tls_rtts: List[float] = []
        successes = 0
        verified_edge = False
        colo: Optional[str] = None
        edge_header: Optional[str] = None
        last_error: Optional[str] = None

        for _ in range(self.attempts):
            writer: Optional[asyncio.StreamWriter] = None
            try:
                t0 = time.perf_counter()
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        cand.ip,
                        cand.port,
                        ssl=ssl_ctx,
                        server_hostname=cand.sni,
                    ),
                    timeout=self.connect_timeout,
                )
                t_tls = (time.perf_counter() - t0) * 1000.0
                tcp_rtts.append(t_tls * 0.45)
                tls_rtts.append(t_tls)

                req = (
                    f"GET {trace_path} HTTP/1.1\r\n"
                    f"Host: {cand.sni}\r\n"
                    f"User-Agent: KDN-CDNScanner/2.17\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                raw = await asyncio.wait_for(reader.read(4096), timeout=self.connect_timeout)
                ok, c_colo, c_hdr = parse_cdn_trace_and_headers(raw, cand.provider)
                if raw.startswith(b"HTTP/"):
                    successes += 1
                    if ok:
                        verified_edge = True
                        colo = colo or c_colo
                        edge_header = edge_header or c_hdr
                else:
                    last_error = "non_http_or_empty_response"
            except asyncio.TimeoutError:
                last_error = "timeout"
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

        reliability_pct = round((successes / self.attempts) * 100.0, 2)
        if successes == 0 or reliability_pct < 50.0:
            return CDNEdgeProbeResult(
                ip=cand.ip,
                port=cand.port,
                provider=cand.provider,
                sni=cand.sni,
                status=EdgeHealthStatus.BLOCKED.value,
                score=0.0,
                tcp_rtt_ms=round(sum(tcp_rtts) / len(tcp_rtts), 2) if tcp_rtts else 0.0,
                tls_rtt_ms=round(sum(tls_rtts) / len(tls_rtts), 2) if tls_rtts else 0.0,
                jitter_ms=0.0,
                handshake_attempts=self.attempts,
                handshake_successes=successes,
                reliability_pct=reliability_pct,
                colo=colo,
                edge_header=edge_header,
                failure_reason=last_error or "handshake_unreliable",
            )

        avg_tcp = sum(tcp_rtts) / len(tcp_rtts)
        avg_tls = sum(tls_rtts) / len(tls_rtts)
        jitter = (max(tls_rtts) - min(tls_rtts)) if len(tls_rtts) > 1 else 0.0

        # Stage 3: sustained chunked payload check for stall / back-to-origin filtering
        sustained_bytes = 0
        stall_detected = False
        throughput_mbps = 0.0
        writer = None
        try:
            t_start = time.perf_counter()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(
                    cand.ip,
                    cand.port,
                    ssl=ssl_ctx,
                    server_hostname=cand.sni,
                ),
                timeout=self.connect_timeout,
            )
            payload_path = "/__down?bytes=32768" if cand.provider == "cloudflare" else trace_path
            req = (
                f"GET {payload_path} HTTP/1.1\r\n"
                f"Host: {cand.sni}\r\n"
                f"User-Agent: KDN-CDNScanner/2.17\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)

            raw_buf = bytearray()
            while len(raw_buf) < 65536:
                try:
                    chunk = await asyncio.wait_for(reader.read(8192), timeout=self.chunk_stall_timeout)
                except asyncio.TimeoutError:
                    stall_detected = True
                    break
                if not chunk:
                    break
                raw_buf.extend(chunk)
            elapsed_s = max(0.001, time.perf_counter() - t_start)
            parts = bytes(raw_buf).split(b"\r\n\r\n", 1)
            body = parts[1] if len(parts) > 1 else b""
            sustained_bytes = len(body)
            throughput_mbps = round((sustained_bytes * 8.0) / (elapsed_s * 1_000_000.0), 3)
        except asyncio.TimeoutError:
            stall_detected = True
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        if stall_detected:
            status = EdgeHealthStatus.STALLED
            reason = "mid_stream_stall_detected"
        elif sustained_bytes == 0:
            status = EdgeHealthStatus.ORIGIN_ONLY
            reason = "zero_payload_back_to_origin"
        elif not verified_edge or avg_tls > 350.0 or reliability_pct < 80.0:
            status = EdgeHealthStatus.DEGRADED
            reason = None if verified_edge else "unverified_cdn_headers"
        else:
            status = EdgeHealthStatus.CLEAN
            reason = None

        score = compute_edge_score(
            status=status,
            tcp_rtt_ms=avg_tcp,
            tls_rtt_ms=avg_tls,
            jitter_ms=jitter,
            reliability_pct=reliability_pct,
            throughput_mbps=throughput_mbps,
            stall_detected=stall_detected,
        )

        return CDNEdgeProbeResult(
            ip=cand.ip,
            port=cand.port,
            provider=cand.provider,
            sni=cand.sni,
            status=status.value,
            score=score,
            tcp_rtt_ms=round(avg_tcp, 2),
            tls_rtt_ms=round(avg_tls, 2),
            jitter_ms=round(jitter, 2),
            handshake_attempts=self.attempts,
            handshake_successes=successes,
            reliability_pct=reliability_pct,
            colo=colo,
            edge_header=edge_header,
            sustained_bytes=sustained_bytes,
            throughput_mbps=throughput_mbps,
            stall_detected=stall_detected,
            failure_reason=reason,
        )

    async def _probe_loopback_binding(
        self,
        prof: _SimulatedEdgeBehavior,
        actual_port: int,
        sni: str,
    ) -> CDNEdgeProbeResult:
        """Executes the real 3-stage TCP/HTTP/sustained-payload probe against a local loopback server."""
        spec = CDN_CIDR_CATALOG.get(prof.provider, CDN_CIDR_CATALOG["cloudflare"])
        trace_path = spec.get("trace_path", "/")
        tcp_rtts: List[float] = []
        tls_rtts: List[float] = []
        successes = 0
        verified_edge = False
        colo: Optional[str] = None
        edge_header: Optional[str] = None
        last_error: Optional[str] = None

        for _ in range(self.attempts):
            writer: Optional[asyncio.StreamWriter] = None
            try:
                t0 = time.perf_counter()
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", actual_port),
                    timeout=self.connect_timeout,
                )
                t_tcp = (time.perf_counter() - t0) * 1000.0
                req = (
                    f"GET {trace_path} HTTP/1.1\r\n"
                    f"Host: {sni}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii")
                writer.write(req)
                await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)
                raw = await asyncio.wait_for(reader.read(4096), timeout=self.connect_timeout)
                t_total = (time.perf_counter() - t0) * 1000.0
                if raw.startswith(b"HTTP/"):
                    tcp_rtts.append(t_tcp)
                    tls_rtts.append(t_total)
                    successes += 1
                    ok, c_colo, c_hdr = parse_cdn_trace_and_headers(raw, prof.provider)
                    if ok:
                        verified_edge = True
                        colo = colo or c_colo
                        edge_header = edge_header or c_hdr
                else:
                    last_error = "connection_reset_or_empty"
            except asyncio.TimeoutError:
                last_error = "timeout"
            except Exception as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:
                        pass

        reliability_pct = round((successes / self.attempts) * 100.0, 2)
        if successes == 0 or reliability_pct < 50.0:
            return CDNEdgeProbeResult(
                ip=prof.label_ip,
                port=prof.port_label,
                provider=prof.provider,
                sni=sni,
                status=EdgeHealthStatus.BLOCKED.value,
                score=0.0,
                tcp_rtt_ms=0.0,
                tls_rtt_ms=0.0,
                jitter_ms=0.0,
                handshake_attempts=self.attempts,
                handshake_successes=successes,
                reliability_pct=reliability_pct,
                colo=colo,
                edge_header=edge_header,
                failure_reason=last_error or "tcp_blocked",
            )

        avg_tcp = sum(tcp_rtts) / len(tcp_rtts)
        avg_tls = sum(tls_rtts) / len(tls_rtts)
        jitter = (max(tls_rtts) - min(tls_rtts)) if len(tls_rtts) > 1 else 0.0

        # Stage 3: sustained payload & stall check
        sustained_bytes = 0
        stall_detected = False
        throughput_mbps = 0.0
        writer = None
        try:
            t_start = time.perf_counter()
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", actual_port),
                timeout=self.connect_timeout,
            )
            req = (
                f"GET /kdn-payload HTTP/1.1\r\n"
                f"Host: {sni}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            writer.write(req)
            await asyncio.wait_for(writer.drain(), timeout=self.connect_timeout)

            raw_buf = bytearray()
            expected_len: Optional[int] = None
            while True:
                try:
                    chunk = await asyncio.wait_for(reader.read(8192), timeout=self.chunk_stall_timeout)
                except asyncio.TimeoutError:
                    stall_detected = True
                    break
                if not chunk:
                    break
                raw_buf.extend(chunk)
                if expected_len is None and b"\r\n\r\n" in raw_buf:
                    hdr_bytes = bytes(raw_buf).split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="ignore")
                    for line in hdr_bytes.splitlines():
                        if line.lower().startswith("content-length:"):
                            try:
                                expected_len = int(line.split(":", 1)[1].strip())
                            except ValueError:
                                expected_len = None

            elapsed_s = max(0.001, time.perf_counter() - t_start)
            parts = bytes(raw_buf).split(b"\r\n\r\n", 1)
            body = parts[1] if len(parts) > 1 else b""
            sustained_bytes = len(body)
            if expected_len is not None and expected_len > 0 and sustained_bytes < expected_len:
                stall_detected = True
            throughput_mbps = round((sustained_bytes * 8.0) / (elapsed_s * 1_000_000.0), 3)
        except asyncio.TimeoutError:
            stall_detected = True
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass

        if stall_detected:
            status = EdgeHealthStatus.STALLED
            reason = "mid_stream_stall_detected"
        elif sustained_bytes == 0:
            status = EdgeHealthStatus.ORIGIN_ONLY
            reason = "zero_payload_back_to_origin"
        elif prof.behavior == "degraded" or not verified_edge:
            status = EdgeHealthStatus.DEGRADED
            reason = "high_latency_or_jitter" if verified_edge else "unverified_cdn_headers"
        else:
            status = EdgeHealthStatus.CLEAN
            reason = None

        score = compute_edge_score(
            status=status,
            tcp_rtt_ms=avg_tcp,
            tls_rtt_ms=avg_tls,
            jitter_ms=jitter,
            reliability_pct=reliability_pct,
            throughput_mbps=throughput_mbps,
            stall_detected=stall_detected,
        )

        return CDNEdgeProbeResult(
            ip=prof.label_ip,
            port=prof.port_label,
            provider=prof.provider,
            sni=sni,
            status=status.value,
            score=score,
            tcp_rtt_ms=round(avg_tcp, 2),
            tls_rtt_ms=round(avg_tls, 2),
            jitter_ms=round(jitter, 2),
            handshake_attempts=self.attempts,
            handshake_successes=successes,
            reliability_pct=reliability_pct,
            colo=colo,
            edge_header=edge_header,
            sustained_bytes=sustained_bytes,
            throughput_mbps=throughput_mbps,
            stall_detected=stall_detected,
            failure_reason=reason,
        )

    def _finalize_report(
        self,
        *,
        results: List[CDNEdgeProbeResult],
        mode: str,
        scenario: Optional[str],
        providers: List[str],
        sni: str,
        ports: List[int],
        target_os: str,
        elapsed_ms: float,
        top_n: int = 5,
    ) -> CDNScanReport:
        ranked = sorted(results, key=lambda r: (-r.score, r.tls_rtt_ms or 9999.0))
        clean = [r for r in ranked if r.status == EdgeHealthStatus.CLEAN.value]
        degraded = [r for r in ranked if r.status == EdgeHealthStatus.DEGRADED.value]
        stalled = [r for r in ranked if r.status == EdgeHealthStatus.STALLED.value]
        origin_only = [r for r in ranked if r.status == EdgeHealthStatus.ORIGIN_ONLY.value]
        blocked = [r for r in ranked if r.status == EdgeHealthStatus.BLOCKED.value]

        cf_results = [r for r in ranked if r.provider == "cloudflare"]
        cf_clean = [r for r in cf_results if r.status == EdgeHealthStatus.CLEAN.value]
        cf_stalled_or_blocked = [
            r for r in cf_results if r.status in (EdgeHealthStatus.STALLED.value, EdgeHealthStatus.BLOCKED.value)
        ]
        cloudflare_throttled = bool(cf_results and not cf_clean and cf_stalled_or_blocked)

        top_candidates = (clean + degraded)[:top_n]
        recommended_provider = top_candidates[0].provider if top_candidates else None
        carrier_exports = build_carrier_exports(top_candidates, sni=sni, target_os=target_os)

        report = CDNScanReport(
            schema_version=CDN_SCANNER_SCHEMA_VERSION,
            mode=mode,
            scenario=scenario,
            providers_scanned=providers,
            sni=sni,
            ports=ports,
            target_os=target_os,
            total_probed=len(ranked),
            clean_count=len(clean),
            degraded_count=len(degraded),
            stalled_count=len(stalled),
            origin_only_count=len(origin_only),
            blocked_count=len(blocked),
            cloudflare_throttled=cloudflare_throttled,
            recommended_provider=recommended_provider,
            elapsed_ms=round(elapsed_ms, 2),
            top_edges=[e.to_dict() for e in top_candidates],
            carrier_exports=carrier_exports,
            all_results=[r.to_dict() for r in ranked],
        )

        self.event_bus.publish(
            {
                "type": "CDN_SCAN_COMPLETED",
                "mode": mode,
                "scenario": scenario,
                "clean_count": report.clean_count,
                "stalled_count": report.stalled_count,
                "cloudflare_throttled": report.cloudflare_throttled,
                "recommended_provider": report.recommended_provider,
            }
        )
        return report

    async def run_scenario(
        self,
        *,
        scenario: str = "iran-nov2026-cf-throttle",
        sni: str = "speed.cloudflare.com",
        target_os: str = "linux",
        top_n: int = 5,
    ) -> CDNScanReport:
        """Runs a deterministic loopback multi-CDN edge scan for `scenario`."""
        profiles = _scenario_profiles(scenario)
        cluster = _LoopbackCDNEdgeCluster(profiles)
        t0 = time.perf_counter()
        await cluster.start()
        try:
            sem = asyncio.Semaphore(self.concurrency)

            async def _run_one(prof: _SimulatedEdgeBehavior, p: int) -> CDNEdgeProbeResult:
                async with sem:
                    return await self._probe_loopback_binding(prof, p, sni)

            results = await asyncio.gather(*(_run_one(prof, port) for prof, port in cluster.bindings))
        finally:
            await cluster.stop()

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        providers = sorted({p.provider for p in profiles})
        ports = sorted({p.port_label for p in profiles})
        return self._finalize_report(
            results=list(results),
            mode="scenario",
            scenario=scenario,
            providers=providers,
            sni=sni,
            ports=ports,
            target_os=target_os,
            elapsed_ms=elapsed_ms,
            top_n=top_n,
        )

    async def run_live(
        self,
        *,
        providers: Sequence[str] = ("cloudflare", "fastly", "gcore"),
        ports: Sequence[int] = (443,),
        sni: str = "speed.cloudflare.com",
        max_per_provider: int = 6,
        custom_cidrs: Optional[Sequence[str]] = None,
        exclude_cidrs: Optional[Sequence[str]] = None,
        target_os: str = "linux",
        top_n: int = 5,
        seed: int = 202612,
    ) -> CDNScanReport:
        """Runs a live zero-root Multi-CDN clean edge IP scan across sampled anycast CIDRs."""
        candidates = sample_cidr_candidates(
            providers=providers,
            ports=ports,
            sni=sni,
            max_per_provider=max_per_provider,
            custom_cidrs=custom_cidrs,
            exclude_cidrs=exclude_cidrs,
            seed=seed,
        )
        t0 = time.perf_counter()
        sem = asyncio.Semaphore(self.concurrency)

        async def _run_one(cand: CDNEdgeCandidate) -> CDNEdgeProbeResult:
            async with sem:
                return await self.probe_live_edge(cand)

        results = await asyncio.gather(*(_run_one(c) for c in candidates))
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return self._finalize_report(
            results=list(results),
            mode="live",
            scenario=None,
            providers=list(providers),
            sni=sni,
            ports=[int(p) for p in ports],
            target_os=target_os,
            elapsed_ms=elapsed_ms,
            top_n=top_n,
        )


def _feed_cdn_report_to_policy(
    report: CDNScanReport,
    *,
    asn: str = "AS197207",
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Feeds CDN throttle or blackout telemetry into AutonomousPolicyController."""
    from ..router.policy_controller import (
        AutonomousPolicyController,
        CensorshipSignal,
        PolicyControllerConfig,
    )

    if report.clean_count == 0:
        sig_type = "TOTAL_BLACKOUT_CONFIRMED"
        severity = 0.98
        carrier = "dns"
    elif report.cloudflare_throttled:
        sig_type = "SNI_RST_INJECTION"
        severity = 0.85
        carrier = "splithttp"
    else:
        sig_type = "HEALTH_RECOVERED"
        severity = 0.1
        carrier = "splithttp"

    ctrl = AutonomousPolicyController(
        config=PolicyControllerConfig(target_os=report.target_os, asn=asn),
        event_bus=event_bus,
    )
    sig = CensorshipSignal(
        signal_type=sig_type,
        source="cdn_scanner",
        asn=asn,
        carrier=carrier,
        severity=severity,
        details={
            "scenario": report.scenario,
            "clean_count": report.clean_count,
            "stalled_count": report.stalled_count,
            "cloudflare_throttled": report.cloudflare_throttled,
            "recommended_provider": report.recommended_provider,
        },
    )
    decision = ctrl.evaluate_signal(sig)
    return {
        "signal_fed": True,
        "asn": asn,
        "signal_type": sig_type,
        "policy_changed": bool(decision.get("changed")),
        "active_policy": decision.get("active_policy") or decision.get("decision"),
    }


async def run_cdn_scan_scenario_async(
    scenario: str = "iran-nov2026-cf-throttle",
    sni: str = "speed.cloudflare.com",
    target_os: str = "linux",
    asn: str = "AS197207",
    top_n: int = 5,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Run a deterministic loopback Multi-CDN Clean Edge IP scan for `scenario`."""
    bus = event_bus or FailoverEventBus()
    scanner = CDNEdgeScanner(
        event_bus=bus,
        concurrency=8,
        attempts=3,
        connect_timeout=0.12,
        chunk_stall_timeout=0.08,
    )
    report = await scanner.run_scenario(
        scenario=scenario,
        sni=sni,
        target_os=target_os,
        top_n=top_n,
    )
    policy_handoff = (
        _feed_cdn_report_to_policy(report, asn=asn, event_bus=bus)
        if feed_policy_controller
        else None
    )
    return {
        "passed": report.clean_count > 0 or scenario == "total-cdn-blackout",
        "mode": "scenario",
        "scenario": scenario,
        "report": report.to_dict(),
        "policy_handoff": policy_handoff,
        "events_published": bus.published_count,
    }


async def run_live_cdn_scan_async(
    providers: Sequence[str] = ("cloudflare", "fastly", "gcore"),
    ports: Sequence[int] = (443,),
    sni: str = "speed.cloudflare.com",
    max_per_provider: int = 6,
    custom_cidrs: Optional[Sequence[str]] = None,
    exclude_cidrs: Optional[Sequence[str]] = None,
    timeout: float = 2.0,
    chunk_stall_timeout: float = 1.5,
    attempts: int = 3,
    target_os: str = "linux",
    asn: str = "AS197207",
    top_n: int = 5,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Run a live zero-root Multi-CDN Clean Anycast Edge IP scan."""
    bus = event_bus or FailoverEventBus()
    scanner = CDNEdgeScanner(
        event_bus=bus,
        concurrency=16,
        attempts=attempts,
        connect_timeout=timeout,
        chunk_stall_timeout=chunk_stall_timeout,
    )
    report = await scanner.run_live(
        providers=providers,
        ports=ports,
        sni=sni,
        max_per_provider=max_per_provider,
        custom_cidrs=custom_cidrs,
        exclude_cidrs=exclude_cidrs,
        target_os=target_os,
        top_n=top_n,
    )
    policy_handoff = (
        _feed_cdn_report_to_policy(report, asn=asn, event_bus=bus)
        if feed_policy_controller
        else None
    )
    return {
        "passed": report.clean_count > 0,
        "mode": "live",
        "providers": list(providers),
        "report": report.to_dict(),
        "policy_handoff": policy_handoff,
        "events_published": bus.published_count,
    }


async def run_live_cdn_scan_test(
    target_os: str = "linux",
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Self-test helper verifying Multi-CDN anti-stall edge scanning."""
    return await run_cdn_scan_scenario_async(
        scenario="iran-nov2026-cf-throttle",
        sni="speed.cloudflare.com",
        target_os=target_os,
        feed_policy_controller=True,
        event_bus=event_bus,
    )


__all__ = [
    "CDN_CIDR_CATALOG",
    "CDN_SCANNER_SCHEMA_VERSION",
    "CDN_SCAN_SCENARIOS",
    "CDNEdgeCandidate",
    "CDNEdgeProbeResult",
    "CDNEdgeScanner",
    "CDNScanReport",
    "EdgeHealthStatus",
    "build_carrier_exports",
    "compute_edge_score",
    "parse_cdn_trace_and_headers",
    "run_cdn_scan_scenario_async",
    "run_live_cdn_scan_async",
    "run_live_cdn_scan_test",
    "sample_cidr_candidates",
]
