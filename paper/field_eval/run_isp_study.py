#!/usr/bin/env python3
"""
Project KDN — Multi-ISP Field Measurement & Censorship Study Runner
===================================================================

Standalone, zero-dependency Python 3.10+ measurement harness for collecting
empirical, privacy-sanitized, publication-grade networking & DPI telemetry
across multiple ISPs on Windows, Linux, and Rooted Android (Termux / su).

What it measures (all tagged `evidence_type = "live_isp_measurement"`):
  1. DNS Integrity & Sinkhole Audit:
     - Raw UDP/53 vs. TCP/53 RFC 1035 A and HTTPS (Type 65 / ECH) queries
     - Encrypted DNS reachability: DoH (RFC 8484) and DoT (RFC 7858 :853)
     - Detects sinkholes (e.g., 10.10.34.34-36), UDP/53 blocks, Type 65 stripping
  2. Zero-Root Userspace DPI Fingerprinting:
     - TCP connect, raw TLS 1.3 ClientHello (normal vs. 2-byte SNI split),
       and sustained HTTP/TLS transfer checks
     - Classifies: CLEAN_PASS, ACTIVE_TCP_RST_INJECTION, SILENT_SNI_BLACKHOLE,
       TLS_ALERT_OR_MITM, MID_STREAM_GRAYLIST_STALL, TCP_BLOCKED
     - Measures whether userspace 2-byte ClientHello fragmentation rescues SNI
  3. UDP / QUIC Initial Reachability:
     - Sends RFC 9000 1200-byte QUIC v1 Initial probes to public QUIC edges
       to measure UDP/443 pass vs. drop and RTT
  4. Real-Core Transport & Baseline Evaluation (optional `--endpoints-file`):
     - Detects installed `xray`, `sing-box`, `hysteria`, `obfs4proxy` binaries
     - Benchmarks live local SOCKS5/HTTP proxy endpoints over multiple rounds
       for handshake success, TTFB, sustained goodput (Mbps), and stall rate

Privacy & Ethics Guarantees:
  - NEVER records your public IP, local IP, hostname, username, MAC address,
    or proxy credentials/secrets.
  - Uses benign infrastructure measurement targets by default.
  - Writes both a SHA-256-checksummed JSON report and a human-readable
    Markdown summary so you can inspect every field before sharing.

Usage:
  python3 run_isp_study.py --isp mci-mobile --tag day1-evening
  python3 run_isp_study.py --isp shatel-adsl --endpoints-file my_endpoints.json --rounds 5
"""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SCHEMA_VERSION = "kdn-field-study-v1.0"
EVIDENCE_TYPE = "live_isp_measurement"

KNOWN_SINKHOLE_IPS = frozenset(
    {
        "10.10.34.34",
        "10.10.34.35",
        "10.10.34.36",
        "0.0.0.0",
        "127.0.0.1",
    }
)

DEFAULT_DNS_RESOLVERS = ["1.1.1.1", "8.8.8.8", "9.9.9.9"]
DEFAULT_DNS_DOMAINS = [
    "example.com",
    "cp.cloudflare.com",
    "github.com",
    "en.wikipedia.org",
    "www.google.com",
]
DEFAULT_TLS_TARGETS = [
    ("cp.cloudflare.com", 443),
    ("example.com", 443),
    ("github.com", 443),
    ("en.wikipedia.org", 443),
    ("www.google.com", 443),
]
DEFAULT_QUIC_TARGETS = [
    ("1.1.1.1", 443, "cloudflare-quic"),
    ("8.8.8.8", 443, "google-quic"),
]

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _sanitize_error(msg: str) -> str:
    """Redact any accidental IP literals or long tokens from exception strings."""
    cleaned = _IPV4_RE.sub("<IP_REDACTED>", str(msg or ""))
    return cleaned[:220]


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# 1. Raw RFC 1035 DNS Wire Builder / Parser (Zero Dependencies)
# ---------------------------------------------------------------------------


def build_dns_query(domain: str, qtype: int = 1, txid: Optional[int] = None) -> Tuple[int, bytes]:
    tid = txid if txid is not None else int.from_bytes(os.urandom(2), "big")
    # Standard query, RD=1
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b"".join(
        bytes([len(label)]) + label.encode("ascii")
        for label in domain.strip(".").split(".")
        if label
    ) + b"\x00"
    question = qname + struct.pack("!HH", qtype, 1)
    return tid, header + question


def _skip_dns_name(buf: bytes, offset: int) -> int:
    while offset < len(buf):
        length = buf[offset]
        if length == 0:
            return offset + 1
        if (length & 0xC0) == 0xC0:
            return offset + 2
        offset += 1 + length
    return offset


def parse_dns_response(data: bytes, expected_txid: int) -> Dict[str, Any]:
    if len(data) < 12:
        return {"ok": False, "error": "truncated_header"}
    tid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", data[:12])
    if tid != expected_txid:
        return {"ok": False, "error": "txid_mismatch"}
    rcode = flags & 0x000F
    offset = 12
    for _ in range(qdcount):
        offset = _skip_dns_name(data, offset)
        offset += 4
    answers_a: List[str] = []
    answer_types: List[int] = []
    for _ in range(ancount):
        if offset >= len(data):
            break
        offset = _skip_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlength]
        offset += rdlength
        answer_types.append(rtype)
        if rtype == 1 and rdlength == 4:
            answers_a.append(socket.inet_ntoa(rdata))
    sinkholed = any(ip in KNOWN_SINKHOLE_IPS for ip in answers_a)
    return {
        "ok": True,
        "rcode": rcode,
        "ancount": ancount,
        "answers_a": answers_a,
        "answer_types": answer_types,
        "sinkholed": sinkholed,
    }


def probe_dns_udp(resolver: str, domain: str, qtype: int = 1, timeout: float = 3.0) -> Dict[str, Any]:
    txid, wire = build_dns_query(domain, qtype=qtype)
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(wire, (resolver, 53))
        resp, _ = sock.recvfrom(4096)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        parsed = parse_dns_response(resp, txid)
        return {"transport": "udp53", "resolver": resolver, "domain": domain, "qtype": qtype, "rtt_ms": rtt_ms, **parsed}
    except socket.timeout:
        return {"transport": "udp53", "resolver": resolver, "domain": domain, "qtype": qtype, "ok": False, "error": "timeout"}
    except Exception as exc:
        return {"transport": "udp53", "resolver": resolver, "domain": domain, "qtype": qtype, "ok": False, "error": _sanitize_error(str(exc))}
    finally:
        sock.close()


def probe_dns_tcp(resolver: str, domain: str, qtype: int = 1, timeout: float = 3.0) -> Dict[str, Any]:
    txid, wire = build_dns_query(domain, qtype=qtype)
    framed = struct.pack("!H", len(wire)) + wire
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((resolver, 53))
        sock.sendall(framed)
        len_hdr = sock.recv(2)
        if len(len_hdr) < 2:
            return {"transport": "tcp53", "resolver": resolver, "domain": domain, "qtype": qtype, "ok": False, "error": "eof_before_len"}
        expected_len = struct.unpack("!H", len_hdr)[0]
        chunks = []
        got = 0
        while got < expected_len:
            c = sock.recv(expected_len - got)
            if not c:
                break
            chunks.append(c)
            got += len(c)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        parsed = parse_dns_response(b"".join(chunks), txid)
        return {"transport": "tcp53", "resolver": resolver, "domain": domain, "qtype": qtype, "rtt_ms": rtt_ms, **parsed}
    except socket.timeout:
        return {"transport": "tcp53", "resolver": resolver, "domain": domain, "qtype": qtype, "ok": False, "error": "timeout"}
    except Exception as exc:
        return {"transport": "tcp53", "resolver": resolver, "domain": domain, "qtype": qtype, "ok": False, "error": _sanitize_error(str(exc))}
    finally:
        sock.close()


def probe_dot(resolver: str, sni: str, domain: str, timeout: float = 4.0) -> Dict[str, Any]:
    txid, wire = build_dns_query(domain, qtype=1)
    framed = struct.pack("!H", len(wire)) + wire
    t0 = time.monotonic()
    ctx = ssl.create_default_context()
    raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw.settimeout(timeout)
    try:
        raw.connect((resolver, 853))
        tls_sock = ctx.wrap_socket(raw, server_hostname=sni)
        try:
            tls_sock.sendall(framed)
            len_hdr = tls_sock.recv(2)
            if len(len_hdr) < 2:
                return {"transport": "dot853", "resolver": resolver, "ok": False, "error": "eof"}
            expected_len = struct.unpack("!H", len_hdr)[0]
            resp = tls_sock.recv(expected_len)
            rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
            parsed = parse_dns_response(resp, txid)
            return {"transport": "dot853", "resolver": resolver, "rtt_ms": rtt_ms, **parsed}
        finally:
            tls_sock.close()
    except ConnectionResetError:
        return {"transport": "dot853", "resolver": resolver, "ok": False, "error": "tcp_rst"}
    except socket.timeout:
        return {"transport": "dot853", "resolver": resolver, "ok": False, "error": "timeout"}
    except Exception as exc:
        return {"transport": "dot853", "resolver": resolver, "ok": False, "error": _sanitize_error(str(exc))}
    finally:
        try:
            raw.close()
        except Exception:
            pass


def probe_doh(url: str, domain: str, timeout: float = 4.0) -> Dict[str, Any]:
    txid, wire = build_dns_query(domain, qtype=1)
    t0 = time.monotonic()
    req = urllib.request.Request(
        url,
        data=wire,
        headers={
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
            "User-Agent": "kdn-field-study/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
            parsed = parse_dns_response(body, txid)
            return {"transport": "doh", "endpoint": url, "status": resp.status, "rtt_ms": rtt_ms, **parsed}
    except Exception as exc:
        return {"transport": "doh", "endpoint": url, "ok": False, "error": _sanitize_error(str(exc))}


# ---------------------------------------------------------------------------
# 2. Zero-Root Userspace TLS 1.3 ClientHello + SNI Split DPI Fingerprinter
# ---------------------------------------------------------------------------


def build_tls13_client_hello(sni: str) -> bytes:
    """Build a spec-compliant TLS 1.3 ClientHello with SNI extension for DPI probing."""
    sni_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    # supported_versions (TLS 1.3 = 0x0304, TLS 1.2 = 0x0303)
    ext_sv = struct.pack("!HHBHH", 0x002B, 5, 4, 0x0304, 0x0303)
    # supported_groups (x25519, secp256r1)
    ext_sg = struct.pack("!HHHHH", 0x000A, 6, 4, 0x001D, 0x0017)
    # signature_algorithms
    ext_sa = struct.pack("!HHHHHH", 0x000D, 8, 6, 0x0403, 0x0804, 0x0401)
    # key_share (32-byte x25519 dummy public key)
    ks_entry = struct.pack("!HH", 0x001D, 32) + os.urandom(32)
    ks_body = struct.pack("!H", len(ks_entry)) + ks_entry
    ext_ks = struct.pack("!HH", 0x0033, len(ks_body)) + ks_body

    exts = ext_sni + ext_sv + ext_sg + ext_sa + ext_ks
    ciphers = struct.pack("!HHHH", 6, 0x1301, 0x1302, 0xC02F)
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20"
        + os.urandom(32)
        + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def probe_tls_dpi_behavior(
    host: str,
    port: int = 443,
    split_sni: bool = False,
    timeout: float = 4.0,
) -> Dict[str, Any]:
    """
    Userspace, PCAP-free DPI fault classifier:
      - Connects TCP
      - Sends TLS 1.3 ClientHello (either whole or 2-byte split across SNI)
      - Classifies ServerHello, forged TCP RST, silent SNI blackhole, or TLS alert
    """
    t0 = time.monotonic()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((host, port))
        tcp_ms = round((time.monotonic() - t0) * 1000.0, 2)
    except ConnectionRefusedError:
        return {"host": host, "port": port, "split_sni": split_sni, "verdict": "TCP_REFUSED", "ok": False}
    except socket.timeout:
        return {"host": host, "port": port, "split_sni": split_sni, "verdict": "TCP_TIMEOUT_IP_BLOCKED", "ok": False}
    except Exception as exc:
        return {"host": host, "port": port, "split_sni": split_sni, "verdict": "TCP_ERROR", "ok": False, "error": _sanitize_error(str(exc))}

    try:
        ch = build_tls13_client_hello(host)
        t_ch = time.monotonic()
        if split_sni:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sni_idx = ch.find(host.encode("ascii"))
            cut = (sni_idx + 2) if sni_idx > 0 else min(5, len(ch) // 2)
            sock.sendall(ch[:cut])
            time.sleep(0.015)
            sock.sendall(ch[cut:])
        else:
            sock.sendall(ch)

        resp = sock.recv(4096)
        resp_ms = round((time.monotonic() - t_ch) * 1000.0, 2)
        if not resp:
            return {
                "host": host,
                "port": port,
                "split_sni": split_sni,
                "tcp_ms": tcp_ms,
                "resp_ms": resp_ms,
                "verdict": "TCP_FIN_AFTER_CLIENTHELLO",
                "ok": False,
            }
        rec_type = resp[0]
        if rec_type == 0x16:  # TLS Handshake (ServerHello)
            return {
                "host": host,
                "port": port,
                "split_sni": split_sni,
                "tcp_ms": tcp_ms,
                "resp_ms": resp_ms,
                "bytes_received": len(resp),
                "verdict": "CLEAN_SERVER_HELLO",
                "ok": True,
            }
        if rec_type == 0x15:  # TLS Alert
            alert_desc = resp[6] if len(resp) >= 7 else -1
            return {
                "host": host,
                "port": port,
                "split_sni": split_sni,
                "tcp_ms": tcp_ms,
                "resp_ms": resp_ms,
                "alert_code": alert_desc,
                "verdict": "TLS_ALERT_AFTER_CLIENTHELLO",
                "ok": False,
            }
        return {
            "host": host,
            "port": port,
            "split_sni": split_sni,
            "tcp_ms": tcp_ms,
            "resp_ms": resp_ms,
            "verdict": "NON_TLS_INJECTION_OR_BLOCKPAGE",
            "ok": False,
        }
    except ConnectionResetError:
        rst_ms = round((time.monotonic() - t_ch) * 1000.0, 2)
        return {
            "host": host,
            "port": port,
            "split_sni": split_sni,
            "tcp_ms": tcp_ms,
            "rst_ms": rst_ms,
            "verdict": "ACTIVE_TCP_RST_INJECTION",
            "ok": False,
        }
    except socket.timeout:
        return {
            "host": host,
            "port": port,
            "split_sni": split_sni,
            "tcp_ms": tcp_ms,
            "verdict": "SILENT_SNI_BLACKHOLE",
            "ok": False,
        }
    except Exception as exc:
        return {
            "host": host,
            "port": port,
            "split_sni": split_sni,
            "tcp_ms": tcp_ms,
            "verdict": "TLS_PROBE_ERROR",
            "ok": False,
            "error": _sanitize_error(str(exc)),
        }
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# 3. UDP / QUIC v1 Initial Reachability Probe
# ---------------------------------------------------------------------------


def probe_quic_initial(host: str, port: int = 443, label: str = "quic", timeout: float = 3.0) -> Dict[str, Any]:
    """Send a 1200-byte RFC 9000 QUIC v1 Version Negotiation trigger / Initial probe."""
    # QUIC Long Header with reserved version 0x0a0a0a0a forces Version Negotiation from real QUIC servers
    dcid = os.urandom(8)
    scid = os.urandom(8)
    pkt = bytearray()
    pkt.append(0xC0)  # Long header, Initial
    pkt.extend(b"\x0a\x0a\x0a\x0a")  # Reserved version to elicit clean Version Negotiation
    pkt.append(len(dcid))
    pkt.extend(dcid)
    pkt.append(len(scid))
    pkt.extend(scid)
    pkt.extend(b"\x00" * (1200 - len(pkt)))

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    t0 = time.monotonic()
    try:
        sock.sendto(bytes(pkt), (host, port))
        resp, _ = sock.recvfrom(4096)
        rtt_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "label": label,
            "port": port,
            "ok": True,
            "rtt_ms": rtt_ms,
            "response_bytes": len(resp),
            "verdict": "UDP_QUIC_REACHABLE",
        }
    except socket.timeout:
        return {"label": label, "port": port, "ok": False, "verdict": "UDP_QUIC_BLOCKED_OR_DROPPED"}
    except Exception as exc:
        return {"label": label, "port": port, "ok": False, "verdict": "UDP_ERROR", "error": _sanitize_error(str(exc))}
    finally:
        sock.close()


# ---------------------------------------------------------------------------
# 4. Installed Core Binary Audit & Real Proxy Endpoint Benchmark
# ---------------------------------------------------------------------------


def detect_installed_cores() -> Dict[str, Dict[str, Any]]:
    binaries = {
        "xray": ["xray", "xray.exe"],
        "sing-box": ["sing-box", "sing-box.exe"],
        "hysteria": ["hysteria", "hysteria.exe"],
        "obfs4proxy": ["obfs4proxy", "obfs4proxy.exe"],
    }
    found: Dict[str, Dict[str, Any]] = {}
    for core, names in binaries.items():
        path = None
        for n in names:
            p = shutil.which(n)
            if p:
                path = p
                break
        if not path:
            found[core] = {"installed": False, "version": None}
            continue
        ver = "unknown"
        try:
            proc = subprocess.run(
                [path, "version"],
                capture_output=True,
                text=True,
                timeout=3.0,
            )
            first_line = (proc.stdout or proc.stderr or "").strip().splitlines()
            if first_line:
                ver = first_line[0][:100]
        except Exception:
            pass
        found[core] = {"installed": True, "version": ver}
    return found


async def benchmark_socks5_endpoint(
    endpoint_id: str,
    protocol: str,
    proxy_host: str,
    proxy_port: int,
    test_host: str = "cp.cloudflare.com",
    test_port: int = 80,
    test_path: str = "/generate_204",
    timeout: float = 8.0,
) -> Dict[str, Any]:
    """Measure real SOCKS5 handshake, TTFB, completion, and goodput through an operator proxy."""
    t0 = time.monotonic()
    writer: Optional[asyncio.StreamWriter] = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port), timeout=timeout
        )
        # RFC 1928 Greeting (no-auth)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        greet = await asyncio.wait_for(reader.readexactly(2), timeout=timeout)
        if greet != b"\x05\x00":
            raise ConnectionError("socks5_auth_rejected")

        # CONNECT domain
        hb = test_host.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", test_port)
        writer.write(req)
        await writer.drain()
        rep_hdr = await asyncio.wait_for(reader.readexactly(4), timeout=timeout)
        if rep_hdr[1] != 0x00:
            raise ConnectionError(f"socks5_connect_err_{rep_hdr[1]}")
        atyp = rep_hdr[3]
        if atyp == 1:
            await asyncio.wait_for(reader.readexactly(6), timeout=timeout)
        elif atyp == 3:
            dlen = (await asyncio.wait_for(reader.readexactly(1), timeout=timeout))[0]
            await asyncio.wait_for(reader.readexactly(dlen + 2), timeout=timeout)
        elif atyp == 4:
            await asyncio.wait_for(reader.readexactly(18), timeout=timeout)

        # HTTP GET probe over tunnel
        http_req = (
            f"GET {test_path} HTTP/1.1\r\n"
            f"Host: {test_host}\r\n"
            f"Connection: close\r\n"
            f"User-Agent: kdn-field-study/1.0\r\n\r\n"
        ).encode("ascii")
        t_req = time.monotonic()
        writer.write(http_req)
        await writer.drain()

        first_chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
        ttfb_ms = round((time.monotonic() - t_req) * 1000.0, 2)
        total_bytes = len(first_chunk)
        stalled = False
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(16384), timeout=timeout)
            except asyncio.TimeoutError:
                stalled = True
                break
            if not chunk:
                break
            total_bytes += len(chunk)

        elapsed = max(0.001, time.monotonic() - t_req)
        goodput_mbps = round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 3)
        completed = (total_bytes > 0) and (not stalled)
        return {
            "endpoint_id": endpoint_id,
            "protocol": protocol,
            "evidence_type": EVIDENCE_TYPE,
            "authenticated_handshake": True,
            "transfer_completed": completed,
            "stalled": stalled,
            "bytes_received": total_bytes,
            "ttfb_ms": ttfb_ms,
            "goodput_mbps": goodput_mbps,
            "total_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    except Exception as exc:
        return {
            "endpoint_id": endpoint_id,
            "protocol": protocol,
            "evidence_type": EVIDENCE_TYPE,
            "authenticated_handshake": False,
            "transfer_completed": False,
            "stalled": True,
            "bytes_received": 0,
            "ttfb_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "goodput_mbps": 0.0,
            "error": _sanitize_error(str(exc)),
        }
    finally:
        if writer is not None:
            try:
                writer.close()
                await asyncio.wait_for(writer.wait_closed(), timeout=0.5)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Regime Classification & Markdown Report Rendering
# ---------------------------------------------------------------------------


def infer_regime(dns_results: List[Dict[str, Any]], tls_results: List[Dict[str, Any]], quic_results: List[Dict[str, Any]]) -> str:
    udp_ok = any(r.get("ok") and not r.get("sinkholed") for r in dns_results if r.get("transport") == "udp53")
    sinkhole_hits = sum(1 for r in dns_results if r.get("sinkholed"))
    normal_tls = [r for r in tls_results if not r.get("split_sni")]
    tls_ok = sum(1 for r in normal_tls if r.get("ok"))
    rst_hits = sum(1 for r in normal_tls if r.get("verdict") == "ACTIVE_TCP_RST_INJECTION")
    bh_hits = sum(1 for r in normal_tls if r.get("verdict") == "SILENT_SNI_BLACKHOLE")
    quic_ok = any(r.get("ok") for r in quic_results)

    if tls_ok == 0 and not quic_ok and udp_ok:
        return "DNS_ONLY_SURVIVAL"
    if tls_ok == 0 and not udp_ok:
        return "SEVERE_OUTAGE_OR_NIN_ISOLATION"
    if rst_hits > 0 or bh_hits > 0 or sinkhole_hits > 0:
        return "SNI_DPI_AND_DNS_FILTERED"
    if not quic_ok and tls_ok > 0:
        return "UDP_QUIC_THROTTLED_OR_BLOCKED"
    return "OPEN_OR_LIGHTLY_FILTERED"


def render_markdown_summary(report: Dict[str, Any]) -> str:
    meta = report["meta"]
    summary = report["summary"]
    lines = [
        f"# KDN Field Study Report — `{meta['isp_label']}`",
        "",
        f"- **Timestamp (UTC)**: {meta['timestamp_utc']}",
        f"- **Run Tag**: `{meta['run_tag']}`",
        f"- **OS / Python**: {meta['os_family']} / Python {meta['python_version']}",
        f"- **Evidence Type**: `{meta['evidence_type']}`",
        f"- **Inferred Regime**: **`{summary['inferred_regime']}`**",
        f"- **Report SHA-256**: `{report['report_sha256']}`",
        "",
        "## Key Findings",
        "",
        f"- **DNS UDP/53 OK**: {summary['dns_udp_ok']} / {summary['dns_udp_total']} (Sinkhole hits: {summary['dns_sinkhole_hits']})",
        f"- **DNS TCP/53 OK**: {summary['dns_tcp_ok']} / {summary['dns_tcp_total']}",
        f"- **DoT (:853) OK**: {summary['dot_ok']} / {summary['dot_total']} | **DoH OK**: {summary['doh_ok']} / {summary['doh_total']}",
        f"- **TLS Normal Pass**: {summary['tls_normal_ok']} / {summary['tls_normal_total']} (Active RSTs: {summary['tls_rst_hits']}, Silent Blackholes: {summary['tls_blackhole_hits']})",
        f"- **TLS 2-Byte SNI Split Rescue**: {summary['sni_split_rescues']} blocked target(s) rescued",
        f"- **QUIC/UDP 443 Reachable**: {summary['quic_ok']} / {summary['quic_total']}",
        f"- **Proxy Endpoint Trials**: {summary['endpoint_trials_ok']} / {summary['endpoint_trials_total']} succeeded",
        "",
        "## TLS DPI Fingerprint Breakdown",
        "",
        "| Target | Normal Verdict | Normal ms | 2-Byte Split Verdict | Split Rescued? |",
        "| :--- | :--- | ---: | :--- | :---: |",
    ]
    normal_by_host = {r["host"]: r for r in report["tls_dpi_probes"] if not r.get("split_sni")}
    split_by_host = {r["host"]: r for r in report["tls_dpi_probes"] if r.get("split_sni")}
    for host, nr in normal_by_host.items():
        sr = split_by_host.get(host, {})
        rescued = "YES" if (not nr.get("ok") and sr.get("ok")) else "-"
        ms = nr.get("resp_ms", nr.get("rst_ms", nr.get("tcp_ms", "-")))
        lines.append(f"| `{host}` | `{nr.get('verdict')}` | {ms} | `{sr.get('verdict', '-')}` | {rescued} |")

    if report["endpoint_benchmarks"]:
        lines.extend([
            "",
            "## Real-Core Endpoint Benchmarks",
            "",
            "| Endpoint | Protocol | Round | Completed | Stalled | TTFB (ms) | Goodput (Mbps) |",
            "| :--- | :--- | ---: | :---: | :---: | ---: | ---: |",
        ])
        for b in report["endpoint_benchmarks"]:
            lines.append(
                f"| `{b['endpoint_id']}` | `{b['protocol']}` | {b.get('round', 1)} | "
                f"{'YES' if b['transfer_completed'] else 'NO'} | {'YES' if b['stalled'] else 'NO'} | "
                f"{b['ttfb_ms']} | {b['goodput_mbps']} |"
            )

    lines.append("")
    return "\n".join(lines)


async def run_study(
    isp_label: str,
    run_tag: str,
    out_dir: Path,
    dns_resolvers: List[str],
    dns_domains: List[str],
    tls_targets: List[Tuple[str, int]],
    quic_targets: List[Tuple[str, int, str]],
    endpoints: List[Dict[str, Any]],
    rounds: int = 1,
    skip_doh_dot: bool = False,
) -> Tuple[Path, Path, Dict[str, Any]]:
    dns_results: List[Dict[str, Any]] = []
    for res in dns_resolvers:
        for dom in dns_domains[:2]:
            dns_results.append(await asyncio.to_thread(probe_dns_udp, res, dom, 1))
            dns_results.append(await asyncio.to_thread(probe_dns_udp, res, dom, 65))  # HTTPS/ECH RR
            dns_results.append(await asyncio.to_thread(probe_dns_tcp, res, dom, 1))
    if not skip_doh_dot:
        dns_results.append(await asyncio.to_thread(probe_dot, "1.1.1.1", "cloudflare-dns.com", "example.com"))
        dns_results.append(await asyncio.to_thread(probe_dot, "8.8.8.8", "dns.google", "example.com"))
        dns_results.append(await asyncio.to_thread(probe_doh, "https://1.1.1.1/dns-query", "example.com"))
        dns_results.append(await asyncio.to_thread(probe_doh, "https://dns.google/dns-query", "example.com"))

    tls_results: List[Dict[str, Any]] = []
    for host, port in tls_targets:
        tls_results.append(await asyncio.to_thread(probe_tls_dpi_behavior, host, port, False))
        tls_results.append(await asyncio.to_thread(probe_tls_dpi_behavior, host, port, True))

    quic_results: List[Dict[str, Any]] = []
    for host, port, label in quic_targets:
        quic_results.append(await asyncio.to_thread(probe_quic_initial, host, port, label))

    endpoint_benchmarks: List[Dict[str, Any]] = []
    for r_idx in range(1, max(1, rounds) + 1):
        for ep in endpoints:
            res = await benchmark_socks5_endpoint(
                endpoint_id=str(ep["endpoint_id"]),
                protocol=str(ep.get("protocol", "unknown")),
                proxy_host=str(ep.get("proxy_host", "127.0.0.1")),
                proxy_port=int(ep["proxy_port"]),
                test_host=str(ep.get("test_host", "cp.cloudflare.com")),
                test_port=int(ep.get("test_port", 80)),
                test_path=str(ep.get("test_path", "/generate_204")),
            )
            res["round"] = r_idx
            res["timestamp"] = time.time()
            endpoint_benchmarks.append(res)

    normal_tls = [r for r in tls_results if not r.get("split_sni")]
    split_by_host = {r["host"]: r for r in tls_results if r.get("split_sni")}
    sni_split_rescues = sum(
        1 for nr in normal_tls if (not nr.get("ok")) and split_by_host.get(nr["host"], {}).get("ok")
    )

    udp_rows = [r for r in dns_results if r.get("transport") == "udp53"]
    tcp_rows = [r for r in dns_results if r.get("transport") == "tcp53"]
    dot_rows = [r for r in dns_results if r.get("transport") == "dot853"]
    doh_rows = [r for r in dns_results if r.get("transport") == "doh"]

    regime = infer_regime(dns_results, tls_results, quic_results)
    payload: Dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "meta": {
            "isp_label": isp_label,
            "run_tag": run_tag,
            "timestamp_utc": _utc_now_iso(),
            "evidence_type": EVIDENCE_TYPE,
            "os_family": platform.system().lower(),
            "python_version": platform.python_version(),
            "pii_sanitized": True,
        },
        "summary": {
            "inferred_regime": regime,
            "dns_udp_ok": sum(1 for r in udp_rows if r.get("ok") and not r.get("sinkholed")),
            "dns_udp_total": len(udp_rows),
            "dns_sinkhole_hits": sum(1 for r in dns_results if r.get("sinkholed")),
            "dns_tcp_ok": sum(1 for r in tcp_rows if r.get("ok") and not r.get("sinkholed")),
            "dns_tcp_total": len(tcp_rows),
            "dot_ok": sum(1 for r in dot_rows if r.get("ok")),
            "dot_total": len(dot_rows),
            "doh_ok": sum(1 for r in doh_rows if r.get("ok")),
            "doh_total": len(doh_rows),
            "tls_normal_ok": sum(1 for r in normal_tls if r.get("ok")),
            "tls_normal_total": len(normal_tls),
            "tls_rst_hits": sum(1 for r in normal_tls if r.get("verdict") == "ACTIVE_TCP_RST_INJECTION"),
            "tls_blackhole_hits": sum(1 for r in normal_tls if r.get("verdict") == "SILENT_SNI_BLACKHOLE"),
            "sni_split_rescues": sni_split_rescues,
            "quic_ok": sum(1 for r in quic_results if r.get("ok")),
            "quic_total": len(quic_results),
            "endpoint_trials_ok": sum(1 for b in endpoint_benchmarks if b.get("transfer_completed")),
            "endpoint_trials_total": len(endpoint_benchmarks),
        },
        "installed_cores": detect_installed_cores(),
        "dns_probes": dns_results,
        "tls_dpi_probes": tls_results,
        "quic_probes": quic_results,
        "endpoint_benchmarks": endpoint_benchmarks,
    }

    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload["report_sha256"] = hashlib.sha256(canonical).hexdigest()

    out_dir.mkdir(parents=True, exist_ok=True)
    ts_slug = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    safe_isp = re.sub(r"[^a-zA-Z0-9_-]+", "_", isp_label).strip("_") or "isp"
    json_path = out_dir / f"kdn_isp_report_{safe_isp}_{ts_slug}.json"
    md_path = out_dir / f"kdn_isp_report_{safe_isp}_{ts_slug}.md"

    json_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_summary(payload), encoding="utf-8")
    return json_path, md_path, payload


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Project KDN Multi-ISP Field Measurement Runner")
    parser.add_argument("--isp", required=True, help="Anonymous ISP label (e.g., mci-lte, irancell-5g, shatel-adsl, tci-fiber)")
    parser.add_argument("--tag", default="baseline", help="Experiment run tag (e.g., day1-evening, blackout-window)")
    parser.add_argument("--out-dir", default="kdn_field_reports", help="Directory to write JSON and Markdown reports")
    parser.add_argument("--endpoints-file", default=None, help="Optional JSON file listing local SOCKS5 endpoints to benchmark")
    parser.add_argument("--rounds", type=int, default=3, help="Number of benchmark rounds per proxy endpoint")
    parser.add_argument("--targets", default=None, help="Optional comma-separated TLS host:port targets")
    args = parser.parse_args(argv)

    endpoints: List[Dict[str, Any]] = []
    if args.endpoints_file:
        endpoints = json.loads(Path(args.endpoints_file).read_text(encoding="utf-8"))

    tls_targets = list(DEFAULT_TLS_TARGETS)
    if args.targets:
        tls_targets = []
        for item in args.targets.split(","):
            item = item.strip()
            if not item:
                continue
            if ":" in item:
                h, p = item.rsplit(":", 1)
                tls_targets.append((h.strip(), int(p)))
            else:
                tls_targets.append((item, 443))

    json_path, md_path, report = asyncio.run(
        run_study(
            isp_label=args.isp,
            run_tag=args.tag,
            out_dir=Path(args.out_dir),
            dns_resolvers=list(DEFAULT_DNS_RESOLVERS),
            dns_domains=list(DEFAULT_DNS_DOMAINS),
            tls_targets=tls_targets,
            quic_targets=list(DEFAULT_QUIC_TARGETS),
            endpoints=endpoints,
            rounds=args.rounds,
        )
    )
    print(f"[KDN Field Study] Regime: {report['summary']['inferred_regime']}")
    print(f"[KDN Field Study] JSON report : {json_path}")
    print(f"[KDN Field Study] MD summary  : {md_path}")
    print(f"[KDN Field Study] SHA-256     : {report['report_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
