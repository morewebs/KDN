"""
Zero-Root Async `fake_sni` Prober & Candidate Scanner (`kdn.probe.sni_scanner`)
===============================================================================

Clean-room, unprivileged TCP/TLS ClientHello prober that tests candidate SNI
hostnames against a target host/port without raw sockets or root privileges.
Designed to identify whitelisted domestic or CDN-fronted SNIs that pass DPI
inspection and elicit a valid TLS ServerHello.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from kdn.platforms.windows_windivert import build_minimal_tls_client_hello

DEFAULT_CANDIDATE_SNIS: List[str] = [
    # Iranian domestic CDNs, portals, e-commerce, banking, and telecoms
    "cdn.aparat.com",
    "www.aparat.com",
    "static.digikala.com",
    "www.digikala.com",
    "api.arvancloud.ir",
    "cdn.arvancloud.ir",
    "shaparak.ir",
    "snapp.ir",
    "divar.ir",
    "torob.com",
    "cafebazaar.ir",
    "bale.ai",
    "eitaa.com",
    "rubika.ir",
    "filimo.com",
    "namava.ir",
    "varzesh3.com",
    "bmi.ir",
    "bankmellat.ir",
    "irancell.ir",
    "mci.ir",
    "sotoon.ir",
    "tapsi.ir",
    "alibaba.ir",
    # Cloudflare-fronted & global CDN / developer hostnames
    "www.cloudflare.com",
    "speed.cloudflare.com",
    "cdnjs.cloudflare.com",
    "workers.dev",
    "pages.dev",
    "www.shopify.com",
    "discord.com",
    "www.npmjs.com",
    "www.canva.com",
    "www.udemy.com",
    "www.medium.com",
    "www.patreon.com",
    "www.digitalocean.com",
    "www.gitlab.com",
    "www.glassdoor.com",
    "www.crunchyroll.com",
]

_TLS_VERSION_MAP: Dict[Tuple[int, int], str] = {
    (0x03, 0x00): "SSL 3.0",
    (0x03, 0x01): "TLS 1.0",
    (0x03, 0x02): "TLS 1.1",
    (0x03, 0x03): "TLS 1.2",
    (0x03, 0x04): "TLS 1.3",
}


@dataclass
class SNIProbeResult:
    """Outcome of a single unprivileged TLS ClientHello SNI probe."""

    sni: str
    target_host: str
    target_port: int
    passed: bool
    latency_ms: float
    tls_record_type: Optional[int]
    server_version: Optional[str]
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sni": self.sni,
            "target_host": self.target_host,
            "target_port": self.target_port,
            "passed": self.passed,
            "latency_ms": self.latency_ms,
            "tls_record_type": self.tls_record_type,
            "server_version": self.server_version,
            "error": self.error,
        }


def build_probe_client_hello(sni: str) -> bytes:
    """Builds a valid TLS ClientHello record carrying the given `sni` hostname."""
    return build_minimal_tls_client_hello(sni)


def is_tls_server_hello(data: bytes) -> Tuple[bool, Optional[int], Optional[str]]:
    """
    Inspects raw response bytes from a TLS server to determine whether they begin
    with a valid TLS Handshake (0x16) ServerHello (0x02) record.

    Returns:
        `(True, 0x16, version_str)` if a ServerHello header is detected, or
        `(False, data[0] if data else None, None)` otherwise.
    """
    if not data:
        return (False, None, None)

    record_type = data[0]
    if len(data) < 6 or record_type != 0x16 or data[5] != 0x02:
        return (False, record_type, None)

    ver_key = (data[1], data[2])
    version_str = _TLS_VERSION_MAP.get(ver_key, f"0x{data[1]:02x}{data[2]:02x}")
    return (True, 0x16, version_str)


async def probe_single_sni(
    target_host: str,
    target_port: int,
    sni: str,
    timeout: float = 3.0,
) -> SNIProbeResult:
    """
    Opens an unprivileged TCP connection to `(target_host, target_port)`, sends a
    TLS ClientHello carrying `sni`, reads up to 512 bytes, and classifies whether
    the server returned a TLS ServerHello.
    """
    start = time.perf_counter()
    writer: Optional[asyncio.StreamWriter] = None

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(target_host, target_port),
            timeout=timeout,
        )
        client_hello = build_probe_client_hello(sni)
        writer.write(client_hello)

        remaining = max(0.01, timeout - (time.perf_counter() - start))
        await asyncio.wait_for(writer.drain(), timeout=remaining)

        remaining = max(0.01, timeout - (time.perf_counter() - start))
        response = await asyncio.wait_for(reader.read(512), timeout=remaining)
        latency_ms = (time.perf_counter() - start) * 1000.0

        passed, record_type, version_str = is_tls_server_hello(response)
        error: Optional[str] = None
        if not passed:
            if not response:
                error = "connection closed without response (possible DPI RST)"
            elif record_type == 0x15:
                error = "tls_alert"
            else:
                error = f"unexpected_tls_record: 0x{record_type:02x}"

        return SNIProbeResult(
            sni=sni,
            target_host=target_host,
            target_port=target_port,
            passed=passed,
            latency_ms=latency_ms,
            tls_record_type=record_type,
            server_version=version_str,
            error=error,
        )
    except asyncio.TimeoutError:
        latency_ms = (time.perf_counter() - start) * 1000.0
        return SNIProbeResult(
            sni=sni,
            target_host=target_host,
            target_port=target_port,
            passed=False,
            latency_ms=latency_ms,
            tls_record_type=None,
            server_version=None,
            error="timeout",
        )
    except Exception as exc:
        latency_ms = (time.perf_counter() - start) * 1000.0
        return SNIProbeResult(
            sni=sni,
            target_host=target_host,
            target_port=target_port,
            passed=False,
            latency_ms=latency_ms,
            tls_record_type=None,
            server_version=None,
            error=f"{type(exc).__name__}: {exc}",
        )
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def scan_sni_candidates(
    target_host: str,
    target_port: int = 443,
    candidates: Optional[List[str]] = None,
    concurrency: int = 16,
    timeout: float = 3.0,
) -> List[SNIProbeResult]:
    """
    Concurrently probes all candidate SNI hostnames against `(target_host, target_port)`
    bounded by `asyncio.Semaphore(concurrency)` and returns results sorted with
    passing SNIs first, ordered by ascending `latency_ms`.
    """
    sni_list = candidates if candidates is not None else DEFAULT_CANDIDATE_SNIS
    sem = asyncio.Semaphore(max(1, concurrency))

    async def _bounded_probe(sni: str) -> SNIProbeResult:
        async with sem:
            return await probe_single_sni(
                target_host=target_host,
                target_port=target_port,
                sni=sni,
                timeout=timeout,
            )

    results = await asyncio.gather(*(_bounded_probe(sni) for sni in sni_list))
    return sorted(results, key=lambda r: (not r.passed, r.latency_ms))


__all__ = [
    "DEFAULT_CANDIDATE_SNIS",
    "SNIProbeResult",
    "build_probe_client_hello",
    "is_tls_server_hello",
    "probe_single_sni",
    "scan_sni_candidates",
]
