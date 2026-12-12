"""
Project KDN v1.4 — Zero-Root Async `fake_sni` Prober & Scanner Tests
"""

from __future__ import annotations

import asyncio
from typing import Dict, Set

import pytest

from kdn.evasion import locate_tls_sni
from kdn.probe.sni_scanner import (
    DEFAULT_CANDIDATE_SNIS,
    SNIProbeResult,
    build_probe_client_hello,
    is_tls_server_hello,
    probe_single_sni,
    scan_sni_candidates,
)

VALID_SERVER_HELLO = b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00"
TLS_HANDSHAKE_FAILURE_ALERT = b"\x15\x03\x03\x00\x02\x02\x28"


def test_default_candidates_and_client_hello_builder() -> None:
    assert len(DEFAULT_CANDIDATE_SNIS) >= 30
    assert len(set(DEFAULT_CANDIDATE_SNIS)) == len(DEFAULT_CANDIDATE_SNIS)
    assert "cdn.aparat.com" in DEFAULT_CANDIDATE_SNIS
    assert "www.cloudflare.com" in DEFAULT_CANDIDATE_SNIS

    hello = build_probe_client_hello("static.digikala.com")
    loc = locate_tls_sni(hello)
    assert loc.is_tls_client_hello is True
    assert loc.sni_hostname == "static.digikala.com"


def test_is_tls_server_hello_parsing() -> None:
    assert is_tls_server_hello(VALID_SERVER_HELLO) == (True, 0x16, "TLS 1.2")
    assert is_tls_server_hello(TLS_HANDSHAKE_FAILURE_ALERT) == (False, 0x15, None)
    assert is_tls_server_hello(b"") == (False, None, None)
    assert is_tls_server_hello(b"\x16\x03\x03\x00\x01") == (False, 0x16, None)
    # Valid TLS Handshake record but ClientHello (0x01) instead of ServerHello (0x02)
    assert is_tls_server_hello(b"\x16\x03\x03\x00\x05\x01\x00\x00\x01\x00") == (False, 0x16, None)


async def _start_mock_sni_server(
    allowed_snis: Set[str],
    alert_snis: Set[str],
    rst_snis: Set[str],
    delays_s: Dict[str, float] | None = None,
) -> tuple[asyncio.AbstractServer, int]:
    delays = delays_s or {}

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
            loc = locate_tls_sni(data)
            sni = loc.sni_hostname if loc.is_tls_client_hello else None

            if sni in delays:
                await asyncio.sleep(delays[sni])

            if sni in allowed_snis:
                writer.write(VALID_SERVER_HELLO)
                await writer.drain()
            elif sni in alert_snis:
                writer.write(TLS_HANDSHAKE_FAILURE_ALERT)
                await writer.drain()
            elif sni in rst_snis:
                # Immediately close without sending data (simulates DPI RST/drop)
                return
            else:
                return
        except Exception:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handle_client, host="127.0.0.1", port=0)
    sock = server.sockets[0]
    port = sock.getsockname()[1]
    return server, port


@pytest.mark.asyncio
async def test_probe_single_sni_variants() -> None:
    allowed = {"cdn.aparat.com"}
    alerted = {"blocked-alert.example"}
    reset = {"blocked-rst.example"}

    server, port = await _start_mock_sni_server(allowed, alerted, reset)
    async with server:
        ok_res = await probe_single_sni("127.0.0.1", port, "cdn.aparat.com", timeout=2.0)
        assert isinstance(ok_res, SNIProbeResult)
        assert ok_res.passed is True
        assert ok_res.tls_record_type == 0x16
        assert ok_res.server_version == "TLS 1.2"
        assert ok_res.error is None
        assert ok_res.latency_ms >= 0.0
        as_dict = ok_res.to_dict()
        assert as_dict["sni"] == "cdn.aparat.com"
        assert as_dict["passed"] is True
        assert as_dict["target_port"] == port

        alert_res = await probe_single_sni("127.0.0.1", port, "blocked-alert.example", timeout=2.0)
        assert alert_res.passed is False
        assert alert_res.tls_record_type == 0x15
        assert alert_res.server_version is None
        assert alert_res.error is not None

        rst_res = await probe_single_sni("127.0.0.1", port, "blocked-rst.example", timeout=2.0)
        assert rst_res.passed is False
        assert rst_res.tls_record_type is None
        assert rst_res.server_version is None
        assert rst_res.error is not None


@pytest.mark.asyncio
async def test_scan_sni_candidates_separation_and_sorting() -> None:
    allowed = {"fast.aparat.com", "slow.digikala.com", "speed.cloudflare.com"}
    alerted = {"alert.blocked.test"}
    reset = {"rst.blocked.test"}
    delays = {
        "slow.digikala.com": 0.06,
        "speed.cloudflare.com": 0.02,
    }

    candidates = [
        "rst.blocked.test",
        "slow.digikala.com",
        "alert.blocked.test",
        "fast.aparat.com",
        "speed.cloudflare.com",
    ]

    server, port = await _start_mock_sni_server(allowed, alerted, reset, delays_s=delays)
    async with server:
        results = await scan_sni_candidates(
            target_host="127.0.0.1",
            target_port=port,
            candidates=candidates,
            concurrency=4,
            timeout=2.0,
        )

    assert len(results) == len(candidates)

    passed_results = [r for r in results if r.passed]
    failed_results = [r for r in results if not r.passed]

    assert {r.sni for r in passed_results} == allowed
    assert {r.sni for r in failed_results} == (alerted | reset)

    # All passed SNIs must appear before all failed SNIs
    assert results[: len(passed_results)] == passed_results
    assert results[len(passed_results) :] == failed_results

    # Passed SNIs must be sorted by ascending latency_ms
    passed_latencies = [r.latency_ms for r in passed_results]
    assert passed_latencies == sorted(passed_latencies)
    assert passed_results[0].sni == "fast.aparat.com"
    assert passed_results[-1].sni == "slow.digikala.com"

    # Failed SNIs retain their distinct failure classifications
    by_sni = {r.sni: r for r in failed_results}
    assert by_sni["alert.blocked.test"].tls_record_type == 0x15
    assert by_sni["rst.blocked.test"].tls_record_type is None
