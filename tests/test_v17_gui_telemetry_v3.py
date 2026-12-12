"""
Project KDN v1.7.0 Test Suite — Live GUI Workbench Telemetry v3,
SSE Telemetry Summary, Event History Ring Buffer, DNS Bench / Evasion Matrix /
MASQUE / Autonomous Playbook Endpoints, and v1.7.0 Workbench HTML Verification.
"""

from __future__ import annotations

import asyncio
import base64
import json
from typing import Tuple

import dns.flags
import dns.message
import dns.rdatatype
import dns.rrset
import httpx
import pytest

from kdn import __version__
from kdn.gui.app import app as gui_app
from kdn.gui.telemetry import telemetry_recorder


def test_version_is_1_7_0() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 7, 0)


class _SimpleMockDNS(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if not self.transport:
            return
        query = dns.message.from_wire(data)
        resp = dns.message.make_response(query)
        resp.flags |= dns.flags.AA
        q = query.question[0]
        if q.rdtype == dns.rdatatype.TXT:
            b64 = base64.b64encode(b"KDN-DNS-OK:v17").decode("ascii")
            resp.answer.append(dns.rrset.from_text(q.name, 0, "IN", "TXT", f'"{b64}"'))
        self.transport.sendto(resp.to_wire(), addr)


@pytest.mark.asyncio
async def test_gui_index_html_serves_v17_telemetry_tab() -> None:
    transport = httpx.ASGITransport(app=gui_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.get("/")
        assert resp.status_code == 200
        assert ("v1.7.0" in resp.text or "v1.8.0" in resp.text)
        assert 'id="tab-telemetry"' in resp.text
        assert "/api/v2/telemetry/stream" in resp.text
        assert "/api/v2/evasion/matrix" in resp.text
        assert "/api/v2/masque/craft" in resp.text
        assert "/api/v2/playbook" in resp.text


@pytest.mark.asyncio
async def test_telemetry_v3_endpoints_and_history_recorder() -> None:
    telemetry_recorder.clear()
    loop = asyncio.get_running_loop()
    dns_transport, _ = await loop.create_datagram_endpoint(
        _SimpleMockDNS,
        local_addr=("127.0.0.1", 0),
    )
    dns_port = dns_transport.get_extra_info("socket").getsockname()[1]

    transport = httpx.ASGITransport(app=gui_app)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            # 1. Live 6-Strategy DPI Evasion Matrix
            m_resp = await client.post(
                "/api/v2/evasion/matrix",
                json={"target": "simulation://iran-filternet"},
            )
            assert m_resp.status_code == 200
            m_data = m_resp.json()
            assert m_data["passed_count"] >= 1
            assert m_data["recommended_strategy"] is not None

            # 2. Live QUIC v2 / RFC 9298 MASQUE Craft
            q_resp = await client.post(
                "/api/v2/masque/craft",
                json={"quic_version": "v2", "authority": "cloudflare-dns.com", "grease_capsules": True},
            )
            assert q_resp.status_code == 200
            q_data = q_resp.json()
            assert q_data["quic_version"] == "v2"
            assert q_data["initial_inspection"]["meets_rfc9000_initial_min"] is True
            assert q_data["masque_headers"][":protocol"] == "connect-udp"

            # 3. Live Adaptive DNS Benchmarker against loopback mock UDP resolver
            d_resp = await client.post(
                "/api/v2/dns/bench",
                json={
                    "tunnel_domain": "t.kdn.local",
                    "resolvers": [f"127.0.0.1:{dns_port}"],
                    "burst_count": 3,
                    "timeout": 1.0,
                },
            )
            assert d_resp.status_code == 200
            d_data = d_resp.json()
            assert d_data["working_count"] == 1
            assert d_data["recommended_record_type"] == "TXT"

            # 4. Live Autonomous Blackout Playbook
            p_resp = await client.post(
                "/api/v2/playbook",
                json={
                    "offline_simulation": "nin-blackout",
                    "run_benchmark": True,
                    "benchmark_payload_bytes": 512,
                },
            )
            assert p_resp.status_code == 200
            p_data = p_resp.json()
            assert p_data["regime"] == "NIN_INTRANET_ONLY"
            assert len(p_data["steps"]) == 4

            # 5. Telemetry History Ring Buffer reflects all 4 runs
            h_resp = await client.get("/api/v2/telemetry/history")
            assert h_resp.status_code == 200
            h_data = h_resp.json()
            assert h_data["summary"]["total_runs"] == 4
            assert h_data["summary"]["last_winning_evasion"] == m_data["recommended_strategy"]
            assert h_data["summary"]["last_dns_working_count"] == 1
            assert h_data["summary"]["last_playbook_regime"] == "NIN_INTRANET_ONLY"
            assert [e["kind"] for e in h_data["events"]] == [
                "evasion_matrix",
                "masque_craft",
                "dns_bench",
                "autonomous_playbook",
            ]

            # 6. SSE Telemetry Stream carries telemetry_summary
            sse_resp = await client.get(
                "/api/v2/telemetry/stream",
                params={"max_events": 1, "interval_ms": 50},
            )
            assert sse_resp.status_code == 200
            data_line = [ln for ln in sse_resp.text.splitlines() if ln.startswith("data: ")][0]
            sse_payload = json.loads(data_line[len("data: ") :])
            assert sse_payload["version"] == __version__
            assert sse_payload["telemetry_summary"]["total_runs"] == 4
            assert sse_payload["telemetry_summary"]["last_dns_working_count"] == 1
    finally:
        dns_transport.close()
