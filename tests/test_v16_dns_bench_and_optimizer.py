"""
Project KDN v1.6.0 Test Suite — Adaptive Domestic DNS Resolver Benchmarker,
Chinvat/VayDNS MTU & Concurrency Optimizer, Circuit-Breaker Pool, CLI, MCP & SDK.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from typing import Tuple

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import pytest
from click.testing import CliRunner

from kdn import __version__
from kdn.carriers import DNSResolverPool, ResolverNode, encode_qname, pack_aaaa_payload
from kdn.cli.main import cli
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer
from kdn.probe import (
    AdaptiveDNSBenchmarker,
    compute_safe_dns_mtu,
)


def test_version_is_1_6_0() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 6, 0)


def test_compute_safe_dns_mtu_respects_wire_clamp() -> None:
    for domain in ("t.kdn.local", "t.kdn.ir-bypass.org", "a.b.c.example.com"):
        for cap in (95, 101, 140, 190, 240):
            mtu = compute_safe_dns_mtu(domain, max_qname_wire_bytes=cap)
            qname = encode_qname(b"\xab" * mtu, domain, msg_type="d")
            assert len(qname) + 2 <= cap
            assert len(qname) <= 253


def test_resolver_node_circuit_breaker_and_recovery() -> None:
    fast = ResolverNode(ip="10.0.0.1", port=53, ewma_rtt_ms=20.0)
    backup = ResolverNode(ip="10.0.0.2", port=53, ewma_rtt_ms=50.0)
    pool = DNSResolverPool([fast, backup])

    # 3 consecutive failures trip exponential cooldown on `fast`
    fast.record_failure(base_cooldown_sec=5.0)
    fast.record_failure(base_cooldown_sec=5.0)
    assert fast.is_available is True
    fast.record_failure(base_cooldown_sec=5.0)
    assert fast.is_available is False
    assert fast.cooldown_until > time.monotonic()

    # Pool routes exclusively to available `backup`
    for _ in range(4):
        assert pool.next_resolver().ip == "10.0.0.2"

    # Success resets circuit breaker immediately
    fast.record_success(15.0)
    assert fast.is_available is True
    assert fast.consecutive_failures == 0


class _MockResolverProtocol(asyncio.DatagramProtocol):
    """Simulates realistic Iranian ISP/datacenter DNS resolver behaviors over loopback UDP."""

    def __init__(
        self,
        *,
        allow_txt: bool = True,
        allow_aaaa: bool = True,
        max_qname_wire: int = 255,
        poison_ip: str | None = None,
    ) -> None:
        self.allow_txt = allow_txt
        self.allow_aaaa = allow_aaaa
        self.max_qname_wire = max_qname_wire
        self.poison_ip = poison_ip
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
        qname_str = q.name.to_text().rstrip(".")
        wire_len = len(qname_str) + 2

        if self.poison_ip:
            rr = dns.rrset.from_text(q.name, 0, "IN", "A", self.poison_ip)
            resp.answer.append(rr)
            self.transport.sendto(resp.to_wire(), addr)
            return

        if wire_len > self.max_qname_wire:
            resp.set_rcode(dns.rcode.FORMERR)
            self.transport.sendto(resp.to_wire(), addr)
            return

        payload = b"KDN-DNS-OK:probe"
        if q.rdtype == dns.rdatatype.TXT:
            if not self.allow_txt:
                resp.set_rcode(dns.rcode.REFUSED)
                self.transport.sendto(resp.to_wire(), addr)
                return
            b64 = base64.b64encode(payload).decode("ascii")
            rr = dns.rrset.from_text(q.name, 0, "IN", "TXT", f'"{b64}"')
            resp.answer.append(rr)
        elif q.rdtype == dns.rdatatype.AAAA:
            if not self.allow_aaaa:
                resp.set_rcode(dns.rcode.REFUSED)
                self.transport.sendto(resp.to_wire(), addr)
                return
            addrs = pack_aaaa_payload(payload)
            rr = dns.rrset.from_text(q.name, 0, "IN", "AAAA", *addrs)
            resp.answer.append(rr)

        self.transport.sendto(resp.to_wire(), addr)


@pytest.mark.asyncio
async def test_adaptive_dns_benchmarker_classifies_clean_clamped_and_poisoned() -> None:
    loop = asyncio.get_running_loop()

    t_clean, _ = await loop.create_datagram_endpoint(
        lambda: _MockResolverProtocol(allow_txt=True, allow_aaaa=True, max_qname_wire=245),
        local_addr=("127.0.0.1", 0),
    )
    t_strict, _ = await loop.create_datagram_endpoint(
        lambda: _MockResolverProtocol(allow_txt=False, allow_aaaa=True, max_qname_wire=101),
        local_addr=("127.0.0.1", 0),
    )
    t_poison, _ = await loop.create_datagram_endpoint(
        lambda: _MockResolverProtocol(poison_ip="10.10.34.34"),
        local_addr=("127.0.0.1", 0),
    )

    p_clean = t_clean.get_extra_info("socket").getsockname()[1]
    p_strict = t_strict.get_extra_info("socket").getsockname()[1]
    p_poison = t_poison.get_extra_info("socket").getsockname()[1]

    try:
        # 1. Mixed pool: clean + strict + poisoned
        plan = await AdaptiveDNSBenchmarker.benchmark_pool(
            candidates=[("127.0.0.1", p_poison), ("127.0.0.1", p_strict), ("127.0.0.1", p_clean)],
            tunnel_domain="t.kdn.local",
            timeout=1.0,
            burst_count=4,
        )
        assert plan.tested_count == 3
        assert plan.working_count == 2
        assert plan.recommended_record_type == "TXT"
        assert plan.recommended_resolvers == [("127.0.0.1", p_clean)]

        by_port = {p["port"]: p for p in plan.profiles}
        assert by_port[p_clean]["txt_ok"] is True
        assert by_port[p_clean]["max_qname_wire_bytes"] >= 190
        assert by_port[p_strict]["txt_ok"] is False
        assert by_port[p_strict]["aaaa_ok"] is True
        assert by_port[p_strict]["max_qname_wire_bytes"] <= 101
        assert by_port[p_strict]["recommended_record_type"] == "AAAA"
        assert by_port[p_poison]["poisoned"] is True
        assert by_port[p_poison]["tunnel_delegated"] is False

        # Instantiate tuned DNSResolverPool directly from optimizer plan
        pool = DNSResolverPool.from_optimizer_plan(plan)
        assert pool.next_resolver().port == p_clean

        # 2. Strict-only pool: must auto-switch to AAAA + 101B clamp + recommend Chinvat fallback
        strict_plan = await AdaptiveDNSBenchmarker.benchmark_pool(
            candidates=[("127.0.0.1", p_strict), ("127.0.0.1", p_poison)],
            tunnel_domain="t.kdn.local",
            timeout=1.0,
            burst_count=4,
        )
        assert strict_plan.working_count == 1
        assert strict_plan.recommended_record_type == "AAAA"
        assert strict_plan.chinvat_fallback_needed is True
        q_check = encode_qname(b"\x01" * strict_plan.recommended_mtu_payload, "t.kdn.local")
        assert len(q_check) + 2 <= 101

        # 3. MCP + CLI + Agent SDK end-to-end integration against live mock resolvers
        mcp = KDNMCPServer()
        mcp_res = await mcp.dispatch_tool(
            "kdn_dns_benchmark",
            {
                "tunnel_domain": "t.kdn.local",
                "resolvers": [f"127.0.0.1:{p_clean}", f"127.0.0.1:{p_poison}"],
                "burst_count": 3,
                "timeout": 1.0,
            },
        )
        assert mcp_res["working_count"] == 1
        assert mcp_res["recommended_resolvers"] == [f"127.0.0.1:{p_clean}"]

        agent = AutonomousBlackoutAgent(mcp_server=mcp)
        sdk_res = await agent.benchmark_dns_resolvers(
            tunnel_domain="t.kdn.local",
            resolvers=[f"127.0.0.1:{p_strict}"],
            burst_count=3,
            timeout=1.0,
        )
        assert sdk_res["recommended_record_type"] == "AAAA"

        runner = CliRunner()
        cli_out = await asyncio.to_thread(
            runner.invoke,
            cli,
            [
                "--json",
                "dns-bench",
                "--tunnel-domain",
                "t.kdn.local",
                "--resolver",
                f"127.0.0.1:{p_clean}",
                "--burst",
                "3",
                "--timeout",
                "1.0",
            ],
        )
        assert cli_out.exit_code == 0, cli_out.output
        parsed_cli = json.loads(cli_out.output)
        assert parsed_cli["working_count"] == 1
        assert parsed_cli["recommended_record_type"] == "TXT"
    finally:
        t_clean.close()
        t_strict.close()
        t_poison.close()
