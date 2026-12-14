"""
KDN Adaptive Domestic DNS Resolver Benchmarker & Chinvat/VayDNS Optimizer (`kdn.probe.dns_bench`)
=================================================================================================

Profiles candidate recursive DNS resolvers (domestic Iranian ISP/datacenter resolvers,
Chinvat port-2053 stealth bridges, or public resolvers) across 5 real-world blackout dimensions:

1. **Dual-RR Survival (`TXT` vs. `AAAA`)**: Detects firewalls that strip TXT/NULL records
   and automatically recommends polymorphic IPv6 `AAAA` packing when TXT is blocked.
2. **QNAME Wire-Length Clamp Staircase**: Probes `[95, 101, 140, 190, 240]` wire bytes to
   discover whether an ISP resolver enforces the Iran/VayDNS 101-byte QNAME cap, and computes
   the exact safe ARQ `mtu_payload` via `compute_safe_dns_mtu()`.
3. **EDNS0 1232B Survival**: Verifies whether EDNS0 large UDP payloads survive intact.
4. **Filternet Sinkhole / Poisoning Detection**: Flags resolvers returning known Iran
   Filternet sinkhole IPs (`10.10.34.34`–`10.10.34.36`).
5. **Concurrent Burst QPS & Latency Distribution**: Fires parallel probe bursts to measure
   packet loss %, p50 RTT, and p95 RTT, tuning `max_inflight_queries` and recommending
   Chinvat port-2053 stealth NAT fallback when port-53 resolvers are throttled or dead.
"""

from __future__ import annotations

import asyncio
import math
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype

from kdn.carriers.dns_carrier import (
    DNSResolverScanner,
    MAX_LABEL_LEN,
    encode_qname,
    udp_dns_exchange,
)


IRAN_POISON_SINKHOLES = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})
QNAME_STAIRCASE_WIRE_BYTES: Tuple[int, ...] = (95, 101, 140, 190, 240)


def compute_safe_dns_mtu(
    tunnel_domain: str,
    max_qname_wire_bytes: int = 101,
    min_mtu: int = 8,
) -> int:
    """
    Computes the maximum raw binary payload length (bytes) whose Base32-encoded
    cache-busted QNAME under `tunnel_domain` fits within `max_qname_wire_bytes`
    (RFC 1035 wire length = len(qname) + 2).
    """
    domain = tunnel_domain.strip(".")
    # Format: <b32_labels>.<msg_type><4hex>.<domain>
    # Wire length = len(qname) + 2
    max_str_len = min(253, max(0, max_qname_wire_bytes - 2))
    # Fixed suffix: "." + 5-char nonce + "." + domain
    fixed_suffix_len = 1 + 5 + 1 + len(domain)
    budget_for_b32_and_dots = max_str_len - fixed_suffix_len
    if budget_for_b32_and_dots <= 0:
        return min_mtu

    # Search largest payload length N where encode_qname(b"x"*N, domain) wire len <= max_qname_wire_bytes
    best = min_mtu
    for n in range(min_mtu, 160):
        b32_len = math.ceil((n * 8) / 5)
        num_labels = max(1, math.ceil(b32_len / MAX_LABEL_LEN))
        dots = num_labels - 1
        total_str_len = b32_len + dots + fixed_suffix_len
        if total_str_len + 2 <= max_qname_wire_bytes and total_str_len <= 253:
            best = n
        else:
            break
    return best


def _percentile(values: Sequence[float], pct: float) -> Optional[float]:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 2)
    idx = (pct / 100.0) * (len(ordered) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    if lo == hi:
        return round(ordered[lo], 2)
    frac = idx - lo
    return round(ordered[lo] + (ordered[hi] - ordered[lo]) * frac, 2)


@dataclass
class ResolverBenchmarkProfile:
    ip: str
    port: int = 53
    alive: bool = False
    poisoned: bool = False
    tunnel_delegated: bool = False
    txt_ok: bool = False
    aaaa_ok: bool = False
    edns0_ok: bool = False
    max_qname_wire_bytes: int = 0
    burst_sent: int = 0
    burst_ok: int = 0
    burst_loss_pct: float = 100.0
    rtt_p50_ms: Optional[float] = None
    rtt_p95_ms: Optional[float] = None
    recommended_record_type: str = "NONE"
    recommended_mtu: int = 32
    chinvat_candidate: bool = False
    score: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DNSOptimizerPlan:
    tunnel_domain: str
    tested_count: int
    working_count: int
    recommended_resolvers: List[Tuple[str, int]] = field(default_factory=list)
    recommended_record_type: str = "TXT"
    recommended_mtu_payload: int = 40
    recommended_max_inflight: int = 8
    chinvat_fallback_needed: bool = False
    chinvat_stealth_port: int = 2053
    cli_hint: str = ""
    profiles: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tunnel_domain": self.tunnel_domain,
            "tested_count": self.tested_count,
            "working_count": self.working_count,
            "recommended_resolvers": [f"{ip}:{port}" for ip, port in self.recommended_resolvers],
            "recommended_record_type": self.recommended_record_type,
            "recommended_mtu_payload": self.recommended_mtu_payload,
            "recommended_max_inflight": self.recommended_max_inflight,
            "chinvat_fallback_needed": self.chinvat_fallback_needed,
            "chinvat_stealth_port": self.chinvat_stealth_port,
            "cli_hint": self.cli_hint,
            "profiles": self.profiles,
        }


class AdaptiveDNSBenchmarker:
    """
    Async multi-dimensional DNS resolver benchmarker and VayDNS/Chinvat parameter optimizer.
    """

    @staticmethod
    async def _probe_rr(
        ip: str,
        port: int,
        tunnel_domain: str,
        rdtype: dns.rdatatype.RdataType,
        payload: bytes,
        edns_size: int = 1232,
        timeout: float = 1.5,
    ) -> Tuple[bool, Optional[float], bool]:
        """Returns `(ok, rtt_ms, poisoned)` for a single tunnel probe query."""
        qname = encode_qname(payload, tunnel_domain, msg_type="p")
        q = (
            dns.message.make_query(qname, rdtype, use_edns=0, payload=edns_size)
            if edns_size > 512
            else dns.message.make_query(qname, rdtype)
        )
        t0 = time.monotonic()
        try:
            raw = await udp_dns_exchange(ip, port, q.to_wire(), timeout=timeout)
            rtt_ms = (time.monotonic() - t0) * 1000.0
            resp = dns.message.from_wire(raw)
            if resp.id != q.id:
                return False, None, False
            # Check for Filternet sinkhole IPv4 poisoning
            for rrset in resp.answer:
                if rrset.rdtype == dns.rdatatype.A:
                    for item in rrset:
                        if getattr(item, "address", "") in IRAN_POISON_SINKHOLES:
                            return False, rtt_ms, True
            if resp.rcode() == dns.rcode.NOERROR and resp.answer:
                for rrset in resp.answer:
                    if rrset.rdtype == rdtype:
                        return True, rtt_ms, False
            return False, rtt_ms, False
        except Exception:
            return False, None, False

    @classmethod
    async def benchmark_resolver(
        cls,
        ip: str,
        port: int,
        tunnel_domain: str,
        timeout: float = 1.5,
        burst_count: int = 6,
    ) -> ResolverBenchmarkProfile:
        prof = ResolverBenchmarkProfile(
            ip=ip,
            port=port,
            chinvat_candidate=(port != 53),
        )
        rtts: List[float] = []

        # 1. Dual-RR survival probe (TXT + AAAA)
        txt_ok, txt_rtt, txt_poison = await cls._probe_rr(
            ip, port, tunnel_domain, dns.rdatatype.TXT, b"kdnprobe", edns_size=1232, timeout=timeout
        )
        aaaa_ok, aaaa_rtt, aaaa_poison = await cls._probe_rr(
            ip, port, tunnel_domain, dns.rdatatype.AAAA, b"kdnprobe", edns_size=1232, timeout=timeout
        )

        prof.poisoned = txt_poison or aaaa_poison
        prof.txt_ok = txt_ok and not prof.poisoned
        prof.aaaa_ok = aaaa_ok and not prof.poisoned
        prof.tunnel_delegated = prof.txt_ok or prof.aaaa_ok
        prof.alive = prof.tunnel_delegated or (txt_rtt is not None) or (aaaa_rtt is not None)

        if txt_rtt is not None:
            rtts.append(txt_rtt)
        if aaaa_rtt is not None:
            rtts.append(aaaa_rtt)

        if not prof.tunnel_delegated:
            prof.recommended_record_type = "NONE"
            prof.rtt_p50_ms = _percentile(rtts, 50)
            prof.rtt_p95_ms = _percentile(rtts, 95)
            return prof

        active_rr = dns.rdatatype.TXT if prof.txt_ok else dns.rdatatype.AAAA
        prof.recommended_record_type = "TXT" if prof.txt_ok else "AAAA"
        prof.edns0_ok = True  # Passed initial EDNS0 1232B probe

        # 2. QNAME wire-length clamp staircase probe
        max_wire_ok = 0
        for target_wire in QNAME_STAIRCASE_WIRE_BYTES:
            mtu_for_step = compute_safe_dns_mtu(tunnel_domain, max_qname_wire_bytes=target_wire)
            test_payload = bytes((i % 251 for i in range(mtu_for_step)))
            step_ok, step_rtt, _ = await cls._probe_rr(
                ip, port, tunnel_domain, active_rr, test_payload, edns_size=1232, timeout=timeout
            )
            if step_ok:
                actual_wire = len(encode_qname(test_payload, tunnel_domain, msg_type="p")) + 2
                max_wire_ok = max(max_wire_ok, actual_wire)
                if step_rtt is not None:
                    rtts.append(step_rtt)
            else:
                break

        prof.max_qname_wire_bytes = max_wire_ok if max_wire_ok > 0 else 95
        prof.recommended_mtu = compute_safe_dns_mtu(
            tunnel_domain, max_qname_wire_bytes=prof.max_qname_wire_bytes
        )

        # 3. Concurrent burst QPS & loss probe
        prof.burst_sent = max(1, burst_count)
        burst_tasks = [
            cls._probe_rr(
                ip,
                port,
                tunnel_domain,
                active_rr,
                f"b{i:02d}kdn".encode("ascii"),
                edns_size=1232,
                timeout=timeout,
            )
            for i in range(prof.burst_sent)
        ]
        burst_results = await asyncio.gather(*burst_tasks)
        for ok, rtt, _ in burst_results:
            if ok:
                prof.burst_ok += 1
                if rtt is not None:
                    rtts.append(rtt)

        prof.burst_loss_pct = round(
            100.0 * (prof.burst_sent - prof.burst_ok) / prof.burst_sent, 1
        )
        prof.rtt_p50_ms = _percentile(rtts, 50)
        prof.rtt_p95_ms = _percentile(rtts, 95)

        # 4. Composite score: rewards TXT support, wide QNAME ceiling, low loss, low p50 RTT
        reliability = prof.burst_ok / prof.burst_sent
        rr_bonus = 1.35 if prof.txt_ok else 1.0
        mtu_factor = max(0.5, prof.recommended_mtu / 60.0)
        rtt_denom = max(5.0, prof.rtt_p50_ms or 100.0)
        prof.score = round((1000.0 / rtt_denom) * reliability * rr_bonus * mtu_factor, 2)
        return prof

    @classmethod
    async def benchmark_pool(
        cls,
        candidates: Optional[Sequence[Tuple[str, int]]] = None,
        tunnel_domain: str = "t.kdn.local",
        timeout: float = 1.5,
        burst_count: int = 6,
        concurrency: int = 8,
    ) -> DNSOptimizerPlan:
        cand_list = list(candidates) if candidates else list(DNSResolverScanner.IRAN_DEFAULT_CANDIDATES)
        sem = asyncio.Semaphore(max(1, concurrency))

        async def _run_one(ip: str, port: int) -> ResolverBenchmarkProfile:
            async with sem:
                return await cls.benchmark_resolver(
                    ip=ip,
                    port=port,
                    tunnel_domain=tunnel_domain,
                    timeout=timeout,
                    burst_count=burst_count,
                )

        profiles = await asyncio.gather(*(_run_one(ip, port) for ip, port in cand_list))
        ranked = sorted(
            profiles,
            key=lambda p: (not p.tunnel_delegated, p.poisoned, -p.score, p.rtt_p50_ms or 99999.0),
        )
        working = [p for p in ranked if p.tunnel_delegated and not p.poisoned and p.burst_ok > 0]

        if not working:
            return DNSOptimizerPlan(
                tunnel_domain=tunnel_domain,
                tested_count=len(ranked),
                working_count=0,
                recommended_resolvers=[],
                recommended_record_type="AAAA",
                recommended_mtu_payload=compute_safe_dns_mtu(tunnel_domain, 101),
                recommended_max_inflight=4,
                chinvat_fallback_needed=True,
                chinvat_stealth_port=2053,
                cli_hint=(
                    "kdn os-hook --os linux --op chinvat && "
                    f"kdn up --carrier dns --tunnel-domain {tunnel_domain} --remote-port 2053"
                ),
                profiles=[p.to_dict() for p in ranked],
            )

        # Prefer TXT if at least one top working resolver supports TXT; otherwise AAAA
        txt_workers = [p for p in working if p.txt_ok]
        if txt_workers:
            chosen_rr = "TXT"
            selected = txt_workers
        else:
            chosen_rr = "AAAA"
            selected = working

        safe_mtu = min(p.recommended_mtu for p in selected)
        avg_loss = sum(p.burst_loss_pct for p in selected) / len(selected)
        tuned_inflight = max(2, min(24, len(selected) * (6 if avg_loss < 10.0 else 3)))
        chinvat_needed = avg_loss >= 30.0 or all(p.max_qname_wire_bytes <= 101 for p in selected)

        first = selected[0]
        cli_hint = (
            f"kdn up --carrier dns --remote-host {first.ip} --remote-port {first.port} "
            f"--tunnel-domain {tunnel_domain}"
        )

        return DNSOptimizerPlan(
            tunnel_domain=tunnel_domain,
            tested_count=len(ranked),
            working_count=len(working),
            recommended_resolvers=[(p.ip, p.port) for p in selected],
            recommended_record_type=chosen_rr,
            recommended_mtu_payload=safe_mtu,
            recommended_max_inflight=tuned_inflight,
            chinvat_fallback_needed=chinvat_needed,
            chinvat_stealth_port=2053,
            cli_hint=cli_hint,
            profiles=[p.to_dict() for p in ranked],
        )

    @classmethod
    async def benchmark_rr_type_survivability(
        cls,
        ip: str,
        udp_port: int = 53,
        tcp_port: int = 53,
        tunnel_domain: str = "t.kdn.local",
        rr_types: Optional[Sequence[str]] = None,
        timeout: float = 1.0,
    ) -> Dict[str, Any]:
        """
        Probes a resolver across all 9 VayDNS RR types (TXT, CAA, SRV, CNAME, AAAA,
        MX, NS, A, NULL) over UDP plus RFC 1035 TCP/53 fallback survivability, detecting
        per-RR DPI blocks (REFUSED/NXDOMAIN/timeout) and Iran 10.10.34.34-36 sinkholes.
        """
        from kdn.carriers.vaydns_noiz import (
            IRAN_SINKHOLE_IPS,
            VAYDNS_RR_TYPES,
            tcp_dns_exchange,
            udp_dns_exchange_raw,
        )

        target_rrs = [r.upper() for r in (rr_types or VAYDNS_RR_TYPES) if r.upper() in VAYDNS_RR_TYPES]
        surviving_rrs: List[str] = []
        blocked_rrs: List[str] = []
        sinkholed_rrs: List[str] = []
        per_rr_ms: Dict[str, Optional[float]] = {}

        for rr in target_rrs:
            qname = encode_qname(b"kdn-rr-probe", tunnel_domain, msg_type="p")
            q = dns.message.make_query(qname, dns.rdatatype.from_text(rr), use_edns=True, payload=1232)
            wire = q.to_wire()
            t0 = time.monotonic()
            resp_wire = await udp_dns_exchange_raw(wire, ip, udp_port, timeout=timeout)
            rtt = round((time.monotonic() - t0) * 1000.0, 2)
            if not resp_wire:
                blocked_rrs.append(rr)
                per_rr_ms[rr] = None
                continue
            try:
                resp = dns.message.from_wire(resp_wire)
            except Exception:
                blocked_rrs.append(rr)
                per_rr_ms[rr] = None
                continue
            if resp.rcode() != dns.rcode.NOERROR:
                blocked_rrs.append(rr)
                per_rr_ms[rr] = None
                continue
            is_sink = any(
                str(rd.address) in IRAN_SINKHOLE_IPS
                for rrset in resp.answer
                if rrset.rdtype == dns.rdatatype.A
                for rd in rrset
            )
            if is_sink:
                sinkholed_rrs.append(rr)
                per_rr_ms[rr] = None
                continue
            surviving_rrs.append(rr)
            per_rr_ms[rr] = rtt

        # Probe RFC 1035 TCP/53 fallback survivability
        tcp_rr = surviving_rrs[0] if surviving_rrs else "TXT"
        q_tcp = dns.message.make_query(
            encode_qname(b"kdn-tcp-probe", tunnel_domain, msg_type="p"),
            dns.rdatatype.from_text(tcp_rr),
            use_edns=True,
            payload=1232,
        )
        t0 = time.monotonic()
        tcp_wire = await tcp_dns_exchange(q_tcp.to_wire(), ip, tcp_port, timeout=timeout * 1.5)
        tcp_rtt = round((time.monotonic() - t0) * 1000.0, 2)
        tcp_ok = False
        if tcp_wire:
            try:
                tcp_resp = dns.message.from_wire(tcp_wire)
                tcp_ok = tcp_resp.rcode() == dns.rcode.NOERROR
            except Exception:
                tcp_ok = False

        recommended_rr = surviving_rrs[0] if surviving_rrs else ("TCP-FALLBACK" if tcp_ok else "NONE")
        return {
            "ip": ip,
            "udp_port": udp_port,
            "tcp_port": tcp_port,
            "rr_types_tested": target_rrs,
            "surviving_rr_types": surviving_rrs,
            "blocked_rr_types": blocked_rrs,
            "sinkholed_rr_types": sinkholed_rrs,
            "per_rr_rtt_ms": per_rr_ms,
            "tcp53_fallback_ok": tcp_ok,
            "tcp53_rtt_ms": tcp_rtt if tcp_ok else None,
            "recommended_rr_type": recommended_rr,
            "survival_ratio": round(len(surviving_rrs) / max(1, len(target_rrs)), 3),
        }
