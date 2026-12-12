"""
KDN Evasion Strategy Matrix Runner (`kdn.probe.evasion_matrix`)
===============================================================

Evaluates a curated matrix of L3/L4 DPI evasion strategies (`wrong-seq`, `low-ttl`,
`sni-split`, `hybrid`, `passive`) either via a custom async probe function or via a
built-in deterministic local simulation evaluator that constructs real IPv4+TCP TLS
ClientHello packets, applies each strategy's packet transformation, tests stateless DPI
detection, and verifies strict TCP receiver reassembly.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple

from kdn.evasion import locate_tls_sni
from kdn.platforms.windows_windivert import (
    TCP_ACK,
    TCP_PSH,
    build_ipv4_tcp_packet,
    build_minimal_tls_client_hello,
    ipv4_checksum,
    slice_ipv4_tcp_client_hello,
    tcp_checksum,
)


VALID_EVASION_MODES = ("wrong-seq", "low-ttl", "sni-split", "hybrid", "passive")


@dataclass
class EvasionStrategySpec:
    """Declarative specification for a single DPI evasion strategy."""

    name: str
    mode: str
    fake_sni: str = "cdn.aparat.com"
    fake_delay_ms: int = 15
    enable_fragment: bool = False
    profile: str = "firefox"
    fake_ttl: int = 3

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "mode": self.mode,
            "fake_sni": self.fake_sni,
            "fake_delay_ms": self.fake_delay_ms,
            "enable_fragment": self.enable_fragment,
            "profile": self.profile,
            "fake_ttl": self.fake_ttl,
        }


DEFAULT_EVASION_MATRIX: List[EvasionStrategySpec] = [
    EvasionStrategySpec(
        name="wrong-seq-firefox",
        mode="wrong-seq",
        fake_sni="cdn.aparat.com",
        fake_delay_ms=10,
        enable_fragment=False,
        profile="firefox",
        fake_ttl=64,
    ),
    EvasionStrategySpec(
        name="wrong-seq-chrome-delay",
        mode="wrong-seq",
        fake_sni="cdn.aparat.com",
        fake_delay_ms=25,
        enable_fragment=True,
        profile="chrome",
        fake_ttl=64,
    ),
    EvasionStrategySpec(
        name="low-ttl-sni-split",
        mode="low-ttl",
        fake_sni="cdn.aparat.com",
        fake_delay_ms=15,
        enable_fragment=True,
        profile="firefox",
        fake_ttl=3,
    ),
    EvasionStrategySpec(
        name="hybrid-wrong-seq-low-ttl",
        mode="hybrid",
        fake_sni="cdn.aparat.com",
        fake_delay_ms=20,
        enable_fragment=True,
        profile="chrome",
        fake_ttl=3,
    ),
    EvasionStrategySpec(
        name="passive-sni-split",
        mode="sni-split",
        fake_sni="cdn.aparat.com",
        fake_delay_ms=5,
        enable_fragment=True,
        profile="firefox",
        fake_ttl=64,
    ),
    EvasionStrategySpec(
        name="legacy-clienthello-wrong-seq",
        mode="wrong-seq",
        fake_sni="cdn.aparat.com",
        fake_delay_ms=15,
        enable_fragment=False,
        profile="legacy",
        fake_ttl=64,
    ),
]


@dataclass
class EvasionMatrixRow:
    """Evaluation outcome for a single strategy in the evasion matrix."""

    strategy: str
    mode: str
    fake_sni: str
    passed: bool
    latency_ms: float
    packets_emitted: int
    dpi_bypassed: bool
    server_accepted: bool
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "strategy": self.strategy,
            "mode": self.mode,
            "fake_sni": self.fake_sni,
            "passed": self.passed,
            "latency_ms": self.latency_ms,
            "packets_emitted": self.packets_emitted,
            "dpi_bypassed": self.dpi_bypassed,
            "server_accepted": self.server_accepted,
            "details": dict(self.details),
        }


@dataclass
class EvasionMatrixReport:
    """Aggregated report across all evaluated evasion strategies."""

    target: str
    total: int
    passed_count: int
    recommended_strategy: Optional[str]
    rows: List[EvasionMatrixRow] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "total": self.total,
            "passed_count": self.passed_count,
            "recommended_strategy": self.recommended_strategy,
            "rows": [row.to_dict() for row in self.rows],
        }


def _parse_ipv4_tcp_frame(raw_pkt: bytes) -> Dict[str, Any]:
    """Parses a raw IPv4+TCP frame into header fields, segments, and payload."""
    if len(raw_pkt) < 40:
        raise ValueError(f"Packet too short for IPv4+TCP: {len(raw_pkt)} bytes")

    version = raw_pkt[0] >> 4
    ihl = (raw_pkt[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(raw_pkt) < ihl + 20:
        raise ValueError("Invalid IPv4 header")

    total_len, ip_id, flags_frag, ttl, proto, ip_cksum = struct.unpack(
        "!HHHBBH", raw_pkt[2:12]
    )
    src_ip = raw_pkt[12:16]
    dst_ip = raw_pkt[16:20]
    pkt_end = min(len(raw_pkt), total_len) if total_len > 0 else len(raw_pkt)

    src_port, dst_port, seq, ack, data_off_res, tcp_flags, window, tcp_cksum, _urg = (
        struct.unpack("!HHIIBBHHH", raw_pkt[ihl : ihl + 20])
    )
    tcp_hdr_len = (data_off_res >> 4) * 4
    if tcp_hdr_len < 20 or pkt_end < ihl + tcp_hdr_len:
        raise ValueError("Invalid TCP header length")

    tcp_segment = raw_pkt[ihl:pkt_end]
    payload = raw_pkt[ihl + tcp_hdr_len : pkt_end]
    return {
        "ip_hdr": raw_pkt[:ihl],
        "total_len": total_len,
        "ip_id": ip_id,
        "flags_frag": flags_frag,
        "ttl": ttl,
        "proto": proto,
        "ip_cksum": ip_cksum,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": tcp_flags,
        "window": window,
        "tcp_cksum": tcp_cksum,
        "tcp_segment": tcp_segment,
        "payload": payload,
    }


def _apply_wrong_seq_transform(
    raw_pkt: bytes,
    fake_sni: str,
    fake_ttl: int = 64,
    enable_fragment: bool = False,
) -> List[bytes]:
    """
    Prepends a wrong-sequence decoy TLS ClientHello carrying `fake_sni` (using a sequence
    number outside the receiver's active window), followed by the real packet (optionally
    SNI-sliced when `enable_fragment=True`).
    """
    parsed = _parse_ipv4_tcp_frame(raw_pkt)
    decoy_payload = build_minimal_tls_client_hello(fake_sni)
    wrong_seq = (parsed["seq"] - 10_000) & 0xFFFFFFFF

    decoy_pkt = build_ipv4_tcp_packet(
        src_ip=parsed["src_ip"],
        dst_ip=parsed["dst_ip"],
        src_port=parsed["src_port"],
        dst_port=parsed["dst_port"],
        seq=wrong_seq,
        ack=parsed["ack"],
        flags=parsed["flags"],
        payload=decoy_payload,
        ttl=fake_ttl,
        window=parsed["window"],
        ip_id=(parsed["ip_id"] - 2) & 0xFFFF,
        df=bool(parsed["flags_frag"] & 0x4000),
        corrupt_tcp_checksum=False,
    )

    if enable_fragment:
        real_segments = slice_ipv4_tcp_client_hello(raw_pkt, emit_fake_decoy=False)
        return [decoy_pkt, *real_segments]
    return [decoy_pkt, raw_pkt]


def _simulate_stateless_dpi(
    packets: List[bytes],
    blocked_sni: str,
    whitelisted_sni: str,
) -> Tuple[bool, str]:
    """
    Simulates a stateless mid-path DPI box inspecting each TCP segment independently
    without full TCP reassembly or checksum validation.

    Returns `(dpi_bypassed, verdict_reason)`.
    """
    blocked_bytes = blocked_sni.encode("ascii")
    for pkt in packets:
        parsed = _parse_ipv4_tcp_frame(pkt)
        payload = parsed["payload"]
        sni_loc = locate_tls_sni(payload)

        if sni_loc.is_tls_client_hello and sni_loc.sni_hostname:
            if sni_loc.sni_hostname == whitelisted_sni and whitelisted_sni != blocked_sni:
                return True, f"whitelisted_sni_seen:{whitelisted_sni}"
            if sni_loc.sni_hostname == blocked_sni:
                return False, f"blocked_sni_detected:{blocked_sni}"

        if blocked_bytes in payload:
            return False, f"blocked_sni_substring_detected:{blocked_sni}"

    return True, "sni_split_evaded"


def _simulate_strict_tcp_receiver(
    packets: List[bytes],
    expected_base_seq: int,
    expected_payload: bytes,
    server_hop_distance: int = 10,
) -> Tuple[bool, Dict[str, Any]]:
    """
    Simulates a strict remote TCP endpoint that enforces IPv4/TCP checksums, TTL arrival
    threshold (`ttl >= server_hop_distance`), and in-window TCP sequence reassembly.
    """
    accepted_segments: List[Tuple[int, bytes]] = []
    dropped_reasons: List[str] = []

    for pkt in packets:
        parsed = _parse_ipv4_tcp_frame(pkt)

        if ipv4_checksum(parsed["ip_hdr"]) != parsed["ip_cksum"]:
            dropped_reasons.append("bad_ip_checksum")
            continue

        if parsed["ttl"] < server_hop_distance:
            dropped_reasons.append(f"ttl_expired:{parsed['ttl']}")
            continue

        expected_tcp_cksum = tcp_checksum(
            parsed["src_ip"], parsed["dst_ip"], parsed["tcp_segment"]
        )
        if expected_tcp_cksum != parsed["tcp_cksum"]:
            dropped_reasons.append("bad_tcp_checksum")
            continue

        rel_seq = (parsed["seq"] - expected_base_seq) & 0xFFFFFFFF
        if rel_seq >= 0x80000000:
            dropped_reasons.append("out_of_window_wrong_seq")
            continue

        accepted_segments.append((rel_seq, parsed["payload"]))

    accepted_segments.sort(key=lambda item: item[0])
    reassembled = bytearray()
    cursor = 0
    for rel_seq, chunk in accepted_segments:
        if rel_seq > cursor:
            # Contiguous stream gap
            break
        if rel_seq + len(chunk) <= cursor:
            continue
        overlap = cursor - rel_seq
        reassembled.extend(chunk[overlap:])
        cursor = len(reassembled)

    server_accepted = bytes(reassembled) == expected_payload
    return server_accepted, {
        "accepted_segments": len(accepted_segments),
        "dropped_packets": len(dropped_reasons),
        "dropped_reasons": dropped_reasons,
        "reassembled_bytes": len(reassembled),
        "expected_bytes": len(expected_payload),
    }


class EvasionMatrixRunner:
    """
    Runs a matrix of DPI evasion strategies and recommends the fastest passing strategy.
    """

    def __init__(
        self,
        probe_fn: Optional[Callable[[EvasionStrategySpec], Awaitable[EvasionMatrixRow]]] = None,
    ) -> None:
        self._probe_fn = probe_fn

    @staticmethod
    async def default_simulated_probe(strategy: EvasionStrategySpec) -> EvasionMatrixRow:
        """
        Deterministic local simulation evaluator:
        1. Builds a raw IPv4+TCP TLS ClientHello targeting `blocked.example.com`.
        2. Transforms the packet according to `strategy.mode`.
        3. Evaluates stateless DPI inspection for `fake_sni` or split-SNI evasion.
        4. Verifies strict remote TCP receiver reassembly of the real ClientHello payload.
        """
        blocked_sni = "blocked.example.com"
        base_seq = 100_000
        base_ack = 200_000
        real_payload = build_minimal_tls_client_hello(blocked_sni)
        raw_pkt = build_ipv4_tcp_packet(
            src_ip="10.0.0.5",
            dst_ip="93.184.216.34",
            src_port=54321,
            dst_port=443,
            seq=base_seq,
            ack=base_ack,
            flags=TCP_PSH | TCP_ACK,
            payload=real_payload,
            ttl=64,
        )

        mode = strategy.mode
        if mode == "wrong-seq":
            packets = _apply_wrong_seq_transform(
                raw_pkt,
                fake_sni=strategy.fake_sni,
                fake_ttl=max(strategy.fake_ttl, 64),
                enable_fragment=strategy.enable_fragment,
            )
        elif mode == "low-ttl":
            packets = slice_ipv4_tcp_client_hello(
                raw_pkt,
                emit_fake_decoy=True,
                fake_ttl=strategy.fake_ttl,
                decoy_sni=strategy.fake_sni,
            )
        elif mode == "sni-split":
            packets = slice_ipv4_tcp_client_hello(
                raw_pkt,
                emit_fake_decoy=False,
            )
        elif mode == "hybrid":
            wrong_seq_only = _apply_wrong_seq_transform(
                raw_pkt,
                fake_sni=strategy.fake_sni,
                fake_ttl=64,
                enable_fragment=False,
            )[0]
            low_ttl_sliced = slice_ipv4_tcp_client_hello(
                raw_pkt,
                emit_fake_decoy=True,
                fake_ttl=strategy.fake_ttl,
                decoy_sni=strategy.fake_sni,
            )
            packets = [wrong_seq_only, *low_ttl_sliced]
        elif mode == "passive":
            if strategy.enable_fragment:
                packets = slice_ipv4_tcp_client_hello(raw_pkt, emit_fake_decoy=False)
            else:
                packets = [raw_pkt]
        else:
            raise ValueError(
                f"Unsupported evasion mode {mode!r}; expected one of {VALID_EVASION_MODES}"
            )

        dpi_bypassed, dpi_verdict = _simulate_stateless_dpi(
            packets=packets,
            blocked_sni=blocked_sni,
            whitelisted_sni=strategy.fake_sni,
        )
        server_accepted, receiver_stats = _simulate_strict_tcp_receiver(
            packets=packets,
            expected_base_seq=base_seq,
            expected_payload=real_payload,
            server_hop_distance=10,
        )
        passed = dpi_bypassed and server_accepted

        # Deterministic modeled latency (ms) incorporating strategy pacing and packet overhead
        mode_overhead = {
            "passive": 0.0,
            "sni-split": 2.0,
            "wrong-seq": 4.0,
            "low-ttl": 5.0,
            "hybrid": 8.0,
        }.get(mode, 5.0)
        profile_overhead = {
            "firefox": 1.0,
            "chrome": 1.5,
            "legacy": 2.5,
        }.get(strategy.profile, 2.0)
        latency_ms = round(
            20.0
            + float(max(0, strategy.fake_delay_ms))
            + mode_overhead
            + profile_overhead
            + (len(packets) * 1.5),
            2,
        )

        return EvasionMatrixRow(
            strategy=strategy.name,
            mode=strategy.mode,
            fake_sni=strategy.fake_sni,
            passed=passed,
            latency_ms=latency_ms,
            packets_emitted=len(packets),
            dpi_bypassed=dpi_bypassed,
            server_accepted=server_accepted,
            details={
                "blocked_sni": blocked_sni,
                "profile": strategy.profile,
                "fake_ttl": strategy.fake_ttl,
                "fake_delay_ms": strategy.fake_delay_ms,
                "enable_fragment": strategy.enable_fragment,
                "dpi_verdict": dpi_verdict,
                **receiver_stats,
            },
        )

    async def run(
        self,
        target: str = "simulation://iran-filternet",
        strategies: Optional[List[EvasionStrategySpec]] = None,
    ) -> EvasionMatrixReport:
        """
        Runs all specified strategies (or `DEFAULT_EVASION_MATRIX`), ranks
        `recommended_strategy` as the fastest passing row, and returns `EvasionMatrixReport`.
        """
        selected = list(strategies) if strategies is not None else list(DEFAULT_EVASION_MATRIX)
        probe = self._probe_fn or self.default_simulated_probe

        rows: List[EvasionMatrixRow] = []
        for spec in selected:
            row = await probe(spec)
            rows.append(row)

        passing_rows = [r for r in rows if r.passed]
        passing_rows.sort(key=lambda r: (r.latency_ms, r.packets_emitted, r.strategy))
        recommended = passing_rows[0].strategy if passing_rows else None

        return EvasionMatrixReport(
            target=target,
            total=len(rows),
            passed_count=len(passing_rows),
            recommended_strategy=recommended,
            rows=rows,
        )


default_simulated_probe = EvasionMatrixRunner.default_simulated_probe
