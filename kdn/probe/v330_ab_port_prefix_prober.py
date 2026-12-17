"""
Project KDN v3.3.0 — BeePass-Style Live Adaptive Port & Obfuscation-Prefix
A/B Censorship Prober (`kdn.probe.v330_ab_port_prefix_prober`)
==========================================================================

Implements a zero-external-network live asyncio loopback A/B censorship
probing engine grounded in 2025–2026 field censorship research:
  - BeePass live A/B port + obfuscation-prefix probing during Iran's shutdowns
    to empirically discover surviving censor filter parameters in real time.
  - Outline Connection Prefix Disguises (strict <= 16-byte AEAD salt prefix
    invariant to avoid salt collisions + IANA port-to-protocol alignment).
  - Iran border protocol whitelisting (DNS/HTTP/HTTPS forwarded, raw entropy
    dropped) and case-sensitive HTTP method quirks (`GET ` vs. `gET `).
  - Regional border-node port graylist throttling (e.g., 443 throttled while
    alt-HTTPS 2053/2083/8443 + TLS prefixes survive).
  - Russia TSPU entropy & protocol-signature filtering requiring <= 16B TLS
    Application Data / ClientHello or DNS-TCP disguises.

Strictly scoped to Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import math
import statistics
import time
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__

SUPPORTED_REGIMES: Tuple[str, ...] = (
    "iran-protocol-whitelist-2026",
    "iran-border-node-port-throttle",
    "russia-tspu-entropy-prefix-filter",
)

SUPPORTED_TARGET_OSES: Tuple[str, ...] = ("windows", "linux", "android-root")

OUTLINE_MAX_PREFIX_BYTES = 16


@dataclass(frozen=True)
class PrefixSpec:
    prefix_id: str
    protocol_family: str
    raw_bytes: bytes
    recommended_ports: Tuple[int, ...]
    description: str


PREFIX_CATALOG: Dict[str, PrefixSpec] = {
    "raw_high_entropy": PrefixSpec(
        prefix_id="raw_high_entropy",
        protocol_family="raw",
        raw_bytes=b"\x9f\xa4\x3b\xe7\x12\x8c\x55\xd1",
        recommended_ports=(443, 8443, 2053, 80, 53),
        description="Unobfuscated high-entropy control arm (baseline)",
    ),
    "http_get_upper": PrefixSpec(
        prefix_id="http_get_upper",
        protocol_family="http",
        raw_bytes=b"GET / HTTP/1.1\r\n",
        recommended_ports=(80, 8080),
        description="Standard uppercase HTTP/1.1 GET prefix (16B)",
    ),
    "http_get_case_evade": PrefixSpec(
        prefix_id="http_get_case_evade",
        protocol_family="http",
        raw_bytes=b"gET / HTTP/1.1\r\n",
        recommended_ports=(80, 8080),
        description="Case-evasive lowercase-g HTTP prefix exploiting case-sensitive DPI (16B)",
    ),
    "tls_13_appdata": PrefixSpec(
        prefix_id="tls_13_appdata",
        protocol_family="tls",
        raw_bytes=b"\x17\x03\x03\x00\x20",
        recommended_ports=(443, 8443, 2053, 2083),
        description="TLS 1.3 Application Data record header disguise (5B)",
    ),
    "tls_13_clienthello": PrefixSpec(
        prefix_id="tls_13_clienthello",
        protocol_family="tls",
        raw_bytes=b"\x16\x03\x01\x02\x00\x01",
        recommended_ports=(443, 8443, 2053, 2083),
        description="TLS 1.3 ClientHello handshake record prefix disguise (6B)",
    ),
    "dns_tcp_query": PrefixSpec(
        prefix_id="dns_tcp_query",
        protocol_family="dns",
        raw_bytes=b"\x00\x1c\x12\x34\x01\x00\x00\x01",
        recommended_ports=(53, 853),
        description="RFC 1035 TCP-DNS length-prefixed query disguise (8B)",
    ),
}

DEFAULT_PROBE_PORTS: Tuple[int, ...] = (443, 8443, 2053, 80, 53)


def validate_outline_prefix(prefix_bytes: bytes, logical_port: int) -> Dict[str, Any]:
    """Validate Outline prefix length (<=16B) and IANA port alignment."""
    length = len(prefix_bytes)
    errors: List[str] = []
    warnings: List[str] = []

    if length > OUTLINE_MAX_PREFIX_BYTES:
        errors.append(
            f"Prefix length {length}B exceeds Outline 16-byte AEAD salt-collision safety ceiling."
        )
    if logical_port < 1 or logical_port > 65535:
        errors.append(f"Invalid logical TCP port: {logical_port}")

    # Check rough IANA protocol-to-port parity
    is_tls = prefix_bytes.startswith((b"\x16\x03", b"\x17\x03"))
    is_http = prefix_bytes.startswith((b"GET ", b"gET ", b"POST ", b"HTTP/"))
    is_dns = prefix_bytes.startswith(b"\x00\x1c\x12\x34")

    if is_tls and logical_port not in (443, 8443, 2053, 2083, 2087, 2096):
        warnings.append(f"TLS prefix on non-HTTPS port {logical_port} may trigger protocol-port mismatch DPI.")
    elif is_http and logical_port not in (80, 8080, 8880):
        warnings.append(f"HTTP prefix on non-HTTP port {logical_port} may trigger protocol-port mismatch DPI.")
    elif is_dns and logical_port not in (53, 853):
        warnings.append(f"DNS-TCP prefix on non-DNS port {logical_port} may trigger protocol-port mismatch DPI.")

    return {
        "valid": len(errors) == 0,
        "length_bytes": length,
        "max_allowed_bytes": OUTLINE_MAX_PREFIX_BYTES,
        "url_encoded_prefix": urllib.parse.quote(prefix_bytes, safe=""),
        "errors": errors,
        "warnings": warnings,
    }


def _evaluate_dpi_policy(
    regime: str,
    logical_port: int,
    prefix_bytes: bytes,
    trial_idx: int,
) -> Tuple[str, float]:
    """Deterministic DPI oracle returning (verdict, simulated_delay_ms)."""
    if len(prefix_bytes) > OUTLINE_MAX_PREFIX_BYTES:
        return "PREFIX_TOO_LONG", 0.5

    is_tls_appdata = prefix_bytes.startswith(b"\x17\x03\x03")
    is_tls_ch = prefix_bytes.startswith(b"\x16\x03\x01")
    is_http_upper = prefix_bytes.startswith(b"GET /")
    is_http_evade = prefix_bytes.startswith(b"gET /")
    is_dns = prefix_bytes.startswith(b"\x00\x1c\x12\x34")

    if regime == "iran-protocol-whitelist-2026":
        if logical_port in (443, 8443, 2053) and (is_tls_appdata or is_tls_ch):
            # Port 443 has occasional DPI inspection jitter; 2053/8443 are cleanest
            if logical_port == 443 and is_tls_ch and trial_idx % 4 == 3:
                return "DPI_GRAYLIST_STALL", 8.0
            return "PASSED", 1.8 if logical_port == 2053 else 2.5
        if logical_port == 80 and is_http_evade:
            return "PASSED", 2.2
        if logical_port == 80 and is_http_upper:
            return "DPI_HTTP_RST", 1.0
        if logical_port == 53 and is_dns:
            return "PASSED", 3.5
        return "DPI_PROTOCOL_DROP", 1.0

    if regime == "iran-border-node-port-throttle":
        # Border node aggressively graylist-throttles port 443; alt-HTTPS 2053/8443 & gET:80 survive
        if logical_port == 443:
            if is_tls_appdata and trial_idx % 3 == 0:
                return "PASSED", 6.5
            return "DPI_GRAYLIST_STALL", 9.0
        if logical_port in (2053, 8443) and (is_tls_appdata or is_tls_ch):
            return "PASSED", 1.6 if logical_port == 2053 else 2.1
        if logical_port == 80 and is_http_evade:
            return "PASSED", 2.0
        if logical_port == 80 and is_http_upper:
            return "DPI_HTTP_RST", 1.0
        if logical_port == 53 and is_dns:
            if trial_idx % 2 == 0:
                return "PASSED", 4.0
            return "DPI_PROTOCOL_DROP", 1.5
        return "DPI_PROTOCOL_DROP", 1.0

    # russia-tspu-entropy-prefix-filter
    if logical_port in (443, 8443) and is_tls_appdata:
        return "PASSED", 1.7 if logical_port == 8443 else 2.0
    if logical_port in (2053, 8443) and is_tls_ch:
        return "PASSED", 2.4
    if logical_port == 53 and is_dns:
        return "PASSED", 3.2
    if is_http_upper or is_http_evade:
        return "DPI_HTTP_RST", 1.2
    return "DPI_PROTOCOL_DROP", 1.0


def _wilson_lower_bound(successes: int, total: int, z: float = 1.96) -> float:
    if total <= 0:
        return 0.0
    phat = successes / total
    denom = 1.0 + (z * z) / total
    center = phat + (z * z) / (2.0 * total)
    margin = z * math.sqrt((phat * (1.0 - phat) + (z * z) / (4.0 * total)) / total)
    return round(max(0.0, (center - margin) / denom), 4)


def _two_proportion_z(s1: int, n1: int, s2: int, n2: int) -> float:
    if n1 <= 0 or n2 <= 0:
        return 0.0
    p1 = s1 / n1
    p2 = s2 / n2
    p_pool = (s1 + s2) / (n1 + n2)
    se = math.sqrt(max(p_pool * (1.0 - p_pool) * (1.0 / n1 + 1.0 / n2), 1e-12))
    return round((p1 - p2) / se, 3)


def _build_os_deployment_commands(
    target_os: str,
    winner_port: int,
    winner_prefix: PrefixSpec,
) -> List[str]:
    encoded = urllib.parse.quote(winner_prefix.raw_bytes, safe="")
    if target_os == "windows":
        return [
            f"kdn --json v330-ab-port-prefix --target-os windows --trials 4",
            f"netsh advfirewall firewall add rule name=\"KDN-AB-Port-{winner_port}\" dir=out action=allow protocol=TCP remoteport={winner_port}",
            f"kdn up --carrier fakehttp --remote-port {winner_port} --prefix-hex {winner_prefix.raw_bytes.hex()}  # Outline prefix={encoded}",
        ]
    if target_os == "android-root":
        return [
            f"su -c 'iptables -t mangle -I OUTPUT -p tcp --dport {winner_port} -j MARK --set-mark 0x1'",
            f"su -c 'ip rule add fwmark 0x1 table 100 pref 8900'",
            f"su -c 'kdn up --carrier fakehttp --remote-port {winner_port} --prefix-hex {winner_prefix.raw_bytes.hex()}'",
        ]
    # linux
    return [
        f"sudo nft add rule inet kdn_filter output tcp dport {winner_port} ct mark set 0x1 accept",
        f"kdn up --carrier fakehttp --remote-port {winner_port} --prefix-hex {winner_prefix.raw_bytes.hex()}  # Outline prefix={encoded}",
    ]


async def _run_loopback_ab_matrix(
    regime: str,
    ports: Tuple[int, ...],
    prefix_ids: Tuple[str, ...],
    trials_per_arm: int,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Start a real asyncio TCP loopback DPI oracle and probe every (port, prefix) arm."""

    async def _handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            header_line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            if not header_line:
                return
            parts = header_line.decode("ascii", errors="ignore").strip().split(":")
            if len(parts) != 3:
                writer.write(b"ERR:MALFORMED\n")
                await writer.drain()
                return
            logical_port = int(parts[0])
            trial_idx = int(parts[1])
            plen = int(parts[2])
            prefix_bytes = await asyncio.wait_for(reader.readexactly(plen), timeout=2.0)

            verdict, sim_delay_ms = _evaluate_dpi_policy(
                regime=regime,
                logical_port=logical_port,
                prefix_bytes=prefix_bytes,
                trial_idx=trial_idx,
            )
            await asyncio.sleep(sim_delay_ms / 1000.0)
            writer.write(f"{verdict}\n".encode("ascii"))
            await writer.drain()
        except Exception:
            try:
                writer.write(b"ERR:INTERNAL\n")
                await writer.drain()
            except Exception:
                pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(_handle_client, "127.0.0.1", 0)
    bind_port = server.sockets[0].getsockname()[1]

    async def _probe_once(logical_port: int, prefix_bytes: bytes, trial_idx: int) -> Tuple[str, float]:
        t0 = time.perf_counter()
        reader, writer = await asyncio.open_connection("127.0.0.1", bind_port)
        try:
            meta = f"{logical_port}:{trial_idx}:{len(prefix_bytes)}\n".encode("ascii")
            writer.write(meta + prefix_bytes)
            await writer.drain()
            resp = await asyncio.wait_for(reader.readline(), timeout=2.0)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
            return resp.decode("ascii", errors="ignore").strip() or "DPI_PROTOCOL_DROP", elapsed_ms
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    arm_results: List[Dict[str, Any]] = []
    try:
        # 1. Safety selftest: confirm oversized 20-byte prefix is rejected by both validator and oracle
        oversized = b"A" * 20
        val_oversized = validate_outline_prefix(oversized, 443)
        oracle_verdict, _ = await _probe_once(443, oversized, 0)
        oversized_prefix_rejected = (not val_oversized["valid"]) and (oracle_verdict == "PREFIX_TOO_LONG")

        # 2. Probe control arm (raw_high_entropy) across all ports first to establish baseline
        control_successes = 0
        control_trials = 0

        for logical_port in ports:
            for pid in prefix_ids:
                spec = PREFIX_CATALOG[pid]
                # Only test protocol-aligned arms + raw_high_entropy control on every port
                if pid != "raw_high_entropy" and logical_port not in spec.recommended_ports:
                    continue

                validation = validate_outline_prefix(spec.raw_bytes, logical_port)
                verdicts: List[str] = []
                rtts: List[float] = []

                for idx in range(trials_per_arm):
                    verdict, rtt_ms = await _probe_once(logical_port, spec.raw_bytes, idx)
                    verdicts.append(verdict)
                    rtts.append(rtt_ms)

                passed_count = sum(1 for v in verdicts if v == "PASSED")
                survival_rate = round(passed_count / trials_per_arm, 4)
                wilson_lb = _wilson_lower_bound(passed_count, trials_per_arm)
                median_rtt = round(statistics.median(rtts), 2)

                if pid == "raw_high_entropy":
                    control_successes += passed_count
                    control_trials += trials_per_arm

                dominant_failure = (
                    "NONE"
                    if passed_count == trials_per_arm
                    else max(
                        (v for v in verdicts if v != "PASSED"),
                        key=verdicts.count,
                        default="NONE",
                    )
                )

                arm_results.append(
                    {
                        "arm_id": f"tcp:{logical_port}/{pid}",
                        "logical_port": logical_port,
                        "prefix_id": pid,
                        "protocol_family": spec.protocol_family,
                        "prefix_length_bytes": len(spec.raw_bytes),
                        "prefix_hex": spec.raw_bytes.hex(),
                        "url_encoded_prefix": validation["url_encoded_prefix"],
                        "outline_safe": validation["valid"],
                        "trials": trials_per_arm,
                        "passed_trials": passed_count,
                        "survival_rate": survival_rate,
                        "wilson_95_lower": wilson_lb,
                        "median_rtt_ms": median_rtt,
                        "dominant_failure": dominant_failure,
                    }
                )

        # Compute lift vs. raw_high_entropy control arm
        control_rate = round(control_successes / max(control_trials, 1), 4)
        for arm in arm_results:
            arm["delta_vs_control"] = round(arm["survival_rate"] - control_rate, 4)
            arm["ab_z_score"] = _two_proportion_z(
                arm["passed_trials"],
                arm["trials"],
                control_successes,
                max(control_trials, 1),
            )

        # Rank arms: highest wilson_95_lower, then highest survival_rate, then lowest median_rtt_ms
        arm_results.sort(
            key=lambda a: (
                -a["wilson_95_lower"],
                -a["survival_rate"],
                a["median_rtt_ms"],
                a["logical_port"],
            )
        )
    finally:
        server.close()
        await server.wait_closed()

    return arm_results, oversized_prefix_rejected


async def run_v330_ab_port_prefix_prober_async(
    regime: str = "iran-protocol-whitelist-2026",
    target_os: str = "linux",
    trials_per_arm: int = 4,
    ports: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Run the BeePass-style live loopback A/B Port & Obfuscation-Prefix Prober."""
    if regime not in SUPPORTED_REGIMES:
        raise ValueError(f"Unsupported regime: {regime!r}. Choose from {SUPPORTED_REGIMES}")
    if target_os not in SUPPORTED_TARGET_OSES:
        raise ValueError(f"Unsupported target_os: {target_os!r}. Choose from {SUPPORTED_TARGET_OSES}")
    if trials_per_arm < 2 or trials_per_arm > 20:
        raise ValueError("trials_per_arm must be between 2 and 20.")

    probe_ports = tuple(ports) if ports else DEFAULT_PROBE_PORTS
    for p in probe_ports:
        if p < 1 or p > 65535:
            raise ValueError(f"Invalid port in probe list: {p}")

    prefix_ids = tuple(PREFIX_CATALOG.keys())
    arms, oversized_rejected = await _run_loopback_ab_matrix(
        regime=regime,
        ports=probe_ports,
        prefix_ids=prefix_ids,
        trials_per_arm=trials_per_arm,
    )

    surviving_arms = [a for a in arms if a["survival_rate"] >= 0.75 and a["outline_safe"]]
    winner = surviving_arms[0] if surviving_arms else arms[0]
    runner_up = surviving_arms[1] if len(surviving_arms) > 1 else (arms[1] if len(arms) > 1 else None)

    winner_spec = PREFIX_CATALOG[winner["prefix_id"]]
    outline_uri = (
        f"ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTprZG4tYWItd2lubmVy@exit.example.net:"
        f"{winner['logical_port']}/?outline=1&prefix={winner['url_encoded_prefix']}"
    )

    overall_passed = bool(
        surviving_arms
        and oversized_rejected
        and winner["survival_rate"] >= 0.75
        and winner["delta_vs_control"] > 0.0
    )

    return {
        "version": __version__,
        "module": "v330_ab_port_prefix_prober",
        "regime": regime,
        "target_os": target_os,
        "trials_per_arm": trials_per_arm,
        "overall_passed": overall_passed,
        "oversized_prefix_rejected": oversized_rejected,
        "total_arms_tested": len(arms),
        "surviving_arms_count": len(surviving_arms),
        "winner": winner,
        "runner_up": runner_up,
        "synthesized_outline_uri": outline_uri,
        "synthesized_singbox_fragment": {
            "type": "shadowsocks",
            "tag": f"kdn-ab-winner-{winner['logical_port']}",
            "server": "exit.example.net",
            "server_port": winner["logical_port"],
            "method": "2022-blake3-aes-128-gcm",
            "kdn_obfs_prefix_hex": winner["prefix_hex"],
        },
        "os_deployment_commands": _build_os_deployment_commands(
            target_os=target_os,
            winner_port=winner["logical_port"],
            winner_prefix=winner_spec,
        ),
        "arms": arms,
    }


def run_v330_ab_port_prefix_prober(
    regime: str = "iran-protocol-whitelist-2026",
    target_os: str = "linux",
    trials_per_arm: int = 4,
    ports: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(
        run_v330_ab_port_prefix_prober_async(
            regime=regime,
            target_os=target_os,
            trials_per_arm=trials_per_arm,
            ports=ports,
        )
    )


__all__ = [
    "SUPPORTED_REGIMES",
    "SUPPORTED_TARGET_OSES",
    "OUTLINE_MAX_PREFIX_BYTES",
    "PREFIX_CATALOG",
    "validate_outline_prefix",
    "run_v330_ab_port_prefix_prober",
    "run_v330_ab_port_prefix_prober_async",
]
