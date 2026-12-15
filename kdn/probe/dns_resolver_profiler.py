"""
Project KDN v2.61.0 — Chinvat / VayDNS Adaptive Resolver Fleet Profiler &
Blackout Fallback Selector (`kdn.probe.dns_resolver_profiler`)
=========================================================================

Profiles candidate DNS resolvers (UDP/53, DoT, DoH, DoQ) for Chinvat / VayDNS
covert DNS tunneling under national internet blackout conditions:

1. **Poisoning & Hijack Detection**: Flags forged responses pointing to known
   censor sinkhole / RFC1918 / bogon addresses on public canary queries.
2. **EDNS0 & Record-Type Survival Scoring**: Evaluates clean payload capacity
   (512B / 1232B / 4096B), QTYPE survival (`TXT`, `CNAME`, `AAAA`, `NULL`),
   RTT p50/p95, packet loss, and burst QPS throttling resistance.
3. **Optimal VayDNS / Chinvat Carrier Parameter Compiler**: Computes per-tier
   tunnel parameters (`qtype`, `edns_payload_bytes`, `max_label_len`, `max_qps`,
   `poll_interval_ms`, and weighted multiplex pool weights) for `vaydns_noiz`
   and `dns_multiplex_router`.
4. **Honest Evidence Provenance**: Explicitly distinguishes deterministic
   offline benchmark profiles (`evidence_type: "loopback_resolver_simulation"`)
   from imported real-network resolver probe logs (`evidence_type: "live_isp_measurement"`).
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

DNS_PROFILER_SCHEMA_VERSION = "kdn.dns_resolver_profiler.v1"

SUPPORTED_QTYPES: Tuple[str, ...] = ("TXT", "CNAME", "AAAA", "NULL")
SUPPORTED_TRANSPORTS: Tuple[str, ...] = ("udp53", "dot", "doh", "doq")

# Known Iranian / regional censor sinkhole IPs observed in public measurement studies
KNOWN_SINKHOLE_IPS: Tuple[str, ...] = (
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
    "0.0.0.0",
    "127.0.0.1",
)


def is_poisoned_answer_ip(ip_str: str) -> bool:
    """Returns True if an A-record answer for a public canary domain is a sinkhole or non-public IP."""
    cleaned = ip_str.strip()
    if not cleaned:
        return True
    if cleaned in KNOWN_SINKHOLE_IPS:
        return True
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return True
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_unspecified
        or addr.is_multicast
    )


@dataclass
class ResolverProbeSample:
    resolver_id: str
    endpoint: str
    transport: str = "udp53"
    isp_tag: str = "unknown-isp"
    rtt_p50_ms: float = 45.0
    rtt_p95_ms: float = 95.0
    loss_pct: float = 0.0
    edns0_max_bytes: int = 1232
    qtype_survival: Dict[str, float] = field(
        default_factory=lambda: {"TXT": 1.0, "CNAME": 1.0, "AAAA": 1.0, "NULL": 0.0}
    )
    burst_qps_sustained: float = 20.0
    canary_answer_ips: List[str] = field(default_factory=lambda: ["93.184.216.34"])
    nxdomain_hijack_detected: bool = False

    def __post_init__(self) -> None:
        self.transport = self.transport.strip().lower()
        if self.transport not in SUPPORTED_TRANSPORTS:
            raise ValueError(
                f"Unsupported DNS transport '{self.transport}'. Expected one of {SUPPORTED_TRANSPORTS}."
            )
        self.rtt_p50_ms = max(0.5, float(self.rtt_p50_ms))
        self.rtt_p95_ms = max(self.rtt_p50_ms, float(self.rtt_p95_ms))
        self.loss_pct = min(100.0, max(0.0, float(self.loss_pct)))
        self.edns0_max_bytes = max(512, int(self.edns0_max_bytes))
        self.burst_qps_sustained = max(0.0, float(self.burst_qps_sustained))


def score_resolver_sample(sample: ResolverProbeSample) -> Dict[str, Any]:
    """
    Computes a 0..100 composite Chinvat/VayDNS suitability score, poisoning status,
    tier assignment, and recommended tunnel encoding parameters for a single resolver.
    """
    poisoned_ips = [ip for ip in sample.canary_answer_ips if is_poisoned_answer_ip(ip)]
    is_poisoned = bool(poisoned_ips) or bool(sample.nxdomain_hijack_detected)

    # Best surviving QTYPE weighted by payload efficiency (TXT > NULL > CNAME > AAAA)
    qtype_efficiency = {"TXT": 1.00, "NULL": 0.95, "CNAME": 0.72, "AAAA": 0.55}
    best_qtype = "TXT"
    best_qtype_effective = 0.0
    qtype_breakdown: Dict[str, float] = {}
    for qt in SUPPORTED_QTYPES:
        surv = min(1.0, max(0.0, float(sample.qtype_survival.get(qt, 0.0))))
        qtype_breakdown[qt] = round(surv, 3)
        eff = surv * qtype_efficiency[qt]
        if eff > best_qtype_effective:
            best_qtype_effective = eff
            best_qtype = qt

    # Component scores (0..100 total)
    survival_score = best_qtype_effective * 35.0
    loss_score = max(0.0, (1.0 - (sample.loss_pct / 40.0))) * 20.0
    rtt_score = max(0.0, (1.0 - (sample.rtt_p95_ms / 600.0))) * 15.0
    edns_score = (
        15.0
        if sample.edns0_max_bytes >= 1232
        else (9.0 if sample.edns0_max_bytes >= 768 else 4.0)
    )
    qps_score = min(15.0, (sample.burst_qps_sustained / 25.0) * 15.0)

    raw_score = survival_score + loss_score + rtt_score + edns_score + qps_score
    if is_poisoned:
        final_score = round(min(raw_score * 0.15, 12.0), 2)
        tier = "QUARANTINED_POISONED"
    elif best_qtype_effective < 0.25 or sample.loss_pct >= 50.0 or sample.burst_qps_sustained < 1.0:
        final_score = round(min(raw_score * 0.35, 25.0), 2)
        tier = "UNUSABLE_THROTTLED"
    elif final_score_val := round(raw_score, 2):
        final_score = final_score_val
        if final_score >= 72.0:
            tier = "PRIMARY_TUNNEL"
        elif final_score >= 48.0:
            tier = "STANDBY_FALLBACK"
        else:
            tier = "LOW_BANDWIDTH_EMERGENCY"
    else:
        final_score = 0.0
        tier = "UNUSABLE_THROTTLED"

    # Compile optimal Chinvat / VayDNS parameters for this resolver
    safe_mtu = max(120, min(sample.edns0_max_bytes - 160, 980))
    if best_qtype == "AAAA":
        safe_mtu = min(safe_mtu, 180)
    elif best_qtype == "CNAME":
        safe_mtu = min(safe_mtu, 360)

    safe_qps = round(max(1.0, sample.burst_qps_sustained * 0.72), 2) if sample.burst_qps_sustained > 0 else 0.0
    poll_interval_ms = int(max(45, min(1200, round(sample.rtt_p50_ms * 1.4))))
    max_label_len = 58 if sample.edns0_max_bytes >= 1232 else 42

    return {
        "resolver_id": sample.resolver_id,
        "endpoint": sample.endpoint,
        "transport": sample.transport,
        "isp_tag": sample.isp_tag,
        "score": final_score,
        "tier": tier,
        "is_poisoned": is_poisoned,
        "poisoned_ips": poisoned_ips,
        "nxdomain_hijack_detected": bool(sample.nxdomain_hijack_detected),
        "rtt_p50_ms": round(sample.rtt_p50_ms, 2),
        "rtt_p95_ms": round(sample.rtt_p95_ms, 2),
        "loss_pct": round(sample.loss_pct, 2),
        "edns0_max_bytes": sample.edns0_max_bytes,
        "burst_qps_sustained": round(sample.burst_qps_sustained, 2),
        "qtype_survival": qtype_breakdown,
        "recommended_carrier_params": {
            "qtype": best_qtype,
            "edns_payload_bytes": sample.edns0_max_bytes,
            "tunnel_mtu_bytes": safe_mtu,
            "max_label_len": max_label_len,
            "target_qps": safe_qps,
            "poll_interval_ms": poll_interval_ms,
        },
    }


def build_sample_blackout_resolver_fleet() -> List[ResolverProbeSample]:
    """
    Returns a realistic 5-resolver synthetic fleet modeling national blackout conditions
    (clean domestic recursive, DoH edge, rate-limited ISP resolver, CNAME-only resolver,
    and poisoned sinkhole resolver) for deterministic offline verification.
    """
    return [
        ResolverProbeSample(
            resolver_id="edge-doh-primary",
            endpoint="https://dns.quad9.net/dns-query",
            transport="doh",
            isp_tag="mci-mobile-sim",
            rtt_p50_ms=42.0,
            rtt_p95_ms=78.0,
            loss_pct=0.5,
            edns0_max_bytes=1232,
            qtype_survival={"TXT": 0.99, "CNAME": 0.99, "AAAA": 1.0, "NULL": 0.0},
            burst_qps_sustained=28.0,
            canary_answer_ips=["93.184.216.34"],
        ),
        ResolverProbeSample(
            resolver_id="domestic-udp-clean",
            endpoint="178.22.122.100:53",
            transport="udp53",
            isp_tag="mci-mobile-sim",
            rtt_p50_ms=26.0,
            rtt_p95_ms=64.0,
            loss_pct=2.0,
            edns0_max_bytes=1232,
            qtype_survival={"TXT": 0.94, "CNAME": 0.96, "AAAA": 0.98, "NULL": 0.0},
            burst_qps_sustained=18.0,
            canary_answer_ips=["93.184.216.34"],
        ),
        ResolverProbeSample(
            resolver_id="isp-cname-only-fallback",
            endpoint="185.51.200.2:53",
            transport="udp53",
            isp_tag="irancell-lte-sim",
            rtt_p50_ms=58.0,
            rtt_p95_ms=145.0,
            loss_pct=6.5,
            edns0_max_bytes=512,
            qtype_survival={"TXT": 0.05, "CNAME": 0.92, "AAAA": 0.95, "NULL": 0.0},
            burst_qps_sustained=11.0,
            canary_answer_ips=["93.184.216.34"],
        ),
        ResolverProbeSample(
            resolver_id="heavily-throttled-udp",
            endpoint="198.51.100.53:53",
            transport="udp53",
            isp_tag="shatel-adsl-sim",
            rtt_p50_ms=210.0,
            rtt_p95_ms=540.0,
            loss_pct=55.0,
            edns0_max_bytes=512,
            qtype_survival={"TXT": 0.20, "CNAME": 0.30, "AAAA": 0.45, "NULL": 0.0},
            burst_qps_sustained=0.6,
            canary_answer_ips=["93.184.216.34"],
        ),
        ResolverProbeSample(
            resolver_id="sinkhole-poisoned-isp",
            endpoint="203.0.113.53:53",
            transport="udp53",
            isp_tag="tci-ftth-sim",
            rtt_p50_ms=14.0,
            rtt_p95_ms=22.0,
            loss_pct=0.0,
            edns0_max_bytes=1232,
            qtype_survival={"TXT": 1.0, "CNAME": 1.0, "AAAA": 1.0, "NULL": 0.0},
            burst_qps_sustained=40.0,
            canary_answer_ips=["10.10.34.35"],
            nxdomain_hijack_detected=True,
        ),
    ]


def build_dns_profiler_os_commands(target_os: str = "linux") -> Dict[str, Any]:
    os_norm = target_os.strip().lower()
    if os_norm not in ("windows", "linux", "android-root"):
        raise ValueError(f"Unsupported target_os '{target_os}'. Expected windows, linux, or android-root.")
    if os_norm == "windows":
        return {
            "target_os": "windows",
            "cli_sample_demo": "kdn dns-profile --sample-demo --target-os windows",
            "cli_live_import": "kdn dns-profile --samples-json .\\resolver_probes.json --target-os windows",
            "notes": "Runs in standard PowerShell; no Administrator elevation required for resolver profiling.",
        }
    if os_norm == "android-root":
        return {
            "target_os": "android-root",
            "cli_sample_demo": "kdn dns-profile --sample-demo --target-os android-root",
            "cli_live_import": "kdn dns-profile --samples-json /sdcard/Download/resolver_probes.json --target-os android-root",
            "notes": "Compatible with Termux and Magisk/KernelSU study collectors on rooted Android.",
        }
    return {
        "target_os": "linux",
        "cli_sample_demo": "kdn dns-profile --sample-demo --target-os linux",
        "cli_live_import": "kdn dns-profile --samples-json ./resolver_probes.json --target-os linux",
        "notes": "Runs unprivileged on Linux desktops, servers, and OpenWrt/systemd collectors.",
    }


def profile_dns_resolver_fleet(
    samples: Sequence[ResolverProbeSample],
    *,
    evidence_type: str = "loopback_resolver_simulation",
    target_os: str = "linux",
    max_primary_pool: int = 3,
) -> Dict[str, Any]:
    """
    Scores, ranks, and partitions a fleet of DNS resolvers into an active weighted
    Chinvat / VayDNS multiplex pool (`PRIMARY_TUNNEL` + `STANDBY_FALLBACK`) while
    quarantining poisoned or heavily throttled resolvers.
    """
    if not samples:
        return {
            "ok": False,
            "error": "At least one ResolverProbeSample is required.",
            "schema_version": DNS_PROFILER_SCHEMA_VERSION,
        }

    scored = [score_resolver_sample(s) for s in samples]
    ranked = sorted(scored, key=lambda r: (r["score"], -r["rtt_p95_ms"]), reverse=True)

    active_candidates = [
        r for r in ranked if r["tier"] in ("PRIMARY_TUNNEL", "STANDBY_FALLBACK")
    ]
    selected_pool = active_candidates[: max(1, int(max_primary_pool))]
    total_pool_score = sum(r["score"] for r in selected_pool) or 1.0

    multiplex_pool = [
        {
            "resolver_id": r["resolver_id"],
            "endpoint": r["endpoint"],
            "transport": r["transport"],
            "tier": r["tier"],
            "weight": round(r["score"] / total_pool_score, 4),
            "carrier_params": r["recommended_carrier_params"],
        }
        for r in selected_pool
    ]

    tier_counts: Dict[str, int] = {}
    for r in ranked:
        tier_counts[r["tier"]] = tier_counts.get(r["tier"], 0) + 1

    quarantined = [r["resolver_id"] for r in ranked if r["is_poisoned"]]
    aggregate_qps = round(
        sum(m["carrier_params"]["target_qps"] for m in multiplex_pool), 2
    )

    profile_sha256 = hashlib.sha256(
        json.dumps(
            {
                "evidence_type": evidence_type,
                "ranked": [(r["resolver_id"], r["score"], r["tier"]) for r in ranked],
            },
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        "schema_version": DNS_PROFILER_SCHEMA_VERSION,
        "evidence_type": evidence_type,
        "target_os": target_os,
        "total_resolvers_evaluated": len(ranked),
        "usable_pool_count": len(multiplex_pool),
        "quarantined_poisoned_ids": quarantined,
        "tier_counts": tier_counts,
        "estimated_pool_aggregate_qps": aggregate_qps,
        "recommended_primary": multiplex_pool[0] if multiplex_pool else None,
        "multiplex_pool": multiplex_pool,
        "ranked_resolvers": ranked,
        "profile_sha256": profile_sha256,
        "os_plan": build_dns_profiler_os_commands(target_os=target_os),
    }


def parse_resolver_samples_payload(raw_items: Sequence[Dict[str, Any]]) -> List[ResolverProbeSample]:
    """Converts JSON dicts into validated `ResolverProbeSample` objects."""
    parsed: List[ResolverProbeSample] = []
    for idx, item in enumerate(raw_items):
        if not isinstance(item, dict):
            raise ValueError(f"Resolver sample at index {idx} must be an object.")
        parsed.append(
            ResolverProbeSample(
                resolver_id=str(item.get("resolver_id") or f"resolver-{idx + 1}"),
                endpoint=str(item.get("endpoint") or ""),
                transport=str(item.get("transport", "udp53")),
                isp_tag=str(item.get("isp_tag", "unknown-isp")),
                rtt_p50_ms=float(item.get("rtt_p50_ms", 45.0)),
                rtt_p95_ms=float(item.get("rtt_p95_ms", 95.0)),
                loss_pct=float(item.get("loss_pct", 0.0)),
                edns0_max_bytes=int(item.get("edns0_max_bytes", 1232)),
                qtype_survival=dict(
                    item.get("qtype_survival")
                    or {"TXT": 1.0, "CNAME": 1.0, "AAAA": 1.0, "NULL": 0.0}
                ),
                burst_qps_sustained=float(item.get("burst_qps_sustained", 15.0)),
                canary_answer_ips=list(item.get("canary_answer_ips") or ["93.184.216.34"]),
                nxdomain_hijack_detected=bool(item.get("nxdomain_hijack_detected", False)),
            )
        )
    return parsed


__all__ = [
    "DNS_PROFILER_SCHEMA_VERSION",
    "KNOWN_SINKHOLE_IPS",
    "SUPPORTED_QTYPES",
    "SUPPORTED_TRANSPORTS",
    "ResolverProbeSample",
    "is_poisoned_answer_ip",
    "score_resolver_sample",
    "build_sample_blackout_resolver_fleet",
    "build_dns_profiler_os_commands",
    "profile_dns_resolver_fleet",
    "parse_resolver_samples_payload",
]
