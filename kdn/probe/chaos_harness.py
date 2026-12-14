"""
Project KDN v2.30.0 — Automated End-to-End Censorship Chaos & Multi-Fault Resilience Harness
============================================================================================

Orchestrates simultaneous, layered censorship faults modeled on 2026 real-world blackout
research (CensorLab multi-layer emulation, CircumVolve automated strategy verification, and
Iran 2026 stealth protocol-sabotage blackouts combining DNS sinkholing, TLS/CDN mid-stream
stalls, carrier cuts, QUIC migration refusal, and Android netd drift) against KDN's live
loopback subsystems, yielding a deterministic Resilience Scorecard (0–100, Grade A+..F, MTTR,
SLA pass/fail) and cross-platform remediation hooks for Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine, Dict, List, Optional, Tuple

CHAOS_HARNESS_SCHEMA_VERSION = "2.30.0"

GRADE_THRESHOLDS: Tuple[Tuple[float, str], ...] = (
    (97.0, "A+"),
    (92.0, "A"),
    (85.0, "B"),
    (75.0, "C"),
    (60.0, "D"),
    (0.0, "F"),
)


def compute_resilience_grade(score: float) -> str:
    s = max(0.0, min(100.0, float(score)))
    for floor, grade in GRADE_THRESHOLDS:
        if s >= floor:
            return grade
    return "F"


@dataclass
class ChaosFaultSpec:
    """Declarative specification of a single censorship fault-injection stage."""

    stage_id: str
    title: str
    category: str  # dns | dpi | transport | migration | oob_sync | leak_guard | platform | policy
    fault_injection: str
    weight: float = 1.0
    critical: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage_id": self.stage_id,
            "title": self.title,
            "category": self.category,
            "fault_injection": self.fault_injection,
            "weight": self.weight,
            "critical": self.critical,
        }


@dataclass
class ChaosStageResult:
    """Outcome of executing one chaos fault stage against live KDN subsystems."""

    stage_id: str
    title: str
    category: str
    fault_injection: str
    passed: bool
    score: float
    latency_ms: float
    critical: bool
    recovery_verified: bool
    policy_adapted: bool
    key_metrics: Dict[str, Any] = field(default_factory=dict)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "stage_id": self.stage_id,
            "title": self.title,
            "category": self.category,
            "fault_injection": self.fault_injection,
            "passed": self.passed,
            "score": round(self.score, 2),
            "latency_ms": round(self.latency_ms, 2),
            "critical": self.critical,
            "recovery_verified": self.recovery_verified,
            "policy_adapted": self.policy_adapted,
            "key_metrics": self.key_metrics,
            "error": self.error,
        }


@dataclass
class ChaosResilienceScorecard:
    """Aggregated multi-fault resilience scorecard for CI gates and Local AI agents."""

    run_id: str
    suite: str
    target_os: str
    resilience_score: float
    grade: str
    sla_min_score: float
    sla_passed: bool
    stages_passed: int
    stages_total: int
    critical_failures: int
    mttr_ms: float
    total_elapsed_ms: float
    category_scores: Dict[str, float]
    stages: List[ChaosStageResult]
    platform_remediation: Dict[str, List[str]]
    policy_handoff: Optional[Dict[str, Any]] = None
    events_published: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": CHAOS_HARNESS_SCHEMA_VERSION,
            "run_id": self.run_id,
            "suite": self.suite,
            "target_os": self.target_os,
            "passed": self.sla_passed,
            "resilience_score": round(self.resilience_score, 2),
            "grade": self.grade,
            "sla_min_score": self.sla_min_score,
            "sla_passed": self.sla_passed,
            "stages_passed": self.stages_passed,
            "stages_total": self.stages_total,
            "critical_failures": self.critical_failures,
            "mttr_ms": round(self.mttr_ms, 2),
            "total_elapsed_ms": round(self.total_elapsed_ms, 2),
            "category_scores": {k: round(v, 2) for k, v in self.category_scores.items()},
            "stages": [s.to_dict() for s in self.stages],
            "platform_remediation": self.platform_remediation,
            "policy_handoff": self.policy_handoff,
            "events_published": self.events_published,
        }


# ---------------------------------------------------------------------------
# Built-in Multi-Fault Chaos Suites (Grounded in 2026 Real-World Censorship)
# ---------------------------------------------------------------------------

CHAOS_SUITE_SPECS: Dict[str, Dict[str, Any]] = {
    "iran-2026-stealth-blackout": {
        "description": (
            "Iran 2026 layered stealth blackout: simultaneous ISP 10.10.34.34-36 DNS sinkholing, "
            "FakeHTTP carrier severance -> AmneziaUDP failover, IRGFW 10-packet graylist / "
            "Cloudflare mid-stream stall + Stork QUIC migration, and OOB DNS-TXT bridge recovery."
        ),
        "default_sla_min_score": 90.0,
        "stages": [
            ChaosFaultSpec(
                stage_id="dns_sinkhole_shield",
                title="ISP DNS Sinkhole Poisoning (10.10.34.34-36) & FakeIP Reverse Shield",
                category="dns",
                fault_injection="Inject poisoned 10.10.34.35 A-record + verify FakeIP 198.18.0.0/15 & ECH cache",
                weight=1.2,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="carrier_cut_failover",
                title="Live Carrier Cut (FakeHTTP -> AmneziaUDP Circuit-Breaker Failover)",
                category="transport",
                fault_injection="Sever primary FakeHTTP session mid-stream and verify encrypted failover",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="quic_stall_migration",
                title="IRGFW 10-Packet Stall + Stork Post-Headers QUIC Connection Migration",
                category="migration",
                fault_injection="Stall 1-RTT stream mid-transfer, verify HMAC ticket resumption & refusal revert",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="oob_subscription_sync",
                title="Out-of-Band DNS-TXT Bridge Sync & Dead-Node Handshake Pruning",
                category="oob_sync",
                fault_injection="Inject tampered OOB envelope + sinkhole node + dead peer; verify clean pool",
                weight=1.0,
                critical=True,
            ),
        ],
    },
    "total-dpi-protocol-sabotage": {
        "description": (
            "Aggressive protocol-level DPI sabotage: active TCP RST post-ClientHello classification, "
            "stateful reassembly blockcheck desync discovery, 6-vector TUN/FakeIP leak self-audit, "
            "and closed-loop AutonomousPolicyController convergence."
        ),
        "default_sla_min_score": 90.0,
        "stages": [
            ChaosFaultSpec(
                stage_id="dpi_rst_classify",
                title="PCAP-Free DPI Signature Fingerprinting (MCI RST Injection)",
                category="dpi",
                fault_injection="Simulate active TCP RST injection immediately after TLS ClientHello",
                weight=1.1,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="blockcheck_desync",
                title="Automated blockcheck Desync Auto-Discovery (Stateful Reassembly DPI)",
                category="dpi",
                fault_injection="Sweep multisplit/tlsrec/fake+badseq against stateful reassembling middlebox",
                weight=1.2,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="tun_leak_audit",
                title="6-Vector TUN-to-FakeIP Leak Self-Audit (UDP:53, DoT:853, IPv6, QUIC, STUN, Hotspot)",
                category="leak_guard",
                fault_injection="Audit all 6 leak vectors & verify kill-switch lock-in",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="quic_stall_migration",
                title="QUICstep Post-Handshake Offload & Refusal Revert Guard",
                category="migration",
                fault_injection="Verify Long-Header proxy -> 1-RTT direct offload and non-flapping refusal revert",
                weight=1.1,
                critical=True,
            ),
        ],
    },
    "mobile-android-root-blackout": {
        "description": (
            "Rooted Android (`su`) field blackout resilience: netd policy-routing drift & Private DNS "
            "DoT:853 leak auto-heal, Iran NIN banking direct split-tunnel, signed GeoIP/GeoSite delta "
            "hot-reload, and Wi-Fi <-> 5G NAT rebind QUIC session resumption."
        ),
        "default_sla_min_score": 90.0,
        "stages": [
            ChaosFaultSpec(
                stage_id="android_netd_heal",
                title="Rooted Android (`su`) netd Drift & Private DNS Leak Auto-Heal",
                category="platform",
                fault_injection="Inject missing ip rule pref 8900 + Private DNS DoT leak; verify Magisk & ADB heal",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="split_tunnel_nin",
                title="Per-App Split-Tunnel & Iran NIN Domestic Banking Direct Isolation",
                category="policy",
                fault_injection="Verify Shaparak/banking DIRECT bypass while international traffic tunnels",
                weight=1.1,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="ruleset_signed_delta",
                title="Signed Offline GeoIP/GeoSite Delta Hot-Reload & Sinkhole Sanitization",
                category="policy",
                fault_injection="Reject tampered delta, strip 10.10.34.34-36 sinkholes, hot-reload live inspector",
                weight=1.1,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="mobile_nat_rebind",
                title="Cellular Wi-Fi <-> 5G NAT Rebinding & QUIC Resumption Ticket",
                category="migration",
                fault_injection="Rebind UDP client socket mid-stream & resume with zero byte loss",
                weight=1.2,
                critical=True,
            ),
        ],
    },
    "full-stack-ci-regression": {
        "description": (
            "Full-stack pre-flight CI regression gate spanning DNS anti-poisoning, carrier failover, "
            "DPI classification, TUN leak audit, OOB subscription sync, and QUICstep/Stork migration."
        ),
        "default_sla_min_score": 92.0,
        "stages": [
            ChaosFaultSpec(
                stage_id="dns_sinkhole_shield",
                title="Stub DNS Proxy + FakeIP + Sinkhole Shield",
                category="dns",
                fault_injection="ISP 10.10.34.34-36 poisoning + FakeIP SOCKS5 reverse resolution",
                weight=1.1,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="dpi_rst_classify",
                title="PCAP-Free DPI Signature Classifier",
                category="dpi",
                fault_injection="MCI active RST post-ClientHello classification",
                weight=1.0,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="carrier_cut_failover",
                title="Live Dual-Carrier Failover Runtime",
                category="transport",
                fault_injection="Mid-session FakeHTTP cut -> AmneziaUDP encrypted recovery",
                weight=1.2,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="quic_stall_migration",
                title="QUICstep / Stork Migration & Stall Resumption",
                category="migration",
                fault_injection="IRGFW 10-packet stall + HMAC ticket + refusal revert",
                weight=1.2,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="oob_subscription_sync",
                title="OOB DNS-TXT Bridge Sync & Pruning",
                category="oob_sync",
                fault_injection="Tampered envelope rejection + live handshake pruning",
                weight=1.0,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="tun_leak_audit",
                title="6-Vector TUN/FakeIP Leak Immunity Audit",
                category="leak_guard",
                fault_injection="UDP:53, DoT:853, IPv6, QUIC:443, WebRTC STUN, hotspot audit",
                weight=1.1,
                critical=True,
            ),
        ],
    },
    "asymmetric-cdn-and-tls-in-tls-dpi": {
        "description": (
            "v2.39.0 2026 Iran asymmetric upload throttling + nested TLS-in-TLS DPI suite: "
            "separated 2-port KDN-XHTTP Dual-Path CDN stealth, KDN-AnyTLS anti-fingerprinting "
            "padding + decoy, live 3-tier XHTTP -> AnyTLS -> Hysteria 2 failover, and "
            "ContextualBanditRouter concept-drift adaptation."
        ),
        "default_sla_min_score": 92.0,
        "stages": [
            ChaosFaultSpec(
                stage_id="xhttp_dual_asymmetric_cdn",
                title="KDN-XHTTP v2 Dual-Path Asymmetric CDN Separation & XMUX Reuse",
                category="transport",
                fault_injection="Separate uplink/downlink ports, randomizable X-Padding, Cloudflare decoy",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="anytls_anti_fingerprint",
                title="KDN-AnyTLS TLS-in-TLS Anti-Fingerprinting & CMD_WASTE Padding",
                category="dpi",
                fault_injection="Aggressive Iran DPI padding scheme, idle session pool, nginx decoy",
                weight=1.2,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="xhttp_3tier_failover",
                title="Live 3-Tier Asymmetric CDN Failover (XHTTP Dual-Path -> AnyTLS -> Hysteria 2)",
                category="transport",
                fault_injection="Sever XHTTP Dual-Path -> fail over to AnyTLS -> escalate to Hysteria 2 Gecko",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="bandit_asymmetric_drift",
                title="Bandit Concept-Drift Adaptation (asymmetric-upload-throttle-drift)",
                category="policy",
                fault_injection="Trigger asymmetric upload throttling mid-session and verify xhttp-dual convergence",
                weight=1.1,
                critical=True,
            ),
        ],
    },
    "active-probe-and-tls-downgrade-shadowtls": {
        "description": (
            "v2.45.0 Active-Probe & TLS 1.2 Downgrade MITM defense suite: "
            "verifies KDN-ShadowTLS v3 real TLS 1.3 handshake hijack, active-probe "
            "decoy passthrough immunity, bad_record_mac anti-splice, live 3-stage "
            "autonomous failover, and ContextualBanditRouter active-probe drift convergence."
        ),
        "default_sla_min_score": 92.0,
        "stages": [
            ChaosFaultSpec(
                stage_id="shadowtls_v3_active_probe_defense",
                title="KDN-ShadowTLS v3 Handshake Hijack, Active-Probe Immunity & bad_record_mac",
                category="dpi",
                fault_injection="Active probe passthrough + tampered HMAC record splice rejection",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="shadowtls_v3_autonomous_failover",
                title="Live 3-Stage ShadowTLS v3 Active-Probe & TLS 1.2 Downgrade Failover",
                category="transport",
                fault_injection="Compromise FakeHTTP -> reject TLS 1.2 downgrade -> cut over to ShadowTLS v3",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="bandit_shadowtls_active_probe_drift",
                title="Bandit Concept-Drift Adaptation (active-probe-tls-downgrade-drift)",
                category="policy",
                fault_injection="Trigger active-probe + TLS downgrade mid-session and verify shadowtls-v3 convergence",
                weight=1.1,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="tun_leak_audit",
                title="6-Vector TUN / Leak Self-Audit (Post-ShadowTLS v3 Cutover)",
                category="leak",
                fault_injection="UDP:53, DoT:853, IPv6, QUIC:443, WebRTC STUN, hotspot audit",
                weight=1.0,
                critical=True,
            ),
        ],
    },
    "dns-only-rr-block-and-udp53-blackout": {
        "description": (
            "v2.45.0 DNS-Only Blackout, 9-RR Filtering & UDP/53 Drop survival suite: "
            "verifies KDN-VayDNS v2 / NoizDNS + Soar 9-RR codec round-trip, live TXT block "
            "+ CAA 10.10.34.34 sinkhole rotation onto SRV, mid-session UDP/53 -> RFC 1035 "
            "TCP/53 cutover, and ContextualBanditRouter DNS-only blackout drift convergence."
        ),
        "default_sla_min_score": 92.0,
        "stages": [
            ChaosFaultSpec(
                stage_id="vaydns_noiz_9rr_and_tcp53",
                title="KDN-VayDNS v2 / NoizDNS 9-RR Codec & Soar TCP/53 Fallback Verification",
                category="dns",
                fault_injection="Block TXT + sinkhole CAA (10.10.34.36) + drop UDP/53 -> verify TCP/53 echo",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="vaydns_autonomous_blackout_failover",
                title="Live 3-Stage VayDNS v2 / NoizDNS + Soar DNS-Only Blackout Failover",
                category="transport",
                fault_injection="Cut FakeHTTP -> probe 9-RR survivability -> rotate TXT->CAA->SRV + TCP/53",
                weight=1.3,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="bandit_dns_only_rr_udp53_drift",
                title="Bandit Concept-Drift Adaptation (dns-only-rr-block-udp53-drift)",
                category="policy",
                fault_injection="Inject dns_rr_type_blocked + udp53_blackout and verify vaydns-noiz convergence",
                weight=1.1,
                critical=True,
            ),
            ChaosFaultSpec(
                stage_id="dns_sinkhole_shield",
                title="Local FakeIP Stub DNS Anti-Sinkhole Shield (10.10.34.34-36)",
                category="dns",
                fault_injection="Inject Iran 10.10.34.36 sinkhole -> verify FakeIP stub blocks & fails over",
                weight=1.0,
                critical=True,
            ),
        ],
    },
}

CHAOS_SUITES = tuple(CHAOS_SUITE_SPECS.keys())


def build_chaos_platform_remediation(
    target_os: str,
    failed_categories: Optional[List[str]] = None,
) -> Dict[str, List[str]]:
    """Synthesize actionable Windows, Linux, and Rooted Android (`su`) remediation commands."""
    failed = set(failed_categories or [])
    windows_cmds = [
        "kdn --json windivert-live --mode wrong-seq --fake-sni cdn.aparat.com --simulate",
        "kdn --json leak-audit --os windows --mode live-test",
        "kdn --json migrate-session --os windows --profile stork-post-headers",
    ]
    linux_cmds = [
        "kdn --json blockcheck --os linux --mode scenario --scenario stateful-reassembly-dpi",
        "kdn --json dns-proxy --os linux --mode live-test",
        "kdn --json migrate-session --os linux --profile stork-post-headers",
    ]
    android_cmds = [
        "kdn --json android-adb --mode verify --scenario netd-drift-private-dns-leak --auto-heal",
        "kdn --json split-tunnel --os android-root --scenario android-root-per-uid-tproxy",
        "kdn --json migrate-session --os android-root --profile mobile-nat-rebind",
    ]
    if "oob_sync" in failed:
        windows_cmds.append("kdn --json sub-sync --os windows --profile iran-blackout-resilient")
        linux_cmds.append("kdn --json sub-sync --os linux --profile iran-blackout-resilient")
        android_cmds.append("kdn --json sub-sync --os android-root --profile iran-blackout-resilient")
    if "dns" in failed:
        windows_cmds.append("kdn --json os-hook --os windows --op win_nrpt")
        linux_cmds.append("kdn --json dns-race --os linux --mode live-test")
        android_cmds.append("kdn --json android-netd --table wlan0 --fwmark 0x2000 --pref 8900")
    if "transport" in failed or "dpi" in failed:
        windows_cmds.append("kdn --json xhttp-failover-test --mode live_test")
        linux_cmds.append("kdn --json xhttp-failover-test --mode live_test")
        android_cmds.append("kdn --json anytls --mode test --padding-preset aggressive-iran-dpi --os android-root")
    return {
        "target_os": [target_os],
        "windows": windows_cmds,
        "linux": linux_cmds,
        "android_root": android_cmds,
    }


def render_chaos_scorecard_markdown(report: Dict[str, Any]) -> str:
    """Render a compact Markdown CI/operator scorecard table from a chaos harness report."""
    lines = [
        f"## Project KDN Chaos Resilience Scorecard (`{report.get('suite', 'unknown')}`)",
        "",
        f"- **Score**: `{report.get('resilience_score', 0.0)} / 100` (Grade **{report.get('grade', 'F')}**)",
        f"- **SLA Gate**: `{'PASS' if report.get('sla_passed') else 'FAIL'}` (min `{report.get('sla_min_score', 90.0)}`)",
        f"- **Stages**: `{report.get('stages_passed', 0)}/{report.get('stages_total', 0)}` passed | **Critical Failures**: `{report.get('critical_failures', 0)}` | **MTTR**: `{report.get('mttr_ms', 0.0)} ms`",
        "",
        "| Stage | Category | Status | Score | Latency (ms) |",
        "| :--- | :--- | :---: | ---: | ---: |",
    ]
    for st in report.get("stages", []):
        status = "PASS" if st.get("passed") else "FAIL"
        lines.append(
            f"| `{st.get('stage_id')}` | {st.get('category')} | **{status}** | {st.get('score')} | {st.get('latency_ms')} |"
        )
    return "\n".join(lines)


class CensorshipChaosHarness:
    """Orchestrates live multi-fault blackout chaos suites across KDN's real subsystems."""

    def __init__(
        self,
        *,
        target_os: str = "linux",
        feed_policy_controller: bool = True,
        event_bus: Optional[Any] = None,
    ) -> None:
        self.target_os = target_os
        self.feed_policy_controller = feed_policy_controller
        self.event_bus = event_bus
        self._events_published = 0

    def _emit_event(self, event_type: str, details: Dict[str, Any]) -> None:
        if self.event_bus is None:
            return
        self.event_bus.publish(
            {
                "event_type": event_type,
                "carrier": "chaos-harness",
                "reason": str(details.get("reason", event_type)),
                "details": details,
            }
        )
        self._events_published += 1

    async def _exec_stage(
        self,
        spec: ChaosFaultSpec,
        *,
        inject_failure_stage: Optional[str] = None,
    ) -> ChaosStageResult:
        t0 = time.perf_counter()
        if inject_failure_stage and spec.stage_id == inject_failure_stage:
            elapsed = (time.perf_counter() - t0) * 1000.0
            return ChaosStageResult(
                stage_id=spec.stage_id,
                title=spec.title,
                category=spec.category,
                fault_injection=spec.fault_injection,
                passed=False,
                score=0.0,
                latency_ms=elapsed,
                critical=spec.critical,
                recovery_verified=False,
                policy_adapted=False,
                key_metrics={"injected_synthetic_failure": True},
                error=f"Simulated unrecovered fault on stage '{spec.stage_id}'",
            )

        try:
            raw, metrics, policy_adapted = await self._dispatch_live_stage(spec.stage_id)
            elapsed = (time.perf_counter() - t0) * 1000.0
            ok = bool(raw.get("passed", raw.get("ok", False)))
            stage_score = 100.0 if ok else 0.0
            if ok and "immunity_score" in metrics:
                stage_score = float(metrics["immunity_score"])
            return ChaosStageResult(
                stage_id=spec.stage_id,
                title=spec.title,
                category=spec.category,
                fault_injection=spec.fault_injection,
                passed=ok,
                score=stage_score,
                latency_ms=elapsed,
                critical=spec.critical,
                recovery_verified=ok,
                policy_adapted=policy_adapted,
                key_metrics=metrics,
                error=None if ok else str(raw.get("error", "stage failed verification")),
            )
        except Exception as exc:  # pragma: no cover - defensive runtime guard
            elapsed = (time.perf_counter() - t0) * 1000.0
            return ChaosStageResult(
                stage_id=spec.stage_id,
                title=spec.title,
                category=spec.category,
                fault_injection=spec.fault_injection,
                passed=False,
                score=0.0,
                latency_ms=elapsed,
                critical=spec.critical,
                recovery_verified=False,
                policy_adapted=False,
                key_metrics={},
                error=str(exc),
            )

    async def _dispatch_live_stage(self, stage_id: str) -> Tuple[Dict[str, Any], Dict[str, Any], bool]:
        if stage_id == "dns_sinkhole_shield":
            from ..apps.dns_proxy import run_live_dns_proxy_verification

            raw = await run_live_dns_proxy_verification(
                domain="blocked-news.org",
                domestic_domain="cdn.aparat.com",
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            metrics = {
                "fakeip_v4": raw.get("fakeip_v4"),
                "socks5_reverse_ok": raw.get("socks5_fakeip_reverse_resolved"),
                "sinkhole_blocked": raw.get("poisoned_isp_sinkhole_blocked"),
                "ech_type65_cached": raw.get("ech_type65_cached_ok"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "carrier_cut_failover":
            from ..router.live_runtime import run_live_failover_loopback_test

            raw = await run_live_failover_loopback_test(payload_bytes=512)
            metrics = {
                "initial_carrier": raw.get("initial_carrier"),
                "failover_carrier": raw.get("failover_carrier"),
                "switch_count": raw.get("switch_count"),
            }
            return raw, metrics, bool(raw.get("switch_count", 0) >= 1)

        if stage_id in ("quic_stall_migration", "mobile_nat_rebind"):
            from ..router.session_migration import run_live_session_migration_test

            prof = "mobile-nat-rebind" if stage_id == "mobile_nat_rebind" else "stork-post-headers"
            raw = await run_live_session_migration_test(
                profile=prof,
                target_os=self.target_os,
                payload_bytes=4096,
                chunk_size=512,
                feed_policy_controller=self.feed_policy_controller,
            )
            sess = raw.get("session") or {}
            metrics = {
                "profile": prof,
                "direct_offload_pct": sess.get("direct_offload_pct"),
                "distinct_client_paths": raw.get("distinct_client_paths_seen"),
                "stall_recovered": raw.get("stall_simulated_and_recovered"),
                "refusal_reverted": raw.get("refusal_reverted_cleanly"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "oob_subscription_sync":
            from ..router.subscription_sync import run_live_subscription_sync_test

            raw = await run_live_subscription_sync_test(
                profile="iran-blackout-resilient",
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            reg = raw.get("registry") or {}
            metrics = {
                "oob_verified": raw.get("oob_envelope_verified"),
                "tampered_rejected": raw.get("tampered_envelope_rejected"),
                "sinkhole_sanitized": raw.get("sinkhole_contamination_sanitized"),
                "active_nodes": reg.get("active_count"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "dpi_rst_classify":
            from .dpi_classifier import run_dpi_classifier_scenario_async

            raw = await run_dpi_classifier_scenario_async(
                scenario="mci-rst-injection",
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            verdict = raw.get("verdict") or {}
            metrics = {
                "block_class": verdict.get("block_class"),
                "confidence": verdict.get("confidence"),
                "recommended_tactic": verdict.get("recommended_tactic"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "blockcheck_desync":
            from .blockcheck import run_blockcheck_scenario_async

            raw = await run_blockcheck_scenario_async(
                scenario="stateful-reassembly-dpi",
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            verdict = raw.get("verdict") or {}
            metrics = {
                "winning_strategy": verdict.get("winning_strategy"),
                "trials_run": verdict.get("trials_run"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "tun_leak_audit":
            from ..apps.tun_leak_audit import run_live_tun_leak_audit

            raw = await run_live_tun_leak_audit(
                domain="blocked-press.org",
                target_os=self.target_os,
                simulate_exposed=False,
                feed_policy_controller=self.feed_policy_controller,
            )
            summ = raw.get("summary") or {}
            metrics = {
                "immunity_score": summ.get("immunity_score", 100.0),
                "grade": summ.get("grade"),
                "leaked_vectors": summ.get("leaked_vectors", []),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "android_netd_heal":
            from ..platforms.android_adb_bridge import run_android_adb_bridge_verification

            raw = run_android_adb_bridge_verification(
                scenario="netd-drift-private-dns-leak",
                auto_heal=True,
                deploy_module=True,
                bind_tunnels=True,
            )
            rv = raw.get("runtime_verification") or {}
            metrics = {
                "root_method": (raw.get("capabilities") or {}).get("root_method"),
                "drift_healed": rv.get("healed_ok", raw.get("passed")),
                "magisk_staged": (raw.get("magisk_deploy") or {}).get("staged_ok", True),
            }
            return raw, metrics, bool(raw.get("passed", False))

        if stage_id == "split_tunnel_nin":
            from ..router.split_tunnel import run_live_split_tunnel_test

            raw = await run_live_split_tunnel_test(
                scenario="iran-nin-banking-direct",
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            summ = raw.get("summary") or {}
            metrics = {
                "direct_flows": summ.get("direct_count"),
                "tunnel_flows": summ.get("tunnel_count"),
                "blocked_flows": summ.get("block_count"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "ruleset_signed_delta":
            from ..router.ruleset_compiler import run_live_ruleset_update_test

            raw = await run_live_ruleset_update_test(
                profile="iran-nin-full",
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            metrics = {
                "applied_revision": raw.get("applied_revision"),
                "tampered_rejected": raw.get("tampered_delta_rejected"),
                "sinkhole_sanitized": raw.get("sinkhole_contamination_sanitized"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "xhttp_dual_asymmetric_cdn":
            from ..carriers.xhttp_dual import run_live_xhttp_dual_test

            raw = await run_live_xhttp_dual_test(
                preset="cdn-asymmetric-iran",
                payload_bytes=1024,
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            metrics = {
                "uplink_port": raw.get("uplink_bound_port"),
                "downlink_port": raw.get("downlink_bound_port"),
                "stealth_score": (raw.get("stealth_audit") or {}).get("stealth_score"),
                "active_probe_decoy_ok": raw.get("active_probe_decoy_ok"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "anytls_anti_fingerprint":
            from ..carriers.anytls import run_live_anytls_test

            raw = await run_live_anytls_test(
                padding_preset="aggressive-iran-dpi",
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            metrics = {
                "padding_preset": raw.get("padding_preset"),
                "stealth_score": (raw.get("tls_in_tls_audit") or {}).get("stealth_score"),
                "waste_padding_bytes": raw.get("waste_padding_bytes_sent"),
                "active_probe_decoy_ok": raw.get("active_probe_decoy_ok"),
            }
            return raw, metrics, bool((raw.get("policy_handoff") or {}).get("changed", False))

        if stage_id == "xhttp_3tier_failover":
            from ..router.live_runtime import run_live_xhttp_dual_failover_test

            raw = await run_live_xhttp_dual_failover_test(
                payload_bytes=1024,
                preset="cdn-asymmetric-iran",
            )
            metrics = {
                "tier1_carrier": raw.get("tier1_carrier"),
                "tier2_carrier": raw.get("tier2_carrier"),
                "tier3_carrier": raw.get("tier3_carrier"),
                "switch_count": raw.get("switch_count"),
            }
            return raw, metrics, bool(raw.get("switch_count", 0) >= 2)

        if stage_id == "bandit_asymmetric_drift":
            from ..router.bandit_selector import run_live_bandit_simulation

            raw = await run_live_bandit_simulation(
                scenario="asymmetric-upload-throttle-drift",
                algorithm="discounted_thompson",
                rounds_per_phase=36,
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            metrics = {
                "final_winning_arm": raw.get("final_winning_arm"),
                "final_carrier": raw.get("final_carrier"),
                "drift_detected": raw.get("drift_detected"),
            }
            return raw, metrics, bool(raw.get("drift_detected", False))

        if stage_id == "shadowtls_v3_active_probe_defense":
            from ..carriers.shadowtls_v3 import run_live_shadowtls_v3_test

            plat = "android" if self.target_os in ("android", "android-root") else self.target_os
            raw = await run_live_shadowtls_v3_test(
                preset="strict-icloud-tls13",
                platform=plat,
            )
            raw["passed"] = bool(raw.get("ok", False))
            metrics = {
                "active_probe_immune": raw.get("active_probe_immune"),
                "bad_record_mac_enforced": raw.get("bad_record_mac_enforced"),
                "stealth_score": (raw.get("stealth_audit") or {}).get("stealth_score"),
            }
            return raw, metrics, bool(raw.get("ok", False))

        if stage_id == "shadowtls_v3_autonomous_failover":
            from ..router.shadowtls_failover import run_live_shadowtls_v3_failover_test

            plat = "android" if self.target_os in ("android", "android-root") else self.target_os
            raw = await run_live_shadowtls_v3_failover_test(
                primary_carrier="fakehttp",
                platform=plat,
                preset="strict-icloud-tls13",
                event_bus=self.event_bus,
            )
            raw["passed"] = bool(raw.get("ok", False))
            metrics = {
                "active_carrier": raw.get("active_carrier"),
                "switch_count": raw.get("switch_count"),
                "downgrade_rejected": (raw.get("stage2_downgrade_trap") or {}).get("downgrade_rejected"),
            }
            return raw, metrics, bool(raw.get("switch_count", 0) >= 1)

        if stage_id == "bandit_shadowtls_active_probe_drift":
            from ..router.bandit_selector import run_live_bandit_simulation

            raw = await run_live_bandit_simulation(
                scenario="active-probe-tls-downgrade-drift",
                algorithm="discounted_thompson",
                rounds_per_phase=36,
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            metrics = {
                "final_winning_arm": raw.get("final_winning_arm"),
                "final_carrier": raw.get("final_carrier"),
                "drift_detected": raw.get("drift_detected"),
            }
            return raw, metrics, bool(raw.get("drift_detected", False))

        if stage_id == "vaydns_noiz_9rr_and_tcp53":
            from ..carriers.vaydns_noiz import run_live_vaydns_noiz_self_test

            plat = "android" if self.target_os in ("android", "android-root") else self.target_os
            raw = await run_live_vaydns_noiz_self_test(
                preset="iran-nin-survival",
                platform=plat,
            )
            raw["passed"] = bool(raw.get("ok", False))
            metrics = {
                "all_9_rr_types_verified": raw.get("all_9_rr_types_verified"),
                "final_active_rr": raw.get("final_active_rr"),
                "final_transport": raw.get("final_transport"),
                "tcp_fallbacks": raw.get("tcp_fallbacks"),
            }
            return raw, metrics, bool(raw.get("stage3_tcp53_fallback_ok", False))

        if stage_id == "vaydns_autonomous_blackout_failover":
            from ..router.vaydns_failover import run_live_vaydns_noiz_failover_test

            raw = await run_live_vaydns_noiz_failover_test(
                primary_carrier="fakehttp",
                platform=self.target_os,
                preset="iran-nin-survival",
                inject_udp53_blackout=True,
                event_bus=self.event_bus,
            )
            raw["passed"] = bool(raw.get("ok", False))
            metrics = {
                "active_carrier": raw.get("active_carrier"),
                "switch_count": raw.get("switch_count"),
                "final_transport": (raw.get("stage3_vaydns_noiz") or {}).get("final_transport"),
                "active_rr_after_rotation": (raw.get("stage3_vaydns_noiz") or {}).get("active_rr_after_rotation"),
            }
            return raw, metrics, bool(raw.get("switch_count", 0) >= 1)

        if stage_id == "bandit_dns_only_rr_udp53_drift":
            from ..router.bandit_selector import run_live_bandit_simulation

            raw = await run_live_bandit_simulation(
                scenario="dns-only-rr-block-udp53-drift",
                algorithm="discounted_thompson",
                rounds_per_phase=36,
                target_os=self.target_os,
                feed_policy_controller=self.feed_policy_controller,
            )
            metrics = {
                "final_winning_arm": raw.get("final_winning_arm"),
                "final_carrier": raw.get("final_carrier"),
                "drift_detected": raw.get("drift_detected"),
            }
            return raw, metrics, bool(raw.get("drift_detected", False))

        raise ValueError(f"Unknown chaos stage_id: {stage_id}")

    async def run_suite(
        self,
        *,
        suite: str = "iran-2026-stealth-blackout",
        sla_min_score: Optional[float] = None,
        inject_failure_stage: Optional[str] = None,
    ) -> ChaosResilienceScorecard:
        if suite not in CHAOS_SUITE_SPECS:
            raise ValueError(f"Unknown chaos suite '{suite}'. Valid: {CHAOS_SUITES}")

        spec_meta = CHAOS_SUITE_SPECS[suite]
        stage_specs: List[ChaosFaultSpec] = spec_meta["stages"]
        min_score = float(
            sla_min_score if sla_min_score is not None else spec_meta["default_sla_min_score"]
        )
        run_id = f"chaos-{uuid.uuid4().hex[:10]}"
        t_start = time.perf_counter()

        self._emit_event(
            "CHAOS_SUITE_STARTED",
            {
                "run_id": run_id,
                "suite": suite,
                "target_os": self.target_os,
                "stage_count": len(stage_specs),
                "reason": f"Starting chaos suite '{suite}' ({len(stage_specs)} stages)",
            },
        )

        results: List[ChaosStageResult] = []
        for st_spec in stage_specs:
            st_res = await self._exec_stage(st_spec, inject_failure_stage=inject_failure_stage)
            results.append(st_res)
            self._emit_event(
                "CHAOS_STAGE_RESULT",
                {
                    "run_id": run_id,
                    "suite": suite,
                    "stage_id": st_res.stage_id,
                    "category": st_res.category,
                    "passed": st_res.passed,
                    "score": st_res.score,
                    "latency_ms": round(st_res.latency_ms, 2),
                    "reason": f"Stage '{st_res.stage_id}' {'PASSED' if st_res.passed else 'FAILED'} ({st_res.score:.1f})",
                },
            )

        total_weight = sum(s.weight for s in stage_specs) or 1.0
        weighted_sum = sum(
            res.score * spec.weight for res, spec in zip(results, stage_specs)
        )
        overall_score = weighted_sum / total_weight
        grade = compute_resilience_grade(overall_score)
        stages_passed = sum(1 for r in results if r.passed)
        critical_failures = sum(1 for r in results if (not r.passed and r.critical))
        sla_passed = (overall_score >= min_score) and (critical_failures == 0)

        recovered_latencies = [r.latency_ms for r in results if r.recovery_verified]
        mttr_ms = (
            sum(recovered_latencies) / len(recovered_latencies)
            if recovered_latencies
            else 0.0
        )

        cat_buckets: Dict[str, List[float]] = {}
        for r in results:
            cat_buckets.setdefault(r.category, []).append(r.score)
        category_scores = {
            cat: sum(vals) / len(vals) for cat, vals in cat_buckets.items()
        }

        failed_cats = [r.category for r in results if not r.passed]
        remediation = build_chaos_platform_remediation(
            target_os=self.target_os,
            failed_categories=failed_cats,
        )

        policy_handoff: Optional[Dict[str, Any]] = None
        if self.feed_policy_controller:
            from ..router.policy_controller import (
                AutonomousPolicyController,
                CensorshipSignal,
                PolicyControllerConfig,
            )

            ctrl = AutonomousPolicyController(
                config=PolicyControllerConfig(target_os=self.target_os)
            )
            policy_handoff = ctrl.evaluate_signal(
                CensorshipSignal(
                    "chaos_suite_evaluated",
                    source="chaos_harness",
                    details={
                        "suite": suite,
                        "resilience_score": round(overall_score, 2),
                        "grade": grade,
                        "sla_passed": sla_passed,
                        "stages_passed": stages_passed,
                        "stages_total": len(results),
                        "critical_failures": critical_failures,
                        "mttr_ms": round(mttr_ms, 2),
                    },
                )
            )

        total_elapsed_ms = (time.perf_counter() - t_start) * 1000.0
        self._emit_event(
            "CHAOS_SUITE_COMPLETED",
            {
                "run_id": run_id,
                "suite": suite,
                "resilience_score": round(overall_score, 2),
                "grade": grade,
                "sla_passed": sla_passed,
                "stages_passed": stages_passed,
                "stages_total": len(results),
                "reason": (
                    f"Chaos suite '{suite}' completed: {overall_score:.1f}/100 ({grade}), "
                    f"SLA={'PASS' if sla_passed else 'FAIL'}"
                ),
            },
        )

        return ChaosResilienceScorecard(
            run_id=run_id,
            suite=suite,
            target_os=self.target_os,
            resilience_score=overall_score,
            grade=grade,
            sla_min_score=min_score,
            sla_passed=sla_passed,
            stages_passed=stages_passed,
            stages_total=len(results),
            critical_failures=critical_failures,
            mttr_ms=mttr_ms,
            total_elapsed_ms=total_elapsed_ms,
            category_scores=category_scores,
            stages=results,
            platform_remediation=remediation,
            policy_handoff=policy_handoff,
            events_published=self._events_published,
        )


def run_chaos_plan_only(
    *,
    suite: str = "iran-2026-stealth-blackout",
    target_os: str = "linux",
    sla_min_score: Optional[float] = None,
    min_score: Optional[float] = None,
) -> Dict[str, Any]:
    """Return a deterministic dry-run plan for a chaos suite without launching loopback sockets."""
    if suite not in CHAOS_SUITE_SPECS:
        raise ValueError(f"Unknown chaos suite '{suite}'. Valid: {CHAOS_SUITES}")
    meta = CHAOS_SUITE_SPECS[suite]
    effective_min = sla_min_score if sla_min_score is not None else min_score
    min_score_val = float(
        effective_min if effective_min is not None else meta["default_sla_min_score"]
    )
    stages = [s.to_dict() for s in meta["stages"]]
    return {
        "schema_version": CHAOS_HARNESS_SCHEMA_VERSION,
        "mode": "plan",
        "passed": True,
        "suite": suite,
        "description": meta["description"],
        "target_os": target_os,
        "sla_min_score": min_score_val,
        "stage_count": len(stages),
        "stages": stages,
        "available_suites": list(CHAOS_SUITES),
        "platform_remediation": build_chaos_platform_remediation(target_os=target_os),
    }


async def run_live_chaos_suite(
    *,
    suite: str = "iran-2026-stealth-blackout",
    target_os: str = "linux",
    sla_min_score: Optional[float] = None,
    min_score: Optional[float] = None,
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
    inject_failure_stage: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute a live multi-fault censorship chaos suite and return the full scorecard + Markdown summary."""
    harness = CensorshipChaosHarness(
        target_os=target_os,
        feed_policy_controller=feed_policy_controller,
        event_bus=event_bus,
    )
    scorecard = await harness.run_suite(
        suite=suite,
        sla_min_score=(sla_min_score if sla_min_score is not None else min_score),
        inject_failure_stage=inject_failure_stage,
    )
    out = scorecard.to_dict()
    out["mode"] = "live_test"
    out["markdown_summary"] = render_chaos_scorecard_markdown(out)
    return out
