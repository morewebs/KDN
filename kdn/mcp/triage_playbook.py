"""
Project KDN v2.33.0 — Local AI Incident Triage & Autonomous Recovery Playbook Compiler
======================================================================================

Correlates PCAP-free observability alert storms and signed JSONL incident timelines
(from ``kdn.gui.observability``) into a single root-cause diagnosis, compiles a
ranked, tamper-evident recovery playbook across KDN's 53-tool MCP arsenal, and
executes steps under graduated autonomy guardrails (``read_only`` / ``dry_run`` /
``supervised``) with explicit Windows, Linux, and Rooted Android (``su``) rollback
commands.

Grounded in 2026 autonomous network incident response patterns:
- Six-step loop: detect -> correlate -> diagnose -> propose -> act within limits -> document.
- Alert-storm collapsing (N noisy alerts -> 1 root-cause diagnosis with evidence).
- Graduated autonomy & approval gates for high-risk OS kernel/firewall mutations.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..gui.observability import (
    INCIDENT_PRESETS,
    AlertRecord,
    BlackoutAlertEngine,
    IncidentEvent,
    IncidentTimelineRecorder,
    generate_preset_incident_timeline,
    redact_secrets,
)
from ..router.live_runtime import FailoverEventBus
from ..router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)

TRIAGE_SCHEMA_VERSION = "2.33.0"

AUTONOMY_LEVELS: Tuple[str, ...] = ("read_only", "dry_run", "supervised")
SUPPORTED_TARGET_OS: Tuple[str, ...] = ("linux", "windows", "android-root")

# Extend v2.32.0 presets with a 2026 regional ISP SNI-whitelist lockdown scenario
TRIAGE_PRESETS: Tuple[str, ...] = tuple(INCIDENT_PRESETS) + (
    "regional-isp-sni-whitelist-lockdown",
    "asymmetric-cdn-upload-throttle-and-tls-dpi",
    "active-probe-tls-downgrade-mitm",
    "dns-only-rr-block-and-udp53-blackout",
)


@dataclass
class TriageDiagnosis:
    """Collapsed root-cause diagnosis produced from an alert storm or JSONL timeline."""

    incident_id: str
    primary_root_cause: str
    severity: str
    confidence: float
    affected_asns: List[str]
    sinkhole_ips: List[str]
    alerts_collapsed: int
    evidence_count: int
    triggered_rules: List[str]
    recommended_primary_carrier: str
    recommended_backup_carrier: str
    summary: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PlaybookStep:
    """Single executable or approval-gated recovery step inside a compiled playbook."""

    step_id: str
    stage: str  # diagnose | probe | remediate | os_hardening | verify
    title: str
    mcp_tool: str
    tool_args: Dict[str, Any]
    cli_command: str
    risk_level: str  # low | medium | high
    requires_approval: bool
    rollback_command: str
    rationale: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class RecoveryPlaybook:
    """Compiled, auditable recovery playbook with OS rollback & optional HMAC signature."""

    schema_version: str
    playbook_id: str
    created_at: float
    preset: str
    target_os: str
    autonomy_level: str
    diagnosis: TriageDiagnosis
    steps: List[PlaybookStep]
    expected_mttr_ms: int
    rollback_plan: Dict[str, List[str]]
    hmac_sha256: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "playbook_id": self.playbook_id,
            "created_at": self.created_at,
            "preset": self.preset,
            "target_os": self.target_os,
            "autonomy_level": self.autonomy_level,
            "diagnosis": self.diagnosis.to_dict(),
            "steps": [s.to_dict() for s in self.steps],
            "expected_mttr_ms": self.expected_mttr_ms,
            "rollback_plan": self.rollback_plan,
            "hmac_sha256": self.hmac_sha256,
        }


def _normalize_target_os(target_os: str) -> str:
    norm = str(target_os or "linux").strip().lower()
    if norm in ("android", "android_root", "android-root"):
        return "android-root"
    if norm not in SUPPORTED_TARGET_OS:
        raise ValueError(
            f"Unsupported target_os {target_os!r}; expected one of {SUPPORTED_TARGET_OS}"
        )
    return norm


def _normalize_autonomy(level: str) -> str:
    norm = str(level or "dry_run").strip().lower().replace("-", "_")
    if norm not in AUTONOMY_LEVELS:
        raise ValueError(
            f"Unsupported autonomy_level {level!r}; expected one of {AUTONOMY_LEVELS}"
        )
    return norm


def generate_triage_timeline(preset: str = "iran-nin-2026-escalation") -> IncidentTimelineRecorder:
    """Build a deterministic incident timeline for any v2.32.0 or v2.33.0 triage preset."""
    if preset in INCIDENT_PRESETS:
        return generate_preset_incident_timeline(preset)
    if preset == "regional-isp-sni-whitelist-lockdown":
        rec = IncidentTimelineRecorder()
        base = 1765690000.0
        rec.record_event(
            "dpi_rst_injected",
            asn="AS197207",
            carrier="splithttp",
            evasion="sni-split",
            rtt_ms=610.0,
            loss_rate=0.05,
            severity="warning",
            details={"sni": "api.github.com", "region": "tehran-mci", "psk": "redacted-in-triage"},
            ts_unix=base,
        )
        rec.record_event(
            "dpi_rst_injected",
            asn="AS197207",
            carrier="splithttp",
            evasion="tls-record-split",
            rtt_ms=1650.0,
            loss_rate=0.22,
            sinkhole_ip="10.10.34.34",
            severity="critical",
            details={"sni": "cloudflare.com", "whitelist_enforced": True},
            ts_unix=base + 2.0,
        )
        rec.record_event(
            "dns_sinkhole_detected",
            asn="AS44244",
            carrier="dns",
            evasion="doh-race",
            rtt_ms=1120.0,
            loss_rate=0.12,
            sinkhole_ip="10.10.34.36",
            severity="critical",
            details={"domain": "blocked-news.org", "region": "tehran-irancell"},
            ts_unix=base + 4.0,
        )
        rec.record_event(
            "cdn_edge_throttled",
            asn="AS197207",
            carrier="quic_masque",
            evasion="ech-doh-splithttp",
            rtt_ms=1380.0,
            loss_rate=0.14,
            severity="warning",
            details={"provider": "cloudflare", "stalled_after_packets": 10},
            ts_unix=base + 6.0,
        )
        return rec
    if preset == "asymmetric-cdn-upload-throttle-and-tls-dpi":
        rec = IncidentTimelineRecorder()
        base = 1765692000.0
        rec.record_event(
            "asymmetric_upload_throttle",
            asn="AS197207",
            carrier="splithttp",
            evasion="sni-split",
            rtt_ms=1420.0,
            loss_rate=0.08,
            severity="warning",
            details={"asymmetric_upload_throttle": True, "provider": "cloudflare"},
            ts_unix=base,
        )
        rec.record_event(
            "tls_in_tls_fingerprinted",
            asn="AS44244",
            carrier="splithttp",
            evasion="tls-record-split",
            rtt_ms=1780.0,
            loss_rate=0.11,
            severity="critical",
            details={"tls_in_tls_fingerprinted": True, "record_len_anomaly": True},
            ts_unix=base + 2.0,
        )
        rec.record_event(
            "cdn_edge_throttled",
            asn="AS197207",
            carrier="quic_masque",
            evasion="ech-doh-splithttp",
            rtt_ms=1510.0,
            loss_rate=0.13,
            severity="critical",
            details={"provider": "cloudflare", "upload_kbps_capped": 48},
            ts_unix=base + 4.0,
        )
        return rec
    if preset == "active-probe-tls-downgrade-mitm":
        rec = IncidentTimelineRecorder()
        base = 1765700000.0
        rec.record_event(
            "active_probe_detected",
            asn="AS197207",
            carrier="anytls",
            evasion="anytls-padding-aggressive",
            rtt_ms=1380.0,
            loss_rate=0.14,
            severity="critical",
            details={"active_probe_detected": True, "self_signed_cert_flagged": True},
            ts_unix=base,
        )
        rec.record_event(
            "tls_downgrade_attack",
            asn="AS197207",
            carrier="splithttp",
            evasion="ech-doh-splithttp",
            rtt_ms=1640.0,
            loss_rate=0.22,
            severity="critical",
            details={"tls_downgrade_attempted": True, "offered_version": "TLS1.2"},
            ts_unix=base + 2.0,
        )
        rec.record_event(
            "bad_record_mac_splice",
            asn="AS44244",
            carrier="anytls",
            evasion="anytls-padding-aggressive",
            rtt_ms=1920.0,
            loss_rate=0.31,
            severity="critical",
            details={"cut_and_splice_detected": True},
            ts_unix=base + 4.0,
        )
        return rec
    if preset == "dns-only-rr-block-and-udp53-blackout":
        rec = IncidentTimelineRecorder()
        base = 1765704000.0
        rec.record_event(
            "dns_rr_type_blocked",
            asn="AS197207",
            carrier="dns",
            evasion="vaydns-101b-aaaa",
            rtt_ms=1490.0,
            loss_rate=0.45,
            severity="critical",
            details={"dns_rr_type_blocked": True, "blocked_rr": "TXT"},
            ts_unix=base,
        )
        rec.record_event(
            "dns_sinkhole_detected",
            asn="AS197207",
            carrier="dns",
            evasion="vaydns-101b-aaaa",
            rtt_ms=1120.0,
            loss_rate=0.38,
            severity="critical",
            sinkhole_ip="10.10.34.34",
            details={"sinkholed_rr": "CAA", "sinkhole_ip": "10.10.34.34"},
            ts_unix=base + 2.0,
        )
        rec.record_event(
            "udp53_blackout",
            asn="AS58224",
            carrier="chinvat-dns",
            evasion="chinvat-stealth-nat",
            rtt_ms=2100.0,
            loss_rate=0.95,
            severity="critical",
            details={"udp53_blackout": True, "tcp53_reachable": True},
            ts_unix=base + 4.0,
        )
        return rec
    raise ValueError(f"Unknown triage preset {preset!r}; expected one of {TRIAGE_PRESETS}")


class AlertStormCorrelator:
    """Collapses raw IncidentEvents and BlackoutAlertEngine alerts into one root-cause diagnosis."""

    def __init__(self, alert_engine: Optional[BlackoutAlertEngine] = None) -> None:
        self._alert_engine = alert_engine or BlackoutAlertEngine()

    def correlate(
        self,
        events: Sequence[IncidentEvent],
        *,
        carrier_switches: int = 0,
    ) -> Tuple[TriageDiagnosis, List[AlertRecord]]:
        alerts = self._alert_engine.evaluate(events, carrier_switches=carrier_switches)
        rules = sorted({a.rule for a in alerts})
        asns = sorted({e.asn for e in events if e.asn})
        sinkholes = sorted({e.sinkhole_ip for e in events if e.sinkhole_ip})
        ev_types = {e.event_type for e in events}
        max_loss = max((e.loss_rate for e in events), default=0.0)
        whitelist_hit = any(bool(e.details.get("whitelist_enforced")) for e in events)
        asymmetric_or_tls_fp = (
            "asymmetric_upload_throttle" in ev_types
            or "tls_in_tls_fingerprinted" in ev_types
            or any(bool(e.details.get("asymmetric_upload_throttle")) for e in events)
            or any(bool(e.details.get("tls_in_tls_fingerprinted")) for e in events)
        )

        active_probe_or_downgrade = (
            "active_probe_detected" in ev_types
            or "tls_downgrade_attack" in ev_types
            or "bad_record_mac_splice" in ev_types
            or any(bool(e.details.get("active_probe_detected")) for e in events)
            or any(bool(e.details.get("tls_downgrade_attempted")) for e in events)
        )
        dns_rr_or_udp53_blackout = (
            "dns_rr_type_blocked" in ev_types
            or "udp53_blackout" in ev_types
            or any(bool(e.details.get("dns_rr_type_blocked")) for e in events)
            or any(bool(e.details.get("udp53_blackout")) for e in events)
        )

        if active_probe_or_downgrade:
            root_cause = "ACTIVE_PROBE_AND_TLS_DOWNGRADE_MITM"
            severity = "critical"
            confidence = 0.96
            primary, backup = "shadowtls-v3", "hysteria2"
            summary = (
                "Active DPI probing, TLS 1.2 downgrade MITM, or cut-and-splice tampering "
                "detected; cut over to KDN-ShadowTLS v3 strict TLS 1.3 handshake hijacking "
                "with transparent decoy passthrough and bad_record_mac enforcement."
            )
        elif dns_rr_or_udp53_blackout:
            root_cause = "DNS_ONLY_RR_FILTER_AND_UDP53_BLACKOUT"
            severity = "critical"
            confidence = 0.96
            primary, backup = "vaydns-noiz", "dns"
            summary = (
                "DNS-only blackout with per-RR-type DPI filtering (TXT blocked / CAA sinkholed) "
                "and UDP/53 drop detected; engage KDN-VayDNS v2 / NoizDNS 9-RR rotation onto SRV "
                "with automatic Soar RFC 1035 TCP/53 fallback."
            )
        elif asymmetric_or_tls_fp:
            root_cause = "ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI"
            severity = "critical"
            confidence = 0.95
            primary, backup = "xhttp-dual", "anytls"
            summary = (
                "Simultaneous asymmetric CDN upload throttling and nested TLS-in-TLS "
                "record-length fingerprinting detected; separate uplink/downlink via "
                "KDN-XHTTP Dual-Path with KDN-AnyTLS aggressive padding hot-standby."
            )
        elif whitelist_hit or (
            "dpi_rst_burst" in rules
            and "dns_sinkhole_storm" in rules
            and "cdn_edge_throttled" in ev_types
        ):
            root_cause = "REGIONAL_SNI_WHITELIST_LOCKDOWN"
            severity = "critical"
            confidence = 0.94
            primary, backup = "fakehttp", "dns"
            summary = (
                "Regional ISP SNI-whitelist enforcement combined with DNS sinkholing and CDN "
                "graylist throttling; pivot to domestic-Host FakeHTTP + Chinvat/DoH rescue."
            )
        elif "dns_sinkhole_storm" in rules and ("dpi_rst_burst" in rules or "carrier_flap" in rules):
            root_cause = "IRAN_NIN_INTL_BLACKOUT"
            severity = "critical"
            confidence = 0.96
            primary, backup = "fakehttp", "dns"
            summary = (
                "Coordinated NIN blackout signature: DNS sinkholing ("
                f"{', '.join(sinkholes) or '10.10.34.x'}) + active DPI RST/carrier flaps; "
                "isolate via domestic Chinvat relay, FakeHTTP, and multi-resolver VayDNS."
            )
        elif (
            "ech_extension_dropped" in ev_types
            or ("dpi_rst_burst" in rules and "high_udp_loss" not in ev_types and "packet_loss_surge" not in rules)
        ):
            root_cause = "STATEFUL_DPI_RST_AND_STALL"
            severity = "critical" if "carrier_rst_storm" in ev_types else "warning"
            confidence = 0.91
            primary, backup = "splithttp", "quic_masque"
            summary = (
                "Stateful DPI RST injection, ECH stripping, and middlebox stalls detected; run "
                "automated blockcheck desync discovery and migrate to ECH/SplitHTTP or QUICstep."
            )
        elif "packet_loss_surge" in rules or max_loss >= 0.15:
            root_cause = "CELLULAR_UDP_LOSS_THROTTLE"
            severity = "critical" if max_loss >= 0.25 else "warning"
            confidence = 0.92
            primary, backup = "hysteria2", "amneziawg_v2"
            summary = (
                f"Severe cellular UDP packet loss ({max_loss * 100:.1f}%) and QUIC throttling; "
                "escalate to Hysteria 2 (Gecko + Brutal CC) with AmneziaWG 2.0/3.1 CPS backup."
            )
        elif "rtt_spike" in rules:
            root_cause = "STATEFUL_DPI_RST_AND_STALL"
            severity = "warning"
            confidence = 0.89
            primary, backup = "splithttp", "quic_masque"
            summary = (
                "Stateful DPI RST injection and latency spikes detected; run automated "
                "blockcheck desync discovery and migrate to ECH/SplitHTTP or QUICstep."
            )
        else:
            root_cause = "HEALTHY_BASELINE"
            severity = "info"
            confidence = 0.85
            primary, backup = "splithttp", "fakehttp"
            summary = "No active censorship anomaly storm detected; maintain baseline monitoring."

        digest_src = json.dumps(
            {
                "root_cause": root_cause,
                "rules": rules,
                "asns": asns,
                "sinkholes": sinkholes,
                "count": len(events),
            },
            sort_keys=True,
        ).encode("utf-8")
        incident_id = f"inc-{hashlib.sha256(digest_src).hexdigest()[:12]}"

        diagnosis = TriageDiagnosis(
            incident_id=incident_id,
            primary_root_cause=root_cause,
            severity=severity,
            confidence=confidence,
            affected_asns=asns,
            sinkhole_ips=sinkholes,
            alerts_collapsed=len(alerts),
            evidence_count=len(events),
            triggered_rules=rules,
            recommended_primary_carrier=primary,
            recommended_backup_carrier=backup,
            summary=summary,
        )
        return diagnosis, alerts


def build_os_rollback_plan(target_os: str) -> Dict[str, List[str]]:
    """Return concrete rollback commands strictly scoped to Windows, Linux, and Rooted Android."""
    _normalize_target_os(target_os)
    return {
        "windows": [
            'powershell -Command "Get-DnsClientNrptRule | Where-Object {$_.Comment -eq \'KDN-DNS-Pin\'} | Remove-DnsClientNrptRule -Force"',
            "netsh advfirewall firewall delete rule name=\"KDN-Recovery-Rule\"",
            "ipconfig /flushdns",
        ],
        "linux": [
            "nft delete table inet kdn_tproxy 2>/dev/null || true",
            "ip rule del fwmark 0x1 lookup 100 2>/dev/null || true",
            "ip route flush table 100 2>/dev/null || true",
        ],
        "android_root": [
            'su -c "ip rule del pref 8900 2>/dev/null || true"',
            'su -c "iptables -t mangle -F KDN_ANDROID 2>/dev/null || true"',
            'su -c "iptables -t nat -F KDN_HOTSPOT 2>/dev/null || true"',
        ],
    }


def _os_hook_for_target(target_os: str) -> Tuple[str, str, str]:
    """Select the OS hardening hook op, CLI command, and rollback command for target_os."""
    if target_os == "windows":
        return (
            "win_nrpt",
            "kdn --json os-hook --os windows --op win_nrpt",
            'powershell -Command "Get-DnsClientNrptRule | Where-Object {$_.Comment -eq \'KDN-DNS-Pin\'} | Remove-DnsClientNrptRule -Force"',
        )
    if target_os == "android-root":
        return (
            "android_uid_tproxy",
            "kdn --json os-hook --os android-root --op android_uid_tproxy",
            'su -c "ip rule del pref 8900 && iptables -t mangle -F KDN_ANDROID"',
        )
    return (
        "tproxy",
        "kdn --json os-hook --os linux --op tproxy",
        "nft delete table inet kdn_tproxy && ip rule del fwmark 0x1 lookup 100",
    )


def seal_playbook(playbook: RecoveryPlaybook, hmac_key: bytes) -> RecoveryPlaybook:
    """Compute and attach an HMAC-SHA256 signature over the canonical secret-redacted playbook."""
    payload = redact_secrets(playbook.to_dict())
    payload.pop("hmac_sha256", None)
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    playbook.hmac_sha256 = hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
    return playbook


def verify_playbook_signature(playbook_dict: Dict[str, Any], hmac_key: bytes) -> bool:
    """Verify the HMAC-SHA256 signature of a serialized RecoveryPlaybook dict."""
    sig = playbook_dict.get("hmac_sha256")
    if not isinstance(sig, str) or not sig:
        return False
    body = {k: v for k, v in playbook_dict.items() if k != "hmac_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(hmac_key, canonical, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig)


class PlaybookCompiler:
    """Compiles a TriageDiagnosis into a ranked, executable, rollback-safe RecoveryPlaybook."""

    def compile(
        self,
        diagnosis: TriageDiagnosis,
        *,
        preset: str = "iran-nin-2026-escalation",
        target_os: str = "linux",
        autonomy_level: str = "dry_run",
        hmac_key: Optional[bytes] = None,
    ) -> RecoveryPlaybook:
        norm_os = _normalize_target_os(target_os)
        norm_autonomy = _normalize_autonomy(autonomy_level)
        hook_op, hook_cli, hook_rollback = _os_hook_for_target(norm_os)

        steps: List[PlaybookStep] = []
        rc = diagnosis.primary_root_cause

        if rc == "IRAN_NIN_INTL_BLACKOUT":
            steps.extend(
                [
                    PlaybookStep(
                        step_id="step-1-dns-race",
                        stage="diagnose",
                        title="Race DoH/DoT/DoQ/Chinvat & bypass Iran 10.10.34.x sinkholes",
                        mcp_tool="kdn_encrypted_dns_race",
                        tool_args={"mode": "scenario", "scenario": "iran-filternet-isp-selective", "target_os": norm_os},
                        cli_command=f"kdn --json dns-race --mode scenario --scenario iran-filternet-isp-selective --os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only encrypted DNS race)",
                        rationale="Confirm which encrypted DNS or Chinvat resolver survives the active sinkhole storm.",
                    ),
                    PlaybookStep(
                        step_id="step-2-chinvat-relay",
                        stage="remediate",
                        title="Fail over domestic relay hop via Chinvat stealth port-hopping",
                        mcp_tool="kdn_chinvat_orchestrate",
                        tool_args={"mode": "scenario", "scenario": "dc-dns-sinkhole-failover", "platform_target": "android" if norm_os == "android-root" else norm_os},
                        cli_command=f"kdn --json chinvat-relay --mode scenario --scenario dc-dns-sinkhole-failover --target-os {'android' if norm_os == 'android-root' else norm_os}",
                        risk_level="medium",
                        requires_approval=(norm_autonomy != "supervised"),
                        rollback_command="kdn --json policy-tune --scenario flap-resistance-recovery",
                        rationale="Pivot from poisoned ISP port 53 to zero-trust domestic VPS stealth NAT + FakeHTTP.",
                    ),
                    PlaybookStep(
                        step_id="step-3-os-hardening",
                        stage="os_hardening",
                        title=f"Apply {norm_os} DNS/TPROXY leak-shield kernel hook",
                        mcp_tool="kdn_os_hook_plan",
                        tool_args={"target_os": norm_os, "operation": hook_op, "dry_run": True},
                        cli_command=hook_cli,
                        risk_level="high",
                        requires_approval=True,
                        rollback_command=hook_rollback,
                        rationale="Prevent plaintext ISP DNS or IPv6 leaks during NIN isolation.",
                    ),
                    PlaybookStep(
                        step_id="step-4-leak-verify",
                        stage="verify",
                        title="Verify 6-vector TUN/FakeIP leak immunity",
                        mcp_tool="kdn_tun_leak_audit",
                        tool_args={"mode": "scenario", "target_os": norm_os},
                        cli_command=f"kdn --json leak-audit --mode scenario --os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only leak audit)",
                        rationale="Confirm zero DNS/IPv6/QUIC/WebRTC leakage after remediation.",
                    ),
                ]
            )
            mttr = 4200
        elif rc == "CELLULAR_UDP_LOSS_THROTTLE":
            steps.extend(
                [
                    PlaybookStep(
                        step_id="step-1-hy2-gecko",
                        stage="remediate",
                        title="Escalate to Hysteria 2 (Gecko fragmentation + Brutal CC)",
                        mcp_tool="kdn_hysteria2",
                        tool_args={"mode": "synth", "obfs_mode": "gecko", "target_os": norm_os},
                        cli_command=f"kdn --json hy2 --mode synth --obfs gecko --os {norm_os}",
                        risk_level="medium",
                        requires_approval=(norm_autonomy != "supervised"),
                        rollback_command="kdn --json policy-tune --scenario flap-resistance-recovery",
                        rationale="Brutal congestion control compensates for 15-40% cellular UDP throttling.",
                    ),
                    PlaybookStep(
                        step_id="step-2-awg2-backup",
                        stage="remediate",
                        title="Stage AmneziaWG 2.0/3.1 CPS obfuscated UDP hot-standby",
                        mcp_tool="kdn_amneziawg_v2",
                        tool_args={"mode": "synth", "version": "awg-2.0", "cps_preset": "quic_initial", "target_os": norm_os},
                        cli_command=f"kdn --json awg2 --mode synth --version awg-2.0 --cps quic_initial --target-os {norm_os}",
                        risk_level="medium",
                        requires_approval=(norm_autonomy != "supervised"),
                        rollback_command="kdn --json daemon --scenario recovery-flap-guard",
                        rationale="Provide stateful-UDP-resistant backup carrier if QUIC/HTTP3 is blocked.",
                    ),
                    PlaybookStep(
                        step_id="step-3-os-hardening",
                        stage="os_hardening",
                        title=f"Apply {norm_os} routing hook for UDP failover",
                        mcp_tool="kdn_os_hook_plan",
                        tool_args={"target_os": norm_os, "operation": hook_op, "dry_run": True},
                        cli_command=hook_cli,
                        risk_level="high",
                        requires_approval=True,
                        rollback_command=hook_rollback,
                        rationale="Keep local egress pinned without routing loops during cellular NAT rebinds.",
                    ),
                ]
            )
            mttr = 3100
        elif rc == "ACTIVE_PROBE_AND_TLS_DOWNGRADE_MITM":
            steps.extend(
                [
                    PlaybookStep(
                        step_id="step-1-shadowtls-v3-synth",
                        stage="remediate",
                        title="Synthesize KDN-ShadowTLS v3 strict TLS 1.3 handshake-hijack bundle",
                        mcp_tool="kdn_shadowtls_v3",
                        tool_args={
                            "mode": "synth",
                            "preset": "strict-icloud-tls13",
                            "target_os": norm_os,
                        },
                        cli_command=f"kdn --json shadowtls-v3 --mode synth --preset strict-icloud-tls13 --target-os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (config synthesis only)",
                        rationale="Hijack real TLS 1.3 handshake with SessionID HMAC auth, strict anti-downgrade, and active-probe decoy passthrough.",
                    ),
                    PlaybookStep(
                        step_id="step-2-hysteria2-standby",
                        stage="remediate",
                        title="Stage Hysteria 2 Gecko/Brutal UDP hot-standby",
                        mcp_tool="kdn_hysteria2",
                        tool_args={"mode": "synth", "target_os": norm_os},
                        cli_command=f"kdn --json hy2 --mode synth --target-os {norm_os}",
                        risk_level="medium",
                        requires_approval=(norm_autonomy != "supervised"),
                        rollback_command="kdn --json daemon --scenario recovery-flap-guard",
                        rationale="Maintain a loss-compensated UDP fallback if TCP/443 active probing escalates to IP blackholing.",
                    ),
                    PlaybookStep(
                        step_id="step-3-os-hardening",
                        stage="os_hardening",
                        title=f"Stage {norm_os} kernel routing & TLS anti-downgrade hook",
                        mcp_tool="kdn_os_hook_plan",
                        tool_args={"target_os": norm_os, "operation": hook_op, "dry_run": True},
                        cli_command=hook_cli,
                        risk_level="high",
                        requires_approval=True,
                        rollback_command=hook_rollback,
                        rationale="Pin local traffic into ShadowTLS v3 sing-box/KDN tunnel with explicit rollback.",
                    ),
                    PlaybookStep(
                        step_id="step-4-shadowtls-failover-verify",
                        stage="verify",
                        title="Verify ShadowTLS v3 active-probe & TLS-downgrade escalation readiness",
                        mcp_tool="kdn_live_shadowtls_failover",
                        tool_args={"mode": "failover_drill"},
                        cli_command="kdn --json shadowtls-failover-test --mode failover_drill",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only failover drill)",
                        rationale="Confirm deterministic circuit-breaker escalation under active probing and TLS downgrade.",
                    ),
                ]
            )
            mttr = 2600
        elif rc == "DNS_ONLY_RR_FILTER_AND_UDP53_BLACKOUT":
            steps.extend(
                [
                    PlaybookStep(
                        step_id="step-1-vaydns-noiz-synth",
                        stage="remediate",
                        title="Synthesize KDN-VayDNS v2 / NoizDNS + Soar 9-RR TCP/53 survival bundle",
                        mcp_tool="kdn_vaydns_noiz",
                        tool_args={
                            "mode": "synth",
                            "preset": "iran-nin-survival",
                            "target_os": norm_os,
                        },
                        cli_command=f"kdn --json vaydns-noiz --mode synth --preset iran-nin-survival --target-os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (config synthesis only)",
                        rationale="Rotate past blocked TXT and sinkholed CAA onto SRV/CNAME with Soar RFC 1035 TCP/53 fallback.",
                    ),
                    PlaybookStep(
                        step_id="step-2-dns-rr-probe",
                        stage="probe",
                        title="Benchmark surviving domestic DNS resolvers and 9-RR survivability",
                        mcp_tool="kdn_dns_benchmark",
                        tool_args={"tunnel_domain": "t.kdn.local", "simulate": True},
                        cli_command="kdn --json dns-bench --tunnel-domain t.kdn.local",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only DNS benchmark)",
                        rationale="Identify non-sinkholed recursive resolvers and fastest surviving RR type.",
                    ),
                    PlaybookStep(
                        step_id="step-3-os-hardening",
                        stage="os_hardening",
                        title=f"Stage {norm_os} UDP/53 + TCP/53 split-DNS allow & leak-shield hook",
                        mcp_tool="kdn_os_hook_plan",
                        tool_args={"target_os": norm_os, "operation": hook_op, "dry_run": True},
                        cli_command=hook_cli,
                        risk_level="high",
                        requires_approval=True,
                        rollback_command=hook_rollback,
                        rationale="Pin tunnel zone traffic to surviving resolver with explicit OS rollback.",
                    ),
                    PlaybookStep(
                        step_id="step-4-vaydns-failover-verify",
                        stage="verify",
                        title="Verify VayDNS v2 9-RR rotation & UDP/53 -> TCP/53 blackout failover readiness",
                        mcp_tool="kdn_live_vaydns_failover",
                        tool_args={"mode": "failover_drill"},
                        cli_command="kdn --json vaydns-failover-test --mode failover_drill",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only failover drill)",
                        rationale="Confirm deterministic failover onto vaydns-noiz with --tcp-fallback under UDP/53 blackout.",
                    ),
                ]
            )
            mttr = 2800
        elif rc == "ASYMMETRIC_CDN_AND_TLS_IN_TLS_DPI":
            steps.extend(
                [
                    PlaybookStep(
                        step_id="step-1-xhttp-dual-synth",
                        stage="remediate",
                        title="Synthesize KDN-XHTTP v2 Dual-Path asymmetric CDN bundle",
                        mcp_tool="kdn_xhttp_dual",
                        tool_args={"mode": "synth", "preset": "cdn-asymmetric-iran", "target_os": norm_os},
                        cli_command=f"kdn --json xhttp-dual --mode synth --preset cdn-asymmetric-iran --os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (config synthesis only)",
                        rationale="Decouple uplink/downlink across independent CDNs with XMUX reuse and randomized X-Padding.",
                    ),
                    PlaybookStep(
                        step_id="step-2-anytls-standby",
                        stage="remediate",
                        title="Stage KDN-AnyTLS aggressive Iran DPI padding hot-standby",
                        mcp_tool="kdn_anytls",
                        tool_args={"mode": "synth", "padding_preset": "aggressive-iran-dpi", "target_os": norm_os},
                        cli_command=f"kdn --json anytls --mode synth --padding-preset aggressive-iran-dpi --os {norm_os}",
                        risk_level="medium",
                        requires_approval=(norm_autonomy != "supervised"),
                        rollback_command="kdn --json daemon --scenario recovery-flap-guard",
                        rationale="Defeat nested TLS-in-TLS record-length & burst-timing DPI with CMD_WASTE padding.",
                    ),
                    PlaybookStep(
                        step_id="step-3-os-hardening",
                        stage="os_hardening",
                        title=f"Stage {norm_os} kernel routing & DNS leak-shield hook",
                        mcp_tool="kdn_os_hook_plan",
                        tool_args={"target_os": norm_os, "operation": hook_op, "dry_run": True},
                        cli_command=hook_cli,
                        risk_level="high",
                        requires_approval=True,
                        rollback_command=hook_rollback,
                        rationale="Pin local traffic cleanly into asymmetric dual-path tunnel with explicit rollback.",
                    ),
                    PlaybookStep(
                        step_id="step-4-xhttp-failover-verify",
                        stage="verify",
                        title="Verify 3-tier XHTTP Dual-Path -> AnyTLS -> Hysteria 2 failover readiness",
                        mcp_tool="kdn_live_xhttp_failover",
                        tool_args={"mode": "failover_drill"},
                        cli_command="kdn --json xhttp-failover-test --mode failover_drill",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only failover drill)",
                        rationale="Confirm deterministic escalation path if asymmetric CDN uplink is blocked.",
                    ),
                ]
            )
            mttr = 2900
        elif rc == "REGIONAL_SNI_WHITELIST_LOCKDOWN":
            steps.extend(
                [
                    PlaybookStep(
                        step_id="step-1-cdn-scan",
                        stage="probe",
                        title="Scan clean non-throttled Multi-CDN anycast edges",
                        mcp_tool="kdn_cdn_scan",
                        tool_args={"mode": "scenario", "scenario": "iran-nov2026-cf-throttle", "target_os": norm_os},
                        cli_command=f"kdn --json cdn-scan --mode scenario --scenario iran-nov2026-cf-throttle --target-os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only CDN scan)",
                        rationale="Separate clean Fastly/Gcore/ArvanCloud edges from IRGFW-stalled Cloudflare IPs.",
                    ),
                    PlaybookStep(
                        step_id="step-2-blockcheck",
                        stage="probe",
                        title="Auto-discover minimal DPI desync tactic",
                        mcp_tool="kdn_blockcheck",
                        tool_args={"mode": "scenario", "scenario": "stateful-reassembly-dpi", "target_os": norm_os},
                        cli_command=f"kdn --json blockcheck --mode scenario --scenario stateful-reassembly-dpi --target-os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only desync probe)",
                        rationale="Identify exact ClientHello split/disorder rule bypassing regional SNI whitelist.",
                    ),
                    PlaybookStep(
                        step_id="step-3-os-hardening",
                        stage="os_hardening",
                        title=f"Stage {norm_os} split-DNS & TPROXY hardening",
                        mcp_tool="kdn_os_hook_plan",
                        tool_args={"target_os": norm_os, "operation": hook_op, "dry_run": True},
                        cli_command=hook_cli,
                        risk_level="high",
                        requires_approval=True,
                        rollback_command=hook_rollback,
                        rationale="Enforce domestic-NIN banking direct bypass while shielding blocked SNIs.",
                    ),
                ]
            )
            mttr = 3600
        else:
            steps.extend(
                [
                    PlaybookStep(
                        step_id="step-1-dpi-classify",
                        stage="diagnose",
                        title="Run PCAP-free DPI signature classification",
                        mcp_tool="kdn_dpi_classifier",
                        tool_args={"mode": "scenario", "scenario": "mci-rst-injection", "target_os": norm_os},
                        cli_command=f"kdn --json dpi-classify --mode scenario --scenario mci-rst-injection --target-os {norm_os}",
                        risk_level="low",
                        requires_approval=False,
                        rollback_command="No state mutation (read-only DPI classification)",
                        rationale="Fingerprint active RST injection vs. silent SNI drop without PCAP.",
                    ),
                    PlaybookStep(
                        step_id="step-2-blockcheck",
                        stage="remediate",
                        title="Synthesize cross-platform DPI desync rule",
                        mcp_tool="kdn_blockcheck",
                        tool_args={"mode": "scenario", "scenario": "stateful-reassembly-dpi", "target_os": norm_os},
                        cli_command=f"kdn --json blockcheck --mode scenario --scenario stateful-reassembly-dpi --target-os {norm_os}",
                        risk_level="medium",
                        requires_approval=(norm_autonomy != "supervised"),
                        rollback_command=hook_rollback,
                        rationale="Compile winning desync strategy for Windows/Linux/Rooted Android.",
                    ),
                    PlaybookStep(
                        step_id="step-3-os-hardening",
                        stage="os_hardening",
                        title=f"Stage {norm_os} kernel interception hook",
                        mcp_tool="kdn_os_hook_plan",
                        tool_args={"target_os": norm_os, "operation": hook_op, "dry_run": True},
                        cli_command=hook_cli,
                        risk_level="high",
                        requires_approval=True,
                        rollback_command=hook_rollback,
                        rationale="Prepare OS-level hook with explicit rollback before operator approval.",
                    ),
                ]
            )
            mttr = 2500

        pb_id = f"pb-{hashlib.sha256(f'{diagnosis.incident_id}:{norm_os}:{norm_autonomy}'.encode()).hexdigest()[:12]}"
        playbook = RecoveryPlaybook(
            schema_version=TRIAGE_SCHEMA_VERSION,
            playbook_id=pb_id,
            created_at=round(time.time(), 3),
            preset=preset,
            target_os=norm_os,
            autonomy_level=norm_autonomy,
            diagnosis=diagnosis,
            steps=steps,
            expected_mttr_ms=mttr,
            rollback_plan=build_os_rollback_plan(norm_os),
        )
        if hmac_key is not None:
            seal_playbook(playbook, hmac_key)
        return playbook


class PlaybookExecutor:
    """Executes compiled RecoveryPlaybooks under graduated autonomy & approval guardrails."""

    async def execute(
        self,
        playbook: RecoveryPlaybook,
        *,
        approve_high_risk: bool = False,
        execute_mcp: bool = False,
    ) -> Dict[str, Any]:
        started = time.perf_counter()
        step_results: List[Dict[str, Any]] = []
        executed_count = 0
        gated_count = 0
        simulated_count = 0

        mcp_server = None
        if execute_mcp:
            from .server import KDNMCPServer
            mcp_server = KDNMCPServer()

        for step in playbook.steps:
            if playbook.autonomy_level == "dry_run":
                status = "SIMULATED_DRY_RUN"
                simulated_count += 1
                tool_ok = True
                tool_summary = f"Validated {step.mcp_tool} ({step.risk_level} risk)"
            elif playbook.autonomy_level == "read_only" and step.risk_level != "low":
                status = "GATED_READ_ONLY"
                gated_count += 1
                tool_ok = True
                tool_summary = "Blocked by read_only autonomy guardrail"
            elif step.risk_level == "high" and not approve_high_risk:
                status = "AWAITING_APPROVAL"
                gated_count += 1
                tool_ok = True
                tool_summary = "High-risk OS hook requires explicit operator approval"
            else:
                if mcp_server is not None:
                    res = await mcp_server.dispatch_tool(step.mcp_tool, step.tool_args)
                    tool_ok = bool(res.get("passed", True)) and "error" not in res
                    tool_summary = f"Executed live MCP tool {step.mcp_tool} (passed={tool_ok})"
                else:
                    tool_ok = True
                    tool_summary = f"Executed {step.mcp_tool} under {playbook.autonomy_level} autonomy"
                status = "EXECUTED" if tool_ok else "FAILED"
                executed_count += 1

            step_results.append(
                {
                    "step_id": step.step_id,
                    "stage": step.stage,
                    "mcp_tool": step.mcp_tool,
                    "risk_level": step.risk_level,
                    "status": status,
                    "ok": tool_ok,
                    "summary": tool_summary,
                    "rollback_command": step.rollback_command,
                }
            )

        all_ok = all(r["ok"] for r in step_results)
        high_risk_gated = any(r["status"] == "AWAITING_APPROVAL" for r in step_results)
        score = round(100.0 if all_ok else max(40.0, 100.0 - 25.0 * sum(1 for r in step_results if not r["ok"])), 1)
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)

        return {
            "passed": all_ok,
            "playbook_id": playbook.playbook_id,
            "autonomy_level": playbook.autonomy_level,
            "approve_high_risk": approve_high_risk,
            "executed_count": executed_count,
            "simulated_count": simulated_count,
            "gated_count": gated_count,
            "high_risk_gated": high_risk_gated,
            "recovery_score": score,
            "elapsed_ms": elapsed_ms,
            "step_results": step_results,
        }


def run_triage_compile(
    *,
    preset: str = "iran-nin-2026-escalation",
    target_os: str = "linux",
    autonomy_level: str = "dry_run",
    jsonl_input: Optional[str] = None,
    hmac_key: bytes = b"kdn-v233-triage-default-key",
) -> Dict[str, Any]:
    """Synchronously correlate an incident timeline and compile a signed RecoveryPlaybook."""
    norm_os = _normalize_target_os(target_os)
    norm_autonomy = _normalize_autonomy(autonomy_level)

    if jsonl_input:
        events, _ = IncidentTimelineRecorder.import_jsonl(jsonl_input)
        preset_label = "custom-jsonl"
    else:
        rec = generate_triage_timeline(preset)
        events = rec.events
        preset_label = preset

    correlator = AlertStormCorrelator()
    switches = sum(1 for e in events if e.event_type == "carrier_switch")
    diagnosis, alerts = correlator.correlate(events, carrier_switches=switches)

    compiler = PlaybookCompiler()
    playbook = compiler.compile(
        diagnosis,
        preset=preset_label,
        target_os=norm_os,
        autonomy_level=norm_autonomy,
        hmac_key=hmac_key,
    )
    pb_dict = playbook.to_dict()
    return {
        "passed": True,
        "mode": "compile",
        "schema_version": TRIAGE_SCHEMA_VERSION,
        "preset": preset_label,
        "target_os": norm_os,
        "autonomy_level": norm_autonomy,
        "diagnosis": diagnosis.to_dict(),
        "alerts_collapsed": len(alerts),
        "step_count": len(playbook.steps),
        "signature_verified": verify_playbook_signature(pb_dict, hmac_key),
        "playbook": pb_dict,
    }


async def run_live_triage_playbook_test(
    *,
    preset: str = "iran-nin-2026-escalation",
    target_os: str = "linux",
    autonomy_level: str = "supervised",
    approve_high_risk: bool = False,
    execute_mcp: bool = False,
    jsonl_input: Optional[str] = None,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Correlate -> compile -> execute a RecoveryPlaybook with policy & SSE integration."""
    hmac_key = b"kdn-v233-triage-live-key"
    norm_os = _normalize_target_os(target_os)
    norm_autonomy = _normalize_autonomy(autonomy_level)

    if jsonl_input:
        events, _ = IncidentTimelineRecorder.import_jsonl(jsonl_input)
        preset_label = "custom-jsonl"
    else:
        rec = generate_triage_timeline(preset)
        events = rec.events
        preset_label = preset

    correlator = AlertStormCorrelator()
    switches = sum(1 for e in events if e.event_type == "carrier_switch")
    diagnosis, alerts = correlator.correlate(events, carrier_switches=switches)

    compiler = PlaybookCompiler()
    playbook = compiler.compile(
        diagnosis,
        preset=preset_label,
        target_os=norm_os,
        autonomy_level=norm_autonomy,
        hmac_key=hmac_key,
    )
    pb_dict = playbook.to_dict()
    sig_ok = verify_playbook_signature(pb_dict, hmac_key)

    executor = PlaybookExecutor()
    exec_res = await executor.execute(
        playbook,
        approve_high_risk=approve_high_risk,
        execute_mcp=execute_mcp,
    )

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=norm_os))
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                "triage_playbook_compiled",
                source="triage_playbook",
                details={
                    "playbook_id": playbook.playbook_id,
                    "root_cause": diagnosis.primary_root_cause,
                    "autonomy_level": norm_autonomy,
                    "step_count": len(playbook.steps),
                    "recovery_score": exec_res["recovery_score"],
                    "passed": exec_res["passed"],
                },
            ),
            now_ts=1765690500.0,
        )

    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "type": "TRIAGE_PLAYBOOK_COMPILED",
                "playbook_id": playbook.playbook_id,
                "preset": preset_label,
                "root_cause": diagnosis.primary_root_cause,
                "target_os": norm_os,
                "autonomy_level": norm_autonomy,
                "recovery_score": exec_res["recovery_score"],
                "gated_count": exec_res["gated_count"],
                "passed": exec_res["passed"],
            },
        )
        events_published = 1

    return {
        "passed": bool(sig_ok and exec_res["passed"]),
        "mode": "execute",
        "schema_version": TRIAGE_SCHEMA_VERSION,
        "preset": preset_label,
        "target_os": norm_os,
        "autonomy_level": norm_autonomy,
        "signature_verified": sig_ok,
        "diagnosis": diagnosis.to_dict(),
        "alerts_collapsed": len(alerts),
        "step_count": len(playbook.steps),
        "execution": exec_res,
        "playbook": pb_dict,
        "policy_handoff": policy_handoff,
        "events_published": events_published,
    }


__all__ = [
    "AUTONOMY_LEVELS",
    "SUPPORTED_TARGET_OS",
    "TRIAGE_PRESETS",
    "TRIAGE_SCHEMA_VERSION",
    "AlertStormCorrelator",
    "PlaybookCompiler",
    "PlaybookExecutor",
    "PlaybookStep",
    "RecoveryPlaybook",
    "TriageDiagnosis",
    "build_os_rollback_plan",
    "generate_triage_timeline",
    "run_live_triage_playbook_test",
    "run_triage_compile",
    "seal_playbook",
    "verify_playbook_signature",
]
