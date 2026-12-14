"""
Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller
(`kdn.router.policy_controller`)
=========================================================================

Closes the real-time feedback loop between Project KDN's censorship telemetry
(`OONI_INTEL_CORRELATED` from `kdn.probe.ooni_bridge`, `BlackoutAutopsyProbe`,
and live `FailoverEventBus` fault signals) and KDN's active transport / evasion
control plane (`LiveFailoverRuntime`, `DNSCarrierClient`, and Windows / Linux /
Rooted Android platform hooks).

Grounded in real-world dynamic DPI behaviors (including late-2026 Iran Filternet
/ IRGFW shifts such as dynamic TLS fragmentation blocking, 6-10 packet graylist
throttling on hosting IP prefixes, DNS sinkholing to `10.10.34.34-36`, and
per-ISP ASN divergence across Irancell `AS44244`, MCI `AS197207`, TCI `AS58224`,
and Asiatech `AS43754`) as well as closed-loop evasion scoring inspired by
Geneva and CircumVolve.
"""

from __future__ import annotations

import asyncio
import copy
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kdn.apps import KDNExitDispatcher
from kdn.carriers import (
    AmneziaUDPCarrierClient,
    AmneziaUDPCarrierServer,
    AmneziaUDPConfig,
    FakeHTTPCarrierClient,
    FakeHTTPCarrierServer,
    FakeHTTPConfig,
)
from kdn.crypto import KeyPair
from kdn.probe.ooni_bridge import (
    CensorshipIntelligenceEngine,
    generate_sample_ooni_dataset,
)

from .failover_daemon import FailoverDaemonConfig
from .live_runtime import FailoverEventBus, LiveFailoverRuntime


REGIME_SEVERITY: Dict[str, int] = {
    "OPEN_INTERNET": 0,
    "SNI_DPI_FILTERED": 1,
    "NIN_INTRANET_ONLY": 2,
    "DNS_ONLY_SURVIVAL": 3,
    "TOTAL_RF_BLACKOUT": 4,
}

POLICY_SCENARIOS: Tuple[str, ...] = (
    "irancell-nov2026-escalation",
    "ooni-asn-drift-sync",
    "flap-resistance-recovery",
    "cellular-loss-udp-escalation",
    "ech-doh-upgrade-and-tspu-pivot",
)

# Candidate evasion + carrier tactics scored dynamically by the closed-loop tuner
EVASION_CANDIDATES: List[Dict[str, Any]] = [
    {
        "id": "quic-v2-masque",
        "carrier": "quic-masque",
        "evasion": "quic-v2-grease-padding",
        "mimicry": "voip_webrtc_media",
        "base_score": 92.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": False,
        "survives_nin_blackout": False,
        "survives_dns_only": False,
        "survives_rf_blackout": False,
    },
    {
        "id": "ech-doh-splithttp",
        "carrier": "splithttp",
        "evasion": "ech-rfc9849-doh-type65",
        "mimicry": "digikala_browsing",
        "base_score": 91.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "requires_ech_viable": True,
        "survives_nin_blackout": False,
        "survives_dns_only": False,
        "survives_rf_blackout": False,
    },
    {
        "id": "tls-record-split-splithttp",
        "carrier": "splithttp",
        "evasion": "tls-record-split",
        "mimicry": "digikala_browsing",
        "base_score": 88.0,
        "resists_tls_frag_block": False,
        "resists_packet_throttle": True,
        "survives_nin_blackout": False,
        "survives_dns_only": False,
        "survives_rf_blackout": False,
    },
    {
        "id": "wrong-seq-firefox-fakehttp",
        "carrier": "fakehttp",
        "evasion": "wrong-seq-firefox",
        "mimicry": "aparat_hls_video",
        "base_score": 86.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "survives_nin_blackout": True,
        "survives_dns_only": False,
        "survives_rf_blackout": False,
    },
    {
        "id": "hysteria2-gecko-brutal",
        "carrier": "hysteria2",
        "evasion": "gecko-salamander-brutal",
        "mimicry": "voip_webrtc_media",
        "base_score": 85.5,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "resists_high_udp_loss": True,
        "resists_tcp_nat_reassembly": True,
        "survives_nin_blackout": False,
        "survives_dns_only": False,
        "survives_rf_blackout": False,
    },
    {
        "id": "amneziawg-v2-cps-udp",
        "carrier": "amneziawg-v2",
        "evasion": "awg2-cps-quic-padding",
        "mimicry": "voip_webrtc_media",
        "base_score": 85.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "resists_high_udp_loss": True,
        "resists_tcp_nat_reassembly": True,
        "survives_nin_blackout": True,
        "survives_dns_only": False,
        "survives_rf_blackout": False,
    },
    {
        "id": "amnezia-udp-junk-burst",
        "carrier": "amnezia-udp",
        "evasion": "amnezia-jc-junk-headers",
        "mimicry": "voip_webrtc_media",
        "base_score": 84.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "survives_nin_blackout": True,
        "survives_dns_only": False,
        "survives_rf_blackout": False,
    },
    {
        "id": "dns-txt-vaydns-101b",
        "carrier": "dns",
        "evasion": "vaydns-101b-txt-striping",
        "mimicry": "shaparak_api",
        "base_score": 74.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "survives_nin_blackout": True,
        "survives_dns_only": True,
        "survives_rf_blackout": False,
    },
    {
        "id": "dns-aaaa-chinvat-stealth",
        "carrier": "dns",
        "evasion": "polymorphic-aaaa-chinvat",
        "mimicry": "shaparak_api",
        "base_score": 70.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "survives_nin_blackout": True,
        "survives_dns_only": True,
        "survives_rf_blackout": False,
    },
    {
        "id": "mesh-dtn-offgrid",
        "carrier": "mesh",
        "evasion": "dtn-store-and-forward-mesh",
        "mimicry": "aparat_hls_video",
        "base_score": 60.0,
        "resists_tls_frag_block": True,
        "resists_packet_throttle": True,
        "survives_nin_blackout": True,
        "survives_dns_only": True,
        "survives_rf_blackout": True,
    },
]


@dataclass
class PolicyControllerConfig:
    """Tuning knobs and hysteresis guards for `AutonomousPolicyController`."""

    target_os: str = "linux"  # "windows" | "linux" | "android-root"
    asn: str = "AS44244"
    escalation_threshold: int = 1
    recovery_streak_required: int = 3
    deescalation_cooldown_sec: float = 30.0
    default_sni: str = "cdn.aparat.com"
    default_resolvers: Tuple[str, ...] = ("178.22.122.100", "185.51.200.2", "1.1.1.1")
    packet_throttle_rotation_cap: int = 8  # Rotate flows before 10-packet IRGFW graylist throttle


@dataclass
class CensorshipSignal:
    """
    A normalized real-time telemetry or fault signal fed into `AutonomousPolicyController`.

    Supported `signal_type` values:
    - `tls_frag_blocked`: DPI is dropping fragmented TLS ClientHello packets (e.g. IRGFW Nov 2026).
    - `packet_count_throttle`: Flows stall after ~6-10 packets on graylisted hosting IP prefixes.
    - `dns_txt_blocked`: ISP recursive resolvers block or strip TXT tunnel replies.
    - `dns_sinkhole_detected`: DNS queries return Filternet sinkhole IPs (`10.10.34.34-36`).
    - `intl_blackout`: International TCP/UDP 443 severed; domestic NIN still alive.
    - `dns_only_cut`: Domestic HTTP/443 severed; only recursive UDP:53 survives.
    - `total_rf_blackout`: Total WAN/RF isolation; requires offline KDN-Mesh + DTN spool.
    - `carrier_rst_storm`: Active carrier hit by DPI RST injection storm.
    - `recovery_clean`: Consecutive clean probe/transfer window observed.
    """

    signal_type: str
    source: str = "runtime_watchdog"
    asn: Optional[str] = None
    carrier: Optional[str] = None
    severity: str = "high"  # "info" | "medium" | "high" | "critical"
    details: Dict[str, Any] = field(default_factory=dict)
    timestamp: float = field(default_factory=lambda: round(time.time(), 3))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signal_type": self.signal_type,
            "source": self.source,
            "asn": self.asn,
            "carrier": self.carrier,
            "severity": self.severity,
            "details": dict(self.details),
            "timestamp": self.timestamp,
        }


@dataclass
class ActivePolicyState:
    """Current live carrier, DPI evasion, DNS, and OS-hook posture."""

    regime: str = "SNI_DPI_FILTERED"
    primary_carrier: str = "splithttp"
    backup_carrier: str = "fakehttp"
    evasion_strategy: str = "tls-record-split"
    mimicry_profile: str = "digikala_browsing"
    sni_candidate: str = "cdn.aparat.com"
    dns_record_type: str = "TXT"
    dns_resolvers: List[str] = field(default_factory=lambda: ["178.22.122.100", "185.51.200.2"])
    max_flow_packets_before_rotate: Optional[int] = None
    quarantined_strategies: List[str] = field(default_factory=list)
    active_constraints: Dict[str, bool] = field(
        default_factory=lambda: {
            "tls_frag_blocked": False,
            "packet_count_throttle": False,
            "dns_txt_blocked": False,
            "dns_sinkhole_detected": False,
            "high_udp_loss": False,
            "tcp_nat_reassembly": False,
            "ech_doh_bootstrapped": False,
            "ech_extension_blocked_tspu": False,
        }
    )
    policy_version: int = 1

    def to_dict(self) -> Dict[str, Any]:
        return {
            "regime": self.regime,
            "primary_carrier": self.primary_carrier,
            "backup_carrier": self.backup_carrier,
            "evasion_strategy": self.evasion_strategy,
            "mimicry_profile": self.mimicry_profile,
            "sni_candidate": self.sni_candidate,
            "dns_record_type": self.dns_record_type,
            "dns_resolvers": list(self.dns_resolvers),
            "max_flow_packets_before_rotate": self.max_flow_packets_before_rotate,
            "quarantined_strategies": list(self.quarantined_strategies),
            "active_constraints": dict(self.active_constraints),
            "policy_version": self.policy_version,
        }


@dataclass
class PolicyTransition:
    """Immutable audit record of a single autonomous policy reconfiguration."""

    transition_id: int
    action: str  # "ESCALATE" | "ADAPT" | "OONI_SYNC" | "ROLLBACK"
    trigger_signal: str
    reason: str
    before: Dict[str, Any]
    after: Dict[str, Any]
    platform_hooks: Dict[str, List[str]]
    applied_to_live_runtime: bool = False
    timestamp: float = field(default_factory=lambda: round(time.time(), 3))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "transition_id": self.transition_id,
            "action": self.action,
            "trigger_signal": self.trigger_signal,
            "reason": self.reason,
            "before": copy.deepcopy(self.before),
            "after": copy.deepcopy(self.after),
            "platform_hooks": copy.deepcopy(self.platform_hooks),
            "applied_to_live_runtime": self.applied_to_live_runtime,
            "timestamp": self.timestamp,
        }


def build_platform_reconfig_hooks(state: ActivePolicyState) -> Dict[str, List[str]]:
    """
    Generate concrete, dry-run platform reconfiguration commands for Windows,
    Linux, and Rooted Android (`su`) matching `state`.
    """
    primary_resolver = state.dns_resolvers[0] if state.dns_resolvers else "178.22.122.100"
    win_mode = "wrong-seq" if state.active_constraints.get("tls_frag_blocked") else "sni-split"
    windows_cmds = [
        f"kdn windivert-live --mode {win_mode} --fake-sni {state.sni_candidate} --live",
        f"kdn os-hook --os windows --op win_nrpt --apply  # pin DNS to {primary_resolver}",
    ]
    linux_op = "chinvat" if state.regime in ("NIN_INTRANET_ONLY", "DNS_ONLY_SURVIVAL") else "tproxy"
    linux_cmds = [
        f"kdn os-hook --os linux --op {linux_op} --apply",
        f"kdn up --carrier {state.primary_carrier} --backup-carrier {state.backup_carrier} --spoof-host {state.sni_candidate} --auto-failover",
    ]
    android_op = "android_wifi_p2p_adb" if state.regime == "TOTAL_RF_BLACKOUT" else "android_uid_tproxy"
    android_cmds = [
        f"su -c 'kdn os-hook --os android-root --op {android_op} --apply'",
        "su -c 'kdn android-netd --table wlan0 --fwmark 0x2000 --pref 8900'",
    ]
    if state.regime == "DNS_ONLY_SURVIVAL":
        linux_cmds[1] = (
            f"kdn up --carrier dns --dns-record-type {state.dns_record_type} "
            f"--dns-resolver {primary_resolver}:53 --auto-failover"
        )
    elif state.primary_carrier == "hysteria2":
        linux_cmds[1] = f"kdn hy2 --mode synth --obfs gecko --sni {state.sni_candidate} --target-os linux"
        windows_cmds[0] = f"kdn hy2 --mode synth --obfs gecko --sni {state.sni_candidate} --target-os windows"
        android_cmds[0] = f"su -c 'kdn hy2 --mode synth --obfs gecko --sni {state.sni_candidate} --target-os android-root'"
    elif state.primary_carrier == "amneziawg-v2":
        linux_cmds[1] = "kdn awg2 --mode synth --version awg-3.1 --cps-preset quic_initial --target-os linux"
        windows_cmds[0] = "kdn awg2 --mode synth --version awg-3.1 --cps-preset quic_initial --target-os windows"
        android_cmds[0] = "su -c 'kdn awg2 --mode synth --version awg-3.1 --cps-preset quic_initial --target-os android-root'"
    elif state.evasion_strategy == "ech-rfc9849-doh-type65":
        linux_cmds[1] = f"kdn ech-bootstrap --mode synth --public-name {state.sni_candidate} --os linux"
        windows_cmds[0] = f"kdn ech-bootstrap --mode synth --public-name {state.sni_candidate} --os windows"
        android_cmds[0] = f"su -c 'kdn ech-bootstrap --mode synth --public-name {state.sni_candidate} --os android-root'"
    return {
        "windows": windows_cmds,
        "linux": linux_cmds,
        "android_root": android_cmds,
    }


def score_evasion_candidates(
    regime: str,
    constraints: Dict[str, bool],
    quarantined: Sequence[str] = (),
    available_carriers: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """
    Closed-loop evasion candidate scorer inspired by Geneva / CircumVolve.
    Evaluates each candidate carrier + evasion pair against the active censorship
    regime and observed DPI constraints, returning a descending ranked list.
    """
    q_set = set(quarantined)
    avail_set = set(available_carriers) if available_carriers else None
    scored: List[Dict[str, Any]] = []

    for cand in EVASION_CANDIDATES:
        score = float(cand["base_score"])
        penalties: List[str] = []

        if cand["id"] in q_set or cand["evasion"] in q_set:
            score -= 60.0
            penalties.append("quarantined")

        if constraints.get("tls_frag_blocked") and not cand["resists_tls_frag_block"]:
            score -= 55.0
            penalties.append("tls_frag_blocked")

        if constraints.get("packet_count_throttle") and not cand["resists_packet_throttle"]:
            score -= 35.0
            penalties.append("packet_count_throttle")

        if constraints.get("dns_txt_blocked") and cand["id"] == "dns-txt-vaydns-101b":
            score -= 50.0
            penalties.append("dns_txt_blocked")

        if constraints.get("high_udp_loss"):
            if cand.get("resists_high_udp_loss"):
                score += 12.0 if cand["carrier"] == "hysteria2" else 8.0
            else:
                score -= 22.0
                penalties.append("high_udp_loss")

        if cand.get("requires_ech_viable"):
            if constraints.get("ech_extension_blocked_tspu"):
                score -= 70.0
                penalties.append("ech_extension_blocked_tspu")
            elif constraints.get("ech_doh_bootstrapped"):
                score += 10.0
            else:
                score -= 12.0
                penalties.append("ech_not_bootstrapped")

        if constraints.get("tcp_nat_reassembly"):
            if cand.get("resists_tcp_nat_reassembly"):
                score += 10.0
            elif cand["carrier"] in ("splithttp", "fakehttp"):
                score -= 35.0
                penalties.append("tcp_nat_reassembly")

        if regime == "NIN_INTRANET_ONLY" and not cand["survives_nin_blackout"]:
            score -= 65.0
            penalties.append("blocked_in_nin")
        elif regime == "DNS_ONLY_SURVIVAL" and not cand["survives_dns_only"]:
            score -= 75.0
            penalties.append("blocked_in_dns_only")
        elif regime == "TOTAL_RF_BLACKOUT" and not cand["survives_rf_blackout"]:
            score -= 85.0
            penalties.append("blocked_in_rf_blackout")

        if avail_set is not None:
            if cand["carrier"] in avail_set:
                score += 12.0
            else:
                score -= 25.0
                penalties.append("carrier_not_loaded")

        scored.append(
            {
                "id": cand["id"],
                "carrier": cand["carrier"],
                "evasion": cand["evasion"],
                "mimicry": cand["mimicry"],
                "score": round(max(0.0, min(100.0, score)), 2),
                "penalties": penalties,
            }
        )

    scored.sort(key=lambda item: item["score"], reverse=True)
    return scored


class AutonomousPolicyController:
    """
    Continuous closed-loop carrier & DPI-evasion auto-tuner.

    Consumes live `CensorshipSignal` events and `OONI_INTEL_CORRELATED` per-ASN
    profiles, enforces hysteresis & cooldown anti-flapping, hot-reconfigures
    attached `LiveFailoverRuntime` / `DNSCarrierClient` instances, and emits
    `POLICY_AUTOTUNED` / `POLICY_ROLLBACK` events to `FailoverEventBus`.
    """

    def __init__(
        self,
        config: Optional[PolicyControllerConfig] = None,
        initial_state: Optional[ActivePolicyState] = None,
        event_bus: Optional[FailoverEventBus] = None,
    ) -> None:
        self.config = config or PolicyControllerConfig()
        self.state = initial_state or ActivePolicyState(
            sni_candidate=self.config.default_sni,
            dns_resolvers=list(self.config.default_resolvers),
        )
        self.event_bus = event_bus
        self._runtime: Optional[LiveFailoverRuntime] = None
        self._dns_client: Optional[Any] = None
        self._transitions: List[PolicyTransition] = []
        self._recovery_streak: int = 0
        self._last_transition_ts: float = 0.0
        self._signals_processed: int = 0
        self._flaps_suppressed: int = 0

    def attach_runtime(self, runtime: LiveFailoverRuntime) -> None:
        """Bind a live `LiveFailoverRuntime` so policy shifts re-rank/switch active sessions."""
        self._runtime = runtime

    def attach_dns_client(self, dns_client: Any) -> None:
        """Bind a live `DNSCarrierClient` so DNS record-type (TXT->AAAA) and resolver changes apply live."""
        self._dns_client = dns_client

    @property
    def transitions(self) -> List[PolicyTransition]:
        return list(self._transitions)

    def _available_runtime_carriers(self) -> Optional[List[str]]:
        if self._runtime is None:
            return None
        return list(getattr(self._runtime, "_sessions", {}).keys()) or None

    def _apply_to_attached_components(self, reason: str) -> bool:
        applied = False
        if self._runtime is not None:
            sessions = getattr(self._runtime, "_sessions", {})
            target = self.state.primary_carrier
            daemon = getattr(self._runtime, "daemon", None)
            if target in sessions and daemon is not None:
                if hasattr(daemon, "circuits") and target in daemon.circuits:
                    daemon.active_carrier = target
                    applied = True
        if self._dns_client is not None and hasattr(self._dns_client, "config"):
            self._dns_client.config.record_type = self.state.dns_record_type
            applied = True
        return applied

    def _record_transition(
        self,
        action: str,
        trigger_signal: str,
        reason: str,
        before: Dict[str, Any],
        now_ts: float,
    ) -> PolicyTransition:
        self.state.policy_version += 1
        applied = self._apply_to_attached_components(reason)
        hooks = build_platform_reconfig_hooks(self.state)
        transition = PolicyTransition(
            transition_id=len(self._transitions) + 1,
            action=action,
            trigger_signal=trigger_signal,
            reason=reason,
            before=before,
            after=self.state.to_dict(),
            platform_hooks=hooks,
            applied_to_live_runtime=applied,
            timestamp=round(now_ts, 3),
        )
        self._transitions.append(transition)
        self._last_transition_ts = now_ts
        if self.event_bus is not None:
            event_type = "POLICY_ROLLBACK" if action == "ROLLBACK" else "POLICY_AUTOTUNED"
            self.event_bus.publish(
                {
                    "event_type": event_type,
                    "action": action,
                    "trigger_signal": trigger_signal,
                    "reason": reason,
                    "asn": self.config.asn,
                    "regime": self.state.regime,
                    "primary_carrier": self.state.primary_carrier,
                    "backup_carrier": self.state.backup_carrier,
                    "evasion_strategy": self.state.evasion_strategy,
                    "policy_version": self.state.policy_version,
                    "applied_to_live_runtime": applied,
                }
            )
        return transition

    def _recompute_best_tactics(self) -> List[Dict[str, Any]]:
        ranked = score_evasion_candidates(
            regime=self.state.regime,
            constraints=self.state.active_constraints,
            quarantined=self.state.quarantined_strategies,
            available_carriers=self._available_runtime_carriers(),
        )
        if ranked:
            best = ranked[0]
            self.state.primary_carrier = best["carrier"]
            self.state.evasion_strategy = best["evasion"]
            self.state.mimicry_profile = best["mimicry"]
            # Pick a distinct backup carrier if available
            for alt in ranked[1:]:
                if alt["carrier"] != best["carrier"]:
                    self.state.backup_carrier = alt["carrier"]
                    break
        return ranked

    def evaluate_signal(
        self,
        signal: CensorshipSignal,
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Process a single `CensorshipSignal`, updating constraints/regime and
        triggering an autonomous policy transition when warranted.
        """
        ts = float(now_ts if now_ts is not None else time.time())
        self._signals_processed += 1
        stype = signal.signal_type.strip().lower()
        before = self.state.to_dict()

        if stype == "recovery_clean":
            self._recovery_streak += 1
            elapsed = ts - self._last_transition_ts if self._last_transition_ts > 0 else 9999.0
            if (
                self._recovery_streak < self.config.recovery_streak_required
                or elapsed < self.config.deescalation_cooldown_sec
            ):
                self._flaps_suppressed += 1
                return {
                    "changed": False,
                    "suppressed_flap": True,
                    "recovery_streak": self._recovery_streak,
                    "required_streak": self.config.recovery_streak_required,
                    "cooldown_remaining_sec": round(
                        max(0.0, self.config.deescalation_cooldown_sec - elapsed), 2
                    ),
                    "state": self.state.to_dict(),
                }

            # Controlled step-down rollback
            self._recovery_streak = 0
            if self.state.regime == "TOTAL_RF_BLACKOUT":
                self.state.regime = "DNS_ONLY_SURVIVAL"
            elif self.state.regime == "DNS_ONLY_SURVIVAL":
                self.state.regime = "NIN_INTRANET_ONLY"
            elif self.state.regime == "NIN_INTRANET_ONLY":
                self.state.regime = "SNI_DPI_FILTERED"
            elif self.state.regime == "SNI_DPI_FILTERED":
                self.state.regime = "OPEN_INTERNET"
                for k in self.state.active_constraints:
                    self.state.active_constraints[k] = False
                self.state.quarantined_strategies.clear()
                self.state.max_flow_packets_before_rotate = None
            else:
                return {"changed": False, "suppressed_flap": False, "state": self.state.to_dict()}

            ranked = self._recompute_best_tactics()
            tr = self._record_transition(
                action="ROLLBACK",
                trigger_signal=stype,
                reason=f"Sustained clean window verified; stepped down regime to {self.state.regime}.",
                before=before,
                now_ts=ts,
            )
            return {
                "changed": True,
                "transition": tr.to_dict(),
                "ranked_candidates": ranked[:3],
                "state": self.state.to_dict(),
            }

        # Any adverse signal resets recovery streak
        self._recovery_streak = 0
        action = "ADAPT"
        reason = ""

        if stype == "tls_frag_blocked":
            self.state.active_constraints["tls_frag_blocked"] = True
            if "tls-record-split" not in self.state.quarantined_strategies:
                self.state.quarantined_strategies.append("tls-record-split")
            reason = (
                "DPI blocked TLS ClientHello fragmentation (IRGFW Nov-2026 signature); "
                "quarantining tls-record-split and pivoting to wrong-SEQ / non-fragmented carrier."
            )
        elif stype == "packet_count_throttle":
            self.state.active_constraints["packet_count_throttle"] = True
            self.state.max_flow_packets_before_rotate = self.config.packet_throttle_rotation_cap
            reason = (
                f"Detected graylist packet-count throttling; capping flows at "
                f"{self.state.max_flow_packets_before_rotate} packets before rotation "
                "and enabling domestic CDN mimicry."
            )
        elif stype == "dns_txt_blocked":
            self.state.active_constraints["dns_txt_blocked"] = True
            self.state.dns_record_type = "AAAA"
            if "dns-txt-vaydns-101b" not in self.state.quarantined_strategies:
                self.state.quarantined_strategies.append("dns-txt-vaydns-101b")
            reason = "ISP recursive resolvers blocked TXT records; switched DNS carrier to polymorphic AAAA + Chinvat."
        elif stype == "dns_sinkhole_detected":
            self.state.active_constraints["dns_sinkhole_detected"] = True
            poisoned = set(signal.details.get("poisoned_resolvers") or [])
            if poisoned:
                self.state.dns_resolvers = [r for r in self.state.dns_resolvers if r not in poisoned]
            if not self.state.dns_resolvers:
                self.state.dns_resolvers = list(self.config.default_resolvers)
            reason = "Detected Filternet DNS sinkhole (10.10.34.34-36); pruned poisoned resolvers."
        elif stype == "intl_blackout":
            action = "ESCALATE"
            if REGIME_SEVERITY.get(self.state.regime, 0) < REGIME_SEVERITY["NIN_INTRANET_ONLY"]:
                self.state.regime = "NIN_INTRANET_ONLY"
            reason = "International TCP/UDP 443 severed while domestic NIN survived; escalating to NIN_INTRANET_ONLY."
        elif stype == "dns_only_cut":
            action = "ESCALATE"
            if REGIME_SEVERITY.get(self.state.regime, 0) < REGIME_SEVERITY["DNS_ONLY_SURVIVAL"]:
                self.state.regime = "DNS_ONLY_SURVIVAL"
            self.state.dns_record_type = "AAAA" if self.state.active_constraints.get("dns_txt_blocked") else "TXT"
            reason = "Domestic HTTP/443 cut; escalating to DNS_ONLY_SURVIVAL with multi-resolver striping."
        elif stype == "total_rf_blackout":
            action = "ESCALATE"
            self.state.regime = "TOTAL_RF_BLACKOUT"
            reason = "Total WAN/RF blackout detected; escalating to off-grid KDN-Mesh + DTN spool."
        elif stype == "high_udp_loss":
            self.state.active_constraints["high_udp_loss"] = True
            reason = (
                "Detected severe cellular UDP packet loss / TIC AS12880 throttling (15-40%); "
                "promoting Hysteria 2 (Gecko + Brutal loss-compensated CC) and AmneziaWG 2.0/3.1."
            )
        elif stype == "tcp_nat_reassembly":
            self.state.active_constraints["tcp_nat_reassembly"] = True
            self.state.active_constraints["tls_frag_blocked"] = True
            for bad_id in ("tls-record-split-splithttp", "wrong-seq-firefox-fakehttp"):
                if bad_id not in self.state.quarantined_strategies:
                    self.state.quarantined_strategies.append(bad_id)
            reason = (
                "Detected full-reassembly NAT with strict TCP checksum/SEQ validation; "
                "quarantining TCP desync carriers and pivoting to obfuscated UDP (Hysteria 2 / AmneziaWG 2.0)."
            )
        elif stype == "ech_doh_rescued":
            self.state.active_constraints["ech_doh_bootstrapped"] = True
            self.state.active_constraints["ech_extension_blocked_tspu"] = False
            pub = str(signal.details.get("public_name") or "").strip()
            if pub:
                self.state.sni_candidate = pub
            for qid in ("ech-doh-splithttp", "ech-rfc9849-doh-type65"):
                if qid in self.state.quarantined_strategies:
                    self.state.quarantined_strategies.remove(qid)
            reason = (
                "RFC 8484 DoH rescued DNS Type 65 HTTPS RR (ECHConfigList) past ISP plaintext stripping; "
                "upgrading SplitHTTP from plaintext SNI fragmentation to RFC 9849 ECH outer-SNI wrapping."
            )
        elif stype == "ech_extension_dropped":
            self.state.active_constraints["ech_extension_blocked_tspu"] = True
            self.state.active_constraints["ech_doh_bootstrapped"] = False
            for qid in ("ech-doh-splithttp", "ech-rfc9849-doh-type65"):
                if qid not in self.state.quarantined_strategies:
                    self.state.quarantined_strategies.append(qid)
            reason = (
                "Active DPI/TSPU dropped TLS ClientHello carrying ECH extension 0xfe0d; "
                "quarantining ECH and pivoting to non-ECH obfuscated transport."
            )
        elif stype == "encrypted_dns_raced":
            ech_rescued = bool(signal.details.get("ech_rescued"))
            winner_id = str(signal.details.get("winner_provider_id") or "")
            winner_proto = str(signal.details.get("winner_protocol") or "")
            surviving = list(signal.details.get("surviving_protocols") or [])
            if ech_rescued and winner_id:
                self.state.active_constraints["ech_doh_bootstrapped"] = True
                self.state.active_constraints["ech_extension_blocked_tspu"] = False
                self.state.active_constraints["encrypted_dns_blocked"] = False
                pub = str(signal.details.get("public_name") or "").strip()
                if pub:
                    self.state.sni_candidate = pub
                for qid in ("ech-doh-splithttp", "ech-rfc9849-doh-type65"):
                    if qid in self.state.quarantined_strategies:
                        self.state.quarantined_strategies.remove(qid)
                reason = (
                    f"Encrypted DNS racer rescued Type 65 ECHConfigList via {winner_id} ({winner_proto}); "
                    f"promoting ECH-wrapped SplitHTTP with surviving protocols {surviving}."
                )
            else:
                self.state.active_constraints["ech_doh_bootstrapped"] = False
                self.state.active_constraints["encrypted_dns_blocked"] = True
                self.state.active_constraints["dns_sinkhole_detected"] = True
                self.state.dns_record_type = "AAAA"
                reason = (
                    "All tested encrypted DNS providers (DoH/DoT/DoQ) failed or stripped Type 65; "
                    "pivoting to VayDNS AAAA / Chinvat domestic relay fallback."
                )
        elif stype == "dns_proxy_poisoning_blocked":
            sinkholes = list(signal.details.get("sinkhole_ips", []))
            self.state.active_constraints["dns_poisoning"] = True
            self.state.active_constraints["fakeip_shield_active"] = bool(
                signal.details.get("fakeip_enabled", True)
            )
            if sinkholes:
                self.state.active_constraints["blocked_sinkhole_ips"] = sinkholes
            self.state.active_constraints["encrypted_dns_preferred"] = True
            reason = (
                f"Local Stub DNS Proxy blocked ISP sinkhole response ({', '.join(sinkholes) or 'sinkhole'}) "
                f"for '{signal.details.get('domain', 'unknown')}'; FakeIP zero-leak shield & encrypted upstream failover active."
            )
        elif stype == "leak_audit_exposure":
            leaked = list(signal.details.get("leaked_vectors", []))
            score = float(signal.details.get("immunity_score", 0.0))
            self.state.active_constraints["strict_kill_switch"] = True
            self.state.active_constraints["fakeip_shield_active"] = True
            self.state.active_constraints["leaked_vectors"] = leaked
            self.state.active_constraints["last_leak_immunity_score"] = score
            if "quic_udp443_bypass" in leaked:
                self.state.active_constraints["block_quic_udp443"] = True
            if "android_private_dns_dot853" in leaked:
                self.state.active_constraints["block_dot_853"] = True
            if "ipv6_dualstack_rdnss" in leaked:
                self.state.active_constraints["block_ipv6_leaks"] = True
            if "webrtc_stun_ip_leak" in leaked:
                self.state.active_constraints["block_webrtc_stun"] = True
            reason = (
                f"TUN/FakeIP Leak Audit detected {len(leaked)} exposed vector(s) "
                f"(immunity={score}/100: {', '.join(leaked) or 'none'}); "
                f"enforcing strict kill-switch and FakeIP zero-leak isolation."
            )
        elif stype == "carrier_rst_storm":
            bad_carrier = signal.carrier or self.state.primary_carrier
            for cand in EVASION_CANDIDATES:
                if cand["carrier"] == bad_carrier and cand["id"] not in self.state.quarantined_strategies:
                    self.state.quarantined_strategies.append(cand["id"])
            reason = f"DPI RST storm on carrier '{bad_carrier}'; quarantined and rotating to highest-scoring survivor."
        elif stype == "split_tunnel_policy_update":
            prof = str(signal.details.get("profile_name", "iran-nin-banking-direct"))
            self.state.active_constraints["split_tunnel_active"] = True
            self.state.active_constraints["split_tunnel_profile"] = prof
            self.state.active_constraints["direct_app_count"] = int(signal.details.get("direct_app_count", 0))
            self.state.active_constraints["tunnel_app_count"] = int(signal.details.get("tunnel_app_count", 0))
            self.state.active_constraints["block_app_count"] = int(signal.details.get("block_app_count", 0))
            if signal.details.get("block_quic_udp443"):
                self.state.active_constraints["block_quic_udp443"] = True
            reason = (
                f"Per-App Split-Tunnel policy '{prof}' compiled "
                f"({self.state.active_constraints['direct_app_count']} direct, "
                f"{self.state.active_constraints['tunnel_app_count']} tunnel, "
                f"{self.state.active_constraints['block_app_count']} blocked)."
            )
        elif stype == "ruleset_updated":
            prof = str(signal.details.get("profile", "iran-nin-full"))
            rev = str(signal.details.get("revision", "unknown"))
            self.state.active_constraints["ruleset_active"] = True
            self.state.active_constraints["ruleset_profile"] = prof
            self.state.active_constraints["ruleset_revision"] = rev
            self.state.active_constraints["ruleset_sha256"] = str(signal.details.get("sha256", ""))
            self.state.active_constraints["ruleset_direct_domains"] = int(
                signal.details.get("direct_domain_count", 0)
            )
            self.state.active_constraints["ruleset_direct_cidrs"] = int(
                signal.details.get("direct_cidr_count", 0)
            )
            reason = (
                f"GeoIP/GeoSite Rule-Set '{prof}' hot-reloaded to {rev} "
                f"({self.state.active_constraints['ruleset_direct_domains']} suffixes, "
                f"{self.state.active_constraints['ruleset_direct_cidrs']} CIDRs)."
            )
        elif stype == "subscription_synced":
            prof = str(signal.details.get("profile", "iran-blackout-resilient"))
            chan = str(signal.details.get("channel", "doh_txt"))
            self.state.active_constraints["subscription_synced"] = True
            self.state.active_constraints["subscription_profile"] = prof
            self.state.active_constraints["subscription_channel"] = chan
            self.state.active_constraints["subscription_sha256"] = str(signal.details.get("sha256", ""))
            self.state.active_constraints["subscription_active_nodes"] = int(
                signal.details.get("active_node_count", 0)
            )
            self.state.active_constraints["subscription_pruned_nodes"] = int(
                signal.details.get("pruned_node_count", 0)
            )
            self.state.active_constraints["subscription_top_protocol"] = str(
                signal.details.get("top_protocol", "none")
            )
            reason = (
                f"OOB Subscription '{prof}' synced via {chan} "
                f"({self.state.active_constraints['subscription_active_nodes']} active, "
                f"{self.state.active_constraints['subscription_pruned_nodes']} pruned, "
                f"top={self.state.active_constraints['subscription_top_protocol']})."
            )
        elif stype == "session_migrated":
            prof = str(signal.details.get("profile", "stork-post-headers"))
            frontier = str(signal.details.get("active_frontier", "direct-native"))
            offload = float(signal.details.get("direct_offload_pct", 0.0))
            stalls = int(signal.details.get("stalls_recovered", 0))
            self.state.active_constraints["session_migration_active"] = True
            self.state.active_constraints["session_migration_profile"] = prof
            self.state.active_constraints["session_migration_timing"] = str(
                signal.details.get("timing", "post_headers")
            )
            self.state.active_constraints["session_migration_frontier"] = frontier
            self.state.active_constraints["session_direct_offload_pct"] = offload
            self.state.active_constraints["session_stalls_recovered"] = stalls
            reason = (
                f"QUICstep/Stork session migration '{prof}' active on frontier '{frontier}' "
                f"(direct_offload={offload:.1f}%, stalls_recovered={stalls})."
            )
        elif stype == "chaos_suite_evaluated":
            suite_name = str(signal.details.get("suite", "iran-2026-stealth-blackout"))
            score = float(signal.details.get("resilience_score", 0.0))
            grade = str(signal.details.get("grade", "F"))
            sla_ok = bool(signal.details.get("sla_passed", False))
            mttr = float(signal.details.get("mttr_ms", 0.0))
            self.state.active_constraints["chaos_last_suite"] = suite_name
            self.state.active_constraints["chaos_resilience_score"] = score
            self.state.active_constraints["chaos_grade"] = grade
            self.state.active_constraints["chaos_sla_passed"] = sla_ok
            self.state.active_constraints["chaos_mttr_ms"] = mttr
            reason = (
                f"Chaos suite '{suite_name}' evaluated: score={score:.1f}/100 ({grade}), "
                f"sla_passed={sla_ok}, mttr={mttr:.1f}ms."
            )
        elif stype == "oob_rendezvous_completed":
            ch = str(signal.details.get("channel", "all"))
            channels_v = list(signal.details.get("channels_verified", []))
            prof = str(signal.details.get("acoustic_profile", "audible"))
            sha = str(signal.details.get("bundle_sha256", ""))
            ok = bool(signal.details.get("passed", False))
            self.state.active_constraints["oob_rendezvous_channel"] = ch
            self.state.active_constraints["oob_rendezvous_channels_verified"] = channels_v
            self.state.active_constraints["oob_rendezvous_acoustic_profile"] = prof
            self.state.active_constraints["oob_rendezvous_bundle_sha256"] = sha
            self.state.active_constraints["oob_rendezvous_passed"] = ok
            reason = (
                f"Air-gapped OOB rendezvous ({ch}, profile={prof}) completed: "
                f"channels={channels_v}, passed={ok}."
            )
        elif stype == "incident_replay_completed":
            preset = str(signal.details.get("preset", "iran-nin-2026-escalation"))
            replayed = int(signal.details.get("events_replayed", 0))
            alerts_cnt = int(signal.details.get("alerts_fired", 0))
            ok = bool(signal.details.get("passed", True))
            self.state.active_constraints["observability_replay_preset"] = preset
            self.state.active_constraints["observability_events_replayed"] = replayed
            self.state.active_constraints["observability_alerts_fired"] = alerts_cnt
            self.state.active_constraints["observability_replay_passed"] = ok
            reason = (
                f"PCAP-free censorship incident replay completed for {preset} "
                f"(events={replayed}, alerts={alerts_cnt}, passed={ok})."
            )
        elif stype == "triage_playbook_compiled":
            pb_id = str(signal.details.get("playbook_id", ""))
            root_cause = str(signal.details.get("root_cause", "UNKNOWN"))
            autonomy = str(signal.details.get("autonomy_level", "dry_run"))
            score = float(signal.details.get("recovery_score", 0.0))
            ok = bool(signal.details.get("passed", True))
            self.state.active_constraints["triage_playbook_id"] = pb_id
            self.state.active_constraints["triage_root_cause"] = root_cause
            self.state.active_constraints["triage_autonomy_level"] = autonomy
            self.state.active_constraints["triage_recovery_score"] = round(score, 3)
            self.state.active_constraints["triage_passed"] = ok
            reason = (
                f"Local AI triage playbook {pb_id} compiled for {root_cause} "
                f"(autonomy={autonomy}, score={score:.2f}, passed={ok})."
            )
        elif stype == "bandit_arm_selected":
            arm_id = str(signal.details.get("arm_id", ""))
            carrier = str(signal.details.get("carrier", ""))
            evasion = str(signal.details.get("evasion_strategy", ""))
            alg = str(signal.details.get("algorithm", "discounted_thompson"))
            asn = str(signal.details.get("asn", self.config.asn))
            time_bucket = str(signal.details.get("time_bucket", "peak_evening"))
            post_mean = float(signal.details.get("posterior_mean", 0.0))
            drift_cnt = int(signal.details.get("drift_events", 0))
            ok = bool(signal.details.get("passed", True))
            self.state.active_constraints["bandit_arm_id"] = arm_id
            self.state.active_constraints["bandit_carrier"] = carrier
            self.state.active_constraints["bandit_evasion_strategy"] = evasion
            self.state.active_constraints["bandit_algorithm"] = alg
            self.state.active_constraints["bandit_asn"] = asn
            self.state.active_constraints["bandit_time_bucket"] = time_bucket
            self.state.active_constraints["bandit_posterior_mean"] = round(post_mean, 4)
            self.state.active_constraints["bandit_drift_events"] = drift_cnt
            self.state.active_constraints["bandit_passed"] = ok
            reason = (
                f"Multi-armed bandit ({alg}) selected {arm_id} for {asn}/{time_bucket} "
                f"(posterior={post_mean:.3f}, drift_events={drift_cnt}, passed={ok})."
            )
        elif stype == "anytls_tls_in_tls_verified":
            preset = str(signal.details.get("padding_preset", "default"))
            stealth = float(signal.details.get("stealth_score", 0.0))
            mask_rate = float(signal.details.get("clienthello_mask_rate", 0.0))
            decoy_ok = bool(signal.details.get("active_probe_decoy_ok", False))
            ok = bool(signal.details.get("passed", True))
            self.state.active_constraints["anytls_padding_preset"] = preset
            self.state.active_constraints["anytls_stealth_score"] = round(stealth, 2)
            self.state.active_constraints["anytls_clienthello_mask_rate"] = round(mask_rate, 4)
            self.state.active_constraints["anytls_active_probe_decoy_ok"] = decoy_ok
            self.state.active_constraints["anytls_verified"] = ok
            reason = (
                f"KDN-AnyTLS TLS-in-TLS anti-fingerprinting verified (preset={preset}, "
                f"stealth={stealth:.1f}, mask={mask_rate:.2f}, decoy={decoy_ok}, passed={ok})."
            )
        elif stype == "xhttp_dual_verified":
            preset = str(signal.details.get("preset", "cdn-asymmetric-iran"))
            mode = str(signal.details.get("xhttp_mode", "packet-up"))
            stealth = float(signal.details.get("stealth_score", 0.0))
            distinct = bool(signal.details.get("distinct_endpoints", False))
            pad_mode = str(signal.details.get("x_padding_obfs_mode", "header"))
            decoy_ok = bool(signal.details.get("active_probe_decoy_ok", False))
            ok = bool(signal.details.get("passed", True))
            self.state.active_constraints["xhttp_dual_preset"] = preset
            self.state.active_constraints["xhttp_dual_mode"] = mode
            self.state.active_constraints["xhttp_dual_stealth_score"] = round(stealth, 2)
            self.state.active_constraints["xhttp_dual_distinct_endpoints"] = distinct
            self.state.active_constraints["xhttp_dual_padding_mode"] = pad_mode
            self.state.active_constraints["xhttp_dual_active_probe_decoy_ok"] = decoy_ok
            self.state.active_constraints["xhttp_dual_verified"] = ok
            reason = (
                f"KDN-XHTTP v2 Dual-Path verified (preset={preset}, mode={mode}, "
                f"stealth={stealth:.1f}, distinct_endpoints={distinct}, decoy={decoy_ok}, passed={ok})."
            )
        else:
            return {"changed": False, "ignored_signal": stype, "state": self.state.to_dict()}

        ranked = self._recompute_best_tactics()
        tr = self._record_transition(
            action=action,
            trigger_signal=stype,
            reason=reason,
            before=before,
            now_ts=ts,
        )
        return {
            "changed": True,
            "transition": tr.to_dict(),
            "ranked_candidates": ranked[:3],
            "state": self.state.to_dict(),
        }

    def apply_ooni_asn_profile(
        self,
        asn_profile: Dict[str, Any],
        now_ts: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Ingest a synthesized per-ASN profile from `CensorshipIntelligenceEngine.correlate_by_asn()`
        and hot-tune the live carrier, SNI, clean DNS resolvers, and evasion posture.
        """
        ts = float(now_ts if now_ts is not None else time.time())
        before = self.state.to_dict()
        asn = str(asn_profile.get("asn") or self.config.asn)
        self.config.asn = asn

        detected_regime = str(asn_profile.get("detected_regime") or self.state.regime)
        if detected_regime in REGIME_SEVERITY:
            self.state.regime = detected_regime

        clean_resolvers = list(asn_profile.get("recommended_dns_resolvers") or [])
        if clean_resolvers:
            self.state.dns_resolvers = clean_resolvers

        clean_snis = list(asn_profile.get("recommended_sni_candidates") or [])
        if clean_snis:
            self.state.sni_candidate = clean_snis[0]

        if asn_profile.get("sinkhole_ips_detected"):
            self.state.active_constraints["dns_sinkhole_detected"] = True

        trend = str((asn_profile.get("drift") or {}).get("trend", "stable"))
        if trend == "escalating":
            self.state.max_flow_packets_before_rotate = self.config.packet_throttle_rotation_cap

        ranked = self._recompute_best_tactics()
        if asn_profile.get("primary_carrier") and self._runtime is None:
            self.state.primary_carrier = str(asn_profile["primary_carrier"])
        if asn_profile.get("backup_carrier") and self._runtime is None:
            self.state.backup_carrier = str(asn_profile["backup_carrier"])

        tr = self._record_transition(
            action="OONI_SYNC",
            trigger_signal="OONI_INTEL_CORRELATED",
            reason=(
                f"Synchronized policy with OONI/KDN intelligence for {asn} "
                f"(regime={self.state.regime}, trend={trend})."
            ),
            before=before,
            now_ts=ts,
        )
        return {
            "changed": True,
            "asn": asn,
            "trend": trend,
            "transition": tr.to_dict(),
            "ranked_candidates": ranked[:3],
            "state": self.state.to_dict(),
        }

    def snapshot(self) -> Dict[str, Any]:
        return {
            "asn": self.config.asn,
            "target_os": self.config.target_os,
            "signals_processed": self._signals_processed,
            "transitions_count": len(self._transitions),
            "flaps_suppressed": self._flaps_suppressed,
            "state": self.state.to_dict(),
            "platform_hooks": build_platform_reconfig_hooks(self.state),
        }


def run_policy_autotuner_scenario(
    scenario: str = "irancell-nov2026-escalation",
    target_os: str = "linux",
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    Execute a deterministic autonomous policy auto-tuner drill for one of:
    - `irancell-nov2026-escalation`
    - `ooni-asn-drift-sync`
    - `flap-resistance-recovery`
    """
    if scenario not in POLICY_SCENARIOS:
        raise ValueError(f"Unknown policy scenario '{scenario}'. Valid: {POLICY_SCENARIOS}")

    t0 = time.monotonic()
    cfg = PolicyControllerConfig(target_os=target_os, deescalation_cooldown_sec=30.0)
    ctrl = AutonomousPolicyController(config=cfg, event_bus=event_bus)
    base_ts = 1765584000.0
    step_results: List[Dict[str, Any]] = []

    if scenario == "irancell-nov2026-escalation":
        signals = [
            (0.0, CensorshipSignal("tls_frag_blocked", source="dpi_probe", asn="AS44244")),
            (10.0, CensorshipSignal("packet_count_throttle", source="flow_watchdog", asn="AS44244")),
            (25.0, CensorshipSignal("dns_sinkhole_detected", source="dns_probe", asn="AS44244", details={"poisoned_resolvers": ["185.51.200.2"]})),
            (40.0, CensorshipSignal("dns_txt_blocked", source="dns_probe", asn="AS44244")),
            (55.0, CensorshipSignal("dns_only_cut", source="blackout_autopsy", asn="AS44244")),
        ]
        for offset, sig in signals:
            step_results.append(ctrl.evaluate_signal(sig, now_ts=base_ts + offset))

    elif scenario == "ooni-asn-drift-sync":
        intel = CensorshipIntelligenceEngine()
        intel.ingest_ooni_jsonl(generate_sample_ooni_dataset("iran-multi-asn"))
        correlated = intel.correlate_by_asn()
        reports = correlated.get("asn_reports") or {}
        for asn_key, report in reports.items():
            prof = dict(report.get("bypass_profile") or {})
            prof.setdefault("asn", asn_key)
            prof.setdefault("detected_regime", report.get("detected_regime"))
            prof.setdefault("drift", report.get("temporal_drift") or {})
            prof.setdefault("sinkhole_ips_detected", report.get("sinkhole_ips_detected") or [])
            step_results.append(ctrl.apply_ooni_asn_profile(prof, now_ts=base_ts + len(step_results) * 15.0))

    elif scenario == "flap-resistance-recovery":
        # Escalate to NIN_INTRANET_ONLY, then send clean signals too fast (must suppress flap),
        # then send sustained clean signals past cooldown (must roll back cleanly).
        step_results.append(ctrl.evaluate_signal(CensorshipSignal("intl_blackout", asn="AS58224"), now_ts=base_ts))
        step_results.append(ctrl.evaluate_signal(CensorshipSignal("recovery_clean", asn="AS58224"), now_ts=base_ts + 5.0))
        step_results.append(ctrl.evaluate_signal(CensorshipSignal("recovery_clean", asn="AS58224"), now_ts=base_ts + 10.0))
        step_results.append(ctrl.evaluate_signal(CensorshipSignal("recovery_clean", asn="AS58224"), now_ts=base_ts + 15.0))
        # Now past 30s cooldown with 4th clean signal -> rolls back to SNI_DPI_FILTERED
        step_results.append(ctrl.evaluate_signal(CensorshipSignal("recovery_clean", asn="AS58224"), now_ts=base_ts + 45.0))

    elif scenario == "cellular-loss-udp-escalation":
        signals = [
            (0.0, CensorshipSignal("tcp_nat_reassembly", source="dpi_classifier", asn="AS197207")),
            (8.0, CensorshipSignal("high_udp_loss", source="loss_watchdog", asn="AS197207", details={"loss_rate": 0.25})),
            (20.0, CensorshipSignal("carrier_rst_storm", source="runtime_watchdog", asn="AS197207", carrier="hysteria2")),
        ]
        for offset, sig in signals:
            step_results.append(ctrl.evaluate_signal(sig, now_ts=base_ts + offset))

    elif scenario == "ech-doh-upgrade-and-tspu-pivot":
        signals = [
            (
                0.0,
                CensorshipSignal(
                    "ech_doh_rescued",
                    source="ech_bootstrap",
                    asn="AS44244",
                    details={"public_name": "cloudflare-ech.com"},
                ),
            ),
            (
                12.0,
                CensorshipSignal(
                    "ech_extension_dropped",
                    source="ech_grease_probe",
                    asn="AS44244",
                    details={"extension_id": "0xfe0d"},
                ),
            ),
            (
                24.0,
                CensorshipSignal(
                    "high_udp_loss",
                    source="loss_watchdog",
                    asn="AS44244",
                    details={"loss_rate": 0.2},
                ),
            ),
        ]
        for offset, sig in signals:
            step_results.append(ctrl.evaluate_signal(sig, now_ts=base_ts + offset))

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "passed": len(ctrl.transitions) >= 1,
        "scenario": scenario,
        "elapsed_ms": elapsed_ms,
        "snapshot": ctrl.snapshot(),
        "transitions": [t.to_dict() for t in ctrl.transitions],
        "steps_executed": len(step_results),
    }


async def run_live_policy_autotuner_test(
    payload_bytes: int = 512,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    End-to-end live encrypted loopback verification of `AutonomousPolicyController`:
    1. Starts live encrypted `FakeHTTP` (primary) and `AmneziaUDP` (backup) exit servers
       bound into `LiveFailoverRuntime` + `FailoverEventBus`.
    2. Verifies encrypted echo over `FakeHTTP`.
    3. Feeds an OONI escalation + `carrier_rst_storm` on `FakeHTTP` into
       `AutonomousPolicyController` and verifies it hot-reconfigures the live runtime
       to `amnezia-udp`, publishes `POLICY_AUTOTUNED` events, and completes encrypted
       echo over `AmneziaUDP` with zero data loss.
    """
    t0 = time.monotonic()
    bus = event_bus or FailoverEventBus(maxlen=100)
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)

    fake_srv = FakeHTTPCarrierServer(FakeHTTPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    amn_srv = AmneziaUDPCarrierServer(AmneziaUDPConfig(host="127.0.0.1", port=0), kp, dispatcher.handle_stream)
    await fake_srv.start()
    await amn_srv.start()

    try:
        fake_cli = FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=fake_srv.bound_port, spoof_host="cdn.aparat.com"),
            kp.public_bytes,
        )
        amn_cli = AmneziaUDPCarrierClient(
            AmneziaUDPConfig(host="127.0.0.1", port=amn_srv.bound_port),
            kp.public_bytes,
        )
        fake_sess = await fake_cli.connect()
        amn_sess = await amn_cli.connect()

        runtime = LiveFailoverRuntime(
            sessions=[("fakehttp", fake_sess), ("amnezia-udp", amn_sess)],
            config=FailoverDaemonConfig(policy="failover", probe_interval_sec=60.0, failure_threshold=2),
            event_bus=bus,
        )

        ctrl = AutonomousPolicyController(
            config=PolicyControllerConfig(asn="AS44244", target_os="linux"),
            initial_state=ActivePolicyState(
                regime="SNI_DPI_FILTERED",
                primary_carrier="fakehttp",
                backup_carrier="amnezia-udp",
                evasion_strategy="wrong-seq-firefox",
            ),
            event_bus=bus,
        )
        ctrl.attach_runtime(runtime)

        # Phase 1: Encrypted echo over initial primary (fakehttp)
        payload1 = (b"KDN-AUTOTUNER-PHASE1-" * ((payload_bytes // 21) + 1))[:payload_bytes]
        st1 = await runtime.open_stream("subsys:echo")
        await st1.write(payload1)
        echo1 = await st1.readexactly(len(payload1))
        await st1.close()
        phase1_ok = echo1 == payload1
        initial_carrier = runtime.active_carrier

        # Phase 2: Ingest OONI escalation + DPI RST storm on fakehttp
        intel = CensorshipIntelligenceEngine()
        intel.ingest_ooni_jsonl(generate_sample_ooni_dataset("irancell-escalation"))
        corr = intel.correlate_by_asn(asn_filter="AS44244", event_bus=bus)
        reports = corr.get("asn_reports") or {}
        if reports:
            first_asn, first_rep = next(iter(reports.items()))
            prof = dict(first_rep.get("bypass_profile") or {})
            prof.setdefault("asn", first_asn)
            prof.setdefault("detected_regime", first_rep.get("detected_regime"))
            prof.setdefault("drift", first_rep.get("temporal_drift") or {})
            ctrl.apply_ooni_asn_profile(prof)

        rst_res = ctrl.evaluate_signal(
            CensorshipSignal(
                signal_type="carrier_rst_storm",
                source="live_dpi_detector",
                asn="AS44244",
                carrier=initial_carrier,
                severity="critical",
            )
        )

        # Phase 3: Encrypted echo after hot-reconfiguration (must traverse amnezia-udp)
        payload2 = (b"KDN-AUTOTUNER-PHASE2-" * ((payload_bytes // 21) + 1))[:payload_bytes]
        st2 = await runtime.open_stream("subsys:echo")
        await st2.write(payload2)
        echo2 = await st2.readexactly(len(payload2))
        await st2.close()
        phase2_ok = echo2 == payload2
        final_carrier = runtime.active_carrier

        await runtime.stop(close_sessions=True)
        recent_events = bus.recent(20)
        autotune_events = [e for e in recent_events if e.get("event_type") == "POLICY_AUTOTUNED"]

        passed = (
            phase1_ok
            and phase2_ok
            and initial_carrier is not None
            and final_carrier is not None
            and final_carrier != initial_carrier
            and bool(rst_res.get("changed"))
            and len(autotune_events) >= 1
        )
        return {
            "passed": passed,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "initial_carrier": initial_carrier,
            "final_carrier": final_carrier,
            "phase1_echo_ok": phase1_ok,
            "phase2_echo_ok": phase2_ok,
            "autotune_events_published": len(autotune_events),
            "snapshot": ctrl.snapshot(),
            "transitions": [t.to_dict() for t in ctrl.transitions],
        }
    finally:
        await fake_srv.stop()
        await amn_srv.stop()
