"""Project KDN v2.34.0 — Multi-Armed Bandit Adaptive Carrier & Evasion Selector.

Implements non-stationary contextual multi-armed bandit routing (Discounted Thompson
Sampling + Discounted UCB1) with sliding-window concept-drift detection so Project KDN
continuously learns which ``(carrier, evasion_strategy)`` arm survives best per ASN,
censorship regime, and time-of-day window across Windows, Linux, and Rooted Android (su).

Design grounded in:
- Lantern adaptive multi-armed bandit protocol selection (shifting traffic toward
  working protocols while reserving a small exploration share for backup routes).
- Non-stationary Discounted Thompson Sampling (dTS) & Discounted UCB1 (D-UCB) with
  exponential forgetting factor gamma in (0, 1] for abrupt & incremental drift.
- Real-world Iran ASN/time-of-day DPI fragmentation (AS197207 MCI, AS44244 Irancell,
  AS58224 TCI, AS31549 Shatel; peak-evening 19:00+ throttling & NIN whitelist shifts).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import random
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_BANDIT_HMAC_KEY = b"kdn-bandit-state-v234-default-key"

SUPPORTED_ALGORITHMS = ("discounted_thompson", "discounted_ucb1")
SUPPORTED_TIME_BUCKETS = ("off_peak", "daytime", "peak_evening", "midnight_window")
SUPPORTED_REGIMES = (
    "OPEN_INTERNET",
    "SNI_DPI_FILTERED",
    "NIN_INTRANET_ONLY",
    "DNS_ONLY_SURVIVAL",
    "TOTAL_RF_BLACKOUT",
)
SUPPORTED_OS_TARGETS = ("linux", "windows", "android-root")

DPI_FAULT_PENALTIES: Dict[str, float] = {
    "rst_injection": 0.35,
    "sni_blackhole": 0.35,
    "dns_sinkhole": 0.35,
    "graylist_stall": 0.25,
    "ech_drop": 0.25,
    "udp_throttle": 0.15,
    "tls_in_tls_detected": 0.35,
    "asymmetric_upload_throttle": 0.35,
    "active_probe_detected": 0.35,
    "tls_downgrade_attack": 0.35,
    "dns_rr_type_blocked": 0.35,
    "udp53_blackout": 0.35,
}


@dataclass(frozen=True)
class BanditArmSpec:
    """Definition of a selectable ``(carrier, evasion_strategy)`` arm."""

    arm_id: str
    carrier: str
    evasion_strategy: str
    description: str
    best_regimes: Tuple[str, ...]
    cli_flags: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "arm_id": self.arm_id,
            "carrier": self.carrier,
            "evasion_strategy": self.evasion_strategy,
            "description": self.description,
            "best_regimes": list(self.best_regimes),
            "cli_flags": self.cli_flags,
        }


DEFAULT_BANDIT_ARMS: Tuple[BanditArmSpec, ...] = (
    BanditArmSpec(
        arm_id="fakehttp:cdn-hls-mimicry",
        carrier="fakehttp",
        evasion_strategy="cdn-hls-mimicry",
        description="FakeHTTP domestic CDN HLS stream mimicry (cdn.aparat.com / shaparak.ir)",
        best_regimes=("NIN_INTRANET_ONLY", "SNI_DPI_FILTERED"),
        cli_flags="--carrier fakehttp --spoof-host cdn.aparat.com",
    ),
    BanditArmSpec(
        arm_id="splithttp:ech-doh-splithttp",
        carrier="splithttp",
        evasion_strategy="ech-doh-splithttp",
        description="SplitHTTP asymmetric SSE+POST wrapped in RFC 9849 ECH via DoH Type 65",
        best_regimes=("OPEN_INTERNET", "SNI_DPI_FILTERED"),
        cli_flags="--carrier splithttp --ech-doh --public-name cloudflare-ech.com",
    ),
    BanditArmSpec(
        arm_id="splithttp:tls-record-split",
        carrier="splithttp",
        evasion_strategy="tls-record-split",
        description="SplitHTTP with Mirage 0x16 TLS record splitting & SNI byte-boundary jitter",
        best_regimes=("SNI_DPI_FILTERED", "OPEN_INTERNET"),
        cli_flags="--carrier splithttp --fragment tls-record-split",
    ),
    BanditArmSpec(
        arm_id="quic-masque:quic-v2-grease",
        carrier="quic-masque",
        evasion_strategy="quic-v2-grease",
        description="QUIC v2 (RFC 9369) + MASQUE CONNECT-UDP (RFC 9298) with DCID rotation",
        best_regimes=("OPEN_INTERNET", "SNI_DPI_FILTERED"),
        cli_flags="--carrier quic-masque --quic-version v2 --grease",
    ),
    BanditArmSpec(
        arm_id="anytls:anytls-padding-aggressive",
        carrier="anytls",
        evasion_strategy="anytls-padding-aggressive",
        description="KDN-AnyTLS TLS-in-TLS anti-fingerprinting dynamic padding scheme + idle-session pool",
        best_regimes=("SNI_DPI_FILTERED", "NIN_INTRANET_ONLY"),
        cli_flags="--carrier anytls --padding-preset aggressive-iran-dpi",
    ),
    BanditArmSpec(
        arm_id="hysteria2:hysteria2-gecko-brutal",
        carrier="hysteria2",
        evasion_strategy="hysteria2-gecko-brutal",
        description="Hysteria 2 with Gecko handshake fragmentation, Brutal CC & UDP port hopping",
        best_regimes=("SNI_DPI_FILTERED", "OPEN_INTERNET"),
        cli_flags="--carrier hysteria2 --obfs gecko --brutal-cc",
    ),
    BanditArmSpec(
        arm_id="amneziawg-v2:amneziawg-v2-cps-udp",
        carrier="amneziawg-v2",
        evasion_strategy="amneziawg-v2-cps-udp",
        description="AmneziaWG 2.0/3.1 obfuscated UDP with CPS QUIC/DNS decoys & S1-S4 padding",
        best_regimes=("SNI_DPI_FILTERED", "OPEN_INTERNET"),
        cli_flags="--carrier amneziawg-v2 --cps-preset quic_initial",
    ),
    BanditArmSpec(
        arm_id="dns:vaydns-101b-aaaa",
        carrier="dns",
        evasion_strategy="vaydns-101b-aaaa",
        description="VayDNS 101B QNAME clamp + Polymorphic AAAA IPv6 packing + WDRR pool",
        best_regimes=("DNS_ONLY_SURVIVAL", "NIN_INTRANET_ONLY"),
        cli_flags="--carrier dns --record-type AAAA --mtu 50",
    ),
    BanditArmSpec(
        arm_id="chinvat-dns:chinvat-stealth-nat",
        carrier="chinvat-dns",
        evasion_strategy="chinvat-stealth-nat",
        description="Chinvat domestic VPS stealth UDP DNS NAT bridge (port-hopped 2053/2083)",
        best_regimes=("NIN_INTRANET_ONLY", "DNS_ONLY_SURVIVAL"),
        cli_flags="--carrier dns --chinvat-relay --port-hop 2053,2083",
    ),
    BanditArmSpec(
        arm_id="xhttp-dual:xhttp-dual-cdn-asymmetric",
        carrier="xhttp-dual",
        evasion_strategy="xhttp-dual-cdn-asymmetric",
        description="KDN-XHTTP v2 Dual-Path asymmetric CDN uplink/downlink separation + XMUX + X-Padding",
        best_regimes=("SNI_DPI_FILTERED", "NIN_INTRANET_ONLY"),
        cli_flags="--carrier xhttp-dual --preset cdn-asymmetric-iran",
    ),
    BanditArmSpec(
        arm_id="shadowtls-v3:shadowtls-v3-strict-tls13",
        carrier="shadowtls-v3",
        evasion_strategy="shadowtls-v3-strict-tls13",
        description="KDN-ShadowTLS v3 real TLS 1.3 handshake hijack + strict anti-downgrade + running-HMAC anti-splice",
        best_regimes=("SNI_DPI_FILTERED", "NIN_INTRANET_ONLY"),
        cli_flags="--carrier shadowtls-v3 --sni gateway.icloud.com --strict-mode",
    ),
    BanditArmSpec(
        arm_id="vaydns-noiz:vaydns-9rr-noiz-tcp53",
        carrier="vaydns-noiz",
        evasion_strategy="vaydns-9rr-noiz-tcp53",
        description="KDN-VayDNS v2 / NoizDNS + Soar 9-RR-type rotation, cover noise & RFC 1035 TCP/53 fallback",
        best_regimes=("DNS_ONLY_SURVIVAL", "NIN_INTRANET_ONLY"),
        cli_flags="--carrier vaydns-noiz --preset iran-nin-survival --tcp-fallback",
    ),
)

ARM_BY_ID: Dict[str, BanditArmSpec] = {arm.arm_id: arm for arm in DEFAULT_BANDIT_ARMS}


@dataclass(frozen=True)
class BanditContext:
    """Contextual feature tuple for per-ASN, per-regime, per-time-of-day routing."""

    asn: str = "AS197207"
    regime: str = "SNI_DPI_FILTERED"
    time_bucket: str = "peak_evening"
    target_os: str = "linux"

    def key(self) -> str:
        return f"{self.asn.upper()}|{self.regime.upper()}|{self.time_bucket.lower()}"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "asn": self.asn.upper(),
            "regime": self.regime.upper(),
            "time_bucket": self.time_bucket.lower(),
            "target_os": self.target_os.lower(),
            "context_key": self.key(),
        }


@dataclass
class ArmStats:
    """Non-stationary posterior & discounted UCB statistics for one arm in one context."""

    arm_id: str
    alpha: float = 1.5
    beta: float = 1.5
    discounted_pulls: float = 0.0
    discounted_reward: float = 0.0
    raw_pulls: int = 0
    raw_successes: int = 0
    last_reward: float = 0.0
    consecutive_faults: int = 0
    last_updated_ts: float = 0.0

    @property
    def posterior_mean(self) -> float:
        denom = self.alpha + self.beta
        return self.alpha / denom if denom > 0 else 0.5

    @property
    def ucb_mean(self) -> float:
        if self.discounted_pulls <= 1e-9:
            return self.posterior_mean
        return max(0.0, min(1.0, self.discounted_reward / self.discounted_pulls))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "arm_id": self.arm_id,
            "alpha": round(self.alpha, 4),
            "beta": round(self.beta, 4),
            "posterior_mean": round(self.posterior_mean, 4),
            "discounted_pulls": round(self.discounted_pulls, 4),
            "discounted_reward": round(self.discounted_reward, 4),
            "ucb_mean": round(self.ucb_mean, 4),
            "raw_pulls": self.raw_pulls,
            "raw_successes": self.raw_successes,
            "last_reward": round(self.last_reward, 4),
            "consecutive_faults": self.consecutive_faults,
        }


@dataclass
class BanditObservation:
    """Single telemetry outcome fed back into the bandit after pulling an arm."""

    arm_id: str
    success: bool
    rtt_ms: float = 120.0
    throughput_kbps: float = 1800.0
    packet_loss_pct: float = 0.0
    dpi_fault: Optional[str] = None
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_observation_reward(obs: BanditObservation) -> float:
    """Compute a bounded multi-objective reward in ``[0.0, 1.0]``."""
    if not obs.success:
        if obs.dpi_fault:
            return 0.0
        return 0.05

    # Normalized RTT score: <= 40ms -> 1.0, >= 1200ms -> 0.0
    rtt_clamped = max(40.0, min(1200.0, float(obs.rtt_ms)))
    rtt_score = 1.0 - ((rtt_clamped - 40.0) / (1200.0 - 40.0))

    # Normalized throughput score (log-scaled so DNS ~30kbps still gets nonzero credit)
    tp = max(1.0, float(obs.throughput_kbps))
    tp_score = min(1.0, math.log10(tp + 1.0) / math.log10(5001.0))

    loss_ratio = max(0.0, min(1.0, float(obs.packet_loss_pct) / 100.0))
    penalty = DPI_FAULT_PENALTIES.get(str(obs.dpi_fault or "").lower(), 0.0)

    raw = 0.45 + 0.25 * rtt_score + 0.20 * tp_score + 0.10 * (1.0 - loss_ratio) - penalty
    return round(max(0.0, min(1.0, raw)), 4)


def build_bandit_runtime_plan(arm: BanditArmSpec, target_os: str = "linux") -> Dict[str, Any]:
    """Build cross-platform launch & rollback commands for Windows, Linux, and Rooted Android (su)."""
    os_norm = target_os.lower() if target_os.lower() in SUPPORTED_OS_TARGETS else "linux"
    base_cmd = f"kdn up {arm.cli_flags} --auto-failover"
    plans = {
        "linux": {
            "apply": [
                base_cmd,
                f"kdn policy-tune --carrier {arm.carrier} --evasion {arm.evasion_strategy}",
            ],
            "verify": ["kdn --json selftest", "kdn --json env"],
            "rollback": [
                "nft delete table inet kdn_tproxy 2>/dev/null || true",
                "kdn up --carrier fakehttp --spoof-host cdn.aparat.com",
            ],
        },
        "windows": {
            "apply": [
                base_cmd,
                "kdn windivert-live --mode wrong-seq --simulate",
            ],
            "verify": ["kdn --json selftest", "netsh interface ipv4 show interfaces"],
            "rollback": [
                "netsh winhttp reset proxy",
                "powershell -Command \"Remove-DnsClientNrptRule -Force -ErrorAction SilentlyContinue\"",
            ],
        },
        "android-root": {
            "apply": [
                f"su -c \"{base_cmd} --tproxy-port 12345\"",
                "su -c \"ip rule add pref 9000 fwmark 0x2000/0x2000 lookup 200 2>/dev/null || true\"",
            ],
            "verify": [
                "kdn --json android-adb --mode verify",
                "su -c \"iptables -t mangle -L KDN_ANDROID -n\"",
            ],
            "rollback": [
                "su -c \"ip rule del pref 9000 fwmark 0x2000/0x2000 lookup 200 2>/dev/null || true\"",
                "su -c \"iptables -t mangle -F KDN_ANDROID 2>/dev/null || true\"",
            ],
        },
    }
    return {
        "selected_os": os_norm,
        "selected_plan": plans[os_norm],
        "all_platforms": plans,
    }


class ContextualBanditRouter:
    """Non-stationary contextual multi-armed bandit for covert carrier & evasion selection."""

    def __init__(
        self,
        *,
        algorithm: str = "discounted_thompson",
        discount_gamma: float = 0.96,
        ucb_c: float = 0.45,
        exploration_floor: float = 0.08,
        drift_threshold: float = 0.28,
        drift_window: int = 6,
        seed: Optional[int] = 2340,
        arms: Tuple[BanditArmSpec, ...] = DEFAULT_BANDIT_ARMS,
    ) -> None:
        if algorithm not in SUPPORTED_ALGORITHMS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        self.algorithm = algorithm
        self.discount_gamma = max(0.50, min(1.0, float(discount_gamma)))
        self.ucb_c = max(0.1, float(ucb_c))
        self.exploration_floor = max(0.0, min(0.5, float(exploration_floor)))
        self.drift_threshold = max(0.05, min(0.9, float(drift_threshold)))
        self.drift_window = max(3, int(drift_window))
        self._rng = random.Random(seed)
        self.arms: Dict[str, BanditArmSpec] = {a.arm_id: a for a in arms}

        # context_key -> {arm_id -> ArmStats}
        self._contexts: Dict[str, Dict[str, ArmStats]] = {}
        # context_key -> recent rewards list (for sliding-window drift detection)
        self._reward_history: Dict[str, List[float]] = {}
        self._last_drift_step: Dict[str, int] = {}
        self.drift_events: List[Dict[str, Any]] = []
        self.total_selections: int = 0
        self.total_updates: int = 0

    def _ensure_context(self, ctx: BanditContext) -> Dict[str, ArmStats]:
        ckey = ctx.key()
        if ckey not in self._contexts:
            table: Dict[str, ArmStats] = {}
            for arm_id, spec in self.arms.items():
                # Regime-aware warm priors so cold-start favors surviving carriers
                if ctx.regime.upper() in spec.best_regimes:
                    alpha0, beta0 = 2.4, 1.2
                else:
                    alpha0, beta0 = 1.1, 1.8
                table[arm_id] = ArmStats(arm_id=arm_id, alpha=alpha0, beta=beta0)
            self._contexts[ckey] = table
            self._reward_history[ckey] = []
        return self._contexts[ckey]

    def _score_arms(
        self,
        table: Dict[str, ArmStats],
        candidate_ids: List[str],
    ) -> List[Tuple[str, float]]:
        total_disc_pulls = sum(table[aid].discounted_pulls for aid in candidate_ids)
        scored: List[Tuple[str, float]] = []

        if self.algorithm == "discounted_thompson":
            for aid in candidate_ids:
                st = table[aid]
                sample = self._rng.betavariate(max(0.05, st.alpha), max(0.05, st.beta))
                scored.append((aid, round(sample, 5)))
        else:
            log_n = math.log(max(2.0, total_disc_pulls + 1.0))
            for aid in candidate_ids:
                st = table[aid]
                if st.discounted_pulls < 1e-6:
                    # Cold-start optimistic bonus seeded by regime prior
                    score = st.posterior_mean + self.ucb_c * math.sqrt(log_n)
                else:
                    bonus = self.ucb_c * math.sqrt(log_n / st.discounted_pulls)
                    score = st.ucb_mean + bonus
                scored.append((aid, round(score, 5)))

        scored.sort(key=lambda item: item[1], reverse=True)
        return scored

    def select_arm(
        self,
        ctx: BanditContext,
        *,
        allowed_arms: Optional[List[str]] = None,
        force_explore: bool = False,
    ) -> Dict[str, Any]:
        """Select the next ``(carrier, evasion_strategy)`` arm for ``ctx``."""
        table = self._ensure_context(ctx)
        candidate_ids = [
            aid for aid in (allowed_arms or list(self.arms.keys())) if aid in table
        ]
        if not candidate_ids:
            raise ValueError("No valid candidate arms available for selection.")

        scored = self._score_arms(table, candidate_ids)
        exploration_triggered = False

        if (force_explore or (self.algorithm == 'discounted_thompson' and self._rng.random() < self.exploration_floor)) and len(scored) > 1:
            # Lantern-style canary exploration: test one of the top-3 runner-up arms
            runners = scored[1 : min(4, len(scored))]
            chosen_id, chosen_score = self._rng.choice(runners)
            exploration_triggered = True
        else:
            chosen_id, chosen_score = scored[0]

        self.total_selections += 1
        spec = self.arms[chosen_id]
        return {
            "arm_id": chosen_id,
            "carrier": spec.carrier,
            "evasion_strategy": spec.evasion_strategy,
            "algorithm": self.algorithm,
            "selection_score": chosen_score,
            "exploration_triggered": exploration_triggered,
            "context": ctx.to_dict(),
            "arm_spec": spec.to_dict(),
            "arm_stats": table[chosen_id].to_dict(),
            "rankings": [
                {
                    "arm_id": aid,
                    "carrier": self.arms[aid].carrier,
                    "evasion_strategy": self.arms[aid].evasion_strategy,
                    "score": sc,
                    "posterior_mean": round(table[aid].posterior_mean, 4),
                    "raw_pulls": table[aid].raw_pulls,
                }
                for aid, sc in scored
            ],
        }

    def update(self, ctx: BanditContext, obs: BanditObservation, *, is_exploration: bool = False) -> Dict[str, Any]:
        """Apply discounted non-stationary update and check for censorship regime drift."""
        table = self._ensure_context(ctx)
        if obs.arm_id not in table:
            raise ValueError(f"Unknown arm_id: {obs.arm_id}")

        reward = compute_observation_reward(obs)
        gamma = self.discount_gamma

        # 1. Exponential forgetting across all arms in this context (dTS + D-UCB)
        for st in table.values():
            st.alpha = 1.0 + gamma * (st.alpha - 1.0)
            st.beta = 1.0 + gamma * (st.beta - 1.0)
            st.discounted_pulls *= gamma
            st.discounted_reward *= gamma

        # 2. Update the pulled arm with the observed bounded reward
        pulled = table[obs.arm_id]
        pulled.alpha += reward
        pulled.beta += 1.0 - reward
        pulled.discounted_pulls += 1.0
        pulled.discounted_reward += reward
        pulled.raw_pulls += 1
        if obs.success and reward >= 0.45:
            pulled.raw_successes += 1
            pulled.consecutive_faults = 0
        else:
            pulled.consecutive_faults += 1
        pulled.last_reward = reward
        pulled.last_updated_ts = obs.timestamp
        self.total_updates += 1

        # 3. Sliding-window concept-drift detection (ignore canary exploration probes)
        ckey = ctx.key()
        hist = self._reward_history[ckey]
        if not is_exploration and pulled.raw_successes >= 1:
            hist.append(reward)
            if len(hist) > self.drift_window * 4:
                del hist[: -self.drift_window * 4]

        drift_detected = False
        drift_reason = ""
        w = self.drift_window
        cooldown_ok = (self.total_updates - self._last_drift_step.get(ckey, -1000)) >= (w * 2)
        if not is_exploration and cooldown_ok and len(hist) >= w * 2:
            prev_mean = sum(hist[-2 * w : -w]) / w
            curr_mean = sum(hist[-w:]) / w
            if (prev_mean - curr_mean) >= self.drift_threshold:
                drift_detected = True
                drift_reason = (
                    f"sliding_window_reward_drop ({prev_mean:.2f} -> {curr_mean:.2f})"
                )
        if (
            not is_exploration
            and cooldown_ok
            and not drift_detected
            and pulled.consecutive_faults >= 2
            and pulled.raw_successes >= 2
        ):
            drift_detected = True
            drift_reason = (
                f"consecutive_dpi_faults ({pulled.consecutive_faults} on {obs.arm_id})"
            )

        if drift_detected:
            # Fast posterior shock decay on stale leader while preserving emerging winners
            for aid, st in table.items():
                if aid == obs.arm_id:
                    st.alpha = 1.0 + 0.35 * (st.alpha - 1.0)
                    st.beta = 1.0 + 0.35 * (st.beta - 1.0) + 2.5
                    st.discounted_pulls *= 0.40
                    st.discounted_reward *= 0.25
                else:
                    st.alpha = 1.0 + 0.80 * (st.alpha - 1.0)
                    st.beta = 1.0 + 0.80 * (st.beta - 1.0)
                    st.discounted_pulls *= 0.80
                    st.discounted_reward *= 0.80
            pulled.consecutive_faults = 0
            # Reset sliding window after shock decay to prevent cascading re-triggers
            self._reward_history[ckey] = [reward]
            self._last_drift_step[ckey] = self.total_updates
            evt = {
                "context_key": ckey,
                "trigger_arm": obs.arm_id,
                "reason": drift_reason,
                "timestamp": round(obs.timestamp, 3),
            }
            self.drift_events.append(evt)

        return {
            "arm_id": obs.arm_id,
            "reward": reward,
            "drift_detected": drift_detected,
            "drift_reason": drift_reason,
            "updated_stats": pulled.to_dict(),
        }

    def snapshot(self, ctx: Optional[BanditContext] = None) -> Dict[str, Any]:
        """Return a secret-free snapshot of learned arm statistics."""
        if ctx is not None:
            ckey = ctx.key()
            table = self._ensure_context(ctx)
            contexts_out = {ckey: {aid: st.to_dict() for aid, st in table.items()}}
        else:
            contexts_out = {
                ckey: {aid: st.to_dict() for aid, st in tbl.items()}
                for ckey, tbl in self._contexts.items()
            }
        return {
            "schema": "kdn.bandit.state.v1",
            "algorithm": self.algorithm,
            "discount_gamma": self.discount_gamma,
            "ucb_c": self.ucb_c,
            "exploration_floor": self.exploration_floor,
            "drift_threshold": self.drift_threshold,
            "total_selections": self.total_selections,
            "total_updates": self.total_updates,
            "drift_events_count": len(self.drift_events),
            "contexts": contexts_out,
        }


def _canonical_bandit_bytes(state_body: Dict[str, Any]) -> bytes:
    cleaned = {k: v for k, v in state_body.items() if k != "hmac_sha256"}
    return json.dumps(cleaned, sort_keys=True, separators=(",", ":")).encode("utf-8")


def seal_bandit_state(
    router: ContextualBanditRouter,
    hmac_key: bytes = DEFAULT_BANDIT_HMAC_KEY,
    ctx: Optional[BanditContext] = None,
) -> Dict[str, Any]:
    """Export and HMAC-SHA256 sign portable bandit priors (zero PII/IPs)."""
    snap = router.snapshot(ctx=ctx)
    sig = hmac.new(hmac_key, _canonical_bandit_bytes(snap), hashlib.sha256).hexdigest()
    snap["hmac_sha256"] = sig
    return snap


def verify_bandit_state(
    signed_state: Dict[str, Any],
    hmac_key: bytes = DEFAULT_BANDIT_HMAC_KEY,
) -> bool:
    """Verify HMAC-SHA256 integrity of an exported bandit state payload."""
    provided = str(signed_state.get("hmac_sha256", ""))
    if not provided:
        return False
    expected = hmac.new(
        hmac_key, _canonical_bandit_bytes(signed_state), hashlib.sha256
    ).hexdigest()
    return hmac.compare_digest(provided, expected)


def restore_bandit_state(
    signed_state: Dict[str, Any],
    hmac_key: bytes = DEFAULT_BANDIT_HMAC_KEY,
) -> ContextualBanditRouter:
    """Verify and hydrate a ``ContextualBanditRouter`` from a signed state snapshot."""
    if not verify_bandit_state(signed_state, hmac_key=hmac_key):
        raise ValueError("Bandit state HMAC-SHA256 signature verification failed.")

    router = ContextualBanditRouter(
        algorithm=str(signed_state.get("algorithm", "discounted_thompson")),
        discount_gamma=float(signed_state.get("discount_gamma", 0.90)),
        ucb_c=float(signed_state.get("ucb_c", 1.25)),
        exploration_floor=float(signed_state.get("exploration_floor", 0.08)),
        drift_threshold=float(signed_state.get("drift_threshold", 0.28)),
    )
    router.total_selections = int(signed_state.get("total_selections", 0))
    router.total_updates = int(signed_state.get("total_updates", 0))

    raw_contexts = signed_state.get("contexts") or {}
    for ckey, arms_map in raw_contexts.items():
        restored_tbl: Dict[str, ArmStats] = {}
        for aid, st_dict in arms_map.items():
            if aid not in router.arms:
                continue
            restored_tbl[aid] = ArmStats(
                arm_id=aid,
                alpha=float(st_dict.get("alpha", 1.5)),
                beta=float(st_dict.get("beta", 1.5)),
                discounted_pulls=float(st_dict.get("discounted_pulls", 0.0)),
                discounted_reward=float(st_dict.get("discounted_reward", 0.0)),
                raw_pulls=int(st_dict.get("raw_pulls", 0)),
                raw_successes=int(st_dict.get("raw_successes", 0)),
                last_reward=float(st_dict.get("last_reward", 0.0)),
                consecutive_faults=int(st_dict.get("consecutive_faults", 0)),
            )
        router._contexts[ckey] = restored_tbl
        router._reward_history[ckey] = []
    return router


# Non-stationary censorship scenarios grounded in 2026 Iran ISP behavior
BANDIT_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "iran-evening-dpi-shift": {
        "description": "AS197207 (MCI) 19:00 Tehran peak DPI shift: ECH/SplitHTTP works in Phase 1, then active ECH+TLS drop forces pivot to FakeHTTP HLS mimicry.",
        "asn": "AS197207",
        "regime": "SNI_DPI_FILTERED",
        "time_bucket": "peak_evening",
        "phase1_best": "splithttp:ech-doh-splithttp",
        "phase2_best": "fakehttp:cdn-hls-mimicry",
        "phase1_profiles": {
            "splithttp:ech-doh-splithttp": (True, 85.0, 3200.0, 1.0, None),
            "fakehttp:cdn-hls-mimicry": (True, 155.0, 1900.0, 2.0, None),
            "hysteria2:hysteria2-gecko-brutal": (True, 140.0, 2100.0, 5.0, None),
            "quic-masque:quic-v2-grease": (False, 950.0, 0.0, 40.0, "udp_throttle"),
        },
        "phase2_profiles": {
            "splithttp:ech-doh-splithttp": (False, 1100.0, 0.0, 80.0, "ech_drop"),
            "splithttp:tls-record-split": (False, 980.0, 0.0, 70.0, "rst_injection"),
            "fakehttp:cdn-hls-mimicry": (True, 110.0, 2900.0, 1.0, None),
            "hysteria2:hysteria2-gecko-brutal": (True, 340.0, 620.0, 18.0, "udp_throttle"),
            "dns:vaydns-101b-aaaa": (True, 410.0, 65.0, 4.0, None),
        },
    },
    "irancell-cellular-udp-loss": {
        "description": "AS44244 (Irancell) 4G/5G cellular 25-35% UDP loss & TCP graylist throttling: Hysteria 2 (Gecko+Brutal) outperforms TCP carriers.",
        "asn": "AS44244",
        "regime": "SNI_DPI_FILTERED",
        "time_bucket": "peak_evening",
        "phase1_best": "quic-masque:quic-v2-grease",
        "phase2_best": "hysteria2:hysteria2-gecko-brutal",
        "phase1_profiles": {
            "quic-masque:quic-v2-grease": (True, 95.0, 2900.0, 2.0, None),
            "hysteria2:hysteria2-gecko-brutal": (True, 115.0, 2600.0, 3.0, None),
            "amneziawg-v2:amneziawg-v2-cps-udp": (True, 130.0, 2200.0, 4.0, None),
        },
        "phase2_profiles": {
            "quic-masque:quic-v2-grease": (False, 1050.0, 0.0, 38.0, "udp_throttle"),
            "splithttp:ech-doh-splithttp": (False, 900.0, 0.0, 50.0, "graylist_stall"),
            "hysteria2:hysteria2-gecko-brutal": (True, 95.0, 3400.0, 6.0, None),
            "amneziawg-v2:amneziawg-v2-cps-udp": (True, 320.0, 650.0, 28.0, "udp_throttle"),
            "anytls:anytls-padding-aggressive": (True, 340.0, 720.0, 14.0, "graylist_stall"),
        },
    },
    "tci-nin-whitelist-lockdown": {
        "description": "AS58224 (TCI) sudden international cut into NIN intranet-only whitelist: bandit pivots to FakeHTTP domestic CDN & Chinvat DNS NAT.",
        "asn": "AS58224",
        "regime": "NIN_INTRANET_ONLY",
        "time_bucket": "midnight_window",
        "phase1_best": "splithttp:tls-record-split",
        "phase2_best": "chinvat-dns:chinvat-stealth-nat",
        "phase1_profiles": {
            "splithttp:tls-record-split": (True, 90.0, 2800.0, 1.0, None),
            "chinvat-dns:chinvat-stealth-nat": (True, 420.0, 320.0, 10.0, "graylist_stall"),
        },
        "phase2_profiles": {
            "splithttp:tls-record-split": (False, 1200.0, 0.0, 100.0, "sni_blackhole"),
            "splithttp:ech-doh-splithttp": (False, 1200.0, 0.0, 100.0, "sni_blackhole"),
            "quic-masque:quic-v2-grease": (False, 1200.0, 0.0, 100.0, "sni_blackhole"),
            "fakehttp:cdn-hls-mimicry": (False, 1100.0, 0.0, 90.0, "rst_injection"),
            "chinvat-dns:chinvat-stealth-nat": (True, 145.0, 1450.0, 2.0, None),
            "dns:vaydns-101b-aaaa": (True, 390.0, 90.0, 5.0, None),
            "vaydns-noiz:vaydns-9rr-noiz-tcp53": (True, 340.0, 290.0, 6.0, None),
        },
    },
    "tls-in-tls-dpi-drift": {
        "description": "AS197207 (MCI) enables TLS-in-TLS packet-length DPI classifier mid-session: bandit detects SplitHTTP fingerprint resets and pivots to KDN-AnyTLS aggressive padding.",
        "asn": "AS197207",
        "regime": "SNI_DPI_FILTERED",
        "time_bucket": "peak_evening",
        "phase1_best": "splithttp:tls-record-split",
        "phase2_best": "anytls:anytls-padding-aggressive",
        "phase1_profiles": {
            "splithttp:tls-record-split": (True, 85.0, 3200.0, 0.5, None),
            "anytls:anytls-padding-aggressive": (True, 120.0, 2500.0, 0.8, None),
        },
        "phase2_profiles": {
            "splithttp:tls-record-split": (False, 1150.0, 0.0, 85.0, "tls_in_tls_detected"),
            "splithttp:ech-doh-splithttp": (False, 1180.0, 0.0, 90.0, "tls_in_tls_detected"),
            "quic-masque:quic-v2-grease": (False, 1100.0, 0.0, 75.0, "udp_throttle"),
            "anytls:anytls-padding-aggressive": (True, 95.0, 3100.0, 0.6, None),
            "hysteria2:hysteria2-gecko-brutal": (True, 290.0, 950.0, 9.0, "udp_throttle"),
            "shadowtls-v3:shadowtls-v3-strict-tls13": (True, 285.0, 960.0, 6.0, "graylist_stall"),
            "vaydns-noiz:vaydns-9rr-noiz-tcp53": (True, 330.0, 310.0, 7.0, "udp_throttle"),
        },
    },
    "asymmetric-upload-throttle-drift": {
        "description": "AS197207 (MCI) enforces asymmetric CDN upload throttling & fixed-padding DPI mid-session: bandit detects single-endpoint stalls and pivots to KDN-XHTTP Dual-Path.",
        "asn": "AS197207",
        "regime": "SNI_DPI_FILTERED",
        "time_bucket": "peak_evening",
        "phase1_best": "splithttp:tls-record-split",
        "phase2_best": "xhttp-dual:xhttp-dual-cdn-asymmetric",
        "phase1_profiles": {
            "splithttp:tls-record-split": (True, 84.0, 3250.0, 0.5, None),
            "xhttp-dual:xhttp-dual-cdn-asymmetric": (True, 195.0, 1550.0, 2.5, None),
        },
        "phase2_profiles": {
            "splithttp:tls-record-split": (False, 1180.0, 0.0, 88.0, "asymmetric_upload_throttle"),
            "splithttp:ech-doh-splithttp": (False, 1150.0, 0.0, 85.0, "asymmetric_upload_throttle"),
            "anytls:anytls-padding-aggressive": (False, 1120.0, 0.0, 80.0, "asymmetric_upload_throttle"),
            "quic-masque:quic-v2-grease": (False, 1080.0, 0.0, 72.0, "udp_throttle"),
            "xhttp-dual:xhttp-dual-cdn-asymmetric": (True, 92.0, 3200.0, 0.5, None),
            "hysteria2:hysteria2-gecko-brutal": (True, 300.0, 900.0, 10.0, "udp_throttle"),
            "shadowtls-v3:shadowtls-v3-strict-tls13": (True, 290.0, 940.0, 7.0, "graylist_stall"),
            "vaydns-noiz:vaydns-9rr-noiz-tcp53": (True, 340.0, 320.0, 8.0, "udp_throttle"),
        },
    },
    "shatel-quic-throttle-recovery": {
        "description": "AS31549 (Shatel) fixed-line QUIC UDP:443 throttling mid-session: drift detector triggers pivot to SplitHTTP TLS record splitting.",
        "asn": "AS31549",
        "regime": "SNI_DPI_FILTERED",
        "time_bucket": "daytime",
        "phase1_best": "quic-masque:quic-v2-grease",
        "phase2_best": "splithttp:tls-record-split",
        "phase1_profiles": {
            "quic-masque:quic-v2-grease": (True, 72.0, 3600.0, 0.5, None),
            "splithttp:tls-record-split": (True, 420.0, 480.0, 10.0, "graylist_stall"),
        },
        "phase2_profiles": {
            "quic-masque:quic-v2-grease": (False, 1100.0, 0.0, 65.0, "udp_throttle"),
            "amneziawg-v2:amneziawg-v2-cps-udp": (False, 990.0, 0.0, 55.0, "udp_throttle"),
            "splithttp:tls-record-split": (True, 92.0, 3100.0, 0.8, None),
            "fakehttp:cdn-hls-mimicry": (True, 360.0, 720.0, 12.0, "graylist_stall"),
            "xhttp-dual:xhttp-dual-cdn-asymmetric": (True, 295.0, 920.0, 6.0, "graylist_stall"),
            "shadowtls-v3:shadowtls-v3-strict-tls13": (True, 290.0, 950.0, 6.0, "graylist_stall"),
            "vaydns-noiz:vaydns-9rr-noiz-tcp53": (True, 355.0, 300.0, 9.0, "udp_throttle"),
        },
    },
    "active-probe-tls-downgrade-drift": {
        "description": "AS197207 (MCI) activates active-probe cert inspection & TLS 1.2 downgrade MITM mid-session: bandit detects resets and pivots to KDN-ShadowTLS v3 strict TLS 1.3.",
        "asn": "AS197207",
        "regime": "SNI_DPI_FILTERED",
        "time_bucket": "peak_evening",
        "phase1_best": "anytls:anytls-padding-aggressive",
        "phase2_best": "shadowtls-v3:shadowtls-v3-strict-tls13",
        "phase1_profiles": {
            "anytls:anytls-padding-aggressive": (True, 86.0, 3200.0, 0.5, None),
            "shadowtls-v3:shadowtls-v3-strict-tls13": (True, 112.0, 2700.0, 0.6, None),
        },
        "phase2_profiles": {
            "anytls:anytls-padding-aggressive": (False, 1160.0, 0.0, 88.0, "active_probe_detected"),
            "splithttp:tls-record-split": (False, 1180.0, 0.0, 90.0, "active_probe_detected"),
            "splithttp:ech-doh-splithttp": (False, 1140.0, 0.0, 82.0, "tls_downgrade_attack"),
            "xhttp-dual:xhttp-dual-cdn-asymmetric": (False, 1120.0, 0.0, 80.0, "active_probe_detected"),
            "quic-masque:quic-v2-grease": (False, 1080.0, 0.0, 74.0, "udp_throttle"),
            "shadowtls-v3:shadowtls-v3-strict-tls13": (True, 90.0, 3150.0, 0.4, None),
            "hysteria2:hysteria2-gecko-brutal": (True, 305.0, 880.0, 10.0, "udp_throttle"),
            "fakehttp:cdn-hls-mimicry": (True, 330.0, 820.0, 10.0, "graylist_stall"),
            "vaydns-noiz:vaydns-9rr-noiz-tcp53": (True, 350.0, 310.0, 8.0, "udp_throttle"),
        },
    },
    "dns-only-rr-block-udp53-drift": {
        "description": "AS197207 (MCI) DNS-only blackout blocks TXT RRs, sinkholes CAA to 10.10.34.34, and drops UDP/53: bandit pivots to KDN-VayDNS v2 / NoizDNS + Soar TCP/53.",
        "asn": "AS197207",
        "regime": "DNS_ONLY_SURVIVAL",
        "time_bucket": "peak_evening",
        "phase1_best": "dns:vaydns-101b-aaaa",
        "phase2_best": "vaydns-noiz:vaydns-9rr-noiz-tcp53",
        "phase1_profiles": {
            "dns:vaydns-101b-aaaa": (True, 115.0, 460.0, 1.0, None),
            "vaydns-noiz:vaydns-9rr-noiz-tcp53": (True, 145.0, 390.0, 1.2, None),
        },
        "phase2_profiles": {
            "dns:vaydns-101b-aaaa": (False, 1320.0, 0.0, 92.0, "dns_rr_type_blocked"),
            "chinvat-dns:chinvat-stealth-nat": (False, 1260.0, 0.0, 88.0, "udp53_blackout"),
            "fakehttp:cdn-hls-mimicry": (False, 1220.0, 0.0, 85.0, "sni_blackhole"),
            "splithttp:tls-record-split": (False, 1200.0, 0.0, 85.0, "rst_injection"),
            "splithttp:ech-doh-splithttp": (False, 1180.0, 0.0, 84.0, "ech_drop"),
            "quic-masque:quic-v2-grease": (False, 1150.0, 0.0, 80.0, "udp_throttle"),
            "anytls:anytls-padding-aggressive": (False, 1190.0, 0.0, 82.0, "sni_blackhole"),
            "xhttp-dual:xhttp-dual-cdn-asymmetric": (False, 1210.0, 0.0, 84.0, "sni_blackhole"),
            "shadowtls-v3:shadowtls-v3-strict-tls13": (False, 1230.0, 0.0, 86.0, "sni_blackhole"),
            "hysteria2:hysteria2-gecko-brutal": (False, 1170.0, 0.0, 82.0, "udp_throttle"),
            "vaydns-noiz:vaydns-9rr-noiz-tcp53": (True, 128.0, 420.0, 0.6, None),
        },
    },
}


def run_bandit_select(
    *,
    asn: str = "AS197207",
    regime: str = "SNI_DPI_FILTERED",
    time_bucket: str = "peak_evening",
    target_os: str = "linux",
    algorithm: str = "discounted_thompson",
    discount_gamma: float = 0.96,
    seed: int = 2340,
    hmac_key: bytes = DEFAULT_BANDIT_HMAC_KEY,
) -> Dict[str, Any]:
    """Perform a single contextual bandit arm selection with OS runtime plan & signed state."""
    t0 = time.perf_counter()
    ctx = BanditContext(
        asn=asn,
        regime=regime,
        time_bucket=time_bucket,
        target_os=target_os,
    )
    router = ContextualBanditRouter(
        algorithm=algorithm,
        discount_gamma=discount_gamma,
        seed=seed,
    )
    decision = router.select_arm(ctx)
    spec = ARM_BY_ID[decision["arm_id"]]
    runtime_plan = build_bandit_runtime_plan(spec, target_os=target_os)
    signed_state = seal_bandit_state(router, hmac_key=hmac_key, ctx=ctx)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        "passed": True,
        "mode": "select",
        "elapsed_ms": elapsed_ms,
        "algorithm": algorithm,
        "context": ctx.to_dict(),
        "selection": decision,
        "runtime_plan": runtime_plan,
        "signature_verified": verify_bandit_state(signed_state, hmac_key=hmac_key),
        "signed_state": signed_state,
    }


async def run_live_bandit_simulation(
    *,
    scenario: str = "iran-evening-dpi-shift",
    algorithm: str = "discounted_thompson",
    rounds_per_phase: int = 36,
    discount_gamma: float = 0.96,
    target_os: str = "linux",
    seed: int = 2340,
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
    hmac_key: bytes = DEFAULT_BANDIT_HMAC_KEY,
) -> Dict[str, Any]:
    """Run a 2-phase non-stationary censorship shift simulation and verify bandit adaptation."""
    t0 = time.perf_counter()
    sc_key = scenario if scenario in BANDIT_SCENARIOS else "iran-evening-dpi-shift"
    sc = BANDIT_SCENARIOS[sc_key]
    rounds = max(6, min(60, int(rounds_per_phase)))

    ctx = BanditContext(
        asn=sc["asn"],
        regime=sc["regime"],
        time_bucket=sc["time_bucket"],
        target_os=target_os,
    )
    router = ContextualBanditRouter(
        algorithm=algorithm,
        discount_gamma=discount_gamma,
        exploration_floor=0.08,
        drift_threshold=0.30,
        drift_window=5,
        seed=seed,
    )
    sim_rng = random.Random(seed + 77)

    def _simulate_outcome(
        arm_id: str, profiles: Dict[str, Tuple[bool, float, float, float, Optional[str]]]
    ) -> BanditObservation:
        if arm_id in profiles:
            ok, rtt, tp, loss, fault = profiles[arm_id]
        else:
            ok, rtt, tp, loss, fault = (False, 980.0, 0.0, 60.0, "sni_blackhole")
        jitter = sim_rng.uniform(-12.0, 12.0)
        return BanditObservation(
            arm_id=arm_id,
            success=ok,
            rtt_ms=max(20.0, rtt + jitter),
            throughput_kbps=max(0.0, tp + sim_rng.uniform(-80.0, 80.0)) if ok else 0.0,
            packet_loss_pct=max(0.0, loss),
            dpi_fault=fault,
        )

    phase1_rewards: List[float] = []
    phase2_rewards: List[float] = []
    phase2_arm_counts: Dict[str, int] = {}
    phase1_leader = ""

    # Phase 1: pre-shift environment
    for step_idx in range(rounds):
        sel = router.select_arm(ctx, force_explore=(step_idx < 3))
        obs = _simulate_outcome(sel["arm_id"], sc["phase1_profiles"])
        upd = router.update(ctx, obs, is_exploration=sel['exploration_triggered'])
        phase1_rewards.append(upd["reward"])
    phase1_snap = router.select_arm(ctx, force_explore=False)
    phase1_leader = phase1_snap["rankings"][0]["arm_id"]

    # Phase 2: abrupt censorship regime shift
    drift_triggered_in_phase2 = False
    for step_idx in range(rounds):
        sel = router.select_arm(ctx, force_explore=False)
        obs = _simulate_outcome(sel["arm_id"], sc["phase2_profiles"])
        upd = router.update(ctx, obs, is_exploration=sel['exploration_triggered'])
        phase2_rewards.append(upd["reward"])
        phase2_arm_counts[sel["arm_id"]] = phase2_arm_counts.get(sel["arm_id"], 0) + 1
        if upd["drift_detected"]:
            drift_triggered_in_phase2 = True

    final_sel = router.select_arm(ctx, force_explore=False)
    # Deterministic argmax by posterior_mean for reporting the converged winner
    table = router._ensure_context(ctx)
    ranked_by_mean = sorted(
        table.values(),
        key=lambda st: (
            st.ucb_mean if algorithm == "discounted_ucb1" and st.raw_pulls > 0 else st.posterior_mean
        ),
        reverse=True,
    )
    final_winner_id = ranked_by_mean[0].arm_id
    final_winner_spec = ARM_BY_ID[final_winner_id]
    final_winner_mean = round(ranked_by_mean[0].posterior_mean, 4)

    # Signed state export + tamper check
    signed_state = seal_bandit_state(router, hmac_key=hmac_key, ctx=ctx)
    sig_ok = verify_bandit_state(signed_state, hmac_key=hmac_key)
    tampered = json.loads(json.dumps(signed_state))
    tampered["total_updates"] = int(tampered["total_updates"]) + 999
    tamper_rejected = not verify_bandit_state(tampered, hmac_key=hmac_key)

    runtime_plan = build_bandit_runtime_plan(final_winner_spec, target_os=target_os)

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        from .policy_controller import AutonomousPolicyController, CensorshipSignal

        ctrl = AutonomousPolicyController()
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                signal_type="bandit_arm_selected",
                details={
                    "arm_id": final_winner_id,
                    "carrier": final_winner_spec.carrier,
                    "evasion_strategy": final_winner_spec.evasion_strategy,
                    "algorithm": algorithm,
                    "asn": ctx.asn,
                    "time_bucket": ctx.time_bucket,
                    "posterior_mean": final_winner_mean,
                    "drift_events": len(router.drift_events),
                    "passed": True,
                },
            )
        )

    events_published: List[str] = []
    if event_bus is not None:
        if router.drift_events:
            event_bus.publish(
                {
                    "event_type": "BANDIT_DRIFT_DETECTED",
                    "scenario": sc_key,
                    "context_key": ctx.key(),
                    "drift_events": len(router.drift_events),
                }
            )
            events_published.append("BANDIT_DRIFT_DETECTED")
        event_bus.publish(
            {
                "event_type": "BANDIT_ARM_SELECTED",
                "scenario": sc_key,
                "algorithm": algorithm,
                "winning_arm": final_winner_id,
                "carrier": final_winner_spec.carrier,
                "evasion_strategy": final_winner_spec.evasion_strategy,
                "posterior_mean": final_winner_mean,
            }
        )
        events_published.append("BANDIT_ARM_SELECTED")

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    tail_n = max(4, rounds // 3)
    phase2_tail_reward = round(sum(phase2_rewards[-tail_n:]) / tail_n, 4)

    passed = bool(
        sig_ok
        and tamper_rejected
        and final_winner_id == sc["phase2_best"]
        and phase2_tail_reward >= 0.45
        and final_winner_mean >= 0.70
    )

    return {
        "passed": passed,
        "mode": "simulate",
        "scenario": sc_key,
        "description": sc["description"],
        "algorithm": algorithm,
        "discount_gamma": discount_gamma,
        "elapsed_ms": elapsed_ms,
        "context": ctx.to_dict(),
        "rounds_per_phase": rounds,
        "phase1_leader": phase1_leader,
        "expected_phase2_best": sc["phase2_best"],
        "final_winning_arm": final_winner_id,
        "final_carrier": final_winner_spec.carrier,
        "final_evasion_strategy": final_winner_spec.evasion_strategy,
        "final_posterior_mean": final_winner_mean,
        "phase1_avg_reward": round(sum(phase1_rewards) / len(phase1_rewards), 4),
        "phase2_tail_avg_reward": phase2_tail_reward,
        "drift_detected": len(router.drift_events) > 0,
        "drift_events": router.drift_events,
        "phase2_arm_pulls": phase2_arm_counts,
        "top_arms": [st.to_dict() for st in ranked_by_mean[:4]],
        "selection_sample": final_sel,
        "runtime_plan": runtime_plan,
        "signature_verified": sig_ok,
        "tamper_rejected": tamper_rejected,
        "policy_handoff": policy_handoff,
        "events_published": events_published,
    }
