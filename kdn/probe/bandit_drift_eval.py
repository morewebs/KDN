"""
Project KDN v2.51.0 — Controlled Non-Stationary Censorship Drift & Baseline Evaluator
(`kdn.probe.bandit_drift_eval`)
=====================================================================================

Provides a deterministic, reproducible benchmark comparing 6 transport-selection
policies under abrupt multi-phase censorship regime shifts (modeled on real
Iranian ISP / NIN censorship transitions):

  - Phase 1 (Clean / Light SNI):       `xray-reality` optimal
  - Phase 2 (10-Packet Graylist):      `xray-reality` degrades -> `hysteria2` optimal
  - Phase 3 (Cellular UDP/443 Block):  `hysteria2` collapses -> `singbox-shadowtls` optimal
  - Phase 4 (Severe NIN Outage):       TCP/UDP 443 collapse -> `vaydns-fallback` optimal

Uses Common Random Numbers (identical per-step Bernoulli/goodput realizations
for every policy) to eliminate Monte Carlo variance bias, strictly tags all
outputs `evidence_type = "controlled_drift_benchmark"` (never mixed into
production `SQLiteOutcomeStore`), and synthesizes a publication-ready LaTeX
`\begin{table}` snippet.
"""

from __future__ import annotations

import math
import random
from typing import Any, Dict, List, Tuple


DEFAULT_ARMS: Tuple[str, ...] = (
    "xray-reality",
    "hysteria2-brutal",
    "singbox-shadowtls",
    "vaydns-fallback",
)

# 4-phase censor-drift schedule: (phase_name, {arm: (success_prob, mean_goodput_norm)})
DEFAULT_DRIFT_PHASES: List[Tuple[str, Dict[str, Tuple[float, float]]]] = [
    (
        "phase1_clean_reality",
        {
            "xray-reality": (0.95, 0.95),
            "hysteria2-brutal": (0.80, 0.85),
            "singbox-shadowtls": (0.76, 0.78),
            "vaydns-fallback": (0.45, 0.25),
        },
    ),
    (
        "phase2_sni_graylist_stall",
        {
            "xray-reality": (0.12, 0.10),
            "hysteria2-brutal": (0.92, 0.90),
            "singbox-shadowtls": (0.70, 0.72),
            "vaydns-fallback": (0.50, 0.28),
        },
    ),
    (
        "phase3_cellular_udp443_throttle",
        {
            "xray-reality": (0.15, 0.12),
            "hysteria2-brutal": (0.08, 0.05),
            "singbox-shadowtls": (0.93, 0.88),
            "vaydns-fallback": (0.52, 0.30),
        },
    ),
    (
        "phase4_severe_nin_outage",
        {
            "xray-reality": (0.04, 0.04),
            "hysteria2-brutal": (0.03, 0.03),
            "singbox-shadowtls": (0.06, 0.05),
            "vaydns-fallback": (0.86, 0.45),
        },
    ),
]


def _generate_common_trace(
    steps_per_phase: int,
    seed: int,
) -> Tuple[List[Dict[str, float]], List[str]]:
    """Pre-generate per-step rewards for all arms so every policy sees identical realizations."""
    rng = random.Random(seed)
    trace: List[Dict[str, float]] = []
    optimal_arms: List[str] = []
    for _phase_name, arm_params in DEFAULT_DRIFT_PHASES:
        best_arm = max(
            arm_params.keys(),
            key=lambda a: arm_params[a][0] * (0.7 + 0.3 * arm_params[a][1]),
        )
        for _ in range(steps_per_phase):
            row: Dict[str, float] = {}
            for arm, (p_ok, gp_norm) in arm_params.items():
                if rng.random() < p_ok:
                    jitter = rng.uniform(-0.04, 0.04)
                    row[arm] = max(0.05, min(1.0, round(0.7 + 0.3 * gp_norm + jitter, 4)))
                else:
                    row[arm] = 0.0
            trace.append(row)
            optimal_arms.append(best_arm)
    return trace, optimal_arms


def _measure_recovery_steps(
    chosen_arms: List[str],
    optimal_arms: List[str],
    steps_per_phase: int,
    num_phases: int,
) -> float:
    """Mean steps after each regime shift until the policy picks the new optimal arm 3 times in a 5-step window."""
    recoveries: List[int] = []
    for p_idx in range(1, num_phases):
        start = p_idx * steps_per_phase
        end = start + steps_per_phase
        target = optimal_arms[start]
        found_step = steps_per_phase
        for offset in range(steps_per_phase):
            window = chosen_arms[start + offset : min(end, start + offset + 5)]
            if sum(1 for a in window if a == target) >= 3:
                found_step = offset + 1
                break
        recoveries.append(found_step)
    return round(sum(recoveries) / max(1, len(recoveries)), 2)


def _render_latex_table(policy_stats: Dict[str, Dict[str, Any]], total_steps: int) -> str:
    rows = []
    for name, st in policy_stats.items():
        clean = name.replace("_", "\\_")
        rows.append(
            f"  \\texttt{{{clean}}} & {st['total_reward']:.2f} & {st['regret_vs_oracle']:.2f} "
            f"& {st['completion_rate']*100:.1f}\\% & {st['mean_shift_recovery_steps']:.1f} \\\\"
        )
    body = "\n".join(rows)
    return (
        "\\begin{table}[t]\n"
        "\\centering\n"
        f"\\caption{{Transport Selection Policies Under 4-Phase Non-Stationary Censor Drift ({total_steps} steps, CRN).}}\n"
        "\\label{tab:bandit-drift}\n"
        "\\begin{tabular}{lcccc}\n"
        "\\toprule\n"
        "\\textbf{Policy} & \\textbf{Reward} & \\textbf{Regret} & \\textbf{Completion} & \\textbf{Recovery (steps)} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table}\n"
    )


def run_bandit_drift_eval(
    steps_per_phase: int = 50,
    gamma: float = 0.92,
    epsilon: float = 0.10,
    seed: int = 2026,
) -> Dict[str, Any]:
    """Run all 6 policies across the 4-phase censor-drift trace and compute comparative metrics."""
    steps_per_phase = max(15, int(steps_per_phase))
    trace, optimal_arms = _generate_common_trace(steps_per_phase=steps_per_phase, seed=seed)
    total_steps = len(trace)
    arms = list(DEFAULT_ARMS)

    oracle_reward = sum(trace[t][optimal_arms[t]] for t in range(total_steps))

    def _summarize(chosen: List[str], rewards: List[float]) -> Dict[str, Any]:
        tot = round(sum(rewards), 4)
        comp = round(sum(1 for r in rewards if r > 0.0) / total_steps, 4)
        rec = _measure_recovery_steps(chosen, optimal_arms, steps_per_phase, len(DEFAULT_DRIFT_PHASES))
        return {
            "total_reward": tot,
            "regret_vs_oracle": round(max(0.0, oracle_reward - tot), 4),
            "completion_rate": comp,
            "mean_shift_recovery_steps": rec,
        }

    # 1. Static Best-Initial
    c_static = ["xray-reality"] * total_steps
    r_static = [trace[t]["xray-reality"] for t in range(total_steps)]

    # 2. Round-Robin
    c_rr = [arms[t % len(arms)] for t in range(total_steps)]
    r_rr = [trace[t][c_rr[t]] for t in range(total_steps)]

    # 3. Epsilon-Greedy (stationary)
    rng_eg = random.Random(seed + 1)
    eg_n = {a: 0.0 for a in arms}
    eg_s = {a: 0.0 for a in arms}
    c_eg: List[str] = []
    r_eg: List[float] = []
    for t in range(total_steps):
        unseen = [a for a in arms if eg_n[a] == 0]
        if unseen:
            arm = unseen[0]
        elif rng_eg.random() < epsilon:
            arm = rng_eg.choice(arms)
        else:
            arm = max(arms, key=lambda a: eg_s[a] / eg_n[a])
        rw = trace[t][arm]
        eg_n[arm] += 1.0
        eg_s[arm] += rw
        c_eg.append(arm)
        r_eg.append(rw)

    # 4. Stationary UCB1
    u_n = {a: 0.0 for a in arms}
    u_s = {a: 0.0 for a in arms}
    c_u: List[str] = []
    r_u: List[float] = []
    for t in range(total_steps):
        unseen = [a for a in arms if u_n[a] == 0]
        if unseen:
            arm = unseen[0]
        else:
            arm = max(arms, key=lambda a: (u_s[a] / u_n[a]) + math.sqrt(2.0 * math.log(t + 1) / u_n[a]))
        rw = trace[t][arm]
        u_n[arm] += 1.0
        u_s[arm] += rw
        c_u.append(arm)
        r_u.append(rw)

    # 5. KDN Discounted UCB (D-UCB)
    du_n = {a: 0.0 for a in arms}
    du_s = {a: 0.0 for a in arms}
    c_du: List[str] = []
    r_du: List[float] = []
    for t in range(total_steps):
        unseen = [a for a in arms if du_n[a] < 1e-6]
        if unseen:
            arm = unseen[0]
        else:
            nt = sum(du_n.values())
            arm = max(
                arms,
                key=lambda a: (du_s[a] / du_n[a]) + math.sqrt(0.25 * math.log(max(2.0, nt)) / du_n[a]),
            )
        rw = trace[t][arm]
        for a in arms:
            du_n[a] *= gamma
            du_s[a] *= gamma
        du_n[arm] += 1.0
        du_s[arm] += rw
        c_du.append(arm)
        r_du.append(rw)

    # 6. KDN Discounted Thompson Sampling (D-TS)
    rng_ts = random.Random(seed + 2)
    ts_alpha = {a: 1.0 for a in arms}
    ts_beta = {a: 1.0 for a in arms}
    c_ts: List[str] = []
    r_ts: List[float] = []
    for t in range(total_steps):
        arm = max(arms, key=lambda a: rng_ts.betavariate(ts_alpha[a], ts_beta[a]))
        rw = trace[t][arm]
        for a in arms:
            ts_alpha[a] = 1.0 + gamma * (ts_alpha[a] - 1.0)
            ts_beta[a] = 1.0 + gamma * (ts_beta[a] - 1.0)
        ts_alpha[arm] += rw
        ts_beta[arm] += max(0.0, 1.0 - rw)
        c_ts.append(arm)
        r_ts.append(rw)

    policies = {
        "static_best_initial": _summarize(c_static, r_static),
        "round_robin": _summarize(c_rr, r_rr),
        "epsilon_greedy": _summarize(c_eg, r_eg),
        "stationary_ucb1": _summarize(c_u, r_u),
        "kdn_discounted_ucb": _summarize(c_du, r_du),
        "kdn_discounted_thompson": _summarize(c_ts, r_ts),
    }
    best_policy = min(policies.keys(), key=lambda p: policies[p]["regret_vs_oracle"])

    return {
        "ok": True,
        "evidence_type": "controlled_drift_benchmark",
        "seed": seed,
        "steps_per_phase": steps_per_phase,
        "total_steps": total_steps,
        "gamma": gamma,
        "phases": [p[0] for p in DEFAULT_DRIFT_PHASES],
        "oracle_reward": round(oracle_reward, 4),
        "best_policy": best_policy,
        "policies": policies,
        "latex_table": _render_latex_table(policies, total_steps),
    }


__all__ = [
    "DEFAULT_ARMS",
    "DEFAULT_DRIFT_PHASES",
    "run_bandit_drift_eval",
]
