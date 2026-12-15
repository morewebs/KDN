"""
Project KDN v2.54.0 — Offline Multi-ISP Field Report Comparator & Paper Table Synthesizer
(`kdn.probe.isp_report_comparator`)
=========================================================================================

Verifies SHA-256 integrity of sanitized `kdn_isp_report_*.json` field bundles
collected across multiple ISPs (Windows, Linux, Rooted Android `su`), enforces
strict `evidence_type == "live_isp_measurement"` provenance for paper tables,
replays real empirical endpoint traces across selection policies (`round_robin`,
`stationary_ucb1`, `kdn_discounted_ucb` vs. `oracle_best_arm`), and synthesizes
both Markdown and LaTeX tables ready for `/supervised` Workbench and manuscript use.
"""

from __future__ import annotations

import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


def verify_isp_report_sha256(report: Dict[str, Any]) -> bool:
    recorded_hash = report.get("report_sha256")
    if not recorded_hash or not isinstance(recorded_hash, str):
        return False
    clone = {k: v for k, v in report.items() if k != "report_sha256"}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest() == recorded_hash


def sign_isp_report(report: Dict[str, Any]) -> Dict[str, Any]:
    clone = {k: v for k, v in report.items() if k != "report_sha256"}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":")).encode("utf-8")
    signed = dict(clone)
    signed["report_sha256"] = hashlib.sha256(canonical).hexdigest()
    return signed


def _trial_reward(trial: Dict[str, Any]) -> float:
    if not trial.get("authenticated_handshake") or not trial.get("transfer_completed") or trial.get("stalled"):
        return 0.0
    gp = min(1.0, float(trial.get("goodput_mbps", 0.0)) / 10.0)
    ttfb_pen = min(0.3, float(trial.get("ttfb_ms", 500.0)) / 2000.0)
    return max(0.1, round(0.7 + 0.3 * gp - ttfb_pen, 4))


def evaluate_empirical_policies(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Replay empirical endpoint benchmark trials chronologically across ISPs to
    compare `round_robin`, `stationary_ucb1`, and `kdn_discounted_ucb` against
    `oracle_best_arm`.
    """
    by_round: Dict[Tuple[str, int], Dict[str, Dict[str, Any]]] = defaultdict(dict)
    arms_set = set()
    for rep in reports:
        isp = str(rep.get("meta", {}).get("isp_label", "unknown"))
        for b in rep.get("endpoint_benchmarks", []) or []:
            eid = str(b["endpoint_id"])
            rnd = int(b.get("round", 1))
            by_round[(isp, rnd)][eid] = b
            arms_set.add(eid)

    arms = sorted(arms_set)
    steps = [by_round[k] for k in sorted(by_round.keys()) if len(by_round[k]) >= 2]
    if not steps or len(arms) < 2:
        return {"available": False, "reason": "need_at_least_2_endpoints_with_empirical_trials"}

    oracle_total = sum(max(_trial_reward(row) for row in step.values()) for step in steps)

    # 1. Round-Robin
    rr_total = 0.0
    for i, step in enumerate(steps):
        cand = [a for a in arms if a in step]
        chosen = cand[i % len(cand)]
        rr_total += _trial_reward(step[chosen])

    # 2. Stationary UCB1
    ucb_n = {a: 0.0 for a in arms}
    ucb_sum = {a: 0.0 for a in arms}
    ucb_total = 0.0
    for t, step in enumerate(steps, start=1):
        cand = [a for a in arms if a in step]
        unseen = [a for a in cand if ucb_n[a] == 0]
        if unseen:
            chosen = unseen[0]
        else:
            chosen = max(
                cand,
                key=lambda a: (ucb_sum[a] / ucb_n[a]) + math.sqrt(2.0 * math.log(t) / ucb_n[a]),
            )
        r = _trial_reward(step[chosen])
        ucb_n[chosen] += 1.0
        ucb_sum[chosen] += r
        ucb_total += r

    # 3. KDN Discounted UCB (gamma = 0.85)
    gamma = 0.85
    ducb_n = {a: 0.0 for a in arms}
    ducb_sum = {a: 0.0 for a in arms}
    ducb_total = 0.0
    for t, step in enumerate(steps, start=1):
        cand = [a for a in arms if a in step]
        unseen = [a for a in cand if ducb_n[a] < 1e-6]
        if unseen:
            chosen = unseen[0]
        else:
            nt = sum(ducb_n[a] for a in cand)
            chosen = max(
                cand,
                key=lambda a: (ducb_sum[a] / ducb_n[a])
                + math.sqrt(1.5 * math.log(max(2.0, nt)) / ducb_n[a]),
            )
        r = _trial_reward(step[chosen])
        for a in arms:
            ducb_n[a] *= gamma
            ducb_sum[a] *= gamma
        ducb_n[chosen] += 1.0
        ducb_sum[chosen] += r
        ducb_total += r

    return {
        "available": True,
        "num_steps": len(steps),
        "arms": arms,
        "oracle_reward": round(oracle_total, 4),
        "policies": {
            "round_robin": {
                "total_reward": round(rr_total, 4),
                "regret_vs_oracle": round(oracle_total - rr_total, 4),
            },
            "stationary_ucb1": {
                "total_reward": round(ucb_total, 4),
                "regret_vs_oracle": round(oracle_total - ucb_total, 4),
            },
            "kdn_discounted_ucb": {
                "total_reward": round(ducb_total, 4),
                "regret_vs_oracle": round(oracle_total - ducb_total, 4),
            },
        },
    }


def render_comparison_latex(rows: List[Dict[str, Any]]) -> str:
    if not rows:
        return "% No verified ISP reports available\n"
    tex_rows = []
    for r in rows:
        isp = str(r["isp_label"]).replace("_", "\\_")
        regime = str(r["inferred_regime"]).replace("_", "\\_")
        tex_rows.append(
            f"  {isp} & {r['dns_udp_ok']}/{r['dns_udp_total']} ({r['dns_sinkhole_hits']}) "
            f"& {r['tls_normal_ok']}/{r['tls_normal_total']} "
            f"& {r['tls_rst_hits']}/{r['tls_blackhole_hits']} "
            f"& {r['sni_split_rescues']} "
            f"& {r['quic_ok']}/{r['quic_total']} "
            f"& \\texttt{{{regime}}} \\\\"
        )
    body = "\n".join(tex_rows)
    return (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        "\\caption{Cross-ISP Live Censorship \\& DPI Measurements Collected via KDN Field Study Harness.}\n"
        "\\label{tab:isp-measurements}\n"
        "\\begin{tabular}{lcccccl}\n"
        "\\toprule\n"
        "\\textbf{ISP} & \\textbf{UDP/53 OK (Sink)} & \\textbf{TLS OK} & \\textbf{RST / BH} & \\textbf{Split Rescue} & \\textbf{QUIC OK} & \\textbf{Inferred Regime} \\\\\n"
        "\\midrule\n"
        f"{body}\n"
        "\\bottomrule\n"
        "\\end{tabular}\n"
        "\\end{table*}\n"
    )


def render_comparison_markdown(rows: List[Dict[str, Any]], policy_eval: Dict[str, Any]) -> str:
    lines = [
        "| ISP | Tag | Evidence | UDP/53 OK | Sinkholes | TLS OK | RST / BH | Split Rescue | QUIC OK | Regime |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for r in rows:
        lines.append(
            f"| `{r['isp_label']}` | `{r['run_tag']}` | `{r['evidence_type']}` | "
            f"{r['dns_udp_ok']}/{r['dns_udp_total']} | {r['dns_sinkhole_hits']} | "
            f"{r['tls_normal_ok']}/{r['tls_normal_total']} | "
            f"{r['tls_rst_hits']}/{r['tls_blackhole_hits']} | {r['sni_split_rescues']} | "
            f"{r['quic_ok']}/{r['quic_total']} | `{r['inferred_regime']}` |"
        )
    if policy_eval.get("available"):
        lines.extend([
            "",
            "| Policy | Total Reward | Regret vs. Oracle |",
            "| :--- | ---: | ---: |",
        ])
        for pname, stats in policy_eval["policies"].items():
            lines.append(f"| `{pname}` | {stats['total_reward']} | {stats['regret_vs_oracle']} |")
    return "\n".join(lines) + "\n"


def compare_isp_reports(
    reports: List[Dict[str, Any]],
    require_live_evidence: bool = True,
) -> Dict[str, Any]:
    """
    Validate SHA-256 integrity and provenance of a list of ISP field reports,
    returning normalized cross-ISP comparison rows, empirical policy replay,
    and publication-ready LaTeX + Markdown tables.
    """
    verified: List[Dict[str, Any]] = []
    rejected: List[Dict[str, str]] = []

    for idx, rep in enumerate(reports):
        label = str(rep.get("meta", {}).get("isp_label", f"report_{idx}"))
        if not isinstance(rep, dict) or "meta" not in rep or "summary" not in rep:
            rejected.append({"label": label, "reason": "missing_meta_or_summary"})
            continue
        if not verify_isp_report_sha256(rep):
            rejected.append({"label": label, "reason": "sha256_mismatch"})
            continue
        ev = str(rep["meta"].get("evidence_type", "unknown"))
        if require_live_evidence and ev != "live_isp_measurement":
            rejected.append({"label": label, "reason": f"non_live_evidence({ev})"})
            continue
        verified.append(rep)

    rows: List[Dict[str, Any]] = []
    for rep in verified:
        m = rep["meta"]
        s = rep["summary"]
        rows.append(
            {
                "isp_label": str(m.get("isp_label", "unknown")),
                "run_tag": str(m.get("run_tag", "default")),
                "evidence_type": str(m.get("evidence_type", "unknown")),
                "dns_udp_ok": int(s.get("dns_udp_ok", 0)),
                "dns_udp_total": int(s.get("dns_udp_total", 0)),
                "dns_sinkhole_hits": int(s.get("dns_sinkhole_hits", 0)),
                "tls_normal_ok": int(s.get("tls_normal_ok", 0)),
                "tls_normal_total": int(s.get("tls_normal_total", 0)),
                "tls_rst_hits": int(s.get("tls_rst_hits", 0)),
                "tls_blackhole_hits": int(s.get("tls_blackhole_hits", 0)),
                "sni_split_rescues": int(s.get("sni_split_rescues", 0)),
                "quic_ok": int(s.get("quic_ok", 0)),
                "quic_total": int(s.get("quic_total", 0)),
                "inferred_regime": str(s.get("inferred_regime", "UNKNOWN")),
                "report_sha256_short": str(rep.get("report_sha256", ""))[:12],
            }
        )

    policy_eval = evaluate_empirical_policies(verified)
    latex_table = render_comparison_latex(rows)
    markdown_table = render_comparison_markdown(rows, policy_eval)

    return {
        "ok": True,
        "require_live_evidence": require_live_evidence,
        "verified_count": len(verified),
        "rejected_count": len(rejected),
        "rejected": rejected,
        "rows": rows,
        "policy_evaluation": policy_eval,
        "latex_table": latex_table,
        "markdown_table": markdown_table,
    }


def compare_isp_reports_dir(
    reports_dir: Path,
    require_live_evidence: bool = True,
) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    parse_errors: List[Dict[str, str]] = []
    if reports_dir.exists() and reports_dir.is_dir():
        for path in sorted(reports_dir.glob("kdn_isp_report_*.json")):
            try:
                reports.append(json.loads(path.read_text(encoding="utf-8")))
            except Exception as exc:
                parse_errors.append({"label": path.name, "reason": f"invalid_json({exc})"})
    res = compare_isp_reports(reports, require_live_evidence=require_live_evidence)
    if parse_errors:
        res["rejected"].extend(parse_errors)
        res["rejected_count"] = len(res["rejected"])
    res["reports_dir"] = str(reports_dir)
    return res


def build_sample_multi_isp_bundle() -> List[Dict[str, Any]]:
    """
    Build a deterministic 3-ISP sample bundle explicitly tagged as
    `evidence_type: "loopback_demo"` (never masquerading as `live_isp_measurement`)
    for offline testing of the `/supervised` Multi-ISP Comparator UI.
    """
    raw_reports = [
        {
            "meta": {
                "isp_label": "MCI-AS197207",
                "run_tag": "demo-evening",
                "evidence_type": "loopback_demo",
            },
            "summary": {
                "dns_udp_ok": 4,
                "dns_udp_total": 6,
                "dns_sinkhole_hits": 2,
                "tls_normal_ok": 2,
                "tls_normal_total": 6,
                "tls_rst_hits": 3,
                "tls_blackhole_hits": 1,
                "sni_split_rescues": 3,
                "quic_ok": 1,
                "quic_total": 4,
                "inferred_regime": "SNI_DPI_FILTERED",
            },
            "endpoint_benchmarks": [
                {"round": 1, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 18.5, "ttfb_ms": 110},
                {"round": 1, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 12.0, "ttfb_ms": 150},
                {"round": 2, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": False, "stalled": True, "goodput_mbps": 0.0, "ttfb_ms": 1500},
                {"round": 2, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 15.2, "ttfb_ms": 125},
            ],
        },
        {
            "meta": {
                "isp_label": "Irancell-AS44244",
                "run_tag": "demo-evening",
                "evidence_type": "loopback_demo",
            },
            "summary": {
                "dns_udp_ok": 3,
                "dns_udp_total": 6,
                "dns_sinkhole_hits": 3,
                "tls_normal_ok": 1,
                "tls_normal_total": 6,
                "tls_rst_hits": 2,
                "tls_blackhole_hits": 3,
                "sni_split_rescues": 2,
                "quic_ok": 0,
                "quic_total": 4,
                "inferred_regime": "CELLULAR_UDP_THROTTLE",
            },
            "endpoint_benchmarks": [
                {"round": 1, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": False, "stalled": True, "goodput_mbps": 0.0, "ttfb_ms": 1800},
                {"round": 1, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 11.4, "ttfb_ms": 160},
                {"round": 2, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": False, "stalled": True, "goodput_mbps": 0.0, "ttfb_ms": 1900},
                {"round": 2, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 13.8, "ttfb_ms": 145},
            ],
        },
        {
            "meta": {
                "isp_label": "TCI-AS58224",
                "run_tag": "demo-evening",
                "evidence_type": "loopback_demo",
            },
            "summary": {
                "dns_udp_ok": 2,
                "dns_udp_total": 6,
                "dns_sinkhole_hits": 4,
                "tls_normal_ok": 0,
                "tls_normal_total": 6,
                "tls_rst_hits": 4,
                "tls_blackhole_hits": 2,
                "sni_split_rescues": 1,
                "quic_ok": 0,
                "quic_total": 4,
                "inferred_regime": "NIN_INTRANET_ONLY",
            },
            "endpoint_benchmarks": [
                {"round": 1, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 6.2, "ttfb_ms": 280},
                {"round": 1, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 9.8, "ttfb_ms": 190},
            ],
        },
    ]
    return [sign_isp_report(r) for r in raw_reports]


def build_isp_comparator_os_plan(target_os: str = "linux") -> Dict[str, Any]:
    plans = {
        "linux": {
            "collect_cmd": "python3 paper/field_eval/run_isp_field_study.py --isp MCI-AS197207 --out-dir kdn_field_reports",
            "compare_cmd": "kdn compare-isp-reports --reports-dir kdn_field_reports",
            "workbench_url": "http://127.0.0.1:7337/supervised",
        },
        "windows": {
            "collect_cmd": "python paper\\field_eval\\run_isp_field_study.py --isp MCI-AS197207 --out-dir kdn_field_reports",
            "compare_cmd": "kdn compare-isp-reports --reports-dir kdn_field_reports",
            "workbench_url": "http://127.0.0.1:7337/supervised",
        },
        "android-root": {
            "collect_cmd": "su -c 'python3 paper/field_eval/run_isp_field_study.py --isp Irancell-AS44244 --out-dir /sdcard/kdn_field_reports'",
            "compare_cmd": "su -c 'kdn compare-isp-reports --reports-dir /sdcard/kdn_field_reports'",
            "workbench_url": "http://127.0.0.1:7337/supervised",
        },
    }
    sel = target_os if target_os in plans else "linux"
    return {"selected_os": sel, "plan": plans[sel], "all_platforms": plans}


__all__ = [
    "verify_isp_report_sha256",
    "sign_isp_report",
    "evaluate_empirical_policies",
    "render_comparison_latex",
    "render_comparison_markdown",
    "compare_isp_reports",
    "compare_isp_reports_dir",
    "build_sample_multi_isp_bundle",
    "build_isp_comparator_os_plan",
]
