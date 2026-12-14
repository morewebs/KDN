#!/usr/bin/env python3
"""
Project KDN — Multi-ISP Field Report Aggregator & Paper Table Synthesizer
=========================================================================

Reads a directory of `kdn_isp_report_*.json` bundles collected across multiple
ISPs, verifies SHA-256 integrity, enforces `evidence_type == "live_isp_measurement"`,
computes cross-ISP DPI/DNS/QUIC metrics, evaluates head-to-head transport
selection policies (Static, Round-Robin, Stationary UCB1, Discounted UCB) on
real empirical endpoint traces, and exports both Markdown and LaTeX tables
ready to include directly in the paper manuscript.

Usage:
  python3 aggregate_reports.py --reports-dir kdn_field_reports --out-dir paper_tables
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple


def verify_report_integrity(report: Dict[str, Any]) -> bool:
    recorded_hash = report.get("report_sha256")
    if not recorded_hash:
        return False
    clone = {k: v for k, v in report.items() if k != "report_sha256"}
    canonical = json.dumps(clone, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest() == recorded_hash


def load_verified_reports(reports_dir: Path) -> Tuple[List[Dict[str, Any]], List[str]]:
    valid: List[Dict[str, Any]] = []
    rejected: List[str] = []
    for path in sorted(reports_dir.glob("kdn_isp_report_*.json")):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            rejected.append(f"{path.name}: invalid_json")
            continue
        if not verify_report_integrity(data):
            rejected.append(f"{path.name}: sha256_mismatch")
            continue
        ev = data.get("meta", {}).get("evidence_type")
        if ev != "live_isp_measurement":
            rejected.append(f"{path.name}: non_live_evidence({ev})")
            continue
        valid.append(data)
    return valid, rejected


def _reward(trial: Dict[str, Any]) -> float:
    if not trial.get("authenticated_handshake") or not trial.get("transfer_completed") or trial.get("stalled"):
        return 0.0
    gp = min(1.0, float(trial.get("goodput_mbps", 0.0)) / 10.0)
    ttfb_pen = min(0.3, float(trial.get("ttfb_ms", 500.0)) / 2000.0)
    return max(0.1, round(0.7 + 0.3 * gp - ttfb_pen, 4))


def evaluate_policies_on_traces(reports: List[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Replay real empirical endpoint benchmark trials chronologically to compare:
      - round_robin
      - stationary_ucb1
      - discounted_ucb (gamma = 0.85, KDN non-stationary selector)
      - oracle_best_arm (hindsight upper bound)
    """
    by_round: Dict[Tuple[str, int], Dict[str, Dict[str, Any]]] = defaultdict(dict)
    arms_set = set()
    for rep in reports:
        isp = rep["meta"]["isp_label"]
        for b in rep.get("endpoint_benchmarks", []):
            eid = str(b["endpoint_id"])
            rnd = int(b.get("round", 1))
            by_round[(isp, rnd)][eid] = b
            arms_set.add(eid)

    arms = sorted(arms_set)
    steps = [by_round[k] for k in sorted(by_round.keys()) if len(by_round[k]) >= 2]
    if not steps or len(arms) < 2:
        return {"available": False, "reason": "need_at_least_2_endpoints_with_empirical_trials"}

    # Oracle hindsight reward
    oracle_total = sum(max(_reward(row) for row in step.values()) for step in steps)

    # 1. Round-Robin
    rr_total = 0.0
    for i, step in enumerate(steps):
        cand = [a for a in arms if a in step]
        chosen = cand[i % len(cand)]
        rr_total += _reward(step[chosen])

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
        r = _reward(step[chosen])
        ucb_n[chosen] += 1.0
        ucb_sum[chosen] += r
        ucb_total += r

    # 3. Discounted UCB (gamma = 0.85)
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
        r = _reward(step[chosen])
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


def render_latex_isp_table(reports: List[Dict[str, Any]]) -> str:
    rows = []
    for rep in reports:
        m = rep["meta"]
        s = rep["summary"]
        isp = m["isp_label"].replace("_", "\\_")
        regime = s["inferred_regime"].replace("_", "\\_")
        rows.append(
            f"  {isp} & {s['dns_udp_ok']}/{s['dns_udp_total']} ({s['dns_sinkhole_hits']}) "
            f"& {s['tls_normal_ok']}/{s['tls_normal_total']} "
            f"& {s['tls_rst_hits']}/{s['tls_blackhole_hits']} "
            f"& {s['sni_split_rescues']} "
            f"& {s['quic_ok']}/{s['quic_total']} "
            f"& \\texttt{{{regime}}} \\\\"
        )
    body = "\n".join(rows)
    return (
        "\\begin{table*}[t]\n"
        "\\centering\n"
        "\\caption{Cross-ISP Live Censorship & DPI Measurements Collected via KDN Field Study Harness.}\n"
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


def aggregate(reports_dir: Path, out_dir: Path) -> Dict[str, Any]:
    reports, rejected = load_verified_reports(reports_dir)
    policy_eval = evaluate_policies_on_traces(reports)
    latex_tex = render_latex_isp_table(reports) if reports else "% No verified reports yet\n"

    out_dir.mkdir(parents=True, exist_ok=True)
    tex_path = out_dir / "isp_summary_table.tex"
    json_path = out_dir / "aggregated_study.json"
    md_path = out_dir / "aggregated_study.md"

    result = {
        "verified_reports": len(reports),
        "rejected_reports": rejected,
        "isps": [r["meta"]["isp_label"] for r in reports],
        "policy_evaluation": policy_eval,
    }
    tex_path.write_text(latex_tex, encoding="utf-8")
    json_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    md_lines = [
        "# Aggregated Multi-ISP Field Study Summary",
        "",
        f"- **Verified Live Reports**: {len(reports)}",
        f"- **Rejected Reports**: {len(rejected)}",
        "",
        "| ISP | Tag | UDP/53 OK | Sinkholes | TLS OK | RST | Blackhole | Split Rescue | QUIC OK | Regime |",
        "| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :--- |",
    ]
    for rep in reports:
        m = rep["meta"]
        s = rep["summary"]
        md_lines.append(
            f"| `{m['isp_label']}` | `{m['run_tag']}` | {s['dns_udp_ok']}/{s['dns_udp_total']} | "
            f"{s['dns_sinkhole_hits']} | {s['tls_normal_ok']}/{s['tls_normal_total']} | "
            f"{s['tls_rst_hits']} | {s['tls_blackhole_hits']} | {s['sni_split_rescues']} | "
            f"{s['quic_ok']}/{s['quic_total']} | `{s['inferred_regime']}` |"
        )
    if policy_eval.get("available"):
        md_lines.extend([
            "",
            "## Policy Comparison on Real Empirical Traces",
            "",
            "| Policy | Total Reward | Regret vs. Oracle |",
            "| :--- | ---: | ---: |",
        ])
        for pname, stats in policy_eval["policies"].items():
            md_lines.append(f"| `{pname}` | {stats['total_reward']} | {stats['regret_vs_oracle']} |")
    md_lines.append("")
    md_path.write_text("\n".join(md_lines), encoding="utf-8")
    return result


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate KDN multi-ISP field reports into paper tables")
    parser.add_argument("--reports-dir", required=True, help="Folder containing kdn_isp_report_*.json files")
    parser.add_argument("--out-dir", default="paper_tables", help="Output folder for LaTeX/Markdown/JSON tables")
    args = parser.parse_args(argv)
    res = aggregate(Path(args.reports_dir), Path(args.out_dir))
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
