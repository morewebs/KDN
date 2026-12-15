r"""
Project KDN v2.57.0 — Automated Paper Artifact Compiler & Provenance Verifier
(`kdn.probe.paper_artifact_compiler`)
=============================================================================

Compiles cryptographically verified multi-ISP longitudinal study `.zip` bundles
(`kdn.probe.study_bundle_importer`) together with the deterministic 4-phase CRN
non-stationary bandit drift benchmark (`kdn.probe.bandit_drift_eval`) into a
ready-to-submit academic evaluation artifact package for FOCI / PETS / USENIX
Security workflows:

  - `evaluation_section.tex`  — Self-contained `\section{Empirical Evaluation}`
    with controlled drift table, multi-ISP cross-section table, longitudinal
    TikZ/PGFPlots figure, regime-transition narrative, and SHA-256 provenance
    footnotes.
  - `bandit_drift_table.tex`  — Standalone 6-policy CRN bandit drift table.
  - `multi_isp_table.tex`     — Standalone cross-ISP field comparison table.
  - `longitudinal_timeline.tex` — Standalone TikZ/PGFPlots drift trajectory.
  - `evaluation_summary.md`   — Human-readable Markdown evaluation report.
  - `PROVENANCE.json`         — Deterministic SHA-256 manifest of every input
    ZIP bundle, every generated artifact, CRN benchmark parameters, and strict
    `field_evidence_status` (`verified_live_isp` vs `demo_or_unverified_only`).

Honest Provenance Guarantee:
  - Controlled drift numbers are strictly tagged `controlled_drift_benchmark`.
  - Field study numbers are strictly audited: if ANY report is not
    `evidence_type == "live_isp_measurement"`, or if any manifest/PII check
    fails, `field_evidence_status` is forced to `"demo_or_unverified_only"` and
    an explicit warning banner is stamped into both LaTeX and Markdown outputs.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .. import __version__
from .bandit_drift_eval import run_bandit_drift_eval
from .study_bundle_importer import (
    build_sample_longitudinal_zip_bytes,
    import_study_zip_paths,
    merge_study_zip_bundles,
)


VENUE_METADATA: Dict[str, Dict[str, str]] = {
    "foci": {
        "name": "FOCI (Free and Open Communications on the Internet)",
        "style_note": "Concise systems & measurement workshop evaluation format.",
    },
    "pets": {
        "name": "PETS (Privacy Enhancing Technologies Symposium)",
        "style_note": "Full artifact-evaluated PETS empirical methodology & reproducibility format.",
    },
    "usenix": {
        "name": "USENIX Security Symposium",
        "style_note": "Artifact-evaluated systems security evaluation with cryptographic provenance.",
    },
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tex_escape(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\\textbackslash{}")
        .replace("_", "\\_")
        .replace("%", "\\%")
        .replace("&", "\\&")
        .replace("#", "\\#")
    )


def _render_provenance_latex_table(bundle_verifications: List[Dict[str, Any]]) -> str:
    lines = [
        r"\begin{table}[t]",
        r"\centering",
        r"\small",
        r"\caption{Cryptographic Provenance of Imported Multi-ISP Field-Study Bundles}",
        r"\label{tab:kdn-artifact-provenance}",
        r"\begin{tabular}{lccc}",
        r"\toprule",
        r"Bundle Archive & Manifest SHA-256 & Accepted / Rejected & Archive SHA-256 (Prefix) \\",
        r"\midrule",
    ]
    for bv in bundle_verifications:
        src = _tex_escape(str(bv.get("source_name", "unknown.zip")))
        ok_str = "Verified" if bv.get("manifest_verified") else "FAILED"
        acc = int(bv.get("accepted_count", 0))
        rej = int(bv.get("rejected_count", 0))
        sha_prefix = str(bv.get("bundle_sha256", ""))[:16]
        lines.append(f"{src} & {ok_str} & {acc} / {rej} & \\texttt{{{sha_prefix}\\ldots}} \\\\")
    if not bundle_verifications:
        lines.append(r"\multicolumn{4}{c}{No field-study bundles supplied.} \\")
    lines.extend([r"\bottomrule", r"\end{tabular}", r"\end{table}"])
    return "\n".join(lines)


def _render_evaluation_latex(
    *,
    venue_key: str,
    field_evidence_status: str,
    drift_res: Dict[str, Any],
    merged_study: Dict[str, Any],
    provenance_table_tex: str,
) -> str:
    venue_info = VENUE_METADATA.get(venue_key, VENUE_METADATA["foci"])
    policies = drift_res.get("policies", {})
    best_policy = str(drift_res.get("best_policy", "kdn_discounted_ucb"))
    best_stats = policies.get(best_policy, {})
    static_stats = policies.get("static_best_initial", {})
    timeline = merged_study.get("timeline", {})
    transitions = list(timeline.get("regime_transitions") or [])
    unique_isps = list(timeline.get("unique_isps") or [])
    total_snaps = int(timeline.get("total_snapshots", 0))
    comp_latex = str((merged_study.get("comparison") or {}).get("latex_table", ""))
    tikz_fig = str(merged_study.get("tikz_pgfplots", ""))
    drift_latex = str(drift_res.get("latex_table", ""))

    banner = ""
    if field_evidence_status != "verified_live_isp":
        banner = (
            r"\begin{quote}\textbf{[PRELIMINARY DEMO ARTIFACT --- NOT LIVE ISP DATA]} "
            r"The multi-ISP field-study tables and trajectories below were compiled from "
            r"\texttt{loopback\_demo} or unverified bundles for pipeline validation only. "
            r"Replace with cryptographically verified \texttt{live\_isp\_measurement} ZIP "
            r"bundles prior to manuscript submission.\end{quote}" + "\n\n"
        )

    trans_summary = (
        f"Across {total_snaps} verified snapshots spanning {len(unique_isps)} ISP vantage(s) "
        f"({', '.join(_tex_escape(i) for i in unique_isps) or 'none'}), KDN detected "
        f"{len(transitions)} censorship regime transition(s)."
    )

    sections = [
        f"% Auto-generated by Project KDN v{__version__} Paper Artifact Compiler",
        f"% Target Venue: {venue_info['name']}",
        f"% Field Evidence Status: {field_evidence_status}",
        f"% Controlled Drift CRN Seed: {drift_res.get('seed')}, Gamma: {drift_res.get('gamma')}",
        "",
        r"\section{Empirical Evaluation}",
        r"\label{sec:kdn-evaluation}",
        "",
        banner.rstrip(),
        r"\subsection{Non-Stationary Censorship Drift Benchmark (Controlled CRN)}",
        (
            f"We first evaluate KDN's non-stationary bandit transport selectors "
            f"(Discounted UCB1 and Discounted Thompson Sampling, $\\gamma = {drift_res.get('gamma')}$) "
            f"against four baselines using Common Random Numbers (CRN, seed {drift_res.get('seed')}, "
            f"{drift_res.get('total_steps')} total steps across 4 abrupt censorship phases; "
            f"strictly tagged \\texttt{{controlled\\_drift\\_benchmark}}). "
            f"The top-performing policy is \\texttt{{{_tex_escape(best_policy)}}} with cumulative "
            f"regret {best_stats.get('regret_vs_oracle', 'N/A')} and overall survival "
            f"{round(float(best_stats.get('overall_survival_rate', 0.0)) * 100.0, 1)}\\% "
            f"(vs.\\ static initial selection survival "
            f"{round(float(static_stats.get('overall_survival_rate', 0.0)) * 100.0, 1)}\\%)."
        ),
        "",
        drift_latex,
        "",
        r"\subsection{Multi-ISP Longitudinal Field Measurements}",
        trans_summary,
        "",
        comp_latex,
        "",
        r"\begin{figure}[t]",
        r"\centering",
        tikz_fig,
        r"\caption{Longitudinal TLS Survival Trajectories Across Monitored ISP Vantage Points}",
        r"\label{fig:kdn-longitudinal-drift}",
        r"\end{figure}",
        "",
        r"\subsection{Artifact Provenance and Reproducibility}",
        (
            f"Every field-study bundle imported into this evaluation was checked against its "
            f"\\texttt{{MANIFEST.json}} SHA-256 digest and zero-PII sanitizer audit by "
            f"Project KDN v{__version__} (\\texttt{{field\\_evidence\\_status = "
            f"{_tex_escape(field_evidence_status)}}})."
        ),
        "",
        provenance_table_tex,
        "",
    ]
    return "\n".join(s for s in sections if s is not None)


def _render_evaluation_markdown(
    *,
    venue_key: str,
    field_evidence_status: str,
    drift_res: Dict[str, Any],
    merged_study: Dict[str, Any],
) -> str:
    venue_info = VENUE_METADATA.get(venue_key, VENUE_METADATA["foci"])
    timeline = merged_study.get("timeline", {})
    transitions = list(timeline.get("regime_transitions") or [])
    bundle_verifs = list(merged_study.get("bundle_verifications") or [])
    comp_md = str((merged_study.get("comparison") or {}).get("markdown_table", ""))

    lines = [
        f"# Project KDN v{__version__} — Compiled Paper Evaluation Artifacts",
        "",
        f"- **Target Venue**: {venue_info['name']}",
        f"- **Field Evidence Status**: `{field_evidence_status}`",
        f"- **Controlled Drift Evidence**: `{drift_res.get('evidence_type')}` (seed={drift_res.get('seed')}, gamma={drift_res.get('gamma')}, total_steps={drift_res.get('total_steps')})",
        f"- **Best Bandit Policy (CRN)**: `{drift_res.get('best_policy')}`",
        f"- **Verified Unique Field Snapshots**: {merged_study.get('verified_unique_reports', 0)} across {len(timeline.get('unique_isps') or [])} ISP(s)",
        f"- **Detected Regime Transitions**: {len(transitions)}",
        "",
    ]
    if field_evidence_status != "verified_live_isp":
        lines.extend(
            [
                "> **WARNING — PRELIMINARY DEMO ARTIFACT (NOT LIVE ISP DATA):** "
                "Imported field reports include `loopback_demo` or unverified data. "
                "Do not submit these field numbers as live ISP measurements.",
                "",
            ]
        )

    lines.extend(
        [
            "## 1. Controlled 4-Phase Drift Benchmark Summary",
            "",
            "| Policy | Cumulative Regret | Overall Survival | Mean Recovery Steps |",
            "|---|---:|---:|---:|",
        ]
    )
    for pol, st in (drift_res.get("policies") or {}).items():
        lines.append(
            f"| `{pol}` | {st.get('regret_vs_oracle')} | "
            f"{round(float(st.get('overall_survival_rate', 0.0)) * 100.0, 1)}% | "
            f"{st.get('mean_recovery_steps')} |"
        )

    lines.extend(["", "## 2. Multi-ISP Field Study Summary", "", comp_md or "_No verified field rows._", ""])

    lines.extend(
        [
            "## 3. Input Bundle SHA-256 Provenance",
            "",
            "| Bundle Archive | Manifest Verified | Accepted | Rejected | Archive SHA-256 |",
            "|---|---|---:|---:|---|",
        ]
    )
    for bv in bundle_verifs:
        lines.append(
            f"| `{bv.get('source_name')}` | `{bv.get('manifest_verified')}` | "
            f"{bv.get('accepted_count', 0)} | {bv.get('rejected_count', 0)} | "
            f"`{bv.get('bundle_sha256', '')}` |"
        )
    lines.append("")
    return "\n".join(lines)


def build_paper_artifact_zip_bytes(
    artifacts: Dict[str, str],
    provenance: Dict[str, Any],
) -> Tuple[bytes, str]:
    """Pack compiled paper artifacts + PROVENANCE.json into a deterministic ZIP archive."""
    buf = io.BytesIO()
    manifest_files: Dict[str, str] = {}
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in sorted(artifacts.keys()):
            raw = artifacts[fname].encode("utf-8")
            manifest_files[fname] = _sha256_bytes(raw)
            zi = zipfile.ZipInfo(fname, date_time=(2026, 1, 1, 0, 0, 0))
            zf.writestr(zi, raw)

        prov_copy = dict(provenance)
        prov_copy["artifact_sha256"] = manifest_files
        prov_bytes = json.dumps(prov_copy, indent=2, sort_keys=True).encode("utf-8")
        zi_prov = zipfile.ZipInfo("PROVENANCE.json", date_time=(2026, 1, 1, 0, 0, 0))
        zf.writestr(zi_prov, prov_bytes)

    raw_zip = buf.getvalue()
    return raw_zip, _sha256_bytes(raw_zip)


def verify_paper_artifact_zip_bytes(zip_bytes: bytes) -> Dict[str, Any]:
    """Verify a compiled paper artifact ZIP against its embedded PROVENANCE.json SHA-256 manifest."""
    errors: List[str] = []
    verified_files: List[str] = []
    provenance: Dict[str, Any] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zf:
            names = set(zf.namelist())
            if "PROVENANCE.json" not in names:
                return {
                    "ok": False,
                    "verified": False,
                    "errors": ["missing PROVENANCE.json"],
                    "verified_files": [],
                    "archive_sha256": _sha256_bytes(zip_bytes),
                }
            provenance = json.loads(zf.read("PROVENANCE.json").decode("utf-8"))
            expected = provenance.get("artifact_sha256") or {}
            if not isinstance(expected, dict) or not expected:
                errors.append("PROVENANCE.json missing artifact_sha256 entries")
            for fname, exp_sha in sorted(expected.items()):
                if fname not in names:
                    errors.append(f"missing artifact: {fname}")
                    continue
                actual_sha = _sha256_bytes(zf.read(fname))
                if actual_sha != exp_sha:
                    errors.append(f"sha256 mismatch for {fname}: expected {exp_sha[:12]} got {actual_sha[:12]}")
                else:
                    verified_files.append(fname)
    except Exception as exc:
        return {
            "ok": False,
            "verified": False,
            "errors": [f"invalid_zip({exc})"],
            "verified_files": [],
            "archive_sha256": _sha256_bytes(zip_bytes),
        }

    ok = len(errors) == 0 and len(verified_files) > 0
    return {
        "ok": ok,
        "verified": ok,
        "errors": errors,
        "verified_files": verified_files,
        "field_evidence_status": provenance.get("field_evidence_status", "unknown"),
        "kdn_version": provenance.get("kdn_version"),
        "archive_sha256": _sha256_bytes(zip_bytes),
    }


def compile_paper_artifacts(
    *,
    mode: str = "sample_demo",
    zip_paths: Optional[Sequence[Path]] = None,
    zip_blobs: Optional[Sequence[Tuple[str, bytes]]] = None,
    require_live_evidence: bool = True,
    steps_per_phase: int = 50,
    seed: int = 2026,
    gamma: float = 0.92,
    epsilon: float = 0.10,
    paper_venue: str = "foci",
    out_dir: Optional[Path] = None,
    out_zip: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    End-to-end paper artifact compiler combining verified multi-ISP field-study
    ZIP bundles with the deterministic 4-phase CRN bandit drift benchmark.
    """
    venue_key = paper_venue.lower().strip()
    if venue_key not in VENUE_METADATA:
        venue_key = "foci"

    used_demo = False
    if zip_blobs:
        merged = merge_study_zip_bundles(list(zip_blobs), require_live_evidence=require_live_evidence)
    elif zip_paths:
        merged = import_study_zip_paths(list(zip_paths), require_live_evidence=require_live_evidence)
    elif mode == "sample_demo":
        used_demo = True
        zbytes, _ = build_sample_longitudinal_zip_bytes()
        merged = merge_study_zip_bundles(
            [("kdn_demo_longitudinal_bundle.zip", zbytes)],
            require_live_evidence=False,
        )
    else:
        return {
            "ok": False,
            "error": "provide mode=sample_demo, zip_paths, or zip_blobs",
            "field_evidence_status": "demo_or_unverified_only",
        }

    # Check strict live-ISP provenance
    bundle_verifs = list(merged.get("bundle_verifications") or [])
    comp_rows = list((merged.get("comparison") or {}).get("rows") or [])
    all_manifests_ok = bool(bundle_verifs) and all(bool(bv.get("manifest_verified")) for bv in bundle_verifs)
    all_rows_live = bool(comp_rows) and all(
        str(r.get("evidence_type")) == "live_isp_measurement" for r in comp_rows
    )
    zero_rejected = int(merged.get("rejected_count", 0)) == 0

    if not used_demo and all_manifests_ok and all_rows_live and zero_rejected:
        field_evidence_status = "verified_live_isp"
    else:
        field_evidence_status = "demo_or_unverified_only"

    # Reject compilation when caller strictly requires live evidence and any tamper/rejection occurred
    if require_live_evidence and not used_demo and (not all_manifests_ok or not comp_rows):
        return {
            "ok": False,
            "error": "study_bundle_verification_failed_under_strict_live_mode",
            "field_evidence_status": field_evidence_status,
            "bundle_verifications": bundle_verifs,
            "rejected": merged.get("rejected", []),
            "rejected_count": merged.get("rejected_count", 0),
        }

    drift_res = run_bandit_drift_eval(
        steps_per_phase=max(10, int(steps_per_phase)),
        seed=int(seed),
        gamma=float(gamma),
        epsilon=float(epsilon),
    )

    prov_table_tex = _render_provenance_latex_table(bundle_verifs)
    eval_tex = _render_evaluation_latex(
        venue_key=venue_key,
        field_evidence_status=field_evidence_status,
        drift_res=drift_res,
        merged_study=merged,
        provenance_table_tex=prov_table_tex,
    )
    eval_md = _render_evaluation_markdown(
        venue_key=venue_key,
        field_evidence_status=field_evidence_status,
        drift_res=drift_res,
        merged_study=merged,
    )

    artifacts: Dict[str, str] = {
        "evaluation_section.tex": eval_tex,
        "bandit_drift_table.tex": str(drift_res.get("latex_table", "")),
        "multi_isp_table.tex": str((merged.get("comparison") or {}).get("latex_table", "")),
        "longitudinal_timeline.tex": str(merged.get("tikz_pgfplots", "")),
        "evaluation_summary.md": eval_md,
    }

    provenance: Dict[str, Any] = {
        "schema_version": "kdn-paper-provenance-v1",
        "kdn_version": __version__,
        "paper_venue": venue_key,
        "field_evidence_status": field_evidence_status,
        "controlled_drift_evidence_type": drift_res.get("evidence_type"),
        "crn_benchmark_params": {
            "steps_per_phase": drift_res.get("steps_per_phase"),
            "total_steps": drift_res.get("total_steps"),
            "seed": drift_res.get("seed"),
            "gamma": drift_res.get("gamma"),
            "best_policy": drift_res.get("best_policy"),
        },
        "input_bundles": [
            {
                "source_name": bv.get("source_name"),
                "bundle_sha256": bv.get("bundle_sha256"),
                "manifest_verified": bv.get("manifest_verified"),
                "accepted_count": bv.get("accepted_count"),
                "rejected_count": bv.get("rejected_count"),
            }
            for bv in bundle_verifs
        ],
    }

    zip_bytes, zip_sha256 = build_paper_artifact_zip_bytes(artifacts, provenance)
    artifact_sha256 = {k: _sha256_bytes(v.encode("utf-8")) for k, v in sorted(artifacts.items())}
    provenance["artifact_sha256"] = artifact_sha256

    written_files: List[str] = []
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        for fname, content in artifacts.items():
            p = out_dir / fname
            p.write_text(content, encoding="utf-8")
            written_files.append(str(p))
        prov_path = out_dir / "PROVENANCE.json"
        prov_path.write_text(json.dumps(provenance, indent=2, sort_keys=True), encoding="utf-8")
        written_files.append(str(prov_path))

    out_zip_path: Optional[str] = None
    if out_zip is not None:
        out_zip.parent.mkdir(parents=True, exist_ok=True)
        out_zip.write_bytes(zip_bytes)
        out_zip_path = str(out_zip)

    return {
        "ok": True,
        "kdn_version": __version__,
        "paper_venue": venue_key,
        "venue_name": VENUE_METADATA[venue_key]["name"],
        "field_evidence_status": field_evidence_status,
        "controlled_drift_evidence_type": drift_res.get("evidence_type"),
        "verified_unique_reports": merged.get("verified_unique_reports", 0),
        "unique_isps": (merged.get("timeline") or {}).get("unique_isps", []),
        "regime_transition_count": len((merged.get("timeline") or {}).get("regime_transitions") or []),
        "best_bandit_policy": drift_res.get("best_policy"),
        "artifacts": artifacts,
        "provenance": provenance,
        "paper_zip_sha256": zip_sha256,
        "paper_zip_size_bytes": len(zip_bytes),
        "_paper_zip_bytes": zip_bytes,
        "written_files": written_files,
        "out_zip_path": out_zip_path,
    }


def build_paper_compiler_os_plan(target_os: str = "linux") -> Dict[str, Any]:
    """OS-specific commands for Windows, Linux, and Rooted Android (su) paper artifact compilation."""
    t = target_os.lower().strip()
    if t == "windows":
        return {
            "target_os": "windows",
            "shell": "PowerShell",
            "compile_demo": "python -m kdn paper-build --mode sample_demo --venue foci --out-dir .\\paper_out --out-zip .\\kdn_paper_artifacts.zip",
            "compile_live": "python -m kdn paper-build --mode compile --zip-file .\\day1_bundle.zip --zip-file .\\day2_bundle.zip --venue pets --out-dir .\\paper_out --out-zip .\\kdn_paper_artifacts.zip",
        }
    if t in ("android-root", "android"):
        return {
            "target_os": "android-root",
            "shell": "su (Magisk / KernelSU)",
            "compile_demo": "su -c 'python3 -m kdn paper-build --mode sample_demo --venue foci --out-dir /data/local/tmp/kdn_paper --out-zip /sdcard/Download/kdn_paper_artifacts.zip'",
            "compile_live": "su -c 'python3 -m kdn paper-build --mode compile --zip-file /sdcard/Download/kdn_study_day1.zip --venue pets --out-dir /data/local/tmp/kdn_paper --out-zip /sdcard/Download/kdn_paper_artifacts.zip'",
        }
    return {
        "target_os": "linux",
        "shell": "bash",
        "compile_demo": "kdn paper-build --mode sample_demo --venue foci --out-dir ./paper_out --out-zip ./kdn_paper_artifacts.zip",
        "compile_live": "kdn paper-build --mode compile --zip-file ./day1_bundle.zip --zip-file ./day2_bundle.zip --venue usenix --out-dir ./paper_out --out-zip ./kdn_paper_artifacts.zip",
    }


__all__ = [
    "VENUE_METADATA",
    "build_paper_artifact_zip_bytes",
    "build_paper_compiler_os_plan",
    "compile_paper_artifacts",
    "verify_paper_artifact_zip_bytes",
]
