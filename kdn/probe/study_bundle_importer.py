r"""
Project KDN v2.56.0 — Multi-ISP Study ZIP Bundle Importer, Cryptographic Manifest
Verifier & Longitudinal Censorship Drift Timeline + TikZ/PGFPlots Exporter
(`kdn.probe.study_bundle_importer`)
=================================================================================

Closes the end-to-end "operator runs across real ISPs -> exports sanitized ZIP ->
merges & analyzes longitudinally for paper" loop across Windows, Linux, and Rooted
Android (`su`):

  1. Verifies every file inside an imported `.zip` study bundle against
     `MANIFEST.json["files_sha256"]`, re-verifies each report's `report_sha256`,
     enforces `evidence_type == "live_isp_measurement"` when `require_live_evidence=True`,
     and re-audits zero-PII compliance (`audit_report_pii`).
  2. Merges & deduplicates reports across multiple ZIP bundles collected over
     multiple days/blackout windows by `report_sha256`.
  3. Builds a chronological per-ISP longitudinal timeline tracking DNS/TLS/QUIC
     survival rates, SNI-split rescues, and censorship regime transitions.
  4. Synthesizes both a publication-ready LaTeX **TikZ / PGFPlots** figure
     (`\begin{tikzpicture}...\end{tikzpicture}`) and a Workbench-ready SVG chart.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .field_study_orchestrator import (
    audit_report_pii,
    export_sanitized_study_zip,
)
from .isp_report_comparator import (
    compare_isp_reports,
    sign_isp_report,
    verify_isp_report_sha256,
)


def _pct(num: int, den: int) -> float:
    if den <= 0:
        return 0.0
    return round((float(num) / float(den)) * 100.0, 1)


def import_study_zip_bytes(
    zip_bytes: bytes,
    source_name: str = "uploaded_bundle.zip",
    require_live_evidence: bool = True,
) -> Dict[str, Any]:
    """
    Validate a single sanitized study ZIP archive's `MANIFEST.json` file digests,
    report SHA-256 signatures, evidence provenance, and zero-PII guarantees.
    """
    bundle_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, str]] = []
    manifest_errors: List[str] = []

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except Exception as exc:
        return {
            "ok": False,
            "source_name": source_name,
            "bundle_sha256": bundle_sha256,
            "manifest_verified": False,
            "manifest_errors": [f"invalid_zip({exc})"],
            "accepted_reports": [],
            "rejected": [{"label": source_name, "reason": f"invalid_zip({exc})"}],
        }

    with zf:
        names = set(zf.namelist())
        if "MANIFEST.json" not in names:
            manifest_errors.append("missing_manifest_json")
            manifest: Dict[str, Any] = {}
        else:
            try:
                manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
            except Exception as exc:
                manifest_errors.append(f"invalid_manifest_json({exc})")
                manifest = {}

        files_sha = manifest.get("files_sha256")
        if not isinstance(files_sha, dict):
            manifest_errors.append("missing_files_sha256_map")
            files_sha = {}

        # Verify every declared file digest in MANIFEST.json
        for arcname, expected_hash in sorted(files_sha.items()):
            if arcname not in names:
                manifest_errors.append(f"missing_manifest_file:{arcname}")
                continue
            actual_hash = hashlib.sha256(zf.read(arcname)).hexdigest()
            if actual_hash != expected_hash:
                manifest_errors.append(f"manifest_sha256_mismatch:{arcname}")

        # Parse and validate all report JSON files
        report_entries = sorted(n for n in names if n.startswith("reports/") and n.endswith(".json"))
        for arcname in report_entries:
            if f"manifest_sha256_mismatch:{arcname}" in manifest_errors:
                rejected.append({"label": arcname, "reason": "manifest_sha256_mismatch"})
                continue
            try:
                rep = json.loads(zf.read(arcname).decode("utf-8"))
            except Exception as exc:
                rejected.append({"label": arcname, "reason": f"invalid_report_json({exc})"})
                continue

            label = str(rep.get("meta", {}).get("isp_label", arcname)) if isinstance(rep, dict) else arcname
            if not isinstance(rep, dict) or "meta" not in rep or "summary" not in rep:
                rejected.append({"label": label, "reason": "missing_meta_or_summary"})
                continue
            if not verify_isp_report_sha256(rep):
                rejected.append({"label": label, "reason": "report_sha256_mismatch"})
                continue
            ev = str(rep["meta"].get("evidence_type", "unknown"))
            if require_live_evidence and ev != "live_isp_measurement":
                rejected.append({"label": label, "reason": f"non_live_evidence({ev})"})
                continue
            pii = audit_report_pii(rep)
            if not pii["clean"]:
                cats = sorted({f["category"] for f in pii["findings"]})
                rejected.append({"label": label, "reason": f"pii_leak_detected({','.join(cats)})"})
                continue
            accepted.append(rep)

    return {
        "ok": len(manifest_errors) == 0,
        "source_name": source_name,
        "bundle_sha256": bundle_sha256,
        "manifest_verified": len(manifest_errors) == 0,
        "manifest_errors": manifest_errors,
        "accepted_reports": accepted,
        "rejected": rejected,
    }


def build_longitudinal_timeline(reports: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """
    Build a chronological multi-ISP censorship drift timeline from verified
    field-study reports, computing survival percentages and detecting regime
    transitions per ISP.
    """
    points: List[Dict[str, Any]] = []
    for idx, rep in enumerate(reports):
        m = rep.get("meta", {})
        s = rep.get("summary", {})
        ts = str(m.get("timestamp_utc") or f"2026-12-0{min(9, idx + 1)}T00:00:00Z")
        points.append(
            {
                "timestamp_utc": ts,
                "isp_label": str(m.get("isp_label", "unknown")),
                "run_tag": str(m.get("run_tag", "default")),
                "evidence_type": str(m.get("evidence_type", "unknown")),
                "inferred_regime": str(s.get("inferred_regime", "UNKNOWN")),
                "dns_survival_pct": _pct(int(s.get("dns_udp_ok", 0)), int(s.get("dns_udp_total", 0))),
                "tls_survival_pct": _pct(int(s.get("tls_normal_ok", 0)), int(s.get("tls_normal_total", 0))),
                "quic_survival_pct": _pct(int(s.get("quic_ok", 0)), int(s.get("quic_total", 0))),
                "sni_split_rescues": int(s.get("sni_split_rescues", 0)),
                "dns_sinkhole_hits": int(s.get("dns_sinkhole_hits", 0)),
                "report_sha256_short": str(rep.get("report_sha256", ""))[:12],
            }
        )

    points.sort(key=lambda r: (r["timestamp_utc"], r["isp_label"], r["run_tag"]))

    by_isp: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for pt in points:
        by_isp[pt["isp_label"]].append(pt)

    transitions: List[Dict[str, Any]] = []
    isp_series: Dict[str, List[Dict[str, Any]]] = {}
    for isp, series in sorted(by_isp.items()):
        isp_series[isp] = series
        for prev, curr in zip(series, series[1:]):
            if prev["inferred_regime"] != curr["inferred_regime"]:
                transitions.append(
                    {
                        "isp_label": isp,
                        "from_tag": prev["run_tag"],
                        "to_tag": curr["run_tag"],
                        "from_regime": prev["inferred_regime"],
                        "to_regime": curr["inferred_regime"],
                        "tls_delta_pct": round(curr["tls_survival_pct"] - prev["tls_survival_pct"], 1),
                        "dns_delta_pct": round(curr["dns_survival_pct"] - prev["dns_survival_pct"], 1),
                    }
                )

    return {
        "total_snapshots": len(points),
        "unique_isps": sorted(isp_series.keys()),
        "points": points,
        "by_isp": isp_series,
        "regime_transitions": transitions,
    }


def render_pgfplots_tikz(timeline: Dict[str, Any]) -> str:
    """Render a publication-ready LaTeX TikZ/PGFPlots longitudinal TLS survival plot."""
    by_isp: Dict[str, List[Dict[str, Any]]] = timeline.get("by_isp") or {}
    if not by_isp:
        return "% No verified longitudinal ISP snapshots available\n"

    colors = ["blue", "red", "teal", "orange", "violet"]
    marks = ["*", "square*", "triangle*", "diamond*", "pentagon*"]

    plot_lines: List[str] = []
    for idx, (isp, series) in enumerate(sorted(by_isp.items())):
        col = colors[idx % len(colors)]
        mark = marks[idx % len(marks)]
        coords = " ".join(f"({step},{pt['tls_survival_pct']})" for step, pt in enumerate(series, start=1))
        esc_isp = isp.replace("_", "\\_")
        plot_lines.append(f"  \\addplot[color={col}, mark={mark}, thick] coordinates {{{coords}}};")
        plot_lines.append(f"  \\addlegendentry{{{esc_isp}}}")

    body = "\n".join(plot_lines)
    return (
        "\\begin{figure}[t]\n"
        "\\centering\n"
        "\\begin{tikzpicture}\n"
        "\\begin{axis}[\n"
        "  width=0.92\\columnwidth,\n"
        "  height=5.2cm,\n"
        "  xlabel={Longitudinal Measurement Window},\n"
        "  ylabel={Direct TLS Survival (\\%)},\n"
        "  ymin=0, ymax=105,\n"
        "  ymajorgrids=true,\n"
        "  grid style=dashed,\n"
        "  legend pos=north east\n"
        "]\n"
        f"{body}\n"
        "\\end{axis}\n"
        "\\end{tikzpicture}\n"
        "\\caption{Longitudinal Cross-ISP Direct TLS Survival Across KDN Field-Study Windows.}\n"
        "\\label{fig:isp-longitudinal-drift}\n"
        "\\end{figure}\n"
    )


def render_timeline_svg(timeline: Dict[str, Any]) -> str:
    """Render a compact dark-ops inline SVG longitudinal TLS survival chart for `/supervised`."""
    by_isp: Dict[str, List[Dict[str, Any]]] = timeline.get("by_isp") or {}
    if not by_isp:
        return (
            '<svg viewBox="0 0 840 200" xmlns="http://www.w3.org/2000/svg">'
            '<text x="20" y="100" fill="#94a3b8" font-size="13" font-family="monospace">'
            "No verified longitudinal snapshots loaded.</text></svg>"
        )

    palette = ["#06b6d4", "#f59e0b", "#f43f5e", "#10b981", "#8b5cf6"]
    max_len = max(len(s) for s in by_isp.values())
    w, h = 840, 220
    pad_l, pad_r, pad_t, pad_b = 56, 180, 22, 34
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b

    parts: List[str] = [f'<svg viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg">']
    for pct in (0, 25, 50, 75, 100):
        y = pad_t + plot_h * (1.0 - pct / 100.0)
        parts.append(f'<line x1="{pad_l}" y1="{y:.1f}" x2="{pad_l + plot_w}" y2="{y:.1f}" stroke="#1e293b" stroke-dasharray="3,3"/>')
        parts.append(f'<text x="10" y="{y + 4:.1f}" fill="#94a3b8" font-size="11" font-family="monospace">{pct}%</text>')

    for idx, (isp, series) in enumerate(sorted(by_isp.items())):
        col = palette[idx % len(palette)]
        pts: List[str] = []
        for s_idx, pt in enumerate(series):
            x = pad_l + (plot_w * s_idx / max(1, max_len - 1)) if max_len > 1 else pad_l + plot_w * 0.5
            y = pad_t + plot_h * (1.0 - float(pt["tls_survival_pct"]) / 100.0)
            pts.append(f"{x:.1f},{y:.1f}")
            parts.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4.5" fill="{col}" />')
        if len(pts) >= 2:
            parts.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.5" points="{" ".join(pts)}" />')
        ly = 36 + idx * 22
        parts.append(f'<rect x="{pad_l + plot_w + 18}" y="{ly - 9}" width="10" height="10" rx="2" fill="{col}" />')
        parts.append(f'<text x="{pad_l + plot_w + 34}" y="{ly}" fill="#e2e8f0" font-size="11" font-family="monospace">{isp}</text>')

    parts.append("</svg>")
    return "".join(parts)


def merge_study_zip_bundles(
    bundles: Sequence[Tuple[str, bytes]],
    require_live_evidence: bool = True,
) -> Dict[str, Any]:
    """
    Import, cryptographically verify, deduplicate, and longitudinally analyze
    one or more sanitized `.zip` study bundles.
    """
    bundle_results: List[Dict[str, Any]] = []
    dedup: Dict[str, Dict[str, Any]] = {}
    all_rejected: List[Dict[str, str]] = []
    duplicate_count = 0

    for name, raw in bundles:
        res = import_study_zip_bytes(raw, source_name=name, require_live_evidence=require_live_evidence)
        bundle_results.append(
            {
                "source_name": res["source_name"],
                "bundle_sha256": res["bundle_sha256"],
                "manifest_verified": res["manifest_verified"],
                "manifest_errors": res["manifest_errors"],
                "accepted_count": len(res["accepted_reports"]),
                "rejected_count": len(res["rejected"]),
            }
        )
        all_rejected.extend(res["rejected"])
        for rep in res["accepted_reports"]:
            digest = str(rep.get("report_sha256", ""))
            if digest in dedup:
                duplicate_count += 1
            else:
                dedup[digest] = rep

    merged_reports = list(dedup.values())
    comparison = compare_isp_reports(merged_reports, require_live_evidence=require_live_evidence)
    timeline = build_longitudinal_timeline(merged_reports)
    tikz = render_pgfplots_tikz(timeline)
    svg = render_timeline_svg(timeline)

    return {
        "ok": all(b["manifest_verified"] for b in bundle_results) if bundle_results else True,
        "require_live_evidence": require_live_evidence,
        "bundles_processed": len(bundle_results),
        "bundle_verifications": bundle_results,
        "verified_unique_reports": len(merged_reports),
        "duplicates_skipped": duplicate_count,
        "rejected_count": len(all_rejected),
        "rejected": all_rejected,
        "timeline": timeline,
        "comparison": comparison,
        "tikz_pgfplots": tikz,
        "timeline_svg": svg,
    }


def import_study_zip_paths(
    zip_paths: Sequence[Path],
    require_live_evidence: bool = True,
) -> Dict[str, Any]:
    bundles: List[Tuple[str, bytes]] = []
    missing: List[Dict[str, str]] = []
    for p in zip_paths:
        if p.exists() and p.is_file():
            bundles.append((p.name, p.read_bytes()))
        else:
            missing.append({"label": str(p), "reason": "file_not_found"})
    res = merge_study_zip_bundles(bundles, require_live_evidence=require_live_evidence)
    if missing:
        res["rejected"].extend(missing)
        res["rejected_count"] = len(res["rejected"])
        res["ok"] = False
    return res


def build_sample_longitudinal_zip_bytes() -> Tuple[bytes, Dict[str, Any]]:
    """
    Build a deterministic 2-window, 3-ISP longitudinal demo ZIP bundle
    explicitly tagged `evidence_type = "loopback_demo"` (never `live_isp_measurement`)
    showing regime transitions across Day 1 (Baseline) -> Day 2 (Blackout Escalation).
    """
    raw_reports = [
        {
            "meta": {"isp_label": "MCI-AS197207", "run_tag": "day1-baseline", "timestamp_utc": "2026-12-13T18:00:00Z", "evidence_type": "loopback_demo"},
            "summary": {"dns_udp_ok": 5, "dns_udp_total": 6, "dns_sinkhole_hits": 1, "tls_normal_ok": 4, "tls_normal_total": 6, "tls_rst_hits": 2, "tls_blackhole_hits": 0, "sni_split_rescues": 2, "quic_ok": 2, "quic_total": 4, "inferred_regime": "SNI_DPI_FILTERED"},
            "endpoint_benchmarks": [
                {"round": 1, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 16.0, "ttfb_ms": 115},
                {"round": 1, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 12.2, "ttfb_ms": 145},
            ],
        },
        {
            "meta": {"isp_label": "MCI-AS197207", "run_tag": "day2-escalation", "timestamp_utc": "2026-12-14T18:00:00Z", "evidence_type": "loopback_demo"},
            "summary": {"dns_udp_ok": 2, "dns_udp_total": 6, "dns_sinkhole_hits": 4, "tls_normal_ok": 1, "tls_normal_total": 6, "tls_rst_hits": 3, "tls_blackhole_hits": 2, "sni_split_rescues": 3, "quic_ok": 0, "quic_total": 4, "inferred_regime": "NIN_INTRANET_ONLY"},
            "endpoint_benchmarks": [
                {"round": 2, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": False, "stalled": True, "goodput_mbps": 0.0, "ttfb_ms": 1700},
                {"round": 2, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 11.8, "ttfb_ms": 155},
            ],
        },
        {
            "meta": {"isp_label": "Irancell-AS44244", "run_tag": "day1-baseline", "timestamp_utc": "2026-12-13T18:10:00Z", "evidence_type": "loopback_demo"},
            "summary": {"dns_udp_ok": 4, "dns_udp_total": 6, "dns_sinkhole_hits": 2, "tls_normal_ok": 3, "tls_normal_total": 6, "tls_rst_hits": 2, "tls_blackhole_hits": 1, "sni_split_rescues": 2, "quic_ok": 1, "quic_total": 4, "inferred_regime": "SNI_DPI_FILTERED"},
            "endpoint_benchmarks": [
                {"round": 1, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 14.2, "ttfb_ms": 130},
                {"round": 1, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 10.9, "ttfb_ms": 165},
            ],
        },
        {
            "meta": {"isp_label": "Irancell-AS44244", "run_tag": "day2-escalation", "timestamp_utc": "2026-12-14T18:10:00Z", "evidence_type": "loopback_demo"},
            "summary": {"dns_udp_ok": 3, "dns_udp_total": 6, "dns_sinkhole_hits": 3, "tls_normal_ok": 1, "tls_normal_total": 6, "tls_rst_hits": 2, "tls_blackhole_hits": 3, "sni_split_rescues": 2, "quic_ok": 0, "quic_total": 4, "inferred_regime": "CELLULAR_UDP_THROTTLE"},
            "endpoint_benchmarks": [
                {"round": 2, "endpoint_id": "ep-xray-reality", "authenticated_handshake": True, "transfer_completed": False, "stalled": True, "goodput_mbps": 0.0, "ttfb_ms": 1850},
                {"round": 2, "endpoint_id": "ep-singbox-shadowtls", "authenticated_handshake": True, "transfer_completed": True, "stalled": False, "goodput_mbps": 12.6, "ttfb_ms": 150},
            ],
        },
        {
            "meta": {"isp_label": "TCI-AS58224", "run_tag": "day1-baseline", "timestamp_utc": "2026-12-13T18:20:00Z", "evidence_type": "loopback_demo"},
            "summary": {"dns_udp_ok": 3, "dns_udp_total": 6, "dns_sinkhole_hits": 3, "tls_normal_ok": 2, "tls_normal_total": 6, "tls_rst_hits": 3, "tls_blackhole_hits": 1, "sni_split_rescues": 1, "quic_ok": 0, "quic_total": 4, "inferred_regime": "SNI_DPI_FILTERED"},
            "endpoint_benchmarks": [],
        },
        {
            "meta": {"isp_label": "TCI-AS58224", "run_tag": "day2-escalation", "timestamp_utc": "2026-12-14T18:20:00Z", "evidence_type": "loopback_demo"},
            "summary": {"dns_udp_ok": 1, "dns_udp_total": 6, "dns_sinkhole_hits": 5, "tls_normal_ok": 0, "tls_normal_total": 6, "tls_rst_hits": 4, "tls_blackhole_hits": 2, "sni_split_rescues": 1, "quic_ok": 0, "quic_total": 4, "inferred_regime": "NIN_INTRANET_ONLY"},
            "endpoint_benchmarks": [],
        },
    ]
    signed = [sign_isp_report(r) for r in raw_reports]
    return export_sanitized_study_zip(signed, require_live_evidence=False)


def build_study_importer_os_plan(target_os: str = "linux") -> Dict[str, Any]:
    plans = {
        "linux": {
            "import_cmd": "kdn study-import --zip-file kdn_multi_isp_study_bundle.zip",
            "demo_cmd": "kdn study-import --mode sample_demo",
            "workbench_url": "http://127.0.0.1:7337/supervised",
        },
        "windows": {
            "import_cmd": "kdn study-import --zip-file kdn_multi_isp_study_bundle.zip",
            "demo_cmd": "kdn study-import --mode sample_demo",
            "workbench_url": "http://127.0.0.1:7337/supervised",
        },
        "android-root": {
            "import_cmd": "su -c 'kdn study-import --zip-file /sdcard/kdn_multi_isp_study_bundle.zip'",
            "demo_cmd": "su -c 'kdn study-import --mode sample_demo'",
            "workbench_url": "http://127.0.0.1:7337/supervised",
        },
    }
    sel = target_os if target_os in plans else "linux"
    return {"selected_os": sel, "plan": plans[sel], "all_platforms": plans}


__all__ = [
    "import_study_zip_bytes",
    "import_study_zip_paths",
    "merge_study_zip_bundles",
    "build_longitudinal_timeline",
    "render_pgfplots_tikz",
    "render_timeline_svg",
    "build_sample_longitudinal_zip_bytes",
    "build_study_importer_os_plan",
]
