"""
Project KDN v2.60.0 — Cross-Platform Study Collector Fleet Manifest &
Multi-Host Bundle Merger (`kdn.probe.study_fleet_merger`)
=====================================================================

Ingests sanitized study `.zip` bundles collected across Windows, Linux, and
Rooted Android (`su`) vantage points, verifies every `MANIFEST.json` SHA-256
digest and zero-PII guarantee, aligns concurrent per-ISP measurement windows
to distinguish **ISP-wide censorship events** from **local host anomalies**,
and emits a unified, `kdn paper-build`-compatible `.zip` bundle sealed with
`FLEET_MANIFEST.json`.
"""

from __future__ import annotations

import hashlib
import io
import json
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .field_study_orchestrator import export_sanitized_study_zip
from .isp_report_comparator import sign_isp_report
from .study_bundle_importer import import_study_zip_bytes


FLEET_SCHEMA_VERSION = "kdn.study_fleet_merger.v1"
_DETERMINISTIC_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def _pct(num: int, den: int) -> float:
    if den <= 0:
        return 0.0
    return round((float(num) / float(den)) * 100.0, 1)


def _normalize_platform_os(meta: Dict[str, Any], source_name: str) -> str:
    raw = str(meta.get("platform_os") or meta.get("os") or meta.get("platform") or "").strip().lower()
    hint = f"{raw} {source_name.lower()}"
    if "android" in hint or "magisk" in hint or "kernelsu" in hint:
        return "android-root"
    if "win" in hint:
        return "windows"
    if "linux" in hint or "ubuntu" in hint or "debian" in hint or "systemd" in hint:
        return "linux"
    return "unknown"


def _parse_utc_timestamp(ts_raw: str) -> Optional[datetime]:
    txt = (ts_raw or "").strip()
    if not txt:
        return None
    try:
        if txt.endswith("Z"):
            txt = txt[:-1] + "+00:00"
        dt = datetime.fromisoformat(txt)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def _time_bucket(ts_raw: str, window_minutes: int) -> str:
    dt = _parse_utc_timestamp(ts_raw)
    if dt is None:
        return "unknown-window"
    win = max(5, min(1440, int(window_minutes)))
    epoch_min = int(dt.timestamp() // 60)
    bucket_start_epoch = (epoch_min // win) * win * 60
    bucket_dt = datetime.fromtimestamp(bucket_start_epoch, tz=timezone.utc)
    return bucket_dt.strftime("%Y-%m-%dT%H:%MZ")


def _extract_report_rates(rep: Dict[str, Any]) -> Dict[str, Any]:
    summary = rep.get("summary", {}) if isinstance(rep.get("summary"), dict) else {}
    dns_ok = int(summary.get("dns_udp_ok", 0))
    dns_tot = int(summary.get("dns_udp_total", 0))
    tls_ok = int(summary.get("tls_normal_ok", 0))
    tls_tot = int(summary.get("tls_normal_total", 0))
    quic_ok = int(summary.get("quic_ok", 0))
    quic_tot = int(summary.get("quic_total", 0))
    return {
        "dns_survival_pct": _pct(dns_ok, dns_tot),
        "tls_survival_pct": _pct(tls_ok, tls_tot),
        "quic_survival_pct": _pct(quic_ok, quic_tot),
        "inferred_regime": str(summary.get("inferred_regime", "UNKNOWN")),
    }


def correlate_fleet_windows(
    records: Sequence[Dict[str, Any]],
    window_minutes: int = 60,
    anomaly_spread_pct: float = 35.0,
) -> Dict[str, Any]:
    """
    Align verified multi-OS reports into `(isp_label, time_bucket)` windows to
    separate ISP-wide censorship events from isolated local host anomalies.
    """
    grouped: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    for rec in records:
        meta = rec["report"].get("meta", {})
        isp = str(meta.get("isp_label", "unknown-isp"))
        bucket = _time_bucket(str(meta.get("timestamp_utc", "")), window_minutes=window_minutes)
        grouped[(isp, bucket)].append(rec)

    windows: List[Dict[str, Any]] = []
    counts = {
        "ISP_WIDE_CONFIRMED": 0,
        "ISP_WIDE_OPEN": 0,
        "LOCAL_HOST_ANOMALY_SUSPECTED": 0,
        "SINGLE_HOST_OBSERVATION": 0,
    }

    for (isp, bucket), items in sorted(grouped.items()):
        hosts = []
        distinct_oses = set()
        distinct_sources = set()
        tls_vals: List[float] = []
        regimes: List[str] = []

        for item in items:
            rates = _extract_report_rates(item["report"])
            distinct_oses.add(item["platform_os"])
            distinct_sources.add(item["source_name"])
            tls_vals.append(rates["tls_survival_pct"])
            regimes.append(rates["inferred_regime"])
            hosts.append(
                {
                    "platform_os": item["platform_os"],
                    "source_name": item["source_name"],
                    "report_sha256": item["report"].get("report_sha256", ""),
                    **rates,
                }
            )

        tls_spread = round(max(tls_vals) - min(tls_vals), 1) if len(tls_vals) >= 2 else 0.0
        corroborated_vantages = max(len(distinct_oses), len(distinct_sources))
        degraded_regimes = [r for r in regimes if r not in ("OPEN_INTERNET", "UNKNOWN")]

        if corroborated_vantages < 2:
            verdict = "SINGLE_HOST_OBSERVATION"
            rationale = "Only 1 host vantage observed in this window; cannot separate local fault from ISP event."
        elif tls_spread >= float(anomaly_spread_pct) or (
            "OPEN_INTERNET" in regimes and len(degraded_regimes) > 0
        ):
            verdict = "LOCAL_HOST_ANOMALY_SUSPECTED"
            rationale = (
                f"Concurrent hosts diverged across {sorted(distinct_oses)} "
                f"(TLS spread {tls_spread}%, regimes={sorted(set(regimes))})."
            )
        elif len(degraded_regimes) == len(regimes) and len(degraded_regimes) > 0:
            verdict = "ISP_WIDE_CONFIRMED"
            rationale = (
                f"Corroborated across {corroborated_vantages} vantage(s) ({sorted(distinct_oses)}) "
                f"with consensus censored regime(s) {sorted(set(regimes))}."
            )
        else:
            verdict = "ISP_WIDE_OPEN"
            rationale = f"Corroborated across {corroborated_vantages} vantage(s) ({sorted(distinct_oses)}) as open."

        counts[verdict] += 1
        windows.append(
            {
                "isp_label": isp,
                "time_bucket_utc": bucket,
                "vantage_count": len(items),
                "distinct_oses": sorted(distinct_oses),
                "tls_spread_pct": tls_spread,
                "verdict": verdict,
                "rationale": rationale,
                "hosts": hosts,
            }
        )

    return {
        "window_minutes": window_minutes,
        "anomaly_spread_pct": anomaly_spread_pct,
        "total_windows": len(windows),
        "verdict_counts": counts,
        "windows": windows,
    }


def _augment_zip_with_fleet_manifest(
    base_zip_bytes: bytes,
    fleet_manifest: Dict[str, Any],
) -> bytes:
    """Insert FLEET_MANIFEST.json into a study ZIP and refresh MANIFEST.json digests deterministically."""
    fleet_bytes = (json.dumps(fleet_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    entries: Dict[str, bytes] = {}
    with zipfile.ZipFile(io.BytesIO(base_zip_bytes), "r") as zin:
        for name in zin.namelist():
            entries[name] = zin.read(name)

    entries["FLEET_MANIFEST.json"] = fleet_bytes

    manifest_obj = json.loads(entries["MANIFEST.json"].decode("utf-8")) if "MANIFEST.json" in entries else {}
    files_sha = manifest_obj.get("files_sha256", {})
    if not isinstance(files_sha, dict):
        files_sha = {}
    files_sha["FLEET_MANIFEST.json"] = hashlib.sha256(fleet_bytes).hexdigest()
    manifest_obj["files_sha256"] = dict(sorted(files_sha.items()))
    manifest_obj["fleet_schema_version"] = FLEET_SCHEMA_VERSION
    entries["MANIFEST.json"] = (json.dumps(manifest_obj, indent=2, sort_keys=True) + "\n").encode("utf-8")

    out_buf = io.BytesIO()
    with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for name in sorted(entries.keys()):
            zi = zipfile.ZipInfo(filename=name, date_time=_DETERMINISTIC_ZIP_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(zi, entries[name])
    return out_buf.getvalue()


def merge_study_fleet_zips(
    zip_items: Sequence[Tuple[str, bytes]],
    require_live_evidence: bool = True,
    window_minutes: int = 60,
    anomaly_spread_pct: float = 35.0,
    out_zip_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Verify, deduplicate, and correlate study ZIP bundles across Windows, Linux,
    and Rooted Android hosts, emitting a unified paper-build-ready ZIP bundle.
    """
    source_audits: List[Dict[str, Any]] = []
    dedup_records: Dict[str, Dict[str, Any]] = {}
    rejected_total: List[Dict[str, str]] = []
    os_breakdown: Dict[str, int] = defaultdict(int)
    evidence_types = set()

    for source_name, raw_bytes in zip_items:
        imp = import_study_zip_bytes(
            raw_bytes,
            source_name=source_name,
            require_live_evidence=require_live_evidence,
        )
        source_audits.append(
            {
                "source_name": source_name,
                "bundle_sha256": imp["bundle_sha256"],
                "manifest_verified": bool(imp.get("manifest_verified", False)),
                "manifest_errors": list(imp.get("manifest_errors", [])),
                "accepted_count": len(imp.get("accepted_reports", [])),
                "rejected_count": len(imp.get("rejected", [])),
            }
        )
        for rej in imp.get("rejected", []):
            rejected_total.append({"source": source_name, **rej})

        for rep in imp.get("accepted_reports", []):
            sha = str(rep.get("report_sha256", ""))
            if not sha or sha in dedup_records:
                continue
            meta = rep.get("meta", {})
            plat = _normalize_platform_os(meta, source_name)
            os_breakdown[plat] += 1
            evidence_types.add(str(meta.get("evidence_type", "unknown")))
            dedup_records[sha] = {
                "platform_os": plat,
                "source_name": source_name,
                "report": rep,
            }

    records_list = list(dedup_records.values())
    correlation = correlate_fleet_windows(
        records_list,
        window_minutes=window_minutes,
        anomaly_spread_pct=anomaly_spread_pct,
    )

    if not records_list:
        return {
            "ok": False,
            "schema_version": FLEET_SCHEMA_VERSION,
            "error": "No verified reports survived fleet cryptographic/provenance checks.",
            "sources_ingested": len(zip_items),
            "verified_unique_reports": 0,
            "rejected_count": len(rejected_total),
            "rejected": rejected_total,
            "source_audits": source_audits,
            "os_breakdown": dict(os_breakdown),
            "correlation": correlation,
        }

    # Provenance status honesty check
    if evidence_types == {"live_isp_measurement"}:
        fleet_provenance = "live_isp_measurement"
    elif "loopback_demo" in evidence_types:
        fleet_provenance = "loopback_demo_mixed" if len(evidence_types) > 1 else "loopback_demo"
    else:
        fleet_provenance = "mixed_unverified"

    unique_reports = [r["report"] for r in records_list]
    base_zip, _export_meta = export_sanitized_study_zip(
        unique_reports,
        require_live_evidence=require_live_evidence,
    )

    fleet_manifest = {
        "schema_version": FLEET_SCHEMA_VERSION,
        "fleet_provenance": fleet_provenance,
        "require_live_evidence": require_live_evidence,
        "sources_ingested": len(zip_items),
        "verified_unique_reports": len(unique_reports),
        "os_breakdown": dict(sorted(os_breakdown.items())),
        "verdict_counts": correlation["verdict_counts"],
        "source_audits": source_audits,
    }
    merged_zip = _augment_zip_with_fleet_manifest(bytes(base_zip), fleet_manifest)
    merged_sha256 = hashlib.sha256(merged_zip).hexdigest()

    # Self-verify the merged archive through import_study_zip_bytes
    self_check = import_study_zip_bytes(
        merged_zip,
        source_name="kdn_fleet_merged_study.zip",
        require_live_evidence=require_live_evidence,
    )

    written_path: Optional[str] = None
    if out_zip_path is not None:
        p = Path(out_zip_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(merged_zip)
        written_path = str(p)

    return {
        "ok": bool(self_check.get("ok") and self_check.get("manifest_verified")),
        "schema_version": FLEET_SCHEMA_VERSION,
        "fleet_provenance": fleet_provenance,
        "sources_ingested": len(zip_items),
        "verified_unique_reports": len(unique_reports),
        "rejected_count": len(rejected_total),
        "rejected": rejected_total,
        "os_breakdown": dict(sorted(os_breakdown.items())),
        "source_audits": source_audits,
        "correlation": correlation,
        "merged_zip_filename": "kdn_fleet_merged_study.zip",
        "merged_zip_size_bytes": len(merged_zip),
        "merged_zip_sha256": merged_sha256,
        "self_verified": bool(self_check.get("manifest_verified")),
        "out_zip_path": written_path,
        "_merged_zip_bytes": merged_zip,
    }


def _make_demo_report(
    isp_label: str,
    platform_os: str,
    timestamp_utc: str,
    dns_ok: int,
    tls_ok: int,
    quic_ok: int,
    regime: str,
) -> Dict[str, Any]:
    rep: Dict[str, Any] = {
        "meta": {
            "isp_label": isp_label,
            "platform_os": platform_os,
            "timestamp_utc": timestamp_utc,
            "evidence_type": "loopback_demo",
            "schema_version": "kdn.field_study.v1",
        },
        "summary": {
            "dns_udp_ok": dns_ok,
            "dns_udp_total": 10,
            "dns_sinkhole_hits": 10 - dns_ok,
            "tls_normal_ok": tls_ok,
            "tls_normal_total": 10,
            "tls_rst_hits": max(0, 10 - tls_ok),
            "tls_blackhole_hits": 0,
            "sni_split_rescues": min(4, 10 - tls_ok),
            "quic_ok": quic_ok,
            "quic_total": 10,
            "inferred_regime": regime,
        },
    }
    return sign_isp_report(rep)


def build_sample_fleet_demo_zips() -> List[Tuple[str, bytes]]:
    """
    Build 3 clearly labeled `loopback_demo` host ZIP bundles (Linux, Windows,
    Rooted Android) demonstrating both an `ISP_WIDE_CONFIRMED` censorship event
    and a `LOCAL_HOST_ANOMALY_SUSPECTED` host-divergence window.
    """
    linux_reports = [
        _make_demo_report("ir-mci", "linux", "2026-12-15T00:10:00Z", 2, 1, 0, "SNI_DPI_FILTERED"),
        _make_demo_report("ir-shatel", "linux", "2026-12-15T01:10:00Z", 10, 9, 8, "OPEN_INTERNET"),
    ]
    android_reports = [
        _make_demo_report("ir-mci", "android-root", "2026-12-15T00:25:00Z", 3, 2, 0, "SNI_DPI_FILTERED"),
    ]
    windows_reports = [
        # Local host glitch on ir-shatel while Linux sees OPEN_INTERNET in the same 01:00Z window
        _make_demo_report("ir-shatel", "windows", "2026-12-15T01:20:00Z", 9, 1, 0, "SNI_DPI_FILTERED"),
    ]

    bundles: List[Tuple[str, bytes]] = []
    for fname, reps in (
        ("fleet_linux_bundle.zip", linux_reports),
        ("fleet_android_root_bundle.zip", android_reports),
        ("fleet_windows_bundle.zip", windows_reports),
    ):
        zip_bytes, _meta = export_sanitized_study_zip(reps, require_live_evidence=False)
        bundles.append((fname, bytes(zip_bytes)))
    return bundles


def build_fleet_merger_os_plan(target_os: str = "linux") -> Dict[str, Any]:
    os_norm = (target_os or "linux").strip().lower()
    if os_norm == "windows":
        return {
            "target_os": "windows",
            "commands": [
                'kdn study-fleet-merge --zip-dir "C:\\ProgramData\\KDN-Study\\bundles" --out-zip kdn_fleet_merged.zip',
                "kdn paper-build --zip kdn_fleet_merged.zip --venue foci --out-zip kdn_paper_artifacts.zip",
            ],
        }
    if os_norm == "android-root":
        return {
            "target_os": "android-root",
            "commands": [
                "adb pull /sdcard/Download/kdn_study_bundles/ ./android_bundles/",
                "kdn study-fleet-merge --zip-dir ./android_bundles --out-zip kdn_fleet_merged.zip",
                "kdn paper-build --zip kdn_fleet_merged.zip --venue foci --out-zip kdn_paper_artifacts.zip",
            ],
        }
    return {
        "target_os": "linux",
        "commands": [
            "kdn study-fleet-merge --zip-dir /var/lib/kdn-study/bundles --out-zip kdn_fleet_merged.zip",
            "kdn paper-build --zip kdn_fleet_merged.zip --venue foci --out-zip kdn_paper_artifacts.zip",
        ],
    }


__all__ = [
    "FLEET_SCHEMA_VERSION",
    "correlate_fleet_windows",
    "merge_study_fleet_zips",
    "build_sample_fleet_demo_zips",
    "build_fleet_merger_os_plan",
]
