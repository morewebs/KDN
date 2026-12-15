"""
Project KDN v2.63.0 — Live Telemetry v3 Alert-to-Carrier Correlation &
Incident Bundle Diff Engine (`kdn.gui.telemetry_diff`)
======================================================================

Parses Prometheus 0.0.4 exposition text from KDN's `/metrics` endpoint
(or `IncidentTimelineRecorder` / JSON snapshots), diffs pre-outage baseline
vs. post-outage incident state, and correlates `BlackoutAlertEngine` alerts
with per-carrier RTT/failover regressions and DPI fault surges.

Platform scope: Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union

from .observability import (
    INCIDENT_PRESETS,
    AlertRecord,
    BlackoutAlertEngine,
    IncidentEvent,
    IncidentTimelineRecorder,
    PrometheusMetricsExporter,
    generate_preset_incident_timeline,
)

TELEMETRY_DIFF_SCHEMA_VERSION = "kdn.telemetry_diff.v1"
VALID_TARGET_OS = ("windows", "linux", "android-root")

_METRIC_LINE_RE = re.compile(
    r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([-+]?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)$"
)
_LABEL_PAIR_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')

_RULE_MITIGATIONS: Dict[str, Dict[str, Any]] = {
    "dns_sinkhole_storm": {
        "vector": "DNS_POISONING",
        "mitigation": "Quarantine poisoned resolvers via `kdn dns-profile` and shift traffic to DoT/DoH/DoQ + VayDNS/Chinvat AAAA pool.",
        "recommended_carriers": ["dns", "chinvat-vaydns", "doh-doq"],
    },
    "rtt_spike": {
        "vector": "LATENCY_THROTTLE_OR_PACKET_STALL",
        "mitigation": "Enable AmneziaWG 3.1 CPS decoys or QUIC/MASQUE DCID rotation and let Discounted-UCB bandit demote stalled endpoints.",
        "recommended_carriers": ["amneziawg-v2", "quic-masque", "splithttp"],
    },
    "packet_loss_surge": {
        "vector": "UDP_OR_CELLULAR_THROTTLE",
        "mitigation": "Switch from raw UDP to Hysteria2 port-hopping or SplitHTTP/TLS-SNI fragmentation with wrong-seq decoys.",
        "recommended_carriers": ["hysteria2", "splithttp", "fakehttp"],
    },
    "carrier_rst_storm": {
        "vector": "ACTIVE_TCP_RST_INJECTION",
        "mitigation": "Activate TLS ClientHello SNI fragmentation (`tls-record-split` / WinDivert / nfqueue) or Reality/ShadowTLS.",
        "recommended_carriers": ["splithttp", "fakehttp", "shadowtls"],
    },
    "carrier_flap_storm": {
        "vector": "MULTI_CARRIER_INSTABILITY",
        "mitigation": "Pin top-ranked carrier in `EndpointSupervisor` with damped bandit gamma and verify local ISP regime via `kdn study-fleet-merge`.",
        "recommended_carriers": ["dns", "amneziawg-v2", "splithttp"],
    },
}


def _unescape_prom_label(val: str) -> str:
    return val.replace('\\"', '"').replace("\\n", "\n").replace("\\\\", "\\")


def _parse_labels(raw: Optional[str]) -> Dict[str, str]:
    if not raw:
        return {}
    out: Dict[str, str] = {}
    for m in _LABEL_PAIR_RE.finditer(raw):
        out[m.group(1)] = _unescape_prom_label(m.group(2))
    return out


def parse_prometheus_exposition(
    text: str,
    *,
    label: str = "prometheus_scrape",
) -> Dict[str, Any]:
    """Parse KDN Prometheus 0.0.4 exposition text into a canonical telemetry snapshot."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Prometheus exposition text must be a non-empty string.")

    carrier_rtt_ms: Dict[str, float] = {}
    dpi_faults_by_type: Counter[str] = Counter()
    dpi_faults_by_asn: Counter[str] = Counter()
    dns_sinkhole_blocks: Dict[str, int] = {}
    active_alerts: Dict[str, Dict[str, Any]] = {}
    failover_switches_total = 0
    timeline_events_total = 0
    uptime_sec = 0.0
    parsed_samples = 0

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        m = _METRIC_LINE_RE.match(line)
        if not m:
            continue
        metric_name, raw_labels, raw_val = m.group(1), m.group(2), m.group(3)
        labels = _parse_labels(raw_labels)
        val = float(raw_val)
        parsed_samples += 1

        if metric_name == "kdn_carrier_rtt_milliseconds":
            carrier = labels.get("carrier", "unknown")
            carrier_rtt_ms[carrier] = round(val, 2)
        elif metric_name == "kdn_dpi_faults_detected_total":
            ftype = labels.get("fault_type", "unknown")
            asn = labels.get("asn", "unknown")
            dpi_faults_by_type[ftype] += int(round(val))
            dpi_faults_by_asn[asn] += int(round(val))
        elif metric_name == "kdn_dns_sinkhole_blocks_total":
            ip = labels.get("sinkhole_ip", "unknown")
            dns_sinkhole_blocks[ip] = dns_sinkhole_blocks.get(ip, 0) + int(round(val))
        elif metric_name == "kdn_incident_alerts_active":
            rule = labels.get("rule", "unknown")
            sev = labels.get("severity", "WARNING")
            prev = active_alerts.get(rule)
            cnt = int(round(val))
            if prev is None:
                active_alerts[rule] = {"severity": sev, "count": cnt}
            else:
                prev["count"] += cnt
                if sev == "CRITICAL":
                    prev["severity"] = "CRITICAL"
        elif metric_name == "kdn_carrier_failover_switches_total":
            failover_switches_total = int(round(val))
        elif metric_name == "kdn_incident_timeline_events_total":
            timeline_events_total = int(round(val))
        elif metric_name == "kdn_engine_uptime_seconds":
            uptime_sec = round(val, 3)

    if parsed_samples == 0:
        raise ValueError("No valid Prometheus metric samples found in input text.")

    return {
        "label": label,
        "source_format": "prometheus_text",
        "parsed_samples": parsed_samples,
        "uptime_sec": uptime_sec,
        "carrier_rtt_ms": dict(sorted(carrier_rtt_ms.items())),
        "dpi_faults_by_type": dict(sorted(dpi_faults_by_type.items())),
        "dpi_faults_by_asn": dict(sorted(dpi_faults_by_asn.items())),
        "dns_sinkhole_blocks": dict(sorted(dns_sinkhole_blocks.items())),
        "active_alerts": dict(sorted(active_alerts.items())),
        "failover_switches_total": failover_switches_total,
        "timeline_events_total": timeline_events_total,
    }


def snapshot_from_incident_timeline(
    events: Iterable[Union[IncidentEvent, Dict[str, Any]]],
    alerts: Optional[Iterable[AlertRecord]] = None,
    *,
    carrier_switches: int = 0,
    label: str = "incident_timeline",
) -> Dict[str, Any]:
    """Convert an IncidentTimelineRecorder / event list into a canonical telemetry snapshot."""
    ev_objs: List[IncidentEvent] = [
        ev if isinstance(ev, IncidentEvent) else IncidentEvent.from_dict(ev)
        for ev in events
    ]
    alert_list = (
        list(alerts)
        if alerts is not None
        else BlackoutAlertEngine().evaluate(ev_objs, carrier_switches=carrier_switches)
    )
    prom_text = PrometheusMetricsExporter().render(
        uptime_sec=float(len(ev_objs) * 10.0),
        ops_by_kind={"timeline_replay": len(ev_objs)},
        carrier_switches=carrier_switches,
        events=ev_objs,
        alerts=alert_list,
    )
    snap = parse_prometheus_exposition(prom_text, label=label)
    snap["source_format"] = "incident_timeline"
    return snap


def normalize_telemetry_snapshot(
    source: Union[str, IncidentTimelineRecorder, Dict[str, Any]],
    *,
    label: str = "snapshot",
) -> Dict[str, Any]:
    """Normalize Prometheus text, IncidentTimelineRecorder, or dict into a canonical snapshot."""
    if isinstance(source, str):
        return parse_prometheus_exposition(source, label=label)
    if isinstance(source, IncidentTimelineRecorder):
        return snapshot_from_incident_timeline(source.events, label=label)
    if isinstance(source, dict):
        if "prometheus_text" in source and isinstance(source["prometheus_text"], str):
            return parse_prometheus_exposition(source["prometheus_text"], label=str(source.get("label", label)))
        if "events" in source and isinstance(source["events"], list):
            return snapshot_from_incident_timeline(
                source["events"],
                carrier_switches=int(source.get("carrier_switches", 0)),
                label=str(source.get("label", label)),
            )
        return {
            "label": str(source.get("label", label)),
            "source_format": str(source.get("source_format", "snapshot_dict")),
            "parsed_samples": int(source.get("parsed_samples", 0)),
            "uptime_sec": float(source.get("uptime_sec", 0.0)),
            "carrier_rtt_ms": {
                str(k): round(float(v), 2)
                for k, v in sorted((source.get("carrier_rtt_ms") or {}).items())
            },
            "dpi_faults_by_type": {
                str(k): int(v)
                for k, v in sorted((source.get("dpi_faults_by_type") or {}).items())
            },
            "dpi_faults_by_asn": {
                str(k): int(v)
                for k, v in sorted((source.get("dpi_faults_by_asn") or {}).items())
            },
            "dns_sinkhole_blocks": {
                str(k): int(v)
                for k, v in sorted((source.get("dns_sinkhole_blocks") or {}).items())
            },
            "active_alerts": dict(sorted((source.get("active_alerts") or {}).items())),
            "failover_switches_total": int(source.get("failover_switches_total", 0)),
            "timeline_events_total": int(source.get("timeline_events_total", 0)),
        }
    raise ValueError(f"Unsupported telemetry snapshot type: {type(source).__name__}")


def build_telemetry_diff_os_commands(
    *,
    target_os: str = "linux",
    preset: str = "iran-nin-2026-escalation",
) -> Dict[str, Any]:
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Valid: {VALID_TARGET_OS}")
    commands = {
        "linux": {
            "scrape_baseline": "curl -sS http://127.0.0.1:7337/metrics -o kdn_baseline.prom",
            "scrape_incident": "curl -sS http://127.0.0.1:7337/metrics -o kdn_incident.prom",
            "run_live_diff": "kdn telemetry-diff --baseline-file kdn_baseline.prom --incident-file kdn_incident.prom --target-os linux",
            "run_preset_demo": f"kdn telemetry-diff --preset {preset} --target-os linux",
        },
        "windows": {
            "scrape_baseline": "Invoke-WebRequest -Uri http://127.0.0.1:7337/metrics -OutFile kdn_baseline.prom",
            "scrape_incident": "Invoke-WebRequest -Uri http://127.0.0.1:7337/metrics -OutFile kdn_incident.prom",
            "run_live_diff": "kdn telemetry-diff --baseline-file kdn_baseline.prom --incident-file kdn_incident.prom --target-os windows",
            "run_preset_demo": f"kdn telemetry-diff --preset {preset} --target-os windows",
        },
        "android-root": {
            "scrape_baseline": "su -c 'curl -sS http://127.0.0.1:7337/metrics -o /sdcard/Download/kdn_baseline.prom'",
            "scrape_incident": "su -c 'curl -sS http://127.0.0.1:7337/metrics -o /sdcard/Download/kdn_incident.prom'",
            "run_live_diff": "su -c 'kdn telemetry-diff --baseline-file /sdcard/Download/kdn_baseline.prom --incident-file /sdcard/Download/kdn_incident.prom --target-os android-root'",
            "run_preset_demo": f"su -c 'kdn telemetry-diff --preset {preset} --target-os android-root'",
        },
    }
    return {
        "target_os": target_os,
        "selected": commands[target_os],
        "all_platforms": commands,
    }


def diff_telemetry_snapshots(
    baseline: Union[str, IncidentTimelineRecorder, Dict[str, Any]],
    incident: Union[str, IncidentTimelineRecorder, Dict[str, Any]],
    *,
    rtt_regression_pct: float = 25.0,
    rtt_severe_pct: float = 75.0,
    evidence_type: str = "live_telemetry_diff",
    target_os: str = "linux",
    preset: str = "iran-nin-2026-escalation",
) -> Dict[str, Any]:
    """Diff baseline vs. incident telemetry snapshots and correlate alerts to degraded carriers."""
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Valid: {VALID_TARGET_OS}")
    if rtt_regression_pct < 0 or rtt_severe_pct < rtt_regression_pct:
        raise ValueError("Require 0 <= rtt_regression_pct <= rtt_severe_pct.")

    base = normalize_telemetry_snapshot(baseline, label="baseline")
    inc = normalize_telemetry_snapshot(incident, label="incident")

    all_carriers = sorted(set(base["carrier_rtt_ms"]) | set(inc["carrier_rtt_ms"]))
    carrier_diffs: List[Dict[str, Any]] = []
    degraded_carriers: List[str] = []
    severe_carriers: List[str] = []

    for carrier in all_carriers:
        b_rtt = base["carrier_rtt_ms"].get(carrier)
        i_rtt = inc["carrier_rtt_ms"].get(carrier)
        if b_rtt is None and i_rtt is not None:
            status = "NEW_CARRIER"
            delta = round(i_rtt, 2)
            pct = None
        elif b_rtt is not None and i_rtt is None:
            status = "CARRIER_DROPPED"
            delta = round(-b_rtt, 2)
            pct = -100.0
            degraded_carriers.append(carrier)
            severe_carriers.append(carrier)
        else:
            assert b_rtt is not None and i_rtt is not None
            delta = round(i_rtt - b_rtt, 2)
            pct = round(((i_rtt - b_rtt) / max(b_rtt, 1.0)) * 100.0, 1)
            if pct >= rtt_severe_pct:
                status = "DEGRADED_SEVERE"
                degraded_carriers.append(carrier)
                severe_carriers.append(carrier)
            elif pct >= rtt_regression_pct:
                status = "DEGRADED_MODERATE"
                degraded_carriers.append(carrier)
            elif pct <= -rtt_regression_pct:
                status = "IMPROVED"
            else:
                status = "STABLE"

        carrier_diffs.append(
            {
                "carrier": carrier,
                "baseline_rtt_ms": b_rtt,
                "incident_rtt_ms": i_rtt,
                "delta_rtt_ms": delta,
                "pct_change": pct,
                "status": status,
            }
        )

    def _counter_deltas(before: Dict[str, int], after: Dict[str, int]) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for key in sorted(set(before) | set(after)):
            diff_val = int(after.get(key, 0)) - int(before.get(key, 0))
            if diff_val != 0:
                out[key] = diff_val
        return out

    dpi_fault_deltas = _counter_deltas(base["dpi_faults_by_type"], inc["dpi_faults_by_type"])
    asn_fault_deltas = _counter_deltas(base["dpi_faults_by_asn"], inc["dpi_faults_by_asn"])
    sinkhole_deltas = _counter_deltas(base["dns_sinkhole_blocks"], inc["dns_sinkhole_blocks"])
    delta_failover_switches = inc["failover_switches_total"] - base["failover_switches_total"]
    delta_timeline_events = inc["timeline_events_total"] - base["timeline_events_total"]

    # Alert-to-carrier correlation
    alert_correlations: List[Dict[str, Any]] = []
    all_rules = sorted(set(base["active_alerts"]) | set(inc["active_alerts"]))
    critical_new_alerts = 0

    for rule in all_rules:
        b_al = base["active_alerts"].get(rule)
        i_al = inc["active_alerts"].get(rule)
        b_cnt = int(b_al["count"]) if b_al else 0
        i_cnt = int(i_al["count"]) if i_al else 0
        delta_cnt = i_cnt - b_cnt
        if delta_cnt <= 0:
            continue
        severity = str((i_al or {}).get("severity", "WARNING"))
        if severity == "CRITICAL":
            critical_new_alerts += 1
        meta = _RULE_MITIGATIONS.get(
            rule,
            {
                "vector": "UNCLASSIFIED_ANOMALY",
                "mitigation": "Inspect raw incident timeline and run `kdn dpi-classify` for vector confirmation.",
                "recommended_carriers": ["splithttp", "amneziawg-v2", "dns"],
            },
        )
        matched_carriers = [c for c in degraded_carriers]
        confidence = "HIGH" if (matched_carriers and (sum(v for v in dpi_fault_deltas.values() if v > 0) > 0 or sum(v for v in sinkhole_deltas.values() if v > 0) > 0)) else (
            "MEDIUM" if matched_carriers or delta_failover_switches > 0 else "LOW"
        )
        alert_correlations.append(
            {
                "rule": rule,
                "severity": severity,
                "baseline_count": b_cnt,
                "incident_count": i_cnt,
                "delta_count": delta_cnt,
                "vector": meta["vector"],
                "correlated_degraded_carriers": matched_carriers,
                "confidence": confidence,
                "recommended_carriers": meta["recommended_carriers"],
                "mitigation": meta["mitigation"],
            }
        )

    total_new_sinkholes = sum(v for v in sinkhole_deltas.values() if v > 0)
    total_new_dpi_faults = sum(v for v in dpi_fault_deltas.values() if v > 0)

    if critical_new_alerts >= 1 or len(severe_carriers) >= 2 or total_new_sinkholes >= 2:
        verdict = "CRITICAL_BLACKOUT_ESCALATION"
    elif degraded_carriers or alert_correlations or total_new_dpi_faults >= 2 or delta_failover_switches >= 2:
        verdict = "ELEVATED_DPI_DEGRADATION"
    elif total_new_dpi_faults > 0 or delta_failover_switches > 0:
        verdict = "MINOR_DRIFT"
    else:
        verdict = "NOMINAL_STABLE"

    core_payload = {
        "schema_version": TELEMETRY_DIFF_SCHEMA_VERSION,
        "evidence_type": evidence_type,
        "verdict": verdict,
        "baseline_summary": {
            "label": base["label"],
            "source_format": base["source_format"],
            "carrier_count": len(base["carrier_rtt_ms"]),
            "failover_switches_total": base["failover_switches_total"],
            "timeline_events_total": base["timeline_events_total"],
        },
        "incident_summary": {
            "label": inc["label"],
            "source_format": inc["source_format"],
            "carrier_count": len(inc["carrier_rtt_ms"]),
            "failover_switches_total": inc["failover_switches_total"],
            "timeline_events_total": inc["timeline_events_total"],
        },
        "deltas": {
            "failover_switches": delta_failover_switches,
            "timeline_events": delta_timeline_events,
            "dpi_faults_by_type": dpi_fault_deltas,
            "dpi_faults_by_asn": asn_fault_deltas,
            "dns_sinkhole_blocks": sinkhole_deltas,
        },
        "carrier_diffs": carrier_diffs,
        "degraded_carriers": degraded_carriers,
        "alert_correlations": alert_correlations,
    }
    digest = hashlib.sha256(
        json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        **core_payload,
        "diff_sha256": digest,
        "os_commands": build_telemetry_diff_os_commands(target_os=target_os, preset=preset),
    }


def run_preset_telemetry_diff(
    preset: str = "iran-nin-2026-escalation",
    *,
    rtt_regression_pct: float = 25.0,
    rtt_severe_pct: float = 75.0,
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Run a reproducible pre- vs. post-outage Prometheus diff using a built-in KDN incident preset."""
    if preset not in INCIDENT_PRESETS:
        raise ValueError(f"Unknown incident preset '{preset}'. Valid: {INCIDENT_PRESETS}")

    # Build a clean pre-outage baseline Prometheus exposition matching the preset carriers
    incident_rec = generate_preset_incident_timeline(preset)
    incident_events = incident_rec.events
    incident_alerts = BlackoutAlertEngine().evaluate(incident_events, carrier_switches=4)

    baseline_rec = IncidentTimelineRecorder(maxlen=32)
    seen_carriers = sorted({ev.carrier for ev in incident_events})
    baseline_rtts = {
        "splithttp": 120.0,
        "fakehttp": 145.0,
        "dns": 180.0,
        "quic-masque": 135.0,
        "hysteria2": 150.0,
        "amneziawg-v2": 115.0,
    }
    first_asn = incident_events[0].asn if incident_events else "AS44244"
    for idx, carrier in enumerate(seen_carriers):
        baseline_rec.record_event(
            "baseline_probe_ok",
            asn=first_asn,
            carrier=carrier,
            evasion="nominal",
            rtt_ms=baseline_rtts.get(carrier, 140.0),
            loss_rate=0.0,
            severity="INFO",
            ts_unix=1765676400.0 + idx * 5.0,
        )

    exporter = PrometheusMetricsExporter()
    baseline_prom = exporter.render(
        uptime_sec=600.0,
        ops_by_kind={"probe": len(seen_carriers)},
        carrier_switches=0,
        events=baseline_rec.events,
        alerts=[],
    )
    incident_prom = exporter.render(
        uptime_sec=1200.0,
        ops_by_kind={"probe": len(seen_carriers) + len(incident_events)},
        carrier_switches=4,
        events=incident_events,
        alerts=incident_alerts,
    )

    result = diff_telemetry_snapshots(
        baseline_prom,
        incident_prom,
        rtt_regression_pct=rtt_regression_pct,
        rtt_severe_pct=rtt_severe_pct,
        evidence_type="preset_simulation_diff",
        target_os=target_os,
        preset=preset,
    )
    result["preset"] = preset
    return result


__all__ = [
    "TELEMETRY_DIFF_SCHEMA_VERSION",
    "VALID_TARGET_OS",
    "parse_prometheus_exposition",
    "snapshot_from_incident_timeline",
    "normalize_telemetry_snapshot",
    "build_telemetry_diff_os_commands",
    "diff_telemetry_snapshots",
    "run_preset_telemetry_diff",
]
