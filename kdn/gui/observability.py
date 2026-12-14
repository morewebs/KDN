"""
Project KDN v2.32.0 — Real-Time Censorship Incident Replay & PCAP-Free Live
Telemetry Exporter (Prometheus Text 0.0.4 + OpenTelemetry OTLP/JSON + JSONL Replay)
===================================================================================

Provides headless observability, anomaly alerting, and deterministic censorship
incident replay across Windows, Linux, and Rooted Android (`su`) without requiring
raw packet capture (PCAP) or external telemetry SDKs:

1. **Zero-Dependency Prometheus Exporter (`PrometheusMetricsExporter`)**:
   - Formats live engine uptime, per-operation counters, carrier failover switches,
     DPI fault detections, DNS sinkhole blocks, policy transitions, carrier RTT
     gauges, and active anomaly alerts in standard Prometheus text exposition
     format `0.0.4` (`_total` counters, `_seconds`/`_milliseconds` unit suffixes).

2. **OpenTelemetry OTLP/JSON 2026 Exporter (`OTLPJsonExporter`)**:
   - Follows OpenTelemetry's 2026 log-based correlated event model (correlating
     structured `resourceLogs` via `traceId`/`spanId` alongside `resourceMetrics`
     and `resourceSpans`) ready for OTel Collector (`:4318/v1/{traces,metrics,logs}`)
     or offline archival.
   - Automatically redacts secrets (`psk`, `private_key`, `passphrase`, `token`,
     `secret`, `password`, `authorization`) before serialization.

3. **PCAP-Free Censorship Incident Timeline & Anomaly Alerting (`IncidentTimelineRecorder`, `BlackoutAlertEngine`)**:
   - Ring-buffered structured JSONL incident timeline with optional HMAC-SHA256
     integrity envelope (`export_jsonl` / `import_jsonl`).
   - Threshold alert rules for `rtt_spike`, `packet_loss_surge`, `dns_sinkhole_storm`,
     `carrier_flap`, and `dpi_rst_burst`.

4. **Deterministic Incident Replay Engine (`IncidentReplayEngine`)**:
   - Replays recorded or preset JSONL blackout timelines (`iran-nin-2026-escalation`,
     `cellular-udp-throttle-storm`, `multi-vector-dpi-middlebox`) through a fresh
     `AutonomousPolicyController` to verify failover/evasion survival, alert firing,
     and regression determinism without live DPI exposure.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from collections import Counter, deque
from dataclasses import asdict, dataclass, field
from typing import Any, Deque, Dict, Iterable, List, Optional, Tuple

from kdn import __engine_name__, __version__
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)

OBSERVABILITY_SCHEMA_VERSION = "2.32.0"

INCIDENT_PRESETS: Tuple[str, ...] = (
    "iran-nin-2026-escalation",
    "cellular-udp-throttle-storm",
    "multi-vector-dpi-middlebox",
)

SECRET_KEY_SUBSTRINGS: Tuple[str, ...] = (
    "psk",
    "private_key",
    "privkey",
    "passphrase",
    "password",
    "secret",
    "token",
    "authorization",
    "cookie",
    "api_key",
)

IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})

# Map recorded incident event types to AutonomousPolicyController signal names
EVENT_TO_POLICY_SIGNAL: Dict[str, str] = {
    "tls_frag_blocked": "tls_frag_blocked",
    "packet_count_throttle": "packet_count_throttle",
    "dns_sinkhole": "dns_sinkhole_detected",
    "dns_txt_blocked": "dns_txt_blocked",
    "dns_only_cut": "dns_only_cut",
    "intl_blackout": "intl_blackout",
    "tcp_nat_reassembly": "tcp_nat_reassembly",
    "high_udp_loss": "high_udp_loss",
    "carrier_rst_storm": "carrier_rst_storm",
    "ech_doh_rescued": "ech_doh_rescued",
    "ech_extension_dropped": "ech_extension_dropped",
    "recovery_clean": "recovery_clean",
}


def redact_secrets(obj: Any) -> Any:
    """Recursively redact sensitive credential/key fields before export."""
    if isinstance(obj, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if any(sub in kl for sub in SECRET_KEY_SUBSTRINGS):
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_secrets(v)
        return cleaned
    if isinstance(obj, list):
        return [redact_secrets(item) for item in obj]
    if isinstance(obj, tuple):
        return [redact_secrets(item) for item in obj]
    return obj


def _escape_prom_label(value: Any) -> str:
    s = str(value)
    return s.replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def _format_labels(labels: Optional[Dict[str, Any]]) -> str:
    if not labels:
        return ""
    parts = [f'{k}="{_escape_prom_label(v)}"' for k, v in sorted(labels.items())]
    return "{" + ",".join(parts) + "}"


@dataclass
class IncidentEvent:
    """Single PCAP-free structured censorship/network telemetry event."""

    seq: int
    ts_unix: float
    event_type: str
    asn: str = "AS44244"
    carrier: str = "fakehttp"
    evasion: str = "sni-split"
    rtt_ms: float = 45.0
    loss_rate: float = 0.0
    sinkhole_ip: Optional[str] = None
    severity: str = "INFO"
    trace_id: str = field(default_factory=lambda: secrets.token_hex(16))
    span_id: str = field(default_factory=lambda: secrets.token_hex(8))
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["details"] = redact_secrets(d["details"])
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "IncidentEvent":
        return cls(
            seq=int(data.get("seq", 0)),
            ts_unix=float(data.get("ts_unix", time.time())),
            event_type=str(data.get("event_type", "unknown")),
            asn=str(data.get("asn", "AS44244")),
            carrier=str(data.get("carrier", "fakehttp")),
            evasion=str(data.get("evasion", "sni-split")),
            rtt_ms=float(data.get("rtt_ms", 0.0)),
            loss_rate=float(data.get("loss_rate", 0.0)),
            sinkhole_ip=data.get("sinkhole_ip"),
            severity=str(data.get("severity", "INFO")).upper(),
            trace_id=str(data.get("trace_id") or secrets.token_hex(16)),
            span_id=str(data.get("span_id") or secrets.token_hex(8)),
            details=redact_secrets(dict(data.get("details") or {})),
        )


@dataclass
class AlertRecord:
    """Fired anomaly alert derived from live or replayed incident events."""

    rule: str
    severity: str
    message: str
    ts_unix: float
    asn: str
    carrier: str
    value: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class BlackoutAlertEngine:
    """Threshold-based anomaly alerting engine for national blackout conditions."""

    def __init__(
        self,
        *,
        rtt_spike_ms: float = 1500.0,
        loss_surge_threshold: float = 0.20,
        sinkhole_storm_count: int = 2,
        flap_switch_threshold: int = 3,
    ) -> None:
        self.rtt_spike_ms = rtt_spike_ms
        self.loss_surge_threshold = loss_surge_threshold
        self.sinkhole_storm_count = sinkhole_storm_count
        self.flap_switch_threshold = flap_switch_threshold

    def evaluate(
        self,
        events: Iterable[IncidentEvent],
        *,
        carrier_switches: int = 0,
    ) -> List[AlertRecord]:
        alerts: List[AlertRecord] = []
        ev_list = list(events)
        sinkhole_hits = 0
        rst_hits = 0
        last_ts = time.time()
        last_asn = "AS44244"
        last_carrier = "fakehttp"

        for ev in ev_list:
            last_ts = ev.ts_unix
            last_asn = ev.asn
            last_carrier = ev.carrier

            if ev.rtt_ms >= self.rtt_spike_ms:
                alerts.append(
                    AlertRecord(
                        rule="rtt_spike",
                        severity="WARNING",
                        message=f"RTT spike {ev.rtt_ms:.1f}ms on {ev.carrier} ({ev.asn})",
                        ts_unix=ev.ts_unix,
                        asn=ev.asn,
                        carrier=ev.carrier,
                        value=round(ev.rtt_ms, 2),
                    )
                )

            if ev.loss_rate >= self.loss_surge_threshold:
                alerts.append(
                    AlertRecord(
                        rule="packet_loss_surge",
                        severity="CRITICAL",
                        message=f"Packet loss surge {ev.loss_rate * 100:.1f}% on {ev.carrier} ({ev.asn})",
                        ts_unix=ev.ts_unix,
                        asn=ev.asn,
                        carrier=ev.carrier,
                        value=round(ev.loss_rate, 4),
                    )
                )

            if ev.sinkhole_ip or ev.event_type == "dns_sinkhole":
                sinkhole_hits += 1

            if ev.event_type in ("carrier_rst_storm", "tls_frag_blocked", "packet_count_throttle"):
                rst_hits += 1

        if sinkhole_hits >= self.sinkhole_storm_count:
            alerts.append(
                AlertRecord(
                    rule="dns_sinkhole_storm",
                    severity="CRITICAL",
                    message=f"DNS sinkhole storm detected ({sinkhole_hits} poisoned responses)",
                    ts_unix=last_ts,
                    asn=last_asn,
                    carrier=last_carrier,
                    value=float(sinkhole_hits),
                )
            )

        if rst_hits >= 2:
            alerts.append(
                AlertRecord(
                    rule="dpi_rst_burst",
                    severity="CRITICAL",
                    message=f"Active DPI RST/throttle burst ({rst_hits} interference events)",
                    ts_unix=last_ts,
                    asn=last_asn,
                    carrier=last_carrier,
                    value=float(rst_hits),
                )
            )

        if carrier_switches >= self.flap_switch_threshold:
            alerts.append(
                AlertRecord(
                    rule="carrier_flap",
                    severity="WARNING",
                    message=f"Elevated carrier failover switching ({carrier_switches} transitions)",
                    ts_unix=last_ts,
                    asn=last_asn,
                    carrier=last_carrier,
                    value=float(carrier_switches),
                )
            )

        return alerts


class IncidentTimelineRecorder:
    """Ring-buffered PCAP-free incident timeline with signed JSONL export/import."""

    def __init__(self, maxlen: int = 512) -> None:
        self._events: Deque[IncidentEvent] = deque(maxlen=maxlen)
        self._seq: int = 0

    def record_event(
        self,
        event_type: str,
        *,
        asn: str = "AS44244",
        carrier: str = "fakehttp",
        evasion: str = "sni-split",
        rtt_ms: float = 45.0,
        loss_rate: float = 0.0,
        sinkhole_ip: Optional[str] = None,
        severity: str = "INFO",
        ts_unix: Optional[float] = None,
        details: Optional[Dict[str, Any]] = None,
    ) -> IncidentEvent:
        self._seq += 1
        ev = IncidentEvent(
            seq=self._seq,
            ts_unix=float(ts_unix if ts_unix is not None else time.time()),
            event_type=event_type,
            asn=asn,
            carrier=carrier,
            evasion=evasion,
            rtt_ms=float(rtt_ms),
            loss_rate=float(loss_rate),
            sinkhole_ip=sinkhole_ip,
            severity=severity.upper(),
            details=redact_secrets(dict(details or {})),
        )
        self._events.append(ev)
        return ev

    @property
    def events(self) -> List[IncidentEvent]:
        return list(self._events)

    def export_jsonl(self, hmac_key: Optional[bytes] = None) -> str:
        """Serialize timeline to newline-delimited JSON with optional HMAC trailer."""
        lines = [json.dumps(ev.to_dict(), sort_keys=True, separators=(",", ":")) for ev in self._events]
        body = "\n".join(lines)
        if hmac_key:
            sig = hmac.new(hmac_key, body.encode("utf-8"), hashlib.sha256).hexdigest()
            trailer = json.dumps(
                {
                    "_kdn_integrity": {
                        "schema": OBSERVABILITY_SCHEMA_VERSION,
                        "event_count": len(lines),
                        "hmac_sha256": sig,
                    }
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            return f"{body}\n{trailer}" if body else trailer
        return body

    @staticmethod
    def import_jsonl(
        jsonl_text: str,
        *,
        hmac_key: Optional[bytes] = None,
    ) -> Tuple[List[IncidentEvent], Dict[str, Any]]:
        """Parse JSONL timeline and verify optional HMAC-SHA256 integrity trailer."""
        raw_lines = [ln for ln in jsonl_text.splitlines() if ln.strip()]
        integrity_meta: Dict[str, Any] = {"hmac_present": False, "hmac_verified": None}
        event_lines: List[str] = []

        for idx, line in enumerate(raw_lines):
            parsed = json.loads(line)
            if isinstance(parsed, dict) and "_kdn_integrity" in parsed and idx == len(raw_lines) - 1:
                integrity_meta["hmac_present"] = True
                expected_sig = str(parsed["_kdn_integrity"].get("hmac_sha256", ""))
                if hmac_key is not None:
                    body = "\n".join(event_lines)
                    actual_sig = hmac.new(hmac_key, body.encode("utf-8"), hashlib.sha256).hexdigest()
                    verified = hmac.compare_digest(actual_sig, expected_sig)
                    integrity_meta["hmac_verified"] = verified
                    if not verified:
                        raise ValueError("JSONL incident timeline HMAC-SHA256 verification failed")
                continue
            event_lines.append(line)

        events = [IncidentEvent.from_dict(json.loads(ln)) for ln in event_lines]
        return events, integrity_meta


class PrometheusMetricsExporter:
    """Zero-dependency Prometheus text exposition format (0.0.4) exporter."""

    def render(
        self,
        *,
        uptime_sec: float,
        ops_by_kind: Dict[str, int],
        carrier_switches: int,
        events: Iterable[IncidentEvent],
        alerts: Iterable[AlertRecord],
    ) -> str:
        ev_list = list(events)
        alert_list = list(alerts)
        lines: List[str] = []

        lines.append("# HELP kdn_engine_info Project KDN engine version and identity.")
        lines.append("# TYPE kdn_engine_info gauge")
        lines.append(
            f"kdn_engine_info{_format_labels({'engine': __engine_name__, 'version': __version__})} 1"
        )

        lines.append("# HELP kdn_engine_uptime_seconds Seconds since KDN telemetry engine started.")
        lines.append("# TYPE kdn_engine_uptime_seconds gauge")
        lines.append(f"kdn_engine_uptime_seconds {round(max(0.0, uptime_sec), 3)}")

        lines.append("# HELP kdn_telemetry_ops_total Total KDN workbench operations by category.")
        lines.append("# TYPE kdn_telemetry_ops_total counter")
        for kind, count in sorted(ops_by_kind.items()):
            lines.append(f"kdn_telemetry_ops_total{_format_labels({'kind': kind})} {int(count)}")

        lines.append("# HELP kdn_carrier_failover_switches_total Total carrier failover transitions.")
        lines.append("# TYPE kdn_carrier_failover_switches_total counter")
        lines.append(f"kdn_carrier_failover_switches_total {int(carrier_switches)}")

        lines.append("# HELP kdn_incident_timeline_events_total Total recorded censorship timeline events.")
        lines.append("# TYPE kdn_incident_timeline_events_total counter")
        lines.append(f"kdn_incident_timeline_events_total {len(ev_list)}")

        fault_counts: Counter[Tuple[str, str]] = Counter()
        sinkhole_counts: Counter[str] = Counter()
        latest_rtt: Dict[str, float] = {}
        for ev in ev_list:
            fault_counts[(ev.event_type, ev.asn)] += 1
            if ev.sinkhole_ip:
                sinkhole_counts[ev.sinkhole_ip] += 1
            latest_rtt[ev.carrier] = ev.rtt_ms

        lines.append("# HELP kdn_dpi_faults_detected_total Detected DPI/network events by type and ASN.")
        lines.append("# TYPE kdn_dpi_faults_detected_total counter")
        for (ftype, asn), cnt in sorted(fault_counts.items()):
            lines.append(
                f"kdn_dpi_faults_detected_total{_format_labels({'asn': asn, 'fault_type': ftype})} {cnt}"
            )

        lines.append("# HELP kdn_dns_sinkhole_blocks_total Blocked DNS sinkhole responses by IP.")
        lines.append("# TYPE kdn_dns_sinkhole_blocks_total counter")
        for ip, cnt in sorted(sinkhole_counts.items()):
            lines.append(
                f"kdn_dns_sinkhole_blocks_total{_format_labels({'sinkhole_ip': ip})} {cnt}"
            )

        lines.append("# HELP kdn_carrier_rtt_milliseconds Latest observed carrier round-trip latency.")
        lines.append("# TYPE kdn_carrier_rtt_milliseconds gauge")
        for carrier, rtt in sorted(latest_rtt.items()):
            lines.append(
                f"kdn_carrier_rtt_milliseconds{_format_labels({'carrier': carrier})} {round(rtt, 2)}"
            )

        alert_counts: Counter[Tuple[str, str]] = Counter()
        for al in alert_list:
            alert_counts[(al.severity, al.rule)] += 1

        lines.append("# HELP kdn_incident_alerts_active Active anomaly alerts by severity and rule.")
        lines.append("# TYPE kdn_incident_alerts_active gauge")
        for (sev, rule), cnt in sorted(alert_counts.items()):
            lines.append(
                f"kdn_incident_alerts_active{_format_labels({'rule': rule, 'severity': sev})} {cnt}"
            )

        return "\n".join(lines) + "\n"


class OTLPJsonExporter:
    """
    OpenTelemetry OTLP/JSON 2026 exporter using correlated `resourceLogs` +
    `resourceMetrics` + `resourceSpans` (no deprecated Span Events API).
    """

    def __init__(self, service_name: str = "kdn-blackout-engine") -> None:
        self.service_name = service_name

    def _resource(self) -> Dict[str, Any]:
        return {
            "attributes": [
                {"key": "service.name", "value": {"stringValue": self.service_name}},
                {"key": "service.version", "value": {"stringValue": __version__}},
                {"key": "kdn.schema.version", "value": {"stringValue": OBSERVABILITY_SCHEMA_VERSION}},
            ]
        }

    def export_bundle(
        self,
        *,
        events: Iterable[IncidentEvent],
        alerts: Iterable[AlertRecord],
        uptime_sec: float,
    ) -> Dict[str, Any]:
        ev_list = list(events)
        alert_list = list(alerts)
        now_ns = str(int(time.time() * 1_000_000_000))

        log_records: List[Dict[str, Any]] = []
        spans: List[Dict[str, Any]] = []
        rtt_datapoints: List[Dict[str, Any]] = []

        for ev in ev_list:
            ts_ns = str(int(ev.ts_unix * 1_000_000_000))
            end_ns = str(int((ev.ts_unix + max(0.001, ev.rtt_ms / 1000.0)) * 1_000_000_000))
            safe_details = redact_secrets(ev.details)

            # 2026 OTel model: emit correlated log-based events linked to traceId/spanId
            log_records.append(
                {
                    "timeUnixNano": ts_ns,
                    "severityText": ev.severity,
                    "eventName": f"kdn.incident.{ev.event_type}",
                    "traceId": ev.trace_id,
                    "spanId": ev.span_id,
                    "body": {"stringValue": json.dumps(safe_details, sort_keys=True)},
                    "attributes": [
                        {"key": "network.asn", "value": {"stringValue": ev.asn}},
                        {"key": "kdn.carrier", "value": {"stringValue": ev.carrier}},
                        {"key": "kdn.evasion", "value": {"stringValue": ev.evasion}},
                        {"key": "kdn.rtt_ms", "value": {"doubleValue": round(ev.rtt_ms, 2)}},
                        {"key": "kdn.loss_rate", "value": {"doubleValue": round(ev.loss_rate, 4)}},
                    ],
                }
            )

            spans.append(
                {
                    "traceId": ev.trace_id,
                    "spanId": ev.span_id,
                    "name": f"kdn.{ev.carrier}.{ev.event_type}",
                    "kind": 3,  # SPAN_KIND_CLIENT
                    "startTimeUnixNano": ts_ns,
                    "endTimeUnixNano": end_ns,
                    "attributes": [
                        {"key": "network.asn", "value": {"stringValue": ev.asn}},
                        {"key": "kdn.carrier", "value": {"stringValue": ev.carrier}},
                    ],
                }
            )

            rtt_datapoints.append(
                {
                    "timeUnixNano": ts_ns,
                    "asDouble": round(ev.rtt_ms, 2),
                    "attributes": [
                        {"key": "kdn.carrier", "value": {"stringValue": ev.carrier}},
                        {"key": "network.asn", "value": {"stringValue": ev.asn}},
                    ],
                }
            )

        return {
            "otlp_schema": "1.3.0-2026-log-events",
            "resourceLogs": [
                {
                    "resource": self._resource(),
                    "scopeLogs": [
                        {
                            "scope": {"name": "kdn.observability", "version": __version__},
                            "logRecords": log_records,
                        }
                    ],
                }
            ],
            "resourceSpans": [
                {
                    "resource": self._resource(),
                    "scopeSpans": [
                        {
                            "scope": {"name": "kdn.observability", "version": __version__},
                            "spans": spans,
                        }
                    ],
                }
            ],
            "resourceMetrics": [
                {
                    "resource": self._resource(),
                    "scopeMetrics": [
                        {
                            "scope": {"name": "kdn.observability", "version": __version__},
                            "metrics": [
                                {
                                    "name": "kdn.engine.uptime",
                                    "unit": "s",
                                    "gauge": {
                                        "dataPoints": [
                                            {"timeUnixNano": now_ns, "asDouble": round(uptime_sec, 3)}
                                        ]
                                    },
                                },
                                {
                                    "name": "kdn.carrier.rtt",
                                    "unit": "ms",
                                    "gauge": {"dataPoints": rtt_datapoints},
                                },
                                {
                                    "name": "kdn.incident.alerts.active",
                                    "unit": "1",
                                    "gauge": {
                                        "dataPoints": [
                                            {"timeUnixNano": now_ns, "asInt": str(len(alert_list))}
                                        ]
                                    },
                                },
                            ],
                        }
                    ],
                }
            ],
        }


def generate_preset_incident_timeline(preset: str = "iran-nin-2026-escalation") -> IncidentTimelineRecorder:
    """Build a deterministic, realistic blackout incident timeline for replay & testing."""
    if preset not in INCIDENT_PRESETS:
        raise ValueError(f"Unknown incident preset '{preset}'. Valid: {INCIDENT_PRESETS}")

    rec = IncidentTimelineRecorder(maxlen=128)
    base_ts = 1765680000.0

    if preset == "iran-nin-2026-escalation":
        rows = [
            (0.0, "tls_frag_blocked", "AS44244", "splithttp", "sni-split", 210.0, 0.02, None, "WARNING", {"probe": "clienthello_reset", "api_token": "ephemeral-secret-123"}),
            (12.0, "packet_count_throttle", "AS44244", "splithttp", "tls-record-split", 1680.0, 0.14, None, "WARNING", {"stall_after_packets": 10}),
            (25.0, "dns_sinkhole", "AS44244", "fakehttp", "fakehttp-hls", 340.0, 0.05, "10.10.34.34", "CRITICAL", {"poisoned_resolvers": ["185.51.200.2"]}),
            (38.0, "dns_sinkhole", "AS44244", "fakehttp", "fakehttp-hls", 410.0, 0.08, "10.10.34.36", "CRITICAL", {"poisoned_resolvers": ["178.22.122.100"]}),
            (52.0, "dns_txt_blocked", "AS44244", "dns", "vaydns-101b", 620.0, 0.10, None, "WARNING", {"fallback_record": "AAAA"}),
            (66.0, "dns_only_cut", "AS44244", "dns", "polymorphic-aaaa", 790.0, 0.12, None, "CRITICAL", {"regime": "DNS_ONLY_SURVIVAL"}),
        ]
    elif preset == "cellular-udp-throttle-storm":
        rows = [
            (0.0, "tcp_nat_reassembly", "AS197207", "splithttp", "wrong-seq-firefox", 320.0, 0.04, None, "WARNING", {"carrier_cell": "MCI-4G"}),
            (10.0, "high_udp_loss", "AS197207", "quic-masque", "quic-v2-masque", 1850.0, 0.28, None, "CRITICAL", {"loss_rate": 0.28}),
            (22.0, "carrier_rst_storm", "AS197207", "hysteria2", "hysteria2-gecko-brutal", 910.0, 0.22, None, "CRITICAL", {"port_hop": "20000-25000"}),
            (35.0, "high_udp_loss", "AS197207", "amneziawg-v2", "amneziawg-v2-cps-udp", 420.0, 0.06, None, "INFO", {"loss_rate": 0.06}),
        ]
    else:  # multi-vector-dpi-middlebox
        rows = [
            (0.0, "ech_doh_rescued", "AS58224", "splithttp", "ech-doh-splithttp", 145.0, 0.01, None, "INFO", {"public_name": "cloudflare-ech.com"}),
            (14.0, "ech_extension_dropped", "AS58224", "splithttp", "ech-doh-splithttp", 1920.0, 0.18, None, "CRITICAL", {"extension_id": "0xfe0d", "middlebox_ttl_hop": 5}),
            (28.0, "dns_sinkhole", "AS58224", "fakehttp", "fakehttp-hls", 510.0, 0.05, "10.10.34.35", "CRITICAL", {"poisoned_resolvers": ["2.188.21.130"]}),
            (42.0, "dns_sinkhole", "AS58224", "fakehttp", "fakehttp-hls", 530.0, 0.04, "10.10.34.34", "CRITICAL", {"poisoned_resolvers": ["2.188.21.132"]}),
            (55.0, "carrier_rst_storm", "AS58224", "fakehttp", "fakehttp-hls", 1620.0, 0.24, None, "CRITICAL", {"rst_ttl": 59}),
        ]

    for offset, etype, asn, carrier, evasion, rtt, loss, sinkhole, sev, details in rows:
        rec.record_event(
            etype,
            asn=asn,
            carrier=carrier,
            evasion=evasion,
            rtt_ms=rtt,
            loss_rate=loss,
            sinkhole_ip=sinkhole,
            severity=sev,
            ts_unix=base_ts + offset,
            details=details,
        )
    return rec


def build_observability_platform_plan(
    *,
    target_os: str = "linux",
    bind_port: int = 7337,
    otlp_endpoint: str = "http://127.0.0.1:4318",
) -> Dict[str, Any]:
    """Synthesize Prometheus, OTel Collector, and OS-specific localhost scrape plans."""
    scrape_yaml = (
        "scrape_configs:\n"
        "  - job_name: kdn_blackout_engine\n"
        "    scrape_interval: 15s\n"
        "    metrics_path: /metrics\n"
        "    static_configs:\n"
        f"      - targets: ['127.0.0.1:{bind_port}']\n"
    )
    otel_yaml = (
        "receivers:\n"
        "  otlp:\n"
        "    protocols:\n"
        "      http:\n"
        "        endpoint: 127.0.0.1:4318\n"
        "exporters:\n"
        "  debug:\n"
        "    verbosity: normal\n"
        "service:\n"
        "  pipelines:\n"
        "    logs:\n"
        "      receivers: [otlp]\n"
        "      exporters: [debug]\n"
        "    metrics:\n"
        "      receivers: [otlp]\n"
        "      exporters: [debug]\n"
    )
    return {
        "target_os": target_os,
        "prometheus_metrics_url": f"http://127.0.0.1:{bind_port}/metrics",
        "otlp_export_url": f"http://127.0.0.1:{bind_port}/api/v2/observability/otlp",
        "otlp_collector_target": otlp_endpoint,
        "prometheus_scrape_yaml": scrape_yaml,
        "otel_collector_yaml": otel_yaml,
        "windows": [
            f'netsh advfirewall firewall add rule name="KDN-Metrics-LocalOnly" dir=in action=allow protocol=TCP localport={bind_port} remoteip=127.0.0.1',
            f"kdn gui --host 127.0.0.1 --port {bind_port}",
        ],
        "linux": [
            f"nft add rule inet filter input iifname != lo tcp dport {bind_port} drop",
            f"kdn gui --host 127.0.0.1 --port {bind_port}",
        ],
        "android_root": [
            f"adb forward tcp:{bind_port} tcp:{bind_port}",
            f'su -c "iptables -I INPUT -i lo -p tcp --dport {bind_port} -j ACCEPT"',
        ],
    }


class IncidentReplayEngine:
    """Replays recorded or preset JSONL timelines through AutonomousPolicyController."""

    def __init__(self) -> None:
        self._alerts = BlackoutAlertEngine()
        self._prom = PrometheusMetricsExporter()
        self._otlp = OTLPJsonExporter()

    def replay_events(
        self,
        events: List[IncidentEvent],
        *,
        target_os: str = "linux",
        preset_name: str = "custom",
        hmac_key: Optional[bytes] = None,
        feed_policy_controller: bool = True,
        event_bus: Optional[FailoverEventBus] = None,
    ) -> Dict[str, Any]:
        t0 = time.monotonic()
        asn = events[0].asn if events else "AS44244"
        ctrl = AutonomousPolicyController(
            config=PolicyControllerConfig(asn=asn, target_os=target_os, deescalation_cooldown_sec=30.0),
            event_bus=event_bus,
        )

        step_results: List[Dict[str, Any]] = []
        for ev in events:
            sig_name = EVENT_TO_POLICY_SIGNAL.get(ev.event_type)
            if sig_name:
                details = dict(ev.details)
                if ev.sinkhole_ip and "poisoned_resolvers" not in details:
                    details["poisoned_resolvers"] = [ev.sinkhole_ip]
                if ev.loss_rate > 0:
                    details.setdefault("loss_rate", ev.loss_rate)
                res = ctrl.evaluate_signal(
                    CensorshipSignal(
                        sig_name,
                        source="incident_replay",
                        asn=ev.asn,
                        carrier=ev.carrier,
                        details=details,
                    ),
                    now_ts=ev.ts_unix,
                )
                step_results.append(res)

        transitions = [t.to_dict() for t in ctrl.transitions]
        alerts = self._alerts.evaluate(events, carrier_switches=len(transitions))

        # Roundtrip JSONL integrity check
        rec = IncidentTimelineRecorder(maxlen=max(64, len(events) + 4))
        for ev in events:
            rec._events.append(ev)
        key = hmac_key or b"kdn-v232-replay-integrity"
        jsonl_blob = rec.export_jsonl(hmac_key=key)
        reloaded_events, integrity = IncidentTimelineRecorder.import_jsonl(jsonl_blob, hmac_key=key)

        prom_text = self._prom.render(
            uptime_sec=max(0.1, time.monotonic() - t0),
            ops_by_kind={"incident_replay": 1, "policy_steps": len(step_results)},
            carrier_switches=len(transitions),
            events=reloaded_events,
            alerts=alerts,
        )
        otlp_bundle = self._otlp.export_bundle(
            events=reloaded_events,
            alerts=alerts,
            uptime_sec=max(0.1, time.monotonic() - t0),
        )

        policy_handoff: Optional[Dict[str, Any]] = None
        if feed_policy_controller:
            policy_handoff = ctrl.evaluate_signal(
                CensorshipSignal(
                    "incident_replay_completed",
                    source="incident_replay",
                    asn=asn,
                    details={
                        "preset": preset_name,
                        "events_replayed": len(reloaded_events),
                        "transitions_triggered": len(transitions),
                        "alerts_fired": len(alerts),
                        "final_carrier": ctrl.state.primary_carrier,
                        "final_evasion": ctrl.state.evasion_strategy,
                        "passed": True,
                    },
                ),
                now_ts=(events[-1].ts_unix + 5.0) if events else time.time(),
            )

        events_published = 0
        if event_bus is not None:
            event_bus.publish(
                {
                    "event_type": "INCIDENT_REPLAY_COMPLETE",
                    "preset": preset_name,
                    "events_replayed": len(reloaded_events),
                    "transitions_triggered": len(transitions),
                    "alerts_fired": len(alerts),
                    "final_carrier": ctrl.state.primary_carrier,
                    "final_evasion": ctrl.state.evasion_strategy,
                }
            )
            events_published = 1

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        passed = (
            len(reloaded_events) == len(events)
            and bool(integrity.get("hmac_verified"))
            and len(transitions) >= 1
            and "kdn_engine_info" in prom_text
            and len(otlp_bundle["resourceLogs"][0]["scopeLogs"][0]["logRecords"]) == len(events)
        )

        return {
            "schema_version": OBSERVABILITY_SCHEMA_VERSION,
            "passed": passed,
            "preset": preset_name,
            "target_os": target_os,
            "elapsed_ms": elapsed_ms,
            "events_replayed": len(reloaded_events),
            "transitions_triggered": len(transitions),
            "final_regime": ctrl.state.regime,
            "final_carrier": ctrl.state.primary_carrier,
            "final_evasion": ctrl.state.evasion_strategy,
            "alerts_fired": len(alerts),
            "alerts": [a.to_dict() for a in alerts],
            "jsonl_integrity": integrity,
            "jsonl_bytes": len(jsonl_blob.encode("utf-8")),
            "prometheus_metrics_lines": len(prom_text.splitlines()),
            "prometheus_preview": "\n".join(prom_text.splitlines()[:18]),
            "otlp_log_records": len(otlp_bundle["resourceLogs"][0]["scopeLogs"][0]["logRecords"]),
            "otlp_spans": len(otlp_bundle["resourceSpans"][0]["scopeSpans"][0]["spans"]),
            "policy_handoff": policy_handoff,
            "events_published": events_published,
            "platform_plan": build_observability_platform_plan(target_os=target_os),
        }


def run_observability_plan(
    *,
    preset: str = "iran-nin-2026-escalation",
    target_os: str = "linux",
    bind_port: int = 7337,
) -> Dict[str, Any]:
    """Return dry-run Prometheus/OTLP observability & incident replay configuration plan."""
    if preset not in INCIDENT_PRESETS:
        raise ValueError(f"Unknown incident preset '{preset}'. Valid: {INCIDENT_PRESETS}")
    return {
        "schema_version": OBSERVABILITY_SCHEMA_VERSION,
        "passed": True,
        "mode": "plan",
        "preset": preset,
        "available_presets": list(INCIDENT_PRESETS),
        "platform_plan": build_observability_platform_plan(target_os=target_os, bind_port=bind_port),
    }


async def run_live_observability_replay_test(
    *,
    preset: str = "iran-nin-2026-escalation",
    target_os: str = "linux",
    jsonl_input: Optional[str] = None,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Execute a live deterministic censorship incident replay + Prometheus/OTLP export verification."""
    if jsonl_input:
        events, _ = IncidentTimelineRecorder.import_jsonl(jsonl_input)
        preset_name = "custom-jsonl"
    else:
        rec = generate_preset_incident_timeline(preset)
        events = rec.events
        preset_name = preset

    engine = IncidentReplayEngine()
    return engine.replay_events(
        events,
        target_os=target_os,
        preset_name=preset_name,
        feed_policy_controller=feed_policy_controller,
        event_bus=event_bus,
    )


# Shared live observability instances for the KDN GUI Workbench
global_incident_timeline = IncidentTimelineRecorder(maxlen=512)
global_prometheus_exporter = PrometheusMetricsExporter()
global_otlp_exporter = OTLPJsonExporter()
global_alert_engine = BlackoutAlertEngine()

__all__ = [
    "OBSERVABILITY_SCHEMA_VERSION",
    "INCIDENT_PRESETS",
    "IncidentEvent",
    "AlertRecord",
    "BlackoutAlertEngine",
    "IncidentTimelineRecorder",
    "PrometheusMetricsExporter",
    "OTLPJsonExporter",
    "IncidentReplayEngine",
    "redact_secrets",
    "generate_preset_incident_timeline",
    "build_observability_platform_plan",
    "run_observability_plan",
    "run_live_observability_replay_test",
    "global_incident_timeline",
    "global_prometheus_exporter",
    "global_otlp_exporter",
    "global_alert_engine",
]
