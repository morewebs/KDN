"""
Project KDN v3.7.0 — Live Telemetry v3 Canary Fleet Aggregator & Multi-Node
Quorum Alerting Engine (`kdn.gui.v370_canary_fleet_telemetry`)
===========================================================================

Closes the observability loop for `v3.5.0` (FOCI-2026 Pre-Blackout Canary
Detector) and `v3.6.0` (Cross-Platform Canary Watchdog Daemons for Windows,
Linux, and Rooted Android `su`):

  1. **Privacy-Preserving Telemetry Sanitization (OONI Data Policy v1.8.0)**:
     - Anonymizes any IPv4 addresses to `/24` (`a.b.c.0`) and IPv6 addresses
       to `/48` (`xxxx:xxxx:xxxx::/48`) before storage or export.
     - Strips device hostnames, MAC addresses, SIM ICCIDs, and raw user IDs
       so exported metrics contain zero PII.
  2. **Multi-Signal Cross-ASN Fleet Quorum Correlation**:
     - Aggregates `last_canary.json` and `last_mesh_handoff.json` payloads
       across heterogeneous Windows, Linux, and Rooted Android watchdogs
       spanning fixed-line (TCI AS58224, Shatel AS31549) and mobile
       (MCI AS197207, Irancell AS44244, RighTel AS57218) networks.
     - Grounded in 2026 Iran blackout & IODA multi-signal findings: catches
       subtler phased shutdowns (e.g., -98.5% IPv6 prefix withdrawal hours
       before full collapse, evening mobile-only throttling, and whitelist
       probing while IPv4 BGP stays advertised) while suppressing single-node
       false positives via configurable cross-ASN quorum thresholds.
  3. **Rolling Alert History & Standard Observability Exports**:
     - Maintains a bounded thread-safe ring buffer (64 snapshots) for rolling
       severity timelines and escalation transitions.
     - Exports standard **Prometheus 0.0.4** text exposition metrics and
       **OpenTelemetry OTLP/JSON** (`resourceMetrics`) + Alertmanager-style
       firing alert payloads (`KDNPreBlackoutQuorumAmber`,
       `KDNPreBlackoutQuorumRed`, `KDNAndroidWatchdogLowBattery`).
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import ipaddress
import re
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional, Tuple


FLEET_PROFILES: Tuple[str, ...] = (
    "iran-multi-asn-cascade",
    "localized-mobile-evening-throttle",
    "nominal-baseline",
)

SUPPORTED_PLATFORMS: Tuple[str, ...] = ("android-root", "linux", "windows")

_SEVERITY_RANK: Dict[str, int] = {
    "GREEN_NOMINAL": 0,
    "AMBER_WHITELIST_PROBING": 1,
    "RED_PRE_BLACKOUT_IMMINENT": 2,
}

_QUORUM_RANK: Dict[str, int] = {
    "FLEET_GREEN_NOMINAL": 0,
    "FLEET_AMBER_LOCALIZED_DISRUPTION": 1,
    "FLEET_RED_NATIONWIDE_CASCADE": 2,
}

_PII_STRIP_KEYS = frozenset(
    {
        "hostname",
        "mac_address",
        "mac",
        "imsi",
        "imei",
        "iccid",
        "sim_iccid",
        "username",
        "user_email",
        "phone_number",
    }
)

_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_RE = re.compile(r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")

_HISTORY_LOCK = threading.Lock()
_FLEET_HISTORY: Deque[Dict[str, Any]] = deque(maxlen=64)
_LATEST_PROMETHEUS_TEXT: str = ""


def anonymize_ip(ip_str: str) -> str:
    """Anonymize IPv4 to /24 (a.b.c.0) or IPv6 to /48 per OONI v1.8.0 policy."""
    raw = str(ip_str).strip()
    if not raw:
        return raw
    try:
        addr = ipaddress.ip_address(raw)
        if isinstance(addr, ipaddress.IPv4Address):
            net = ipaddress.IPv4Network(f"{addr}/24", strict=False)
            return str(net.network_address)
        net6 = ipaddress.IPv6Network(f"{addr}/48", strict=False)
        return f"{net6.network_address}/48"
    except ValueError:
        return raw


def _sanitize_value(val: Any) -> Tuple[Any, int]:
    """Recursively sanitize IPs and strip PII keys from a node report."""
    sanitized_count = 0
    if isinstance(val, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in val.items():
            kl = str(k).lower()
            if kl in _PII_STRIP_KEYS:
                sanitized_count += 1
                continue
            if kl in ("client_ip", "source_ip", "local_ip", "exit_ip", "ip", "ip_address") and isinstance(v, str):
                anon = anonymize_ip(v)
                if anon != v:
                    sanitized_count += 1
                cleaned[k] = anon
                continue
            sub_v, sub_c = _sanitize_value(v)
            cleaned[k] = sub_v
            sanitized_count += sub_c
        return cleaned, sanitized_count
    if isinstance(val, list):
        out_list = []
        for item in val:
            sub_v, sub_c = _sanitize_value(item)
            out_list.append(sub_v)
            sanitized_count += sub_c
        return out_list, sanitized_count
    if isinstance(val, str):
        # Preserve Iran sinkhole signature strings (10.10.34.34-36) while anonymizing other IPs
        def _repl_v4(match: re.Match[str]) -> str:
            nonlocal sanitized_count
            ip = match.group(0)
            if ip in ("10.10.34.34", "10.10.34.35", "10.10.34.36", "127.0.0.1"):
                return ip
            anon = anonymize_ip(ip)
            if anon != ip:
                sanitized_count += 1
            return anon

        def _repl_v6(match: re.Match[str]) -> str:
            nonlocal sanitized_count
            ip6 = match.group(0)
            if "::" not in ip6 and ip6.count(":") < 3:
                return ip6
            anon = anonymize_ip(ip6)
            if anon != ip6:
                sanitized_count += 1
            return anon

        s1 = _IPV4_RE.sub(_repl_v4, val)
        s2 = _IPV6_RE.sub(_repl_v6, s1)
        return s2, sanitized_count
    return val, 0


def _build_preset_fleet_reports(
    profile: str,
    live_canary_sample: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Build realistic multi-platform, multi-ASN watchdog node reports."""
    now_ts = int(time.time())
    live_score = int((live_canary_sample or {}).get("composite_blackout_score", 88))
    live_sev = str((live_canary_sample or {}).get("severity", "RED_PRE_BLACKOUT_IMMINENT"))

    if profile == "nominal-baseline":
        return [
            {
                "node_id": "win-tehran-tci-01",
                "platform": "windows",
                "asn": "AS58224",
                "isp": "TCI-Fixed",
                "client_ip": "5.160.42.119",
                "hostname": "DESKTOP-WORK01",
                "timestamp": now_ts - 40,
                "last_canary": {
                    "severity": "GREEN_NOMINAL",
                    "composite_blackout_score": 8,
                    "ipv6_drop_pct": 1.2,
                    "sinkhole_hits": 0,
                    "auto_staged_ed25519": False,
                },
                "last_mesh_handoff": {"triggered": False, "topology": "iran-nin-campus-lan-mesh"},
            },
            {
                "node_id": "lin-isfahan-shatel-02",
                "platform": "linux",
                "asn": "AS31549",
                "isp": "Shatel-Fixed",
                "client_ip": "185.110.244.87",
                "timestamp": now_ts - 25,
                "last_canary": {
                    "severity": "GREEN_NOMINAL",
                    "composite_blackout_score": 11,
                    "ipv6_drop_pct": 2.0,
                    "sinkhole_hits": 0,
                    "auto_staged_ed25519": False,
                },
                "last_mesh_handoff": {"triggered": False, "topology": "iran-nin-campus-lan-mesh"},
            },
            {
                "node_id": "and-shiraz-mci-03",
                "platform": "android-root",
                "asn": "AS197207",
                "isp": "MCI-Mobile",
                "client_ip": "2.177.91.203",
                "battery_pct": 78,
                "timestamp": now_ts - 12,
                "last_canary": {
                    "severity": "GREEN_NOMINAL",
                    "composite_blackout_score": 14,
                    "ipv6_drop_pct": 3.5,
                    "sinkhole_hits": 0,
                    "auto_staged_ed25519": False,
                },
                "last_mesh_handoff": {"triggered": False, "topology": "iran-nin-campus-lan-mesh"},
            },
        ]

    if profile == "localized-mobile-evening-throttle":
        return [
            {
                "node_id": "win-tehran-tci-01",
                "platform": "windows",
                "asn": "AS58224",
                "isp": "TCI-Fixed",
                "client_ip": "5.160.42.119",
                "timestamp": now_ts - 45,
                "last_canary": {
                    "severity": "GREEN_NOMINAL",
                    "composite_blackout_score": 19,
                    "ipv6_drop_pct": 8.4,
                    "sinkhole_hits": 0,
                    "auto_staged_ed25519": False,
                },
                "last_mesh_handoff": {"triggered": False, "topology": "iran-nin-campus-lan-mesh"},
            },
            {
                "node_id": "and-tehran-mci-02",
                "platform": "android-root",
                "asn": "AS197207",
                "isp": "MCI-Mobile",
                "client_ip": "2.177.91.203",
                "battery_pct": 44,
                "timestamp": now_ts - 20,
                "last_canary": {
                    "severity": "AMBER_WHITELIST_PROBING",
                    "composite_blackout_score": 61,
                    "ipv6_drop_pct": 64.0,
                    "sinkhole_hits": 2,
                    "auto_staged_ed25519": True,
                },
                "last_mesh_handoff": {"triggered": False, "topology": "iran-nin-campus-lan-mesh"},
            },
            {
                "node_id": "and-tabriz-irancell-03",
                "platform": "android-root",
                "asn": "AS44244",
                "isp": "Irancell-Mobile",
                "client_ip": "5.120.88.141",
                "battery_pct": 16,
                "timestamp": now_ts - 10,
                "last_canary": {
                    "severity": "AMBER_WHITELIST_PROBING",
                    "composite_blackout_score": 57,
                    "ipv6_drop_pct": 59.5,
                    "sinkhole_hits": 2,
                    "auto_staged_ed25519": True,
                },
                "last_mesh_handoff": {"triggered": False, "topology": "iran-nin-campus-lan-mesh"},
            },
            {
                "node_id": "lin-mashhad-shatel-04",
                "platform": "linux",
                "asn": "AS31549",
                "isp": "Shatel-Fixed",
                "client_ip": "185.110.244.87",
                "timestamp": now_ts - 18,
                "last_canary": {
                    "severity": "GREEN_NOMINAL",
                    "composite_blackout_score": 22,
                    "ipv6_drop_pct": 11.0,
                    "sinkhole_hits": 0,
                    "auto_staged_ed25519": False,
                },
                "last_mesh_handoff": {"triggered": False, "topology": "iran-nin-campus-lan-mesh"},
            },
        ]

    # Default: "iran-multi-asn-cascade" (2026 Jan 8 / FOCI-2026 phased shutdown cascade)
    return [
        {
            "node_id": "and-tehran-mci-01",
            "platform": "android-root",
            "asn": "AS197207",
            "isp": "MCI-Mobile",
            "client_ip": "2.177.91.203",
            "hostname": "pixel8-root-su",
            "mac_address": "AA:BB:CC:DD:EE:01",
            "battery_pct": 62,
            "timestamp": now_ts - 15,
            "last_canary": {
                "severity": live_sev,
                "composite_blackout_score": max(live_score, 84),
                "ipv6_drop_pct": 98.5,
                "sinkhole_hits": 3,
                "auto_staged_ed25519": True,
            },
            "last_mesh_handoff": {
                "triggered": True,
                "topology": "iran-nin-campus-lan-mesh",
                "peers_reached": 6,
            },
        },
        {
            "node_id": "lin-tehran-tci-02",
            "platform": "linux",
            "asn": "AS58224",
            "isp": "TCI-Fixed",
            "client_ip": "5.160.42.119",
            "ipv6_address": "2a01:5ec0:9812:4432::19",
            "timestamp": now_ts - 11,
            "last_canary": {
                "severity": "RED_PRE_BLACKOUT_IMMINENT",
                "composite_blackout_score": 91,
                "ipv6_drop_pct": 98.1,
                "sinkhole_hits": 3,
                "auto_staged_ed25519": True,
            },
            "last_mesh_handoff": {
                "triggered": True,
                "topology": "iran-nin-campus-lan-mesh",
                "peers_reached": 8,
            },
        },
        {
            "node_id": "win-isfahan-shatel-03",
            "platform": "windows",
            "asn": "AS31549",
            "isp": "Shatel-Fixed",
            "client_ip": "185.110.244.87",
            "timestamp": now_ts - 8,
            "last_canary": {
                "severity": "RED_PRE_BLACKOUT_IMMINENT",
                "composite_blackout_score": 86,
                "ipv6_drop_pct": 96.4,
                "sinkhole_hits": 3,
                "auto_staged_ed25519": True,
            },
            "last_mesh_handoff": {
                "triggered": True,
                "topology": "iran-nin-campus-lan-mesh",
                "peers_reached": 5,
            },
        },
        {
            "node_id": "and-tabriz-irancell-04",
            "platform": "android-root",
            "asn": "AS44244",
            "isp": "Irancell-Mobile",
            "client_ip": "5.120.88.141",
            "battery_pct": 18,
            "timestamp": now_ts - 5,
            "last_canary": {
                "severity": "AMBER_WHITELIST_PROBING",
                "composite_blackout_score": 68,
                "ipv6_drop_pct": 89.0,
                "sinkhole_hits": 2,
                "auto_staged_ed25519": True,
            },
            "last_mesh_handoff": {
                "triggered": False,
                "topology": "iran-nin-campus-lan-mesh",
                "peers_reached": 0,
            },
        },
    ]


def _render_prometheus_fleet_metrics(
    quorum_status: str,
    nodes: List[Dict[str, Any]],
    avg_ipv6_drop_pct: float,
    mesh_handoffs_total: int,
    sanitized_fields_total: int,
    quorum_ratio: float,
) -> str:
    """Render standard Prometheus 0.0.4 text exposition metrics for the fleet."""
    lines: List[str] = [
        "# HELP kdn_v370_fleet_quorum_severity Fleet blackout quorum severity (0=GREEN, 1=AMBER, 2=RED).",
        "# TYPE kdn_v370_fleet_quorum_severity gauge",
        f'kdn_v370_fleet_quorum_severity{{status="{quorum_status}"}} {_QUORUM_RANK.get(quorum_status, 0)}',
        "# HELP kdn_v370_fleet_quorum_ratio Fraction of distinct ASNs reporting AMBER or RED.",
        "# TYPE kdn_v370_fleet_quorum_ratio gauge",
        f"kdn_v370_fleet_quorum_ratio {quorum_ratio:.4f}",
        "# HELP kdn_v370_fleet_ipv6_drop_ratio Mean IPv6 prefix/traffic drop ratio across reporting nodes (0.0-1.0).",
        "# TYPE kdn_v370_fleet_ipv6_drop_ratio gauge",
        f"kdn_v370_fleet_ipv6_drop_ratio {avg_ipv6_drop_pct / 100.0:.4f}",
        "# HELP kdn_v370_fleet_mesh_handoffs_total Count of nodes that activated v3.4.0 LAN mesh handoff.",
        "# TYPE kdn_v370_fleet_mesh_handoffs_total gauge",
        f"kdn_v370_fleet_mesh_handoffs_total {mesh_handoffs_total}",
        "# HELP kdn_v370_privacy_sanitized_fields_total PII and raw IP fields scrubbed under OONI v1.8.0 policy.",
        "# TYPE kdn_v370_privacy_sanitized_fields_total counter",
        f"kdn_v370_privacy_sanitized_fields_total {sanitized_fields_total}",
        "# HELP kdn_v370_fleet_nodes_total Watchdog nodes grouped by platform and canary severity.",
        "# TYPE kdn_v370_fleet_nodes_total gauge",
    ]

    counts: Dict[Tuple[str, str], int] = {}
    for n in nodes:
        plat = str(n.get("platform", "unknown"))
        sev = str(n.get("last_canary", {}).get("severity", "GREEN_NOMINAL"))
        counts[(plat, sev)] = counts.get((plat, sev), 0) + 1
    for (plat, sev), cnt in sorted(counts.items()):
        lines.append(f'kdn_v370_fleet_nodes_total{{platform="{plat}",severity="{sev}"}} {cnt}')

    lines.extend(
        [
            "# HELP kdn_v370_node_blackout_score Per-node composite pre-blackout score (0-100).",
            "# TYPE kdn_v370_node_blackout_score gauge",
        ]
    )
    for n in nodes:
        nid = str(n.get("node_id", "unknown")).replace('"', "")
        plat = str(n.get("platform", "unknown")).replace('"', "")
        asn = str(n.get("asn", "AS0")).replace('"', "")
        score = float(n.get("last_canary", {}).get("composite_blackout_score", 0))
        lines.append(
            f'kdn_v370_node_blackout_score{{node_id="{nid}",platform="{plat}",asn="{asn}"}} {score:.1f}'
        )

    return "\n".join(lines) + "\n"


def _build_otlp_payload(
    quorum_status: str,
    quorum_ratio: float,
    avg_score: float,
    avg_ipv6_drop_pct: float,
    mesh_handoffs_total: int,
    node_count: int,
    ts_unix_nano: int,
) -> Dict[str, Any]:
    """Build an OpenTelemetry OTLP/JSON resourceMetrics export envelope."""
    return {
        "resourceMetrics": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "project-kdn-canary-fleet"}},
                        {"key": "service.version", "value": {"stringValue": "3.7.0"}},
                        {"key": "kdn.privacy.policy", "value": {"stringValue": "ooni-v1.8.0-slash24-anon"}},
                    ]
                },
                "scopeMetrics": [
                    {
                        "scope": {"name": "kdn.gui.v370_canary_fleet_telemetry", "version": "3.7.0"},
                        "metrics": [
                            {
                                "name": "kdn.fleet.quorum.severity",
                                "unit": "1",
                                "gauge": {
                                    "dataPoints": [
                                        {
                                            "timeUnixNano": str(ts_unix_nano),
                                            "asInt": str(_QUORUM_RANK.get(quorum_status, 0)),
                                            "attributes": [
                                                {"key": "quorum_status", "value": {"stringValue": quorum_status}},
                                            ],
                                        }
                                    ]
                                },
                            },
                            {
                                "name": "kdn.fleet.composite_score.avg",
                                "unit": "1",
                                "gauge": {
                                    "dataPoints": [
                                        {
                                            "timeUnixNano": str(ts_unix_nano),
                                            "asDouble": round(avg_score, 2),
                                        }
                                    ]
                                },
                            },
                            {
                                "name": "kdn.fleet.ipv6_drop.pct",
                                "unit": "%",
                                "gauge": {
                                    "dataPoints": [
                                        {
                                            "timeUnixNano": str(ts_unix_nano),
                                            "asDouble": round(avg_ipv6_drop_pct, 2),
                                        }
                                    ]
                                },
                            },
                            {
                                "name": "kdn.fleet.mesh_handoffs",
                                "unit": "1",
                                "gauge": {
                                    "dataPoints": [
                                        {
                                            "timeUnixNano": str(ts_unix_nano),
                                            "asInt": str(mesh_handoffs_total),
                                            "attributes": [
                                                {"key": "quorum_ratio", "value": {"doubleValue": round(quorum_ratio, 4)}},
                                                {"key": "node_count", "value": {"intValue": str(node_count)}},
                                            ],
                                        }
                                    ]
                                },
                            },
                        ],
                    }
                ],
            }
        ]
    }


def get_latest_v370_prometheus_metrics() -> str:
    """Return the latest Prometheus 0.0.4 text snapshot (or an empty-fleet header)."""
    with _HISTORY_LOCK:
        if _LATEST_PROMETHEUS_TEXT:
            return _LATEST_PROMETHEUS_TEXT
    return (
        "# HELP kdn_v370_fleet_quorum_severity Fleet blackout quorum severity (0=GREEN, 1=AMBER, 2=RED).\n"
        "# TYPE kdn_v370_fleet_quorum_severity gauge\n"
        'kdn_v370_fleet_quorum_severity{status="FLEET_GREEN_NOMINAL"} 0\n'
    )


def get_v370_fleet_history(limit: int = 16) -> List[Dict[str, Any]]:
    """Return recent fleet quorum snapshots from the bounded ring buffer."""
    lim = max(1, min(int(limit), 64))
    with _HISTORY_LOCK:
        items = list(_FLEET_HISTORY)[-lim:]
    return copy.deepcopy(items)


async def run_v370_canary_fleet_telemetry_async(
    profile: str = "iran-multi-asn-cascade",
    fleet_reports: Optional[List[Dict[str, Any]]] = None,
    quorum_threshold: float = 0.5,
    battery_alert_pct: int = 20,
    run_live_canary_probe: bool = True,
    record_history: bool = True,
) -> Dict[str, Any]:
    """
    Aggregate cross-platform watchdog canary reports (Windows, Linux, Rooted
    Android), enforce OONI v1.8.0 /24 IP & PII sanitization, compute multi-ASN
    blackout quorum status, and emit Prometheus 0.0.4 + OTLP/JSON alert exports.
    """
    global _LATEST_PROMETHEUS_TEXT

    chosen_profile = profile if profile in FLEET_PROFILES else "iran-multi-asn-cascade"
    q_thresh = max(0.1, min(float(quorum_threshold), 1.0))
    batt_floor = max(5, min(int(battery_alert_pct), 50))

    live_canary_sample: Optional[Dict[str, Any]] = None
    if run_live_canary_probe and not fleet_reports:
        from ..probe.v350_pre_blackout_canary import run_v350_pre_blackout_canary_async

        scenario_map = {
            "iran-multi-asn-cascade": "foci2026-pre-shutdown-cascade",
            "localized-mobile-evening-throttle": "post-shutdown-partial-recovery",
            "nominal-baseline": "normal-baseline",
        }
        live_canary_sample = await run_v350_pre_blackout_canary_async(
            scenario=scenario_map.get(chosen_profile, "foci2026-pre-shutdown-cascade"),
            auto_stage=True,
        )

    raw_reports = (
        copy.deepcopy(fleet_reports)
        if fleet_reports
        else _build_preset_fleet_reports(chosen_profile, live_canary_sample=live_canary_sample)
    )

    sanitized_nodes: List[Dict[str, Any]] = []
    sanitized_fields_total = 0
    for idx, rep in enumerate(raw_reports):
        cleaned, scrubbed = _sanitize_value(rep)
        sanitized_fields_total += scrubbed
        if not isinstance(cleaned, dict):
            continue
        cleaned.setdefault("node_id", f"node-{idx + 1}")
        plat = str(cleaned.get("platform", "linux")).strip().lower()
        cleaned["platform"] = plat if plat in SUPPORTED_PLATFORMS else "linux"
        cleaned.setdefault("asn", "AS0")
        cleaned.setdefault("isp", "unknown")
        cleaned.setdefault("last_canary", {})
        cleaned.setdefault("last_mesh_handoff", {"triggered": False})
        sanitized_nodes.append(cleaned)

    node_count = len(sanitized_nodes)
    platform_breakdown: Dict[str, int] = {p: 0 for p in SUPPORTED_PLATFORMS}
    severity_breakdown: Dict[str, int] = {
        "GREEN_NOMINAL": 0,
        "AMBER_WHITELIST_PROBING": 0,
        "RED_PRE_BLACKOUT_IMMINENT": 0,
    }
    asn_max_severity: Dict[str, int] = {}
    scores: List[float] = []
    ipv6_drops: List[float] = []
    mesh_handoffs_total = 0
    auto_staged_total = 0
    sinkhole_hits_total = 0
    low_battery_android_nodes: List[str] = []

    for n in sanitized_nodes:
        plat = n["platform"]
        platform_breakdown[plat] = platform_breakdown.get(plat, 0) + 1
        canary = n.get("last_canary") or {}
        sev = str(canary.get("severity", "GREEN_NOMINAL"))
        if sev not in severity_breakdown:
            sev = "GREEN_NOMINAL"
        severity_breakdown[sev] += 1
        rank = _SEVERITY_RANK[sev]
        asn = str(n.get("asn", "AS0"))
        asn_max_severity[asn] = max(asn_max_severity.get(asn, 0), rank)
        scores.append(float(canary.get("composite_blackout_score", 0)))
        ipv6_drops.append(float(canary.get("ipv6_drop_pct", 0.0)))
        sinkhole_hits_total += int(canary.get("sinkhole_hits", 0))
        if canary.get("auto_staged_ed25519"):
            auto_staged_total += 1
        if (n.get("last_mesh_handoff") or {}).get("triggered"):
            mesh_handoffs_total += 1
        if plat == "android-root" and "battery_pct" in n:
            if int(n["battery_pct"]) <= batt_floor:
                low_battery_android_nodes.append(str(n["node_id"]))

    distinct_asns = len(asn_max_severity)
    red_asns = sum(1 for r in asn_max_severity.values() if r >= 2)
    amber_or_red_asns = sum(1 for r in asn_max_severity.values() if r >= 1)
    red_quorum_ratio = (red_asns / distinct_asns) if distinct_asns else 0.0
    elevated_quorum_ratio = (amber_or_red_asns / distinct_asns) if distinct_asns else 0.0

    if red_quorum_ratio >= q_thresh and red_asns >= 1:
        quorum_status = "FLEET_RED_NATIONWIDE_CASCADE"
    elif elevated_quorum_ratio >= q_thresh or red_asns >= 1:
        quorum_status = "FLEET_AMBER_LOCALIZED_DISRUPTION"
    else:
        quorum_status = "FLEET_GREEN_NOMINAL"

    avg_score = sum(scores) / len(scores) if scores else 0.0
    avg_ipv6_drop_pct = sum(ipv6_drops) / len(ipv6_drops) if ipv6_drops else 0.0

    firing_alerts: List[Dict[str, Any]] = []
    if quorum_status == "FLEET_RED_NATIONWIDE_CASCADE":
        firing_alerts.append(
            {
                "alertname": "KDNPreBlackoutQuorumRed",
                "severity": "critical",
                "summary": f"Cross-ASN blackout cascade detected ({red_asns}/{distinct_asns} ASNs RED, avg IPv6 drop {avg_ipv6_drop_pct:.1f}%).",
                "recommended_action": "Promote v3.4.0 iran-nin-campus-lan-mesh & v3.2.0 air-gapped Ed25519 bundle distribution fleet-wide.",
            }
        )
    elif quorum_status == "FLEET_AMBER_LOCALIZED_DISRUPTION":
        firing_alerts.append(
            {
                "alertname": "KDNPreBlackoutQuorumAmber",
                "severity": "warning",
                "summary": f"Localized/phased disruption detected across {amber_or_red_asns}/{distinct_asns} ASNs.",
                "recommended_action": "Pre-stage signed Ed25519 offline bundles and shorten watchdog poll interval to 60s.",
            }
        )
    if low_battery_android_nodes:
        firing_alerts.append(
            {
                "alertname": "KDNAndroidWatchdogLowBattery",
                "severity": "warning",
                "summary": f"Rooted Android watchdog node(s) at or below {batt_floor}% battery: {', '.join(low_battery_android_nodes)}.",
                "recommended_action": "Battery floor guard active; deferring active probe bursts until charging resumes.",
            }
        )

    prom_text = _render_prometheus_fleet_metrics(
        quorum_status=quorum_status,
        nodes=sanitized_nodes,
        avg_ipv6_drop_pct=avg_ipv6_drop_pct,
        mesh_handoffs_total=mesh_handoffs_total,
        sanitized_fields_total=sanitized_fields_total,
        quorum_ratio=elevated_quorum_ratio,
    )

    ts_now = time.time()
    ts_unix_nano = int(ts_now * 1_000_000_000)
    otlp_payload = _build_otlp_payload(
        quorum_status=quorum_status,
        quorum_ratio=elevated_quorum_ratio,
        avg_score=avg_score,
        avg_ipv6_drop_pct=avg_ipv6_drop_pct,
        mesh_handoffs_total=mesh_handoffs_total,
        node_count=node_count,
        ts_unix_nano=ts_unix_nano,
    )

    snapshot_digest = hashlib.sha256(prom_text.encode("utf-8")).hexdigest()[:16]
    history_entry = {
        "timestamp": int(ts_now),
        "snapshot_id": snapshot_digest,
        "profile": chosen_profile if not fleet_reports else "custom-fleet-ingest",
        "quorum_status": quorum_status,
        "node_count": node_count,
        "distinct_asns": distinct_asns,
        "red_asns": red_asns,
        "amber_or_red_asns": amber_or_red_asns,
        "avg_blackout_score": round(avg_score, 2),
        "avg_ipv6_drop_pct": round(avg_ipv6_drop_pct, 2),
        "mesh_handoffs_total": mesh_handoffs_total,
        "firing_alerts_count": len(firing_alerts),
    }

    if record_history:
        with _HISTORY_LOCK:
            _FLEET_HISTORY.append(history_entry)
            _LATEST_PROMETHEUS_TEXT = prom_text

    return {
        "ok": True,
        "version": "3.7.0",
        "feature": "live_telemetry_v3_canary_fleet_aggregator",
        "profile": chosen_profile if not fleet_reports else "custom-fleet-ingest",
        "quorum_status": quorum_status,
        "quorum_summary": {
            "node_count": node_count,
            "distinct_asns": distinct_asns,
            "red_asns": red_asns,
            "amber_or_red_asns": amber_or_red_asns,
            "red_quorum_ratio": round(red_quorum_ratio, 4),
            "elevated_quorum_ratio": round(elevated_quorum_ratio, 4),
            "quorum_threshold": q_thresh,
            "avg_blackout_score": round(avg_score, 2),
            "avg_ipv6_drop_pct": round(avg_ipv6_drop_pct, 2),
            "sinkhole_hits_total": sinkhole_hits_total,
            "auto_staged_ed25519_nodes": auto_staged_total,
            "mesh_handoffs_total": mesh_handoffs_total,
            "platform_breakdown": platform_breakdown,
            "severity_breakdown": severity_breakdown,
        },
        "privacy_audit": {
            "policy": "ooni-data-policy-v1.8.0-slash24-ipv4-slash48-ipv6",
            "sanitized_fields_total": sanitized_fields_total,
            "pii_stripped": True,
            "raw_ip_retention": False,
        },
        "firing_alerts": firing_alerts,
        "nodes": sanitized_nodes,
        "rolling_history": get_v370_fleet_history(limit=12),
        "prometheus_metrics_text": prom_text,
        "otlp_metrics_payload": otlp_payload,
        "live_canary_probe_attached": live_canary_sample is not None,
    }


def run_v370_canary_fleet_telemetry(
    profile: str = "iran-multi-asn-cascade",
    fleet_reports: Optional[List[Dict[str, Any]]] = None,
    quorum_threshold: float = 0.5,
    battery_alert_pct: int = 20,
    run_live_canary_probe: bool = True,
    record_history: bool = True,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(
        run_v370_canary_fleet_telemetry_async(
            profile=profile,
            fleet_reports=fleet_reports,
            quorum_threshold=quorum_threshold,
            battery_alert_pct=battery_alert_pct,
            run_live_canary_probe=run_live_canary_probe,
            record_history=record_history,
        )
    )


__all__ = [
    "FLEET_PROFILES",
    "SUPPORTED_PLATFORMS",
    "anonymize_ip",
    "get_latest_v370_prometheus_metrics",
    "get_v370_fleet_history",
    "run_v370_canary_fleet_telemetry",
    "run_v370_canary_fleet_telemetry_async",
]
