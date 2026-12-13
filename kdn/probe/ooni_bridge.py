"""Pluggable Censorship Telemetry & OONI / CSV / KDN Bundle Ingestion Bridge (v2.10.0).

Ingests external censorship measurements from:
  1. OONI Probe JSONL / JSON exports (`df-000-base` + `ts-017` `web_connectivity`,
     `dnscheck`, `tor`, `telegram`, `whatsapp`, `signal`), normalizing the
     `blocking` boolean-vs-string type trap and extracting Iran Filternet DNS
     sinkholes (`10.10.34.34-36`) and TLS SNI reset evidence.
  2. Lightweight operator CSV field probe logs.
  3. Project KDN v2.9.0 secret-redacted diagnostic bundles (`.tar.gz`, `.zip`, or dict).

Correlates observations per ASN (with built-in Iran ISP ASN metadata for
AS44244 Irancell, AS197207 MCI, AS58224 TCI, AS57218 RighTel, AS31549 Shatel,
AS16322 ParsOnline, AS206065 Zi-Tel, AS43754 Asiatech), detects temporal
censorship escalations, ranks surviving domestic DNS resolvers and SNI
candidates, and synthesizes ready-to-run KDN carrier + evasion profiles for
Windows, Linux, and Rooted Android.
"""

from __future__ import annotations

import csv
import io
import json
import time
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple, Union
from urllib.parse import urlparse

from .autopsy import KNOWN_IRAN_SINKHOLE_IPS
from .diagnostic_bundle import load_diagnostic_archive

OONI_BRIDGE_SCHEMA_VERSION = "1.0"

# Real-world Iranian ISP ASN metadata grounded in OONI / RIPE measurements
KNOWN_IRAN_ASNS: Dict[str, Dict[str, str]] = {
    "AS44244": {"isp_name": "Irancell (MTN Irancell)", "country_code": "IR", "network_type": "mobile"},
    "AS197207": {"isp_name": "MCI (Mobile Communication Company of Iran)", "country_code": "IR", "network_type": "mobile"},
    "AS58224": {"isp_name": "TCI (Telecommunication Company of Iran)", "country_code": "IR", "network_type": "fixed"},
    "AS57218": {"isp_name": "RighTel", "country_code": "IR", "network_type": "mobile"},
    "AS31549": {"isp_name": "Shatel (Aria Shatel)", "country_code": "IR", "network_type": "fixed"},
    "AS16322": {"isp_name": "ParsOnline", "country_code": "IR", "network_type": "fixed"},
    "AS206065": {"isp_name": "Zi-Tel", "country_code": "IR", "network_type": "fixed"},
    "AS43754": {"isp_name": "Asiatech", "country_code": "IR", "network_type": "fixed"},
    "AS12880": {"isp_name": "DCI / TIC (Telecommunication Infrastructure Co.)", "country_code": "IR", "network_type": "transit"},
}

DOMESTIC_WHITELIST_SUFFIXES: Tuple[str, ...] = (
    ".ir",
    "aparat.com",
    "digikala.com",
    "telewebion.com",
    "snapp.ir",
    "shaparak.ir",
    "arvancloud.ir",
)

TLS_DPI_FAILURE_TOKENS: Tuple[str, ...] = (
    "connection_reset",
    "eof_error",
    "ssl_invalid_certificate",
    "generic_timeout_error",
    "tls_handshake",
)


@dataclass
class CensorshipObservation:
    """Normalized censorship telemetry record across OONI, CSV, and KDN bundles."""

    source: str  # "ooni" | "csv" | "kdn_bundle"
    timestamp: str
    asn: str
    country_code: str
    target_host: str
    test_name: str
    accessible: bool
    blocking_type: str  # "none" | "dns_sinkhole" | "dns_inconsistent" | "tls_sni_dpi" | "tcp_ip_block" | "http_interference" | "total_blackout"
    resolver_ip: Optional[str] = None
    sinkhole_ips: List[str] = field(default_factory=list)
    dns_ok: Optional[bool] = None
    tcp_ok: Optional[bool] = None
    tls_ok: Optional[bool] = None
    http_ok: Optional[bool] = None
    rtt_ms: Optional[float] = None
    raw_blocking: Optional[str] = None
    is_domestic_target: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _normalize_asn(raw: Any) -> str:
    if raw is None:
        return "AS0"
    s = str(raw).strip().upper()
    if not s:
        return "AS0"
    if s.startswith("AS"):
        return s
    if s.isdigit():
        return f"AS{s}"
    return s


def _extract_host(target: Any) -> str:
    if not target:
        return ""
    s = str(target).strip()
    if "://" in s:
        parsed = urlparse(s)
        return (parsed.hostname or "").lower()
    return s.split("/")[0].split(":")[0].lower()


def _is_domestic_host(host: str) -> bool:
    h = host.lower().strip(".")
    if not h:
        return False
    return any(h == suf.lstrip(".") or h.endswith(suf) for suf in DOMESTIC_WHITELIST_SUFFIXES)


def _parse_bool_optional(val: Any) -> Optional[bool]:
    if val is None or val == "":
        return None
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("true", "1", "yes", "ok", "pass", "consistent"):
        return True
    if s in ("false", "0", "no", "fail", "blocked", "inconsistent"):
        return False
    return None


def normalize_ooni_record(rec: Dict[str, Any]) -> CensorshipObservation:
    """Convert a single OONI `df-000-base` JSON object into a `CensorshipObservation`.

    Properly handles the OONI `test_keys.blocking` type trap (`false` bool vs
    string like `"dns"`, `"tcp_ip"`, `"http-diff"`, `"http-failure"`), inspects
    DNS query answers for known Iranian sinkholes (`10.10.34.34-36`), and
    detects TLS SNI DPI resets in `tls_handshakes`.
    """
    asn = _normalize_asn(rec.get("probe_asn"))
    cc = str(rec.get("probe_cc") or "ZZ").strip().upper()
    ts = str(rec.get("measurement_start_time") or rec.get("test_start_time") or "")
    test_name = str(rec.get("test_name") or "web_connectivity").strip().lower()
    target_host = _extract_host(rec.get("input") or rec.get("target") or "")
    resolver_ip = rec.get("resolver_ip")
    if resolver_ip:
        resolver_ip = str(resolver_ip).strip()

    tk = rec.get("test_keys") or {}
    raw_blocking = tk.get("blocking")
    dns_consistency = str(tk.get("dns_consistency") or "").strip().lower()
    dns_fail = tk.get("dns_experiment_failure")
    http_fail = tk.get("http_experiment_failure")
    accessible_val = tk.get("accessible")

    # Inspect DNS query answers for Iran sinkhole IPs
    sinkholes: List[str] = []
    queries = tk.get("queries") or []
    for q in queries:
        if not isinstance(q, dict):
            continue
        if not resolver_ip and q.get("resolver_hostname"):
            resolver_ip = str(q["resolver_hostname"]).strip()
        for ans in q.get("answers") or []:
            if not isinstance(ans, dict):
                continue
            ip = str(ans.get("ipv4") or ans.get("ipv6") or "").strip()
            if ip in KNOWN_IRAN_SINKHOLE_IPS and ip not in sinkholes:
                sinkholes.append(ip)

    # Inspect TLS handshakes for SNI/DPI connection resets
    tls_failures: List[str] = []
    tls_ok: Optional[bool] = None
    handshakes = tk.get("tls_handshakes") or []
    if handshakes:
        any_ok = False
        for hs in handshakes:
            if not isinstance(hs, dict):
                continue
            f = hs.get("failure")
            if f:
                tls_failures.append(str(f).lower())
            else:
                any_ok = True
        tls_ok = any_ok and not tls_failures

    # Inspect TCP connect evidence
    tcp_ok: Optional[bool] = None
    tcp_connects = tk.get("tcp_connect") or []
    if tcp_connects:
        any_tcp_ok = any(
            isinstance(tc, dict) and (tc.get("status") or {}).get("success") is True
            for tc in tcp_connects
        )
        tcp_ok = any_tcp_ok

    dns_ok: Optional[bool] = None
    if sinkholes or dns_fail or dns_consistency == "inconsistent":
        dns_ok = False
    elif dns_consistency in ("consistent", "reverse_match") or (queries and not dns_fail):
        dns_ok = True

    http_ok: Optional[bool] = None
    if http_fail:
        http_ok = False
    elif tk.get("status_code_match") is True and tk.get("body_length_match") is True:
        http_ok = True

    # Normalize OONI blocking (bool False vs string)
    norm_raw_blocking: Optional[str] = None
    if isinstance(raw_blocking, str) and raw_blocking.strip():
        norm_raw_blocking = raw_blocking.strip().lower()
    elif raw_blocking is False:
        norm_raw_blocking = "false"

    # Classify canonical blocking_type
    blocking_type = "none"
    if sinkholes:
        blocking_type = "dns_sinkhole"
    elif norm_raw_blocking == "dns" or (dns_consistency == "inconsistent" and accessible_val is not True):
        blocking_type = "dns_inconsistent"
    elif any(any(tok in tf for tok in TLS_DPI_FAILURE_TOKENS) for tf in tls_failures) or (
        http_fail and any(tok in str(http_fail).lower() for tok in ("connection_reset", "eof_error"))
    ):
        blocking_type = "tls_sni_dpi"
    elif norm_raw_blocking == "tcp_ip" or (tcp_ok is False and dns_ok is not False):
        blocking_type = "tcp_ip_block"
    elif norm_raw_blocking in ("http-diff", "http-failure") or (http_fail and accessible_val is False):
        blocking_type = "http_interference"
    elif dns_fail and tcp_ok is False and http_fail:
        blocking_type = "total_blackout"
    elif accessible_val is False and norm_raw_blocking not in (None, "false"):
        blocking_type = "http_interference"

    accessible = blocking_type == "none" and (accessible_val is not False)

    return CensorshipObservation(
        source="ooni",
        timestamp=ts,
        asn=asn,
        country_code=cc,
        target_host=target_host,
        test_name=test_name,
        accessible=accessible,
        blocking_type=blocking_type,
        resolver_ip=resolver_ip,
        sinkhole_ips=sinkholes,
        dns_ok=dns_ok,
        tcp_ok=tcp_ok,
        tls_ok=tls_ok,
        http_ok=http_ok,
        raw_blocking=norm_raw_blocking,
        is_domestic_target=_is_domestic_host(target_host),
    )


def parse_ooni_jsonl(source: Union[str, Path]) -> List[CensorshipObservation]:
    """Parse OONI JSONL text, JSON array text, or a file path into observations."""
    if isinstance(source, Path) or (
        isinstance(source, str) and "\n" not in source and not source.lstrip().startswith(("{", "["))
    ):
        p = Path(source)
        if p.exists() and p.is_file():
            raw_text = p.read_text(encoding="utf-8")
        else:
            raw_text = str(source)
    else:
        raw_text = str(source)

    stripped = raw_text.strip()
    if not stripped:
        return []

    records: List[Dict[str, Any]] = []
    if stripped.startswith("["):
        loaded = json.loads(stripped)
        if isinstance(loaded, list):
            records = [r for r in loaded if isinstance(r, dict)]
    else:
        for line in stripped.splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            if isinstance(obj, dict):
                records.append(obj)

    return [normalize_ooni_record(r) for r in records]


def parse_csv_measurements(source: Union[str, Path]) -> List[CensorshipObservation]:
    """Parse lightweight operator CSV probe logs into normalized observations.

    Expected columns (extra columns ignored, missing optional columns defaulted):
      timestamp, asn, cc, target, dns_ok, tcp_ok, tls_ok, http_ok, blocking,
      resolver_ip, rtt_ms, sinkhole_ip
    """
    if isinstance(source, Path) or (isinstance(source, str) and "\n" not in source and Path(source).exists()):
        raw_text = Path(source).read_text(encoding="utf-8")
    else:
        raw_text = str(source)

    if not raw_text.strip():
        return []

    reader = csv.DictReader(io.StringIO(raw_text.strip()))
    observations: List[CensorshipObservation] = []
    for row in reader:
        if not row:
            continue
        asn = _normalize_asn(row.get("asn") or row.get("probe_asn"))
        cc = str(row.get("cc") or row.get("probe_cc") or "IR").strip().upper()
        ts = str(row.get("timestamp") or "").strip()
        target_host = _extract_host(row.get("target") or row.get("input") or "")
        resolver_ip = (row.get("resolver_ip") or "").strip() or None
        sinkhole_ip = (row.get("sinkhole_ip") or "").strip()
        sinkholes = [sinkhole_ip] if sinkhole_ip in KNOWN_IRAN_SINKHOLE_IPS else []

        dns_ok = _parse_bool_optional(row.get("dns_ok"))
        tcp_ok = _parse_bool_optional(row.get("tcp_ok"))
        tls_ok = _parse_bool_optional(row.get("tls_ok"))
        http_ok = _parse_bool_optional(row.get("http_ok"))
        raw_blocking = (row.get("blocking") or "").strip().lower() or None

        rtt_ms: Optional[float] = None
        if row.get("rtt_ms"):
            try:
                rtt_ms = float(row["rtt_ms"])
            except ValueError:
                rtt_ms = None

        blocking_type = "none"
        if sinkholes or raw_blocking == "dns_sinkhole":
            blocking_type = "dns_sinkhole"
        elif raw_blocking in ("dns", "dns_inconsistent") or dns_ok is False:
            blocking_type = "dns_inconsistent"
        elif raw_blocking in ("tls", "tls_sni_dpi", "sni_dpi") or (tcp_ok is True and tls_ok is False):
            blocking_type = "tls_sni_dpi"
        elif raw_blocking in ("tcp_ip", "tcp_ip_block") or tcp_ok is False:
            blocking_type = "tcp_ip_block"
        elif raw_blocking in ("http-diff", "http-failure", "http_interference") or http_ok is False:
            blocking_type = "http_interference"
        elif raw_blocking == "total_blackout":
            blocking_type = "total_blackout"

        accessible = blocking_type == "none"
        observations.append(
            CensorshipObservation(
                source="csv",
                timestamp=ts,
                asn=asn,
                country_code=cc,
                target_host=target_host,
                test_name="operator_csv_probe",
                accessible=accessible,
                blocking_type=blocking_type,
                resolver_ip=resolver_ip,
                sinkhole_ips=sinkholes,
                dns_ok=dns_ok,
                tcp_ok=tcp_ok,
                tls_ok=tls_ok,
                http_ok=http_ok,
                rtt_ms=rtt_ms,
                raw_blocking=raw_blocking,
                is_domestic_target=_is_domestic_host(target_host),
            )
        )
    return observations


def parse_kdn_diagnostic_bundle(
    bundle_or_path: Union[Dict[str, Any], str, Path],
    default_asn: str = "AS44244",
    default_cc: str = "IR",
) -> List[CensorshipObservation]:
    """Ingest a KDN v2.9.0 diagnostic bundle (dict or .tar.gz/.zip) into observations."""
    if isinstance(bundle_or_path, (str, Path)):
        bundle = load_diagnostic_archive(bundle_or_path)
    else:
        bundle = bundle_or_path

    manifest = bundle.get("manifest") or {}
    sections = bundle.get("sections") or {}
    autopsy = sections.get("blackout_autopsy") or {}
    ts = str(manifest.get("created_at_utc") or "")
    asn = _normalize_asn(manifest.get("probe_asn") or default_asn)
    cc = str(manifest.get("probe_cc") or default_cc).upper()

    regime = str(autopsy.get("regime") or "UNKNOWN").upper()
    summary = autopsy.get("summary") or {}
    dom_ok = _parse_bool_optional(summary.get("domestic_http_alive"))
    intl_ok = _parse_bool_optional(summary.get("international_tcp443_alive"))
    dns_ok = _parse_bool_optional(summary.get("dns_udp53_alive"))
    dns_poison = bool(summary.get("dns_poisoning_detected"))

    obs: List[CensorshipObservation] = []

    # International reachability observation derived from blackout autopsy
    if regime == "TOTAL_RF_BLACKOUT":
        intl_block = "total_blackout"
    elif regime == "NIN_INTRANET_ONLY":
        intl_block = "tcp_ip_block"
    elif regime == "DNS_ONLY_SURVIVAL":
        intl_block = "tcp_ip_block"
    elif regime == "SNI_DPI_FILTERED":
        intl_block = "tls_sni_dpi"
    elif dns_poison:
        intl_block = "dns_sinkhole"
    else:
        intl_block = "none"

    obs.append(
        CensorshipObservation(
            source="kdn_bundle",
            timestamp=ts,
            asn=asn,
            country_code=cc,
            target_host="international.exit.kdn",
            test_name="kdn_blackout_autopsy",
            accessible=(intl_block == "none"),
            blocking_type=intl_block,
            resolver_ip="1.1.1.1" if dns_ok and not dns_poison else None,
            sinkhole_ips=["10.10.34.34"] if dns_poison else [],
            dns_ok=dns_ok,
            tcp_ok=intl_ok,
            tls_ok=(intl_block not in ("tls_sni_dpi", "total_blackout", "tcp_ip_block")),
            http_ok=(intl_block == "none"),
            raw_blocking=regime.lower(),
            is_domestic_target=False,
        )
    )

    # Domestic NIN reachability observation if present
    if dom_ok is not None:
        obs.append(
            CensorshipObservation(
                source="kdn_bundle",
                timestamp=ts,
                asn=asn,
                country_code=cc,
                target_host="cdn.aparat.com",
                test_name="kdn_domestic_nin_check",
                accessible=bool(dom_ok),
                blocking_type="none" if dom_ok else "total_blackout",
                dns_ok=dns_ok,
                tcp_ok=dom_ok,
                tls_ok=dom_ok,
                http_ok=dom_ok,
                raw_blocking="false" if dom_ok else "total_blackout",
                is_domestic_target=True,
            )
        )

    return obs


def generate_sample_ooni_dataset(scenario: str = "iran-multi-asn") -> str:
    """Generate a realistic multi-ASN OONI JSONL dataset for offline testing & demos."""
    records: List[Dict[str, Any]] = []

    if scenario in ("iran-multi-asn", "irancell-escalation"):
        # AS44244 (Irancell): Early window mostly open / mild SNI, Recent window escalating SNI DPI + DNS sinkhole
        records.extend(
            [
                {
                    "measurement_start_time": "2026-12-10 08:00:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS44244",
                    "test_name": "web_connectivity",
                    "input": "https://cdn.aparat.com/",
                    "resolver_ip": "178.22.122.100",
                    "test_keys": {
                        "blocking": False,
                        "accessible": True,
                        "dns_consistency": "consistent",
                        "queries": [{"hostname": "cdn.aparat.com", "answers": [{"ipv4": "185.147.178.1"}]}],
                        "tls_handshakes": [{"server_name": "cdn.aparat.com", "failure": None}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-10 08:05:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS44244",
                    "test_name": "web_connectivity",
                    "input": "https://static.digikala.com/",
                    "resolver_ip": "178.22.122.100",
                    "test_keys": {
                        "blocking": False,
                        "accessible": True,
                        "dns_consistency": "consistent",
                        "queries": [{"hostname": "static.digikala.com", "answers": [{"ipv4": "185.143.234.10"}]}],
                        "tls_handshakes": [{"server_name": "static.digikala.com", "failure": None}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-11 14:10:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS44244",
                    "test_name": "web_connectivity",
                    "input": "https://api.github.com/",
                    "resolver_ip": "178.22.122.100",
                    "test_keys": {
                        "blocking": "http-failure",
                        "accessible": False,
                        "dns_consistency": "consistent",
                        "http_experiment_failure": "connection_reset",
                        "queries": [{"hostname": "api.github.com", "answers": [{"ipv4": "140.82.121.6"}]}],
                        "tls_handshakes": [{"server_name": "api.github.com", "failure": "connection_reset"}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 19:20:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS44244",
                    "test_name": "web_connectivity",
                    "input": "https://www.instagram.com/",
                    "resolver_ip": "5.200.200.200",
                    "test_keys": {
                        "blocking": "dns",
                        "accessible": False,
                        "dns_consistency": "inconsistent",
                        "queries": [{"hostname": "www.instagram.com", "answers": [{"ipv4": "10.10.34.35"}]}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 19:30:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS44244",
                    "test_name": "web_connectivity",
                    "input": "https://signal.org/",
                    "resolver_ip": "5.200.200.200",
                    "test_keys": {
                        "blocking": "dns",
                        "accessible": False,
                        "dns_consistency": "inconsistent",
                        "queries": [{"hostname": "signal.org", "answers": [{"ipv4": "10.10.34.34"}]}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 20:00:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS44244",
                    "test_name": "web_connectivity",
                    "input": "https://cloudflare.com/",
                    "resolver_ip": "178.22.122.100",
                    "test_keys": {
                        "blocking": "http-failure",
                        "accessible": False,
                        "dns_consistency": "consistent",
                        "http_experiment_failure": "eof_error",
                        "tls_handshakes": [{"server_name": "cloudflare.com", "failure": "eof_error"}],
                    },
                },
            ]
        )

    if scenario in ("iran-multi-asn", "mci-nin-blackout"):
        # AS197207 (MCI): Severe NIN intranet-only isolation (domestic alive, intl TCP cut, DNS surviving on clean resolver)
        records.extend(
            [
                {
                    "measurement_start_time": "2026-12-12 18:00:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS197207",
                    "test_name": "web_connectivity",
                    "input": "https://shaparak.ir/",
                    "resolver_ip": "185.51.200.2",
                    "test_keys": {
                        "blocking": False,
                        "accessible": True,
                        "dns_consistency": "consistent",
                        "queries": [{"hostname": "shaparak.ir", "answers": [{"ipv4": "185.105.239.1"}]}],
                        "tls_handshakes": [{"server_name": "shaparak.ir", "failure": None}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 18:05:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS197207",
                    "test_name": "web_connectivity",
                    "input": "https://torproject.org/",
                    "resolver_ip": "185.51.200.2",
                    "test_keys": {
                        "blocking": "tcp_ip",
                        "accessible": False,
                        "dns_consistency": "consistent",
                        "tcp_connect": [{"status": {"success": False, "failure": "generic_timeout_error"}}],
                        "queries": [{"hostname": "torproject.org", "answers": [{"ipv4": "116.202.120.165"}]}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 18:10:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS197207",
                    "test_name": "web_connectivity",
                    "input": "https://play.googleapis.com/",
                    "resolver_ip": "185.51.200.2",
                    "test_keys": {
                        "blocking": "tcp_ip",
                        "accessible": False,
                        "dns_consistency": "consistent",
                        "tcp_connect": [{"status": {"success": False, "failure": "generic_timeout_error"}}],
                        "queries": [{"hostname": "play.googleapis.com", "answers": [{"ipv4": "142.250.185.14"}]}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 18:15:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS197207",
                    "test_name": "web_connectivity",
                    "input": "https://web.telegram.org/",
                    "resolver_ip": "2.188.21.131",
                    "test_keys": {
                        "blocking": "dns",
                        "accessible": False,
                        "dns_consistency": "inconsistent",
                        "queries": [{"hostname": "web.telegram.org", "answers": [{"ipv4": "10.10.34.36"}]}],
                    },
                },
            ]
        )

    if scenario in ("iran-multi-asn", "tci-tls-dpi"):
        # AS58224 (TCI Fixed-Line): Heavy TLS SNI DPI resets with clean CDN endpoints
        records.extend(
            [
                {
                    "measurement_start_time": "2026-12-12 16:00:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS58224",
                    "test_name": "web_connectivity",
                    "input": "https://edge.telewebion.com/",
                    "resolver_ip": "2.188.21.20",
                    "test_keys": {
                        "blocking": False,
                        "accessible": True,
                        "dns_consistency": "consistent",
                        "tls_handshakes": [{"server_name": "edge.telewebion.com", "failure": None}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 16:10:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS58224",
                    "test_name": "web_connectivity",
                    "input": "https://api.openai.com/",
                    "resolver_ip": "2.188.21.20",
                    "test_keys": {
                        "blocking": "http-failure",
                        "accessible": False,
                        "dns_consistency": "consistent",
                        "tls_handshakes": [{"server_name": "api.openai.com", "failure": "connection_reset"}],
                    },
                },
                {
                    "measurement_start_time": "2026-12-12 16:20:00",
                    "probe_cc": "IR",
                    "probe_asn": "AS58224",
                    "test_name": "web_connectivity",
                    "input": "https://github.com/",
                    "resolver_ip": "2.188.21.20",
                    "test_keys": {
                        "blocking": "http-failure",
                        "accessible": False,
                        "dns_consistency": "consistent",
                        "tls_handshakes": [{"server_name": "github.com", "failure": "connection_reset"}],
                    },
                },
            ]
        )

    return "\n".join(json.dumps(r) for r in records)


class CensorshipIntelligenceEngine:
    """Correlates multi-source censorship telemetry per ASN and synthesizes KDN bypass profiles."""

    def __init__(self) -> None:
        self.observations: List[CensorshipObservation] = []

    def add_observations(self, items: Iterable[CensorshipObservation]) -> int:
        added = list(items)
        self.observations.extend(added)
        return len(added)

    def ingest_ooni_jsonl(self, source: Union[str, Path]) -> int:
        return self.add_observations(parse_ooni_jsonl(source))

    def ingest_csv(self, source: Union[str, Path]) -> int:
        return self.add_observations(parse_csv_measurements(source))

    def ingest_kdn_bundle(
        self,
        bundle_or_path: Union[Dict[str, Any], str, Path],
        default_asn: str = "AS44244",
        default_cc: str = "IR",
    ) -> int:
        return self.add_observations(
            parse_kdn_diagnostic_bundle(bundle_or_path, default_asn=default_asn, default_cc=default_cc)
        )

    def _compute_temporal_drift(self, obs: Sequence[CensorshipObservation]) -> Dict[str, Any]:
        if len(obs) < 4:
            return {
                "early_blocking_rate_pct": 0.0,
                "recent_blocking_rate_pct": 0.0,
                "delta_pct": 0.0,
                "escalation_detected": False,
                "trend": "insufficient_data",
            }
        ordered = sorted(obs, key=lambda o: o.timestamp or "")
        mid = len(ordered) // 2
        early = ordered[:mid]
        recent = ordered[mid:]
        early_rate = round(100.0 * sum(1 for o in early if not o.accessible) / len(early), 2)
        recent_rate = round(100.0 * sum(1 for o in recent if not o.accessible) / len(recent), 2)
        delta = round(recent_rate - early_rate, 2)
        if delta >= 15.0:
            trend = "escalating"
        elif delta <= -15.0:
            trend = "easing"
        else:
            trend = "stable"
        return {
            "early_blocking_rate_pct": early_rate,
            "recent_blocking_rate_pct": recent_rate,
            "delta_pct": delta,
            "escalation_detected": delta >= 15.0,
            "trend": trend,
        }

    def _rank_resolvers(self, obs: Sequence[CensorshipObservation]) -> List[Dict[str, Any]]:
        stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "clean": 0, "sinkholed": 0})
        for o in obs:
            if not o.resolver_ip:
                continue
            s = stats[o.resolver_ip]
            s["total"] += 1
            if o.sinkhole_ips or o.blocking_type == "dns_sinkhole":
                s["sinkholed"] += 1
            elif o.dns_ok is not False and o.blocking_type != "dns_inconsistent":
                s["clean"] += 1

        ranked: List[Dict[str, Any]] = []
        for ip, s in stats.items():
            clean_pct = round(100.0 * s["clean"] / max(1, s["total"]), 1)
            ranked.append(
                {
                    "resolver_ip": ip,
                    "clean_rate_pct": clean_pct,
                    "total_queries": s["total"],
                    "sinkholed_count": s["sinkholed"],
                    "recommended": s["sinkholed"] == 0 and clean_pct >= 50.0,
                }
            )
        ranked.sort(key=lambda r: (r["sinkholed_count"] > 0, -r["clean_rate_pct"], -r["total_queries"], r["resolver_ip"]))
        return ranked

    def _rank_sni_candidates(self, obs: Sequence[CensorshipObservation]) -> List[Dict[str, Any]]:
        stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "accessible": 0, "domestic": 0})
        for o in obs:
            if not o.target_host or o.target_host.endswith(".kdn"):
                continue
            s = stats[o.target_host]
            s["total"] += 1
            if o.accessible:
                s["accessible"] += 1
            if o.is_domestic_target:
                s["domestic"] = 1

        ranked: List[Dict[str, Any]] = []
        for host, s in stats.items():
            if s["accessible"] == 0:
                continue
            pass_pct = round(100.0 * s["accessible"] / max(1, s["total"]), 1)
            ranked.append(
                {
                    "hostname": host,
                    "pass_rate_pct": pass_pct,
                    "samples": s["total"],
                    "domestic": bool(s["domestic"]),
                }
            )
        ranked.sort(key=lambda r: (-r["pass_rate_pct"], -int(r["domestic"]), -r["samples"], r["hostname"]))
        return ranked

    def synthesize_asn_profile(
        self,
        asn: str,
        obs: Sequence[CensorshipObservation],
        breakdown: Dict[str, int],
        surviving_resolvers: List[Dict[str, Any]],
        surviving_snis: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Synthesize a ready-to-run KDN carrier + evasion profile for an ASN."""
        total = max(1, len(obs))
        intl_obs = [o for o in obs if not o.is_domestic_target]
        dom_obs = [o for o in obs if o.is_domestic_target]
        dom_alive = any(o.accessible for o in dom_obs) if dom_obs else False
        intl_blocked = sum(1 for o in intl_obs if not o.accessible)
        intl_total = max(1, len(intl_obs))

        clean_resolvers = [r["resolver_ip"] for r in surviving_resolvers if r["recommended"]]
        top_snis = [s["hostname"] for s in surviving_snis] or ["cdn.aparat.com", "shaparak.ir"]
        spoof_host = top_snis[0]

        # Classify regime from correlated multi-source evidence
        if breakdown.get("total_blackout", 0) >= max(1, total // 2):
            regime = "TOTAL_RF_BLACKOUT"
            primary = "mesh"
            backup = "dtn-spool"
            evasion = "wifi-direct-dtn-gossip"
            cli_cmd = "kdn mesh-discover-test --bundles 2"
            xray_hint = "Offline RF blackout — international sidecars unreachable; use KDN-Mesh + DTN spool."
        elif breakdown.get("tcp_ip_block", 0) >= max(1, intl_total // 2) and dom_alive:
            regime = "NIN_INTRANET_ONLY"
            primary = "fakehttp"
            backup = "dns"
            evasion = "fakehttp-domestic-hls+chinvat-dns-fallback"
            cli_cmd = (
                f"kdn up --carrier fakehttp --spoof-host {spoof_host} "
                f"--auto-failover --backup-carrier dns"
            )
            xray_hint = f"kdn xray-synth --mode reality-xhttp --sni {spoof_host} --enable-tls-fragment"
        elif breakdown.get("tcp_ip_block", 0) >= max(1, intl_total // 2) and clean_resolvers:
            regime = "DNS_ONLY_SURVIVAL"
            primary = "dns"
            backup = "mesh"
            evasion = "vaydns-101b-clamp+polymorphic-aaaa"
            cli_cmd = "kdn up --carrier dns --record-type AAAA --mtu 50"
            xray_hint = "TCP:443 blackholed — run KDN-DNS over clean domestic resolvers with 101B QNAME clamp."
        elif breakdown.get("tls_sni_dpi", 0) > 0 or (
            breakdown.get("dns_sinkhole", 0) > 0 and intl_blocked > 0
        ):
            regime = "SNI_DPI_FILTERED"
            primary = "splithttp"
            backup = "quic-masque"
            evasion = "wrong-seq-sni-spoof+tls-record-split"
            cli_cmd = (
                f"kdn up --carrier splithttp --spoof-host {spoof_host} "
                f"--auto-failover --backup-carrier quic-masque"
            )
            xray_hint = f"kdn xray-synth --mode reality-xhttp --sni {spoof_host} --enable-tls-fragment"
        elif intl_blocked == 0 and breakdown.get("dns_sinkhole", 0) == 0:
            regime = "OPEN_INTERNET"
            primary = "quic-masque"
            backup = "fakehttp"
            evasion = "grease-quic-v2"
            cli_cmd = "kdn up --carrier quic-masque --auto-failover --backup-carrier fakehttp"
            xray_hint = f"kdn xray-synth --mode reality-vision --sni {spoof_host}"
        else:
            regime = "SNI_DPI_FILTERED"
            primary = "fakehttp"
            backup = "dns"
            evasion = "tls-record-split+clean-dns-pin"
            cli_cmd = f"kdn up --carrier fakehttp --spoof-host {spoof_host} --auto-failover --backup-carrier dns"
            xray_hint = f"kdn xray-synth --mode reality-xhttp --sni {spoof_host}"

        return {
            "asn": asn,
            "detected_regime": regime,
            "primary_carrier": primary,
            "backup_carrier": backup,
            "evasion_strategy": evasion,
            "recommended_sni_candidates": top_snis[:5],
            "recommended_dns_resolvers": clean_resolvers[:5],
            "cli_command": cli_cmd,
            "xray_sidecar_hint": xray_hint,
            "platform_hooks": {
                "windows": f"kdn windivert-live --mode wrong-seq --fake-sni {spoof_host} --simulate",
                "linux": "kdn os-hook --os linux --op chinvat" if regime in ("NIN_INTRANET_ONLY", "DNS_ONLY_SURVIVAL") else "kdn os-hook --os linux --op tproxy",
                "android_root": "kdn magisk-zip --out-zip kdn-magisk.zip --hotspot",
            },
        }

    def correlate_by_asn(
        self,
        asn_filter: Optional[str] = None,
        event_bus: Any = None,
    ) -> Dict[str, Any]:
        """Aggregate all ingested observations into per-ASN intelligence & bypass plans."""
        grouped: Dict[str, List[CensorshipObservation]] = defaultdict(list)
        for o in self.observations:
            grouped[o.asn].append(o)

        filter_norm = _normalize_asn(asn_filter) if asn_filter else None
        asn_reports: Dict[str, Dict[str, Any]] = {}
        all_sinkholes: Counter[str] = Counter()
        escalating_asns: List[str] = []

        for asn, obs in sorted(grouped.items()):
            if filter_norm and asn != filter_norm:
                continue
            meta = KNOWN_IRAN_ASNS.get(
                asn,
                {
                    "isp_name": f"Unknown Network ({asn})",
                    "country_code": obs[0].country_code if obs else "ZZ",
                    "network_type": "unknown",
                },
            )
            breakdown_counter: Counter[str] = Counter(o.blocking_type for o in obs if o.blocking_type != "none")
            breakdown = dict(sorted(breakdown_counter.items()))
            sinkholes = sorted({ip for o in obs for ip in o.sinkhole_ips})
            for ip in sinkholes:
                all_sinkholes[ip] += 1

            accessible_count = sum(1 for o in obs if o.accessible)
            blocked_count = len(obs) - accessible_count
            blocking_rate_pct = round(100.0 * blocked_count / max(1, len(obs)), 2)

            drift = self._compute_temporal_drift(obs)
            if drift["escalation_detected"]:
                escalating_asns.append(asn)

            resolvers = self._rank_resolvers(obs)
            snis = self._rank_sni_candidates(obs)
            profile = self.synthesize_asn_profile(asn, obs, breakdown, resolvers, snis)

            asn_reports[asn] = {
                "asn": asn,
                "isp_name": meta["isp_name"],
                "country_code": meta["country_code"],
                "network_type": meta["network_type"],
                "total_observations": len(obs),
                "sources": sorted({o.source for o in obs}),
                "accessible_count": accessible_count,
                "blocked_count": blocked_count,
                "blocking_rate_pct": blocking_rate_pct,
                "blocking_breakdown": breakdown,
                "sinkhole_ips_observed": sinkholes,
                "temporal_drift": drift,
                "surviving_resolvers": resolvers,
                "surviving_sni_candidates": snis,
                "bypass_profile": profile,
            }

        result = {
            "schema_version": OONI_BRIDGE_SCHEMA_VERSION,
            "total_observations": sum(r["total_observations"] for r in asn_reports.values()),
            "asns_analyzed": len(asn_reports),
            "escalating_asns": escalating_asns,
            "global_sinkhole_ips": sorted(all_sinkholes.keys()),
            "asn_reports": asn_reports,
        }

        if event_bus is not None and hasattr(event_bus, "publish"):
            event_bus.publish(
                {
                    "event_type": "OONI_INTEL_CORRELATED",
                    "asns_analyzed": result["asns_analyzed"],
                    "total_observations": result["total_observations"],
                    "escalating_asns": escalating_asns,
                    "sinkhole_count": len(result["global_sinkhole_ips"]),
                }
            )

        return result


async def run_ooni_bridge_selftest(
    scenario: str = "iran-multi-asn",
    event_bus: Any = None,
) -> Dict[str, Any]:
    """End-to-end self-test ingesting OONI JSONL + operator CSV + KDN v2.9.0 diagnostic bundle."""
    from .diagnostic_bundle import collect_diagnostic_bundle

    t0 = time.perf_counter()
    engine = CensorshipIntelligenceEngine()

    # 1. Ingest realistic multi-ASN OONI JSONL dataset
    ooni_jsonl = generate_sample_ooni_dataset(scenario=scenario)
    ooni_count = engine.ingest_ooni_jsonl(ooni_jsonl)

    # 2. Ingest lightweight operator CSV field log (Shatel AS31549)
    sample_csv = "\n".join(
        [
            "timestamp,asn,cc,target,dns_ok,tcp_ok,tls_ok,http_ok,blocking,resolver_ip,rtt_ms,sinkhole_ip",
            "2026-12-12 19:00:00,AS31549,IR,https://cdn.aparat.com,true,true,true,true,false,178.22.122.100,18.5,",
            "2026-12-12 19:05:00,AS31549,IR,https://api.github.com,true,true,false,false,tls_sni_dpi,178.22.122.100,41.2,",
            "2026-12-12 19:10:00,AS31549,IR,https://twitter.com,false,false,false,false,dns_sinkhole,85.15.1.14,12.0,10.10.34.34",
        ]
    )
    csv_count = engine.ingest_csv(sample_csv)

    # 3. Ingest a live KDN v2.9.0 diagnostic bundle into AS197207 (MCI)
    bundle = await collect_diagnostic_bundle(
        simulate_regime="NIN_INTRANET_ONLY",
        mimicry_profile="aparat_hls_video",
        sni="cdn.aparat.com",
    )
    bundle_count = engine.ingest_kdn_bundle(bundle, default_asn="AS197207", default_cc="IR")

    report = engine.correlate_by_asn(event_bus=event_bus)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    irancell = report["asn_reports"].get("AS44244") or {}
    mci = report["asn_reports"].get("AS197207") or {}
    shatel = report["asn_reports"].get("AS31549") or {}

    passed = (
        ooni_count >= 10
        and csv_count == 3
        and bundle_count == 2
        and report["asns_analyzed"] >= 4
        and "10.10.34.34" in report["global_sinkhole_ips"]
        and bool((irancell.get("temporal_drift") or {}).get("escalation_detected"))
        and (mci.get("bypass_profile") or {}).get("detected_regime") == "NIN_INTRANET_ONLY"
        and (shatel.get("bypass_profile") or {}).get("detected_regime") == "SNI_DPI_FILTERED"
    )

    return {
        "passed": passed,
        "elapsed_ms": elapsed_ms,
        "scenario": scenario,
        "ingested_counts": {
            "ooni_jsonl": ooni_count,
            "operator_csv": csv_count,
            "kdn_diagnostic_bundle": bundle_count,
        },
        "asns_analyzed": report["asns_analyzed"],
        "escalating_asns": report["escalating_asns"],
        "global_sinkhole_ips": report["global_sinkhole_ips"],
        "asn_profiles": {
            asn: data["bypass_profile"] for asn, data in report["asn_reports"].items()
        },
        "report": report,
    }
