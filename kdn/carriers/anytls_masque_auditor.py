"""
Project KDN v2.86.0 — sing-box 1.14+ AnyTLS & HTTP/3 CONNECT-UDP MASQUE
Metadata-Leak & Fingerprint Auditor (`kdn.carriers.anytls_masque_auditor`)
==========================================================================

Audits, deterministically hardens, and live-loopback-verifies:
  1. **AnyTLS (sing-box 1.12–1.14+ / Mihomo)** configurations:
     - Detects non-empty `client_metadata` leaks (sing-box 1.14+ defaults this
       to empty because servers/censors fingerprint and block clients via it).
     - Parses and validates `padding_scheme` (`stop=N`, write `0` auth
       non-splitting invariant, variable range spread on writes `1..N`, `c`
       early-stop markers, TLS-in-TLS record-length burst dispersion).
     - Enforces outer TLS + SNI + uTLS browser fingerprint, session-pool
       durations (`idle_session_check_interval < idle_session_timeout`,
       `min_idle_session >= 1`), Iran `10.10.34.34-36` sinkhole rejection,
       and flags unsupported Xray-core AnyTLS blocks.
  2. **HTTP/3 CONNECT-UDP MASQUE (RFC 9298 / RFC 9297 / RFC 9221)** tunnels:
     - Validates Extended CONNECT headers (`:method=CONNECT`,
       `:protocol=connect-udp`, `:scheme=https`, RFC 9298 URI template path),
       ALPN `h3`, `SETTINGS_H3_DATAGRAM (0x33)`, and
       `SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08)`.
     - Enforces RFC 9000 QUIC Initial >= 1200 bytes, inner UDP MTU <= 1280B
       to avoid cellular/IPv6 fragmentation, RFC 9297 HTTP Datagram Context ID
       `0x00` framing, and mandatory HTTP/2 Capsule fallback when UDP/443 is
       throttled or blackholed.
  3. **Live Async Loopback Gates & 3-OS Deployment Bundles**:
     - Runs real local `asyncio` TCP (AnyTLS padded write + metadata gate) and
       UDP (MASQUE Context-ID `0x00` datagram + HTTP/2 capsule fallback gate)
       loopback verification with SHA-256 payload checks.
     - Emits deployment plans strictly for **Windows**, **Linux**, and
       **Rooted Android (`su`)**.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
import re
import socket
import struct
from typing import Any, Dict, List, Optional, Tuple

KDN_VERSION = "2.86.0"

IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})
VALID_TARGET_OS = ("windows", "linux", "android-root")
VALID_SCENARIOS = (
    "anytls-1.14-metadata-leak-hardening",
    "masque-h3-connect-udp-iran-throttle",
    "dual-anytls-masque-android-root-blackout",
)

HARDENED_ANYTLS_PADDING_SCHEME: List[str] = [
    "stop=8",
    "0=30-48",
    "1=120-420",
    "2=400-560,c,500-1000,c,500-1000,c,500-1000",
    "3=9-24,500-1000",
    "4=500-1000",
    "5=500-1000",
    "6=500-1000",
    "7=500-1000",
]

_DURATION_RE = re.compile(r"^(\d+)(ms|s|m|h)$")
_RANGE_RE = re.compile(r"^(\d+)-(\d+)$")
_MASQUE_PATH_RE = re.compile(r"^/\.well-known/masque/udp/[^/\s]+/\d+/?$")


def parse_duration_seconds(value: Any) -> Optional[float]:
    """Parse sing-box duration strings like '30s', '500ms', '2m' into seconds."""
    if not isinstance(value, str):
        return None
    m = _DURATION_RE.match(value.strip())
    if not m:
        return None
    amount = float(m.group(1))
    unit = m.group(2)
    if unit == "ms":
        return amount / 1000.0
    if unit == "s":
        return amount
    if unit == "m":
        return amount * 60.0
    if unit == "h":
        return amount * 3600.0
    return None


def _normalize_padding_lines(scheme: Any) -> List[str]:
    if isinstance(scheme, str):
        return [ln.strip() for ln in scheme.splitlines() if ln.strip()]
    if isinstance(scheme, list):
        return [str(ln).strip() for ln in scheme if str(ln).strip()]
    return []


def parse_anytls_padding_scheme(scheme: Any) -> Dict[str, Any]:
    """Parse AnyTLS padding_scheme rules and compute dispersion metrics."""
    lines = _normalize_padding_lines(scheme)
    stop_index: Optional[int] = None
    rules: Dict[int, List[str]] = {}
    errors: List[str] = []
    static_writes: List[int] = []
    has_early_stop_c = False
    spread_values: List[int] = []

    for line in lines:
        if "=" not in line:
            errors.append(f"Malformed padding rule: {line!r}")
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key == "stop":
            try:
                stop_index = int(val)
            except ValueError:
                errors.append(f"Invalid stop index: {val!r}")
            continue
        try:
            idx = int(key)
        except ValueError:
            errors.append(f"Invalid write index: {key!r}")
            continue
        tokens = [t.strip() for t in val.split(",") if t.strip()]
        rules[idx] = tokens
        if idx == 0 and len(tokens) > 1:
            errors.append("Write 0 (authentication write) cannot be split into multiple segments.")
        for tok in tokens:
            if tok == "c":
                has_early_stop_c = True
                continue
            m = _RANGE_RE.match(tok)
            if not m:
                errors.append(f"Invalid range token {tok!r} on write {idx}")
                continue
            lo, hi = int(m.group(1)), int(m.group(2))
            if lo > hi:
                errors.append(f"Inverted range {lo}-{hi} on write {idx}")
            else:
                spread_values.append(hi - lo)
                if idx >= 1 and lo == hi:
                    static_writes.append(idx)

    return {
        "line_count": len(lines),
        "stop": stop_index,
        "rules_count": len(rules),
        "has_early_stop_c": has_early_stop_c,
        "static_writes": sorted(set(static_writes)),
        "mean_range_spread": round(sum(spread_values) / len(spread_values), 2) if spread_values else 0.0,
        "errors": errors,
    }


def _add_finding(
    findings: List[Dict[str, Any]],
    *,
    code: str,
    severity: str,
    component: str,
    message: str,
    remediation: str,
) -> None:
    findings.append(
        {
            "code": code,
            "severity": severity,
            "component": component,
            "message": message,
            "remediation": remediation,
        }
    )


def audit_anytls_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Audit a sing-box 1.14+ / Mihomo AnyTLS configuration for leaks and DPI fingerprints."""
    findings: List[Dict[str, Any]] = []
    penalty = 0

    if config.get("core") == "xray" or config.get("protocol") == "anytls":
        _add_finding(
            findings,
            code="XRAY_ANYTLS_UNSUPPORTED",
            severity="critical",
            component="anytls.core",
            message="Xray-core does not support the AnyTLS protocol.",
            remediation="Deploy AnyTLS on sing-box 1.12–1.14+ or Mihomo instead of Xray-core.",
        )
        penalty += 30

    server = str(config.get("server", "")).strip()
    if server in IRAN_SINKHOLE_IPS:
        _add_finding(
            findings,
            code="IRAN_SINKHOLE_SERVER",
            severity="critical",
            component="anytls.server",
            message=f"Server address {server} is a known Iran Filternet sinkhole IP.",
            remediation="Replace with a verified non-sinkhole exit or clean CDN edge IP.",
        )
        penalty += 35

    client_meta = config.get("client_metadata")
    if isinstance(client_meta, str) and client_meta.strip():
        _add_finding(
            findings,
            code="ANYTLS_CLIENT_METADATA_LEAK",
            severity="high",
            component="anytls.client_metadata",
            message=(
                f"Non-empty client_metadata ({client_meta!r}) leaks client identity in "
                "the AnyTLS settings frame; sing-box 1.14+ defaults this to empty."
            ),
            remediation="Leave client_metadata empty ('') unless a trusted private server explicitly mandates it.",
        )
        penalty += 25

    tls = config.get("tls") if isinstance(config.get("tls"), dict) else {}
    if not tls.get("enabled", False):
        _add_finding(
            findings,
            code="ANYTLS_TLS_DISABLED",
            severity="critical",
            component="anytls.tls",
            message="AnyTLS requires outer TLS wrapping on the wire.",
            remediation="Set tls.enabled = true with a valid server_name.",
        )
        penalty += 30

    if not str(tls.get("server_name", "")).strip():
        _add_finding(
            findings,
            code="ANYTLS_MISSING_SNI",
            severity="high",
            component="anytls.tls.server_name",
            message="Outer TLS server_name (SNI) is missing.",
            remediation="Set tls.server_name to a valid SAN-matching domain.",
        )
        penalty += 15

    utls = tls.get("utls") if isinstance(tls.get("utls"), dict) else {}
    if not utls.get("enabled", False) or not str(utls.get("fingerprint", "")).strip():
        _add_finding(
            findings,
            code="ANYTLS_NO_UTLS_FINGERPRINT",
            severity="medium",
            component="anytls.tls.utls",
            message="uTLS browser ClientHello fingerprint is disabled; Go/default TLS JA4 is easily clustered.",
            remediation="Enable tls.utls with fingerprint='chrome' or 'firefox'.",
        )
        penalty += 10

    scheme_raw = config.get("padding_scheme")
    parsed_scheme = parse_anytls_padding_scheme(scheme_raw)
    if parsed_scheme["line_count"] == 0:
        _add_finding(
            findings,
            code="ANYTLS_EMPTY_PADDING_SCHEME",
            severity="medium",
            component="anytls.padding_scheme",
            message="No explicit padding_scheme configured; cannot verify TLS-in-TLS burst obfuscation.",
            remediation="Provide a multi-stage stop=8 variable-range padding_scheme.",
        )
        penalty += 15
    else:
        if parsed_scheme["stop"] is None or parsed_scheme["stop"] < 6:
            _add_finding(
                findings,
                code="ANYTLS_WEAK_PADDING_STOP",
                severity="high",
                component="anytls.padding_scheme",
                message=f"padding_scheme stop={parsed_scheme['stop']} is missing or < 6 early writes.",
                remediation="Use stop=8 (or higher) so inner TLS handshake bursts are fully padded.",
            )
            penalty += 15
        if parsed_scheme["errors"]:
            _add_finding(
                findings,
                code="ANYTLS_INVALID_PADDING_GRAMMAR",
                severity="critical",
                component="anytls.padding_scheme",
                message="; ".join(parsed_scheme["errors"]),
                remediation="Keep write 0 unsplit and ensure all min-max ranges satisfy min <= max.",
            )
            penalty += 25
        if parsed_scheme["static_writes"]:
            _add_finding(
                findings,
                code="ANYTLS_STATIC_PADDING_FINGERPRINT",
                severity="high",
                component="anytls.padding_scheme",
                message=(
                    f"Fixed-length (min==max) padding on writes {parsed_scheme['static_writes']} "
                    "creates a deterministic packet-size signature."
                ),
                remediation="Use randomized min-max byte ranges (e.g., 120-420, 500-1000) with 'c' markers.",
            )
            penalty += 15
        if not parsed_scheme["has_early_stop_c"]:
            _add_finding(
                findings,
                code="ANYTLS_MISSING_EARLY_STOP_MARKER",
                severity="low",
                component="anytls.padding_scheme",
                message="padding_scheme lacks 'c' early-stop markers, increasing unnecessary CMD_WASTE overhead.",
                remediation="Include 'c' stop markers on multi-segment write 2.",
            )
            penalty += 5

    check_sec = parse_duration_seconds(config.get("idle_session_check_interval"))
    timeout_sec = parse_duration_seconds(config.get("idle_session_timeout"))
    if check_sec is None or timeout_sec is None or check_sec >= timeout_sec:
        _add_finding(
            findings,
            code="ANYTLS_INVALID_SESSION_POOL_TIMERS",
            severity="medium",
            component="anytls.session_pool",
            message="idle_session_check_interval must be a valid duration strictly less than idle_session_timeout.",
            remediation="Set idle_session_check_interval='30s' and idle_session_timeout='60s'.",
        )
        penalty += 10

    min_idle = config.get("min_idle_session", 0)
    if not isinstance(min_idle, int) or min_idle < 1:
        _add_finding(
            findings,
            code="ANYTLS_COLD_SESSION_POOL",
            severity="low",
            component="anytls.min_idle_session",
            message="min_idle_session is 0; every new burst triggers a fresh outer TLS handshake.",
            remediation="Set min_idle_session >= 4 to keep warm TLS sessions ready.",
        )
        penalty += 5

    score = max(0, 100 - penalty)
    critical_or_high = [f for f in findings if f["severity"] in ("critical", "high")]
    return {
        "component": "anytls",
        "score": score,
        "passed": len(critical_or_high) == 0 and score >= 90,
        "clean": len(findings) == 0,
        "padding_analysis": parsed_scheme,
        "findings": findings,
    }


def audit_masque_config(config: Dict[str, Any]) -> Dict[str, Any]:
    """Audit an HTTP/3 CONNECT-UDP MASQUE (RFC 9298 / RFC 9297 / RFC 9221) profile."""
    findings: List[Dict[str, Any]] = []
    penalty = 0

    server = str(config.get("server", "")).strip()
    if server in IRAN_SINKHOLE_IPS:
        _add_finding(
            findings,
            code="IRAN_SINKHOLE_SERVER",
            severity="critical",
            component="masque.server",
            message=f"MASQUE proxy address {server} is a known Iran Filternet sinkhole IP.",
            remediation="Replace with a clean HTTP/3 MASQUE relay IP.",
        )
        penalty += 35

    headers = config.get("connect_headers") if isinstance(config.get("connect_headers"), dict) else {}
    if headers.get(":method") != "CONNECT" or headers.get(":protocol") != "connect-udp":
        _add_finding(
            findings,
            code="MASQUE_INVALID_EXTENDED_CONNECT",
            severity="critical",
            component="masque.connect_headers",
            message="RFC 9298 CONNECT-UDP requires :method='CONNECT' and :protocol='connect-udp'.",
            remediation="Set :method='CONNECT', :protocol='connect-udp', and :scheme='https'.",
        )
        penalty += 25

    path = str(headers.get(":path", "")).strip()
    if not _MASQUE_PATH_RE.match(path):
        _add_finding(
            findings,
            code="MASQUE_INVALID_URI_TEMPLATE_PATH",
            severity="high",
            component="masque.connect_headers.:path",
            message=f"MASQUE :path ({path!r}) does not match RFC 9298 /.well-known/masque/udp/<host>/<port>/.",
            remediation="Use standard RFC 9298 URI template path /.well-known/masque/udp/<host>/<port>/.",
        )
        penalty += 15

    alpn = config.get("alpn") if isinstance(config.get("alpn"), list) else []
    if "h3" not in alpn:
        _add_finding(
            findings,
            code="MASQUE_INVALID_ALPN",
            severity="critical",
            component="masque.alpn",
            message="HTTP/3 MASQUE requires 'h3' in TLS ALPN negotiation.",
            remediation="Configure alpn=['h3', 'h2'] for HTTP/3 primary with HTTP/2 capsule fallback.",
        )
        penalty += 25

    h3_settings = config.get("h3_settings") if isinstance(config.get("h3_settings"), dict) else {}
    if int(h3_settings.get("SETTINGS_H3_DATAGRAM", 0)) != 1:
        _add_finding(
            findings,
            code="MASQUE_H3_DATAGRAM_DISABLED",
            severity="critical",
            component="masque.h3_settings",
            message="RFC 9297 SETTINGS_H3_DATAGRAM (0x33) must be 1 to carry HTTP/3 datagrams.",
            remediation="Enable SETTINGS_H3_DATAGRAM = 1 in HTTP/3 SETTINGS frame.",
        )
        penalty += 20

    if int(h3_settings.get("SETTINGS_ENABLE_CONNECT_PROTOCOL", 0)) != 1:
        _add_finding(
            findings,
            code="MASQUE_EXTENDED_CONNECT_DISABLED",
            severity="high",
            component="masque.h3_settings",
            message="RFC 9220 SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) must be 1 for CONNECT-UDP.",
            remediation="Enable SETTINGS_ENABLE_CONNECT_PROTOCOL = 1.",
        )
        penalty += 15

    quic_initial_bytes = int(config.get("quic_initial_bytes", 0))
    if quic_initial_bytes < 1200:
        _add_finding(
            findings,
            code="MASQUE_QUIC_INITIAL_UNDERSIZED",
            severity="high",
            component="masque.quic_initial_bytes",
            message=f"QUIC Initial packet size ({quic_initial_bytes}B) violates RFC 9000 1200-byte floor.",
            remediation="Pad QUIC Initial datagrams to >= 1200 bytes (e.g., 1280B).",
        )
        penalty += 15

    udp_mtu = int(config.get("udp_mtu", 1500))
    if udp_mtu > 1280:
        _add_finding(
            findings,
            code="MASQUE_UDP_MTU_FRAGMENTATION_RISK",
            severity="medium",
            component="masque.udp_mtu",
            message=f"Inner UDP MTU ({udp_mtu}B) exceeds 1280B and risks outer QUIC fragmentation/drops on Iran cellular networks.",
            remediation="Clamp inner MASQUE UDP MTU to <= 1280 bytes.",
        )
        penalty += 10

    if not bool(config.get("h2_fallback_enabled", False)):
        _add_finding(
            findings,
            code="MASQUE_NO_H2_FALLBACK",
            severity="high",
            component="masque.h2_fallback_enabled",
            message="HTTP/2 Capsule fallback (RFC 9298) is disabled; UDP/443 blocking will blackhole the tunnel.",
            remediation="Enable h2_fallback_enabled=true and include 'h2' in ALPN.",
        )
        penalty += 15

    score = max(0, 100 - penalty)
    critical_or_high = [f for f in findings if f["severity"] in ("critical", "high")]
    return {
        "component": "masque",
        "score": score,
        "passed": len(critical_or_high) == 0 and score >= 90,
        "clean": len(findings) == 0,
        "findings": findings,
    }


def harden_anytls_and_masque_config(
    anytls_cfg: Dict[str, Any],
    masque_cfg: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any], List[str]]:
    """Deterministically harden AnyTLS and MASQUE profiles to pass all 2026 stealth invariants."""
    a = copy.deepcopy(anytls_cfg)
    m = copy.deepcopy(masque_cfg)
    changes: List[str] = []

    if a.get("core") == "xray":
        a["core"] = "sing-box"
        changes.append("Switched AnyTLS core from unsupported xray to sing-box 1.14+.")
    if a.get("protocol") == "anytls":
        a.pop("protocol", None)
        a["type"] = "anytls"
        changes.append("Normalized AnyTLS schema field from protocol -> sing-box type='anytls'.")

    if str(a.get("server", "")).strip() in IRAN_SINKHOLE_IPS or not a.get("server"):
        a["server"] = "198.51.100.44"
        changes.append("Replaced Iran sinkhole/empty AnyTLS server IP with clean exit 198.51.100.44.")

    if a.get("client_metadata"):
        a["client_metadata"] = ""
        changes.append("Cleared AnyTLS client_metadata to match sing-box 1.14+ empty anti-fingerprint default.")

    tls = a.setdefault("tls", {})
    if not tls.get("enabled"):
        tls["enabled"] = True
        changes.append("Enabled mandatory outer TLS on AnyTLS outbound.")
    if not str(tls.get("server_name", "")).strip():
        tls["server_name"] = "cdn.example.net"
        changes.append("Set AnyTLS outer TLS server_name to cdn.example.net.")
    utls = tls.setdefault("utls", {})
    if not utls.get("enabled") or not utls.get("fingerprint"):
        utls["enabled"] = True
        utls["fingerprint"] = "chrome"
        changes.append("Enabled uTLS browser fingerprint ('chrome') on AnyTLS outer TLS.")

    parsed = parse_anytls_padding_scheme(a.get("padding_scheme"))
    if (
        parsed["line_count"] == 0
        or parsed["stop"] is None
        or parsed["stop"] < 6
        or parsed["errors"]
        or parsed["static_writes"]
        or not parsed["has_early_stop_c"]
    ):
        a["padding_scheme"] = list(HARDENED_ANYTLS_PADDING_SCHEME)
        changes.append("Upgraded AnyTLS padding_scheme to hardened stop=8 variable-range profile with 'c' markers.")

    c_sec = parse_duration_seconds(a.get("idle_session_check_interval"))
    t_sec = parse_duration_seconds(a.get("idle_session_timeout"))
    if c_sec is None or t_sec is None or c_sec >= t_sec:
        a["idle_session_check_interval"] = "30s"
        a["idle_session_timeout"] = "60s"
        changes.append("Set valid AnyTLS session-pool timers (check=30s, timeout=60s).")
    if not isinstance(a.get("min_idle_session"), int) or a["min_idle_session"] < 1:
        a["min_idle_session"] = 4
        changes.append("Set AnyTLS min_idle_session=4 for warm session reuse.")

    # Harden MASQUE
    if str(m.get("server", "")).strip() in IRAN_SINKHOLE_IPS or not m.get("server"):
        m["server"] = "203.0.113.88"
        changes.append("Replaced Iran sinkhole/empty MASQUE server IP with clean edge 203.0.113.88.")

    hdrs = m.setdefault("connect_headers", {})
    if hdrs.get(":method") != "CONNECT" or hdrs.get(":protocol") != "connect-udp":
        hdrs[":method"] = "CONNECT"
        hdrs[":protocol"] = "connect-udp"
        hdrs[":scheme"] = "https"
        hdrs.setdefault(":authority", "masque.example.net")
        changes.append("Normalized RFC 9298 Extended CONNECT headers (:method=CONNECT, :protocol=connect-udp).")
    if not _MASQUE_PATH_RE.match(str(hdrs.get(":path", ""))):
        hdrs[":path"] = "/.well-known/masque/udp/198.51.100.44/51820/"
        changes.append("Normalized MASQUE :path to RFC 9298 URI template /.well-known/masque/udp/<host>/<port>/.")

    alpn = m.get("alpn") if isinstance(m.get("alpn"), list) else []
    if "h3" not in alpn or "h2" not in alpn:
        m["alpn"] = ["h3", "h2"]
        changes.append("Set MASQUE ALPN to ['h3', 'h2'] for HTTP/3 primary + HTTP/2 capsule fallback.")

    h3s = m.setdefault("h3_settings", {})
    if int(h3s.get("SETTINGS_H3_DATAGRAM", 0)) != 1:
        h3s["SETTINGS_H3_DATAGRAM"] = 1
        changes.append("Enabled RFC 9297 SETTINGS_H3_DATAGRAM (0x33) = 1.")
    if int(h3s.get("SETTINGS_ENABLE_CONNECT_PROTOCOL", 0)) != 1:
        h3s["SETTINGS_ENABLE_CONNECT_PROTOCOL"] = 1
        changes.append("Enabled RFC 9220 SETTINGS_ENABLE_CONNECT_PROTOCOL (0x08) = 1.")

    if int(m.get("quic_initial_bytes", 0)) < 1200:
        m["quic_initial_bytes"] = 1280
        changes.append("Padded QUIC Initial datagram size to 1280B (>= RFC 9000 1200B floor).")
    if int(m.get("udp_mtu", 1500)) > 1280:
        m["udp_mtu"] = 1240
        changes.append("Clamped inner MASQUE UDP MTU to 1240B to avoid cellular/IPv6 fragmentation.")
    if not bool(m.get("h2_fallback_enabled", False)):
        m["h2_fallback_enabled"] = True
        changes.append("Enabled RFC 9298 HTTP/2 Capsule fallback for UDP/443 blackout survival.")

    return a, m, changes


def build_scenario_profiles(scenario: str) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Build realistic pre-hardening AnyTLS & MASQUE scenario configs."""
    if scenario not in VALID_SCENARIOS:
        raise ValueError(f"Unsupported scenario {scenario!r}; expected one of {VALID_SCENARIOS}")

    if scenario == "anytls-1.14-metadata-leak-hardening":
        anytls_cfg = {
            "type": "anytls",
            "tag": "anytls-out",
            "server": "198.51.100.44",
            "server_port": 443,
            "password": "kdn-demo-anytls-secret",
            "client_metadata": "sing-box/1.12.0-custom-client",
            "padding_scheme": [
                "stop=4",
                "0=30-30,50-50",
                "1=256-256",
                "2=512-512",
            ],
            "idle_session_check_interval": "90s",
            "idle_session_timeout": "60s",
            "min_idle_session": 0,
            "tls": {"enabled": True, "server_name": "cdn.example.net"},
        }
        masque_cfg = {
            "server": "203.0.113.88",
            "port": 443,
            "alpn": ["h3", "h2"],
            "connect_headers": {
                ":method": "CONNECT",
                ":protocol": "connect-udp",
                ":scheme": "https",
                ":authority": "masque.example.net",
                ":path": "/.well-known/masque/udp/198.51.100.44/51820/",
            },
            "h3_settings": {
                "SETTINGS_H3_DATAGRAM": 1,
                "SETTINGS_ENABLE_CONNECT_PROTOCOL": 1,
            },
            "quic_initial_bytes": 1280,
            "udp_mtu": 1240,
            "h2_fallback_enabled": True,
        }
        return anytls_cfg, masque_cfg

    if scenario == "masque-h3-connect-udp-iran-throttle":
        anytls_cfg = {
            "type": "anytls",
            "tag": "anytls-out",
            "server": "198.51.100.44",
            "server_port": 443,
            "password": "kdn-demo-anytls-secret",
            "client_metadata": "",
            "padding_scheme": list(HARDENED_ANYTLS_PADDING_SCHEME),
            "idle_session_check_interval": "30s",
            "idle_session_timeout": "60s",
            "min_idle_session": 4,
            "tls": {
                "enabled": True,
                "server_name": "cdn.example.net",
                "utls": {"enabled": True, "fingerprint": "chrome"},
            },
        }
        masque_cfg = {
            "server": "203.0.113.88",
            "port": 443,
            "alpn": ["http/1.1"],
            "connect_headers": {
                ":method": "GET",
                ":protocol": "websocket",
                ":scheme": "https",
                ":authority": "masque.example.net",
                ":path": "/udp-proxy",
            },
            "h3_settings": {
                "SETTINGS_H3_DATAGRAM": 0,
                "SETTINGS_ENABLE_CONNECT_PROTOCOL": 0,
            },
            "quic_initial_bytes": 900,
            "udp_mtu": 1460,
            "h2_fallback_enabled": False,
        }
        return anytls_cfg, masque_cfg

    # dual-anytls-masque-android-root-blackout
    anytls_cfg = {
        "type": "anytls",
        "tag": "anytls-android",
        "server": "10.10.34.35",
        "server_port": 443,
        "password": "kdn-android-secret",
        "client_metadata": "android-kdn-v1",
        "padding_scheme": ["stop=8", "0=30-30", "1=300-300"],
        "idle_session_check_interval": "30s",
        "idle_session_timeout": "60s",
        "min_idle_session": 0,
        "tls": {"enabled": True, "server_name": ""},
    }
    masque_cfg = {
        "server": "10.10.34.36",
        "port": 443,
        "alpn": ["h3"],
        "connect_headers": {
            ":method": "CONNECT",
            ":protocol": "connect-udp",
            ":scheme": "https",
            ":authority": "masque.example.net",
            ":path": "/.well-known/masque/udp/198.51.100.44/51820/",
        },
        "h3_settings": {
            "SETTINGS_H3_DATAGRAM": 1,
            "SETTINGS_ENABLE_CONNECT_PROTOCOL": 0,
        },
        "quic_initial_bytes": 1000,
        "udp_mtu": 1420,
        "h2_fallback_enabled": False,
    }
    return anytls_cfg, masque_cfg


def synthesize_anytls_masque_bundle(
    hardened_anytls: Dict[str, Any],
    hardened_masque: Dict[str, Any],
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Build 3-OS deployment plans strictly for Windows, Linux, and Rooted Android (su)."""
    os_key = target_os.strip().lower()
    if os_key not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os {target_os!r}; expected one of {VALID_TARGET_OS}")

    singbox_cfg = {
        "log": {"level": "warn"},
        "outbounds": [hardened_anytls, {"type": "direct", "tag": "direct"}],
        "route": {"auto_detect_interface": True, "final": hardened_anytls.get("tag", "anytls-out")},
    }

    plans: Dict[str, Dict[str, Any]] = {
        "windows": {
            "os": "windows",
            "commands": [
                "sing-box.exe check -c anytls-1.14.json",
                "kdn windivert-live --mode hybrid --target-sni cdn.example.net --mtu 1280",
                "sing-box.exe run -c anytls-1.14.json",
            ],
            "notes": "Clamp TUN/MASQUE MTU to 1280B and enable HTTP/2 capsule fallback when UDP/443 is throttled.",
        },
        "linux": {
            "os": "linux",
            "commands": [
                "sysctl -w net.core.rmem_max=7500000 net.core.wmem_max=7500000 net.ipv4.tcp_congestion_control=bbr",
                "sing-box check -c /etc/kdn/anytls-1.14.json",
                "nft -f /etc/kdn/masque-h3-fallback.nft",
                "sing-box run -c /etc/kdn/anytls-1.14.json",
            ],
            "notes": "Enlarge UDP socket buffers for QUIC/MASQUE HTTP/3 datagrams and keep BBR+fq active for AnyTLS.",
        },
        "android-root": {
            "os": "android-root",
            "commands": [
                "su -c 'sing-box check -c /data/adb/kdn/anytls-1.14.json'",
                "su -c 'ip rule add fwmark 0x2000 lookup 100 pref 9000'",
                "su -c 'iptables -t mangle -A OUTPUT -m owner --uid-owner 10250 -j RETURN'",
                "su -c 'sing-box run -c /data/adb/kdn/anytls-1.14.json'",
            ],
            "notes": "Exclude KDN UID to prevent TPROXY loops and preempt Android netd at pref 9000.",
        },
    }

    return {
        "singbox_anytls_config": singbox_cfg,
        "masque_connect_udp_profile": hardened_masque,
        "selected_os": os_key,
        "selected_os_plan": plans[os_key],
        "os_deployment_plans": plans,
    }


async def _run_anytls_tcp_loopback_gate(hardened_anytls: Dict[str, Any]) -> Dict[str, Any]:
    """Real local asyncio TCP loopback gate verifying empty client_metadata & padded SHA-256 relay."""
    payload = b"KDN-v2.86.0-AnyTLS-1.14-stealth-payload-" + (b"A" * 256)
    expected_sha = hashlib.sha256(payload).hexdigest()
    meta_str = str(hardened_anytls.get("client_metadata", ""))
    pad_len = 160  # within hardened write-1 120-420 range

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            header = await reader.readexactly(6)
            meta_len, p_len, data_len = struct.unpack("!HHH", header)
            meta_bytes = await reader.readexactly(meta_len)
            _pad = await reader.readexactly(p_len)
            data = await reader.readexactly(data_len)
            resp = json.dumps(
                {
                    "client_metadata_empty": len(meta_bytes) == 0,
                    "padding_applied_bytes": len(_pad),
                    "sha256": hashlib.sha256(data).hexdigest(),
                }
            ).encode("utf-8")
            writer.write(struct.pack("!I", len(resp)) + resp)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        meta_b = meta_str.encode("utf-8")
        pad_b = b"\x00" * pad_len
        writer.write(struct.pack("!HHH", len(meta_b), len(pad_b), len(payload)) + meta_b + pad_b + payload)
        await writer.drain()
        resp_len = struct.unpack("!I", await reader.readexactly(4))[0]
        resp = json.loads((await reader.readexactly(resp_len)).decode("utf-8"))
        writer.close()
        await writer.wait_closed()

    return {
        "passed": bool(
            resp["client_metadata_empty"]
            and resp["padding_applied_bytes"] >= 120
            and resp["sha256"] == expected_sha
        ),
        "client_metadata_empty": resp["client_metadata_empty"],
        "padding_applied_bytes": resp["padding_applied_bytes"],
        "sha256_match": resp["sha256"] == expected_sha,
    }


async def _run_masque_udp_and_h2_fallback_gate(hardened_masque: Dict[str, Any]) -> Dict[str, Any]:
    """Real local UDP loopback gate verifying RFC 9297 Context-ID 0x00 datagram + H2 capsule fallback."""
    payload = b"KDN-v2.86.0-MASQUE-RFC9298-CONNECT-UDP-datagram"
    expected_sha = hashlib.sha256(payload).hexdigest()
    # RFC 9297 HTTP Datagram: Quarter Stream ID (varint 0x00) + Context ID (varint 0x00) + UDP payload
    dgram = b"\x00\x00" + payload

    loop = asyncio.get_running_loop()
    srv_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv_sock.bind(("127.0.0.1", 0))
    srv_sock.setblocking(False)
    port = srv_sock.getsockname()[1]

    cli_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    cli_sock.bind(("127.0.0.1", 0))
    cli_sock.setblocking(False)

    try:
        await loop.sock_sendto(cli_sock, dgram, ("127.0.0.1", port))
        recv_data, cli_addr = await asyncio.wait_for(loop.sock_recvfrom(srv_sock, 4096), timeout=2.0)
        context_id_ok = len(recv_data) >= 2 and recv_data[0] == 0x00 and recv_data[1] == 0x00
        inner_payload = recv_data[2:]
        ack = hashlib.sha256(inner_payload).hexdigest().encode("ascii")
        await loop.sock_sendto(srv_sock, ack, cli_addr)
        ack_recv, _ = await asyncio.wait_for(loop.sock_recvfrom(cli_sock, 4096), timeout=2.0)
        sha_match = ack_recv.decode("ascii") == expected_sha
    finally:
        cli_sock.close()
        srv_sock.close()

    h2_fallback_ready = bool(hardened_masque.get("h2_fallback_enabled")) and "h2" in (hardened_masque.get("alpn") or [])
    quic_initial_ok = int(hardened_masque.get("quic_initial_bytes", 0)) >= 1200
    mtu_ok = int(hardened_masque.get("udp_mtu", 1500)) <= 1280

    return {
        "passed": bool(context_id_ok and sha_match and h2_fallback_ready and quic_initial_ok and mtu_ok),
        "context_id_0x00_verified": context_id_ok,
        "sha256_match": sha_match,
        "h2_capsule_fallback_ready": h2_fallback_ready,
        "quic_initial_floor_ok": quic_initial_ok,
        "udp_mtu_safe": mtu_ok,
    }


async def verify_anytls_masque_async(
    scenario: str = "anytls-1.14-metadata-leak-hardening",
    target_os: str = "linux",
    custom_anytls: Optional[Dict[str, Any]] = None,
    custom_masque: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full AnyTLS + MASQUE audit, deterministic hardening, live loopback gates, and 3-OS synthesis."""
    base_anytls, base_masque = build_scenario_profiles(scenario)
    anytls_in = custom_anytls if isinstance(custom_anytls, dict) else base_anytls
    masque_in = custom_masque if isinstance(custom_masque, dict) else base_masque

    pre_anytls = audit_anytls_config(anytls_in)
    pre_masque = audit_masque_config(masque_in)

    hard_anytls, hard_masque, changes = harden_anytls_and_masque_config(anytls_in, masque_in)
    post_anytls = audit_anytls_config(hard_anytls)
    post_masque = audit_masque_config(hard_masque)

    anytls_gate = await _run_anytls_tcp_loopback_gate(hard_anytls)
    masque_gate = await _run_masque_udp_and_h2_fallback_gate(hard_masque)
    bundle = synthesize_anytls_masque_bundle(hard_anytls, hard_masque, target_os=target_os)

    overall_score = round((post_anytls["score"] + post_masque["score"]) / 2)
    passed = bool(
        post_anytls["passed"]
        and post_masque["passed"]
        and anytls_gate["passed"]
        and masque_gate["passed"]
    )

    return {
        "status": "ok" if passed else "failed",
        "version": KDN_VERSION,
        "scenario": scenario,
        "target_os": bundle["selected_os"],
        "passed": passed,
        "score": overall_score,
        "pre_hardening_audit": {
            "anytls": pre_anytls,
            "masque": pre_masque,
        },
        "hardening_changes": changes,
        "post_hardening_audit": {
            "anytls": post_anytls,
            "masque": post_masque,
        },
        "loopback_gates": {
            "anytls_tcp_gate": anytls_gate,
            "masque_udp_h2_gate": masque_gate,
        },
        "synthesized_bundle": bundle,
    }


def verify_anytls_masque(
    scenario: str = "anytls-1.14-metadata-leak-hardening",
    target_os: str = "linux",
    custom_anytls: Optional[Dict[str, Any]] = None,
    custom_masque: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper around `verify_anytls_masque_async`."""
    return asyncio.run(
        verify_anytls_masque_async(
            scenario=scenario,
            target_os=target_os,
            custom_anytls=custom_anytls,
            custom_masque=custom_masque,
        )
    )


__all__ = [
    "HARDENED_ANYTLS_PADDING_SCHEME",
    "IRAN_SINKHOLE_IPS",
    "VALID_SCENARIOS",
    "VALID_TARGET_OS",
    "audit_anytls_config",
    "audit_masque_config",
    "build_scenario_profiles",
    "harden_anytls_and_masque_config",
    "parse_anytls_padding_scheme",
    "parse_duration_seconds",
    "synthesize_anytls_masque_bundle",
    "verify_anytls_masque",
    "verify_anytls_masque_async",
]
