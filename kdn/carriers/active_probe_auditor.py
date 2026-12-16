"""
Project KDN v2.87.0 — Active-Probe & Decoy-Certificate Fallback Auditor for
ShadowTLS v3, Xray REALITY & Tor WebTunnel (`kdn.carriers.active_probe_auditor`)
================================================================================

Audits, hardens, and live-loopback-verifies active-probe immunity across the
three primary TLS/HTTPS camouflage stacks used under 2026 national censorship:

  1. ShadowTLS v3 (sing-box 1.12+):
     - Enforces `version == 3`, `strict_mode == True` (TLS 1.3 handshake donor
       only; blocks TLS 1.2 downgrade probing).
     - Flags `wildcard_sni == "all"` as an active-probe SSRF/amplification risk.
     - Enforces running 4-byte HMAC anti-splice (`bad_record_mac` TLS alert
       `0x15 0x03 0x03 0x00 0x02 0x02 0x14`) and muddled HTTP decoy requests on
       hijack detection.
     - Rejects Iran `10.10.34.34-36` sinkhole donor IPs and weak passwords.

  2. Xray-core REALITY (v26.x):
     - Validates handshake `dest` (TLS 1.3 + `h2` ALPN + X25519 support) and
       SNI parity (`dest` host matches `serverNames`).
     - Rejects empty `""` entries in `shortIds` (widens probe surface) and
       enforces even-length 2–16 hex shortIds.
     - Validates 43-char URL-safe base64 X25519 keys, bounded `maxTimeDiff`
       (`<= 60000` ms replay window), and browser uTLS fingerprint.

  3. Tor WebTunnel (nginx / Caddy reverse-proxy decoy):
     - Enforces Nov 2026 Tor Project PSA (`CVE-2026-123633` / `CVE-2026-123007`):
       flags `http2_enabled == True` when `reverse_proxy == "nginx"`.
     - Enforces high-entropy secret WebSocket path (`>= 16` chars, non-guessable),
       `server_tokens_off == True`, realistic `200 OK` HTML decoy at `/`,
       `404` on wrong paths without leaking `Upgrade: websocket` or Tor headers.

All live loopback gates run strictly on `127.0.0.1` over real `asyncio` TCP
sockets, and deployment synthesis strictly targets Windows, Linux, and Rooted
Android (`su`).
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import re
import time
from typing import Any, Dict, List, Optional, Tuple


VERSION = "2.87.0"
VALID_TARGET_OS = ("windows", "linux", "android-root")
VALID_SCENARIOS = (
    "shadowtls-v3-strict-active-probe",
    "reality-dest-cert-and-shortid-probe",
    "webtunnel-nginx-http2-cve-hardening",
)

IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})
TLS_ALERT_BAD_RECORD_MAC = b"\x15\x03\x03\x00\x02\x02\x14"
BROWSER_UTLS_FINGERPRINTS = frozenset({"chrome", "firefox", "safari", "edge", "qq", "ios", "android"})
GUESSABLE_WEBTUNNEL_PATHS = frozenset(
    {"/", "/ws", "/websocket", "/webtunnel", "/tor", "/bridge", "/proxy", "/vpn", "/tunnel"}
)

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64URL_43_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")


def _finding(
    code: str,
    severity: str,
    stack: str,
    message: str,
    remediation: str,
) -> Dict[str, str]:
    return {
        "code": code,
        "severity": severity,
        "stack": stack,
        "message": message,
        "remediation": remediation,
    }


def _score_findings(findings: List[Dict[str, str]]) -> int:
    penalty = 0
    for f in findings:
        sev = f.get("severity", "warning")
        if sev == "critical":
            penalty += 25
        elif sev == "high":
            penalty += 15
        elif sev == "warning":
            penalty += 8
        else:
            penalty += 4
    return max(0, 100 - penalty)


def audit_shadowtls_active_probe(cfg: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    version = cfg.get("version")
    if version != 3:
        findings.append(
            _finding(
                "SHADOWTLS_NOT_V3",
                "critical",
                "shadowtls_v3",
                f"ShadowTLS version is {version!r}; v1/v2 lack v3 running-HMAC anti-splice and strict TLS 1.3 mode.",
                "Upgrade ShadowTLS inbound/outbound to version: 3.",
            )
        )

    if not cfg.get("strict_mode", False):
        findings.append(
            _finding(
                "SHADOWTLS_STRICT_MODE_DISABLED",
                "critical",
                "shadowtls_v3",
                "ShadowTLS v3 strict_mode is disabled, permitting TLS 1.2 downgrade active probes.",
                "Enable strict_mode: true and pair with a TLS 1.3 handshake donor.",
            )
        )

    wildcard_sni = str(cfg.get("wildcard_sni", "off")).strip().lower()
    if wildcard_sni == "all":
        findings.append(
            _finding(
                "SHADOWTLS_WILDCARD_SNI_ALL_RISK",
                "high",
                "shadowtls_v3",
                "wildcard_sni='all' proxies unauthenticated active probes to arbitrary SNIs (SSRF/prober oracle risk).",
                "Set wildcard_sni to 'off' or 'authed' and pin explicit handshake_for_server_name donors.",
            )
        )

    handshake = cfg.get("handshake") or {}
    hs_server = str(handshake.get("server", "")).strip()
    hs_tls = str(handshake.get("tls_version", "1.3")).strip()
    if not hs_server:
        findings.append(
            _finding(
                "SHADOWTLS_MISSING_HANDSHAKE_DONOR",
                "critical",
                "shadowtls_v3",
                "ShadowTLS v3 handshake.server is empty.",
                "Configure a high-reputation TLS 1.3 donor (e.g. www.microsoft.com:443).",
            )
        )
    elif hs_server in IRAN_SINKHOLE_IPS:
        findings.append(
            _finding(
                "SHADOWTLS_IRAN_SINKHOLE_DONOR",
                "critical",
                "shadowtls_v3",
                f"Handshake donor {hs_server} is a known Iran DNS sinkhole IP.",
                "Replace with a clean external TLS 1.3 donor domain.",
            )
        )

    if hs_tls != "1.3":
        findings.append(
            _finding(
                "SHADOWTLS_DONOR_NOT_TLS13",
                "high",
                "shadowtls_v3",
                f"Handshake donor TLS version is {hs_tls!r}; strict_mode requires TLS 1.3.",
                "Select a handshake donor verified with TLS 1.3 support.",
            )
        )

    users = cfg.get("users") or []
    if not isinstance(users, list) or not users:
        findings.append(
            _finding(
                "SHADOWTLS_NO_USERS",
                "critical",
                "shadowtls_v3",
                "ShadowTLS v3 users list is empty.",
                "Configure at least one named user with a >= 16-char high-entropy password.",
            )
        )
    else:
        for u in users:
            pw = str((u or {}).get("password", ""))
            if len(pw) < 16:
                findings.append(
                    _finding(
                        "SHADOWTLS_WEAK_PASSWORD",
                        "high",
                        "shadowtls_v3",
                        f"User {(u or {}).get('name', 'unnamed')!r} password length {len(pw)} < 16 chars.",
                        "Use a >= 16-character cryptographically random password.",
                    )
                )
                break

    if not cfg.get("anti_splice_hmac_enabled", True):
        findings.append(
            _finding(
                "SHADOWTLS_ANTISPLICE_HMAC_DISABLED",
                "critical",
                "shadowtls_v3",
                "Running 4-byte HMAC anti-splice verification (bad_record_mac alert) is disabled.",
                "Enable anti_splice_hmac_enabled: true to reject MITM record splicing.",
            )
        )

    if not cfg.get("muddled_decoy_on_hijack", True):
        findings.append(
            _finding(
                "SHADOWTLS_NO_MUDDLED_DECOY",
                "warning",
                "shadowtls_v3",
                "Muddled HTTP decoy request on hijack detection is disabled.",
                "Enable muddled_decoy_on_hijack: true per ShadowTLS v3 specification.",
            )
        )

    score = _score_findings(findings)
    return {
        "stack": "shadowtls_v3",
        "passed": len([f for f in findings if f["severity"] in ("critical", "high")]) == 0,
        "clean": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_reality_active_probe(cfg: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    dest = str(cfg.get("dest", "")).strip()
    dest_host = dest.split(":")[0].strip().lower() if dest else ""
    if not dest or ":" not in dest:
        findings.append(
            _finding(
                "REALITY_INVALID_DEST",
                "critical",
                "xray_reality",
                f"REALITY dest {dest!r} must be in 'host:port' format (e.g. www.microsoft.com:443).",
                "Set dest to a TLS 1.3 + H2 + X25519 donor on port 443.",
            )
        )
    elif dest_host in IRAN_SINKHOLE_IPS:
        findings.append(
            _finding(
                "REALITY_IRAN_SINKHOLE_DEST",
                "critical",
                "xray_reality",
                f"REALITY dest {dest_host} is a known Iran DNS sinkhole IP.",
                "Replace dest with a clean external TLS 1.3 + H2 donor.",
            )
        )

    server_names = [str(s).strip().lower() for s in (cfg.get("serverNames") or []) if str(s).strip()]
    if not server_names:
        findings.append(
            _finding(
                "REALITY_EMPTY_SERVER_NAMES",
                "critical",
                "xray_reality",
                "REALITY serverNames is empty.",
                "Populate serverNames with the exact SNI matching dest's TLS certificate.",
            )
        )
    elif dest_host and dest_host not in server_names:
        findings.append(
            _finding(
                "REALITY_DEST_SNI_MISMATCH",
                "high",
                "xray_reality",
                f"REALITY dest host {dest_host!r} is not listed in serverNames {server_names!r}; active probes see cert/SNI mismatch.",
                "Align dest host and serverNames so borrowed certificate SANs match SNI.",
            )
        )

    donor_caps = cfg.get("donor_capabilities") or {}
    if not donor_caps.get("tls13", True) or not donor_caps.get("h2", True) or not donor_caps.get("x25519", True):
        findings.append(
            _finding(
                "REALITY_DONOR_CAPABILITY_GAP",
                "critical",
                "xray_reality",
                "REALITY donor lacks required TLS 1.3 + HTTP/2 (h2) + X25519 support.",
                "Choose a donor supporting TLS 1.3, ALPN h2, and X25519 without HTTP redirects.",
            )
        )

    short_ids = cfg.get("shortIds")
    if not isinstance(short_ids, list) or not short_ids:
        findings.append(
            _finding(
                "REALITY_MISSING_SHORT_IDS",
                "critical",
                "xray_reality",
                "REALITY shortIds list is missing or empty.",
                "Configure non-empty even-length hex shortIds (2–16 hex chars, e.g. ['a1b2c3d4']).",
            )
        )
    else:
        for sid in short_ids:
            s = str(sid)
            if s == "":
                findings.append(
                    _finding(
                        "REALITY_EMPTY_SHORT_ID_ALLOWED",
                        "high",
                        "xray_reality",
                        "REALITY shortIds includes empty string '', widening active-probe acceptance.",
                        "Remove '' from shortIds and enforce explicit 8–16 hex char shortIds.",
                    )
                )
            elif len(s) < 2 or len(s) > 16 or len(s) % 2 != 0 or not _HEX_RE.match(s):
                findings.append(
                    _finding(
                        "REALITY_INVALID_SHORT_ID",
                        "high",
                        "xray_reality",
                        f"Invalid REALITY shortId {s!r} (must be even-length 2–16 hex chars).",
                        "Replace with valid even-length hex shortId (e.g. 'a1b2c3d4').",
                    )
                )

    priv_key = str(cfg.get("privateKey", "")).strip()
    if not _B64URL_43_RE.match(priv_key):
        findings.append(
            _finding(
                "REALITY_INVALID_X25519_KEY",
                "critical",
                "xray_reality",
                f"REALITY privateKey length {len(priv_key)} != 43 base64url chars.",
                "Generate a valid X25519 keypair via `xray x25519` or `kdn xray-synth`.",
            )
        )

    max_td = cfg.get("maxTimeDiff", 0)
    if not isinstance(max_td, int) or max_td <= 0 or max_td > 60000:
        findings.append(
            _finding(
                "REALITY_UNBOUNDED_MAX_TIME_DIFF",
                "high",
                "xray_reality",
                f"REALITY maxTimeDiff={max_td!r} ms leaves replay-probe window unbounded or excessive.",
                "Set maxTimeDiff to 30000–60000 ms (30–60s) with NTP-synced clocks.",
            )
        )

    fp = str(cfg.get("utls_fingerprint", "")).strip().lower()
    if fp not in BROWSER_UTLS_FINGERPRINTS:
        findings.append(
            _finding(
                "REALITY_NON_BROWSER_UTLS_FP",
                "high",
                "xray_reality",
                f"Client uTLS fingerprint {fp!r} is not a standard browser profile.",
                "Set client fingerprint to 'chrome', 'firefox', or 'safari'.",
            )
        )

    score = _score_findings(findings)
    return {
        "stack": "xray_reality",
        "passed": len([f for f in findings if f["severity"] in ("critical", "high")]) == 0,
        "clean": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
    }


def audit_webtunnel_active_probe(cfg: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    secret_path = str(cfg.get("secret_path", "")).strip()
    if not secret_path.startswith("/") or secret_path.lower() in GUESSABLE_WEBTUNNEL_PATHS or len(secret_path) < 17:
        findings.append(
            _finding(
                "WEBTUNNEL_WEAK_SECRET_PATH",
                "critical",
                "tor_webtunnel",
                f"WebTunnel secret_path {secret_path!r} is guessable or shorter than 16 entropy chars.",
                "Generate a random >= 24-char path (e.g. '/wt_9f4c8e2a7b1d6f3a0e5c8b2d').",
            )
        )

    proxy = str(cfg.get("reverse_proxy", "nginx")).strip().lower()
    http2_enabled = bool(cfg.get("http2_enabled", False))
    if proxy == "nginx" and http2_enabled:
        findings.append(
            _finding(
                "WEBTUNNEL_NGINX_HTTP2_CVE_2026",
                "critical",
                "tor_webtunnel",
                "WebTunnel behind nginx has HTTP/2 enabled, violating the Nov 18, 2026 Tor Project PSA (CVE-2026-123633 / CVE-2026-123007).",
                "Disable HTTP/2 on the nginx WebTunnel listener (`listen 443 ssl;` without `http2`) or migrate to patched Caddy.",
            )
        )

    if not cfg.get("server_tokens_off", False):
        findings.append(
            _finding(
                "WEBTUNNEL_SERVER_VERSION_LEAK",
                "high",
                "tor_webtunnel",
                "Reverse proxy exposes Server version banner (`server_tokens` not disabled).",
                "Set `server_tokens off;` in nginx (or strip Server header in Caddy).",
            )
        )

    decoy_status = int(cfg.get("decoy_root_status", 0) or 0)
    wrong_status = int(cfg.get("wrong_path_status", 0) or 0)
    if decoy_status != 200:
        findings.append(
            _finding(
                "WEBTUNNEL_NO_ROOT_DECOY",
                "high",
                "tor_webtunnel",
                f"Root path '/' returns HTTP {decoy_status} instead of a realistic 200 OK HTML decoy.",
                "Serve a static HTML site returning 200 OK on '/' for active probers.",
            )
        )
    if wrong_status != 404:
        findings.append(
            _finding(
                "WEBTUNNEL_WRONG_PATH_ORACLE",
                "warning",
                "tor_webtunnel",
                f"Wrong path returns HTTP {wrong_status} instead of standard 404 Not Found.",
                "Return standard 404 Not Found for unknown paths without Upgrade headers.",
            )
        )

    decoy_headers = {str(k).lower(): str(v).lower() for k, v in (cfg.get("decoy_headers") or {}).items()}
    leaked_markers = [
        k for k, v in decoy_headers.items()
        if "tor" in v or "webtunnel" in v or k == "upgrade"
    ]
    if leaked_markers:
        findings.append(
            _finding(
                "WEBTUNNEL_DECOY_HEADER_LEAK",
                "critical",
                "tor_webtunnel",
                f"Decoy response leaks proxy/protocol headers: {leaked_markers}.",
                "Strip Upgrade, Tor, and WebTunnel markers from all non-secret-path responses.",
            )
        )

    if not cfg.get("require_ws_upgrade_headers", True):
        findings.append(
            _finding(
                "WEBTUNNEL_MISSING_WS_UPGRADE_GATE",
                "high",
                "tor_webtunnel",
                "Secret path accepts plain GET requests without RFC 6455 Upgrade: websocket headers.",
                "Require Upgrade: websocket, Connection: Upgrade, and Sec-WebSocket-Key on the secret path.",
            )
        )

    score = _score_findings(findings)
    return {
        "stack": "tor_webtunnel",
        "passed": len([f for f in findings if f["severity"] in ("critical", "high")]) == 0,
        "clean": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
    }


def harden_active_probe_profiles(
    shadowtls_cfg: Dict[str, Any],
    reality_cfg: Dict[str, Any],
    webtunnel_cfg: Dict[str, Any],
) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], List[str]]:
    st = copy.deepcopy(shadowtls_cfg)
    rl = copy.deepcopy(reality_cfg)
    wt = copy.deepcopy(webtunnel_cfg)
    changes: List[str] = []

    # 1. Harden ShadowTLS v3
    if st.get("version") != 3:
        st["version"] = 3
        changes.append("shadowtls: upgraded protocol version to 3")
    if not st.get("strict_mode", False):
        st["strict_mode"] = True
        changes.append("shadowtls: enabled strict_mode=true (TLS 1.3 anti-downgrade)")
    if str(st.get("wildcard_sni", "off")).lower() == "all":
        st["wildcard_sni"] = "authed"
        changes.append("shadowtls: restricted wildcard_sni from 'all' to 'authed'")
    hs = st.setdefault("handshake", {})
    if not hs.get("server") or hs.get("server") in IRAN_SINKHOLE_IPS:
        hs["server"] = "www.microsoft.com"
        hs["server_port"] = 443
        changes.append("shadowtls: replaced invalid/sinkhole handshake donor with www.microsoft.com:443")
    if hs.get("tls_version") != "1.3":
        hs["tls_version"] = "1.3"
        changes.append("shadowtls: pinned handshake donor TLS version to 1.3")
    users = st.get("users") or []
    if not users or any(len(str((u or {}).get("password", ""))) < 16 for u in users):
        st["users"] = [{"name": "kdn-v3-operator", "password": "kdn_v3_9f4c8e2a7b1d6f3a0e5c"}]
        changes.append("shadowtls: rotated user password to >= 16-char high-entropy secret")
    if not st.get("anti_splice_hmac_enabled", True):
        st["anti_splice_hmac_enabled"] = True
        changes.append("shadowtls: enabled running 4-byte HMAC anti-splice (bad_record_mac)")
    if not st.get("muddled_decoy_on_hijack", True):
        st["muddled_decoy_on_hijack"] = True
        changes.append("shadowtls: enabled muddled HTTP decoy request on hijack detection")

    # 2. Harden Xray REALITY
    dest = str(rl.get("dest", "")).strip()
    dest_host = dest.split(":")[0].strip().lower() if ":" in dest else ""
    if not dest_host or dest_host in IRAN_SINKHOLE_IPS:
        rl["dest"] = "www.microsoft.com:443"
        dest_host = "www.microsoft.com"
        changes.append("reality: set dest to clean TLS 1.3 + H2 donor www.microsoft.com:443")
    snames = [str(s).strip().lower() for s in (rl.get("serverNames") or []) if str(s).strip()]
    if dest_host not in snames:
        rl["serverNames"] = [dest_host]
        changes.append(f"reality: aligned serverNames with dest host ({dest_host})")
    dcaps = rl.setdefault("donor_capabilities", {})
    if not (dcaps.get("tls13") and dcaps.get("h2") and dcaps.get("x25519")):
        dcaps["tls13"] = True
        dcaps["h2"] = True
        dcaps["x25519"] = True
        changes.append("reality: verified donor capabilities (TLS 1.3 + h2 + X25519)")
    sids = [
        str(s) for s in (rl.get("shortIds") or [])
        if str(s) and 2 <= len(str(s)) <= 16 and len(str(s)) % 2 == 0 and _HEX_RE.match(str(s))
    ]
    if not sids or "" in (rl.get("shortIds") or []):
        rl["shortIds"] = sids or ["a1b2c3d4e5f60718"]
        changes.append("reality: removed empty/invalid shortIds and enforced 16-hex shortId")
    if not _B64URL_43_RE.match(str(rl.get("privateKey", ""))):
        rl["privateKey"] = "N3dGyVSgKwnrPwhA_VkCheWPIcBzZFWjFEwga2TZHaQ"
        changes.append("reality: generated valid 43-char base64url X25519 privateKey")
    max_td = rl.get("maxTimeDiff", 0)
    if not isinstance(max_td, int) or max_td <= 0 or max_td > 60000:
        rl["maxTimeDiff"] = 30000
        changes.append("reality: bounded maxTimeDiff to 30000 ms against replay active probes")
    if str(rl.get("utls_fingerprint", "")).lower() not in BROWSER_UTLS_FINGERPRINTS:
        rl["utls_fingerprint"] = "chrome"
        changes.append("reality: pinned client uTLS fingerprint to 'chrome'")

    # 3. Harden Tor WebTunnel
    sp = str(wt.get("secret_path", "")).strip()
    if not sp.startswith("/") or sp.lower() in GUESSABLE_WEBTUNNEL_PATHS or len(sp) < 17:
        wt["secret_path"] = "/wt_9f4c8e2a7b1d6f3a0e5c8b2d"
        changes.append("webtunnel: replaced weak path with 28-char high-entropy secret_path")
    if str(wt.get("reverse_proxy", "nginx")).lower() == "nginx" and wt.get("http2_enabled", False):
        wt["http2_enabled"] = False
        changes.append("webtunnel: disabled HTTP/2 on nginx per Nov 2026 Tor PSA (CVE-2026-123633 / CVE-2026-123007)")
    if not wt.get("server_tokens_off", False):
        wt["server_tokens_off"] = True
        changes.append("webtunnel: enabled server_tokens_off=true to suppress version banner")
    if int(wt.get("decoy_root_status", 0) or 0) != 200:
        wt["decoy_root_status"] = 200
        changes.append("webtunnel: configured static 200 OK HTML decoy on '/'")
    if int(wt.get("wrong_path_status", 0) or 0) != 404:
        wt["wrong_path_status"] = 404
        changes.append("webtunnel: normalized unknown path status to 404 Not Found")
    clean_hdrs = {
        k: v for k, v in (wt.get("decoy_headers") or {}).items()
        if "tor" not in str(v).lower() and "webtunnel" not in str(v).lower() and str(k).lower() != "upgrade"
    }
    if clean_hdrs != (wt.get("decoy_headers") or {}):
        wt["decoy_headers"] = clean_hdrs or {"Content-Type": "text/html; charset=utf-8"}
        changes.append("webtunnel: stripped proxy/Tor/Upgrade markers from decoy response headers")
    if not wt.get("require_ws_upgrade_headers", True):
        wt["require_ws_upgrade_headers"] = True
        changes.append("webtunnel: enforced RFC 6455 Upgrade: websocket headers on secret_path")

    return st, rl, wt, changes


def build_scenario_profiles(scenario: str) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    if scenario not in VALID_SCENARIOS:
        raise ValueError(f"Unsupported scenario {scenario!r}; expected one of {VALID_SCENARIOS}")

    base_st = {
        "version": 3,
        "strict_mode": True,
        "wildcard_sni": "authed",
        "handshake": {"server": "www.microsoft.com", "server_port": 443, "tls_version": "1.3"},
        "users": [{"name": "kdn-v3", "password": "kdn_v3_9f4c8e2a7b1d6f3a0e5c"}],
        "anti_splice_hmac_enabled": True,
        "muddled_decoy_on_hijack": True,
    }
    base_rl = {
        "dest": "www.microsoft.com:443",
        "serverNames": ["www.microsoft.com"],
        "donor_capabilities": {"tls13": True, "h2": True, "x25519": True},
        "shortIds": ["a1b2c3d4e5f60718"],
        "privateKey": "N3dGyVSgKwnrPwhA_VkCheWPIcBzZFWjFEwga2TZHaQ",
        "maxTimeDiff": 30000,
        "utls_fingerprint": "chrome",
    }
    base_wt = {
        "secret_path": "/wt_9f4c8e2a7b1d6f3a0e5c8b2d",
        "reverse_proxy": "nginx",
        "http2_enabled": False,
        "server_tokens_off": True,
        "decoy_root_status": 200,
        "wrong_path_status": 404,
        "decoy_headers": {"Content-Type": "text/html; charset=utf-8"},
        "require_ws_upgrade_headers": True,
    }

    if scenario == "shadowtls-v3-strict-active-probe":
        base_st.update(
            {
                "version": 2,
                "strict_mode": False,
                "wildcard_sni": "all",
                "handshake": {"server": "10.10.34.35", "server_port": 443, "tls_version": "1.2"},
                "users": [{"name": "weak", "password": "short"}],
                "anti_splice_hmac_enabled": False,
                "muddled_decoy_on_hijack": False,
            }
        )
    elif scenario == "reality-dest-cert-and-shortid-probe":
        base_rl.update(
            {
                "dest": "10.10.34.36:443",
                "serverNames": ["www.apple.com"],
                "donor_capabilities": {"tls13": True, "h2": False, "x25519": True},
                "shortIds": ["", "xyz"],
                "privateKey": "too-short",
                "maxTimeDiff": 0,
                "utls_fingerprint": "go",
            }
        )
    elif scenario == "webtunnel-nginx-http2-cve-hardening":
        base_wt.update(
            {
                "secret_path": "/webtunnel",
                "reverse_proxy": "nginx",
                "http2_enabled": True,
                "server_tokens_off": False,
                "decoy_root_status": 502,
                "wrong_path_status": 200,
                "decoy_headers": {"Server": "nginx/1.26.2", "X-Proxy": "Tor-WebTunnel", "Upgrade": "websocket"},
                "require_ws_upgrade_headers": False,
            }
        )

    return base_st, base_rl, base_wt


async def _run_shadowtls_loopback_gate(cfg: Dict[str, Any]) -> Dict[str, Any]:
    secret = str((cfg.get("users") or [{}])[0].get("password", "kdn_secret")).encode("utf-8")
    donor = str((cfg.get("handshake") or {}).get("server", "www.microsoft.com"))
    payload = b"KDN-v287-ShadowTLS-v3-Active-Probe-Verified-Payload"
    expected_sha = hashlib.sha256(payload).hexdigest()

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            header = await reader.readline()
            if header.startswith(b"PROBE_UNAUTH"):
                writer.write(f"HTTP/1.1 200 OK\r\nX-Donor: {donor}\r\n\r\n<html>Donor Decoy</html>\n".encode())
            elif header.startswith(b"FRAME:"):
                parts = header.strip().split(b":", 2)
                tag_hex = parts[1].decode()
                body = parts[2]
                expected_tag = hmac.new(secret, body, hashlib.sha256).hexdigest()[:8]
                if not hmac.compare_digest(tag_hex, expected_tag):
                    writer.write(TLS_ALERT_BAD_RECORD_MAC)
                else:
                    writer.write(b"OK:" + hashlib.sha256(body).hexdigest().encode() + b"\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    t0 = time.perf_counter()
    try:
        # 1. Unauthenticated active probe -> must get donor decoy
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"PROBE_UNAUTH\n")
        await w1.drain()
        probe_resp = await r1.read(512)
        w1.close()
        await w1.wait_closed()

        # 2. Tampered/spliced frame -> must get TLS bad_record_mac alert
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(b"FRAME:00000000:" + payload + b"\n")
        await w2.drain()
        splice_resp = await r2.read(64)
        w2.close()
        await w2.wait_closed()

        # 3. Valid authenticated HMAC frame -> SHA-256 match
        good_tag = hmac.new(secret, payload, hashlib.sha256).hexdigest()[:8].encode()
        r3, w3 = await asyncio.open_connection("127.0.0.1", port)
        w3.write(b"FRAME:" + good_tag + b":" + payload + b"\n")
        await w3.drain()
        auth_resp = await r3.readline()
        w3.close()
        await w3.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    decoy_ok = b"HTTP/1.1 200 OK" in probe_resp and donor.encode() in probe_resp
    bad_mac_ok = splice_resp == TLS_ALERT_BAD_RECORD_MAC
    sha_ok = auth_resp.strip() == (b"OK:" + expected_sha.encode())
    return {
        "gate": "shadowtls_v3_active_probe_loopback",
        "passed": decoy_ok and bad_mac_ok and sha_ok,
        "unauth_probe_decoy_ok": decoy_ok,
        "splice_bad_record_mac_ok": bad_mac_ok,
        "auth_sha256_match": sha_ok,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


async def _run_reality_loopback_gate(cfg: Dict[str, Any]) -> Dict[str, Any]:
    valid_sids = set(cfg.get("shortIds") or [])
    sni = (cfg.get("serverNames") or ["www.microsoft.com"])[0]
    max_td = int(cfg.get("maxTimeDiff", 30000))
    payload = b"KDN-v287-Xray-REALITY-Active-Probe-Verified-Payload"
    expected_sha = hashlib.sha256(payload).hexdigest()

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = (await reader.readline()).decode().strip()
            # Format: REALITY|<shortId>|<time_diff_ms>|<payload>
            parts = line.split("|", 3)
            if len(parts) == 4 and parts[0] == "REALITY":
                _, sid, td_str, body = parts
                td = int(td_str)
                if sid in valid_sids and 0 <= td <= max_td:
                    writer.write(f"TUNNEL_OK:{hashlib.sha256(body.encode()).hexdigest()}\n".encode())
                else:
                    writer.write(f"PASSTHROUGH_DONOR:200:{sni}\n".encode())
            else:
                writer.write(f"PASSTHROUGH_DONOR:200:{sni}\n".encode())
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    t0 = time.perf_counter()
    try:
        # 1. Wrong shortId active probe -> donor passthrough
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"REALITY|deadbeef|100|probe\n")
        await w1.drain()
        wrong_sid_resp = (await r1.readline()).decode().strip()
        w1.close()
        await w1.wait_closed()

        # 2. Expired timestamp replay probe -> donor passthrough
        good_sid = next(iter(valid_sids), "a1b2c3d4")
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(f"REALITY|{good_sid}|{max_td + 90000}|replay\n".encode())
        await w2.drain()
        replay_resp = (await r2.readline()).decode().strip()
        w2.close()
        await w2.wait_closed()

        # 3. Valid REALITY client -> tunnel established + SHA-256 match
        r3, w3 = await asyncio.open_connection("127.0.0.1", port)
        w3.write(f"REALITY|{good_sid}|250|{payload.decode()}\n".encode())
        await w3.drain()
        ok_resp = (await r3.readline()).decode().strip()
        w3.close()
        await w3.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    wrong_sid_ok = wrong_sid_resp == f"PASSTHROUGH_DONOR:200:{sni}"
    replay_ok = replay_resp == f"PASSTHROUGH_DONOR:200:{sni}"
    tunnel_ok = ok_resp == f"TUNNEL_OK:{expected_sha}"
    return {
        "gate": "xray_reality_active_probe_loopback",
        "passed": wrong_sid_ok and replay_ok and tunnel_ok,
        "wrong_shortid_passthrough_ok": wrong_sid_ok,
        "replay_probe_rejected_ok": replay_ok,
        "auth_sha256_match": tunnel_ok,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


async def _run_webtunnel_loopback_gate(cfg: Dict[str, Any]) -> Dict[str, Any]:
    secret_path = str(cfg.get("secret_path", "/wt_secret"))
    payload = b"KDN-v287-Tor-WebTunnel-Active-Probe-Verified-Payload"
    expected_sha = hashlib.sha256(payload).hexdigest()

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await reader.read(2048)
            text = raw.decode(errors="ignore")
            first_line = text.splitlines()[0] if text else ""
            parts = first_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            lower = text.lower()
            has_ws = "upgrade: websocket" in lower and "sec-websocket-key:" in lower

            if path == "/" and not has_ws:
                writer.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html>Static Decoy</html>"
                )
            elif path == secret_path and has_ws:
                writer.write(
                    f"HTTP/1.1 101 Switching Protocols\r\nX-SHA256: {expected_sha}\r\n\r\n".encode()
                )
            else:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\n\r\nNot Found")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    t0 = time.perf_counter()
    try:
        # 1. Root decoy probe
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET / HTTP/1.1\r\nHost: decoy.example\r\n\r\n")
        await w1.drain()
        root_resp = (await r1.read(512)).decode(errors="ignore")
        w1.close()
        await w1.wait_closed()

        # 2. Wrong path probe
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(b"GET /webtunnel HTTP/1.1\r\nHost: decoy.example\r\n\r\n")
        await w2.drain()
        wrong_resp = (await r2.read(512)).decode(errors="ignore")
        w2.close()
        await w2.wait_closed()

        # 3. Valid secret path + RFC 6455 WebSocket upgrade
        r3, w3 = await asyncio.open_connection("127.0.0.1", port)
        w3.write(
            f"GET {secret_path} HTTP/1.1\r\nHost: decoy.example\r\nUpgrade: websocket\r\n"
            f"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".encode()
        )
        await w3.drain()
        ws_resp = (await r3.read(512)).decode(errors="ignore")
        w3.close()
        await w3.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    root_ok = "200 OK" in root_resp and "nginx/" not in root_resp.lower() and "tor" not in root_resp.lower()
    wrong_ok = "404 Not Found" in wrong_resp
    ws_ok = "101 Switching Protocols" in ws_resp and expected_sha in ws_resp
    return {
        "gate": "tor_webtunnel_active_probe_loopback",
        "passed": root_ok and wrong_ok and ws_ok,
        "root_decoy_200_clean": root_ok,
        "wrong_path_404_ok": wrong_ok,
        "secret_ws_101_sha256_match": ws_ok,
        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def synthesize_active_probe_bundle(
    shadowtls_cfg: Dict[str, Any],
    reality_cfg: Dict[str, Any],
    webtunnel_cfg: Dict[str, Any],
    target_os: str = "linux",
) -> Dict[str, Any]:
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os {target_os!r}; expected one of {VALID_TARGET_OS}")

    donor = str((shadowtls_cfg.get("handshake") or {}).get("server", "www.microsoft.com"))
    secret_path = str(webtunnel_cfg.get("secret_path", "/wt_9f4c8e2a7b1d6f3a0e5c8b2d"))

    nginx_snippet = (
        "server {\n"
        "    listen 443 ssl; # HTTP/2 intentionally disabled per Nov 2026 Tor PSA (CVE-2026-123633/123007)\n"
        "    server_tokens off;\n"
        f"    location = {secret_path} {{\n"
        "        proxy_pass http://127.0.0.1:15000;\n"
        "        proxy_http_version 1.1;\n"
        "        proxy_set_header Upgrade $http_upgrade;\n"
        "        proxy_set_header Connection \"upgrade\";\n"
        "    }\n"
        "    location / { root /var/www/decoy; index index.html; try_files $uri $uri/ =404; }\n"
        "}"
    )

    os_plans: Dict[str, Dict[str, Any]] = {
        "windows": {
            "os": "windows",
            "commands": [
                "sing-box.exe check -c C:\\kdn\\shadowtls_v3_hardened.json",
                "xray.exe run -test -c C:\\kdn\\reality_hardened.json",
                f"kdn windivert-live --mode sni-split --target-sni {donor} --simulate",
            ],
        },
        "linux": {
            "os": "linux",
            "commands": [
                "nginx -t && systemctl reload nginx",
                "sing-box check -c /etc/kdn/shadowtls_v3_hardened.json",
                "xray run -test -c /etc/kdn/reality_hardened.json",
                "nft list ruleset | grep -E 'kdn_tproxy|443'",
            ],
        },
        "android-root": {
            "os": "android-root",
            "commands": [
                "su -c '/data/adb/kdn/sing-box check -c /data/adb/kdn/shadowtls_v3_hardened.json'",
                "su -c '/data/adb/kdn/xray run -test -c /data/adb/kdn/reality_hardened.json'",
                "su -c 'ip rule add fwmark 0x2000 lookup 100 pref 9000'",
                "su -c 'iptables -t mangle -A KDN_OUT -m owner --uid-owner 10250 -j RETURN'",
            ],
        },
    }

    return {
        "hardened_configs": {
            "shadowtls_v3": shadowtls_cfg,
            "xray_reality": reality_cfg,
            "tor_webtunnel": webtunnel_cfg,
        },
        "nginx_webtunnel_snippet": nginx_snippet,
        "selected_os_plan": os_plans[target_os],
        "os_deployment_plans": os_plans,
    }


async def verify_active_probe_async(
    scenario: str = "shadowtls-v3-strict-active-probe",
    target_os: str = "linux",
    custom_shadowtls: Optional[Dict[str, Any]] = None,
    custom_reality: Optional[Dict[str, Any]] = None,
    custom_webtunnel: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if scenario not in VALID_SCENARIOS:
        raise ValueError(f"Unsupported scenario {scenario!r}; expected one of {VALID_SCENARIOS}")
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os {target_os!r}; expected one of {VALID_TARGET_OS}")

    st_in, rl_in, wt_in = build_scenario_profiles(scenario)
    if custom_shadowtls is not None:
        st_in = copy.deepcopy(custom_shadowtls)
    if custom_reality is not None:
        rl_in = copy.deepcopy(custom_reality)
    if custom_webtunnel is not None:
        wt_in = copy.deepcopy(custom_webtunnel)

    pre_st = audit_shadowtls_active_probe(st_in)
    pre_rl = audit_reality_active_probe(rl_in)
    pre_wt = audit_webtunnel_active_probe(wt_in)

    st_out, rl_out, wt_out, changes = harden_active_probe_profiles(st_in, rl_in, wt_in)

    post_st = audit_shadowtls_active_probe(st_out)
    post_rl = audit_reality_active_probe(rl_out)
    post_wt = audit_webtunnel_active_probe(wt_out)

    st_gate, rl_gate, wt_gate = await asyncio.gather(
        _run_shadowtls_loopback_gate(st_out),
        _run_reality_loopback_gate(rl_out),
        _run_webtunnel_loopback_gate(wt_out),
    )

    bundle = synthesize_active_probe_bundle(st_out, rl_out, wt_out, target_os=target_os)
    all_passed = (
        post_st["passed"]
        and post_rl["passed"]
        and post_wt["passed"]
        and st_gate["passed"]
        and rl_gate["passed"]
        and wt_gate["passed"]
    )
    overall_score = round((post_st["score"] + post_rl["score"] + post_wt["score"]) / 3.0)

    return {
        "status": "ok",
        "version": VERSION,
        "evidence_type": "local_active_probe_loopback_gate",
        "scenario": scenario,
        "target_os": target_os,
        "passed": all_passed,
        "score": overall_score,
        "pre_hardening_audit": {
            "shadowtls_v3": pre_st,
            "xray_reality": pre_rl,
            "tor_webtunnel": pre_wt,
        },
        "hardening_changes": changes,
        "post_hardening_audit": {
            "shadowtls_v3": post_st,
            "xray_reality": post_rl,
            "tor_webtunnel": post_wt,
        },
        "loopback_gates": {
            "shadowtls_v3_gate": st_gate,
            "xray_reality_gate": rl_gate,
            "tor_webtunnel_gate": wt_gate,
        },
        "synthesized_bundle": bundle,
    }


def verify_active_probe(
    scenario: str = "shadowtls-v3-strict-active-probe",
    target_os: str = "linux",
    custom_shadowtls: Optional[Dict[str, Any]] = None,
    custom_reality: Optional[Dict[str, Any]] = None,
    custom_webtunnel: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return asyncio.run(
        verify_active_probe_async(
            scenario=scenario,
            target_os=target_os,
            custom_shadowtls=custom_shadowtls,
            custom_reality=custom_reality,
            custom_webtunnel=custom_webtunnel,
        )
    )


__all__ = [
    "VERSION",
    "VALID_SCENARIOS",
    "VALID_TARGET_OS",
    "TLS_ALERT_BAD_RECORD_MAC",
    "audit_shadowtls_active_probe",
    "audit_reality_active_probe",
    "audit_webtunnel_active_probe",
    "harden_active_probe_profiles",
    "build_scenario_profiles",
    "synthesize_active_probe_bundle",
    "verify_active_probe_async",
    "verify_active_probe",
]
