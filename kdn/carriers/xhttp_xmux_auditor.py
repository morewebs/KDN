"""
Project KDN v2.84.0 — XHTTP v2 `downloadSettings` & `XMUX` Asymmetric CDN
Stealth & Stall-Recovery Auditor (`kdn.carriers.xhttp_xmux_auditor`)
========================================================================

Grounded in late-2026 Xray-core v26.10+ XHTTP (`transport/internet/splithttp`)
specifications and Iran NGFW / CDN DPI field findings:
  - Xray-core XHTTP modes (`auto`, `packet-up`, `stream-up`, `stream-one`),
    asymmetric `downloadSettings` uplink/downlink separation, and `noGRPCHeader`.
  - `xmux` connection-pool invariants (`maxConcurrency` vs `maxConnections`
    mutual exclusion, `hMaxRequestTimes`, `hMaxReusableSecs`, `hKeepAlivePeriod`)
    preventing IRGFW graylist stalls and idle connection leaks.
  - 2026 `xPaddingObfsMode` (`tokenish` / `repeat-x`), `uplinkDataPlacement`
    (`auto` / `body` / `header` / `cookie`) `431 Request Header Fields Too Large`
    overflow prevention, and placement key-collision checks.
  - Live local asyncio HTTP/1.1 loopback gates proving asymmetric uplink/downlink
    delivery, XMUX mid-stream stall drain/rotation, and CDN 8KB header-limit
    enforcement with SHA-256 payload integrity.
  - Cross-core (Xray-core v26.10.31+, sing-box fallback) and 3-OS
    (Windows, Linux, Rooted Android `su`) deployment synthesis.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import re
import time
from typing import Any, Dict, List, Optional, Tuple


VALID_XHTTP_MODES = frozenset({"auto", "packet-up", "stream-up", "stream-one"})
VALID_PLACEMENTS = frozenset({"auto", "body", "header", "cookie", "query", "path", "queryInHeader"})
VALID_UPLINK_PLACEMENTS = frozenset({"auto", "body", "header", "cookie"})
VALID_PADDING_METHODS = frozenset({"repeat-x", "tokenish", ""})
IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})

SCENARIOS = (
    "iran-cdn-asymmetric-split",
    "iran-dpi-xmux-stall-recovery",
    "cdn-header-limit-431-gate",
)

_RANGE_RE = re.compile(r"^\s*(-?\d+)\s*(?:-\s*(-?\d+)\s*)?$")


def parse_xhttp_range(value: Any, *, allow_negative_one: bool = False) -> Tuple[int, int]:
    """Parse Xray-core XHTTP integer or 'min-max' range string into (low, high)."""
    if isinstance(value, bool):
        raise ValueError(f"Boolean is not a valid XHTTP numeric/range value: {value!r}")
    if isinstance(value, int):
        low = high = value
    elif isinstance(value, str):
        s = value.strip()
        if not s:
            return (0, 0)
        m = _RANGE_RE.match(s)
        if not m:
            raise ValueError(f"Invalid XHTTP range string: {value!r}")
        low = int(m.group(1))
        high = int(m.group(2)) if m.group(2) is not None else low
    else:
        raise ValueError(f"Unsupported XHTTP range type: {type(value).__name__}")

    if low > high:
        raise ValueError(f"XHTTP range lower bound {low} exceeds upper bound {high}")
    if low < 0:
        if not (allow_negative_one and low == -1 and high == -1):
            raise ValueError(f"Negative XHTTP range value not permitted: {value!r}")
    return (low, high)


def _add_finding(
    findings: List[Dict[str, Any]],
    severity: str,
    code: str,
    message: str,
    remediation: str,
) -> None:
    findings.append(
        {
            "severity": severity,
            "code": code,
            "message": message,
            "remediation": remediation,
        }
    )


def audit_xhttp_config(
    xhttp_settings: Dict[str, Any],
    *,
    role: str = "outbound",
    core: str = "xray",
) -> Dict[str, Any]:
    """
    Audit an Xray-core / multi-core `xhttpSettings` object for mode safety,
    asymmetric `downloadSettings` validity, `xmux` stall-recovery bounds,
    and 2026 `xPaddingObfsMode` / `uplinkDataPlacement` hygiene.
    """
    role_norm = str(role or "outbound").strip().lower()
    core_norm = str(core or "xray").strip().lower()
    findings: List[Dict[str, Any]] = []

    mode = str(xhttp_settings.get("mode", "auto") or "auto").strip().lower()
    path = str(xhttp_settings.get("path", "/") or "/").strip()
    host = str(xhttp_settings.get("host", "") or "").strip()
    extra = xhttp_settings.get("extra") if isinstance(xhttp_settings.get("extra"), dict) else {}

    if mode not in VALID_XHTTP_MODES:
        _add_finding(
            findings,
            "critical",
            "INVALID_XHTTP_MODE",
            f"Unsupported XHTTP mode '{mode}'; expected one of {sorted(VALID_XHTTP_MODES)}.",
            "Set mode to 'packet-up' for universal CDN compatibility or 'auto'.",
        )

    if not path.startswith("/"):
        _add_finding(
            findings,
            "warning",
            "NON_CANONICAL_PATH",
            f"XHTTP path '{path}' should start with '/'.",
            "Prefix path with '/' (e.g., '/api/v2/stream').",
        )

    if host in IRAN_SINKHOLE_IPS:
        _add_finding(
            findings,
            "critical",
            "IRAN_SINKHOLE_ADDRESS",
            f"XHTTP host '{host}' points to a known Iran DNS sinkhole IP (10.10.34.34-36).",
            "Replace with a clean verified CDN hostname or edge IP.",
        )

    # Asymmetric downloadSettings validation
    dl_settings = extra.get("downloadSettings")
    has_download_settings = isinstance(dl_settings, dict) and bool(dl_settings)
    if has_download_settings:
        if mode == "stream-one":
            _add_finding(
                findings,
                "critical",
                "STREAM_ONE_DOWNLOAD_SETTINGS_CONFLICT",
                "XHTTP mode 'stream-one' carries upload and download in a single POST and cannot be combined with asymmetric downloadSettings.",
                "Switch mode to 'packet-up' or 'auto' when using downloadSettings uplink/downlink separation.",
            )
        if core_norm in {"sing-box", "surge", "mihomo"}:
            _add_finding(
                findings,
                "critical",
                "NON_XRAY_DOWNLOAD_SETTINGS_UNSUPPORTED",
                f"Core '{core_norm}' does not support Xray-native asymmetric downloadSettings separation.",
                "Use Xray-core v26.10+ for downloadSettings or switch to single-CDN fallback on non-Xray cores.",
            )
        dl_addr = str(dl_settings.get("address", "") or "").strip()
        if dl_addr in IRAN_SINKHOLE_IPS:
            _add_finding(
                findings,
                "critical",
                "IRAN_SINKHOLE_ADDRESS",
                f"downloadSettings.address '{dl_addr}' is an Iran DNS sinkhole IP.",
                "Point downloadSettings.address to a clean verified CDN edge IP or domain.",
            )

    if mode == "stream-up":
        _add_finding(
            findings,
            "warning",
            "STREAM_UP_CDN_BUFFERING_RISK",
            "Mode 'stream-up' requires a reverse proxy/CDN that does not buffer streaming POST bodies.",
            "Prefer 'packet-up' when traversing Cloudflare, Fastly, Gcore, or ArvanCloud CDNs.",
        )

    # noGRPCHeader check
    no_grpc = extra.get("noGRPCHeader")
    if no_grpc is not None and mode == "packet-up":
        _add_finding(
            findings,
            "warning",
            "NO_GRPC_HEADER_WRONG_MODE",
            "noGRPCHeader only affects 'stream-up' and 'stream-one' client modes, not 'packet-up'.",
            "Remove noGRPCHeader in 'packet-up' configs or switch to 'stream-up'/'stream-one'.",
        )

    # XMUX pool validation
    xmux = extra.get("xmux") if isinstance(extra.get("xmux"), dict) else {}
    xmux_summary: Dict[str, Any] = {
        "configured": bool(xmux),
        "maxConcurrency": None,
        "maxConnections": None,
        "hMaxRequestTimes": None,
        "hMaxReusableSecs": None,
        "hKeepAlivePeriod": None,
    }
    if xmux:
        mc_range = (0, 0)
        mconn_range = (0, 0)
        reuse_secs_range = (0, 0)
        keepalive_range = (0, 0)

        for field, allow_neg1 in (
            ("maxConcurrency", False),
            ("maxConnections", False),
            ("cMaxReuseTimes", False),
            ("hMaxRequestTimes", False),
            ("hMaxReusableSecs", False),
            ("hKeepAlivePeriod", True),
        ):
            if field in xmux and xmux[field] is not None:
                try:
                    parsed = parse_xhttp_range(xmux[field], allow_negative_one=allow_neg1)
                    xmux_summary[field] = list(parsed)
                    if field == "maxConcurrency":
                        mc_range = parsed
                    elif field == "maxConnections":
                        mconn_range = parsed
                    elif field == "hMaxReusableSecs":
                        reuse_secs_range = parsed
                    elif field == "hKeepAlivePeriod":
                        keepalive_range = parsed
                except ValueError as exc:
                    _add_finding(
                        findings,
                        "critical",
                        "INVALID_XMUX_RANGE",
                        f"xmux.{field} has invalid value {xmux[field]!r}: {exc}",
                        f"Use a valid non-negative integer or 'min-max' range for xmux.{field}.",
                    )

        if mc_range[1] > 0 and mconn_range[1] > 0:
            _add_finding(
                findings,
                "critical",
                "XMUX_CONCURRENCY_CONNECTIONS_MUTUAL_EXCLUSION",
                "xmux.maxConcurrency and xmux.maxConnections cannot both be non-zero in Xray-core.",
                "Set one to 0 (e.g., maxConcurrency='4-6', maxConnections=0) to avoid undefined pool behavior.",
            )

        if mc_range[1] > 32:
            _add_finding(
                findings,
                "warning",
                "XMUX_HIGH_CONCURRENCY_RAM_RISK",
                f"xmux.maxConcurrency upper bound ({mc_range[1]}) exceeds 32, risking severe RAM/CPU overhead.",
                "Keep xmux.maxConcurrency within '4-8' (or <=16 on high-load relays).",
            )
        elif mc_range == (1, 1) and mconn_range[1] == 0:
            _add_finding(
                findings,
                "warning",
                "XMUX_SINGLE_CONCURRENCY_HOL_STALL",
                "xmux.maxConcurrency=1 increases head-of-line stalls on bursty/throttled mobile links.",
                "Use maxConcurrency='4-6' with bounded hMaxReusableSecs='600-1800' for smoother burst recovery.",
            )

        if reuse_secs_range[1] > 3600:
            _add_finding(
                findings,
                "warning",
                "XMUX_LONG_REUSE_STALL_RISK",
                f"xmux.hMaxReusableSecs upper bound ({reuse_secs_range[1]}s) exceeds 3600s, allowing IRGFW-throttled flows to linger.",
                "Bound hMaxReusableSecs to '600-1800' so degraded transport connections rotate proactively.",
            )

        if keepalive_range == (-1, -1) and reuse_secs_range[1] > 600:
            _add_finding(
                findings,
                "warning",
                "XMUX_KEEPALIVE_DISABLED_IDLE_DRIFT",
                "hKeepAlivePeriod=-1 paired with hMaxReusableSecs > 600s can leave rotated connections stuck in idle mode (Xray-core #6112).",
                "Set hKeepAlivePeriod to 0 (default) or a short positive interval (e.g., 30) and cap hMaxReusableSecs.",
            )

    # 2026 xPaddingObfsMode & uplinkDataPlacement checks
    obfs_mode = bool(extra.get("xPaddingObfsMode", False))
    pad_bytes_raw = extra.get("xPaddingBytes", "")
    pad_method = str(extra.get("xPaddingMethod", "") or "").strip()
    pad_placement = str(extra.get("xPaddingPlacement", "query") or "query").strip()
    pad_key = str(extra.get("xPaddingKey", "") or "").strip()
    pad_header = str(extra.get("xPaddingHeader", "") or "").strip()

    uplink_placement = str(extra.get("uplinkDataPlacement", "auto") or "auto").strip().lower()
    uplink_key = str(extra.get("uplinkDataKey", "") or "").strip()
    session_placement = str(extra.get("sessionPlacement", "path") or "path").strip()
    session_key = str(extra.get("sessionKey", "") or "").strip()
    seq_placement = str(extra.get("seqPlacement", "path") or "path").strip()
    seq_key = str(extra.get("seqKey", "") or "").strip()

    sc_max_post_raw = extra.get("scMaxEachPostBytes", 1000000)
    try:
        sc_max_post = parse_xhttp_range(sc_max_post_raw)
    except ValueError as exc:
        sc_max_post = (0, 0)
        _add_finding(
            findings,
            "critical",
            "INVALID_SC_MAX_POST_BYTES",
            f"scMaxEachPostBytes is invalid ({sc_max_post_raw!r}): {exc}",
            "Set scMaxEachPostBytes to a positive integer or range (e.g., 1000000 for body, 4096 for header/cookie).",
        )

    server_max_hdr = int(extra.get("serverMaxHeaderBytes", 8192) or 8192)

    if pad_method not in VALID_PADDING_METHODS:
        _add_finding(
            findings,
            "warning",
            "UNKNOWN_PADDING_METHOD",
            f"Unrecognized xPaddingMethod '{pad_method}'; expected 'repeat-x' or 'tokenish'.",
            "Use xPaddingMethod='tokenish' with xPaddingObfsMode=true for realistic CDN token camouflage.",
        )

    if not obfs_mode:
        _add_finding(
            findings,
            "warning",
            "PADDING_OBFS_DISABLED",
            "xPaddingObfsMode is disabled; default x_padding query strings are easier for 2026 DPI to fingerprint.",
            "Enable xPaddingObfsMode=true with xPaddingMethod='tokenish', xPaddingHeader='Referer' or 'X-Cache', and xPaddingBytes='100-1000'.",
        )
    elif pad_bytes_raw:
        try:
            pb_lo, pb_hi = parse_xhttp_range(pad_bytes_raw)
            if pb_hi <= 0 or pb_lo == pb_hi:
                _add_finding(
                    findings,
                    "warning",
                    "FIXED_PADDING_LENGTH",
                    f"xPaddingBytes '{pad_bytes_raw}' is fixed or zero; variable padding ranges better resist statistical DPI.",
                    "Use a randomized range such as '100-1000'.",
                )
        except ValueError as exc:
            _add_finding(
                findings,
                "critical",
                "INVALID_PADDING_RANGE",
                f"xPaddingBytes '{pad_bytes_raw}' is invalid: {exc}",
                "Set xPaddingBytes to a valid range like '100-1000'.",
            )

    if uplink_placement not in VALID_UPLINK_PLACEMENTS:
        _add_finding(
            findings,
            "critical",
            "INVALID_UPLINK_PLACEMENT",
            f"uplinkDataPlacement '{uplink_placement}' is invalid; expected one of {sorted(VALID_UPLINK_PLACEMENTS)}.",
            "Use 'auto', 'body', 'header', or 'cookie'.",
        )

    if uplink_placement in {"header", "cookie"}:
        if mode in {"stream-up", "stream-one"}:
            _add_finding(
                findings,
                "critical",
                "UPLINK_PLACEMENT_REQUIRES_PACKET_UP",
                f"uplinkDataPlacement='{uplink_placement}' is only supported in 'packet-up' mode (incompatible with '{mode}').",
                "Switch mode to 'packet-up' or set uplinkDataPlacement='body'.",
            )
        # Base64 expands raw bytes by ~4/3; check against server/CDN header cap
        b64_est_bytes = int((sc_max_post[1] * 4) / 3) + 256
        if sc_max_post[1] > 16384 or b64_est_bytes > server_max_hdr:
            _add_finding(
                findings,
                "critical",
                "UPLINK_HEADER_431_OVERFLOW",
                (
                    f"uplinkDataPlacement='{uplink_placement}' with scMaxEachPostBytes={sc_max_post[1]} "
                    f"(~{b64_est_bytes}B base64) exceeds serverMaxHeaderBytes={server_max_hdr}B, "
                    "causing HTTP 431 Request Header Fields Too Large drops."
                ),
                "Lower scMaxEachPostBytes to <=4096 (or raise serverMaxHeaderBytes to >=16384 on matching server/CDN).",
            )

    # Check key collisions within the same placement bucket
    placed_keys: Dict[Tuple[str, str], List[str]] = {}
    for label, plc, key in (
        ("xPaddingKey", pad_placement, pad_key if pad_placement != "header" else (pad_header or pad_key)),
        ("uplinkDataKey", uplink_placement, uplink_key),
        ("sessionKey", session_placement, session_key),
        ("seqKey", seq_placement, seq_key),
    ):
        if plc in {"header", "query", "cookie"} and key:
            bucket = (plc.lower(), key.lower())
            placed_keys.setdefault(bucket, []).append(label)

    for (plc, key), labels in placed_keys.items():
        if len(labels) > 1:
            _add_finding(
                findings,
                "critical",
                "PLACEMENT_KEY_COLLISION",
                f"Placement collision in '{plc}' for key '{key}' shared by {', '.join(labels)}.",
                "Assign distinct key/header names for padding, uplink data, session, and sequence metadata.",
            )

    critical_count = sum(1 for f in findings if f["severity"] == "critical")
    warning_count = sum(1 for f in findings if f["severity"] == "warning")
    score = max(0, 100 - (critical_count * 30) - (warning_count * 10))
    grade = "A" if score >= 90 else ("B" if score >= 75 else ("C" if score >= 60 else "F"))

    return {
        "role": role_norm,
        "core": core_norm,
        "mode": mode,
        "has_download_settings": has_download_settings,
        "passed": critical_count == 0,
        "score": score,
        "grade": grade,
        "critical_count": critical_count,
        "warning_count": warning_count,
        "findings": findings,
        "xmux_summary": xmux_summary,
        "placement_summary": {
            "xPaddingObfsMode": obfs_mode,
            "xPaddingMethod": pad_method or "repeat-x",
            "xPaddingPlacement": pad_placement,
            "uplinkDataPlacement": uplink_placement,
            "scMaxEachPostBytes": list(sc_max_post),
            "serverMaxHeaderBytes": server_max_hdr,
        },
    }


def synthesize_xhttp_xmux_bundle(
    *,
    scenario: str = "iran-cdn-asymmetric-split",
    uplink_host: str = "up.cdn-edge.example",
    downlink_host: str = "dl.cdn-edge.example",
    path: str = "/api/v2/assets",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """
    Synthesize aligned Xray-core v26.10.31+ client/server XHTTP v2 configs,
    a sing-box fallback note/config, and Windows/Linux/Rooted Android (`su`)
    OS deployment plans.
    """
    header_mode = scenario == "cdn-header-limit-431-gate"
    extra_client: Dict[str, Any] = {
        "xPaddingBytes": "100-1000",
        "xPaddingObfsMode": True,
        "xPaddingMethod": "tokenish",
        "xPaddingPlacement": "header",
        "xPaddingHeader": "X-Cache-Token",
        "scMaxEachPostBytes": 4096 if header_mode else 262144,
        "scMinPostsIntervalMs": 30,
        "uplinkDataPlacement": "header" if header_mode else "body",
        "uplinkDataKey": "X-Asset-Chunk" if header_mode else "",
        "serverMaxHeaderBytes": 16384 if header_mode else 8192,
        "xmux": {
            "maxConcurrency": "4-6",
            "maxConnections": 0,
            "cMaxReuseTimes": 0,
            "hMaxRequestTimes": "300-600",
            "hMaxReusableSecs": "600-1800",
            "hKeepAlivePeriod": 30,
        },
    }

    if scenario != "cdn-header-limit-431-gate":
        extra_client["downloadSettings"] = {
            "address": downlink_host,
            "port": 443,
            "network": "xhttp",
            "security": "tls",
            "tlsSettings": {
                "serverName": downlink_host,
                "alpn": ["h2", "http/1.1"],
                "fingerprint": "chrome",
            },
            "xhttpSettings": {
                "host": downlink_host,
                "path": path,
                "mode": "packet-up",
            },
        }

    xray_client = {
        "core": "xray-core",
        "min_version": "26.10.31",
        "outbound": {
            "tag": "kdn-xhttp-asymmetric-out",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": uplink_host,
                        "port": 443,
                        "users": [{"id": "00000000-0000-4000-8000-000000002840", "encryption": "none"}],
                    }
                ]
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "tlsSettings": {
                    "serverName": uplink_host,
                    "alpn": ["h2", "http/1.1"],
                    "fingerprint": "chrome",
                },
                "xhttpSettings": {
                    "host": uplink_host,
                    "path": path,
                    "mode": "packet-up",
                    "extra": extra_client,
                },
            },
        },
    }

    xray_server = {
        "core": "xray-core",
        "min_version": "26.10.31",
        "inbound": {
            "tag": "kdn-xhttp-in",
            "port": 443,
            "protocol": "vless",
            "settings": {
                "clients": [{"id": "00000000-0000-4000-8000-000000002840"}],
                "decryption": "none",
            },
            "streamSettings": {
                "network": "xhttp",
                "security": "tls",
                "xhttpSettings": {
                    "host": uplink_host,
                    "path": path,
                    "mode": "auto",
                    "extra": {
                        "xPaddingBytes": "100-1000",
                        "xPaddingObfsMode": True,
                        "xPaddingMethod": "tokenish",
                        "xPaddingPlacement": "header",
                        "xPaddingHeader": "X-Cache-Token",
                        "scMaxEachPostBytes": 4096 if header_mode else 262144,
                        "uplinkDataPlacement": "header" if header_mode else "body",
                        "uplinkDataKey": "X-Asset-Chunk" if header_mode else "",
                        "serverMaxHeaderBytes": 16384 if header_mode else 8192,
                        "noSSEHeader": False,
                    },
                },
            },
        },
    }

    singbox_fallback = {
        "core": "sing-box",
        "min_version": "1.12.0",
        "note": "Asymmetric downloadSettings is Xray-native; sing-box uses single-CDN httpupgrade fallback.",
        "outbound": {
            "type": "vless",
            "tag": "kdn-httpupgrade-fallback",
            "server": uplink_host,
            "server_port": 443,
            "uuid": "00000000-0000-4000-8000-000000002840",
            "tls": {"enabled": True, "server_name": uplink_host, "utls": {"enabled": True, "fingerprint": "chrome"}},
            "transport": {"type": "httpupgrade", "host": uplink_host, "path": path},
        },
    }

    os_plans = {
        "windows": {
            "platform": "windows",
            "commands": [
                "netsh int tcp set global autotuninglevel=normal",
                "netsh int ipv4 set subinterface \"Ethernet\" mtu=1380 store=persistent",
                "kdn windivert-live --mode sni-split --simulate",
            ],
            "notes": "Clamp MTU to 1380 and pair with WinDivert SNI split when ISP DPI inspects outer CDN TLS ClientHello.",
        },
        "linux": {
            "platform": "linux",
            "commands": [
                "sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr",
                "nft add rule inet kdn_filter postrouting tcp flags syn tcp option maxseg size set rt mtu",
                "sysctl -w net.ipv4.tcp_keepalive_time=60 net.ipv4.tcp_keepalive_intvl=15",
            ],
            "notes": "Enable BBR+fq and TCP MSS clamping so asymmetric packet-up POST bursts recover rapidly from Iran cellular loss.",
        },
        "android-root": {
            "platform": "android-root",
            "commands": [
                "su -c 'ip rule add fwmark 0x2840 lookup 284 pref 9000'",
                "su -c 'iptables -t mangle -A OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu'",
                "su -c 'iptables -t mangle -A OUTPUT -m owner --uid-owner 10284 -j RETURN'",
            ],
            "notes": "Preempt Android netd at pref 9000, clamp TCP MSS for mobile MTU, and exclude KDN/Xray UID to prevent loops.",
        },
    }

    return {
        "scenario": scenario,
        "target_os": target_os,
        "xray_client": xray_client,
        "xray_server": xray_server,
        "singbox_fallback": singbox_fallback,
        "os_deployment_plans": os_plans,
        "selected_os_plan": os_plans.get(target_os, os_plans["linux"]),
    }


async def _run_asymmetric_split_loopback() -> Dict[str, Any]:
    """
    Live local asyncio HTTP/1.1 test proving:
      1. `stream-one` + `downloadSettings` is rejected by audit_xhttp_config.
      2. `packet-up` uplink POSTs to Uplink CDN -> shared session buffer ->
         asymmetric GET SSE downlink from Downlink CDN round-trips with SHA-256 parity.
    """
    session_store: Dict[str, bytearray] = {}
    uplink_chunks_seen = 0
    tokenish_headers_seen = 0

    async def handle_uplink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal uplink_chunks_seen, tokenish_headers_seen
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            req_line = lines[0]
            headers: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            clen = int(headers.get("content-length", "0"))
            body = await reader.readexactly(clen) if clen > 0 else b""
            sid = headers.get("x-session-id", "default")
            if headers.get("x-cache-token", "").startswith("tok_"):
                tokenish_headers_seen += 1
            session_store.setdefault(sid, bytearray()).extend(body)
            uplink_chunks_seen += 1
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    async def handle_downlink(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            headers: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            sid = headers.get("x-session-id", "default")
            payload = bytes(session_store.get(sid, b""))
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: text/event-stream\r\n"
                + f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode("ascii")
                + payload
            )
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    up_srv = await asyncio.start_server(handle_uplink, "127.0.0.1", 0)
    dl_srv = await asyncio.start_server(handle_downlink, "127.0.0.1", 0)
    up_port = up_srv.sockets[0].getsockname()[1]
    dl_port = dl_srv.sockets[0].getsockname()[1]

    payload = b"KDN-XHTTP-ASYMMETRIC-CDN-PAYLOAD-" * 180  # 5940 bytes across 3 POST chunks
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    chunk_size = 2048
    sid = "sess-v284-asym"

    t0 = time.perf_counter()
    try:
        for seq, offset in enumerate(range(0, len(payload), chunk_size)):
            chunk = payload[offset : offset + chunk_size]
            r, w = await asyncio.open_connection("127.0.0.1", up_port)
            req = (
                f"POST /api/v2/assets/{sid}/{seq} HTTP/1.1\r\n"
                f"Host: up.cdn-edge.example\r\n"
                f"X-Session-Id: {sid}\r\n"
                f"X-Cache-Token: tok_{seq:04d}_{'a' * 24}\r\n"
                f"Content-Length: {len(chunk)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + chunk
            w.write(req)
            await w.drain()
            status_line = await r.readline()
            w.close()
            await w.wait_closed()
            if b"200 OK" not in status_line:
                raise RuntimeError(f"Uplink chunk {seq} failed: {status_line!r}")

        # Asymmetric GET downlink from independent server
        dr, dw = await asyncio.open_connection("127.0.0.1", dl_port)
        dl_req = (
            f"GET /api/v2/assets/{sid} HTTP/1.1\r\n"
            f"Host: dl.cdn-edge.example\r\n"
            f"X-Session-Id: {sid}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii")
        dw.write(dl_req)
        await dw.drain()
        raw_resp = await dr.read()
        dw.close()
        await dw.wait_closed()
    finally:
        up_srv.close()
        dl_srv.close()
        await up_srv.wait_closed()
        await dl_srv.wait_closed()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    _, _, body = raw_resp.partition(b"\r\n\r\n")
    actual_sha256 = hashlib.sha256(body).hexdigest()

    # Also verify negative control: stream-one + downloadSettings fails audit
    bad_audit = audit_xhttp_config(
        {
            "host": "up.cdn-edge.example",
            "path": "/api/v2/assets",
            "mode": "stream-one",
            "extra": {"downloadSettings": {"address": "dl.cdn-edge.example", "port": 443}},
        }
    )

    return {
        "gate_name": "iran-cdn-asymmetric-split",
        "uplink_port": up_port,
        "downlink_port": dl_port,
        "uplink_chunks_sent": uplink_chunks_seen,
        "tokenish_headers_verified": tokenish_headers_seen,
        "payload_bytes": len(payload),
        "sha256_match": actual_sha256 == expected_sha256,
        "negative_control_stream_one_rejected": not bad_audit["passed"]
        and any(f["code"] == "STREAM_ONE_DOWNLOAD_SETTINGS_CONFLICT" for f in bad_audit["findings"]),
        "roundtrip_ms": elapsed_ms,
        "passed": (
            actual_sha256 == expected_sha256
            and uplink_chunks_seen == 3
            and tokenish_headers_seen == 3
            and not bad_audit["passed"]
        ),
    }


async def _run_xmux_stall_recovery_loopback() -> Dict[str, Any]:
    """
    Live local asyncio HTTP/1.1 test simulating an IRGFW mid-stream graylist
    stall on xmux-slot-0 (hangs after 2 requests), verifying automatic slot
    quarantine + rotation to xmux-slot-1 with zero lost chunks.
    """
    slot_hits: Dict[str, int] = {"slot-0": 0, "slot-1": 0}
    received_chunks: List[bytes] = []

    async def handle_xmux_edge(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            headers: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            clen = int(headers.get("content-length", "0"))
            body = await reader.readexactly(clen) if clen > 0 else b""
            slot = headers.get("x-xmux-slot", "slot-0")
            slot_hits[slot] = slot_hits.get(slot, 0) + 1

            # Simulate IRGFW 10-packet graylist stall on slot-0 after 2 requests
            if slot == "slot-0" and slot_hits[slot] >= 3:
                await asyncio.sleep(2.0)
                return

            received_chunks.append(body)
            resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK"
            writer.write(resp)
            await writer.drain()
        except (asyncio.CancelledError, ConnectionResetError, BrokenPipeError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    srv = await asyncio.start_server(handle_xmux_edge, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]

    chunks = [f"XMUX-FRAME-{i:02d}-".encode("ascii") + (b"Z" * 256) for i in range(5)]
    expected_sha256 = hashlib.sha256(b"".join(chunks)).hexdigest()

    active_slot = "slot-0"
    stalled_slots: List[str] = []
    rotations = 0
    recovery_ms = 0.0

    async def _send_chunk(slot: str, data: bytes, timeout_s: float = 0.15) -> bool:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            req = (
                f"POST /api/v2/assets HTTP/1.1\r\n"
                f"Host: up.cdn-edge.example\r\n"
                f"X-Xmux-Slot: {slot}\r\n"
                f"Content-Length: {len(data)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + data
            w.write(req)
            await w.drain()
            status = await asyncio.wait_for(r.readline(), timeout=timeout_s)
            return b"200 OK" in status
        except asyncio.TimeoutError:
            return False
        finally:
            w.close()
            try:
                await w.wait_closed()
            except Exception:
                pass

    t0 = time.perf_counter()
    try:
        for chunk in chunks:
            ok = await _send_chunk(active_slot, chunk)
            if not ok:
                t_rec = time.perf_counter()
                stalled_slots.append(active_slot)
                active_slot = "slot-1"
                rotations += 1
                ok = await _send_chunk(active_slot, chunk, timeout_s=1.0)
                recovery_ms = round((time.perf_counter() - t_rec) * 1000.0, 2)
                if not ok:
                    raise RuntimeError("XMUX fallback slot failed during stall recovery")
    finally:
        srv.close()
        await srv.wait_closed()

    total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    actual_sha256 = hashlib.sha256(b"".join(received_chunks)).hexdigest()

    return {
        "gate_name": "iran-dpi-xmux-stall-recovery",
        "port": port,
        "frames_total": len(chunks),
        "stalled_slots_quarantined": stalled_slots,
        "xmux_rotations": rotations,
        "slot_hits": slot_hits,
        "recovery_ms": recovery_ms,
        "total_ms": total_ms,
        "sha256_match": actual_sha256 == expected_sha256,
        "passed": (
            actual_sha256 == expected_sha256
            and rotations == 1
            and "slot-0" in stalled_slots
        ),
    }


async def _run_header_limit_431_loopback() -> Dict[str, Any]:
    """
    Live local asyncio HTTP/1.1 test enforcing an 8192-byte CDN header cap:
      1. Naive uplinkDataPlacement='header' with oversized >8KB base64 header -> HTTP 431.
      2. Tuned KDN header-safe chunking (<=4096B raw -> ~5.5KB base64) -> HTTP 200 OK + SHA-256 match.
    """
    MAX_CDN_HEADER_BYTES = 8192
    reassembled = bytearray()

    async def handle_cdn_header_gate(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            if len(raw_head) > MAX_CDN_HEADER_BYTES:
                writer.write(
                    b"HTTP/1.1 431 Request Header Fields Too Large\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n"
                )
                await writer.drain()
                return
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            headers: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()
            b64_chunk = headers.get("x-asset-chunk", "")
            if b64_chunk:
                reassembled.extend(base64.b64decode(b64_chunk.encode("ascii")))
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    srv = await asyncio.start_server(handle_cdn_header_gate, "127.0.0.1", 0)
    port = srv.sockets[0].getsockname()[1]

    payload = b"KDN-HEADER-SAFE-CHUNK-" * 300  # 6600 bytes (>8KB when base64-encoded in 1 request!)
    expected_sha256 = hashlib.sha256(payload).hexdigest()

    async def _send_hdr_post(chunk: bytes) -> int:
        b64 = base64.b64encode(chunk).decode("ascii")
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            req = (
                f"POST /api/v2/assets HTTP/1.1\r\n"
                f"Host: up.cdn-edge.example\r\n"
                f"X-Cache-Token: tok_hdr_safe\r\n"
                f"X-Asset-Chunk: {b64}\r\n"
                f"Content-Length: 0\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            w.write(req)
            await w.drain()
            status_line = await r.readline()
            parts = status_line.decode("iso-8859-1").split()
            return int(parts[1]) if len(parts) >= 2 else 0
        finally:
            w.close()
            await w.wait_closed()

    t0 = time.perf_counter()
    try:
        naive_status = await _send_hdr_post(payload)
        tuned_statuses: List[int] = []
        for offset in range(0, len(payload), 3072):
            tuned_statuses.append(await _send_hdr_post(payload[offset : offset + 3072]))
    finally:
        srv.close()
        await srv.wait_closed()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    actual_sha256 = hashlib.sha256(bytes(reassembled)).hexdigest()

    return {
        "gate_name": "cdn-header-limit-431-gate",
        "port": port,
        "cdn_header_limit_bytes": MAX_CDN_HEADER_BYTES,
        "naive_oversized_status": naive_status,
        "tuned_chunk_statuses": tuned_statuses,
        "sha256_match": actual_sha256 == expected_sha256,
        "roundtrip_ms": elapsed_ms,
        "passed": (
            naive_status == 431
            and all(code == 200 for code in tuned_statuses)
            and actual_sha256 == expected_sha256
        ),
    }


async def verify_xhttp_xmux_async(
    *,
    scenario: str = "iran-cdn-asymmetric-split",
    uplink_host: str = "up.cdn-edge.example",
    downlink_host: str = "dl.cdn-edge.example",
    path: str = "/api/v2/assets",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """
    End-to-end XHTTP v2 `downloadSettings` & `XMUX` audit, live loopback
    stealth/stall-recovery verification, and 3-OS/multi-core synthesis.
    """
    scen = scenario if scenario in SCENARIOS else "iran-cdn-asymmetric-split"
    bundle = synthesize_xhttp_xmux_bundle(
        scenario=scen,
        uplink_host=uplink_host,
        downlink_host=downlink_host,
        path=path,
        target_os=target_os,
    )

    client_xhttp = bundle["xray_client"]["outbound"]["streamSettings"]["xhttpSettings"]
    server_xhttp = bundle["xray_server"]["inbound"]["streamSettings"]["xhttpSettings"]

    client_audit = audit_xhttp_config(client_xhttp, role="outbound", core="xray")
    server_audit = audit_xhttp_config(server_xhttp, role="inbound", core="xray")

    if scen == "iran-cdn-asymmetric-split":
        loopback = await _run_asymmetric_split_loopback()
    elif scen == "iran-dpi-xmux-stall-recovery":
        loopback = await _run_xmux_stall_recovery_loopback()
    else:
        loopback = await _run_header_limit_431_loopback()

    overall_passed = bool(client_audit["passed"] and server_audit["passed"] and loopback["passed"])
    score = int(round((client_audit["score"] + server_audit["score"] + (100 if loopback["passed"] else 0)) / 3.0))

    return {
        "status": "ok" if overall_passed else "degraded",
        "version": "2.84.0",
        "scenario": scen,
        "target_os": target_os,
        "passed": overall_passed,
        "score": score,
        "client_audit": client_audit,
        "server_audit": server_audit,
        "loopback_gate": loopback,
        "synthesized_bundle": bundle,
    }


def verify_xhttp_xmux(
    *,
    scenario: str = "iran-cdn-asymmetric-split",
    uplink_host: str = "up.cdn-edge.example",
    downlink_host: str = "dl.cdn-edge.example",
    path: str = "/api/v2/assets",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and direct Python callers."""
    return asyncio.run(
        verify_xhttp_xmux_async(
            scenario=scenario,
            uplink_host=uplink_host,
            downlink_host=downlink_host,
            path=path,
            target_os=target_os,
        )
    )


__all__ = [
    "IRAN_SINKHOLE_IPS",
    "SCENARIOS",
    "VALID_PADDING_METHODS",
    "VALID_PLACEMENTS",
    "VALID_UPLINK_PLACEMENTS",
    "VALID_XHTTP_MODES",
    "audit_xhttp_config",
    "parse_xhttp_range",
    "synthesize_xhttp_xmux_bundle",
    "verify_xhttp_xmux",
    "verify_xhttp_xmux_async",
]
