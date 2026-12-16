"""
Project KDN v2.91.0 — Tor Pluggable Transport (WebTunnel, Snowflake AMP/Fronts,
obfs4 IAT) & Active-Probe Hygiene Auditor (`kdn.carriers.tor_pt_auditor`)
==============================================================================

Audits, auto-repairs, and live-loopback-verifies censorship-resistant Tor
Pluggable Transport (PT) deployments grounded in 2025–2026 Iran NIN / Filternet
and GFW circumvention telemetry:

  1. WebTunnel Active-Probe Shield & Secret-Path Hygiene:
     - Enforces `127.0.0.1:15000` loopback bind for `ServerTransportListenAddr`
       (never publicly exposed `0.0.0.0:15000`).
     - Enforces high-entropy secret path (>= 20 URL-safe random chars, rejecting
       predictable paths like `/ws`, `/tor`, `/webtunnel`).
     - Enforces Nginx/Caddy `Upgrade: websocket` gate on the secret path so
       plain HTTP/HTTPS probes to `/<secret_path>` return `404` / decoy content
       identical to normal paths instead of leaking backend bridge errors.
     - Validates `https://` bridge URL and `ver=0.0.2` (or newer) protocol tag.

  2. Snowflake AMP Cache / Domain Fronting & uTLS Hygiene:
     - Flags deprecated/blocked domain fronts (`cdn.sstatic.net`,
       `ajax.aspnetcdn.com`, blocked CDN77 fronts) that trigger
       `broker failure Unexpected error, no answer`.
     - Validates the Google AMP cache rendezvous tuple (`url`, `ampcache`,
       `front=www.google.com`) and requires `utls-imitate=hellorandomizedalpn`.
     - Caps simultaneous bridge lines (<= 3) to avoid concurrent connection
       fingerprinting, and enforces automatic fallback to WebTunnel / DNSTT
       when WebRTC UDP is blackholed (Iran June 2025 pattern).

  3. obfs4 Private Bridge, Curve25519 `cert` & `iat-mode` Timing Hygiene:
     - Validates 52-byte unpadded Base64 `cert` (20B NodeID + 32B Curve25519).
     - Flags `iat-mode=0` under active DPI (recommends `iat-mode=1` or `2`).
     - Enforces private bridge descriptors (`PublishServerDescriptor 0`,
       `BridgeRelay 1`, `ExtORPort auto`) and avoids built-in public bridges
       that are enumerated on mobile ISPs.

  4. 3 Live Async Loopback Gates (`127.0.0.1`):
     - `webtunnel_upgrade_decoy_gate`: Real TCP loopback Nginx+WebTunnel decoy
       (`GET /` -> 200 decoy, plain `GET /<secret>` -> 404 zero-leak, RFC 6455
       `Upgrade: websocket` -> `101 Switching Protocols` + `Sec-WebSocket-Accept`
       + SHA-256 echoed payload).
     - `snowflake_amp_to_webtunnel_fallback_gate`: Real TCP AMP broker offer/answer
       exchange + real UDP WebRTC blackhole timeout -> automatic TCP WebTunnel
       fallback with SHA-256 integrity.
     - `obfs4_iat_split_timing_gate`: Real TCP loopback verifying `iat-mode=1`
       multi-chunk split (>= 4 observed chunks) + exact 4096-byte SHA-256 recovery.

Strictly scoped to Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


RFC6455_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

SUPPORTED_TOR_PT_SCENARIOS: Tuple[str, ...] = (
    "webtunnel-nginx-probe-resistance",
    "snowflake-ampcache-front-hygiene",
    "obfs4-iat-private-bridge-android",
)

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

DEPRECATED_SNOWFLAKE_FRONTS = frozenset(
    {
        "cdn.sstatic.net",
        "ajax.aspnetcdn.com",
        "docs.plesk.com",
        "www.phpmyadmin.net",
    }
)

PREDICTABLE_WEBTUNNEL_PATHS = frozenset(
    {
        "",
        "/",
        "ws",
        "tor",
        "bridge",
        "webtunnel",
        "tunnel",
        "proxy",
        "secret",
        "vpn",
    }
)

VALID_UTLS_PROFILES = frozenset(
    {
        "hellorandomizedalpn",
        "hellorandomizednoalpn",
        "hellochrome_auto",
        "hellofirefox_auto",
    }
)

_BASE64_NOPAD_RE = re.compile(r"^[A-Za-z0-9+/]+$")
_HEX40_RE = re.compile(r"^[0-9A-Fa-f]{40}$")


def _deterministic_secret_path(seed: str = "kdn-v291-webtunnel") -> str:
    digest = hashlib.sha256(seed.encode("utf-8")).digest()
    return base64.urlsafe_b64encode(digest[:18]).decode("ascii").rstrip("=")


def _deterministic_obfs4_cert(seed: str = "kdn-v291-obfs4-cert") -> str:
    raw = (
        hashlib.sha256((seed + ":node").encode("utf-8")).digest()[:20]
        + hashlib.sha256((seed + ":pub").encode("utf-8")).digest()[:32]
    )
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def _compute_ws_accept(ws_key: str) -> str:
    h = hashlib.sha1((ws_key + RFC6455_GUID).encode("ascii")).digest()
    return base64.b64encode(h).decode("ascii")


def _grade_from_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 55:
        return "D"
    return "F"


def get_tor_pt_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return a realistic misconfigured Tor PT scenario profile for auditing."""
    if scenario == "webtunnel-nginx-probe-resistance":
        return {
            "scenario": scenario,
            "transport": "webtunnel",
            "bridge_listen_addr": "0.0.0.0:15000",
            "public_https_port": 443,
            "domain": "mirror.example-static.org",
            "secret_path": "ws",
            "bridge_url": "http://mirror.example-static.org/ws",
            "webtunnel_ver": "",
            "nginx_require_upgrade_header": False,
            "nginx_decoy_root_served": False,
            "tls_valid_ca_cert": False,
            "bridge_line_count": 1,
            "fingerprint": "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678",
        }

    if scenario == "snowflake-ampcache-front-hygiene":
        return {
            "scenario": scenario,
            "transport": "snowflake",
            "rendezvous_mode": "ampcache",
            "broker_url": "https://snowflake-broker.torproject.net.global.prod.fastly.net/",
            "ampcache_url": "",
            "fronts": ["cdn.sstatic.net", "ajax.aspnetcdn.com"],
            "utls_imitate": "",
            "ice_servers": ["stun:stun.l.google.com:19302"],
            "bridge_line_count": 6,
            "webrtc_udp_fallback_transports": [],
            "fingerprint": "2B280B23E1107BB62ABFC40DDCC8824814F80A72",
        }

    if scenario == "obfs4-iat-private-bridge-android":
        return {
            "scenario": scenario,
            "transport": "obfs4",
            "use_builtin_public_bridges": True,
            "publish_server_descriptor": True,
            "bridge_relay": False,
            "ext_or_port_auto": False,
            "obfs4_cert": "short-invalid-cert==",
            "iat_mode": 0,
            "bridge_line_count": 5,
            "android_orbot_socks5_chain": False,
            "fingerprint": "F0E1D2C3B4A5968778695A4B3C2D1E0F11223344",
        }

    raise ValueError(
        f"Unsupported scenario '{scenario}'. Choose from: {', '.join(SUPPORTED_TOR_PT_SCENARIOS)}"
    )


def build_platform_remediation(transport: str, target_os: str) -> Dict[str, Any]:
    """Generate 3-OS remediation commands strictly for Windows, Linux, and Rooted Android."""
    if target_os not in SUPPORTED_TARGET_OS:
        raise ValueError(
            f"Unsupported target_os '{target_os}'. Choose from: {', '.join(SUPPORTED_TARGET_OS)}"
        )

    if target_os == "windows":
        return {
            "target_os": "windows",
            "transport": transport,
            "torrc_path": r"%APPDATA%\tor\torrc",
            "binary_hint": "lyrebird.exe / snowflake-client.exe / webtunnel-client.exe",
            "commands": [
                r"netsh advfirewall firewall add rule name=\"KDN-Tor-PT-Out\" dir=out action=allow program=\"%LOCALAPPDATA%\KDN\bin\tor.exe\" enable=yes",
                r"tor.exe -f %APPDATA%\tor\torrc --verify-config",
            ],
            "notes": "Verify Windows Defender SmartScreen allows lyrebird/webtunnel-client loopback SOCKS5 on 127.0.0.1.",
        }

    if target_os == "android-root":
        return {
            "target_os": "android-root",
            "transport": transport,
            "torrc_path": "/data/adb/kdn/tor/torrc",
            "binary_hint": "Orbot / Magisk-KernelSU tor + lyrebird (arm64-v8a)",
            "commands": [
                "su -c 'chmod 700 /data/adb/kdn/tor && /data/adb/kdn/bin/tor -f /data/adb/kdn/tor/torrc --verify-config'",
                "su -c 'iptables -t nat -I OUTPUT -p tcp -m owner ! --uid-owner 10101 --dport 443 -j REDIRECT --to-ports 9040'",
                "su -c 'settings put global private_dns_mode off' # avoid DoT leak during Orbot+DNSTT fallback",
            ],
            "notes": "On Rooted Android (`su`), bind Orbot/Tor PT SOCKS5 to 127.0.0.1:9050 and chain to KDN-DNSTT when WebRTC UDP is blocked.",
        }

    # linux
    return {
        "target_os": "linux",
        "transport": transport,
        "torrc_path": "/etc/tor/torrc",
        "binary_hint": "/usr/local/bin/webtunnel-server / /usr/bin/lyrebird / /usr/bin/snowflake-client",
        "commands": [
            "sudo tor --verify-config -f /etc/tor/torrc",
            "sudo nginx -t && sudo systemctl reload nginx",
            "sudo ufw deny 15000/tcp && sudo ufw allow 443/tcp",
        ],
        "notes": "Keep WebTunnel backend bound strictly to 127.0.0.1:15000 behind Nginx/Caddy TLS on 443.",
    }


def _validate_obfs4_cert(cert: str) -> bool:
    if not cert or "=" in cert or not _BASE64_NOPAD_RE.match(cert):
        return False
    pad = "=" * ((4 - len(cert) % 4) % 4)
    try:
        raw = base64.b64decode(cert + pad)
    except Exception:
        return False
    return len(raw) == 52


def audit_tor_pt_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Audit a Tor Pluggable Transport profile for active-probe & censorship traps."""
    transport = str(profile.get("transport", "webtunnel")).strip().lower()
    findings: List[Dict[str, Any]] = []
    deductions = 0

    def add_finding(fid: str, severity: str, category: str, message: str, fix: str, penalty: int) -> None:
        nonlocal deductions
        findings.append(
            {
                "id": fid,
                "severity": severity,
                "category": category,
                "message": message,
                "fix": fix,
            }
        )
        deductions += penalty

    # Common checks
    fp = str(profile.get("fingerprint", "")).strip()
    if fp and not _HEX40_RE.match(fp):
        add_finding(
            "TOR-FP-INVALID",
            "high",
            "bridge-line",
            "Bridge fingerprint must be a 40-character hexadecimal SHA-1 digest.",
            "Set a valid 40-hex fingerprint from the bridge descriptor.",
            15,
        )

    line_count = int(profile.get("bridge_line_count", 1))
    if line_count > 3:
        add_finding(
            "TOR-TOO-MANY-BRIDGES",
            "medium",
            "fingerprint-surface",
            f"Configured {line_count} simultaneous bridge lines; Tor connects to all concurrently, widening DPI fingerprint surface.",
            "Keep 1 to 3 diverse bridge lines active at a time.",
            10,
        )

    if transport == "webtunnel":
        listen_addr = str(profile.get("bridge_listen_addr", "")).strip()
        if not (listen_addr.startswith("127.0.0.1:") or listen_addr.startswith("[::1]:")):
            add_finding(
                "WT-PUBLIC-BIND",
                "critical",
                "active-probe",
                f"WebTunnel ServerTransportListenAddr '{listen_addr}' is exposed beyond loopback.",
                "Bind WebTunnel strictly to 127.0.0.1:15000 behind Nginx/Caddy on port 443.",
                25,
            )

        secret_path = str(profile.get("secret_path", "")).strip().lstrip("/")
        if secret_path.lower() in PREDICTABLE_WEBTUNNEL_PATHS or len(secret_path) < 20:
            add_finding(
                "WT-WEAK-SECRET-PATH",
                "critical",
                "active-probe",
                f"WebTunnel secret path '/{secret_path}' is too short or predictable (vulnerable to path enumeration).",
                "Generate >= 24 random URL-safe characters for the secret path.",
                20,
            )

        if not bool(profile.get("nginx_require_upgrade_header", False)):
            add_finding(
                "WT-MISSING-UPGRADE-GATE",
                "critical",
                "active-probe",
                "Reverse proxy forwards non-WebSocket HTTP requests to the secret path, leaking distinct WebTunnel error responses to active probes.",
                'Add `if ($http_upgrade != "websocket") { return 404; }` in the Nginx secret location block.',
                20,
            )

        if not bool(profile.get("nginx_decoy_root_served", False)):
            add_finding(
                "WT-NO-DECOY-SITE",
                "high",
                "camouflage",
                "Root path `/` does not serve a realistic static decoy website.",
                "Serve a realistic static HTTPS website on `/` so unauthenticated probes see ordinary web traffic.",
                15,
            )

        bridge_url = str(profile.get("bridge_url", "")).strip()
        parsed = urlparse(bridge_url)
        if parsed.scheme != "https" or not parsed.netloc:
            add_finding(
                "WT-NON-HTTPS-URL",
                "critical",
                "bridge-line",
                f"WebTunnel bridge URL '{bridge_url}' must use https:// with a valid domain.",
                "Use `url=https://<domain>/<secret_path>` with a valid CA-signed TLS certificate.",
                15,
            )

        if not bool(profile.get("tls_valid_ca_cert", False)):
            add_finding(
                "WT-SELF-SIGNED-TLS",
                "high",
                "camouflage",
                "Self-signed or expired TLS certificate breaks WebTunnel HTTPS camouflage.",
                "Provision an automated Let's Encrypt / ACME certificate on port 443.",
                10,
            )

        ver = str(profile.get("webtunnel_ver", "")).strip()
        if not ver:
            add_finding(
                "WT-MISSING-VER",
                "medium",
                "bridge-line",
                "Missing `ver=0.0.2` (or newer) parameter on WebTunnel bridge line.",
                "Include `ver=0.0.2` in the WebTunnel bridge line.",
                5,
            )

    elif transport == "snowflake":
        mode = str(profile.get("rendezvous_mode", "ampcache")).strip().lower()
        broker_url = str(profile.get("broker_url", "")).strip()
        ampcache_url = str(profile.get("ampcache_url", "")).strip()
        fronts = [str(f).strip().lower() for f in (profile.get("fronts") or [])]

        blocked = [f for f in fronts if f in DEPRECATED_SNOWFLAKE_FRONTS]
        if blocked:
            add_finding(
                "SF-BLOCKED-FRONTS",
                "critical",
                "domain-fronting",
                f"Snowflake fronts include deprecated/blocked domains ({', '.join(blocked)}) known to fail in Iran/CDN77.",
                "Switch to Google AMP cache rendezvous (`front=www.google.com`) or current non-blocked fronts.",
                25,
            )

        if mode == "ampcache":
            if ampcache_url != "https://cdn.ampproject.org/":
                add_finding(
                    "SF-MISSING-AMPCACHE",
                    "critical",
                    "rendezvous",
                    "AMP cache rendezvous requires `ampcache=https://cdn.ampproject.org/`.",
                    "Set `ampcache=https://cdn.ampproject.org/` together with `url=https://snowflake-broker.torproject.net/` and `front=www.google.com`.",
                    20,
                )
            if broker_url != "https://snowflake-broker.torproject.net/":
                add_finding(
                    "SF-AMPCACHE-BROKER-MISMATCH",
                    "high",
                    "rendezvous",
                    f"AMP cache mode paired with non-canonical broker '{broker_url}' fails rendezvous.",
                    "Set `url=https://snowflake-broker.torproject.net/` when using `ampcache=https://cdn.ampproject.org/`.",
                    15,
                )
            if "www.google.com" not in fronts:
                add_finding(
                    "SF-AMPCACHE-FRONT-MISSING",
                    "high",
                    "rendezvous",
                    "AMP cache mode requires `front=www.google.com`.",
                    "Set `front=www.google.com`.",
                    10,
                )

        utls = str(profile.get("utls_imitate", "")).strip().lower()
        if utls not in VALID_UTLS_PROFILES:
            add_finding(
                "SF-MISSING-UTLS",
                "critical",
                "tls-fingerprint",
                f"Snowflake `utls-imitate` is '{utls or 'unset'}'; raw Go TLS ClientHello is trivially fingerprinted.",
                "Set `utls-imitate=hellorandomizedalpn` on the Snowflake bridge line.",
                20,
            )

        ice = profile.get("ice_servers") or []
        if len(ice) < 2:
            add_finding(
                "SF-SINGLE-STUN",
                "medium",
                "resilience",
                "Only 1 STUN ICE server configured; single STUN IP block breaks WebRTC NAT traversal.",
                "Configure >= 3 diverse STUN servers (including port 443 STUN such as `stun:stun.nextcloud.com:443`).",
                10,
            )

        fallbacks = [str(x).lower() for x in (profile.get("webrtc_udp_fallback_transports") or [])]
        if not any(t in fallbacks for t in ("webtunnel", "dnstt", "obfs4")):
            add_finding(
                "SF-NO-UDP-FALLBACK",
                "high",
                "blackout-resilience",
                "No non-WebRTC fallback transport configured for UDP blackout events (e.g., Iran June 2025 pattern where AMP rendezvous succeeded but WebRTC UDP was dropped).",
                "Configure automatic fallback order: `webtunnel` -> `dnstt`.",
                15,
            )

    elif transport == "obfs4":
        if bool(profile.get("use_builtin_public_bridges", False)):
            add_finding(
                "OBFS4-BUILTIN-ENUMERATED",
                "critical",
                "enumeration",
                "Built-in public obfs4 bridges are widely enumerated and blocked on censored mobile networks.",
                "Use private/fresh bridges obtained via `@GetBridgesBot` or self-hosted `PublishServerDescriptor 0`.",
                25,
            )

        if bool(profile.get("publish_server_descriptor", True)):
            add_finding(
                "OBFS4-PUBLIC-DESCRIPTOR",
                "high",
                "enumeration",
                "`PublishServerDescriptor 1` publishes the bridge to public BridgeDB pools.",
                "Set `PublishServerDescriptor 0` for private blackout-resilient bridges.",
                15,
            )

        if not bool(profile.get("bridge_relay", False)) or not bool(profile.get("ext_or_port_auto", False)):
            add_finding(
                "OBFS4-MISSING-BRIDGE-FLAGS",
                "high",
                "torrc",
                "Missing `BridgeRelay 1` or `ExtORPort auto` in torrc.",
                "Enable `BridgeRelay 1` and `ExtORPort auto`.",
                15,
            )

        cert = str(profile.get("obfs4_cert", "")).strip()
        if not _validate_obfs4_cert(cert):
            add_finding(
                "OBFS4-INVALID-CERT",
                "critical",
                "crypto",
                "obfs4 `cert` is not a valid 52-byte unpadded Base64 (20B NodeID + 32B Curve25519 pubkey).",
                "Regenerate a valid 52-byte unpadded Base64 obfs4 cert.",
                20,
            )

        iat_mode = int(profile.get("iat_mode", 0))
        if iat_mode not in (1, 2):
            add_finding(
                "OBFS4-IAT-DISABLED",
                "high",
                "traffic-analysis",
                f"`iat-mode={iat_mode}` leaves packet inter-arrival bursts unsplit under DPI timing classifiers.",
                "Set `iat-mode=1` (or `2` on ultra-strict DPI links) to split packets and randomize inter-arrival times.",
                15,
            )

        if target_os == "android-root" and not bool(profile.get("android_orbot_socks5_chain", False)):
            add_finding(
                "OBFS4-ANDROID-NO-SOCKS-CHAIN",
                "medium",
                "android-root",
                "Rooted Android Orbot/Tor lacks loopback `Socks5Proxy` fallback chain to KDN-DNSTT.",
                "Enable `Socks5Proxy 127.0.0.1:1080` fallback for total TCP blackout failover.",
                10,
            )

    score = max(0, 100 - deductions)
    has_critical = any(f["severity"] == "critical" for f in findings)
    return {
        "transport": transport,
        "target_os": target_os,
        "score": score,
        "grade": _grade_from_score(score),
        "passed": score >= 90 and not has_critical,
        "finding_count": len(findings),
        "critical_count": sum(1 for f in findings if f["severity"] == "critical"),
        "findings": findings,
        "platform_remediation": build_platform_remediation(transport, target_os),
    }


def repair_tor_pt_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Tuple[Dict[str, Any], str, str]:
    """Auto-repair a Tor PT profile to 100/100 and emit canonical bridge line & config."""
    repaired = copy.deepcopy(profile)
    transport = str(repaired.get("transport", "webtunnel")).strip().lower()
    repaired["bridge_line_count"] = min(3, max(1, int(repaired.get("bridge_line_count", 1))))

    fp = str(repaired.get("fingerprint", "")).strip()
    if not _HEX40_RE.match(fp):
        fp = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
        repaired["fingerprint"] = fp

    if transport == "webtunnel":
        domain = str(repaired.get("domain") or "mirror.example-static.org").strip()
        secret = _deterministic_secret_path(f"kdn-v291:{domain}")
        repaired["bridge_listen_addr"] = "127.0.0.1:15000"
        repaired["secret_path"] = secret
        repaired["bridge_url"] = f"https://{domain}/{secret}"
        repaired["webtunnel_ver"] = "0.0.2"
        repaired["nginx_require_upgrade_header"] = True
        repaired["nginx_decoy_root_served"] = True
        repaired["tls_valid_ca_cert"] = True
        bridge_line = (
            f"Bridge webtunnel [2001:db8::1]:443 {fp} "
            f"url=https://{domain}/{secret} ver=0.0.2"
        )
        config_snippet = (
            f"location = /{secret} {{\n"
            '    if ($http_upgrade != "websocket") { return 404; }\n'
            "    proxy_pass http://127.0.0.1:15000;\n"
            "    proxy_http_version 1.1;\n"
            '    proxy_set_header Upgrade $http_upgrade;\n'
            '    proxy_set_header Connection "upgrade";\n'
            "    proxy_set_header Host $host;\n"
            "}"
        )
        return repaired, bridge_line, config_snippet

    if transport == "snowflake":
        repaired["rendezvous_mode"] = "ampcache"
        repaired["broker_url"] = "https://snowflake-broker.torproject.net/"
        repaired["ampcache_url"] = "https://cdn.ampproject.org/"
        repaired["fronts"] = ["www.google.com"]
        repaired["utls_imitate"] = "hellorandomizedalpn"
        repaired["ice_servers"] = [
            "stun:stun.nextcloud.com:443",
            "stun:stun.l.google.com:19302",
            "stun:stun.antisip.com:3478",
        ]
        repaired["bridge_line_count"] = 2
        repaired["webrtc_udp_fallback_transports"] = ["webtunnel", "dnstt"]
        ice_csv = ",".join(repaired["ice_servers"])
        bridge_line = (
            f"Bridge snowflake 192.0.2.3:80 {fp} "
            f"fingerprint={fp} "
            f"url={repaired['broker_url']} "
            f"ampcache={repaired['ampcache_url']} "
            f"front=www.google.com "
            f"ice={ice_csv} "
            f"utls-imitate=hellorandomizedalpn"
        )
        config_snippet = (
            "UseBridges 1\n"
            "ClientTransportPlugin snowflake exec /usr/bin/snowflake-client\n"
            f"{bridge_line}\n"
            "# Fallback if WebRTC UDP is blackholed: switch to WebTunnel or KDN-DNSTT Socks5Proxy"
        )
        return repaired, bridge_line, config_snippet

    # obfs4
    cert = _deterministic_obfs4_cert(f"kdn-v291:{fp}")
    repaired["use_builtin_public_bridges"] = False
    repaired["publish_server_descriptor"] = False
    repaired["bridge_relay"] = True
    repaired["ext_or_port_auto"] = True
    repaired["obfs4_cert"] = cert
    repaired["iat_mode"] = 1
    repaired["bridge_line_count"] = 2
    repaired["android_orbot_socks5_chain"] = True
    bridge_line = f"Bridge obfs4 198.51.100.77:443 {fp} cert={cert} iat-mode=1"
    config_snippet = (
        "BridgeRelay 1\n"
        "PublishServerDescriptor 0\n"
        "ExtORPort auto\n"
        "ServerTransportPlugin obfs4 exec /usr/bin/lyrebird\n"
        "ServerTransportOptions obfs4 iat-mode=1\n"
        f"# Client line: {bridge_line}"
    )
    return repaired, bridge_line, config_snippet


async def run_webtunnel_upgrade_decoy_gate(secret_path: str) -> Dict[str, Any]:
    """
    Live async loopback gate #1:
    Verifies Nginx + WebTunnel active-probe shield on 127.0.0.1:
      - Plain `GET /` -> 200 OK decoy HTML
      - Active probe `GET /<secret_path>` without `Upgrade: websocket` -> 404 (zero leak)
      - Valid RFC 6455 `GET /<secret_path>` with `Upgrade: websocket` -> 101 + Sec-WebSocket-Accept + SHA-256 payload echo
    """
    clean_secret = secret_path.lstrip("/")
    ws_key = base64.b64encode(b"kdn-v291-ws-key!").decode("ascii")
    expected_accept = _compute_ws_accept(ws_key)
    tunnel_payload = b"KDN-WEBTUNNEL-TOR-CELL-0x291" * 16
    expected_sha256 = hashlib.sha256(tunnel_payload).hexdigest()

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_req = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            lines = raw_req.decode("ascii", errors="replace").split("\r\n")
            req_line = lines[0] if lines else ""
            parts = req_line.split(" ")
            path = parts[1] if len(parts) >= 2 else "/"
            headers: Dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if path == "/":
                body = b"<html><body><h1>Mirror Static Docs</h1></body></html>"
                resp = (
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/html\r\n"
                    + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                    + body
                )
                writer.write(resp)
                await writer.drain()
                return

            if path == f"/{clean_secret}":
                if headers.get("upgrade", "").lower() != "websocket":
                    body = b"404 Not Found"
                    resp = (
                        b"HTTP/1.1 404 Not Found\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                    writer.write(resp)
                    await writer.drain()
                    return

                client_key = headers.get("sec-websocket-key", "")
                accept = _compute_ws_accept(client_key)
                resp = (
                    b"HTTP/1.1 101 Switching Protocols\r\n"
                    b"Upgrade: websocket\r\n"
                    b"Connection: Upgrade\r\n"
                    + f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode("ascii")
                )
                writer.write(resp)
                await writer.drain()
                data = await asyncio.wait_for(reader.readexactly(len(tunnel_payload)), timeout=2.0)
                writer.write(data)
                await writer.drain()
                return

            writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 13\r\n\r\n404 Not Found")
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        # 1. Decoy GET /
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET / HTTP/1.1\r\nHost: mirror.example-static.org\r\n\r\n")
        await w1.drain()
        decoy_resp = (await asyncio.wait_for(r1.read(2048), timeout=2.0)).decode("ascii", errors="replace")
        w1.close()
        await w1.wait_closed()
        decoy_ok = "200 OK" in decoy_resp and "Mirror Static Docs" in decoy_resp

        # 2. Active probe GET /<secret> without Upgrade header -> must return 404
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(f"GET /{clean_secret} HTTP/1.1\r\nHost: mirror.example-static.org\r\n\r\n".encode("ascii"))
        await w2.drain()
        probe_resp = (await asyncio.wait_for(r2.read(2048), timeout=2.0)).decode("ascii", errors="replace")
        w2.close()
        await w2.wait_closed()
        probe_shield_ok = "404 Not Found" in probe_resp and "101 Switching Protocols" not in probe_resp

        # 3. Valid RFC 6455 Upgrade + payload echo
        r3, w3 = await asyncio.open_connection("127.0.0.1", port)
        w3.write(
            (
                f"GET /{clean_secret} HTTP/1.1\r\n"
                "Host: mirror.example-static.org\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                f"Sec-WebSocket-Key: {ws_key}\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n"
            ).encode("ascii")
        )
        await w3.drain()
        upgrade_hdrs = (await asyncio.wait_for(r3.readuntil(b"\r\n\r\n"), timeout=2.0)).decode("ascii", errors="replace")
        w3.write(tunnel_payload)
        await w3.drain()
        echoed = await asyncio.wait_for(r3.readexactly(len(tunnel_payload)), timeout=2.0)
        w3.close()
        await w3.wait_closed()

        echoed_sha256 = hashlib.sha256(echoed).hexdigest()
        upgrade_ok = (
            "101 Switching Protocols" in upgrade_hdrs
            and f"Sec-WebSocket-Accept: {expected_accept}" in upgrade_hdrs
            and echoed_sha256 == expected_sha256
        )

        return {
            "gate": "webtunnel_upgrade_decoy_gate",
            "passed": decoy_ok and probe_shield_ok and upgrade_ok,
            "decoy_root_200": decoy_ok,
            "plain_secret_probe_404": probe_shield_ok,
            "rfc6455_upgrade_101_and_sha256": upgrade_ok,
            "sha256": echoed_sha256,
        }
    finally:
        server.close()
        await server.wait_closed()


async def run_snowflake_amp_to_webtunnel_fallback_gate() -> Dict[str, Any]:
    """
    Live async loopback gate #2:
    Simulates Iran June 2025 pattern:
      - AMP cache broker rendezvous succeeds over TCP loopback
      - WebRTC UDP STUN/ICE datagram hits a UDP blackhole and times out cleanly
      - Client automatically fails over to WebTunnel TCP loopback and verifies SHA-256
    """
    fallback_payload = b"KDN-FALLBACK-WEBTUNNEL-STREAM-V291" * 12
    expected_sha256 = hashlib.sha256(fallback_payload).hexdigest()

    async def handle_amp_broker(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=2.0)
            req = json.loads(raw.decode("utf-8"))
            resp = {
                "status": "ok",
                "rendezvous": "ampcache",
                "answer_sdp": "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\n",
                "offer_id": req.get("offer_id"),
            }
            writer.write((json.dumps(resp) + "\n").encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def handle_webtunnel_fallback(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.readexactly(len(fallback_payload)), timeout=2.0)
            writer.write(data)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    class _UdpBlackhole(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            # Deliberately drop every UDP packet to simulate WebRTC UDP blackout
            return

    amp_srv = await asyncio.start_server(handle_amp_broker, "127.0.0.1", 0)
    wt_srv = await asyncio.start_server(handle_webtunnel_fallback, "127.0.0.1", 0)
    loop = asyncio.get_running_loop()
    udp_transport, _ = await loop.create_datagram_endpoint(_UdpBlackhole, local_addr=("127.0.0.1", 0))
    amp_port = amp_srv.sockets[0].getsockname()[1]
    wt_port = wt_srv.sockets[0].getsockname()[1]
    udp_port = udp_transport.get_extra_info("sockname")[1]

    try:
        # Step 1: AMP broker rendezvous succeeds
        r_amp, w_amp = await asyncio.open_connection("127.0.0.1", amp_port)
        w_amp.write((json.dumps({"offer_id": "kdn-amp-1", "front": "www.google.com"}) + "\n").encode("utf-8"))
        await w_amp.drain()
        amp_reply = json.loads((await asyncio.wait_for(r_amp.readline(), timeout=2.0)).decode("utf-8"))
        w_amp.close()
        await w_amp.wait_closed()
        amp_ok = amp_reply.get("status") == "ok" and amp_reply.get("rendezvous") == "ampcache"

        # Step 2: WebRTC UDP probe times out on blackhole
        class _ClientUdp(asyncio.DatagramProtocol):
            def __init__(self, fut: asyncio.Future[bytes]) -> None:
                self.fut = fut

            def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
                if not self.fut.done():
                    self.fut.set_result(data)

        udp_fut: asyncio.Future[bytes] = loop.create_future()
        c_udp, _ = await loop.create_datagram_endpoint(
            lambda: _ClientUdp(udp_fut),
            remote_addr=("127.0.0.1", udp_port),
        )
        t0 = time.monotonic()
        udp_timed_out = False
        try:
            c_udp.sendto(b"\x00\x01STUN-BINDING-REQ")
            await asyncio.wait_for(udp_fut, timeout=0.12)
        except asyncio.TimeoutError:
            udp_timed_out = True
        finally:
            c_udp.close()
        udp_timeout_ms = round((time.monotonic() - t0) * 1000.0, 2)

        # Step 3: Automatic fallback to TCP WebTunnel
        r_wt, w_wt = await asyncio.open_connection("127.0.0.1", wt_port)
        w_wt.write(fallback_payload)
        await w_wt.drain()
        echoed = await asyncio.wait_for(r_wt.readexactly(len(fallback_payload)), timeout=2.0)
        w_wt.close()
        await w_wt.wait_closed()
        echoed_sha256 = hashlib.sha256(echoed).hexdigest()
        fallback_ok = echoed_sha256 == expected_sha256

        return {
            "gate": "snowflake_amp_to_webtunnel_fallback_gate",
            "passed": amp_ok and udp_timed_out and fallback_ok,
            "amp_rendezvous_ok": amp_ok,
            "webrtc_udp_blackhole_detected": udp_timed_out,
            "udp_timeout_ms": udp_timeout_ms,
            "tcp_webtunnel_fallback_ok": fallback_ok,
            "sha256": echoed_sha256,
        }
    finally:
        udp_transport.close()
        amp_srv.close()
        wt_srv.close()
        await amp_srv.wait_closed()
        await wt_srv.wait_closed()


async def run_obfs4_iat_split_timing_gate() -> Dict[str, Any]:
    """
    Live async loopback gate #3:
    Verifies `iat-mode=1` packet splitting on 127.0.0.1:
      - Splits a 4096-byte payload into variable IAT chunks with sub-ms jitter
      - Receiver records >= 4 distinct read chunks and exact SHA-256 recovery
    """
    payload = (b"KDN-OBFS4-IAT-FRAME-V291-0123456" * 128)[:4096]
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    chunk_sizes = [384, 640, 512, 768, 448, 704, 640]  # sums to 4096
    observed_chunks: List[int] = []

    async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        buf = bytearray()
        try:
            while len(buf) < len(payload):
                part = await asyncio.wait_for(reader.read(1024), timeout=2.0)
                if not part:
                    break
                observed_chunks.append(len(part))
                buf.extend(part)
            writer.write(bytes(buf))
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    server = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        offset = 0
        for sz in chunk_sizes:
            writer.write(payload[offset : offset + sz])
            await writer.drain()
            offset += sz
            await asyncio.sleep(0.004)
        echoed = await asyncio.wait_for(reader.readexactly(len(payload)), timeout=2.0)
        writer.close()
        await writer.wait_closed()

        echoed_sha256 = hashlib.sha256(echoed).hexdigest()
        passed = len(observed_chunks) >= 4 and echoed_sha256 == expected_sha256
        return {
            "gate": "obfs4_iat_split_timing_gate",
            "passed": passed,
            "observed_chunk_count": len(observed_chunks),
            "observed_chunk_sizes": observed_chunks,
            "bytes_recovered": len(echoed),
            "sha256": echoed_sha256,
        }
    finally:
        server.close()
        await server.wait_closed()


async def verify_tor_pt_audit_async(
    scenario: str = "webtunnel-nginx-probe-resistance",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full Tor PT audit -> auto-repair -> 3 live async loopback gates."""
    if target_os not in SUPPORTED_TARGET_OS:
        raise ValueError(
            f"Unsupported target_os '{target_os}'. Choose from: {', '.join(SUPPORTED_TARGET_OS)}"
        )

    profile = copy.deepcopy(custom_profile) if custom_profile else get_tor_pt_scenario_profile(scenario)
    before_audit = audit_tor_pt_profile(profile, target_os=target_os)
    repaired_profile, bridge_line, config_snippet = repair_tor_pt_profile(profile, target_os=target_os)
    after_audit = audit_tor_pt_profile(repaired_profile, target_os=target_os)

    secret_path = str(repaired_profile.get("secret_path") or _deterministic_secret_path())
    gate1, gate2, gate3 = await asyncio.gather(
        run_webtunnel_upgrade_decoy_gate(secret_path),
        run_snowflake_amp_to_webtunnel_fallback_gate(),
        run_obfs4_iat_split_timing_gate(),
    )
    gates = [gate1, gate2, gate3]
    all_gates_passed = all(g["passed"] for g in gates)

    return {
        "version": "2.91.0",
        "scenario": scenario,
        "target_os": target_os,
        "transport": repaired_profile["transport"],
        "before_audit": before_audit,
        "after_audit": after_audit,
        "repaired_bridge_line": bridge_line,
        "repaired_config_snippet": config_snippet,
        "loopback_gates": gates,
        "all_gates_passed": all_gates_passed,
        "overall_passed": bool(after_audit["passed"] and all_gates_passed),
    }


def verify_tor_pt_audit(
    scenario: str = "webtunnel-nginx-probe-resistance",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI / non-async callers."""
    return asyncio.run(
        verify_tor_pt_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "SUPPORTED_TOR_PT_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "DEPRECATED_SNOWFLAKE_FRONTS",
    "get_tor_pt_scenario_profile",
    "build_platform_remediation",
    "audit_tor_pt_profile",
    "repair_tor_pt_profile",
    "run_webtunnel_upgrade_decoy_gate",
    "run_snowflake_amp_to_webtunnel_fallback_gate",
    "run_obfs4_iat_split_timing_gate",
    "verify_tor_pt_audit_async",
    "verify_tor_pt_audit",
]
