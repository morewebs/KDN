"""
Project KDN — Tor Pluggable Transport Synthesizer & Bridge Validator (v2.1.0)
=============================================================================
Synthesizes, validates, and wire-tests censorship-resistant Tor Pluggable Transport
configurations grounded in real-world Iran / NIN / Filternet & GFW circumvention:

  1. WebTunnel (HTTPT / WebSocket-over-HTTPS hiding behind a decoy website/CDN)
  2. obfs4 (Curve25519 ntor + IAT timing obfuscation; also safe to chain over Xray REALITY+Vision)
  3. Snowflake (Domain-fronted WebRTC broker + uTLS `hellorandomizedalpn` + curated ICE/STUN)
  4. Tor-over-KDN-Chain (`Socks5Proxy 127.0.0.1:<kdn_socks>` over KDN-DNS / FakeHTTP + Android Orbot)

Also includes a strict Tor `Bridge` line parser/validator and an RFC 6455 WebTunnel
HTTP/1.1 Upgrade crafter & active-probe decoy verifier.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import os
import re
import secrets
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


SUPPORTED_TOR_TRANSPORTS = ("webtunnel", "obfs4", "snowflake", "kdn-chain")
RFC6455_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

DEFAULT_SNOWFLAKE_BROKER = "https://snowflake-broker.torproject.net.global.prod.fastly.net/"
DEFAULT_SNOWFLAKE_FRONTS = (
    "cdn.sstatic.net",
    "www.phpmyadmin.net",
    "ajax.aspnetcdn.com",
)
DEFAULT_SNOWFLAKE_ICE = (
    "stun:stun.l.google.com:19302",
    "stun:stun.antisip.com:3478",
    "stun:stun.bluesip.net:3478",
    "stun:stun.voip.blackberry.com:3478",
)
DEFAULT_SNOWFLAKE_FINGERPRINT = "2B280B23E1107BB62ABFC40DDCC8824814F80A72"

_HEX40_RE = re.compile(r"^[0-9A-Fa-f]{40}$")
_BASE64_NOPAD_RE = re.compile(r"^[A-Za-z0-9+/]+$")


@dataclass
class TorBridgeSpec:
    """Configuration specification for synthesizing a Tor Pluggable Transport bundle."""

    transport: str = "webtunnel"
    server_ip: str = "198.51.100.42"
    server_port: int = 443
    domain: str = "cdn.example-mirror.org"
    secret_path: Optional[str] = None
    fingerprint: Optional[str] = None
    webtunnel_ver: str = "0.0.2"
    sni_override: Optional[str] = None
    iat_mode: int = 1
    obfs4_cert: Optional[str] = None
    socks_port: int = 9050
    kdn_socks_port: int = 1080
    webtunnel_internal_port: int = 15000
    seed: Optional[str] = None


@dataclass
class ParsedBridgeLine:
    """Structured representation of a parsed Tor `Bridge` line."""

    transport: str
    address: str
    port: int
    fingerprint: str
    params: Dict[str, str] = field(default_factory=dict)
    raw: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _seeded_bytes(seed: Optional[str], label: str, n: int) -> bytes:
    if seed is None:
        return secrets.token_bytes(n)
    out = bytearray()
    counter = 0
    while len(out) < n:
        digest = hashlib.sha256(f"kdn-tor:{seed}:{label}:{counter}".encode("utf-8")).digest()
        out.extend(digest)
        counter += 1
    return bytes(out[:n])


def generate_tor_fingerprint(seed: Optional[str] = None) -> str:
    """Generate a valid 40-hex uppercase Tor relay/bridge SHA-1 fingerprint."""
    return _seeded_bytes(seed, "fingerprint", 20).hex().upper()


def generate_webtunnel_secret_path(seed: Optional[str] = None, length_bytes: int = 24) -> str:
    """Generate a high-entropy URL-safe secret path for WebTunnel (resists active enumeration)."""
    raw = _seeded_bytes(seed, "webtunnel-path", max(16, length_bytes))
    token = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return f"/{token}"


def generate_obfs4_cert(seed: Optional[str] = None) -> str:
    """Generate a 52-byte obfs4 `cert` (20B NodeID + 32B Curve25519 pubkey, unpadded Base64)."""
    raw = _seeded_bytes(seed, "obfs4-cert", 52)
    return base64.b64encode(raw).decode("ascii").rstrip("=")


def compute_rfc6455_accept_key(sec_websocket_key: str) -> str:
    """Compute exact RFC 6455 §4.2.2 `Sec-WebSocket-Accept` header value."""
    digest = hashlib.sha1((sec_websocket_key.strip() + RFC6455_WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _split_host_port(addr_port: str) -> Tuple[str, int]:
    """Parse IPv4:port or [IPv6]:port."""
    s = addr_port.strip()
    if s.startswith("["):
        end = s.find("]")
        if end == -1 or end + 2 > len(s) or s[end + 1] != ":":
            raise ValueError(f"Invalid IPv6 address:port '{addr_port}'")
        host = s[1:end]
        port_str = s[end + 2 :]
    else:
        if ":" not in s:
            raise ValueError(f"Missing port in '{addr_port}'")
        host, port_str = s.rsplit(":", 1)
    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid port '{port_str}'") from exc
    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range: {port}")
    return host, port


def parse_bridge_line(line: str) -> ParsedBridgeLine:
    """Parse a Tor bridge line (with or without leading `Bridge ` keyword)."""
    cleaned = line.strip()
    if not cleaned:
        raise ValueError("Empty bridge line")
    tokens = cleaned.split()
    if tokens[0].lower() == "bridge":
        tokens = tokens[1:]
    if len(tokens) < 3:
        raise ValueError(
            "Bridge line must include at least `<transport> <ip:port> <fingerprint>`"
        )
    transport = tokens[0].lower()
    host, port = _split_host_port(tokens[1])
    fingerprint = tokens[2].upper()
    params: Dict[str, str] = {}
    for tok in tokens[3:]:
        if "=" in tok:
            k, v = tok.split("=", 1)
            params[k.strip()] = v.strip()
        else:
            params[tok.strip()] = ""
    return ParsedBridgeLine(
        transport=transport,
        address=host,
        port=port,
        fingerprint=fingerprint,
        params=params,
        raw=cleaned,
    )


def validate_bridge_line(line: str) -> Dict[str, Any]:
    """Validate a Tor Pluggable Transport bridge line for syntax and censorship-resistance hygiene."""
    errors: List[str] = []
    warnings: List[str] = []
    parsed: Optional[ParsedBridgeLine] = None

    try:
        parsed = parse_bridge_line(line)
    except ValueError as exc:
        return {
            "valid": False,
            "transport": None,
            "parsed": None,
            "errors": [str(exc)],
            "warnings": [],
            "censorship_resilience_score": 0,
        }

    # Validate IP address format
    try:
        ipaddress.ip_address(parsed.address)
    except ValueError:
        errors.append(f"Invalid bridge IP address: {parsed.address}")

    # Validate 40-hex SHA-1 fingerprint
    if not _HEX40_RE.match(parsed.fingerprint):
        errors.append("Bridge fingerprint must be a 40-character hexadecimal SHA-1 digest")

    score = 100
    t = parsed.transport
    if t == "webtunnel":
        url = parsed.params.get("url", "")
        if not url:
            errors.append("WebTunnel bridge requires `url=https://<domain>/<secret-path>`")
        else:
            u = urlparse(url)
            if u.scheme != "https":
                errors.append("WebTunnel `url` must use https:// scheme")
            if not u.netloc:
                errors.append("WebTunnel `url` must include a valid hostname")
            path_body = u.path.strip("/")
            if len(path_body) < 16:
                warnings.append(
                    "WebTunnel secret path is shorter than 16 chars; vulnerable to active DPI path enumeration"
                )
                score -= 25
        ver = parsed.params.get("ver")
        if ver and ver not in ("0.0.1", "0.0.2"):
            warnings.append(f"Unusual WebTunnel protocol version `ver={ver}` (expected 0.0.1 or 0.0.2)")
            score -= 10
        if not ver:
            warnings.append("Missing `ver=0.0.2` parameter; newer Tor clients expect explicit ver")
            score -= 5
    elif t == "obfs4":
        cert = parsed.params.get("cert", "")
        if not cert:
            errors.append("obfs4 bridge requires `cert=<base64>`")
        elif "=" in cert or not _BASE64_NOPAD_RE.match(cert) or len(cert) < 60:
            errors.append("obfs4 `cert` must be unpadded Base64 encoding of 52-byte NodeID+Key (~70 chars)")
        iat = parsed.params.get("iat-mode")
        if iat not in ("0", "1", "2"):
            errors.append("obfs4 bridge requires `iat-mode=0`, `1`, or `2`")
        elif iat == "0":
            warnings.append("obfs4 `iat-mode=0` disables inter-arrival timing obfuscation; prefer `iat-mode=1` under DPI")
            score -= 15
    elif t == "snowflake":
        if "url" not in parsed.params:
            warnings.append("Snowflake bridge line omits `url=` broker endpoint")
            score -= 10
        if "fronts" not in parsed.params and "front" not in parsed.params:
            warnings.append("Snowflake bridge line omits `fronts=` domain-fronting hosts")
            score -= 20
        if "ice" not in parsed.params:
            warnings.append("Snowflake bridge line omits `ice=` STUN servers")
            score -= 10
        if "utls-imitate" not in parsed.params:
            warnings.append("Snowflake bridge line omits `utls-imitate=hellorandomizedalpn`")
            score -= 10
    elif t in ("meek_lite", "conjure"):
        if "url" not in parsed.params:
            warnings.append(f"{t} bridge typically requires `url=` parameter")
            score -= 10
    else:
        warnings.append(f"Non-standard pluggable transport `{t}`")
        score -= 20

    if errors:
        score = 0

    return {
        "valid": len(errors) == 0,
        "transport": t,
        "parsed": parsed.to_dict(),
        "errors": errors,
        "warnings": warnings,
        "censorship_resilience_score": max(0, score),
    }


def craft_webtunnel_upgrade_request(
    domain: str,
    secret_path: str,
    *,
    sec_websocket_key: Optional[str] = None,
    sni_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Craft an RFC 6455 HTTP/1.1 WebTunnel Upgrade request mimicking Chrome HTTPS traffic."""
    norm_path = secret_path if secret_path.startswith("/") else f"/{secret_path}"
    ws_key = sec_websocket_key or base64.b64encode(secrets.token_bytes(16)).decode("ascii")
    expected_accept = compute_rfc6455_accept_key(ws_key)
    request_raw = (
        f"GET {norm_path} HTTP/1.1\r\n"
        f"Host: {domain}\r\n"
        f"Upgrade: websocket\r\n"
        f"Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {ws_key}\r\n"
        f"Sec-WebSocket-Version: 13\r\n"
        f"User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        f"(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\r\n"
        f"\r\n"
    )
    return {
        "domain": domain,
        "sni": sni_override or domain,
        "secret_path": norm_path,
        "sec_websocket_key": ws_key,
        "expected_sec_websocket_accept": expected_accept,
        "request_raw": request_raw,
    }


def verify_webtunnel_upgrade(
    request_raw: str,
    expected_secret_path: str,
    expected_host: str,
) -> Dict[str, Any]:
    """
    Simulate the WebTunnel reverse proxy handling a wire HTTP/1.1 request:
      - Exact secret path + valid RFC 6455 Upgrade headers -> `101 Switching Protocols`
      - Any active DPI probe (wrong path or missing Upgrade) -> benign `200 OK` static HTML decoy
    """
    norm_expected = expected_secret_path if expected_secret_path.startswith("/") else f"/{expected_secret_path}"
    lines = request_raw.split("\r\n")
    if not lines or not lines[0].startswith("GET "):
        return {
            "upgraded": False,
            "status_code": 400,
            "reason": "Malformed HTTP request line",
            "response_raw": "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        }
    parts = lines[0].split(" ")
    req_path = parts[1] if len(parts) >= 2 else "/"
    headers: Dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    host_ok = headers.get("host", "").lower() == expected_host.lower()
    upgrade_ok = headers.get("upgrade", "").lower() == "websocket"
    conn_ok = "upgrade" in headers.get("connection", "").lower()
    ws_key = headers.get("sec-websocket-key", "")
    ws_ver_ok = headers.get("sec-websocket-version", "") == "13"

    if req_path == norm_expected and host_ok and upgrade_ok and conn_ok and ws_key and ws_ver_ok:
        accept = compute_rfc6455_accept_key(ws_key)
        resp = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n"
            "\r\n"
        )
        return {
            "upgraded": True,
            "status_code": 101,
            "sec_websocket_accept": accept,
            "decoy_served": False,
            "response_raw": resp,
        }

    # Active DPI probe defense: return an innocent static website instead of leaking 403/502
    decoy_html = (
        "<!doctype html><html><head><title>Mirror Index</title></head>"
        "<body><h1>Static Mirror Node</h1><p>Status: Online</p></body></html>"
    )
    resp = (
        "HTTP/1.1 200 OK\r\n"
        "Server: nginx\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        f"Content-Length: {len(decoy_html)}\r\n"
        "\r\n"
        f"{decoy_html}"
    )
    return {
        "upgraded": False,
        "status_code": 200,
        "sec_websocket_accept": None,
        "decoy_served": True,
        "response_raw": resp,
    }


def _build_nginx_webtunnel_conf(domain: str, secret_path: str, internal_port: int) -> str:
    return (
        f"server {{\n"
        f"    listen 443 ssl http2;\n"
        f"    server_name {domain};\n"
        f"    ssl_certificate /etc/letsencrypt/live/{domain}/fullchain.pem;\n"
        f"    ssl_certificate_key /etc/letsencrypt/live/{domain}/privkey.pem;\n"
        f"    ssl_protocols TLSv1.2 TLSv1.3;\n"
        f"    root /var/www/decoy-site;\n"
        f"    index index.html;\n\n"
        f"    location / {{\n"
        f"        try_files $uri $uri/ =404;\n"
        f"    }}\n\n"
        f"    location = {secret_path} {{\n"
        f"        proxy_pass http://127.0.0.1:{internal_port};\n"
        f"        proxy_http_version 1.1;\n"
        f"        proxy_set_header Upgrade $http_upgrade;\n"
        f"        proxy_set_header Connection \"upgrade\";\n"
        f"        proxy_set_header Host $host;\n"
        f"        proxy_read_timeout 3600s;\n"
        f"        access_log off;\n"
        f"    }}\n"
        f"}}\n"
    )


def _build_caddy_webtunnel_conf(domain: str, secret_path: str, internal_port: int) -> str:
    return (
        f"{domain} {{\n"
        f"    root * /var/www/decoy-site\n"
        f"    file_server\n"
        f"    @webtunnel path {secret_path}\n"
        f"    reverse_proxy @webtunnel 127.0.0.1:{internal_port}\n"
        f"}}\n"
    )


def synthesize_tor_bundle(
    spec: TorBridgeSpec,
    out_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Synthesize a complete Tor Pluggable Transport bundle (`webtunnel`, `obfs4`, `snowflake`,
    or `kdn-chain`) including client/server `torrc`, bridge line, validation report,
    Nginx/Caddy reverse-proxy configs (for WebTunnel), and Android Orbot / desktop launch commands.
    """
    transport = spec.transport.strip().lower()
    if transport not in SUPPORTED_TOR_TRANSPORTS:
        raise ValueError(
            f"Unsupported Tor transport '{transport}'. Choose from {SUPPORTED_TOR_TRANSPORTS}."
        )

    fp = (spec.fingerprint or generate_tor_fingerprint(spec.seed)).upper()
    secret_path = spec.secret_path or generate_webtunnel_secret_path(spec.seed)
    if not secret_path.startswith("/"):
        secret_path = f"/{secret_path}"
    obfs4_cert = spec.obfs4_cert or generate_obfs4_cert(spec.seed)

    bridge_line: Optional[str] = None
    client_torrc: str = ""
    server_torrc: Optional[str] = None
    nginx_conf: Optional[str] = None
    caddy_conf: Optional[str] = None
    webtunnel_probe: Optional[Dict[str, Any]] = None
    launch_commands: List[str] = []
    android_orbot_notes: List[str] = []
    compatibility_notes: List[str] = []

    if transport == "webtunnel":
        url = f"https://{spec.domain}{secret_path}"
        extra = f" servername={spec.sni_override}" if spec.sni_override else ""
        bridge_line = (
            f"Bridge webtunnel {spec.server_ip}:{spec.server_port} {fp} "
            f"url={url} ver={spec.webtunnel_ver}{extra}"
        )
        client_torrc = (
            f"# Project KDN — Tor WebTunnel Client Configuration\n"
            f"SocksPort 127.0.0.1:{spec.socks_port}\n"
            f"UseBridges 1\n"
            f"ClientTransportPlugin webtunnel exec /usr/bin/webtunnel-client\n"
            f"{bridge_line}\n"
        )
        server_torrc = (
            f"# Project KDN — Self-Hosted Tor WebTunnel Bridge Server\n"
            f"BridgeRelay 1\n"
            f"ORPort 127.0.0.1:auto\n"
            f"AssumeReachable 1\n"
            f"ServerTransportPlugin webtunnel exec /usr/local/bin/webtunnel-server\n"
            f"ServerTransportListenAddr webtunnel 127.0.0.1:{spec.webtunnel_internal_port}\n"
            f"ServerTransportOptions webtunnel url={url}\n"
            f"ExtORPort auto\n"
            f"PublishServerDescriptor 0\n"
        )
        nginx_conf = _build_nginx_webtunnel_conf(spec.domain, secret_path, spec.webtunnel_internal_port)
        caddy_conf = _build_caddy_webtunnel_conf(spec.domain, secret_path, spec.webtunnel_internal_port)
        req_info = craft_webtunnel_upgrade_request(
            spec.domain,
            secret_path,
            sni_override=spec.sni_override,
        )
        ok_check = verify_webtunnel_upgrade(req_info["request_raw"], secret_path, spec.domain)
        decoy_req = craft_webtunnel_upgrade_request(spec.domain, "/nonexistent-dpi-probe")
        decoy_check = verify_webtunnel_upgrade(decoy_req["request_raw"], secret_path, spec.domain)
        webtunnel_probe = {
            "secret_path_upgrade_status": ok_check["status_code"],
            "secret_path_upgraded": ok_check["upgraded"],
            "active_probe_decoy_status": decoy_check["status_code"],
            "active_probe_decoy_served": decoy_check["decoy_served"],
            "sec_websocket_accept_verified": (
                ok_check.get("sec_websocket_accept") == req_info["expected_sec_websocket_accept"]
            ),
        }
        launch_commands = [
            "tor -f torrc.client",
            "curl --socks5-hostname 127.0.0.1:" + str(spec.socks_port) + " https://check.torproject.org/api/ip",
        ]
        android_orbot_notes = [
            "In Orbot / Tor Browser Android: Settings -> Config Bridge -> Provide a Bridge I know -> paste the `Bridge webtunnel ...` line.",
            "On Rooted Android, combine with KDN `android-netd` fwmark bypass so Android netd does not leak DNS outside Tor.",
        ]
        compatibility_notes = [
            "WebTunnel mimics standard HTTPS/WebSocket browsing behind a real web server, passing DPI whitelists that reject random-looking obfs4 streams.",
            "Set `PublishServerDescriptor 0` on private self-hosted bridges to prevent public bridge enumeration by censors.",
        ]

    elif transport == "obfs4":
        iat = spec.iat_mode if spec.iat_mode in (0, 1, 2) else 1
        bridge_line = (
            f"Bridge obfs4 {spec.server_ip}:{spec.server_port} {fp} "
            f"cert={obfs4_cert} iat-mode={iat}"
        )
        client_torrc = (
            f"# Project KDN — Tor obfs4 Client Configuration\n"
            f"SocksPort 127.0.0.1:{spec.socks_port}\n"
            f"UseBridges 1\n"
            f"ClientTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n"
            f"{bridge_line}\n"
        )
        server_torrc = (
            f"# Project KDN — Self-Hosted Tor obfs4 Bridge Server\n"
            f"BridgeRelay 1\n"
            f"ORPort 127.0.0.1:auto\n"
            f"ServerTransportPlugin obfs4 exec /usr/bin/obfs4proxy\n"
            f"ServerTransportListenAddr obfs4 0.0.0.0:{spec.server_port}\n"
            f"ExtORPort auto\n"
            f"PublishServerDescriptor 0\n"
        )
        launch_commands = [
            "tor -f torrc.client",
            f"curl --socks5-hostname 127.0.0.1:{spec.socks_port} https://check.torproject.org/api/ip",
        ]
        android_orbot_notes = [
            "Paste the `Bridge obfs4 ...` line into Orbot -> Bridges -> Custom Bridges.",
        ]
        compatibility_notes = [
            "obfs4 wraps Tor in non-TLS randomized bytes, making it the verified transport for chaining Tor over Xray-core VLESS+REALITY+Vision without triggering Vision's TLS-in-TLS splice error.",
            f"Using `iat-mode={iat}` to obfuscate inter-packet arrival timing against statistical DPI classifiers.",
        ]

    elif transport == "snowflake":
        sf_fp = spec.fingerprint.upper() if spec.fingerprint else DEFAULT_SNOWFLAKE_FINGERPRINT
        fronts_csv = ",".join(DEFAULT_SNOWFLAKE_FRONTS)
        ice_csv = ",".join(DEFAULT_SNOWFLAKE_ICE)
        bridge_line = (
            f"Bridge snowflake 192.0.2.3:80 {sf_fp} "
            f"fingerprint={sf_fp} "
            f"url={DEFAULT_SNOWFLAKE_BROKER} "
            f"fronts={fronts_csv} "
            f"ice={ice_csv} "
            f"utls-imitate=hellorandomizedalpn"
        )
        client_torrc = (
            f"# Project KDN — Tor Snowflake Client Configuration (Iran-Resilient WebRTC + Domain Fronting)\n"
            f"SocksPort 127.0.0.1:{spec.socks_port}\n"
            f"UseBridges 1\n"
            f"ClientTransportPlugin snowflake exec /usr/bin/snowflake-client "
            f"-url {DEFAULT_SNOWFLAKE_BROKER} "
            f"-fronts {fronts_csv} "
            f"-ice {ice_csv} "
            f"-utls-imitate hellorandomizedalpn\n"
            f"{bridge_line}\n"
        )
        launch_commands = [
            "tor -f torrc.client",
            f"curl --socks5-hostname 127.0.0.1:{spec.socks_port} https://check.torproject.org/api/ip",
        ]
        android_orbot_notes = [
            "In Tor Browser Android / Orbot: select built-in Snowflake bridge or paste this custom multi-front Snowflake line.",
        ]
        compatibility_notes = [
            "Snowflake routes through ephemeral volunteer WebRTC proxies and remained resilient on Iranian networks even during aggressive bridge enumeration.",
        ]

    elif transport == "kdn-chain":
        # Chain Tor over KDN's own local SOCKS5 port (e.g., surviving KDN-DNS / FakeHTTP / SplitHTTP)
        client_torrc = (
            f"# Project KDN — Tor-over-KDN Tunnel Chain (DNSTT/VayDNS or FakeHTTP upstream)\n"
            f"SocksPort 127.0.0.1:{spec.socks_port}\n"
            f"Socks5Proxy 127.0.0.1:{spec.kdn_socks_port}\n"
            f"ReachableAddresses *:80,*:443\n"
            f"ClientUseIPv6 0\n"
        )
        launch_commands = [
            f"kdn up --carrier dns --socks-port {spec.kdn_socks_port}",
            "tor -f torrc.client",
            f"curl --socks5-hostname 127.0.0.1:{spec.socks_port} https://check.torproject.org/api/ip",
        ]
        android_orbot_notes = [
            f"In Orbot Android: Settings -> Outbound Network Proxy -> SOCKS5 -> Host 127.0.0.1, Port {spec.kdn_socks_port}.",
            "Run KDN-DNS (VayDNS 101B clamp) or KDN-FakeHTTP in Termux/Rooted Android first, then bootstrap Orbot over it.",
        ]
        compatibility_notes = [
            "Allows Tor to bootstrap during total TCP/UDP 443 blackouts (DNS_ONLY_SURVIVAL or NIN_INTRANET_ONLY) by riding KDN's surviving covert carrier.",
        ]

    validation = (
        validate_bridge_line(bridge_line)
        if bridge_line is not None
        else {
            "valid": True,
            "transport": "kdn-chain",
            "parsed": {"socks5_proxy": f"127.0.0.1:{spec.kdn_socks_port}"},
            "errors": [],
            "warnings": [],
            "censorship_resilience_score": 95,
        }
    )

    written_files: List[str] = []
    if out_dir:
        out_path = Path(out_dir)
        out_path.mkdir(parents=True, exist_ok=True)
        files_to_write: Dict[str, str] = {"torrc.client": client_torrc}
        if server_torrc:
            files_to_write["torrc.server"] = server_torrc
        if bridge_line:
            files_to_write["bridge.txt"] = bridge_line + "\n"
        if nginx_conf:
            files_to_write["nginx-webtunnel.conf"] = nginx_conf
        if caddy_conf:
            files_to_write["Caddyfile.webtunnel"] = caddy_conf
        for fname, content in files_to_write.items():
            fpath = out_path / fname
            fpath.write_text(content, encoding="utf-8", newline="\n")
            written_files.append(str(fpath))

    return {
        "transport": transport,
        "bridge_line": bridge_line,
        "client_torrc": client_torrc,
        "server_torrc": server_torrc,
        "reverse_proxy_nginx": nginx_conf,
        "reverse_proxy_caddy": caddy_conf,
        "webtunnel_upgrade_probe": webtunnel_probe,
        "validation": validation,
        "launch_commands": launch_commands,
        "android_orbot_notes": android_orbot_notes,
        "compatibility_notes": compatibility_notes,
        "written_files": written_files,
    }
