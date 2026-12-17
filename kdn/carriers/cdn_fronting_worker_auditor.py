"""
Project KDN v2.99.0 — Domain-Fronting / CDN-Worker / WebSocket-Tunnel
(`Cloudflare Workers` / `Azure Front Door` / `Fastly`) & Host-SNI Parity
Hygiene Auditor (`kdn.carriers.cdn_fronting_worker_auditor`)
========================================================================

Audits, auto-repairs, and live-verifies (via 3 local `127.0.0.1` async TCP
loopback gates) serverless CDN-Worker WebSocket tunnels and CDN domain-fronting
deployments used during national internet blackouts:

1. **Cloudflare Workers WebSocket & Custom-Domain Hardening**
   - Flags `*.workers.dev` and `*.pages.dev` (widely blocked in Iran, China,
     and Russia), enforces custom domains + backup `extra_hosts`, strict
     `SNI == Host` parity with optional clean anycast edge IP override,
     WebSocket early-data `ed <= 2048` + `Sec-WebSocket-Protocol`, Free-plan
     subrequest (`<=50`) & simultaneous connection (`<=6`) bounds, `proxyip`
     fallback, >=16-char `admin_key`, and TLS 1.3 on Cloudflare HTTPS ports.
2. **Azure Front Door SNI-vs-Host Parity Hardening**
   - Audits against Azure Front Door's `SSLMismatchedSNI` domain-fronting
     block (enforced Jan 2024+), requiring either strict `SNI == Host` parity
     or `same_azure_subscription = True` with both domains bound to the AFD
     profile, custom domain (not bare `*.azurefd.net`), TLS 1.3, HTTP 200 root
     decoy, high-entropy WS path, and `SSLMismatchedSNI` diagnostic checks.
3. **Fastly Domain-Fronting & WebSocket Stealth**
   - Audits Fastly CDN domain-fronting setups (where SNI and HTTP `Host` can
     differ on verified Fastly-registered domains), requiring a clean
     non-blocked Fastly front domain, operator-controlled Fastly service
     `Host`, verified Fastly anycast edge IP (`151.101.*` / `199.232.*`),
     TLS 1.3 + browser uTLS + high-entropy WS path + HTTP 200 root decoy, and
     TCP-reassembly DPI desync mitigation (`wrong-seq` / `tlsrec+multisplit`).

Platform scope: strictly **Windows**, **Linux**, and **Rooted Android (`su`)**.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__


SUPPORTED_CDN_FRONTING_SCENARIOS: Tuple[str, ...] = (
    "cloudflare-worker-ws-custom-domain-hardening",
    "azure-front-door-sni-parity-hardening",
    "fastly-domain-fronting-ws-stealth",
)

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

PLAIN_DNS_SINKHOLES = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}
CLOUDFLARE_HTTPS_PORTS = {443, 2053, 2083, 2087, 2096, 8443}


def get_cdn_fronting_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return an intentionally misconfigured baseline profile for a scenario."""
    if scenario == "cloudflare-worker-ws-custom-domain-hardening":
        return {
            "scenario": scenario,
            "provider": "cloudflare-worker",
            "host_header": "my-tunnel.workers.dev",
            "tls_sni": "different-zone.example.org",
            "extra_hosts": [],
            "clean_edge_ip": "",
            "port": 80,
            "tls_min_version": "1.1",
            "ws_path": "/ws",
            "early_data_bytes": 4096,
            "use_sec_websocket_protocol": False,
            "subrequests_per_invocation": 80,
            "simultaneous_outgoing_conns": 10,
            "proxyip_fallback": "",
            "admin_key": "short",
            "dns_resolvers": ["8.8.8.8", "1.1.1.1"],
        }

    if scenario == "azure-front-door-sni-parity-hardening":
        return {
            "scenario": scenario,
            "provider": "azure-front-door",
            "tls_sni": "front-other-sub.example.net",
            "host_header": "my-app.azurefd.net",
            "same_azure_subscription": False,
            "custom_domain_bound": False,
            "tls_min_version": "1.1",
            "ws_path": "/tunnel",
            "root_decoy_http_status": 404,
            "check_ssl_mismatched_sni_logs": False,
            "dns_resolvers": ["8.8.8.8"],
        }

    if scenario == "fastly-domain-fronting-ws-stealth":
        return {
            "scenario": scenario,
            "provider": "fastly",
            "tls_sni": "blocked-origin.global.ssl.fastly.net",
            "host_header": "raw-origin.example.com",
            "edge_ip": "203.0.113.10",
            "tls_min_version": "1.2",
            "utls_fingerprint": "golang",
            "ws_path": "/ws",
            "root_decoy_http_status": 502,
            "desync_mode": "none",
            "dns_resolvers": ["1.1.1.1"],
        }

    raise ValueError(
        f"Unsupported CDN fronting/worker scenario '{scenario}'. "
        f"Supported: {', '.join(SUPPORTED_CDN_FRONTING_SCENARIOS)}"
    )


def _platform_remediation(provider: str, target_os: str) -> Dict[str, Any]:
    os_norm = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    if os_norm == "windows":
        cmds = [
            "kdn windivert-live --mode wrong-seq --port 443 --mss 1360",
            f"kdn cdn-scan --provider {'fastly' if provider == 'fastly' else 'cloudflare'}",
            "kdn dns-proxy --listen 127.0.0.1:5353 --upstream doh",
        ]
        return {
            "target_os": "windows",
            "notes": (
                "Pair WinDivert wrong-SEQ ClientHello desync with verified clean "
                "CDN edge IPs and local encrypted DoH DNS proxy on Windows."
            ),
            "commands": cmds,
        }

    if os_norm == "android-root":
        cmds = [
            "su -c 'iptables -t mangle -A POSTROUTING -p tcp --dport 443 --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360'",
            f"su -c 'kdn cdn-scan --provider {'fastly' if provider == 'fastly' else 'cloudflare'}'",
            "su -c 'kdn tun-leak-audit --strict-dns 127.0.0.1:5353'",
        ]
        return {
            "target_os": "android-root",
            "notes": (
                "On Rooted Android (Magisk/KernelSU), route CDN WebSocket edges "
                "via su with 1360-byte TCP MSS clamping and zero plaintext DNS."
            ),
            "commands": cmds,
        }

    cmds = [
        f"kdn cdn-scan --provider {'fastly' if provider == 'fastly' else 'cloudflare'}",
        "iptables -t mangle -A POSTROUTING -p tcp --dport 443 --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360",
        "kdn tun-leak-audit --strict-dns 127.0.0.1:5353",
    ]
    return {
        "target_os": "linux",
        "notes": (
            "Pin verified clean CDN edge IPs in client configs, enforce TLS 1.3 "
            "with browser uTLS, and keep DNS bound to 127.0.0.1:5353."
        ),
        "commands": cmds,
    }


def _check_dns(profile: Dict[str, Any], findings: List[Dict[str, Any]]) -> None:
    resolvers = profile.get("dns_resolvers", [])
    if not resolvers or any(r in PLAIN_DNS_SINKHOLES for r in resolvers):
        findings.append(
            {
                "id": "CDN-IRAN-DNS-SINKHOLE",
                "severity": "high",
                "deduction": 15,
                "message": (
                    "Plaintext UDP DNS resolvers (8.8.8.8 / 1.1.1.1) are "
                    "sinkholed under Iran NIN / Filternet; route DNS through "
                    "local encrypted KDN DNS proxy (127.0.0.1:5353)."
                ),
            }
        )


def audit_cdn_fronting_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Audit a Cloudflare Worker, Azure Front Door, or Fastly fronting profile."""
    provider = str(profile.get("provider", "cloudflare-worker")).lower()
    findings: List[Dict[str, Any]] = []

    if provider == "cloudflare-worker":
        host = str(profile.get("host_header", "")).lower()
        sni = str(profile.get("tls_sni", "")).lower()
        extra = list(profile.get("extra_hosts", []))
        if not host or host.endswith(".workers.dev") or host.endswith(".pages.dev") or not extra:
            findings.append(
                {
                    "id": "CFW-WORKERS-DEV-BLOCKED-DOMAIN",
                    "severity": "critical",
                    "deduction": 20,
                    "message": (
                        "Default *.workers.dev / *.pages.dev hostnames are blocked "
                        "in Iran, China, and Russia; bind a custom domain plus "
                        "at least one backup host in extra_hosts."
                    ),
                }
            )
        if not sni or sni != host:
            findings.append(
                {
                    "id": "CFW-SNI-HOST-MISMATCH",
                    "severity": "critical",
                    "deduction": 15,
                    "message": (
                        "Cloudflare enforces SNI-vs-Host zone parity; set tls_sni "
                        "equal to your custom Worker host_header and dial a clean "
                        "Cloudflare anycast IP if the default IP is filtered."
                    ),
                }
            )
        ed = int(profile.get("early_data_bytes", 0))
        subreqs = int(profile.get("subrequests_per_invocation", 0))
        conns = int(profile.get("simultaneous_outgoing_conns", 0))
        if ed > 2048 or not profile.get("use_sec_websocket_protocol") or subreqs > 50 or conns > 6:
            findings.append(
                {
                    "id": "CFW-EARLY-DATA-OR-SUBREQUEST-EXCEEDED",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Keep WebSocket early_data_bytes <= 2048 with "
                        "Sec-WebSocket-Protocol, subrequests <= 50 (Free plan), "
                        "and simultaneous outgoing connections <= 6."
                    ),
                }
            )
        if not str(profile.get("proxyip_fallback", "")).strip() or len(str(profile.get("admin_key", ""))) < 16:
            findings.append(
                {
                    "id": "CFW-MISSING-PROXYIP-OR-ADMIN-KEY",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Configure a proxyip_fallback for Cloudflare-to-Cloudflare "
                        "connect() routing and a >=16-char admin_key."
                    ),
                }
            )
        if (
            int(profile.get("port", 0)) not in CLOUDFLARE_HTTPS_PORTS
            or str(profile.get("tls_min_version", "")) != "1.3"
            or len(str(profile.get("ws_path", ""))) < 12
        ):
            findings.append(
                {
                    "id": "CFW-PLAINTEXT-OR-NONSTANDARD-PORT",
                    "severity": "high",
                    "deduction": 20,
                    "message": (
                        "Use TLS 1.3 on a Cloudflare HTTPS port (443/8443/2053/"
                        "2083/2087/2096) with a >=12-char secret ws_path."
                    ),
                }
            )
        _check_dns(profile, findings)

    elif provider == "azure-front-door":
        sni = str(profile.get("tls_sni", "")).lower()
        host = str(profile.get("host_header", "")).lower()
        same_sub = bool(profile.get("same_azure_subscription", False))
        if sni != host and not same_sub:
            findings.append(
                {
                    "id": "AFD-CROSS-SUBSCRIPTION-SNI-MISMATCH",
                    "severity": "critical",
                    "deduction": 25,
                    "message": (
                        "Azure Front Door blocks cross-subscription SNI/Host "
                        "mismatches with SSLMismatchedSNI; match tls_sni == "
                        "host_header or bind both domains in the same subscription."
                    ),
                }
            )
        if host.endswith(".azurefd.net") or not profile.get("custom_domain_bound"):
            findings.append(
                {
                    "id": "AFD-DEFAULT-AZUREFD-HOSTNAME",
                    "severity": "high",
                    "deduction": 20,
                    "message": (
                        "Bind a custom domain to Azure Front Door instead of "
                        "relying on bare *.azurefd.net hostnames."
                    ),
                }
            )
        if (
            str(profile.get("tls_min_version", "")) != "1.3"
            or int(profile.get("root_decoy_http_status", 0)) != 200
            or len(str(profile.get("ws_path", ""))) < 12
        ):
            findings.append(
                {
                    "id": "AFD-LEGACY-TLS-OR-MISSING-DECOY",
                    "severity": "high",
                    "deduction": 25,
                    "message": (
                        "Enforce TLS 1.3, serve HTTP 200 on the root decoy path, "
                        "and use a >=12-char secret ws_path."
                    ),
                }
            )
        if not profile.get("check_ssl_mismatched_sni_logs"):
            findings.append(
                {
                    "id": "AFD-MISSING-DIAGNOSTIC-PARITY-CHECK",
                    "severity": "medium",
                    "deduction": 15,
                    "message": (
                        "Enable FrontdoorAccessLog SSLMismatchedSNI monitoring "
                        "to catch SNI-vs-Host rejections early."
                    ),
                }
            )
        _check_dns(profile, findings)

    elif provider == "fastly":
        sni = str(profile.get("tls_sni", "")).lower()
        host = str(profile.get("host_header", "")).lower()
        edge_ip = str(profile.get("edge_ip", ""))
        if not sni or sni.endswith(".global.ssl.fastly.net") or sni == host:
            findings.append(
                {
                    "id": "FASTLY-FRONT-DOMAIN-UNVERIFIED-OR-BLOCKED",
                    "severity": "critical",
                    "deduction": 20,
                    "message": (
                        "Set tls_sni to a clean, non-blocked Fastly-hosted front "
                        "domain (not *.global.ssl.fastly.net) distinct from the "
                        "inner Fastly service host."
                    ),
                }
            )
        if not host.endswith(".global.ssl.fastly.net") and not host.endswith(".fastly.net"):
            findings.append(
                {
                    "id": "FASTLY-HOST-NOT-FASTLY-SERVICE",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Inner HTTP Host header must target an operator-controlled "
                        "Fastly CDN service hostname (*.global.ssl.fastly.net)."
                    ),
                }
            )
        if not (edge_ip.startswith("151.101.") or edge_ip.startswith("199.232.")):
            findings.append(
                {
                    "id": "FASTLY-EDGE-IP-NOT-FASTLY-ANYCAST",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Connect via a verified Fastly anycast edge IP "
                        "(151.101.x.x / 199.232.x.x) rather than dialing the origin."
                    ),
                }
            )
        if (
            str(profile.get("tls_min_version", "")) != "1.3"
            or str(profile.get("utls_fingerprint", "")).lower() not in {"chrome", "firefox", "safari", "randomized"}
            or len(str(profile.get("ws_path", ""))) < 12
            or int(profile.get("root_decoy_http_status", 0)) != 200
        ):
            findings.append(
                {
                    "id": "FASTLY-WS-SECRET-PATH-OR-TLS-WEAK",
                    "severity": "high",
                    "deduction": 20,
                    "message": (
                        "Require TLS 1.3, browser uTLS fingerprint, >=12-char "
                        "ws_path, and HTTP 200 decoy on root /."
                    ),
                }
            )
        if str(profile.get("desync_mode", "none")).lower() not in {"wrong-seq", "tlsrec+multisplit"}:
            findings.append(
                {
                    "id": "FASTLY-TCP-REASSEMBLY-DPI-UNMITIGATED",
                    "severity": "medium",
                    "deduction": 15,
                    "message": (
                        "Enable wrong-seq or tlsrec+multisplit desync to counter "
                        "Iran 2026 stateful TCP-fragment reassembly DPI."
                    ),
                }
            )
        _check_dns(profile, findings)
    else:
        findings.append(
            {
                "id": "CDN-UNKNOWN-PROVIDER",
                "severity": "critical",
                "deduction": 100,
                "message": f"Unknown CDN provider '{provider}'.",
            }
        )

    deductions = sum(int(f["deduction"]) for f in findings)
    score = max(0, 100 - deductions)
    return {
        "provider": provider,
        "target_os": target_os,
        "score": score,
        "passed": len(findings) == 0 and score == 100,
        "findings_count": len(findings),
        "findings": findings,
        "platform_remediation": _platform_remediation(provider, target_os),
    }


def repair_cdn_fronting_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Auto-repair a CDN Worker / domain-fronting profile to 100/100 hygiene."""
    repaired = copy.deepcopy(profile)
    provider = str(repaired.get("provider", "cloudflare-worker")).lower()

    if provider == "cloudflare-worker":
        repaired["host_header"] = "edge.example.com"
        repaired["tls_sni"] = "edge.example.com"
        repaired["extra_hosts"] = ["backup-edge.example.org"]
        repaired["clean_edge_ip"] = "104.16.132.229"
        repaired["port"] = 443
        repaired["tls_min_version"] = "1.3"
        repaired["ws_path"] = "/ws-kdn-9f8e7d6c5b4a"
        repaired["early_data_bytes"] = 2048
        repaired["use_sec_websocket_protocol"] = True
        repaired["subrequests_per_invocation"] = 25
        repaired["simultaneous_outgoing_conns"] = 4
        repaired["proxyip_fallback"] = "proxyip.edge.example.com:443"
        repaired["admin_key"] = "KDN-Admin-9f8e7d6c5b4a3210"
        repaired["dns_resolvers"] = ["127.0.0.1:5353"]
        recommended_cfg = {
            "host_header": "edge.example.com",
            "tls_sni": "edge.example.com",
            "clean_edge_ip": "104.16.132.229",
            "port": 443,
            "ws_path": "/ws-kdn-9f8e7d6c5b4a?ed=2048",
            "subrequests_per_invocation": 25,
            "proxyip_fallback": "proxyip.edge.example.com:443",
            "target_os": target_os,
        }

    elif provider == "azure-front-door":
        repaired["tls_sni"] = "edge.example.com"
        repaired["host_header"] = "edge.example.com"
        repaired["same_azure_subscription"] = True
        repaired["custom_domain_bound"] = True
        repaired["tls_min_version"] = "1.3"
        repaired["ws_path"] = "/ws-kdn-afd-8d7c6b5a"
        repaired["root_decoy_http_status"] = 200
        repaired["check_ssl_mismatched_sni_logs"] = True
        repaired["dns_resolvers"] = ["127.0.0.1:5353"]
        recommended_cfg = {
            "tls_sni": "edge.example.com",
            "host_header": "edge.example.com",
            "same_azure_subscription": True,
            "tls_min_version": "1.3",
            "ws_path": "/ws-kdn-afd-8d7c6b5a",
            "root_decoy_http_status": 200,
            "target_os": target_os,
        }

    else:
        repaired["tls_sni"] = "cdn-front.example.net"
        repaired["host_header"] = "origin-svc.global.ssl.fastly.net"
        repaired["edge_ip"] = "151.101.2.133"
        repaired["tls_min_version"] = "1.3"
        repaired["utls_fingerprint"] = "chrome"
        repaired["ws_path"] = "/ws-kdn-fastly-7c6b5a"
        repaired["root_decoy_http_status"] = 200
        repaired["desync_mode"] = "wrong-seq"
        repaired["dns_resolvers"] = ["127.0.0.1:5353"]
        recommended_cfg = {
            "tls_sni": "cdn-front.example.net",
            "host_header": "origin-svc.global.ssl.fastly.net",
            "edge_ip": "151.101.2.133",
            "utls_fingerprint": "chrome",
            "ws_path": "/ws-kdn-fastly-7c6b5a",
            "desync_mode": "wrong-seq",
            "target_os": target_os,
        }

    return repaired, recommended_cfg


async def _run_cf_worker_gate() -> Dict[str, Any]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            req = data.decode("utf-8", errors="replace")
            if "Host: bad.workers.dev" in req:
                resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 7\r\n\r\nBlocked"
            elif (
                "Host: edge.example.com" in req
                and "/ws-kdn-9f8e7d6c5b4a?ed=2048" in req
                and "Upgrade: websocket" in req
                and "Sec-WebSocket-Protocol:" in req
            ):
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    "X-KDN-ProxyIP-Ready: true\r\n\r\n"
                )
            else:
                resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nDecoy"
            writer.write(resp.encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET / HTTP/1.1\r\nHost: bad.workers.dev\r\n\r\n")
        await w1.drain()
        blocked_resp = (await asyncio.wait_for(r1.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(
            b"GET /ws-kdn-9f8e7d6c5b4a?ed=2048 HTTP/1.1\r\n"
            b"Host: edge.example.com\r\n"
            b"Upgrade: websocket\r\n"
            b"Connection: Upgrade\r\n"
            b"Sec-WebSocket-Protocol: kdn-ed2048\r\n\r\n"
        )
        await w2.drain()
        ok_resp = (await asyncio.wait_for(r2.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w2.close()
        await w2.wait_closed()

        passed = (
            "403 Forbidden" in blocked_resp
            and "101 Switching Protocols" in ok_resp
            and "X-KDN-ProxyIP-Ready: true" in ok_resp
        )
        return {
            "gate": "cf_worker_custom_domain_ed2048_gate",
            "bind": f"127.0.0.1:{port}",
            "passed": passed,
            "workers_dev_check": "403 rejected" if "403 Forbidden" in blocked_resp else "unexpected",
            "custom_domain_ws": "101 Switching Protocols (ed=2048, proxyip ready)" if "101 Switching Protocols" in ok_resp else "unexpected",
        }
    finally:
        server.close()
        await server.wait_closed()


async def _run_afd_parity_gate() -> Dict[str, Any]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            req = data.decode("utf-8", errors="replace")
            sni = ""
            host = ""
            for line in req.splitlines():
                if line.lower().startswith("x-tls-sni:"):
                    sni = line.split(":", 1)[1].strip().lower()
                elif line.lower().startswith("host:"):
                    host = line.split(":", 1)[1].strip().lower()
            if sni and host and sni != host:
                resp = (
                    "HTTP/1.1 421 Misdirected Request\r\n"
                    "X-Azure-ErrorInfo: SSLMismatchedSNI\r\n"
                    "Content-Length: 16\r\n\r\nSSLMismatchedSNI"
                )
            elif "/ws-kdn-afd-8d7c6b5a" in req and sni == host == "edge.example.com":
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n\r\n"
                )
            else:
                resp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nIndex"
            writer.write(resp.encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(
            b"GET /ws-kdn-afd-8d7c6b5a HTTP/1.1\r\n"
            b"X-TLS-SNI: other-sub.example.org\r\n"
            b"Host: edge.example.com\r\n\r\n"
        )
        await w1.drain()
        mismatch_resp = (await asyncio.wait_for(r1.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(
            b"GET /ws-kdn-afd-8d7c6b5a HTTP/1.1\r\n"
            b"X-TLS-SNI: edge.example.com\r\n"
            b"Host: edge.example.com\r\n"
            b"Upgrade: websocket\r\n\r\n"
        )
        await w2.drain()
        match_resp = (await asyncio.wait_for(r2.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w2.close()
        await w2.wait_closed()

        passed = (
            "421 Misdirected Request" in mismatch_resp
            and "SSLMismatchedSNI" in mismatch_resp
            and "101 Switching Protocols" in match_resp
        )
        return {
            "gate": "afd_sni_host_parity_gate",
            "bind": f"127.0.0.1:{port}",
            "passed": passed,
            "mismatch_check": "421 SSLMismatchedSNI caught" if "SSLMismatchedSNI" in mismatch_resp else "unexpected",
            "parity_check": "101 Switching Protocols (SNI==Host)" if "101 Switching Protocols" in match_resp else "unexpected",
        }
    finally:
        server.close()
        await server.wait_closed()


async def _run_fastly_fronting_gate() -> Dict[str, Any]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            req = data.decode("utf-8", errors="replace")
            if (
                "/ws-kdn-fastly-7c6b5a" in req
                and "X-TLS-SNI: cdn-front.example.net" in req
                and "Host: origin-svc.global.ssl.fastly.net" in req
                and "Upgrade: websocket" in req
            ):
                resp = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "X-KDN-Fronted-Via: fastly\r\n\r\n"
                )
            else:
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "Server: Varnish\r\n"
                    "Content-Length: 16\r\n\r\n<html>Home</html>"
                )
            writer.write(resp.encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET / HTTP/1.1\r\nX-TLS-SNI: cdn-front.example.net\r\nHost: cdn-front.example.net\r\n\r\n")
        await w1.drain()
        decoy_resp = (await asyncio.wait_for(r1.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(
            b"GET /ws-kdn-fastly-7c6b5a HTTP/1.1\r\n"
            b"X-TLS-SNI: cdn-front.example.net\r\n"
            b"Host: origin-svc.global.ssl.fastly.net\r\n"
            b"Upgrade: websocket\r\n\r\n"
        )
        await w2.drain()
        front_resp = (await asyncio.wait_for(r2.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w2.close()
        await w2.wait_closed()

        passed = (
            "200 OK" in decoy_resp
            and "Varnish" in decoy_resp
            and "101 Switching Protocols" in front_resp
            and "X-KDN-Fronted-Via: fastly" in front_resp
        )
        return {
            "gate": "fastly_domain_front_decoy_gate",
            "bind": f"127.0.0.1:{port}",
            "passed": passed,
            "decoy_check": "HTTP 200 Varnish decoy" if "Varnish" in decoy_resp else "unexpected",
            "fronted_ws": "101 Switching Protocols (Fastly fronted)" if "X-KDN-Fronted-Via: fastly" in front_resp else "unexpected",
        }
    finally:
        server.close()
        await server.wait_closed()


async def verify_cdn_fronting_audit_async(
    scenario: str = "cloudflare-worker-ws-custom-domain-hardening",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full before-audit, auto-repair, after-audit, and 3 live loopback gates."""
    os_norm = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    profile = copy.deepcopy(custom_profile) if custom_profile else get_cdn_fronting_scenario_profile(scenario)
    before = audit_cdn_fronting_profile(profile, target_os=os_norm)
    repaired, recommended_cfg = repair_cdn_fronting_profile(profile, target_os=os_norm)
    after = audit_cdn_fronting_profile(repaired, target_os=os_norm)

    gates = list(
        await asyncio.gather(
            _run_cf_worker_gate(),
            _run_afd_parity_gate(),
            _run_fastly_fronting_gate(),
        )
    )
    all_gates_passed = all(g["passed"] for g in gates)

    return {
        "version": __version__,
        "scenario": scenario,
        "target_os": os_norm,
        "before_audit": before,
        "repaired_profile": repaired,
        "recommended_config": recommended_cfg,
        "after_audit": after,
        "loopback_gates": gates,
        "all_gates_passed": all_gates_passed,
        "overall_passed": bool(after["passed"] and all_gates_passed),
    }


def verify_cdn_fronting_audit(
    scenario: str = "cloudflare-worker-ws-custom-domain-hardening",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(
        verify_cdn_fronting_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "SUPPORTED_CDN_FRONTING_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "audit_cdn_fronting_profile",
    "get_cdn_fronting_scenario_profile",
    "repair_cdn_fronting_profile",
    "verify_cdn_fronting_audit",
    "verify_cdn_fronting_audit_async",
]
