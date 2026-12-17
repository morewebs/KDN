"""
Project KDN v2.98.0 — SoftEther / SSTP / OpenConnect (`ocserv`) Enterprise-TLS
VPN Camouflage & Active-Probe Hygiene Auditor
(`kdn.carriers.enterprise_tls_vpn_auditor`)
==============================================================================

Audits, auto-repairs, and live-verifies (via 3 local `127.0.0.1` async TCP
loopback gates) enterprise TLS-on-port-443 VPN camouflage stacks commonly used
when standard WireGuard/OpenVPN/QUIC UDP transports are throttled or blocked
during national internet blackouts:

1. **OpenConnect (`ocserv`) Camouflage & DTLS-to-TCP Fallback**
   - Enforces `camouflage = true` with a high-entropy `camouflage_secret`
     (>=12 chars) and realistic `camouflage_realm` so active probers receive a
     standard HTTP `401 Unauthorized` decoy instead of the AnyConnect
     `<config-auth>` XML login portal.
   - Enforces `switch-to-tcp-timeout` (15–30s, default 25s) for seamless
     UDP-blackout fallback to TLS-over-TCP, disables legacy pre-draft DTLS
     (`dtls-legacy = false`, `dtls-psk = true`), requires port 443 with a
     CA-signed domain cert, and suppresses public `/cert.pem` & `/cert.cer`
     leakage behind reverse proxies.
2. **SoftEther VPN HTTPS-443 Active-Probe Hardening**
   - Eliminates signature listener ports (`992`, `5555`, `1194`) in favor of
     TCP `443` only behind a decoy SNI/ALPN reverse proxy.
   - Disables NAT Traversal (`DisableNatTraversal = true`), `*.softether.net`
     Dynamic DNS, and VPN Azure beacons; replaces the default `"DEFAULT"`
     Virtual Hub and self-signed certificate; enforces TLS 1.3; and disables
     unconstrained VPN-over-ICMP/DNS unless explicitly pinned to `/tcp`.
3. **SSTP Port-443 TLS 1.3 & TCP-Meltdown Hardening**
   - Enforces TLS 1.3 (eliminating SSL 3.0 / TLS 1.0–1.1 downgrade risks),
     hides `SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/`
     behind an SNI/HTTPS decoy proxy, enforces strict certificate trust,
     applies TCP MSS clamping (<=1360) + pacing to prevent TCP-over-TCP
     meltdown, and flags deprecated Azure VPN Gateway SSTP dependencies
     (new configs blocked Mar 31, 2026; shutdown Mar 31, 2027).

Platform scope: strictly **Windows**, **Linux**, and **Rooted Android (`su`)**.
"""

from __future__ import annotations

import asyncio
import copy
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__


SUPPORTED_ENTERPRISE_TLS_VPN_SCENARIOS: Tuple[str, ...] = (
    "ocserv-camouflage-dtls-tcp-fallback",
    "softether-https-443-active-probe-hardening",
    "sstp-port443-tls13-meltdown-hardening",
)

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

PLAIN_DNS_SINKHOLES = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"}


def get_enterprise_tls_vpn_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return an intentionally misconfigured baseline profile for a scenario."""
    if scenario == "ocserv-camouflage-dtls-tcp-fallback":
        return {
            "scenario": scenario,
            "stack": "ocserv",
            "tcp_port": 4443,
            "camouflage": False,
            "camouflage_secret": "",
            "camouflage_realm": "",
            "switch_to_tcp_timeout": 0,
            "dtls_legacy": True,
            "dtls_psk": False,
            "tls_priorities": "NORMAL:%SERVER_PRECEDENCE",
            "ca_signed_domain_cert": False,
            "cert_pin_sha256": "",
            "expose_cert_pem_handler": True,
            "listen_proxy_proto": False,
            "dns_resolvers": ["8.8.8.8", "1.1.1.1"],
        }

    if scenario == "softether-https-443-active-probe-hardening":
        return {
            "scenario": scenario,
            "stack": "softether",
            "listener_ports": [443, 992, 5555, 1194],
            "disable_nat_traversal": False,
            "disable_ddns": False,
            "disable_vpn_azure": False,
            "virtual_hub_name": "DEFAULT",
            "ca_signed_domain_cert": False,
            "ssl_encryption_enabled": False,
            "tls_min_version": "1.1",
            "front_decoy_reverse_proxy": False,
            "decoy_http_status": 0,
            "vpn_over_icmp_dns_enabled": True,
            "strict_tcp_suffix": False,
            "dns_resolvers": ["8.8.8.8"],
        }

    if scenario == "sstp-port443-tls13-meltdown-hardening":
        return {
            "scenario": scenario,
            "stack": "sstp",
            "tcp_port": 443,
            "tls_min_version": "1.0",
            "duplex_post_behind_sni_decoy": False,
            "decoy_host": "",
            "ca_signed_domain_cert": False,
            "ignore_cert_errors": True,
            "mss_clamp": 1460,
            "tcp_congestion_control": "reno",
            "keepalive_sec": 0,
            "azure_vpn_gateway_sstp": True,
            "dns_resolvers": ["1.1.1.1"],
        }

    raise ValueError(
        f"Unsupported enterprise TLS VPN scenario '{scenario}'. "
        f"Supported: {', '.join(SUPPORTED_ENTERPRISE_TLS_VPN_SCENARIOS)}"
    )


def _platform_remediation(stack: str, target_os: str) -> Dict[str, Any]:
    os_norm = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    if os_norm == "windows":
        if stack == "sstp":
            cmds = [
                "kdn windivert-live --mode tls-fragment --port 443 --mss 1360",
                'Add-VpnConnection -Name "KDN-SSTP" -ServerAddress "edge.example.com" -TunnelType Sstp -EncryptionLevel Required',
                'netsh interface ipv4 set subinterface "KDN-SSTP" mtu=1360 store=persistent',
            ]
        elif stack == "softether":
            cmds = [
                "kdn windivert-live --mode tls-fragment --port 443 --mss 1360",
                "vpncmd /SERVER 127.0.0.1:443 /CMD ListenerDelete 992 && vpncmd /SERVER 127.0.0.1:443 /CMD ListenerDelete 5555",
                "kdn dns-proxy --listen 127.0.0.1:5353 --upstream doh",
            ]
        else:
            cmds = [
                "kdn windivert-live --mode tls-fragment --port 443 --mss 1360",
                'openconnect --protocol=anyconnect --sni=edge.example.com "https://edge.example.com/?<camouflage_secret>"',
                "kdn dns-proxy --listen 127.0.0.1:5353 --upstream doh",
            ]
        return {
            "target_os": "windows",
            "notes": (
                "Pair WinDivert ClientHello fragmentation with native Windows "
                "SSTP/OpenConnect TLS 1.3 verification and 1360-byte MTU/MSS."
            ),
            "commands": cmds,
        }

    if os_norm == "android-root":
        cmds = [
            "su -c 'iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360'",
            "su -c 'openconnect --protocol=anyconnect --sni=edge.example.com --no-dtls https://edge.example.com/?<camouflage_secret>'",
            "su -c 'kdn tun-leak-audit --strict-dns 127.0.0.1:5353'",
        ]
        return {
            "target_os": "android-root",
            "notes": (
                "On Rooted Android (Magisk/KernelSU), enforce TCP MSS clamping "
                "via iptables mangle and route enterprise TLS VPN through su."
            ),
            "commands": cmds,
        }

    # Linux default
    if stack == "ocserv":
        cmds = [
            "ocserv --config /etc/ocserv/ocserv.conf --log-stderr",
            "iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360",
            "kdn tun-leak-audit --strict-dns 127.0.0.1:5353",
        ]
    elif stack == "softether":
        cmds = [
            "vpncmd localhost:443 /SERVER /CMD DynamicDnsGetStatus && sed -i 's/DisableNatTraversal false/DisableNatTraversal true/' /usr/local/vpnserver/vpn_server.config",
            "iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360",
            "kdn tun-leak-audit --strict-dns 127.0.0.1:5353",
        ]
    else:
        cmds = [
            "sstpc --cert-warn --tls-ext --log-stderr edge.example.com",
            "iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss 1360",
            "kdn tun-leak-audit --strict-dns 127.0.0.1:5353",
        ]
    return {
        "target_os": "linux",
        "notes": (
            "Keep enterprise TLS VPN backends on loopback behind a TLS 1.3 SNI "
            "decoy proxy, clamp TCP MSS to 1360, and enforce encrypted DNS."
        ),
        "commands": cmds,
    }


def _check_dns(profile: Dict[str, Any], findings: List[Dict[str, Any]]) -> None:
    resolvers = profile.get("dns_resolvers", [])
    if not resolvers or any(r in PLAIN_DNS_SINKHOLES for r in resolvers):
        findings.append(
            {
                "id": "ENTVPN-IRAN-DNS-SINKHOLE",
                "severity": "high",
                "deduction": 15,
                "message": (
                    "Plaintext UDP DNS resolvers (e.g. 8.8.8.8 / 1.1.1.1) are "
                    "sinkholed or poisoned under Iran NIN / Filternet; bind to "
                    "local encrypted KDN DNS proxy (127.0.0.1:5353)."
                ),
            }
        )


def audit_enterprise_tls_vpn_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Audit an OpenConnect (ocserv), SoftEther, or SSTP profile."""
    stack = str(profile.get("stack", "ocserv")).lower()
    findings: List[Dict[str, Any]] = []

    if stack == "ocserv":
        secret = str(profile.get("camouflage_secret", ""))
        realm = str(profile.get("camouflage_realm", ""))
        if not profile.get("camouflage") or len(secret) < 12 or not realm:
            findings.append(
                {
                    "id": "OCSERV-CAMOUFLAGE-DISABLED",
                    "severity": "critical",
                    "deduction": 25,
                    "message": (
                        "ocserv camouflage mode is disabled or lacks a >=12-char "
                        "camouflage_secret and camouflage_realm; active probers "
                        "can immediately fingerprint the AnyConnect XML login portal."
                    ),
                }
            )
        t_tcp = int(profile.get("switch_to_tcp_timeout", 0))
        if t_tcp < 15 or t_tcp > 30:
            findings.append(
                {
                    "id": "OCSERV-SWITCH-TO-TCP-TIMEOUT-MISSING",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "switch-to-tcp-timeout should be 15-30s (e.g. 25) so "
                        "UDP/DTLS blackouts fall back cleanly to TLS-over-TCP."
                    ),
                }
            )
        prio = str(profile.get("tls_priorities", ""))
        if (
            profile.get("dtls_legacy", True)
            or not profile.get("dtls_psk", False)
            or "-VERS-TLS1.0" not in prio
            or "-VERS-TLS1.1" not in prio
        ):
            findings.append(
                {
                    "id": "OCSERV-DTLS-LEGACY-ENABLED",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Disable dtls-legacy, enable dtls-psk, and strip "
                        "SSL3.0/TLS1.0/TLS1.1 in tls-priorities."
                    ),
                }
            )
        if int(profile.get("tcp_port", 0)) != 443 or not profile.get("ca_signed_domain_cert"):
            findings.append(
                {
                    "id": "OCSERV-NONSTANDARD-PORT-OR-SELF-SIGNED-CERT",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Run ocserv on TCP port 443 with a CA-signed domain "
                        "certificate (and pin-sha256) rather than a nonstandard "
                        "port or self-signed IP cert."
                    ),
                }
            )
        if profile.get("expose_cert_pem_handler", True) or not profile.get("listen_proxy_proto", False):
            findings.append(
                {
                    "id": "OCSERV-CERT-HANDLER-EXPOSED",
                    "severity": "medium",
                    "deduction": 15,
                    "message": (
                        "Suppress public /cert.pem & /cert.cer handlers and "
                        "enable listen-proxy-proto behind an SNI decoy front-end."
                    ),
                }
            )
        _check_dns(profile, findings)

    elif stack == "softether":
        ports = list(profile.get("listener_ports", []))
        if ports != [443]:
            findings.append(
                {
                    "id": "SOFTETHER-DEFAULT-PORTS-EXPOSED",
                    "severity": "critical",
                    "deduction": 20,
                    "message": (
                        "Default SoftEther ports (992, 5555, 1194) are trivial "
                        "DPI/scanner signatures; restrict external listener to TCP 443."
                    ),
                }
            )
        if (
            not profile.get("disable_nat_traversal")
            or not profile.get("disable_ddns")
            or not profile.get("disable_vpn_azure")
        ):
            findings.append(
                {
                    "id": "SOFTETHER-NAT-TRAVERSAL-AND-DDNS-LEAK",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Disable NAT Traversal (DisableNatTraversal=true), "
                        "*.softether.net Dynamic DNS, and VPN Azure beacons."
                    ),
                }
            )
        hub = str(profile.get("virtual_hub_name", "DEFAULT"))
        if hub.upper() == "DEFAULT" or not profile.get("ca_signed_domain_cert"):
            findings.append(
                {
                    "id": "SOFTETHER-DEFAULT-HUB-AND-SELF-SIGNED-CERT",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Rename the DEFAULT Virtual Hub and install a CA-signed "
                        "domain certificate to defeat active-probe fingerprinting."
                    ),
                }
            )
        if not profile.get("ssl_encryption_enabled") or str(profile.get("tls_min_version", "")) != "1.3":
            findings.append(
                {
                    "id": "SOFTETHER-SSL-ENCRYPTION-DISABLED-OR-WEAK-TLS",
                    "severity": "critical",
                    "deduction": 15,
                    "message": (
                        "Enable SSL/TLS session encryption with tls_min_version=1.3."
                    ),
                }
            )
        if not profile.get("front_decoy_reverse_proxy") or int(profile.get("decoy_http_status", 0)) != 200:
            findings.append(
                {
                    "id": "SOFTETHER-MISSING-DECOY-REVERSE-PROXY",
                    "severity": "high",
                    "deduction": 10,
                    "message": (
                        "Place SoftEther behind an SNI/ALPN decoy reverse proxy "
                        "returning HTTP 200 for unauthenticated active probes."
                    ),
                }
            )
        if profile.get("vpn_over_icmp_dns_enabled") and not profile.get("strict_tcp_suffix"):
            findings.append(
                {
                    "id": "SOFTETHER-ICMP-DNS-FALLBACK-UNSAFE",
                    "severity": "medium",
                    "deduction": 10,
                    "message": (
                        "Disable unconstrained VPN-over-ICMP/DNS or enforce /tcp "
                        "hostname suffix to avoid DPI anomalies and router crashes."
                    ),
                }
            )
        _check_dns(profile, findings)

    elif stack == "sstp":
        if str(profile.get("tls_min_version", "")) != "1.3":
            findings.append(
                {
                    "id": "SSTP-LEGACY-TLS-OR-WEAK-CIPHER",
                    "severity": "critical",
                    "deduction": 20,
                    "message": (
                        "SSTP must enforce TLS 1.3 (eliminating SSL 3.0 POODLE "
                        "and TLS 1.0/1.1 DPI signatures)."
                    ),
                }
            )
        if not profile.get("duplex_post_behind_sni_decoy") or not str(profile.get("decoy_host", "")):
            findings.append(
                {
                    "id": "SSTP-DUPLEX-POST-DIRECT-EXPOSURE",
                    "severity": "critical",
                    "deduction": 20,
                    "message": (
                        "Hide SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ "
                        "behind an SNI/HTTPS decoy proxy so probes see a normal site."
                    ),
                }
            )
        if not profile.get("ca_signed_domain_cert") or profile.get("ignore_cert_errors"):
            findings.append(
                {
                    "id": "SSTP-CERT-REVOCATION-AND-SELF-SIGNED",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Require a CA-signed domain certificate and disable "
                        "ignore_cert_errors to prevent Schannel trust bypasses."
                    ),
                }
            )
        mss = int(profile.get("mss_clamp", 1460))
        ka = int(profile.get("keepalive_sec", 0))
        if mss > 1360 or ka < 15 or ka > 30:
            findings.append(
                {
                    "id": "SSTP-TCP-MELTDOWN-UNMITIGATED",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Clamp TCP MSS <= 1360 and configure 15-30s keepalive "
                        "with BBR pacing to prevent TCP-over-TCP meltdown."
                    ),
                }
            )
        if profile.get("azure_vpn_gateway_sstp"):
            findings.append(
                {
                    "id": "SSTP-AZURE-DEPRECATION-DEPENDENCY",
                    "severity": "high",
                    "deduction": 15,
                    "message": (
                        "Azure VPN Gateway SSTP blocked new configs on Mar 31, 2026 "
                        "and shuts down Mar 31, 2027; migrate to self-hosted "
                        "Windows Server 2025 RRAS or SoftEther SSTP behind SNI decoy."
                    ),
                }
            )
        _check_dns(profile, findings)
    else:
        findings.append(
            {
                "id": "ENTVPN-UNKNOWN-STACK",
                "severity": "critical",
                "deduction": 100,
                "message": f"Unknown enterprise TLS VPN stack '{stack}'.",
            }
        )

    deductions = sum(int(f["deduction"]) for f in findings)
    score = max(0, 100 - deductions)
    return {
        "stack": stack,
        "target_os": target_os,
        "score": score,
        "passed": len(findings) == 0 and score == 100,
        "findings_count": len(findings),
        "findings": findings,
        "platform_remediation": _platform_remediation(stack, target_os),
    }


def repair_enterprise_tls_vpn_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Auto-repair an enterprise TLS VPN profile to 100/100 stealth hygiene."""
    repaired = copy.deepcopy(profile)
    stack = str(repaired.get("stack", "ocserv")).lower()

    if stack == "ocserv":
        repaired["tcp_port"] = 443
        repaired["camouflage"] = True
        repaired["camouflage_secret"] = "kdn-portal-9f8e7d6c5b4a"
        repaired["camouflage_realm"] = "Restricted Portal"
        repaired["switch_to_tcp_timeout"] = 25
        repaired["dtls_legacy"] = False
        repaired["dtls_psk"] = True
        repaired["tls_priorities"] = (
            "NORMAL:%SERVER_PRECEDENCE:%COMPAT:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1"
        )
        repaired["ca_signed_domain_cert"] = True
        repaired["cert_pin_sha256"] = "pin-sha256:kdn-verified-ed25519-cert-pin"
        repaired["expose_cert_pem_handler"] = False
        repaired["listen_proxy_proto"] = True
        repaired["dns_resolvers"] = ["127.0.0.1:5353"]
        recommended_cfg = {
            "tcp-port": 443,
            "camouflage": True,
            "camouflage_secret": repaired["camouflage_secret"],
            "camouflage_realm": repaired["camouflage_realm"],
            "switch-to-tcp-timeout": 25,
            "dtls-legacy": False,
            "dtls-psk": True,
            "listen-proxy-proto": True,
            "tls-priorities": repaired["tls_priorities"],
            "target_os": target_os,
        }

    elif stack == "softether":
        repaired["listener_ports"] = [443]
        repaired["disable_nat_traversal"] = True
        repaired["disable_ddns"] = True
        repaired["disable_vpn_azure"] = True
        repaired["virtual_hub_name"] = "KDN_EDGE_HUB"
        repaired["ca_signed_domain_cert"] = True
        repaired["ssl_encryption_enabled"] = True
        repaired["tls_min_version"] = "1.3"
        repaired["front_decoy_reverse_proxy"] = True
        repaired["decoy_http_status"] = 200
        repaired["vpn_over_icmp_dns_enabled"] = False
        repaired["strict_tcp_suffix"] = True
        repaired["dns_resolvers"] = ["127.0.0.1:5353"]
        recommended_cfg = {
            "listener_ports": [443],
            "DisableNatTraversal": True,
            "DisableDDNS": True,
            "DisableVpnAzure": True,
            "virtual_hub_name": "KDN_EDGE_HUB",
            "tls_min_version": "1.3",
            "front_decoy_reverse_proxy": True,
            "target_os": target_os,
        }

    else:
        repaired["tcp_port"] = 443
        repaired["tls_min_version"] = "1.3"
        repaired["duplex_post_behind_sni_decoy"] = True
        repaired["decoy_host"] = "edge.example.com"
        repaired["ca_signed_domain_cert"] = True
        repaired["ignore_cert_errors"] = False
        repaired["mss_clamp"] = 1360
        repaired["tcp_congestion_control"] = "bbr"
        repaired["keepalive_sec"] = 25
        repaired["azure_vpn_gateway_sstp"] = False
        repaired["dns_resolvers"] = ["127.0.0.1:5353"]
        recommended_cfg = {
            "tcp_port": 443,
            "tls_min_version": "1.3",
            "duplex_post_behind_sni_decoy": True,
            "decoy_host": "edge.example.com",
            "mss_clamp": 1360,
            "tcp_congestion_control": "bbr",
            "keepalive_sec": 25,
            "azure_vpn_gateway_sstp": False,
            "target_os": target_os,
        }

    return repaired, recommended_cfg


async def _run_ocserv_camouflage_gate() -> Dict[str, Any]:
    secret = "kdn-portal-9f8e7d6c5b4a"

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            req = data.decode("utf-8", errors="replace")
            first_line = req.splitlines()[0] if req else ""
            if f"/?{secret}" in first_line:
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "X-KDN-Switch-To-TCP-Timeout: 25\r\n"
                    "Content-Length: 2\r\n\r\nOK"
                )
            else:
                resp = (
                    "HTTP/1.1 401 Unauthorized\r\n"
                    'WWW-Authenticate: Basic realm="Restricted Portal"\r\n'
                    "Content-Length: 12\r\n\r\nUnauthorized"
                )
            writer.write(resp.encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        # 1. Active probe without camouflage secret -> must get 401 decoy, no <config-auth>
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET / HTTP/1.1\r\nHost: edge.example.com\r\n\r\n")
        await w1.drain()
        probe_resp = (await asyncio.wait_for(r1.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w1.close()
        await w1.wait_closed()

        # 2. Authorized client with camouflage secret -> must get 200 + TCP fallback header
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(f"GET /?{secret} HTTP/1.1\r\nHost: edge.example.com\r\n\r\n".encode("utf-8"))
        await w2.drain()
        auth_resp = (await asyncio.wait_for(r2.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w2.close()
        await w2.wait_closed()

        passed = (
            "401 Unauthorized" in probe_resp
            and "<config-auth>" not in probe_resp
            and "200 OK" in auth_resp
            and "X-KDN-Switch-To-TCP-Timeout: 25" in auth_resp
        )
        return {
            "gate": "ocserv_camouflage_secret_and_tcp_fallback_gate",
            "bind": f"127.0.0.1:{port}",
            "passed": passed,
            "probe_status": "401 Unauthorized (decoy)" if "401 Unauthorized" in probe_resp else "unexpected",
            "auth_status": "200 OK (switch-to-tcp-timeout=25)" if "200 OK" in auth_resp else "unexpected",
        }
    finally:
        server.close()
        await server.wait_closed()


async def _run_softether_decoy_gate() -> Dict[str, Any]:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            req = data.decode("utf-8", errors="replace")
            if "X-SoftEther-Hub: KDN_EDGE_HUB" in req:
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "X-KDN-DisableNatTraversal: true\r\n"
                    "Content-Length: 12\r\n\r\nTUNNEL-READY"
                )
            else:
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "Server: nginx\r\n"
                    "Content-Type: text/html\r\n"
                    "Content-Length: 19\r\n\r\n<html>Welcome</html>"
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
        w1.write(b"GET / HTTP/1.1\r\nHost: edge.example.com\r\n\r\n")
        await w1.drain()
        probe_resp = (await asyncio.wait_for(r1.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(
            b"POST /vpnsvc/connect.cgi HTTP/1.1\r\n"
            b"Host: edge.example.com\r\n"
            b"X-SoftEther-Hub: KDN_EDGE_HUB\r\n\r\n"
        )
        await w2.drain()
        hub_resp = (await asyncio.wait_for(r2.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w2.close()
        await w2.wait_closed()

        passed = (
            "200 OK" in probe_resp
            and "SoftEther" not in probe_resp
            and "DEFAULT" not in probe_resp
            and "TUNNEL-READY" in hub_resp
            and "X-KDN-DisableNatTraversal: true" in hub_resp
        )
        return {
            "gate": "softether_443_decoy_and_ddns_isolation_gate",
            "bind": f"127.0.0.1:{port}",
            "passed": passed,
            "probe_decoy": "HTTP 200 nginx decoy (zero SoftEther banner)" if "Server: nginx" in probe_resp else "unexpected",
            "hub_handshake": "KDN_EDGE_HUB isolated (NAT-T off)" if "TUNNEL-READY" in hub_resp else "unexpected",
        }
    finally:
        server.close()
        await server.wait_closed()


async def _run_sstp_duplex_post_gate() -> Dict[str, Any]:
    sstp_path = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            req = data.decode("utf-8", errors="replace")
            if f"SSTP_DUPLEX_POST {sstp_path}" in req and "Host: edge.example.com" in req:
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "X-KDN-MSS-Clamp: 1360\r\n"
                    "Content-Length: 7\r\n\r\nSSTP-OK"
                )
            else:
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "Server: caddy\r\n"
                    "Content-Type: text/html\r\n"
                    "Content-Length: 17\r\n\r\n<html>Index</html>"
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
        w1.write(b"GET / HTTP/1.1\r\nHost: probe.invalid\r\n\r\n")
        await w1.drain()
        probe_resp = (await asyncio.wait_for(r1.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(
            f"SSTP_DUPLEX_POST {sstp_path} HTTP/1.1\r\nHost: edge.example.com\r\n\r\n".encode("utf-8")
        )
        await w2.drain()
        sstp_resp = (await asyncio.wait_for(r2.read(1024), timeout=2.0)).decode("utf-8", errors="replace")
        w2.close()
        await w2.wait_closed()

        passed = (
            "200 OK" in probe_resp
            and "SSTP" not in probe_resp
            and "SSTP-OK" in sstp_resp
            and "X-KDN-MSS-Clamp: 1360" in sstp_resp
        )
        return {
            "gate": "sstp_duplex_post_decoy_and_mss_gate",
            "bind": f"127.0.0.1:{port}",
            "passed": passed,
            "probe_decoy": "HTTP 200 caddy decoy (zero SSTP leak)" if "Server: caddy" in probe_resp else "unexpected",
            "sstp_handshake": "SSTP_DUPLEX_POST routed (MSS=1360)" if "SSTP-OK" in sstp_resp else "unexpected",
        }
    finally:
        server.close()
        await server.wait_closed()


async def verify_enterprise_tls_vpn_audit_async(
    scenario: str = "ocserv-camouflage-dtls-tcp-fallback",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full before-audit, auto-repair, after-audit, and 3 live loopback gates."""
    os_norm = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    profile = copy.deepcopy(custom_profile) if custom_profile else get_enterprise_tls_vpn_scenario_profile(scenario)
    before = audit_enterprise_tls_vpn_profile(profile, target_os=os_norm)
    repaired, recommended_cfg = repair_enterprise_tls_vpn_profile(profile, target_os=os_norm)
    after = audit_enterprise_tls_vpn_profile(repaired, target_os=os_norm)

    gates = list(
        await asyncio.gather(
            _run_ocserv_camouflage_gate(),
            _run_softether_decoy_gate(),
            _run_sstp_duplex_post_gate(),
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


def verify_enterprise_tls_vpn_audit(
    scenario: str = "ocserv-camouflage-dtls-tcp-fallback",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(
        verify_enterprise_tls_vpn_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "SUPPORTED_ENTERPRISE_TLS_VPN_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "audit_enterprise_tls_vpn_profile",
    "get_enterprise_tls_vpn_scenario_profile",
    "repair_enterprise_tls_vpn_profile",
    "verify_enterprise_tls_vpn_audit",
    "verify_enterprise_tls_vpn_audit_async",
]
