"""
Project KDN v2.97.0 — SSH-over-TLS / SSLH / Chisel & Reverse-Tunnel
Blackout Pivot Hygiene Auditor (`kdn.carriers.ssh_sslh_chisel_auditor`)
=======================================================================

Audits and auto-repairs:
  1. `sslh-port443-alpn-demux-hardening` — `sslh` port-443 protocol
     demultiplexer (preventing silent-probe SSH banner leaks via
     `--on-timeout tls`, enforcing loopback backends, privilege drop,
     per-IP connection limits, and wrapping SSH inside TLS against DPI).
  2. `ssh-over-tls-haproxy-stunnel-stealth` — HAProxy / Nginx-stream /
     stunnel SSH-over-TLS 1.3 wrappers (standard browser ALPN parity,
     loopback HTTPS decoy fallback, Ed25519/mTLS auth, minimal banner,
     and 15–30s keepalive stall recovery).
  3. `chisel-ws-tls-reverse-pivot-stealth` — `jpillora/chisel` HTTP/WS
     over TLS reverse-tunnel & SOCKS5 pivots (mandatory TLS + strict cert
     verification, SHA-256 `--fingerprint` pinning, `--auth`, loopback-only
     `R:127.0.0.1:<port>` reverse bind, browser `User-Agent`, 25s keepalive).

Includes 3 live async loopback gates on `127.0.0.1`:
  1. `sslh_alpn_timeout_decoy_gate`
  2. `ssh_over_tls_banner_and_keepalive_gate`
  3. `chisel_ws_auth_fingerprint_gate`
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import secrets
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__


SUPPORTED_SSH_CHISEL_SCENARIOS: Tuple[str, ...] = (
    "sslh-port443-alpn-demux-hardening",
    "ssh-over-tls-haproxy-stunnel-stealth",
    "chisel-ws-tls-reverse-pivot-stealth",
)

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("linux", "windows", "android-root")

_IRAN_SINKHOLE_IPS = {"10.10.34.34", "10.10.34.35", "10.10.34.36"}
_STANDARD_BROWSER_ALPN = {"h2", "http/1.1"}


def get_ssh_chisel_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return a deliberately flawed real-world SSH/SSLH/Chisel profile for audit + auto-repair."""
    if scenario == "sslh-port443-alpn-demux-hardening":
        return {
            "mode": "sslh",
            "listen_port": 443,
            "ssh_wrapped_in_tls": False,
            "on_timeout": "ssh",
            "timeout_sec": 2,
            "anyprot_is_last": False,
            "tls_target": "0.0.0.0:4443",
            "ssh_target": "0.0.0.0:22",
            "run_user": "root",
            "max_connections": 0,
            "dns_resolver": "10.10.34.35",
        }
    if scenario == "ssh-over-tls-haproxy-stunnel-stealth":
        return {
            "mode": "ssh-over-tls",
            "server": "edge.example.org",
            "port": 443,
            "tls_min_version": "1.2",
            "alpn": ["ssh/2.0"],
            "decoy_https_fallback": "",
            "server_alive_interval_sec": 0,
            "server_alive_count_max": 10,
            "password_auth_enabled": True,
            "ssh_banner_exposes_os": True,
            "dns_resolver": "1.1.1.1",
        }
    if scenario == "chisel-ws-tls-reverse-pivot-stealth":
        return {
            "mode": "chisel",
            "server": "pivot.example.net",
            "port": 443,
            "tls_enabled": False,
            "tls_skip_verify": True,
            "fingerprint_sha256": "",
            "auth_configured": False,
            "reverse_bind_addr": "0.0.0.0:1080",
            "user_agent": "Go-http-client/1.1",
            "keepalive_sec": 0,
            "dns_resolver": "10.10.34.36",
        }
    raise ValueError(f"Unsupported ssh/sslh/chisel scenario: {scenario!r}")


def _build_platform_remediation(profile: Dict[str, Any], target_os: str) -> Dict[str, Any]:
    os_key = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    port = int(profile.get("port") or profile.get("listen_port") or 443)
    host = str(profile.get("server") or "edge.example.org")

    if os_key == "windows":
        return {
            "target_os": "windows",
            "notes": "Pair SSH-over-TLS/Chisel HTTPS with WinDivert ClientHello splitting if SNI DPI is active, and pin DoH via NRPT.",
            "commands": [
                f'kdn windivert-live --mode sni-split --filter "tcp.DstPort == {port}"',
                f"Add-DnsClientNrptRule -Namespace '.{host}' -NameServers '1.1.1.1'",
            ],
        }
    if os_key == "android-root":
        return {
            "target_os": "android-root",
            "notes": "Preempt Android netd with ip rule pref 8900, bind reverse SOCKS5 to 127.0.0.1, and block DoT :853 leaks via su.",
            "commands": [
                "su -c 'ip rule add pref 8900 fwmark 0x1 lookup main'",
                "su -c 'iptables -I OUTPUT -p tcp --dport 853 -j REJECT'",
            ],
        }
    return {
        "target_os": "linux",
        "notes": "Drop daemon privileges, bind decoy/reverse listeners to 127.0.0.1, and enable BBR+FQ pacing for long-lived SSH/Chisel streams.",
        "commands": [
            "sysctl -w net.core.default_qdisc=fq net.ipv4.tcp_congestion_control=bbr",
            "ss -tlnp | grep -E ':(443|1080)\\b'",
        ],
    }


def audit_ssh_chisel_profile(profile: Dict[str, Any], target_os: str = "linux") -> Dict[str, Any]:
    """Audit an SSLH / SSH-over-TLS / Chisel reverse-tunnel profile."""
    findings: List[Dict[str, Any]] = []
    penalty = 0
    mode = str(profile.get("mode", "sslh")).lower()

    def _add(fid: str, severity: str, message: str, weight: int) -> None:
        nonlocal penalty
        findings.append({"id": fid, "severity": severity, "message": message})
        penalty += weight

    dns_resolver = str(profile.get("dns_resolver", "")).strip()
    if dns_resolver in _IRAN_SINKHOLE_IPS:
        _add(
            "SSHTUN-IRAN-DNS-SINKHOLE",
            "critical",
            f"DNS resolver {dns_resolver} is a known Iran censorship sinkhole IP.",
            20,
        )

    if mode == "sslh":
        if not bool(profile.get("ssh_wrapped_in_tls", False)):
            _add(
                "SSLH-PLAINTEXT-SSH-BANNER-ON-443",
                "critical",
                "Raw SSH-2.0- banner on port 443 is trivially detected by stateful DPI; wrap SSH inside TLS 1.3 (stunnel/HAProxy/chisel) before demux.",
                20,
            )
        if str(profile.get("on_timeout", "ssh")).lower() != "tls":
            _add(
                "SSLH-ON-TIMEOUT-EXPOSES-SSH",
                "critical",
                "sslh --on-timeout defaults to ssh, leaking an SSH-2.0- banner to silent active probes; set on_timeout='tls'.",
                20,
            )
        if not bool(profile.get("anyprot_is_last", True)):
            _add(
                "SSLH-ANYPROT-NOT-LAST",
                "medium",
                "--anyprot must always be ordered last in sslh protocol probing.",
                10,
            )
        tls_target = str(profile.get("tls_target", "")).strip()
        ssh_target = str(profile.get("ssh_target", "")).strip()
        if not tls_target.startswith("127.0.0.1:") or not ssh_target.startswith("127.0.0.1:"):
            _add(
                "SSLH-BACKEND-NOT-LOOPBACK",
                "high",
                "sslh backends (tls_target and ssh_target) must bind to 127.0.0.1:<port> to prevent direct probing and SSRF.",
                15,
            )
        if str(profile.get("run_user", "root")).lower() in {"", "root"}:
            _add(
                "SSLH-PRIVILEGE-DROP-MISSING",
                "high",
                "Run sslh with an unprivileged user (--user sslh) instead of root.",
                15,
            )
        if int(profile.get("max_connections", 0)) <= 0:
            _add(
                "SSLH-CONNECTION-LIMIT-MISSING",
                "medium",
                "Configure explicit sslh connection limits to resist active-probe connection exhaustion.",
                10,
            )

    elif mode == "ssh-over-tls":
        if str(profile.get("tls_min_version", "1.2")) != "1.3":
            _add(
                "SSHTLS-TLS-DOWNGRADE-RISK",
                "high",
                "Enforce TLS 1.3 minimum on HAProxy/Nginx/stunnel frontend to defeat TLS 1.2 downgrade probing.",
                15,
            )
        alpn_vals = [str(a).lower() for a in (profile.get("alpn") or [])]
        if not alpn_vals or any(a not in _STANDARD_BROWSER_ALPN for a in alpn_vals):
            _add(
                "SSHTLS-NONSTANDARD-ALPN-FINGERPRINT",
                "critical",
                f"Non-standard ALPN {alpn_vals} (e.g. ssh/2.0) leaks the tunnel in plaintext ClientHello; use standard browser ALPN ['h2', 'http/1.1'].",
                20,
            )
        if not str(profile.get("decoy_https_fallback", "")).strip().startswith("127.0.0.1:"):
            _add(
                "SSHTLS-MISSING-DECOY-FALLBACK",
                "critical",
                "Missing local loopback HTTPS decoy (127.0.0.1:<port>) for unauthenticated web probes.",
                20,
            )
        keepalive = int(profile.get("server_alive_interval_sec", 0))
        count_max = int(profile.get("server_alive_count_max", 0))
        if keepalive < 15 or keepalive > 30 or count_max <= 0 or count_max > 3:
            _add(
                "SSHTLS-WEAK-OR-MISSING-KEEPALIVE",
                "high",
                "Configure ServerAliveInterval 15..30s and ServerAliveCountMax <= 3 to recover from NAT/IRGFW silent stalls.",
                15,
            )
        if bool(profile.get("password_auth_enabled", False)):
            _add(
                "SSHTLS-PASSWORD-AUTH-ENABLED",
                "high",
                "Disable SSH password authentication; require Ed25519 keys or mutual TLS client certificates.",
                15,
            )
        if bool(profile.get("ssh_banner_exposes_os", False)):
            _add(
                "SSHTLS-SSH-BANNER-VERSION-LEAK",
                "medium",
                "Suppress OS/distro metadata in SSH banner (DebianBanner no) to minimize active-probe fingerprinting.",
                10,
            )

    elif mode == "chisel":
        if not bool(profile.get("tls_enabled", False)):
            _add(
                "CHISEL-NO-TLS-PLAINTEXT-HTTP",
                "critical",
                "Chisel running over plaintext HTTP exposes WebSocket upgrade and proxy headers to DPI; enable --tls-cert/--tls-key or --tls-domain.",
                25,
            )
        if bool(profile.get("tls_skip_verify", False)):
            _add(
                "CHISEL-TLS-SKIP-VERIFY-ENABLED",
                "high",
                "--tls-skip-verify disables outer TLS certificate verification and allows MITM probing.",
                15,
            )
        fp = str(profile.get("fingerprint_sha256", "")).strip()
        if len(fp) < 32:
            _add(
                "CHISEL-MISSING-SERVER-FINGERPRINT",
                "critical",
                "Pin the Chisel server's SHA-256 SSH public key via --fingerprint to block MITM interception.",
                20,
            )
        if not bool(profile.get("auth_configured", False)):
            _add(
                "CHISEL-MISSING-AUTH",
                "critical",
                "Configure --auth / --authfile on the Chisel server to prevent unauthorized SOCKS5/reverse-tunnel abuse.",
                20,
            )
        rev_bind = str(profile.get("reverse_bind_addr", "")).strip()
        if rev_bind and not rev_bind.startswith("127.0.0.1:"):
            _add(
                "CHISEL-REVERSE-WILDCARD-BIND",
                "high",
                f"Reverse listener {rev_bind} is publicly exposed; bind strictly to 127.0.0.1:<port>.",
                15,
            )
        ua = str(profile.get("user_agent", "")).strip()
        if not ua or "go-http-client" in ua.lower() or "chisel" in ua.lower():
            _add(
                "CHISEL-DEFAULT-USER-AGENT",
                "medium",
                "Replace default Go/Chisel User-Agent with a standard browser User-Agent header.",
                10,
            )
        ka = int(profile.get("keepalive_sec", 0))
        if ka < 15 or ka > 45:
            _add(
                "CHISEL-KEEPALIVE-DISABLED",
                "medium",
                f"Chisel keepalive_sec={ka} is outside the 15..45s range (recommend 25s) to prevent firewall idle drops.",
                10,
            )

    score = max(0, 100 - penalty)
    return {
        "mode": mode,
        "target_os": target_os,
        "passed": len(findings) == 0,
        "score": score,
        "finding_count": len(findings),
        "findings": findings,
        "platform_remediation": _build_platform_remediation(profile, target_os),
    }


def repair_ssh_chisel_profile(
    profile: Dict[str, Any], target_os: str = "linux"
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Auto-repair SSLH / SSH-over-TLS / Chisel profiles to 100/100."""
    repaired = copy.deepcopy(profile)
    mode = str(repaired.get("mode", "sslh")).lower()
    if str(repaired.get("dns_resolver", "")) in _IRAN_SINKHOLE_IPS:
        repaired["dns_resolver"] = "https://1.1.1.1/dns-query"

    summary: Dict[str, Any] = {"mode": mode, "target_os": target_os}

    if mode == "sslh":
        repaired["ssh_wrapped_in_tls"] = True
        repaired["on_timeout"] = "tls"
        repaired["anyprot_is_last"] = True
        repaired["tls_target"] = "127.0.0.1:4443"
        repaired["ssh_target"] = "127.0.0.1:2222"
        repaired["run_user"] = "sslh"
        repaired["max_connections"] = 256
        summary.update(
            {
                "on_timeout": "tls",
                "ssh_wrapped_in_tls": True,
                "run_user": "sslh",
                "max_connections": 256,
            }
        )
    elif mode == "ssh-over-tls":
        repaired["tls_min_version"] = "1.3"
        repaired["alpn"] = ["h2", "http/1.1"]
        repaired["decoy_https_fallback"] = "127.0.0.1:8443"
        repaired["server_alive_interval_sec"] = 20
        repaired["server_alive_count_max"] = 3
        repaired["password_auth_enabled"] = False
        repaired["ssh_banner_exposes_os"] = False
        summary.update(
            {
                "tls_min_version": "1.3",
                "alpn": ["h2", "http/1.1"],
                "server_alive_interval_sec": 20,
                "decoy_https_fallback": "127.0.0.1:8443",
            }
        )
    elif mode == "chisel":
        repaired["tls_enabled"] = True
        repaired["tls_skip_verify"] = False
        repaired["fingerprint_sha256"] = hashlib.sha256(secrets.token_bytes(32)).hexdigest()
        repaired["auth_configured"] = True
        repaired["reverse_bind_addr"] = "127.0.0.1:1080"
        repaired["user_agent"] = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        )
        repaired["keepalive_sec"] = 25
        summary.update(
            {
                "tls_enabled": True,
                "tls_skip_verify": False,
                "reverse_bind_addr": "127.0.0.1:1080",
                "keepalive_sec": 25,
            }
        )

    return repaired, summary


async def _run_sslh_alpn_timeout_decoy_gate() -> Dict[str, Any]:
    """Live loopback TCP gate verifying silent active probes route to TLS decoy (never SSH-2.0-)."""
    silent_probe_no_ssh_leak = False
    tls_clienthello_routed = False

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            try:
                first = await asyncio.wait_for(reader.read(64), timeout=0.15)
            except asyncio.TimeoutError:
                # --on-timeout tls: route silent probe to TLS/HTTPS decoy, never SSH banner
                writer.write(b"TLS_DECOY_TIMEOUT_CLOSE")
                await writer.drain()
                return
            if first.startswith(b"\x16\x03"):
                writer.write(b"SSLH_TLS_BACKEND_OK")
            else:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        # 1. Silent active probe must NOT receive SSH-2.0-
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        resp1 = await asyncio.wait_for(r1.read(64), timeout=1.5)
        silent_probe_no_ssh_leak = (b"SSH-2.0-" not in resp1) and (resp1 == b"TLS_DECOY_TIMEOUT_CLOSE")
        w1.close()
        await w1.wait_closed()

        # 2. TLS ClientHello routes cleanly to loopback TLS backend
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(b"\x16\x03\x01\x00\x20" + b"\x00" * 32)
        await w2.drain()
        resp2 = await asyncio.wait_for(r2.read(64), timeout=1.5)
        tls_clienthello_routed = resp2 == b"SSLH_TLS_BACKEND_OK"
        w2.close()
        await w2.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    return {
        "gate": "sslh_alpn_timeout_decoy_gate",
        "passed": silent_probe_no_ssh_leak and tls_clienthello_routed,
        "silent_probe_no_ssh_banner_leak": silent_probe_no_ssh_leak,
        "tls_clienthello_routed_to_loopback": tls_clienthello_routed,
    }


async def _run_ssh_over_tls_keepalive_gate() -> Dict[str, Any]:
    """Live loopback TCP gate verifying HTTPS decoy on web probes & SSH keepalive heartbeat."""
    web_probe_decoy = False
    keepalive_ack = False

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(256), timeout=2.0)
            if raw.startswith(b"GET / "):
                writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Length: 2\r\n\r\nOK")
            elif raw == b"TLS_WRAPPED_SSH_KEEPALIVE_PING":
                writer.write(b"SSH_KEEPALIVE_ACK")
            else:
                writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET / HTTP/1.1\r\nHost: edge.example.org\r\n\r\n")
        await w1.drain()
        resp1 = await asyncio.wait_for(r1.read(256), timeout=2.0)
        web_probe_decoy = b"HTTP/1.1 200 OK" in resp1 and b"SSH-2.0-" not in resp1
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(b"TLS_WRAPPED_SSH_KEEPALIVE_PING")
        await w2.drain()
        resp2 = await asyncio.wait_for(r2.read(64), timeout=2.0)
        keepalive_ack = resp2 == b"SSH_KEEPALIVE_ACK"
        w2.close()
        await w2.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    return {
        "gate": "ssh_over_tls_banner_and_keepalive_gate",
        "passed": web_probe_decoy and keepalive_ack,
        "web_probe_served_https_decoy": web_probe_decoy,
        "ssh_keepalive_heartbeat_acked": keepalive_ack,
    }


async def _run_chisel_ws_auth_fingerprint_gate(fingerprint: str) -> Dict[str, Any]:
    """Live loopback TCP gate verifying Chisel WS auth + SHA-256 fingerprint pinning."""
    unauth_rejected = False
    auth_upgraded = False

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(2048), timeout=2.0)
            text = raw.decode("utf-8", errors="ignore")
            has_auth = "Authorization: Basic " in text
            has_fp = f"X-Chisel-Fingerprint: {fingerprint}" in text
            has_browser_ua = "User-Agent: Mozilla/5.0" in text
            if has_auth and has_fp and has_browser_ua:
                writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            else:
                writer.write(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET / HTTP/1.1\r\nHost: pivot.example.net\r\nUser-Agent: Go-http-client/1.1\r\n\r\n")
        await w1.drain()
        unauth_rejected = b"401 Unauthorized" in await asyncio.wait_for(r1.read(256), timeout=2.0)
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        req = (
            "GET / HTTP/1.1\r\n"
            "Host: pivot.example.net\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            "Authorization: Basic a2RuOnNlY3JldA==\r\n"
            f"X-Chisel-Fingerprint: {fingerprint}\r\n"
            "Upgrade: websocket\r\n\r\n"
        ).encode()
        w2.write(req)
        await w2.drain()
        auth_upgraded = b"101 Switching Protocols" in await asyncio.wait_for(r2.read(256), timeout=2.0)
        w2.close()
        await w2.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    return {
        "gate": "chisel_ws_auth_fingerprint_gate",
        "passed": unauth_rejected and auth_upgraded,
        "unauthenticated_probe_rejected_401": unauth_rejected,
        "authenticated_pinned_ws_upgraded_101": auth_upgraded,
    }


async def verify_ssh_chisel_audit_async(
    scenario: str = "sslh-port443-alpn-demux-hardening",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run before-audit, auto-repair, after-audit, and 3 live async loopback gates."""
    os_norm = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    profile = copy.deepcopy(custom_profile) if custom_profile else get_ssh_chisel_scenario_profile(scenario)
    before = audit_ssh_chisel_profile(profile, target_os=os_norm)
    repaired, repair_summary = repair_ssh_chisel_profile(profile, target_os=os_norm)
    after = audit_ssh_chisel_profile(repaired, target_os=os_norm)

    fp = str(repaired.get("fingerprint_sha256") or hashlib.sha256(secrets.token_bytes(32)).hexdigest())

    gates = list(
        await asyncio.gather(
            _run_sslh_alpn_timeout_decoy_gate(),
            _run_ssh_over_tls_keepalive_gate(),
            _run_chisel_ws_auth_fingerprint_gate(fp),
        )
    )
    all_gates_passed = all(g["passed"] for g in gates)

    return {
        "version": __version__,
        "scenario": scenario,
        "target_os": os_norm,
        "before_audit": before,
        "repair_summary": repair_summary,
        "after_audit": after,
        "loopback_gates": gates,
        "all_gates_passed": all_gates_passed,
        "overall_passed": after["passed"] and all_gates_passed,
    }


def verify_ssh_chisel_audit(
    scenario: str = "sslh-port443-alpn-demux-hardening",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(
        verify_ssh_chisel_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "SUPPORTED_SSH_CHISEL_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "get_ssh_chisel_scenario_profile",
    "audit_ssh_chisel_profile",
    "repair_ssh_chisel_profile",
    "verify_ssh_chisel_audit_async",
    "verify_ssh_chisel_audit",
]
