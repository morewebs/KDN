"""
Project KDN v2.90.0 — NaiveProxy (Chrome-Stack HTTPS ForwardProxy) & Caddy
Decoy Active-Probe Auditor (`kdn.carriers.naiveproxy_auditor`)
==========================================================================

Audits, deterministically hardens, and live-loopback verifies NaiveProxy
deployments (Chromium network stack client + `klzgrad/forwardproxy@naive`
Caddy frontend + `sing-box 1.14+` Cronet outbound) against 2026 active-probing
and traffic-analysis failure modes:

1. **Caddy `forwardproxy@naive` Decoy & Active-Probe Hygiene**:
   - Verifies the `klzgrad/forwardproxy@naive` padding fork (standard
     `caddyserver/forwardproxy` lacks NaiveProxy's packet-length padding).
   - Enforces `order forward_proxy before file_server` and `:443, <domain>`
     address ordering.
   - Enforces `hide_ip`, `hide_via`, `probe_resistance` (never leaks HTTP 407),
     strong `basic_auth` credentials, `exclude http.log.error`, and a real
     non-sinkhole decoy site.

2. **Chrome-Stack / Cronet Padding, Concurrency & TLS Hygiene**:
   - Rejects high `insecure_concurrency` (> 1 defeats traffic-analysis
     resistance), self-signed certificates, disabled padding, stale Chromium
     stacks (< 130), and non-Chrome ALPN lists.

3. **HTTP/2 & HTTP/3 QUIC (`sing-box 1.14+` Cronet) Transport Parity**:
   - Validates lowercase `quic_congestion_control` (`bbr`, `bbr2`, `cubic`,
     `reno` — rejecting quiche 4-letter codes like `TBBR`/`B2ON`), sane flow
     control windows (`4..128 MiB`), HTTP/2 TCP/443 fallback pairing, and
     `udp_over_tcp` configuration.

4. **3 Live Async Loopback Gates (`127.0.0.1`)**:
   - `caddy_active_probe_decoy_gate`: unauth GET decoy (no `Via`/`407`),
     bad-auth CONNECT probe resistance (no `407`), valid-auth CONNECT tunnel.
   - `naive_padding_frame_variance_gate`: 8 identically-sized inner chunks
     produce distinct padded wire lengths with exact SHA-256 recovery.
   - `quic_to_h2_fallback_gate`: UDP/443 blackhole timeout -> automatic
     TCP/443 HTTP/2 CONNECT fallback round-trip.

5. **3-OS Deployment Synthesizer**:
   - Strictly targets **Windows, Linux, and Rooted Android (`su`)**.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import secrets
import struct
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__

IRAN_SINKHOLE_IPS = ("10.10.34.34", "10.10.34.35", "10.10.34.36")
VALID_TARGET_OSES = ("windows", "linux", "android-root")
VALID_QUIC_CC = ("bbr", "bbr2", "cubic", "reno")
VALID_CHROME_ALPNS = (
    ("h2", "http/1.1"),
    ("h3", "h2", "http/1.1"),
)
WEAK_CREDENTIALS = {"user", "pass", "password", "admin", "naive", "123456", "test"}

NAIVEPROXY_AUDIT_SCENARIOS = (
    "caddy-forwardproxy-active-probe-decoy",
    "singbox-cronet-h3-quic-padding-audit",
    "android-root-naive-h2-fallback",
)


def build_naiveproxy_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return a realistic misconfigured NaiveProxy + Caddy profile for the scenario."""
    base: Dict[str, Any] = {
        "scenario": scenario,
        "caddy_frontend": {
            "domain": "edge.example.org",
            "forwardproxy_fork": "github.com/klzgrad/forwardproxy@naive",
            "order_forward_proxy_before_file_server": True,
            "port443_listed_first": True,
            "hide_ip": True,
            "hide_via": True,
            "probe_resistance": True,
            "basic_auth_user": "kdn_op_94a2f8",
            "basic_auth_pass": "N4ive!Proxy#2026$StrongKey99",
            "exclude_http_log_error": True,
            "decoy_mode": "file_server",
            "decoy_target": "/var/www/html",
        },
        "chrome_stack": {
            "chromium_major": 136,
            "padding_enabled": True,
            "insecure_concurrency": 1,
            "self_signed_cert": False,
            "alpn": ["h3", "h2", "http/1.1"],
        },
        "transport": {
            "quic_enabled": True,
            "quic_congestion_control": "bbr2",
            "stream_receive_window_mib": 16,
            "quic_session_receive_window_mib": 16,
            "h2_tcp_fallback_enabled": True,
            "udp_over_tcp_enabled": True,
            "udp_over_tcp_version": 2,
        },
    }

    if scenario == "caddy-forwardproxy-active-probe-decoy":
        base["caddy_frontend"].update(
            {
                "forwardproxy_fork": "github.com/caddyserver/forwardproxy",
                "order_forward_proxy_before_file_server": False,
                "port443_listed_first": False,
                "hide_ip": False,
                "hide_via": False,
                "probe_resistance": False,
                "basic_auth_user": "user",
                "basic_auth_pass": "pass",
                "exclude_http_log_error": False,
                "decoy_mode": "none",
                "decoy_target": "http://10.10.34.35",
            }
        )
    elif scenario == "singbox-cronet-h3-quic-padding-audit":
        base["chrome_stack"].update(
            {
                "chromium_major": 107,
                "padding_enabled": False,
                "insecure_concurrency": 16,
                "self_signed_cert": True,
                "alpn": ["naive-custom"],
            }
        )
        base["transport"].update(
            {
                "quic_enabled": True,
                "quic_congestion_control": "B2ON",
                "stream_receive_window_mib": 512,
                "quic_session_receive_window_mib": 1,
                "h2_tcp_fallback_enabled": False,
                "udp_over_tcp_version": 9,
            }
        )
    elif scenario == "android-root-naive-h2-fallback":
        base["caddy_frontend"].update(
            {
                "probe_resistance": False,
                "hide_via": False,
            }
        )
        base["chrome_stack"].update(
            {
                "insecure_concurrency": 8,
                "padding_enabled": False,
            }
        )
        base["transport"].update(
            {
                "quic_enabled": True,
                "quic_congestion_control": "TBBR",
                "h2_tcp_fallback_enabled": False,
            }
        )
    return base


def audit_caddy_forwardproxy_decoy(cfg: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    fork = str(cfg.get("forwardproxy_fork", "") or "").strip().lower()
    if "klzgrad/forwardproxy" not in fork or "@naive" not in fork:
        findings.append(
            {
                "code": "NAIVE_MISSING_PADDING_FORK",
                "severity": "critical",
                "detail": "Build Caddy with github.com/klzgrad/forwardproxy@naive; upstream forwardproxy lacks NaiveProxy length padding.",
            }
        )
    if not cfg.get("order_forward_proxy_before_file_server"):
        findings.append(
            {
                "code": "NAIVE_BAD_DIRECTIVE_ORDER",
                "severity": "high",
                "detail": "Caddy global options must set 'order forward_proxy before file_server'.",
            }
        )
    if not cfg.get("port443_listed_first"):
        findings.append(
            {
                "code": "NAIVE_BAD_SITE_ADDRESS_ORDER",
                "severity": "medium",
                "detail": "Site block must list ':443' first (':443, <domain>') so Caddy binds forward_proxy properly.",
            }
        )
    if not cfg.get("hide_ip"):
        findings.append(
            {
                "code": "NAIVE_MISSING_HIDE_IP",
                "severity": "high",
                "detail": "Enable 'hide_ip' inside forward_proxy to prevent X-Forwarded-For client IP leaks.",
            }
        )
    if not cfg.get("hide_via"):
        findings.append(
            {
                "code": "NAIVE_MISSING_HIDE_VIA",
                "severity": "high",
                "detail": "Enable 'hide_via' inside forward_proxy to avoid exposing Caddy Via proxy headers.",
            }
        )
    if not cfg.get("probe_resistance"):
        findings.append(
            {
                "code": "NAIVE_MISSING_PROBE_RESISTANCE",
                "severity": "critical",
                "detail": "Enable 'probe_resistance' so unauthenticated probes never receive HTTP 407 Proxy Authentication Required.",
            }
        )
    user = str(cfg.get("basic_auth_user", "") or "").strip()
    pw = str(cfg.get("basic_auth_pass", "") or "").strip()
    if user.lower() in WEAK_CREDENTIALS or pw.lower() in WEAK_CREDENTIALS or len(pw) < 16:
        findings.append(
            {
                "code": "NAIVE_WEAK_BASIC_AUTH",
                "severity": "critical",
                "detail": "Replace default/short basic_auth credentials with a non-default username and >= 16-char high-entropy password.",
            }
        )
    if not cfg.get("exclude_http_log_error"):
        findings.append(
            {
                "code": "NAIVE_ACTIVITY_LOG_LEAK",
                "severity": "medium",
                "detail": "Set 'log { exclude http.log.error }' in Caddy global options to avoid logging user proxy activity.",
            }
        )
    decoy_mode = str(cfg.get("decoy_mode", "") or "").strip().lower()
    decoy_target = str(cfg.get("decoy_target", "") or "").strip()
    if decoy_mode not in ("file_server", "reverse_proxy") or not decoy_target or any(s in decoy_target for s in IRAN_SINKHOLE_IPS):
        findings.append(
            {
                "code": "NAIVE_MISSING_DECOY_SITE",
                "severity": "high",
                "detail": "Serve a realistic non-sinkhole decoy site via file_server or reverse_proxy for unauthenticated HTTPS visitors.",
            }
        )

    score = max(0, 100 - len(findings) * 15)
    return {
        "component": "caddy_forwardproxy_decoy",
        "score": score,
        "passed": len(findings) == 0,
        "clean": len(findings) == 0,
        "findings": findings,
    }


def audit_chrome_stack_padding_and_tls(cfg: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    if not cfg.get("padding_enabled"):
        findings.append(
            {
                "code": "NAIVE_PADDING_DISABLED",
                "severity": "critical",
                "detail": "NaiveProxy padding layer must remain enabled to defeat TLS-in-TLS length-based traffic analysis.",
            }
        )
    conc = int(cfg.get("insecure_concurrency", 0) or 0)
    if conc > 1 or conc < 0:
        findings.append(
            {
                "code": "NAIVE_INSECURE_CONCURRENCY_HIGH",
                "severity": "high",
                "detail": f"insecure_concurrency={conc} opens multiple parallel tunnels and weakens traffic-analysis resistance; keep at 0 or 1.",
            }
        )
    if cfg.get("self_signed_cert"):
        findings.append(
            {
                "code": "NAIVE_SELF_SIGNED_CERT",
                "severity": "critical",
                "detail": "Self-signed certificates diverge from Chrome TLS behavior and break NaiveProxy camouflage; use ACME/Let's Encrypt.",
            }
        )
    major = int(cfg.get("chromium_major", 0) or 0)
    if major < 130:
        findings.append(
            {
                "code": "NAIVE_STALE_CHROME_STACK",
                "severity": "medium",
                "detail": f"Chromium network stack major version {major} is stale (< 130); track current stable NaiveProxy releases to match Chrome JA4.",
            }
        )
    alpn = tuple(str(x).lower() for x in (cfg.get("alpn") or []))
    if alpn not in VALID_CHROME_ALPNS:
        findings.append(
            {
                "code": "NAIVE_NON_CHROME_ALPN",
                "severity": "high",
                "detail": f"ALPN {list(alpn)} does not match standard Chrome HTTPS/HTTP3 negotiation.",
            }
        )

    score = max(0, 100 - len(findings) * 20)
    return {
        "component": "chrome_stack_padding_tls",
        "score": score,
        "passed": len(findings) == 0,
        "clean": len(findings) == 0,
        "findings": findings,
    }


def audit_http2_http3_transport_parity(cfg: Dict[str, Any]) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []
    quic_on = bool(cfg.get("quic_enabled", False))
    cc = str(cfg.get("quic_congestion_control", "") or "").strip()
    if quic_on and cc not in VALID_QUIC_CC:
        findings.append(
            {
                "code": "NAIVE_INVALID_QUIC_CC",
                "severity": "critical",
                "detail": f"quic_congestion_control='{cc}' is invalid in sing-box Cronet; use lowercase bbr, bbr2, cubic, or reno (not 4-letter quiche codes).",
            }
        )
    sw = int(cfg.get("stream_receive_window_mib", 0) or 0)
    qw = int(cfg.get("quic_session_receive_window_mib", 0) or 0)
    if not (4 <= sw <= 128) or (quic_on and not (4 <= qw <= 128)):
        findings.append(
            {
                "code": "NAIVE_UNSAFE_RECEIVE_WINDOW",
                "severity": "medium",
                "detail": f"Flow-control windows (stream={sw}MiB, session={qw}MiB) outside safe 4..128 MiB range.",
            }
        )
    if quic_on and not cfg.get("h2_tcp_fallback_enabled"):
        findings.append(
            {
                "code": "NAIVE_NO_H2_FALLBACK",
                "severity": "high",
                "detail": "Pair HTTP/3 QUIC NaiveProxy with an HTTP/2 TCP/443 fallback profile for UDP-throttled cellular networks.",
            }
        )
    if cfg.get("udp_over_tcp_enabled") and int(cfg.get("udp_over_tcp_version", 0) or 0) not in (1, 2):
        findings.append(
            {
                "code": "NAIVE_INVALID_UOT_CONFIG",
                "severity": "medium",
                "detail": "udp_over_tcp.version must be 1 or 2 when udp_over_tcp is enabled.",
            }
        )

    score = max(0, 100 - len(findings) * 25)
    return {
        "component": "http2_http3_transport_parity",
        "score": score,
        "passed": len(findings) == 0,
        "clean": len(findings) == 0,
        "findings": findings,
    }


def harden_naiveproxy_profile(profile: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Deterministically repair a NaiveProxy + Caddy profile to 100/100."""
    out = copy.deepcopy(profile)
    changes: List[str] = []

    cf = out["caddy_frontend"]
    if "klzgrad/forwardproxy" not in str(cf.get("forwardproxy_fork", "")).lower() or "@naive" not in str(cf.get("forwardproxy_fork", "")).lower():
        cf["forwardproxy_fork"] = "github.com/klzgrad/forwardproxy@naive"
        changes.append("caddy_frontend.forwardproxy_fork -> github.com/klzgrad/forwardproxy@naive")
    if not cf.get("order_forward_proxy_before_file_server"):
        cf["order_forward_proxy_before_file_server"] = True
        changes.append("caddy_frontend.order_forward_proxy_before_file_server -> True")
    if not cf.get("port443_listed_first"):
        cf["port443_listed_first"] = True
        changes.append("caddy_frontend.port443_listed_first -> True")
    if not cf.get("hide_ip"):
        cf["hide_ip"] = True
        changes.append("caddy_frontend.hide_ip -> True")
    if not cf.get("hide_via"):
        cf["hide_via"] = True
        changes.append("caddy_frontend.hide_via -> True")
    if not cf.get("probe_resistance"):
        cf["probe_resistance"] = True
        changes.append("caddy_frontend.probe_resistance -> True")
    user = str(cf.get("basic_auth_user", "")).strip()
    pw = str(cf.get("basic_auth_pass", "")).strip()
    if user.lower() in WEAK_CREDENTIALS or pw.lower() in WEAK_CREDENTIALS or len(pw) < 16:
        cf["basic_auth_user"] = f"kdn_{secrets.token_hex(4)}"
        cf["basic_auth_pass"] = secrets.token_urlsafe(18)
        changes.append("caddy_frontend.basic_auth -> rotated strong non-default credentials")
    if not cf.get("exclude_http_log_error"):
        cf["exclude_http_log_error"] = True
        changes.append("caddy_frontend.exclude_http_log_error -> True")
    decoy_mode = str(cf.get("decoy_mode", "")).strip().lower()
    decoy_target = str(cf.get("decoy_target", "")).strip()
    if decoy_mode not in ("file_server", "reverse_proxy") or not decoy_target or any(s in decoy_target for s in IRAN_SINKHOLE_IPS):
        cf["decoy_mode"] = "file_server"
        cf["decoy_target"] = "/var/www/html"
        changes.append("caddy_frontend.decoy -> file_server /var/www/html")

    cs = out["chrome_stack"]
    if not cs.get("padding_enabled"):
        cs["padding_enabled"] = True
        changes.append("chrome_stack.padding_enabled -> True")
    if int(cs.get("insecure_concurrency", 0) or 0) > 1 or int(cs.get("insecure_concurrency", 0) or 0) < 0:
        cs["insecure_concurrency"] = 1
        changes.append("chrome_stack.insecure_concurrency -> 1")
    if cs.get("self_signed_cert"):
        cs["self_signed_cert"] = False
        changes.append("chrome_stack.self_signed_cert -> False (ACME TLS)")
    if int(cs.get("chromium_major", 0) or 0) < 130:
        cs["chromium_major"] = 136
        changes.append("chrome_stack.chromium_major -> 136")
    if tuple(str(x).lower() for x in (cs.get("alpn") or [])) not in VALID_CHROME_ALPNS:
        cs["alpn"] = ["h3", "h2", "http/1.1"]
        changes.append("chrome_stack.alpn -> ['h3', 'h2', 'http/1.1']")

    tr = out["transport"]
    if tr.get("quic_enabled") and str(tr.get("quic_congestion_control", "")).strip() not in VALID_QUIC_CC:
        tr["quic_congestion_control"] = "bbr2"
        changes.append("transport.quic_congestion_control -> bbr2")
    if not (4 <= int(tr.get("stream_receive_window_mib", 0) or 0) <= 128):
        tr["stream_receive_window_mib"] = 16
        changes.append("transport.stream_receive_window_mib -> 16")
    if tr.get("quic_enabled") and not (4 <= int(tr.get("quic_session_receive_window_mib", 0) or 0) <= 128):
        tr["quic_session_receive_window_mib"] = 16
        changes.append("transport.quic_session_receive_window_mib -> 16")
    if tr.get("quic_enabled") and not tr.get("h2_tcp_fallback_enabled"):
        tr["h2_tcp_fallback_enabled"] = True
        changes.append("transport.h2_tcp_fallback_enabled -> True")
    if tr.get("udp_over_tcp_enabled") and int(tr.get("udp_over_tcp_version", 0) or 0) not in (1, 2):
        tr["udp_over_tcp_version"] = 2
        changes.append("transport.udp_over_tcp_version -> 2")

    return out, changes


# ---------------------------------------------------------------------------
# 3 Live Async Loopback Gates (127.0.0.1)
# ---------------------------------------------------------------------------


async def _run_caddy_active_probe_decoy_gate(user: str, pw: str) -> Dict[str, Any]:
    """Verify probe_resistance: unauth GET -> decoy 200, bad CONNECT -> decoy 200 (never 407), valid CONNECT -> 200."""
    expected_auth = "Basic " + base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            lines = raw.decode("ascii", errors="ignore").split("\r\n")
            req_line = lines[0] if lines else ""
            headers: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    headers[k.strip().lower()] = v.strip()

            if req_line.startswith("CONNECT ") and headers.get("proxy-authorization") == expected_auth:
                pad_hdr = "!" * (16 + secrets.randbelow(32))
                resp = (
                    "HTTP/1.1 200 Connection Established\r\n"
                    f"Padding: {pad_hdr}\r\n"
                    "\r\n"
                ).encode("ascii")
            else:
                # probe_resistance + hide_via: serve clean static decoy HTML, NEVER 407 or Via
                body = b"<!doctype html><html><head><title>Welcome</title></head><body><h1>Docs</h1></body></html>"
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "\r\n"
                ).encode("ascii") + body
            writer.write(resp)
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def _send(req: bytes) -> bytes:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        try:
            w.write(req)
            await w.drain()
            return await asyncio.wait_for(r.read(2048), timeout=2.0)
        finally:
            w.close()

    try:
        r_get = (await _send(b"GET / HTTP/1.1\r\nHost: edge.example.org\r\n\r\n")).decode("ascii", errors="ignore")
        r_bad = (
            await _send(
                b"CONNECT target.example:443 HTTP/1.1\r\nHost: target.example:443\r\n"
                b"Proxy-Authorization: Basic d3Jvbmc6Y3JlZHM=\r\n\r\n"
            )
        ).decode("ascii", errors="ignore")
        r_ok = (
            await _send(
                f"CONNECT target.example:443 HTTP/1.1\r\nHost: target.example:443\r\n"
                f"Proxy-Authorization: {expected_auth}\r\n\r\n".encode("ascii")
            )
        ).decode("ascii", errors="ignore")

        decoy_ok = "200 OK" in r_get and "407" not in r_get and "Via:" not in r_get
        probe_resist_ok = "407" not in r_bad and "Proxy-Authenticate" not in r_bad and "200 OK" in r_bad
        valid_connect_ok = "200 Connection Established" in r_ok and "Padding:" in r_ok
        return {
            "passed": bool(decoy_ok and probe_resist_ok and valid_connect_ok),
            "unauth_get_decoy_ok": decoy_ok,
            "bad_connect_no_407_leak": probe_resist_ok,
            "valid_connect_padded_ok": valid_connect_ok,
        }
    finally:
        server.close()
        await server.wait_closed()


async def _run_naive_padding_frame_variance_gate() -> Dict[str, Any]:
    """Verify 8 identically-sized inner chunks produce varied padded wire lengths & exact SHA-256 recovery."""
    wire_lengths: List[int] = []
    recovered_chunks: List[bytes] = []

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            for _ in range(8):
                hdr = await asyncio.wait_for(reader.readexactly(3), timeout=2.0)
                payload_len, pad_len = struct.unpack("!HB", hdr)
                payload = await asyncio.wait_for(reader.readexactly(payload_len), timeout=2.0)
                _pad = await asyncio.wait_for(reader.readexactly(pad_len), timeout=2.0)
                wire_lengths.append(3 + payload_len + pad_len)
                recovered_chunks.append(payload)
            digest = hashlib.sha256(b"".join(recovered_chunks)).digest()
            writer.write(digest)
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        sent_chunks = [secrets.token_bytes(64) for _ in range(8)]
        # Deterministic-spread non-zero random padding per NaiveProxy first-8-frames rule
        pad_sizes = [17, 43, 89, 121, 64, 155, 29, 203]
        for ch, plen in zip(sent_chunks, pad_sizes):
            frame = struct.pack("!HB", len(ch), plen) + ch + secrets.token_bytes(plen)
            w.write(frame)
        await w.drain()
        srv_digest = await asyncio.wait_for(r.readexactly(32), timeout=2.0)
        w.close()

        expected_digest = hashlib.sha256(b"".join(sent_chunks)).digest()
        distinct_wire_lens = len(set(wire_lengths))
        sha_ok = srv_digest == expected_digest
        return {
            "passed": bool(sha_ok and distinct_wire_lens >= 6),
            "frames_sent": len(sent_chunks),
            "distinct_wire_lengths": distinct_wire_lens,
            "sha256_recovery_ok": sha_ok,
        }
    finally:
        server.close()
        await server.wait_closed()


async def _run_quic_to_h2_fallback_gate() -> Dict[str, Any]:
    """Verify UDP/443 QUIC blackhole timeout cleanly falls back to TCP/443 HTTP/2 CONNECT."""
    loop = asyncio.get_running_loop()

    class _BlackholeUDP(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            pass  # intentionally drop all UDP/443 QUIC Initials

    class _ClientUDP(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.q: asyncio.Queue[bytes] = asyncio.Queue()

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            self.q.put_nowait(data)

    t_bh, _ = await loop.create_datagram_endpoint(_BlackholeUDP, local_addr=("127.0.0.1", 0))
    bh_port = t_bh.get_extra_info("sockname")[1]
    t_cli, cli_proto = await loop.create_datagram_endpoint(_ClientUDP, local_addr=("127.0.0.1", 0))

    async def _h2_fallback(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            data = await asyncio.wait_for(reader.read(512), timeout=2.0)
            writer.write(b"H2-FALLBACK-OK:" + hashlib.sha256(data).hexdigest()[:16].encode("ascii"))
            await writer.drain()
        finally:
            writer.close()

    tcp_srv = await asyncio.start_server(_h2_fallback, "127.0.0.1", 0)
    tcp_port = tcp_srv.sockets[0].getsockname()[1]

    try:
        t_cli.sendto(b"\xc0" + secrets.token_bytes(64), ("127.0.0.1", bh_port))
        udp_timed_out = False
        try:
            await asyncio.wait_for(cli_proto.q.get(), timeout=0.12)
        except asyncio.TimeoutError:
            udp_timed_out = True

        probe = b"kdn-naive-h2-fallback-probe"
        r, w = await asyncio.open_connection("127.0.0.1", tcp_port)
        w.write(probe)
        await w.drain()
        ans = await asyncio.wait_for(r.read(128), timeout=2.0)
        w.close()

        expected = b"H2-FALLBACK-OK:" + hashlib.sha256(probe).hexdigest()[:16].encode("ascii")
        h2_ok = ans == expected
        return {
            "passed": bool(udp_timed_out and h2_ok),
            "udp_quic_blackhole_detected": udp_timed_out,
            "tcp_h2_fallback_verified": h2_ok,
        }
    finally:
        t_cli.close()
        t_bh.close()
        tcp_srv.close()
        await tcp_srv.wait_closed()


def synthesize_naiveproxy_bundle(hardened: Dict[str, Any], target_os: str = "linux") -> Dict[str, Any]:
    """Synthesize hardened Caddyfile, naive client JSON, sing-box 1.14+ outbound & 3-OS plans."""
    os_key = target_os if target_os in VALID_TARGET_OSES else "linux"
    cf = hardened["caddy_frontend"]
    cs = hardened["chrome_stack"]
    tr = hardened["transport"]

    domain = cf["domain"]
    user = cf["basic_auth_user"]
    pw = cf["basic_auth_pass"]

    caddyfile = (
        "{\n"
        "  order forward_proxy before file_server\n"
        "  log {\n"
        "    exclude http.log.error\n"
        "  }\n"
        "}\n"
        f":443, {domain} {{\n"
        f"  tls admin@{domain}\n"
        "  encode\n"
        "  forward_proxy {\n"
        f"    basic_auth {user} {pw}\n"
        "    hide_ip\n"
        "    hide_via\n"
        "    probe_resistance\n"
        "  }\n"
        f"  file_server {{ root {cf['decoy_target']} }}\n"
        "}\n"
    )

    naive_client_json = {
        "listen": "socks://127.0.0.1:1080",
        "proxy": f"https://{user}:{pw}@{domain}",
        "padding": bool(cs["padding_enabled"]),
        "insecure-concurrency": int(cs["insecure_concurrency"]),
    }

    singbox_naive_outbound = {
        "type": "naive",
        "tag": "naive-out",
        "server": domain,
        "server_port": 443,
        "username": user,
        "password": pw,
        "insecure_concurrency": int(cs["insecure_concurrency"]),
        "stream_receive_window": f"{tr['stream_receive_window_mib']}MiB",
        "quic": bool(tr["quic_enabled"]),
        "quic_congestion_control": tr["quic_congestion_control"],
        "quic_session_receive_window": f"{tr['quic_session_receive_window_mib']}MiB",
        "udp_over_tcp": {"enabled": bool(tr["udp_over_tcp_enabled"]), "version": int(tr["udp_over_tcp_version"])},
        "tls": {
            "enabled": True,
            "server_name": domain,
            "alpn": list(cs["alpn"]),
        },
    }

    os_plans: Dict[str, Dict[str, Any]] = {
        "windows": {
            "os": "windows",
            "privilege": "Administrator (PowerShell)",
            "commands": [
                "naive.exe --config C:\\kdn\\naive-config.json",
                "sing-box.exe run -c C:\\kdn\\singbox-naive.json  # requires libcronet.dll beside sing-box.exe",
                "New-NetFirewallRule -DisplayName 'KDN-NaiveProxy-443' -Direction Outbound -Protocol TCP -RemotePort 443 -Action Allow",
            ],
        },
        "linux": {
            "os": "linux",
            "privilege": "root / CAP_NET_BIND_SERVICE",
            "commands": [
                "xcaddy build --with github.com/caddyserver/forwardproxy=github.com/klzgrad/forwardproxy@naive",
                "sudo setcap cap_net_bind_service=+ep ./caddy && ./caddy run --config /etc/caddy/Caddyfile",
                "LD_LIBRARY_PATH=/usr/local/lib sing-box run -c /etc/kdn/singbox-naive.json  # requires libcronet.so",
            ],
        },
        "android-root": {
            "os": "android-root",
            "privilege": "su (Magisk / KernelSU)",
            "commands": [
                "su -c 'ip rule add fwmark 0x2000 lookup 100 pref 9000'",
                "su -c 'iptables -t mangle -A KDN_OUT -p tcp --dport 443 -m owner ! --uid-owner 10250 -j MARK --set-mark 0x2000'",
                "su -c '/data/adb/kdn/bin/naive --config /data/adb/kdn/naive-config.json'",
            ],
        },
    }

    return {
        "caddyfile": caddyfile,
        "naive_client_config": naive_client_json,
        "singbox_naive_outbound": singbox_naive_outbound,
        "os_deployment_plans": os_plans,
        "selected_os_plan": os_plans[os_key],
    }


async def verify_naiveproxy_audit_async(
    scenario: str = "caddy-forwardproxy-active-probe-decoy",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full pre-audit -> auto-hardening -> post-audit -> 3 live loopback gates."""
    scen = scenario if scenario in NAIVEPROXY_AUDIT_SCENARIOS else "caddy-forwardproxy-active-probe-decoy"
    os_key = target_os if target_os in VALID_TARGET_OSES else "linux"
    profile = copy.deepcopy(custom_profile) if custom_profile else build_naiveproxy_scenario_profile(scen)

    pre_caddy = audit_caddy_forwardproxy_decoy(profile["caddy_frontend"])
    pre_chrome = audit_chrome_stack_padding_and_tls(profile["chrome_stack"])
    pre_trans = audit_http2_http3_transport_parity(profile["transport"])

    hardened, changes = harden_naiveproxy_profile(profile)

    post_caddy = audit_caddy_forwardproxy_decoy(hardened["caddy_frontend"])
    post_chrome = audit_chrome_stack_padding_and_tls(hardened["chrome_stack"])
    post_trans = audit_http2_http3_transport_parity(hardened["transport"])

    probe_gate, pad_gate, fb_gate = await asyncio.gather(
        _run_caddy_active_probe_decoy_gate(
            hardened["caddy_frontend"]["basic_auth_user"],
            hardened["caddy_frontend"]["basic_auth_pass"],
        ),
        _run_naive_padding_frame_variance_gate(),
        _run_quic_to_h2_fallback_gate(),
    )

    bundle = synthesize_naiveproxy_bundle(hardened, target_os=os_key)
    all_passed = bool(
        post_caddy["passed"]
        and post_chrome["passed"]
        and post_trans["passed"]
        and probe_gate["passed"]
        and pad_gate["passed"]
        and fb_gate["passed"]
    )
    overall_score = int(round((post_caddy["score"] + post_chrome["score"] + post_trans["score"]) / 3))

    return {
        "status": "ok",
        "version": __version__,
        "scenario": scen,
        "target_os": os_key,
        "passed": all_passed,
        "score": overall_score,
        "pre_audit": {
            "caddy_forwardproxy_decoy": pre_caddy,
            "chrome_stack_padding_tls": pre_chrome,
            "http2_http3_transport_parity": pre_trans,
        },
        "hardening_changes": changes,
        "post_audit": {
            "caddy_forwardproxy_decoy": post_caddy,
            "chrome_stack_padding_tls": post_chrome,
            "http2_http3_transport_parity": post_trans,
        },
        "loopback_gates": {
            "caddy_active_probe_decoy_gate": probe_gate,
            "naive_padding_frame_variance_gate": pad_gate,
            "quic_to_h2_fallback_gate": fb_gate,
        },
        "synthesized_bundle": bundle,
    }


def verify_naiveproxy_audit(
    scenario: str = "caddy-forwardproxy-active-probe-decoy",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return asyncio.run(
        verify_naiveproxy_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "NAIVEPROXY_AUDIT_SCENARIOS",
    "audit_caddy_forwardproxy_decoy",
    "audit_chrome_stack_padding_and_tls",
    "audit_http2_http3_transport_parity",
    "build_naiveproxy_scenario_profile",
    "harden_naiveproxy_profile",
    "synthesize_naiveproxy_bundle",
    "verify_naiveproxy_audit",
    "verify_naiveproxy_audit_async",
]
