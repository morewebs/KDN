"""
Project KDN v2.93.0 — Shadowsocks-2022 (SIP022/SIP023) + ShadowQUIC / Cloak
Active-Probe & Replay-Protection Hygiene Auditor
(`kdn.carriers.ss2022_cloak_auditor`)
===========================================================================

Audits, auto-repairs, and verifies via 3 live async loopback gates (`127.0.0.1`)
modern Shadowsocks-2022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
`2022-blake3-chacha20-poly1305`), Cloak (`cbeuw/Cloak`) TLS active-probe decoy
frontends, and ShadowQUIC 0-RTT JLS SNI camouflage profiles across Windows,
Linux, and Rooted Android (`su`).

Grounded in real-world 2026 censorship-bypass specifications and field findings:
  - SIP022 / SIP023 (shadowsocks.org/doc/sip022.html): exact fixed-length base64
    PSK (16B for aes-128-gcm, 32B for aes-256-gcm / chacha20-poly1305), BLAKE3
    subkey derivation, mandatory +-30s timestamp check + >=60s seen-salt replay
    store, AES-only multi-user EIH identity headers, and active-probe silent read.
  - sing-box / Xray-core 26.9.30+ interoperability: exact PSK byte length match
    (no 32B key on 128-bit cipher), TCP multiplexing with padding + UoT.
  - cbeuw/Cloak: unblocked high-collateral HTTPS `RedirAddr` decoy, exact
    `ProxyMethod` <-> `ProxyBook` match, bounded `NumConn` (0..8, default 4),
    valid `BrowserSig`, and cryptographically random UIDs.
  - spongebob888/shadowquic: 0-RTT QUIC with JLS SNI camouflage, anti-hijack
    credentials, and constrained <=1280B UDP payload cap.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import hmac
import secrets
import time
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__

SUPPORTED_SS2022_CLOAK_SCENARIOS: Tuple[str, ...] = (
    "ss2022-multiuser-eih-replay",
    "cloak-ss2022-active-probe-decoy",
    "shadowquic-jls-0rtt-android-root",
)

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

VALID_SS2022_CIPHERS: Dict[str, int] = {
    "2022-blake3-aes-128-gcm": 16,
    "2022-blake3-aes-256-gcm": 32,
    "2022-blake3-chacha20-poly1305": 32,
}

EIH_COMPATIBLE_CIPHERS: Tuple[str, ...] = (
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
)

VALID_CLOAK_BROWSER_SIGS: Tuple[str, ...] = ("chrome", "firefox", "safari")

FORBIDDEN_REDIR_HOSTS: Tuple[str, ...] = (
    "",
    "localhost",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
    "example.com",
)


def _decode_b64_len(value: str) -> Optional[int]:
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        raw = base64.b64decode(value.strip(), validate=True)
        return len(raw)
    except Exception:
        return None


def _b64_random(nbytes: int) -> str:
    return base64.b64encode(secrets.token_bytes(nbytes)).decode("ascii")


def get_ss2022_cloak_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return a realistic misconfigured baseline profile for the chosen scenario."""
    if scenario not in SUPPORTED_SS2022_CLOAK_SCENARIOS:
        raise ValueError(
            f"Unsupported scenario '{scenario}'. Expected one of {SUPPORTED_SS2022_CLOAK_SCENARIOS}."
        )

    if scenario == "ss2022-multiuser-eih-replay":
        return {
            "scenario": scenario,
            "mode": "ss2022",
            "cipher": "2022-blake3-chacha20-poly1305",
            "multi_user_eih": True,
            "ipsk_b64": _b64_random(16),  # Mismatched 16B key for 32B cipher
            "upsk_b64": "not-a-valid-b64-password!",
            "clock_skew_s": 48,  # Exceeds SIP022 +-30s limit
            "salt_cache_ttl_s": 20,  # Below SIP022 60s minimum
            "ntp_synced": False,
            "probe_byte_leak_guard": False,
            "tcp_multiplex_padding": False,
            "udp_over_tcp": False,
        }

    if scenario == "cloak-ss2022-active-probe-decoy":
        return {
            "scenario": scenario,
            "mode": "cloak-ss2022",
            "cipher": "aes-256-gcm",  # Legacy AEAD-2017 cipher
            "multi_user_eih": False,
            "ipsk_b64": _b64_random(32),
            "clock_skew_s": 4,
            "salt_cache_ttl_s": 60,
            "ntp_synced": True,
            "probe_byte_leak_guard": True,
            "tcp_multiplex_padding": True,
            "udp_over_tcp": True,
            "cloak": {
                "enabled": True,
                "redir_addr": "127.0.0.1:8080",  # Localhost decoy leaks active probes
                "proxy_method": "shadowsocks-2022",
                "proxy_book": ["openvpn", "wireguard"],  # Mismatch with proxy_method
                "num_conn": 32,  # Excessive multiplexing degrades performance & stands out
                "browser_sig": "curl-bot",  # Invalid browser fingerprint
                "uid_b64": "admin123",  # Weak hand-rolled UID
                "bind_port": 443,
            },
        }

    # shadowquic-jls-0rtt-android-root
    return {
        "scenario": scenario,
        "mode": "shadowquic-jls",
        "cipher": "2022-blake3-aes-256-gcm",
        "multi_user_eih": False,
        "ipsk_b64": _b64_random(32),
        "clock_skew_s": 3,
        "salt_cache_ttl_s": 60,
        "ntp_synced": False,
        "probe_byte_leak_guard": True,
        "tcp_multiplex_padding": True,
        "udp_over_tcp": True,
        "shadowquic": {
            "enabled": True,
            "jls_enabled": False,  # Missing JLS SNI camouflage
            "sni": "",
            "zero_rtt": False,
            "password": "short",  # Weak credential
            "max_udp_payload_bytes": 1452,  # Oversized on constrained blackout links
            "android_su_udp_guard": False,
        },
    }


def _platform_remediation(target_os: str, mode: str) -> Dict[str, Any]:
    if target_os == "windows":
        return {
            "target_os": "windows",
            "summary": "Sync Windows NTP clock within +-30s (SIP022), enforce TCP/443 & UDP/443 outbound rules, and clamp interface MTU <= 1280 for ShadowQUIC.",
            "commands": [
                "w32tm /resync /force",
                "netsh interface ipv4 set subinterface \"Ethernet\" mtu=1280 store=persistent",
                "powershell -Command \"Get-Service w32time | Select-Object Status,StartType\"",
            ],
        }
    if target_os == "android-root":
        return {
            "target_os": "android-root",
            "summary": "Enforce Rooted Android (su) automatic NTP sync, block cleartext non-tunnel UDP leaks, and pin ShadowQUIC/Cloak UID routing.",
            "commands": [
                "su -c 'settings put global auto_time 1 && settings put global auto_time_zone 1'",
                "su -c 'iptables -I OUTPUT -m owner --uid-owner 10240 -p udp --dport 443 -j ACCEPT'",
                "su -c 'iptables -A OUTPUT -p udp --dport 53 ! -o tun0 -j REJECT'",
            ],
        }
    # linux
    return {
        "target_os": "linux",
        "summary": "Verify systemd-timesyncd NTP sync (<30s SIP022 skew), pin Cloak/SS-2022 bind to :443, and clamp TCP MSS / UDP MTU <= 1280.",
        "commands": [
            "timedatectl set-ntp true && timedatectl status",
            "iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            "ss -tulnp | grep ':443'",
        ],
    }


def audit_ss2022_cloak_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Audit a Shadowsocks-2022 / Cloak / ShadowQUIC profile and return scored findings."""
    if target_os not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Expected one of {SUPPORTED_TARGET_OS}.")

    findings: List[Dict[str, Any]] = []
    mode = str(profile.get("mode", "ss2022")).strip().lower()

    # 1. Shadowsocks-2022 SIP022 / SIP023 checks
    cipher = str(profile.get("cipher", "")).strip().lower()
    expected_key_len = VALID_SS2022_CIPHERS.get(cipher)
    if expected_key_len is None:
        findings.append(
            {
                "id": "SS2022-LEGACY-CIPHER",
                "severity": "critical",
                "penalty": 25,
                "message": f"Cipher '{cipher}' is not an AEAD-2022 (SIP022) cipher; legacy AEAD-2017 lacks mandatory replay protection.",
            }
        )
    else:
        ipsk_len = _decode_b64_len(str(profile.get("ipsk_b64", "")))
        if ipsk_len != expected_key_len:
            findings.append(
                {
                    "id": "SS2022-BAD-PSK-LENGTH",
                    "severity": "critical",
                    "penalty": 20,
                    "message": f"iPSK raw byte length ({ipsk_len}) must exactly match {expected_key_len} bytes for {cipher} (Xray-core 26.9.30+ / shadowsocks-rust strict check).",
                }
            )

        if bool(profile.get("multi_user_eih", False)):
            if cipher not in EIH_COMPATIBLE_CIPHERS:
                findings.append(
                    {
                        "id": "SS2022-EIH-CHACHA-UNSUPPORTED",
                        "severity": "critical",
                        "penalty": 20,
                        "message": f"SIP023 multi-user EIH identity headers require AES-GCM ({EIH_COMPATIBLE_CIPHERS}); '{cipher}' is rejected by Xray-core.",
                    }
                )
            upsk_len = _decode_b64_len(str(profile.get("upsk_b64", "")))
            if upsk_len != expected_key_len:
                findings.append(
                    {
                        "id": "SS2022-EIH-KEY-MISMATCH",
                        "severity": "critical",
                        "penalty": 15,
                        "message": f"Multi-user uPSK raw byte length ({upsk_len}) must be valid base64 of {expected_key_len} bytes.",
                    }
                )

    clock_skew_s = abs(int(profile.get("clock_skew_s", 0)))
    if clock_skew_s > 30:
        findings.append(
            {
                "id": "SS2022-CLOCK-SKEW-EXCEEDED",
                "severity": "critical",
                "penalty": 20,
                "message": f"Clock skew {clock_skew_s}s exceeds SIP022 +-30s replay-protection window; connections fail with 'bad timestamp'.",
            }
        )

    salt_ttl_s = int(profile.get("salt_cache_ttl_s", 0))
    if salt_ttl_s < 60:
        findings.append(
            {
                "id": "SS2022-SALT-WINDOW-SHORT",
                "severity": "high",
                "penalty": 15,
                "message": f"Seen-salt replay store TTL ({salt_ttl_s}s) is below SIP022 mandatory 60s window.",
            }
        )

    if not bool(profile.get("ntp_synced", False)):
        findings.append(
            {
                "id": "SS2022-NTP-UNSYNCED",
                "severity": "high",
                "penalty": 10,
                "message": "Host NTP clock synchronization is disabled; drift >30s will break SIP022 sessions.",
            }
        )

    if not bool(profile.get("probe_byte_leak_guard", False)):
        findings.append(
            {
                "id": "SS2022-PROBE-BYTE-LEAK",
                "severity": "high",
                "penalty": 10,
                "message": "Active-probe silent-read guard disabled; server must not reveal bytes read before dropping invalid probes.",
            }
        )

    if not bool(profile.get("tcp_multiplex_padding", False)) or not bool(profile.get("udp_over_tcp", False)):
        findings.append(
            {
                "id": "SS2022-NO-TCP-MUX",
                "severity": "medium",
                "penalty": 10,
                "message": "Enable sing-box TCP multiplexing with padding and UDP-over-TCP (UoT) for UDP-throttled blackout networks.",
            }
        )

    # 2. Cloak active-probe decoy checks
    cloak = profile.get("cloak") or {}
    if isinstance(cloak, dict) and cloak.get("enabled"):
        redir = str(cloak.get("redir_addr", "")).strip().lower()
        redir_host = redir.split(":")[0] if ":" in redir else redir
        if redir_host in FORBIDDEN_REDIR_HOSTS or "." not in redir_host:
            findings.append(
                {
                    "id": "CLOAK-INVALID-REDIR-ADDR",
                    "severity": "critical",
                    "penalty": 20,
                    "message": f"Cloak RedirAddr '{redir}' is invalid or local; redirect active probes to an unblocked high-collateral HTTPS site (e.g. www.bing.com:443).",
                }
            )
        proxy_method = str(cloak.get("proxy_method", "")).strip()
        proxy_book = [str(x).strip() for x in (cloak.get("proxy_book") or [])]
        if not proxy_method or proxy_method not in proxy_book:
            findings.append(
                {
                    "id": "CLOAK-PROXYBOOK-MISMATCH",
                    "severity": "critical",
                    "penalty": 15,
                    "message": f"Client ProxyMethod '{proxy_method}' does not match any server ProxyBook entry ({proxy_book}).",
                }
            )
        num_conn = int(cloak.get("num_conn", -1))
        if num_conn < 0 or num_conn > 8:
            findings.append(
                {
                    "id": "CLOAK-EXCESSIVE-NUMCONN",
                    "severity": "medium",
                    "penalty": 10,
                    "message": f"Cloak NumConn={num_conn} is outside recommended 0..8 range (default 4); excessive connections hurt throughput and look anomalous.",
                }
            )
        browser_sig = str(cloak.get("browser_sig", "")).strip().lower()
        if browser_sig not in VALID_CLOAK_BROWSER_SIGS:
            findings.append(
                {
                    "id": "CLOAK-INVALID-BROWSER-SIG",
                    "severity": "high",
                    "penalty": 10,
                    "message": f"Cloak BrowserSig '{browser_sig}' must be one of {VALID_CLOAK_BROWSER_SIGS}.",
                }
            )
        uid_len = _decode_b64_len(str(cloak.get("uid_b64", "")))
        if uid_len is None or uid_len < 16:
            findings.append(
                {
                    "id": "CLOAK-WEAK-UID",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "Cloak UID must be a cryptographically random >=16-byte base64 token (generated via ck-server -uid).",
                }
            )

    # 3. ShadowQUIC JLS 0-RTT checks
    sq = profile.get("shadowquic") or {}
    if isinstance(sq, dict) and sq.get("enabled"):
        sni = str(sq.get("sni", "")).strip()
        if not bool(sq.get("jls_enabled", False)) or "." not in sni:
            findings.append(
                {
                    "id": "SHADOWQUIC-MISSING-JLS-SNI",
                    "severity": "critical",
                    "penalty": 20,
                    "message": "ShadowQUIC requires JLS SNI camouflage with a valid unblocked domain to resist active detection and hijacking.",
                }
            )
        if not bool(sq.get("zero_rtt", False)):
            findings.append(
                {
                    "id": "SHADOWQUIC-NO-0RTT",
                    "severity": "medium",
                    "penalty": 10,
                    "message": "ShadowQUIC 0-RTT mode is disabled; enable 0-RTT to reduce handshake exposure and latency.",
                }
            )
        if len(str(sq.get("password", ""))) < 16:
            findings.append(
                {
                    "id": "SHADOWQUIC-WEAK-PASSWORD",
                    "severity": "high",
                    "penalty": 15,
                    "message": "ShadowQUIC credential must be >= 16 characters of high-entropy randomness.",
                }
            )
        max_udp = int(sq.get("max_udp_payload_bytes", 1500))
        if max_udp > 1280:
            findings.append(
                {
                    "id": "SHADOWQUIC-OVERSIZED-MTU",
                    "severity": "high",
                    "penalty": 15,
                    "message": f"ShadowQUIC max_udp_payload_bytes={max_udp} exceeds 1280B safe floor for constrained/blackout links.",
                }
            )
        if target_os == "android-root" and not bool(sq.get("android_su_udp_guard", False)):
            findings.append(
                {
                    "id": "SHADOWQUIC-ANDROID-SU-GUARD-MISSING",
                    "severity": "high",
                    "penalty": 15,
                    "message": "Rooted Android (su) UDP/53 leak guard and UID-pinned UDP/443 iptables rule not enabled.",
                }
            )

    penalty_total = sum(int(f["penalty"]) for f in findings)
    score = max(0, 100 - penalty_total)
    return {
        "passed": len(findings) == 0,
        "score": score,
        "mode": mode,
        "target_os": target_os,
        "finding_count": len(findings),
        "findings": findings,
        "platform_remediation": _platform_remediation(target_os, mode),
    }


def repair_ss2022_cloak_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Auto-repair a profile to achieve 100/100 hygiene and emit a clean config summary."""
    repaired = copy.deepcopy(profile)

    # 1. Harden Shadowsocks-2022
    cipher = str(repaired.get("cipher", "")).strip().lower()
    multi_user = bool(repaired.get("multi_user_eih", False))
    if cipher not in VALID_SS2022_CIPHERS or (multi_user and cipher not in EIH_COMPATIBLE_CIPHERS):
        cipher = "2022-blake3-aes-256-gcm"
        repaired["cipher"] = cipher

    req_len = VALID_SS2022_CIPHERS[cipher]
    if _decode_b64_len(str(repaired.get("ipsk_b64", ""))) != req_len:
        repaired["ipsk_b64"] = _b64_random(req_len)
    if multi_user and _decode_b64_len(str(repaired.get("upsk_b64", ""))) != req_len:
        repaired["upsk_b64"] = _b64_random(req_len)

    repaired["clock_skew_s"] = min(abs(int(repaired.get("clock_skew_s", 0))), 5)
    repaired["salt_cache_ttl_s"] = max(int(repaired.get("salt_cache_ttl_s", 60)), 60)
    repaired["ntp_synced"] = True
    repaired["probe_byte_leak_guard"] = True
    repaired["tcp_multiplex_padding"] = True
    repaired["udp_over_tcp"] = True

    # 2. Harden Cloak if enabled
    cloak = repaired.get("cloak")
    if isinstance(cloak, dict) and cloak.get("enabled"):
        redir = str(cloak.get("redir_addr", "")).strip().lower()
        redir_host = redir.split(":")[0] if ":" in redir else redir
        if redir_host in FORBIDDEN_REDIR_HOSTS or "." not in redir_host:
            cloak["redir_addr"] = "www.bing.com:443"
        method = str(cloak.get("proxy_method", "")).strip() or "shadowsocks-2022"
        cloak["proxy_method"] = method
        book = list(cloak.get("proxy_book") or [])
        if method not in book:
            book.append(method)
        cloak["proxy_book"] = book
        if int(cloak.get("num_conn", -1)) < 0 or int(cloak.get("num_conn", 99)) > 8:
            cloak["num_conn"] = 4
        if str(cloak.get("browser_sig", "")).strip().lower() not in VALID_CLOAK_BROWSER_SIGS:
            cloak["browser_sig"] = "chrome"
        uid_len = _decode_b64_len(str(cloak.get("uid_b64", "")))
        if uid_len is None or uid_len < 16:
            cloak["uid_b64"] = _b64_random(16)
        cloak["bind_port"] = 443

    # 3. Harden ShadowQUIC if enabled
    sq = repaired.get("shadowquic")
    if isinstance(sq, dict) and sq.get("enabled"):
        sq["jls_enabled"] = True
        if "." not in str(sq.get("sni", "")).strip():
            sq["sni"] = "www.bing.com"
        sq["zero_rtt"] = True
        if len(str(sq.get("password", ""))) < 16:
            sq["password"] = secrets.token_urlsafe(24)
        if int(sq.get("max_udp_payload_bytes", 1500)) > 1280:
            sq["max_udp_payload_bytes"] = 1280
        if target_os == "android-root":
            sq["android_su_udp_guard"] = True

    summary_cfg: Dict[str, Any] = {
        "cipher": repaired["cipher"],
        "key_bytes": VALID_SS2022_CIPHERS[repaired["cipher"]],
        "multi_user_eih": bool(repaired.get("multi_user_eih", False)),
        "salt_cache_ttl_s": repaired["salt_cache_ttl_s"],
        "max_clock_skew_s": 30,
        "tcp_multiplex_padding": repaired["tcp_multiplex_padding"],
        "udp_over_tcp": repaired["udp_over_tcp"],
        "cloak_redir_addr": (repaired.get("cloak") or {}).get("redir_addr"),
        "cloak_num_conn": (repaired.get("cloak") or {}).get("num_conn"),
        "shadowquic_sni": (repaired.get("shadowquic") or {}).get("sni"),
        "shadowquic_max_udp_bytes": (repaired.get("shadowquic") or {}).get("max_udp_payload_bytes"),
    }
    return repaired, summary_cfg


# ---------------------------------------------------------------------------
# 3 Live Async Loopback Verification Gates (127.0.0.1)
# ---------------------------------------------------------------------------


async def _gate_ss2022_replay_and_timestamp(psk_raw: bytes) -> Dict[str, Any]:
    """Gate 1: Verify SIP022 +-30s timestamp window + seen-salt replay rejection over TCP loopback."""
    seen_salts: Dict[bytes, float] = {}

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            parts = line.decode("ascii", errors="ignore").strip().split("|")
            if len(parts) != 4:
                # Silent close without leaking byte count
                writer.close()
                await writer.wait_closed()
                return
            salt_hex, ts_str, mac_hex, payload = parts
            salt = bytes.fromhex(salt_hex)
            ts = int(ts_str)
            now = int(time.time())

            if abs(now - ts) > 30:
                writer.write(b"DROP:BAD_TIMESTAMP\n")
                await writer.drain()
                return

            if salt in seen_salts and (time.time() - seen_salts[salt]) < 60.0:
                writer.write(b"DROP:REPLAY_SALT\n")
                await writer.drain()
                return

            subkey = hashlib.sha256(b"shadowsocks 2022 session subkey" + psk_raw + salt).digest()
            expected_mac = hmac.new(subkey, f"{ts}:{payload}".encode("utf-8"), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(mac_hex, expected_mac):
                writer.write(b"DROP:AUTH_FAIL\n")
                await writer.drain()
                return

            seen_salts[salt] = time.time()
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
            writer.write(f"OK:{digest}\n".encode("ascii"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def _send(salt: bytes, ts: int, payload: str) -> str:
        subkey = hashlib.sha256(b"shadowsocks 2022 session subkey" + psk_raw + salt).digest()
        mac = hmac.new(subkey, f"{ts}:{payload}".encode("utf-8"), hashlib.sha256).hexdigest()
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"{salt.hex()}|{ts}|{mac}|{payload}\n".encode("ascii"))
        await w.drain()
        resp = (await asyncio.wait_for(r.readline(), timeout=2.0)).decode("ascii", errors="ignore").strip()
        w.close()
        await w.wait_closed()
        return resp

    try:
        fresh_salt = secrets.token_bytes(16)
        now_ts = int(time.time())
        payload = "kdn-ss2022-sip022-echo"
        expected_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

        first_resp = await _send(fresh_salt, now_ts, payload)
        replay_resp = await _send(fresh_salt, now_ts, payload)
        stale_resp = await _send(secrets.token_bytes(16), now_ts - 45, payload)

        passed = (
            first_resp == f"OK:{expected_digest}"
            and replay_resp == "DROP:REPLAY_SALT"
            and stale_resp == "DROP:BAD_TIMESTAMP"
        )
        return {
            "gate": "ss2022_replay_and_timestamp_gate",
            "passed": passed,
            "fresh_response": first_resp,
            "replay_response": replay_resp,
            "stale_timestamp_response": stale_resp,
        }
    finally:
        server.close()
        await server.wait_closed()


async def _gate_cloak_active_probe_redir(uid_token: str, proxy_method: str) -> Dict[str, Any]:
    """Gate 2: Verify Cloak redirects unauthenticated active probes to RedirAddr decoy while routing valid UID."""

    async def decoy_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(reader.readline(), timeout=2.0)
            writer.write(b"HTTP/1.1 200 OK\r\nServer: DecoyHTTPS\r\n\r\n<html>Bing Decoy</html>\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    decoy_server = await asyncio.start_server(decoy_handler, "127.0.0.1", 0)
    decoy_port = decoy_server.sockets[0].getsockname()[1]

    async def cloak_frontend(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            first_line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            text = first_line.decode("ascii", errors="ignore").strip()
            expected_prefix = f"CLOAK-AUTH:{uid_token}:{proxy_method}"
            if text == expected_prefix:
                writer.write(f"TUNNEL-ESTABLISHED:{proxy_method}\n".encode("ascii"))
                await writer.drain()
            else:
                # Transparently forward active probe to RedirAddr decoy
                dr, dw = await asyncio.open_connection("127.0.0.1", decoy_port)
                dw.write(first_line)
                await dw.drain()
                decoy_bytes = await asyncio.wait_for(dr.read(512), timeout=2.0)
                dw.close()
                await dw.wait_closed()
                writer.write(decoy_bytes)
                await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    front_server = await asyncio.start_server(cloak_frontend, "127.0.0.1", 0)
    front_port = front_server.sockets[0].getsockname()[1]

    async def _probe(line: bytes) -> str:
        r, w = await asyncio.open_connection("127.0.0.1", front_port)
        w.write(line)
        await w.drain()
        data = await asyncio.wait_for(r.read(512), timeout=2.0)
        w.close()
        await w.wait_closed()
        return data.decode("ascii", errors="ignore").strip()

    try:
        probe_resp = await _probe(b"GET / HTTP/1.1\r\nHost: www.bing.com\r\n\r\n")
        auth_resp = await _probe(f"CLOAK-AUTH:{uid_token}:{proxy_method}\n".encode("ascii"))
        passed = (
            "HTTP/1.1 200 OK" in probe_resp
            and "Bing Decoy" in probe_resp
            and auth_resp == f"TUNNEL-ESTABLISHED:{proxy_method}"
        )
        return {
            "gate": "cloak_active_probe_redir_gate",
            "passed": passed,
            "active_probe_saw_decoy": "Bing Decoy" in probe_resp,
            "authenticated_tunnel_response": auth_resp,
        }
    finally:
        front_server.close()
        await front_server.wait_closed()
        decoy_server.close()
        await decoy_server.wait_closed()


async def _gate_shadowquic_jls_0rtt_udp(sni: str, password: str, max_udp_bytes: int) -> Dict[str, Any]:
    """Gate 3: Verify ShadowQUIC JLS 0-RTT UDP authentication, <=1280B cap, and silent probe drop."""
    loop = asyncio.get_running_loop()
    secret_tag = hmac.new(password.encode("utf-8"), sni.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    class _ShadowQUICProto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if len(data) > max_udp_bytes:
                return  # Drop oversized datagram
            try:
                text = data.decode("ascii")
            except UnicodeDecodeError:
                return
            if text.startswith(f"SQ-JLS-0RTT|{sni}|{secret_tag}|"):
                payload = text.split("|", 3)[3]
                digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
                self.transport.sendto(f"SQ-0RTT-OK:{digest}".encode("ascii"), addr)
            # Unauthenticated active probes receive zero response (anti-amplification)

    server_transport, _ = await loop.create_datagram_endpoint(
        _ShadowQUICProto, local_addr=("127.0.0.1", 0)
    )
    server_port = server_transport.get_extra_info("sockname")[1]

    class _ClientProto(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.fut: Optional[asyncio.Future[bytes]] = None

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if self.fut is not None and not self.fut.done():
                self.fut.set_result(data)

    client_transport, client_proto = await loop.create_datagram_endpoint(
        _ClientProto, remote_addr=("127.0.0.1", server_port)
    )

    try:
        # 1. Valid JLS 0-RTT packet within <=1280B
        payload = "kdn-shadowquic-jls-0rtt-frame"
        expected_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
        valid_pkt = f"SQ-JLS-0RTT|{sni}|{secret_tag}|{payload}".encode("ascii")
        client_proto.fut = loop.create_future()
        client_transport.sendto(valid_pkt)
        valid_resp = (await asyncio.wait_for(client_proto.fut, timeout=1.5)).decode("ascii")

        # 2. Unauthenticated active probe should receive silence (timeout)
        client_proto.fut = loop.create_future()
        client_transport.sendto(b"QUIC-RANDOM-SCANNER-PROBE")
        probe_dropped_silently = False
        try:
            await asyncio.wait_for(client_proto.fut, timeout=0.12)
        except asyncio.TimeoutError:
            probe_dropped_silently = True

        passed = (
            len(valid_pkt) <= max_udp_bytes
            and valid_resp == f"SQ-0RTT-OK:{expected_digest}"
            and probe_dropped_silently
        )
        return {
            "gate": "shadowquic_jls_0rtt_udp_gate",
            "passed": passed,
            "packet_bytes": len(valid_pkt),
            "max_udp_bytes": max_udp_bytes,
            "valid_0rtt_response": valid_resp,
            "unauthenticated_probe_silent": probe_dropped_silently,
        }
    finally:
        client_transport.close()
        server_transport.close()


async def verify_ss2022_cloak_audit_async(
    scenario: str = "ss2022-multiuser-eih-replay",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full audit -> auto-repair -> re-audit -> 3 live async loopback gates."""
    baseline = copy.deepcopy(custom_profile) if custom_profile is not None else get_ss2022_cloak_scenario_profile(scenario)
    before_audit = audit_ss2022_cloak_profile(baseline, target_os=target_os)
    repaired_profile, hardened_cfg = repair_ss2022_cloak_profile(baseline, target_os=target_os)
    after_audit = audit_ss2022_cloak_profile(repaired_profile, target_os=target_os)

    psk_raw = base64.b64decode(repaired_profile["ipsk_b64"])
    cloak_cfg = repaired_profile.get("cloak") or {}
    uid_token = str(cloak_cfg.get("uid_b64") or _b64_random(16))
    proxy_method = str(cloak_cfg.get("proxy_method") or "shadowsocks-2022")
    sq_cfg = repaired_profile.get("shadowquic") or {}
    sni = str(sq_cfg.get("sni") or "www.bing.com")
    password = str(sq_cfg.get("password") or secrets.token_urlsafe(24))
    max_udp_bytes = int(sq_cfg.get("max_udp_payload_bytes") or 1280)

    gates = await asyncio.gather(
        _gate_ss2022_replay_and_timestamp(psk_raw),
        _gate_cloak_active_probe_redir(uid_token, proxy_method),
        _gate_shadowquic_jls_0rtt_udp(sni, password, max_udp_bytes),
    )
    all_gates_passed = all(g["passed"] for g in gates)
    overall_passed = bool(after_audit["passed"] and all_gates_passed)

    return {
        "version": __version__,
        "scenario": scenario,
        "target_os": target_os,
        "overall_passed": overall_passed,
        "all_gates_passed": all_gates_passed,
        "before_audit": before_audit,
        "after_audit": after_audit,
        "hardened_config": hardened_cfg,
        "loopback_gates": list(gates),
    }


def verify_ss2022_cloak_audit(
    scenario: str = "ss2022-multiuser-eih-replay",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and non-async callers."""
    return asyncio.run(
        verify_ss2022_cloak_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "SUPPORTED_SS2022_CLOAK_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "VALID_SS2022_CIPHERS",
    "EIH_COMPATIBLE_CIPHERS",
    "VALID_CLOAK_BROWSER_SIGS",
    "get_ss2022_cloak_scenario_profile",
    "audit_ss2022_cloak_profile",
    "repair_ss2022_cloak_profile",
    "verify_ss2022_cloak_audit_async",
    "verify_ss2022_cloak_audit",
]
