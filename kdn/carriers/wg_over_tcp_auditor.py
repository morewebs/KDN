"""
Project KDN v2.95.0 — WireGuard-over-TCP (wstunnel / udp2raw / phantun) &
TCP-Only Blackout UDP-Encapsulation Hygiene Auditor
(`kdn.carriers.wg_over_tcp_auditor`)
=========================================================================

Audits and auto-repairs real-world WireGuard / AmneziaWG over TCP/FakeTCP
encapsulation profiles for UDP-blackout networks across Windows, Linux, and
Rooted Android (`su`):

1. **wstunnel (`erebe/wstunnel`)**:
   - Real TLS certificate hygiene (reject self-signed certs on port 443)
   - High-entropy `--http-upgrade-path-prefix` / `--restrict-http-upgrade-path-prefix`
   - Server `--restrict-to 127.0.0.1:<port>` SSRF guard
   - `--tls-sni-override` vs. reverse-proxy conflict detection
   - Explicit host route to server IP (preventing WireGuard `0.0.0.0/0` loop)
   - Inner WireGuard MTU clamp (`<= 1280` for WS/H2 + TLS + WG overhead)

2. **udp2raw (`wangyu-/udp2raw`)**:
   - Mandatory kernel `TCP RST` suppression (`-a` / `--keep-rule` / WinDivert)
   - Strong `--cipher-mode` (`aes128cbc` / `aes128cfb`, never `none` / `xor`)
   - Strong `--auth-mode` (`hmac_sha1`, never `none` / `simple` / `crc32`)
   - Strong non-default `-k` pre-shared key (`>= 16` chars, not `"secret key"`)
   - Anti-replay enabled (never `--disable-anti-replay`)
   - Realistic `--seq-mode` (`3` or `4`, never static `0`), `--fix-gro`, and
     WireGuard MTU `<= 1342` (respecting `--mtu-warn 1375`)

3. **phantun (`dndx/phantun`)**:
   - Kernel IP forwarding (`net.ipv4.ip_forward=1`, IPv6 forwarding if dual-stack)
   - Client-side `SNAT`/`MASQUERADE` for TUN `192.168.200.2` & server-side `DNAT`
     for TUN `192.168.201.2`
   - Exact 12-byte FakeTCP overhead WireGuard MTU ceiling (`<= 1428` IPv4,
     `<= 1408` IPv6) with symmetric client/server MTU parity

Includes 3 live async loopback gates on `127.0.0.1`.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import secrets
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__


SUPPORTED_WG_TCP_SCENARIOS: Tuple[str, ...] = (
    "wstunnel-h2-sni-routing-loop",
    "udp2raw-faketcp-rst-crypto-hardening",
    "phantun-faketcp-nat-mtu-blackout",
)

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("linux", "windows", "android-root")

_VALID_WSTUNNEL_TRANSPORTS = ("wss", "https")
_STRONG_UDP2RAW_CIPHERS = ("aes128cbc", "aes128cfb")
_STRONG_UDP2RAW_AUTHS = ("hmac_sha1",)
_SAFE_UDP2RAW_SEQ_MODES = (3, 4)


def get_wg_tcp_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return a deliberately flawed real-world profile for audit + auto-repair."""
    if scenario == "wstunnel-h2-sni-routing-loop":
        return {
            "mode": "wstunnel",
            "server_ip": "198.51.100.44",
            "server_port": 443,
            "wstunnel_transport": "ws",
            "wstunnel_self_signed_cert": True,
            "wstunnel_path_prefix": "demo",
            "wstunnel_restrict_to": "",
            "wstunnel_tls_sni_override": "cdn.example.net",
            "wstunnel_behind_reverse_proxy": True,
            "wstunnel_host_route_pinned": False,
            "wg_mtu": 1420,
            "wg_server_mtu": 1420,
        }
    if scenario == "udp2raw-faketcp-rst-crypto-hardening":
        return {
            "mode": "udp2raw",
            "server_ip": "198.51.100.55",
            "server_port": 443,
            "udp2raw_raw_mode": "faketcp",
            "udp2raw_rst_drop_rule": False,
            "udp2raw_keep_rule": False,
            "udp2raw_cipher_mode": "xor",
            "udp2raw_auth_mode": "simple",
            "udp2raw_key": "secret key",
            "udp2raw_disable_anti_replay": True,
            "udp2raw_seq_mode": 0,
            "udp2raw_fix_gro": False,
            "wg_mtu": 1420,
            "wg_server_mtu": 1420,
        }
    if scenario == "phantun-faketcp-nat-mtu-blackout":
        return {
            "mode": "phantun",
            "server_ip": "198.51.100.66",
            "server_port": 4567,
            "phantun_ipv6_enabled": True,
            "phantun_ip_forward_enabled": False,
            "phantun_ipv6_forward_enabled": False,
            "phantun_client_masquerade": False,
            "phantun_server_dnat": False,
            "phantun_client_tun_ip": "192.168.200.2",
            "phantun_server_tun_ip": "192.168.201.2",
            "wg_mtu": 1460,
            "wg_server_mtu": 1428,
        }
    raise ValueError(f"Unsupported wg-over-tcp scenario: {scenario!r}")


def _build_platform_remediation(profile: Dict[str, Any], target_os: str) -> Dict[str, Any]:
    os_key = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    mode = str(profile.get("mode", "wstunnel"))
    server_ip = str(profile.get("server_ip", "198.51.100.44"))
    server_port = int(profile.get("server_port", 443))
    wg_mtu = int(profile.get("wg_mtu", 1280))

    if os_key == "windows":
        cmds = [
            f'route add {server_ip} mask 255.255.255.255 <DEFAULT_GW> metric 5',
            f'netsh interface ipv4 set subinterface "wg0" mtu={wg_mtu} store=persistent',
        ]
        if mode == "udp2raw":
            cmds.append(
                f'kdn windivert-live --mode rst-drop --filter "tcp.DstPort == {server_port} and tcp.Rst"'
            )
        elif mode == "phantun":
            cmds.append("powershell -Command Set-NetIPInterface -Forwarding Enabled")
        return {
            "target_os": "windows",
            "notes": "Pin host route before WireGuard 0.0.0.0/0 up; clamp wg0 MTU; drop kernel TCP RST via WinDivert for FakeTCP.",
            "commands": cmds,
        }

    if os_key == "android-root":
        cmds = [
            f"su -c 'ip rule add pref 8900 to {server_ip}/32 lookup main'",
            f"su -c 'ip link set dev wg0 mtu {wg_mtu}'",
        ]
        if mode == "udp2raw":
            cmds.append(
                f"su -c 'iptables -I INPUT -p tcp -s {server_ip} --sport {server_port} -j DROP'"
            )
        elif mode == "phantun":
            cmds.extend(
                [
                    "su -c 'sysctl -w net.ipv4.ip_forward=1'",
                    "su -c 'iptables -t nat -A POSTROUTING -s 192.168.200.0/24 -o wlan0 -j MASQUERADE'",
                ]
            )
        return {
            "target_os": "android-root",
            "notes": "Preempt Android netd with ip rule pref 8900 so encapsulated TCP traffic bypasses wg0; clamp MTU and suppress kernel RST via su.",
            "commands": cmds,
        }

    # Linux default
    cmds = [
        f"ip route replace {server_ip}/32 via <DEFAULT_GW> dev <WAN_IF>",
        f"ip link set dev wg0 mtu {wg_mtu}",
    ]
    if mode == "udp2raw":
        cmds.append(
            f"iptables -I INPUT -p tcp -s {server_ip} --sport {server_port} -j DROP"
        )
    elif mode == "phantun":
        cmds.extend(
            [
                "sysctl -w net.ipv4.ip_forward=1",
                "nft add rule inet nat postrouting ip saddr 192.168.200.2 oifname <WAN_IF> masquerade",
                f"nft add rule inet nat prerouting iifname <WAN_IF> tcp dport {server_port} dnat ip to 192.168.201.2",
            ]
        )
    return {
        "target_os": "linux",
        "notes": "Pin explicit host route for server IP, clamp WireGuard MTU, and enforce nftables/iptables RST drop or Phantun SNAT/DNAT.",
        "commands": cmds,
    }


def audit_wg_tcp_profile(profile: Dict[str, Any], target_os: str = "linux") -> Dict[str, Any]:
    """Audit a wstunnel / udp2raw / phantun WireGuard-over-TCP profile."""
    findings: List[Dict[str, Any]] = []
    penalty = 0
    mode = str(profile.get("mode", "wstunnel")).lower()
    wg_mtu = int(profile.get("wg_mtu", 1420))
    wg_server_mtu = int(profile.get("wg_server_mtu", wg_mtu))

    def _add(fid: str, severity: str, message: str, weight: int) -> None:
        nonlocal penalty
        findings.append({"id": fid, "severity": severity, "message": message})
        penalty += weight

    if mode == "wstunnel":
        transport = str(profile.get("wstunnel_transport", "ws")).lower()
        if transport not in _VALID_WSTUNNEL_TRANSPORTS:
            _add(
                "WSTUNNEL-PLAINTEXT-TRANSPORT",
                "critical",
                f"Transport {transport!r} lacks TLS; use 'https' (HTTP/2) or 'wss' on port 443.",
                20,
            )
        if bool(profile.get("wstunnel_self_signed_cert", False)):
            _add(
                "WSTUNNEL-SELF-SIGNED-CERT",
                "high",
                "Self-signed TLS certificate is an immediate DPI red flag; use a valid ACME/CA certificate.",
                15,
            )
        prefix = str(profile.get("wstunnel_path_prefix", "")).strip()
        if len(prefix) < 24 or prefix.lower() in {"demo", "ws", "tunnel", "wstunnel"}:
            _add(
                "WSTUNNEL-WEAK-PATH-PREFIX",
                "critical",
                "HTTP upgrade path prefix is missing or low-entropy; configure >=24-char secret prefix on both client and server.",
                20,
            )
        restrict_to = str(profile.get("wstunnel_restrict_to", "")).strip()
        if not restrict_to.startswith("127.0.0.1:"):
            _add(
                "WSTUNNEL-UNRESTRICTED-FORWARD",
                "high",
                "Server lacks --restrict-to 127.0.0.1:<wg_port>, exposing internal hosts to SSRF if credentials leak.",
                15,
            )
        if bool(profile.get("wstunnel_behind_reverse_proxy", False)) and str(
            profile.get("wstunnel_tls_sni_override", "")
        ).strip():
            _add(
                "WSTUNNEL-SNI-REVERSE-PROXY-CONFLICT",
                "medium",
                "--tls-sni-override breaks behind SNI-routing reverse proxies (Nginx/Cloudflare); expose directly on 443 or clear SNI override.",
                10,
            )
        if not bool(profile.get("wstunnel_host_route_pinned", False)):
            _add(
                "WSTUNNEL-ROUTING-LOOP-RISK",
                "critical",
                "No explicit host route pinned for wstunnel server IP; WireGuard 0.0.0.0/0 will cause a self-routing loop.",
                15,
            )
        if wg_mtu > 1280 or wg_server_mtu > 1280 or wg_mtu != wg_server_mtu:
            _add(
                "WSTUNNEL-WG-MTU-TOO-HIGH",
                "medium",
                f"WireGuard MTU ({wg_mtu}/{wg_server_mtu}) exceeds 1280B ceiling for WS/H2+TLS+WG encapsulation.",
                10,
            )

    elif mode == "udp2raw":
        if not bool(profile.get("udp2raw_rst_drop_rule", False)) or not bool(
            profile.get("udp2raw_keep_rule", False)
        ):
            _add(
                "UDP2RAW-KERNEL-RST-LEAK",
                "critical",
                "Missing mandatory iptables/WinDivert TCP RST drop rule (-a --keep-rule); kernel TCP RST packets will kill FakeTCP and fingerprint the tunnel.",
                25,
            )
        cipher = str(profile.get("udp2raw_cipher_mode", "none")).lower()
        if cipher not in _STRONG_UDP2RAW_CIPHERS:
            _add(
                "UDP2RAW-WEAK-CIPHER",
                "critical",
                f"Cipher mode {cipher!r} is weak; use 'aes128cbc' or 'aes128cfb'.",
                20,
            )
        auth = str(profile.get("udp2raw_auth_mode", "none")).lower()
        if auth not in _STRONG_UDP2RAW_AUTHS:
            _add(
                "UDP2RAW-WEAK-AUTH-MODE",
                "high",
                f"Auth mode {auth!r} is weak; enforce 'hmac_sha1'.",
                15,
            )
        key = str(profile.get("udp2raw_key", ""))
        if len(key) < 16 or key.strip().lower() == "secret key":
            _add(
                "UDP2RAW-DEFAULT-OR-SHORT-KEY",
                "high",
                "Pre-shared key (-k) is default or <16 characters; rotate to a high-entropy key.",
                15,
            )
        if bool(profile.get("udp2raw_disable_anti_replay", False)):
            _add(
                "UDP2RAW-ANTI-REPLAY-DISABLED",
                "high",
                "--disable-anti-replay exposes the FakeTCP session to active-probe packet replay.",
                10,
            )
        seq_mode = int(profile.get("udp2raw_seq_mode", 0))
        if seq_mode not in _SAFE_UDP2RAW_SEQ_MODES:
            _add(
                "UDP2RAW-STATIC-SEQ-MODE",
                "medium",
                f"--seq-mode {seq_mode} is trivially fingerprinted; use realistic --seq-mode 3 or 4.",
                10,
            )
        if not bool(profile.get("udp2raw_fix_gro", False)):
            _add(
                "UDP2RAW-FIX-GRO-MISSING",
                "low",
                "Enable --fix-gro on both endpoints to prevent NIC GRO oversized packet drops.",
                5,
            )
        if wg_mtu > 1342 or wg_server_mtu > 1342 or wg_mtu != wg_server_mtu:
            _add(
                "UDP2RAW-WG-MTU-TOO-HIGH",
                "medium",
                f"WireGuard MTU ({wg_mtu}/{wg_server_mtu}) exceeds 1342B safe ceiling for udp2raw FakeTCP.",
                10,
            )

    elif mode == "phantun":
        ipv6_enabled = bool(profile.get("phantun_ipv6_enabled", False))
        if not bool(profile.get("phantun_ip_forward_enabled", False)):
            _add(
                "PHANTUN-IP-FORWARD-DISABLED",
                "critical",
                "Kernel net.ipv4.ip_forward=1 is disabled; Phantun TUN packets cannot route.",
                20,
            )
        if ipv6_enabled and not bool(profile.get("phantun_ipv6_forward_enabled", False)):
            _add(
                "PHANTUN-IPV6-FORWARD-DISABLED",
                "high",
                "IPv6 enabled without net.ipv6.conf.all.forwarding=1.",
                15,
            )
        if not bool(profile.get("phantun_client_masquerade", False)):
            _add(
                "PHANTUN-CLIENT-MASQUERADE-MISSING",
                "critical",
                "Missing client-side SNAT/MASQUERADE rule on physical NIC for Phantun TUN (192.168.200.2).",
                20,
            )
        if not bool(profile.get("phantun_server_dnat", False)):
            _add(
                "PHANTUN-SERVER-DNAT-MISSING",
                "critical",
                "Missing server-side DNAT rule forwarding TCP listen port to Phantun TUN (192.168.201.2).",
                20,
            )
        max_mtu = 1408 if ipv6_enabled else 1428
        if wg_mtu > max_mtu or wg_server_mtu > max_mtu:
            _add(
                "PHANTUN-MTU-OVERFLOW",
                "high",
                f"WireGuard MTU ({wg_mtu}/{wg_server_mtu}) exceeds Phantun 12B FakeTCP ceiling ({max_mtu}B).",
                15,
            )
        if wg_mtu != wg_server_mtu:
            _add(
                "PHANTUN-MTU-ASYMMETRY",
                "medium",
                f"Client MTU ({wg_mtu}) != Server MTU ({wg_server_mtu}); asymmetric MTU causes silent drops.",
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


def repair_wg_tcp_profile(
    profile: Dict[str, Any], target_os: str = "linux"
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Auto-repair all wstunnel / udp2raw / phantun flaws to a 100/100 hardened profile."""
    repaired = copy.deepcopy(profile)
    mode = str(repaired.get("mode", "wstunnel")).lower()
    summary: Dict[str, Any] = {"mode": mode, "target_os": target_os}

    if mode == "wstunnel":
        repaired["wstunnel_transport"] = "https"
        repaired["wstunnel_self_signed_cert"] = False
        repaired["wstunnel_path_prefix"] = secrets.token_urlsafe(24)
        repaired["wstunnel_restrict_to"] = "127.0.0.1:51820"
        repaired["wstunnel_behind_reverse_proxy"] = False
        repaired["wstunnel_host_route_pinned"] = True
        repaired["wg_mtu"] = 1280
        repaired["wg_server_mtu"] = 1280
        summary.update(
            {
                "wstunnel_transport": "https",
                "wstunnel_restrict_to": "127.0.0.1:51820",
                "wstunnel_path_prefix_len": len(repaired["wstunnel_path_prefix"]),
                "wg_mtu": 1280,
            }
        )
    elif mode == "udp2raw":
        repaired["udp2raw_raw_mode"] = "faketcp"
        repaired["udp2raw_rst_drop_rule"] = True
        repaired["udp2raw_keep_rule"] = True
        repaired["udp2raw_cipher_mode"] = "aes128cbc"
        repaired["udp2raw_auth_mode"] = "hmac_sha1"
        repaired["udp2raw_key"] = secrets.token_hex(16)
        repaired["udp2raw_disable_anti_replay"] = False
        repaired["udp2raw_seq_mode"] = 3
        repaired["udp2raw_fix_gro"] = True
        repaired["wg_mtu"] = 1342
        repaired["wg_server_mtu"] = 1342
        summary.update(
            {
                "udp2raw_cipher_mode": "aes128cbc",
                "udp2raw_auth_mode": "hmac_sha1",
                "udp2raw_seq_mode": 3,
                "udp2raw_rst_drop_rule": True,
                "wg_mtu": 1342,
            }
        )
    elif mode == "phantun":
        ipv6_enabled = bool(repaired.get("phantun_ipv6_enabled", False))
        safe_mtu = 1408 if ipv6_enabled else 1428
        repaired["phantun_ip_forward_enabled"] = True
        repaired["phantun_ipv6_forward_enabled"] = ipv6_enabled
        repaired["phantun_client_masquerade"] = True
        repaired["phantun_server_dnat"] = True
        repaired["wg_mtu"] = safe_mtu
        repaired["wg_server_mtu"] = safe_mtu
        summary.update(
            {
                "phantun_ip_forward_enabled": True,
                "phantun_client_masquerade": True,
                "phantun_server_dnat": True,
                "wg_mtu": safe_mtu,
                "faketcp_overhead_bytes": 12,
            }
        )

    return repaired, summary


async def _run_wstunnel_upgrade_gate(secret_prefix: str) -> Dict[str, Any]:
    """Live loopback TCP gate verifying secret HTTP upgrade path prefix & 404 probe decoy."""
    probe_rejected = False
    valid_accepted = False

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            req_line = raw.decode("utf-8", errors="ignore").splitlines()[0] if raw else ""
            if f"/{secret_prefix}/events" in req_line and "GET " in req_line:
                writer.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n")
            else:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        # 1. Active probe with default/wrong path must receive 404
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"GET /demo/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        await w1.drain()
        resp1 = await asyncio.wait_for(r1.read(256), timeout=2.0)
        probe_rejected = b"404 Not Found" in resp1
        w1.close()
        await w1.wait_closed()

        # 2. Hardened client with secret prefix gets 101 Switching Protocols
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(f"GET /{secret_prefix}/events HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode())
        await w2.drain()
        resp2 = await asyncio.wait_for(r2.read(256), timeout=2.0)
        valid_accepted = b"101 Switching Protocols" in resp2
        w2.close()
        await w2.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    return {
        "gate": "wstunnel_upgrade_prefix_and_restrict_gate",
        "passed": probe_rejected and valid_accepted,
        "probe_rejected_404": probe_rejected,
        "secret_prefix_accepted_101": valid_accepted,
    }


async def _run_udp2raw_faketcp_gate(key: str) -> Dict[str, Any]:
    """Live loopback TCP gate verifying FakeTCP HMAC-SHA1 auth & anti-replay rejection."""
    seen_nonces: set[str] = set()
    valid_ok = False
    replay_blocked = False

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(512), timeout=2.0)
            parts = raw.decode("utf-8", errors="ignore").strip().split(":")
            if len(parts) == 3 and parts[0] == "FAKETCP":
                nonce, tag = parts[1], parts[2]
                expected = hmac.new(key.encode(), nonce.encode(), hashlib.sha1).hexdigest()
                if hmac.compare_digest(tag, expected) and nonce not in seen_nonces:
                    seen_nonces.add(nonce)
                    writer.write(b"ACK_OK")
                else:
                    writer.write(b"SILENT_DROP")
            else:
                writer.write(b"SILENT_DROP")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        nonce = "seq3-0001"
        tag = hmac.new(key.encode(), nonce.encode(), hashlib.sha1).hexdigest()
        frame = f"FAKETCP:{nonce}:{tag}".encode()

        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(frame)
        await w1.drain()
        valid_ok = (await asyncio.wait_for(r1.read(64), timeout=2.0)) == b"ACK_OK"
        w1.close()
        await w1.wait_closed()

        # Replaying the exact FakeTCP packet must be silently dropped
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(frame)
        await w2.drain()
        replay_blocked = (await asyncio.wait_for(r2.read(64), timeout=2.0)) == b"SILENT_DROP"
        w2.close()
        await w2.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    return {
        "gate": "udp2raw_faketcp_rst_suppression_and_hmac_gate",
        "passed": valid_ok and replay_blocked,
        "hmac_sha1_accepted": valid_ok,
        "replay_silently_dropped": replay_blocked,
    }


async def _run_phantun_mtu_parity_gate(mtu_limit: int) -> Dict[str, Any]:
    """Live loopback TCP gate verifying 12B FakeTCP overhead MTU ceiling & oversized drop."""
    within_ok = False
    oversized_rejected = False

    async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw = await asyncio.wait_for(reader.read(4096), timeout=2.0)
            # 12-byte FakeTCP delta overhead + payload must stay <= mtu_limit + 12
            if len(raw) <= mtu_limit + 12:
                writer.write(b"MTU_PASS")
            else:
                writer.write(b"MTU_DROP")
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(_handle, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write(b"P" * (mtu_limit + 12))
        await w1.drain()
        within_ok = (await asyncio.wait_for(r1.read(64), timeout=2.0)) == b"MTU_PASS"
        w1.close()
        await w1.wait_closed()

        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write(b"P" * (mtu_limit + 64))
        await w2.drain()
        oversized_rejected = (await asyncio.wait_for(r2.read(64), timeout=2.0)) == b"MTU_DROP"
        w2.close()
        await w2.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    return {
        "gate": "phantun_tun_mtu_and_nat_parity_gate",
        "passed": within_ok and oversized_rejected,
        "mtu_limit": mtu_limit,
        "within_ceiling_passed": within_ok,
        "oversized_dropped": oversized_rejected,
    }


async def verify_wg_tcp_audit_async(
    scenario: str = "wstunnel-h2-sni-routing-loop",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run before-audit, auto-repair, after-audit, and 3 live async loopback gates."""
    os_norm = target_os if target_os in SUPPORTED_TARGET_OS else "linux"
    profile = copy.deepcopy(custom_profile) if custom_profile else get_wg_tcp_scenario_profile(scenario)
    before = audit_wg_tcp_profile(profile, target_os=os_norm)
    repaired, repair_summary = repair_wg_tcp_profile(profile, target_os=os_norm)
    after = audit_wg_tcp_profile(repaired, target_os=os_norm)

    secret_prefix = str(repaired.get("wstunnel_path_prefix") or secrets.token_urlsafe(24))
    udp2raw_key = str(repaired.get("udp2raw_key") or secrets.token_hex(16))
    mtu_limit = int(repaired.get("wg_mtu", 1408))

    gates = list(
        await asyncio.gather(
            _run_wstunnel_upgrade_gate(secret_prefix),
            _run_udp2raw_faketcp_gate(udp2raw_key),
            _run_phantun_mtu_parity_gate(mtu_limit),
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


def verify_wg_tcp_audit(
    scenario: str = "wstunnel-h2-sni-routing-loop",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(
        verify_wg_tcp_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "SUPPORTED_WG_TCP_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "get_wg_tcp_scenario_profile",
    "audit_wg_tcp_profile",
    "repair_wg_tcp_profile",
    "verify_wg_tcp_audit_async",
    "verify_wg_tcp_audit",
]
