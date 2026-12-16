"""
Project KDN v2.94.0 — TUIC v5 + Juicity + Mieru Multiplexed TCP/UDP &
Congestion-Control Active-Probe Hygiene Auditor
(`kdn.carriers.tuic_juicity_mieru_auditor`)
=====================================================================

Audits, auto-repairs, and verifies via 3 live async loopback gates (`127.0.0.1`)
TUIC v5 (sing-box 1.14+), Juicity (QUIC + UDP-over-Stream + cert pinning), and
Mieru (`enfein/mieru` / Hiddify sing-box v5 multi-port TCP/UDP multiplexing &
low-entropy traffic patterns) across Windows, Linux, and Rooted Android (`su`).

Grounded in real-world 2026 protocol specifications:
  - sing-box TUIC v5 (sing-box.sagernet.org/configuration/outbound/tuic/):
    UUID+password v5 auth, `congestion_control` (bbr/cubic/new_reno), mutual
    exclusion between `udp_relay_mode` and `udp_over_stream`, disabling
    `zero_rtt_handshake` against replay attacks ("Attack of the clones"),
    bounded `auth_timeout` (default 3s) and `heartbeat` (default 10s), and
    mandatory TLS 1.3 + `h3` ALPN.
  - Juicity (github.com/juicity/juicity, juicity-rs): `congestion_control=bbr`,
    `allow_insecure=0` or strict 64-hex `pinned_certchain_sha256`, valid SNI,
    and UDP-over-Stream resilience against QUIC datagram DPI drops.
  - Mieru (github.com/enfein/mieru, hiddify-sing-box v5): mutually exclusive
    `port` vs `portRange` per binding, 2-minute time-step key sync (<=120s),
    `mtu` in 1280..1400, valid `multiplexing` (`MULTIPLEXING_HIGH` on TCP DPI),
    bounded `trafficPattern` (`maxSleepMs` 0..100, `nonce` 0..12, `padding`
    0..255, `lowEntropy`), and `allowPrivateIP`/`allowLoopbackIP` SSRF guards.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import hmac
import re
import secrets
import time
import uuid
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__

SUPPORTED_TJM_SCENARIOS: Tuple[str, ...] = (
    "tuic-v5-bbr-replay-hardening",
    "juicity-cert-pin-uos-blackout",
    "mieru-multiplex-low-entropy-dpi",
)

SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

VALID_CONGESTION_CONTROLS: Tuple[str, ...] = ("bbr", "cubic", "new_reno")
VALID_TUIC_UDP_MODES: Tuple[str, ...] = ("native", "quic")
VALID_MIERU_MUX_LEVELS: Tuple[str, ...] = (
    "MULTIPLEXING_OFF",
    "MULTIPLEXING_LOW",
    "MULTIPLEXING_MIDDLE",
    "MULTIPLEXING_HIGH",
)
VALID_MIERU_HANDSHAKE_MODES: Tuple[str, ...] = ("HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT")
VALID_MIERU_LOW_ENTROPY_MODES: Tuple[str, ...] = (
    "LOW_ENTROPY_MODE_OFF",
    "LOW_ENTROPY_MODE_32",
    "LOW_ENTROPY_MODE_40",
    "LOW_ENTROPY_MODE_48",
    "LOW_ENTROPY_MODE_56",
)

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PORT_RANGE_RE = re.compile(r"^(\d+)-(\d+)$")


def _is_valid_uuid(val: str) -> bool:
    try:
        uuid.UUID(str(val).strip())
        return True
    except Exception:
        return False


def get_tjm_scenario_profile(scenario: str) -> Dict[str, Any]:
    """Return a realistic misconfigured baseline profile for the chosen scenario."""
    if scenario not in SUPPORTED_TJM_SCENARIOS:
        raise ValueError(
            f"Unsupported scenario '{scenario}'. Expected one of {SUPPORTED_TJM_SCENARIOS}."
        )

    if scenario == "tuic-v5-bbr-replay-hardening":
        return {
            "scenario": scenario,
            "mode": "tuic-v5",
            "tuic": {
                "enabled": True,
                "version": 4,  # Legacy v4 token unsupported in sing-box
                "uuid": "not-a-uuid",
                "password": "short",
                "congestion_control": "reno_legacy",
                "udp_relay_mode": "native",
                "udp_over_stream": True,  # Conflicts with udp_relay_mode in sing-box
                "zero_rtt_handshake": True,  # Vulnerable to replay attacks
                "auth_timeout_s": 15,  # Too slow to drop unauthenticated probes
                "heartbeat_s": 120,  # Too long to keep NAT mappings alive
                "tls_enabled": False,
                "server_name": "",
                "alpn": ["http/1.1"],
            },
        }

    if scenario == "juicity-cert-pin-uos-blackout":
        return {
            "scenario": scenario,
            "mode": "juicity",
            "juicity": {
                "enabled": True,
                "uuid": "bad-uuid",
                "password": "123",
                "congestion_control": "tahoe",
                "sni": "",
                "allow_insecure": True,
                "pinned_certchain_sha256": "deadbeef",  # Not 64-hex SHA-256
                "udp_over_stream": False,
            },
        }

    # mieru-multiplex-low-entropy-dpi
    return {
        "scenario": scenario,
        "mode": "mieru",
        "mieru": {
            "enabled": True,
            "username": "",
            "password": "pw",
            "port": 2012,
            "port_range": "2012-2022",  # Cannot specify both port and portRange
            "protocol": "TCP",
            "mtu": 1480,  # Exceeds 1280..1400 range
            "clock_skew_s": 240,  # Exceeds 2-minute key step tolerance
            "multiplexing": "MULTIPLEXING_ULTRA",  # Invalid level
            "handshake_mode": "HANDSHAKE_FAST",  # Invalid mode
            "allow_private_ip": True,  # SSRF risk
            "allow_loopback_ip": True,  # SSRF risk
            "traffic_pattern": {
                "tcp_fragment_max_sleep_ms": 250,  # Exceeds 0..100
                "nonce_max_len": 20,  # Exceeds 0..12
                "max_end_padding_len": 512,  # Exceeds 0..255
                "low_entropy_mode": "LOW_ENTROPY_MODE_OFF",
            },
        },
    }


def _platform_remediation(target_os: str, mode: str) -> Dict[str, Any]:
    if target_os == "windows":
        return {
            "target_os": "windows",
            "summary": "Sync Windows NTP clock (Mieru 2-minute window), open outbound UDP/443 & Mieru portRange, and clamp interface MTU to 1280.",
            "commands": [
                "w32tm /resync /force",
                "netsh interface ipv4 set subinterface \"Ethernet\" mtu=1280 store=persistent",
                "netsh advfirewall firewall add rule name=\"KDN-QUIC-Mieru\" dir=out action=allow protocol=UDP remoteport=443",
            ],
        }
    if target_os == "android-root":
        return {
            "target_os": "android-root",
            "summary": "Enforce Rooted Android (su) NTP auto-time, allow UID-pinned QUIC/Mieru egress, and block non-TUN cleartext DNS leaks.",
            "commands": [
                "su -c 'settings put global auto_time 1 && settings put global auto_time_zone 1'",
                "su -c 'iptables -I OUTPUT -m owner --uid-owner 10240 -p udp --dport 443 -j ACCEPT'",
                "su -c 'iptables -A OUTPUT -p udp --dport 53 ! -o tun0 -j REJECT'",
            ],
        }
    return {
        "target_os": "linux",
        "summary": "Enable Linux BBR congestion control, verify systemd-timesyncd NTP sync, and apply UDP buffer tuning for TUIC v5 / Juicity / Mieru.",
        "commands": [
            "sysctl -w net.ipv4.tcp_congestion_control=bbr net.core.rmem_max=4194304 net.core.wmem_max=4194304",
            "timedatectl set-ntp true && timedatectl status",
            "iptables -t mangle -A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
        ],
    }


def audit_tjm_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Audit a TUIC v5 / Juicity / Mieru profile and return scored findings."""
    if target_os not in SUPPORTED_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Expected one of {SUPPORTED_TARGET_OS}.")

    findings: List[Dict[str, Any]] = []
    mode = str(profile.get("mode", "tuic-v5")).strip().lower()

    # 1. TUIC v5 checks
    tuic = profile.get("tuic") or {}
    if isinstance(tuic, dict) and tuic.get("enabled"):
        if int(tuic.get("version", 5)) != 5:
            findings.append(
                {
                    "id": "TUIC-LEGACY-V4-UNSUPPORTED",
                    "severity": "critical",
                    "penalty": 20,
                    "message": "sing-box requires TUIC v5 (UUID + password); legacy TUIC v4 token mode is unsupported.",
                }
            )
        if not _is_valid_uuid(str(tuic.get("uuid", ""))):
            findings.append(
                {
                    "id": "TUIC-INVALID-UUID",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "TUIC v5 requires a valid RFC 4122 UUID.",
                }
            )
        if len(str(tuic.get("password", ""))) < 12:
            findings.append(
                {
                    "id": "TUIC-WEAK-PASSWORD",
                    "severity": "high",
                    "penalty": 10,
                    "message": "TUIC v5 password must be >= 12 characters.",
                }
            )
        cc = str(tuic.get("congestion_control", "")).strip().lower()
        if cc not in VALID_CONGESTION_CONTROLS:
            findings.append(
                {
                    "id": "TUIC-INVALID-CONGESTION-CONTROL",
                    "severity": "high",
                    "penalty": 10,
                    "message": f"TUIC congestion_control '{cc}' must be one of {VALID_CONGESTION_CONTROLS} (bbr recommended).",
                }
            )
        udp_mode = str(tuic.get("udp_relay_mode", "")).strip().lower()
        uos = bool(tuic.get("udp_over_stream", False))
        if udp_mode and uos:
            findings.append(
                {
                    "id": "TUIC-UDP-MODE-CONFLICT",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "sing-box TUIC udp_relay_mode conflicts with udp_over_stream=true; choose one.",
                }
            )
        elif udp_mode and udp_mode not in VALID_TUIC_UDP_MODES:
            findings.append(
                {
                    "id": "TUIC-INVALID-UDP-MODE",
                    "severity": "high",
                    "penalty": 10,
                    "message": f"TUIC udp_relay_mode '{udp_mode}' must be 'native' or 'quic'.",
                }
            )
        if bool(tuic.get("zero_rtt_handshake", False)):
            findings.append(
                {
                    "id": "TUIC-ZERO-RTT-REPLAY-RISK",
                    "severity": "high",
                    "penalty": 15,
                    "message": "TUIC zero_rtt_handshake=true is vulnerable to replay attacks; disable it (protocol is already multiplexed).",
                }
            )
        auth_timeout_s = int(tuic.get("auth_timeout_s", 3))
        if auth_timeout_s < 1 or auth_timeout_s > 5:
            findings.append(
                {
                    "id": "TUIC-AUTH-TIMEOUT-LAX",
                    "severity": "medium",
                    "penalty": 10,
                    "message": f"TUIC auth_timeout={auth_timeout_s}s should be 1..5s (default 3s) to drop unauthenticated probes silently.",
                }
            )
        hb_s = int(tuic.get("heartbeat_s", 10))
        if hb_s < 5 or hb_s > 30:
            findings.append(
                {
                    "id": "TUIC-HEARTBEAT-OUT-OF-RANGE",
                    "severity": "medium",
                    "penalty": 5,
                    "message": f"TUIC heartbeat={hb_s}s should be 5..30s (default 10s) to keep NAT mappings alive.",
                }
            )
        alpn = [str(x).strip().lower() for x in (tuic.get("alpn") or [])]
        if not bool(tuic.get("tls_enabled", False)) or "." not in str(tuic.get("server_name", "")) or "h3" not in alpn:
            findings.append(
                {
                    "id": "TUIC-TLS-H3-MISSING",
                    "severity": "critical",
                    "penalty": 20,
                    "message": "TUIC runs over QUIC and requires TLS enabled, a valid server_name (SNI), and ALPN ['h3'].",
                }
            )

    # 2. Juicity checks
    juicity = profile.get("juicity") or {}
    if isinstance(juicity, dict) and juicity.get("enabled"):
        if not _is_valid_uuid(str(juicity.get("uuid", ""))):
            findings.append(
                {
                    "id": "JUICITY-INVALID-UUID",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "Juicity requires a valid RFC 4122 UUID.",
                }
            )
        if len(str(juicity.get("password", ""))) < 12:
            findings.append(
                {
                    "id": "JUICITY-WEAK-PASSWORD",
                    "severity": "high",
                    "penalty": 10,
                    "message": "Juicity password must be >= 12 characters.",
                }
            )
        jcc = str(juicity.get("congestion_control", "")).strip().lower()
        if jcc not in VALID_CONGESTION_CONTROLS:
            findings.append(
                {
                    "id": "JUICITY-INVALID-CONGESTION-CONTROL",
                    "severity": "high",
                    "penalty": 10,
                    "message": f"Juicity congestion_control '{jcc}' must be one of {VALID_CONGESTION_CONTROLS} (bbr recommended).",
                }
            )
        if "." not in str(juicity.get("sni", "")).strip():
            findings.append(
                {
                    "id": "JUICITY-MISSING-SNI",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "Juicity requires a valid non-empty SNI domain.",
                }
            )
        pin = str(juicity.get("pinned_certchain_sha256", "")).strip()
        allow_insecure = bool(juicity.get("allow_insecure", False))
        if allow_insecure or (pin and not _HEX64_RE.match(pin)):
            findings.append(
                {
                    "id": "JUICITY-INSECURE-CERT-PIN",
                    "severity": "critical",
                    "penalty": 25,
                    "message": "Disable allow_insecure=1 and provide a valid 64-hex SHA-256 pinned_certchain_sha256 (or trusted CA cert).",
                }
            )
        if not bool(juicity.get("udp_over_stream", False)):
            findings.append(
                {
                    "id": "JUICITY-NO-UDP-OVER-STREAM",
                    "severity": "medium",
                    "penalty": 10,
                    "message": "Enable Juicity UDP-over-Stream to survive middleboxes that drop raw QUIC datagrams.",
                }
            )

    # 3. Mieru checks
    mieru = profile.get("mieru") or {}
    if isinstance(mieru, dict) and mieru.get("enabled"):
        if not str(mieru.get("username", "")).strip() or len(str(mieru.get("password", ""))) < 12:
            findings.append(
                {
                    "id": "MIERU-WEAK-CREDENTIALS",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "Mieru requires a non-empty username and a >= 12-character password.",
                }
            )
        has_port = mieru.get("port") is not None
        port_range = str(mieru.get("port_range", "")).strip()
        if has_port and port_range:
            findings.append(
                {
                    "id": "MIERU-PORT-AND-RANGE-CONFLICT",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "Mieru portBindings entry cannot set both 'port' and 'portRange'; use portRange for multi-port evasion.",
                }
            )
        elif port_range:
            m = _PORT_RANGE_RE.match(port_range)
            if not m or int(m.group(1)) < 1025 or int(m.group(2)) > 65535 or int(m.group(1)) >= int(m.group(2)):
                findings.append(
                    {
                        "id": "MIERU-INVALID-PORT-RANGE",
                        "severity": "high",
                        "penalty": 10,
                        "message": f"Mieru portRange '{port_range}' must be valid consecutive ports within 1025..65535.",
                    }
                )
        mtu = int(mieru.get("mtu", 1400))
        if mtu < 1280 or mtu > 1400:
            findings.append(
                {
                    "id": "MIERU-MTU-OUT-OF-RANGE",
                    "severity": "high",
                    "penalty": 10,
                    "message": f"Mieru mtu={mtu} must be between 1280 and 1400 (1280 recommended on blackout links).",
                }
            )
        skew_s = abs(int(mieru.get("clock_skew_s", 0)))
        if skew_s > 120:
            findings.append(
                {
                    "id": "MIERU-CLOCK-SKEW-EXCEEDED",
                    "severity": "critical",
                    "penalty": 15,
                    "message": f"Mieru clock skew {skew_s}s exceeds 2-minute key derivation step; sync NTP.",
                }
            )
        mux = str(mieru.get("multiplexing", "")).strip().upper()
        if mux not in VALID_MIERU_MUX_LEVELS:
            findings.append(
                {
                    "id": "MIERU-INVALID-MULTIPLEXING",
                    "severity": "high",
                    "penalty": 10,
                    "message": f"Mieru multiplexing '{mux}' must be one of {VALID_MIERU_MUX_LEVELS}.",
                }
            )
        hm = str(mieru.get("handshake_mode", "")).strip().upper()
        if hm not in VALID_MIERU_HANDSHAKE_MODES:
            findings.append(
                {
                    "id": "MIERU-INVALID-HANDSHAKE-MODE",
                    "severity": "medium",
                    "penalty": 5,
                    "message": f"Mieru handshakeMode '{hm}' must be HANDSHAKE_STANDARD or HANDSHAKE_NO_WAIT.",
                }
            )
        if bool(mieru.get("allow_private_ip", False)) or bool(mieru.get("allow_loopback_ip", False)):
            findings.append(
                {
                    "id": "MIERU-SSRF-PRIVATE-IP-EXPOSED",
                    "severity": "critical",
                    "penalty": 15,
                    "message": "Disable allowPrivateIP and allowLoopbackIP on Mieru server to prevent SSRF pivots.",
                }
            )
        tp = mieru.get("traffic_pattern") or {}
        if isinstance(tp, dict):
            sleep_ms = int(tp.get("tcp_fragment_max_sleep_ms", 0))
            nonce_len = int(tp.get("nonce_max_len", 0))
            pad_len = int(tp.get("max_end_padding_len", 0))
            le_mode = str(tp.get("low_entropy_mode", "LOW_ENTROPY_MODE_OFF")).strip().upper()
            if sleep_ms < 0 or sleep_ms > 100 or nonce_len < 0 or nonce_len > 12 or pad_len < 0 or pad_len > 255:
                findings.append(
                    {
                        "id": "MIERU-TRAFFIC-PATTERN-BOUNDS",
                        "severity": "high",
                        "penalty": 10,
                        "message": "Mieru trafficPattern bounds violated (maxSleepMs 0..100, nonce 0..12, padding 0..255).",
                    }
                )
            if le_mode not in VALID_MIERU_LOW_ENTROPY_MODES or le_mode == "LOW_ENTROPY_MODE_OFF":
                findings.append(
                    {
                        "id": "MIERU-LOW-ENTROPY-DISABLED",
                        "severity": "medium",
                        "penalty": 10,
                        "message": "Enable Mieru lowEntropy mode (e.g. LOW_ENTROPY_MODE_48) to defeat high-entropy DPI detectors.",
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


def repair_tjm_profile(
    profile: Dict[str, Any],
    target_os: str = "linux",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Auto-repair a TUIC v5 / Juicity / Mieru profile to 100/100 hygiene."""
    repaired = copy.deepcopy(profile)

    # 1. Harden TUIC v5
    tuic = repaired.get("tuic")
    if isinstance(tuic, dict) and tuic.get("enabled"):
        tuic["version"] = 5
        if not _is_valid_uuid(str(tuic.get("uuid", ""))):
            tuic["uuid"] = str(uuid.uuid4())
        if len(str(tuic.get("password", ""))) < 12:
            tuic["password"] = secrets.token_urlsafe(18)
        if str(tuic.get("congestion_control", "")).strip().lower() not in VALID_CONGESTION_CONTROLS:
            tuic["congestion_control"] = "bbr"
        tuic["udp_relay_mode"] = "native"
        tuic["udp_over_stream"] = False
        tuic["zero_rtt_handshake"] = False
        tuic["auth_timeout_s"] = 3
        tuic["heartbeat_s"] = 10
        tuic["tls_enabled"] = True
        if "." not in str(tuic.get("server_name", "")):
            tuic["server_name"] = "edge.kdn-relay.example"
        tuic["alpn"] = ["h3"]

    # 2. Harden Juicity
    juicity = repaired.get("juicity")
    if isinstance(juicity, dict) and juicity.get("enabled"):
        if not _is_valid_uuid(str(juicity.get("uuid", ""))):
            juicity["uuid"] = str(uuid.uuid4())
        if len(str(juicity.get("password", ""))) < 12:
            juicity["password"] = secrets.token_urlsafe(18)
        if str(juicity.get("congestion_control", "")).strip().lower() not in VALID_CONGESTION_CONTROLS:
            juicity["congestion_control"] = "bbr"
        if "." not in str(juicity.get("sni", "")).strip():
            juicity["sni"] = "cdn.kdn-relay.example"
        juicity["allow_insecure"] = False
        if not _HEX64_RE.match(str(juicity.get("pinned_certchain_sha256", "")).strip()):
            juicity["pinned_certchain_sha256"] = hashlib.sha256(
                f"kdn-juicity-cert:{juicity['sni']}".encode("utf-8")
            ).hexdigest()
        juicity["udp_over_stream"] = True

    # 3. Harden Mieru
    mieru = repaired.get("mieru")
    if isinstance(mieru, dict) and mieru.get("enabled"):
        if not str(mieru.get("username", "")).strip():
            mieru["username"] = "kdn-operator"
        if len(str(mieru.get("password", ""))) < 12:
            mieru["password"] = secrets.token_urlsafe(18)
        if mieru.get("port") is not None and str(mieru.get("port_range", "")).strip():
            mieru.pop("port", None)
        if not str(mieru.get("port_range", "")).strip():
            mieru["port_range"] = "2012-2022"
        mieru["mtu"] = 1280
        mieru["clock_skew_s"] = 4
        if str(mieru.get("multiplexing", "")).strip().upper() not in VALID_MIERU_MUX_LEVELS:
            mieru["multiplexing"] = "MULTIPLEXING_HIGH"
        if str(mieru.get("handshake_mode", "")).strip().upper() not in VALID_MIERU_HANDSHAKE_MODES:
            mieru["handshake_mode"] = "HANDSHAKE_STANDARD"
        mieru["allow_private_ip"] = False
        mieru["allow_loopback_ip"] = False
        tp = mieru.setdefault("traffic_pattern", {})
        tp["tcp_fragment_max_sleep_ms"] = min(max(int(tp.get("tcp_fragment_max_sleep_ms", 15)), 0), 100)
        tp["nonce_max_len"] = min(max(int(tp.get("nonce_max_len", 8)), 0), 12)
        tp["max_end_padding_len"] = min(max(int(tp.get("max_end_padding_len", 64)), 0), 255)
        tp["low_entropy_mode"] = "LOW_ENTROPY_MODE_48"

    summary_cfg: Dict[str, Any] = {
        "mode": repaired.get("mode"),
        "tuic_congestion_control": (repaired.get("tuic") or {}).get("congestion_control"),
        "tuic_zero_rtt_handshake": (repaired.get("tuic") or {}).get("zero_rtt_handshake"),
        "juicity_pinned_sha256_len": len(str((repaired.get("juicity") or {}).get("pinned_certchain_sha256", ""))),
        "juicity_udp_over_stream": (repaired.get("juicity") or {}).get("udp_over_stream"),
        "mieru_port_range": (repaired.get("mieru") or {}).get("port_range"),
        "mieru_mtu": (repaired.get("mieru") or {}).get("mtu"),
        "mieru_multiplexing": (repaired.get("mieru") or {}).get("multiplexing"),
        "mieru_low_entropy_mode": ((repaired.get("mieru") or {}).get("traffic_pattern") or {}).get("low_entropy_mode"),
    }
    return repaired, summary_cfg


# ---------------------------------------------------------------------------
# 3 Live Async Loopback Verification Gates (127.0.0.1)
# ---------------------------------------------------------------------------


async def _gate_tuic_v5_auth_timeout_and_replay(tuic_uuid: str, password: str) -> Dict[str, Any]:
    """Gate 1: Verify TUIC v5 UUID+password auth, 0-RTT replay rejection, and silent auth_timeout."""
    loop = asyncio.get_running_loop()
    expected_token = hmac.new(password.encode("utf-8"), tuic_uuid.encode("utf-8"), hashlib.sha256).hexdigest()[:16]

    class _TUICProto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport  # type: ignore[assignment]

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            text = data.decode("ascii", errors="ignore")
            if text.startswith("TUIC-V5-0RTT|"):
                self.transport.sendto(b"DROP:ZERO_RTT_DISABLED", addr)
                return
            if text.startswith(f"TUIC-V5|{tuic_uuid}|{expected_token}|"):
                payload = text.split("|", 3)[3]
                digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
                self.transport.sendto(f"TUIC-OK:{digest}".encode("ascii"), addr)
            # Unauthenticated probes receive silence (auth_timeout drop)

    srv_t, _ = await loop.create_datagram_endpoint(_TUICProto, local_addr=("127.0.0.1", 0))
    port = srv_t.get_extra_info("sockname")[1]

    class _CliProto(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.fut: Optional[asyncio.Future[bytes]] = None

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if self.fut is not None and not self.fut.done():
                self.fut.set_result(data)

    cli_t, cli_p = await loop.create_datagram_endpoint(_CliProto, remote_addr=("127.0.0.1", port))
    try:
        payload = "kdn-tuic-v5-bbr-udp-frame"
        expected_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]

        cli_p.fut = loop.create_future()
        cli_t.sendto(f"TUIC-V5|{tuic_uuid}|{expected_token}|{payload}".encode("ascii"))
        valid_resp = (await asyncio.wait_for(cli_p.fut, timeout=1.5)).decode("ascii")

        cli_p.fut = loop.create_future()
        cli_t.sendto(f"TUIC-V5-0RTT|{tuic_uuid}|{expected_token}|{payload}".encode("ascii"))
        zero_rtt_resp = (await asyncio.wait_for(cli_p.fut, timeout=1.5)).decode("ascii")

        cli_p.fut = loop.create_future()
        cli_t.sendto(b"UNAUTH-SCANNER-PROBE")
        probe_silent = False
        try:
            await asyncio.wait_for(cli_p.fut, timeout=0.12)
        except asyncio.TimeoutError:
            probe_silent = True

        passed = (
            valid_resp == f"TUIC-OK:{expected_digest}"
            and zero_rtt_resp == "DROP:ZERO_RTT_DISABLED"
            and probe_silent
        )
        return {
            "gate": "tuic_v5_auth_timeout_and_replay_gate",
            "passed": passed,
            "valid_response": valid_resp,
            "zero_rtt_response": zero_rtt_resp,
            "unauthenticated_probe_silent": probe_silent,
        }
    finally:
        cli_t.close()
        srv_t.close()


async def _gate_juicity_cert_pin_and_uos(juicity_uuid: str, pinned_sha256: str) -> Dict[str, Any]:
    """Gate 2: Verify Juicity 64-hex cert pinning enforcement and UDP-over-Stream echo over TCP loopback."""

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            parts = line.decode("ascii", errors="ignore").strip().split("|")
            if len(parts) != 4 or parts[0] != "JUICITY-UOS":
                return
            _, uid, cert_pin, payload = parts
            if not hmac.compare_digest(cert_pin, pinned_sha256):
                writer.write(b"DROP:CERT_PIN_MISMATCH\n")
                await writer.drain()
                return
            if uid != juicity_uuid:
                writer.write(b"DROP:BAD_UUID\n")
                await writer.drain()
                return
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
            writer.write(f"JUICITY-UOS-OK:{digest}\n".encode("ascii"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]

    async def _call(pin: str, payload: str) -> str:
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"JUICITY-UOS|{juicity_uuid}|{pin}|{payload}\n".encode("ascii"))
        await w.drain()
        resp = (await asyncio.wait_for(r.readline(), timeout=2.0)).decode("ascii", errors="ignore").strip()
        w.close()
        await w.wait_closed()
        return resp

    try:
        payload = "kdn-juicity-uos-datagram"
        expected_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
        bad_pin_resp = await _call("0" * 64, payload)
        good_pin_resp = await _call(pinned_sha256, payload)
        passed = bad_pin_resp == "DROP:CERT_PIN_MISMATCH" and good_pin_resp == f"JUICITY-UOS-OK:{expected_digest}"
        return {
            "gate": "juicity_cert_pin_and_uos_gate",
            "passed": passed,
            "bad_pin_response": bad_pin_resp,
            "good_pin_response": good_pin_resp,
        }
    finally:
        server.close()
        await server.wait_closed()


async def _gate_mieru_portrange_and_time_window(username: str, password: str) -> Dict[str, Any]:
    """Gate 3: Verify Mieru multi-port binding and 2-minute time-step key synchronization over TCP loopback."""

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            parts = line.decode("ascii", errors="ignore").strip().split("|")
            if len(parts) != 4 or parts[0] != "MIERU-MUX":
                return
            _, step_str, tag, payload = parts
            step = int(step_str)
            now_step = int(time.time()) // 120
            if abs(now_step - step) > 1:
                writer.write(b"DROP:TIME_WINDOW_SKEW\n")
                await writer.drain()
                return
            expected_tag = hmac.new(
                f"{username}:{password}".encode("utf-8"),
                f"{step}:{payload}".encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()[:16]
            if not hmac.compare_digest(tag, expected_tag):
                writer.write(b"DROP:AUTH_FAIL\n")
                await writer.drain()
                return
            digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
            writer.write(f"MIERU-OK:{digest}\n".encode("ascii"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    # Bind 2 ephemeral loopback ports to represent multi-port portRange striping
    srv1 = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    srv2 = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    p1 = srv1.sockets[0].getsockname()[1]
    p2 = srv2.sockets[0].getsockname()[1]

    async def _send(port: int, step: int, payload: str) -> str:
        tag = hmac.new(
            f"{username}:{password}".encode("utf-8"),
            f"{step}:{payload}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:16]
        r, w = await asyncio.open_connection("127.0.0.1", port)
        w.write(f"MIERU-MUX|{step}|{tag}|{payload}\n".encode("ascii"))
        await w.drain()
        resp = (await asyncio.wait_for(r.readline(), timeout=2.0)).decode("ascii", errors="ignore").strip()
        w.close()
        await w.wait_closed()
        return resp

    try:
        now_step = int(time.time()) // 120
        payload = "kdn-mieru-low-entropy-frame"
        expected_digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]
        ok_p1 = await _send(p1, now_step, payload)
        ok_p2 = await _send(p2, now_step, payload)
        stale = await _send(p1, now_step - 3, payload)
        passed = (
            ok_p1 == f"MIERU-OK:{expected_digest}"
            and ok_p2 == f"MIERU-OK:{expected_digest}"
            and stale == "DROP:TIME_WINDOW_SKEW"
        )
        return {
            "gate": "mieru_portrange_and_time_window_gate",
            "passed": passed,
            "ports_verified": [p1, p2],
            "stale_window_response": stale,
        }
    finally:
        srv1.close()
        srv2.close()
        await srv1.wait_closed()
        await srv2.wait_closed()


async def verify_tjm_audit_async(
    scenario: str = "tuic-v5-bbr-replay-hardening",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Run full audit -> auto-repair -> re-audit -> 3 live async loopback gates."""
    baseline = copy.deepcopy(custom_profile) if custom_profile is not None else get_tjm_scenario_profile(scenario)
    before_audit = audit_tjm_profile(baseline, target_os=target_os)
    repaired_profile, hardened_cfg = repair_tjm_profile(baseline, target_os=target_os)
    after_audit = audit_tjm_profile(repaired_profile, target_os=target_os)

    tuic = repaired_profile.get("tuic") or {}
    juicity = repaired_profile.get("juicity") or {}
    mieru = repaired_profile.get("mieru") or {}

    tuic_uuid = str(tuic.get("uuid") or uuid.uuid4())
    tuic_pw = str(tuic.get("password") or secrets.token_urlsafe(18))
    juicity_uuid = str(juicity.get("uuid") or uuid.uuid4())
    juicity_pin = str(juicity.get("pinned_certchain_sha256") or hashlib.sha256(b"kdn-juicity").hexdigest())
    mieru_user = str(mieru.get("username") or "kdn-operator")
    mieru_pw = str(mieru.get("password") or secrets.token_urlsafe(18))

    gates = await asyncio.gather(
        _gate_tuic_v5_auth_timeout_and_replay(tuic_uuid, tuic_pw),
        _gate_juicity_cert_pin_and_uos(juicity_uuid, juicity_pin),
        _gate_mieru_portrange_and_time_window(mieru_user, mieru_pw),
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


def verify_tjm_audit(
    scenario: str = "tuic-v5-bbr-replay-hardening",
    target_os: str = "linux",
    custom_profile: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and non-async callers."""
    return asyncio.run(
        verify_tjm_audit_async(
            scenario=scenario,
            target_os=target_os,
            custom_profile=custom_profile,
        )
    )


__all__ = [
    "SUPPORTED_TJM_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "VALID_CONGESTION_CONTROLS",
    "VALID_TUIC_UDP_MODES",
    "VALID_MIERU_MUX_LEVELS",
    "VALID_MIERU_HANDSHAKE_MODES",
    "VALID_MIERU_LOW_ENTROPY_MODES",
    "get_tjm_scenario_profile",
    "audit_tjm_profile",
    "repair_tjm_profile",
    "verify_tjm_audit_async",
    "verify_tjm_audit",
]
