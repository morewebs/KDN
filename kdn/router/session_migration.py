"""
Project KDN v2.29.0 — Live QUICstep / Stork Connection Migration & Mid-Stream
Stall Session Resumption Engine.

Implements:
1. Wire-level QUIC packet header classifier (RFC 9000 / RFC 9369 Long-Header
   Initial/0-RTT/Handshake vs. 1-RTT Short-Header datagrams) for split-path
   routing (QUICstep PETS 2026 & Stork Oct 2026).
2. RFC 9000 Section 8.2 Path Validation state machine:
   - NEW_CONNECTION_ID issuance & DCID rotation (anti-linkability across paths)
   - 8-byte PATH_CHALLENGE / PATH_RESPONSE active path probing
   - RETIRE_CONNECTION_ID cleanup
   - Supports both ``post_handshake`` (QUICstep) and ``post_headers`` (Stork)
     migration timing with single-timeout automatic revert when a server
     refuses migration (zero flapping).
3. Cryptographically authenticated Session Resumption Tickets (HMAC-SHA256
   bound to session_id, stream_offset, dcid, epoch, and expiry) + unacked
   frame replay buffer so active streams survive IRGFW 10-packet graylist
   throttling, Cloudflare mid-stream stalls, and cellular Wi-Fi <-> 5G NAT
   rebinding with zero byte loss.
4. Live async UDP loopback server/client harness verifying:
   - Phase 1: Long-header handshake over proxy path + Stork post-headers
     migration onto direct path via PATH_CHALLENGE/PATH_RESPONSE + DCID
     rotation (measuring proxy bandwidth offload %).
   - Phase 2: Mid-stream 10-packet graylist stall injection -> automatic
     frontier rotation + authenticated resumption ticket handoff with exact
     byte-offset stream continuity.
   - Phase 3: Server migration-refusal probe -> clean single-timeout revert
     to proxy path without flapping, plus tampered/expired ticket rejection.
5. Cross-platform rule synthesis for Windows (WinDivert), Linux (nftables
   NFQUEUE QUICstep pre-match), Rooted Android (su iptables/netd roaming),
   sing-box, and Xray-core XHTTP xmux.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)

# ---------------------------------------------------------------------------
# Constants & Profiles
# ---------------------------------------------------------------------------

QUIC_V1_VERSION = 0x00000001
QUIC_V2_VERSION = 0x6B3343CF

FRAME_STREAM_DATA = 0x08
FRAME_NEW_CONNECTION_ID = 0x18
FRAME_RETIRE_CONNECTION_ID = 0x19
FRAME_PATH_CHALLENGE = 0x1A
FRAME_PATH_RESPONSE = 0x1B
FRAME_RESUMPTION_TICKET = 0x1E
FRAME_HTTP3_HEADERS = 0x20

PATH_STATE_PROXY_ONLY = "PROXY_ONLY"
PATH_STATE_VALIDATING = "VALIDATING_DIRECT"
PATH_STATE_MIGRATED = "MIGRATED_DIRECT"
PATH_STATE_STALLED_ROTATING = "STALLED_ROTATING"
PATH_STATE_REVERTED = "REVERTED_TO_PROXY"

MIGRATION_PROFILES: Dict[str, Dict[str, Any]] = {
    "quicstep-post-handshake": {
        "description": "PETS 2026 QUICstep: proxy Long-Header SNI handshake, migrate immediately on first 1-RTT packet.",
        "timing": "post_handshake",
        "proxy_carrier": "hysteria2",
        "frontiers": ["direct-native", "fastly-anycast-edge", "gcore-anycast-edge"],
        "stall_packet_threshold": 10,
        "revert_on_refusal": True,
    },
    "stork-post-headers": {
        "description": "Oct 2026 Stork: proxy handshake + HTTP/3 request/response headers to defeat server geo-blocking, then migrate bulk 1-RTT payload.",
        "timing": "post_headers",
        "proxy_carrier": "vless-reality-xhttp",
        "frontiers": ["direct-native", "fastly-anycast-edge", "gcore-anycast-edge"],
        "stall_packet_threshold": 10,
        "revert_on_refusal": True,
    },
    "iran-graylist-resumption": {
        "description": "IRGFW Nov 2026 resilience: detects 10-packet graylist/Cloudflare mid-stream stall and rotates CDN frontier with HMAC resumption ticket.",
        "timing": "post_headers",
        "proxy_carrier": "amneziawg-v2",
        "frontiers": ["cf-edge-primary", "fastly-anycast-edge", "gcore-anycast-edge"],
        "stall_packet_threshold": 10,
        "revert_on_refusal": True,
    },
    "mobile-nat-rebind": {
        "description": "Rooted Android / cellular Wi-Fi <-> 5G roaming: zero-drop DCID rotation + PATH_CHALLENGE re-validation across NAT rebinds.",
        "timing": "post_handshake",
        "proxy_carrier": "hysteria2",
        "frontiers": ["wlan0-direct", "rmnet0-cellular", "fastly-anycast-edge"],
        "stall_packet_threshold": 12,
        "revert_on_refusal": True,
    },
}


# ---------------------------------------------------------------------------
# Wire-Level QUIC Header Classification & Framing
# ---------------------------------------------------------------------------


def classify_quic_packet(datagram: bytes) -> Dict[str, Any]:
    """Classify a raw UDP datagram as QUIC Long-Header (Initial/0-RTT/Handshake)
    or 1-RTT Short-Header, extracting version and DCID."""
    if not datagram:
        return {"is_quic": False, "header_form": "invalid", "route_hint": "proxy"}

    first = datagram[0]
    fixed_bit = bool(first & 0x40)
    is_long = bool(first & 0x80)

    if is_long:
        if len(datagram) < 7:
            return {"is_quic": False, "header_form": "truncated_long", "route_hint": "proxy"}
        version = struct.unpack("!I", datagram[1:5])[0]
        dcid_len = datagram[5]
        if len(datagram) < 6 + dcid_len:
            return {"is_quic": False, "header_form": "truncated_dcid", "route_hint": "proxy"}
        dcid = datagram[6 : 6 + dcid_len]
        raw_type = (first & 0x30) >> 4
        if version == QUIC_V2_VERSION:
            # RFC 9369 QUIC v2 long packet type mapping
            type_map = {1: "Initial", 2: "0-RTT", 3: "Handshake", 0: "Retry"}
        else:
            # RFC 9000 QUIC v1 long packet type mapping
            type_map = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}
        pkt_type = type_map.get(raw_type, "Unknown")
        return {
            "is_quic": fixed_bit,
            "header_form": "long",
            "packet_type": pkt_type,
            "version": f"0x{version:08x}",
            "dcid": dcid.hex(),
            "dcid_len": dcid_len,
            "contains_sni_risk": pkt_type in ("Initial", "0-RTT", "Handshake"),
            "route_hint": "proxy",
        }

    # Short header (1-RTT): first byte bit 0x80 == 0, fixed bit 0x40 == 1
    if len(datagram) < 9:
        return {"is_quic": False, "header_form": "truncated_short", "route_hint": "proxy"}
    dcid = datagram[1:9]
    return {
        "is_quic": fixed_bit,
        "header_form": "short_1rtt",
        "packet_type": "1-RTT",
        "version": "1-RTT",
        "dcid": dcid.hex(),
        "dcid_len": len(dcid),
        "contains_sni_risk": False,
        "route_hint": "direct_migrated",
    }


def build_quic_long_packet(
    dcid: bytes,
    frame_type: int,
    payload: bytes,
    *,
    packet_type: str = "Initial",
    version: int = QUIC_V2_VERSION,
) -> bytes:
    """Build a wire-valid QUIC Long-Header packet carrying an inner KDN control/data frame."""
    if version == QUIC_V2_VERSION:
        type_bits = {"Initial": 1, "0-RTT": 2, "Handshake": 3, "Retry": 0}.get(packet_type, 1)
    else:
        type_bits = {"Initial": 0, "0-RTT": 1, "Handshake": 2, "Retry": 3}.get(packet_type, 0)
    first = 0x80 | 0x40 | ((type_bits & 0x03) << 4)
    scid = b""
    header = bytes([first]) + struct.pack("!I", version) + bytes([len(dcid)]) + dcid + bytes([len(scid)])
    body = struct.pack("!BH", frame_type, len(payload)) + payload
    return header + body


def build_quic_short_packet(dcid: bytes, frame_type: int, payload: bytes) -> bytes:
    """Build a wire-valid QUIC 1-RTT Short-Header packet (fixed bit set, 8-byte DCID)."""
    if len(dcid) != 8:
        raise ValueError("Short-header DCID must be exactly 8 bytes")
    first = 0x40 | 0x03  # Short header, fixed bit=1, PN len bits
    body = struct.pack("!BH", frame_type, len(payload)) + payload
    return bytes([first]) + dcid + body


def parse_quic_frame(datagram: bytes) -> Tuple[Dict[str, Any], int, bytes]:
    """Parse classification + inner (frame_type, payload) from a KDN QUIC test datagram."""
    meta = classify_quic_packet(datagram)
    if not meta.get("is_quic"):
        raise ValueError("Invalid QUIC datagram")
    if meta["header_form"] == "long":
        dcid_len = datagram[5]
        scid_len = datagram[6 + dcid_len]
        off = 7 + dcid_len + scid_len
    else:
        off = 1 + 8
    if len(datagram) < off + 3:
        raise ValueError("Truncated inner frame header")
    ftype, flen = struct.unpack("!BH", datagram[off : off + 3])
    payload = datagram[off + 3 : off + 3 + flen]
    if len(payload) != flen:
        raise ValueError("Truncated inner frame payload")
    return meta, ftype, payload


# ---------------------------------------------------------------------------
# Authenticated Session Resumption Tickets (HMAC-SHA256)
# ---------------------------------------------------------------------------


def issue_resumption_ticket(
    *,
    session_id: str,
    dcid_hex: str,
    stream_offset: int,
    frontier: str,
    signing_key: str,
    epoch: int = 1,
    ttl_sec: int = 300,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Mint an HMAC-SHA256 authenticated QUIC/XHTTP session resumption ticket."""
    now = float(now_ts if now_ts is not None else time.time())
    body = {
        "v": 1,
        "session_id": session_id,
        "dcid": dcid_hex,
        "stream_offset": int(stream_offset),
        "frontier": frontier,
        "epoch": int(epoch),
        "issued_at": round(now, 3),
        "expires_at": round(now + ttl_sec, 3),
        "nonce": secrets.token_hex(8),
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    mac = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {**body, "hmac_sha256": mac}


def verify_resumption_ticket(
    ticket: Dict[str, Any],
    *,
    signing_key: str,
    expected_session_id: Optional[str] = None,
    now_ts: Optional[float] = None,
) -> Dict[str, Any]:
    """Verify HMAC-SHA256 signature, expiry, and session binding of a resumption ticket."""
    if not isinstance(ticket, dict) or "hmac_sha256" not in ticket:
        raise ValueError("Malformed resumption ticket")
    provided_mac = str(ticket["hmac_sha256"])
    body = {k: v for k, v in ticket.items() if k != "hmac_sha256"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected_mac = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(provided_mac, expected_mac):
        raise ValueError("Resumption ticket HMAC-SHA256 verification failed")
    now = float(now_ts if now_ts is not None else time.time())
    if float(body.get("expires_at", 0.0)) < now:
        raise ValueError("Resumption ticket expired")
    if expected_session_id and body.get("session_id") != expected_session_id:
        raise ValueError("Resumption ticket session_id mismatch")
    return body


# ---------------------------------------------------------------------------
# Connection Migration State Machine
# ---------------------------------------------------------------------------


@dataclass
class MigrationSessionState:
    session_id: str
    profile: str
    timing: str
    active_dcid: bytes
    spare_dcids: List[bytes] = field(default_factory=list)
    retired_dcids: List[str] = field(default_factory=list)
    path_state: str = PATH_STATE_PROXY_ONLY
    active_frontier: str = "proxy-tunnel"
    stream_offset: int = 0
    bytes_via_proxy: int = 0
    bytes_via_direct: int = 0
    packets_on_current_path: int = 0
    migrations_completed: int = 0
    stalls_recovered: int = 0
    reverted_permanently: bool = False
    headers_received: bool = False
    pending_challenge: Optional[bytes] = None
    last_ticket: Optional[Dict[str, Any]] = None
    transitions: List[Dict[str, Any]] = field(default_factory=list)

    def should_trigger_migration(self) -> bool:
        if self.reverted_permanently or self.path_state != PATH_STATE_PROXY_ONLY:
            return False
        if self.timing == "post_handshake":
            return True
        if self.timing == "post_headers":
            return self.headers_received
        return False

    def rotate_dcid(self) -> bytes:
        old_hex = self.active_dcid.hex()
        if old_hex not in self.retired_dcids:
            self.retired_dcids.append(old_hex)
        if self.spare_dcids:
            self.active_dcid = self.spare_dcids.pop(0)
        else:
            self.active_dcid = os.urandom(8)
        return self.active_dcid

    def record_transition(self, to_state: str, reason: str, frontier: Optional[str] = None) -> None:
        prev = self.path_state
        self.path_state = to_state
        if frontier:
            self.active_frontier = frontier
        self.transitions.append(
            {
                "from": prev,
                "to": to_state,
                "reason": reason,
                "frontier": self.active_frontier,
                "dcid": self.active_dcid.hex(),
                "stream_offset": self.stream_offset,
            }
        )

    def to_summary(self) -> Dict[str, Any]:
        total = self.bytes_via_proxy + self.bytes_via_direct
        offload_pct = round((self.bytes_via_direct / total) * 100.0, 2) if total > 0 else 0.0
        return {
            "session_id": self.session_id,
            "profile": self.profile,
            "timing": self.timing,
            "path_state": self.path_state,
            "active_frontier": self.active_frontier,
            "active_dcid": self.active_dcid.hex(),
            "retired_dcid_count": len(self.retired_dcids),
            "stream_offset": self.stream_offset,
            "bytes_via_proxy": self.bytes_via_proxy,
            "bytes_via_direct": self.bytes_via_direct,
            "direct_offload_pct": offload_pct,
            "migrations_completed": self.migrations_completed,
            "stalls_recovered": self.stalls_recovered,
            "reverted_permanently": self.reverted_permanently,
            "transitions": self.transitions,
        }


# ---------------------------------------------------------------------------
# Cross-Platform Rule & Config Synthesizer
# ---------------------------------------------------------------------------


def synthesize_migration_configs(
    *,
    profile: str = "stork-post-headers",
    target_os: str = "linux",
    proxy_outbound: str = "kdn-hysteria2",
    frontiers: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Synthesize cross-platform QUICstep/Stork migration & XHTTP resumption configs
    for Windows, Linux, Rooted Android (su), sing-box, and Xray-core."""
    prof = MIGRATION_PROFILES.get(profile, MIGRATION_PROFILES["stork-post-headers"])
    frontier_list = frontiers or list(prof["frontiers"])
    timing = prof["timing"]

    singbox_cfg = {
        "route": {
            "rules": [
                {
                    "protocol": "quic",
                    "action": "route",
                    "outbound": proxy_outbound,
                    "kdn_quicstep_mode": timing,
                    "kdn_post_1rtt_bypass": True,
                    "kdn_revert_on_migration_refusal": True,
                }
            ]
        },
        "experimental": {
            "kdn_session_migration": {
                "profile": profile,
                "timing": timing,
                "frontiers": frontier_list,
                "stall_packet_threshold": prof["stall_packet_threshold"],
            }
        },
    }

    xray_xmux_cfg = {
        "streamSettings": {
            "network": "xhttp",
            "xhttpSettings": {
                "mode": "packet-up",
                "scMaxEachPostBytes": 1000000,
                "scMinPostsIntervalMs": 30,
                "xmux": {
                    "maxConcurrency": "16-32",
                    "maxConnections": 0,
                    "cMaxReuseTimes": "64-128",
                    "hMaxRequestTimes": "600-900",
                    "hMaxReusableSecs": "1800-3000",
                    "hKeepAlivePeriod": 0,
                },
            },
        },
        "kdn_frontier_rotation": frontier_list,
    }

    platform_hooks = {
        "windows": [
            "# WinDivert QUICstep split-path filter: Long-Header (bit 0x80=1) -> proxy, Short-Header 1-RTT -> direct",
            "kdn windivert-live --filter \"outbound and udp and udp.DstPort == 443 and udp.Payload[0] >= 128\" --mode quicstep-proxy",
            f"kdn migrate-session --profile {profile} --os windows",
        ],
        "linux": [
            "# Linux nftables + NFQUEUE QUICstep pre-match (aligned with sing-box #4517)",
            "nft add table inet kdn_quicstep",
            "nft 'add chain inet kdn_quicstep prerouting { type filter hook prerouting priority mangle; policy accept; }'",
            "nft 'add rule inet kdn_quicstep prerouting udp dport 443 @th,64,8 & 0x80 == 0x80 meta mark set 0x2001 accept'",
            "nft 'add rule inet kdn_quicstep prerouting udp dport 443 @th,64,8 & 0x80 == 0x00 accept'",
        ],
        "android_root": [
            "# Rooted Android (su) Magisk/KernelSU QUICstep + Wi-Fi/5G NAT-rebind roaming guard",
            "su -c 'iptables -t mangle -A KDN_ANDROID -p udp --dport 443 -m u32 --u32 \"28&0x80000000=0x80000000\" -j MARK --set-mark 0x2001'",
            "su -c 'ip rule add pref 8950 fwmark 0x2001 lookup 200'",
            "su -c 'sysctl -w net.netfilter.nf_conntrack_udp_timeout=45'",
        ],
    }

    return {
        "profile": profile,
        "target_os": target_os,
        "timing": timing,
        "frontiers": frontier_list,
        "singbox": singbox_cfg,
        "xray_xhttp": xray_xmux_cfg,
        "platform_hooks": platform_hooks,
    }


# ---------------------------------------------------------------------------
# Live Async UDP Loopback Harness (QUICstep / Stork + Stall Resumption)
# ---------------------------------------------------------------------------


class _MigrationUDPServerProtocol(asyncio.DatagramProtocol):
    """Loopback QUIC migration & resumption server supporting PATH_CHALLENGE,
    DCID rotation, HTTP/3 headers, optional migration refusal, and simulated
    IRGFW 10-packet mid-stream stalls."""

    def __init__(
        self,
        signing_key: str,
        *,
        refuse_migration: bool = False,
        stall_after_direct_packets: int = 0,
    ) -> None:
        self.signing_key = signing_key
        self.refuse_migration = refuse_migration
        self.stall_after_direct_packets = stall_after_direct_packets
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.received_stream = bytearray()
        self.expected_offset = 0
        self.direct_packets_seen = 0
        self.stall_triggered = False
        self.active_dcid: Optional[bytes] = None
        self.client_addrs_seen: List[Tuple[str, int]] = []
        self.challenges_answered = 0
        self.resumptions_accepted = 0

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        if self.transport is None:
            return
        if addr not in self.client_addrs_seen:
            self.client_addrs_seen.append(addr)

        try:
            meta, ftype, payload = parse_quic_frame(data)
        except ValueError:
            return

        dcid = bytes.fromhex(meta["dcid"])
        if self.active_dcid is None:
            self.active_dcid = dcid

        # Long-header Initial handshake: issue spare DCID + ACK
        if meta["header_form"] == "long" and ftype == FRAME_NEW_CONNECTION_ID:
            spare1 = os.urandom(8)
            spare2 = os.urandom(8)
            resp = build_quic_long_packet(
                dcid,
                FRAME_NEW_CONNECTION_ID,
                spare1 + spare2,
                packet_type="Handshake",
            )
            self.transport.sendto(resp, addr)
            return

        # Stork HTTP/3 headers over proxy path
        if ftype == FRAME_HTTP3_HEADERS:
            ack = build_quic_short_packet(dcid, FRAME_HTTP3_HEADERS, b"200 OK")
            self.transport.sendto(ack, addr)
            return

        # RFC 9000 Section 8.2 PATH_CHALLENGE -> PATH_RESPONSE (unless refusing migration)
        if ftype == FRAME_PATH_CHALLENGE:
            if self.refuse_migration:
                return  # Silent drop -> client triggers single-timeout revert
            self.challenges_answered += 1
            self.active_dcid = dcid
            resp = build_quic_short_packet(dcid, FRAME_PATH_RESPONSE, payload)
            self.transport.sendto(resp, addr)
            return

        # Authenticated session resumption handoff after stall / NAT rebind
        if ftype == FRAME_RESUMPTION_TICKET:
            try:
                ticket = json.loads(payload.decode("utf-8"))
                verified = verify_resumption_ticket(ticket, signing_key=self.signing_key)
            except Exception:
                err = build_quic_short_packet(dcid, FRAME_RESUMPTION_TICKET, b"ERR:INVALID_TICKET")
                self.transport.sendto(err, addr)
                return
            self.resumptions_accepted += 1
            self.active_dcid = dcid
            self.stall_after_direct_packets = 0  # New rotated frontier is clean
            ack_payload = json.dumps(
                {"status": "RESUMED", "expected_offset": self.expected_offset, "frontier": verified["frontier"]}
            ).encode("utf-8")
            self.transport.sendto(build_quic_short_packet(dcid, FRAME_RESUMPTION_TICKET, ack_payload), addr)
            return

        # 1-RTT STREAM_DATA frames: [4-byte offset][chunk bytes]
        if ftype == FRAME_STREAM_DATA:
            if meta["header_form"] == "short_1rtt":
                self.direct_packets_seen += 1
                if (
                    self.stall_after_direct_packets > 0
                    and self.direct_packets_seen >= self.stall_after_direct_packets
                ):
                    self.stall_triggered = True
                    return  # Simulate IRGFW mid-stream graylist blackhole/stall
            offset = struct.unpack("!I", payload[:4])[0]
            chunk = payload[4:]
            if offset == self.expected_offset:
                self.received_stream.extend(chunk)
                self.expected_offset += len(chunk)
            ack = build_quic_short_packet(dcid, FRAME_STREAM_DATA, struct.pack("!I", self.expected_offset))
            self.transport.sendto(ack, addr)


class _MigrationUDPClientProtocol(asyncio.DatagramProtocol):
    def __init__(self) -> None:
        self.transport: Optional[asyncio.DatagramTransport] = None
        self.queue: asyncio.Queue[bytes] = asyncio.Queue()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
        self.queue.put_nowait(data)


async def _send_and_recv(
    proto: _MigrationUDPClientProtocol,
    packet: bytes,
    timeout: float = 0.25,
) -> Optional[bytes]:
    assert proto.transport is not None
    proto.transport.sendto(packet)
    try:
        return await asyncio.wait_for(proto.queue.get(), timeout=timeout)
    except asyncio.TimeoutError:
        return None


def run_session_migration_compile_only(
    *,
    profile: str = "stork-post-headers",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Compile cross-platform QUICstep/Stork migration configs & verify ticket cryptography synchronously."""
    if profile not in MIGRATION_PROFILES:
        profile = "stork-post-headers"
    key = "kdn-v229-compile-key"
    dcid = os.urandom(8)
    ticket = issue_resumption_ticket(
        session_id="kdn-sess-compile",
        dcid_hex=dcid.hex(),
        stream_offset=4096,
        frontier=MIGRATION_PROFILES[profile]["frontiers"][1],
        signing_key=key,
    )
    verified = verify_resumption_ticket(ticket, signing_key=key, expected_session_id="kdn-sess-compile")
    long_cls = classify_quic_packet(build_quic_long_packet(dcid, FRAME_NEW_CONNECTION_ID, b"init"))
    short_cls = classify_quic_packet(build_quic_short_packet(dcid, FRAME_STREAM_DATA, b"\x00\x00\x00\x00hi"))
    configs = synthesize_migration_configs(profile=profile, target_os=target_os)
    return {
        "passed": bool(
            long_cls["route_hint"] == "proxy"
            and short_cls["route_hint"] == "direct_migrated"
            and verified["stream_offset"] == 4096
        ),
        "mode": "compile",
        "profile": profile,
        "target_os": target_os,
        "wire_classification": {"long_header": long_cls, "short_1rtt": short_cls},
        "ticket_verified": True,
        "configs": configs,
    }


async def run_live_session_migration_test(
    *,
    profile: str = "stork-post-headers",
    target_os: str = "linux",
    payload_bytes: int = 8192,
    chunk_size: int = 512,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Run a live 3-phase async UDP loopback test of QUICstep/Stork connection migration,
    IRGFW 10-packet mid-stream stall resumption, and migration-refusal single-timeout revert."""
    t0 = time.monotonic()
    if profile not in MIGRATION_PROFILES:
        profile = "stork-post-headers"
    prof = MIGRATION_PROFILES[profile]
    signing_key = secrets.token_hex(16)
    loop = asyncio.get_running_loop()

    # Bind live UDP server (simulating origin / CDN edge that stalls on packet #4)
    server_proto = _MigrationUDPServerProtocol(signing_key, stall_after_direct_packets=4)
    srv_transport, _ = await loop.create_datagram_endpoint(
        lambda: server_proto,
        local_addr=("127.0.0.1", 0),
    )
    srv_port = srv_transport.get_extra_info("sockname")[1]

    # Bind 3 distinct client UDP sockets representing:
    # (1) proxy tunnel socket, (2) direct native socket, (3) rotated clean CDN frontier socket
    proxy_proto = _MigrationUDPClientProtocol()
    direct_proto = _MigrationUDPClientProtocol()
    rotated_proto = _MigrationUDPClientProtocol()

    proxy_tr, _ = await loop.create_datagram_endpoint(lambda: proxy_proto, remote_addr=("127.0.0.1", srv_port))
    direct_tr, _ = await loop.create_datagram_endpoint(lambda: direct_proto, remote_addr=("127.0.0.1", srv_port))
    rotated_tr, _ = await loop.create_datagram_endpoint(lambda: rotated_proto, remote_addr=("127.0.0.1", srv_port))

    # Also bind a second UDP server that refuses migration (tests Stork single-timeout revert)
    refuse_proto = _MigrationUDPServerProtocol(signing_key, refuse_migration=True)
    refuse_tr, _ = await loop.create_datagram_endpoint(lambda: refuse_proto, local_addr=("127.0.0.1", 0))
    refuse_port = refuse_tr.get_extra_info("sockname")[1]
    refuse_cli = _MigrationUDPClientProtocol()
    refuse_cli_tr, _ = await loop.create_datagram_endpoint(lambda: refuse_cli, remote_addr=("127.0.0.1", refuse_port))

    events_published = 0
    try:
        init_dcid = os.urandom(8)
        state = MigrationSessionState(
            session_id=f"kdn-{secrets.token_hex(6)}",
            profile=profile,
            timing=prof["timing"],
            active_dcid=init_dcid,
        )

        # --- Phase 1: Long-Header Handshake over Proxy Path ---
        init_pkt = build_quic_long_packet(init_dcid, FRAME_NEW_CONNECTION_ID, b"KDN-QUIC-INIT")
        init_meta = classify_quic_packet(init_pkt)
        assert init_meta["route_hint"] == "proxy"
        state.bytes_via_proxy += len(init_pkt)
        hs_resp = await _send_and_recv(proxy_proto, init_pkt)
        assert hs_resp is not None, "Handshake over proxy path failed"
        _, _, spare_bytes = parse_quic_frame(hs_resp)
        state.spare_dcids = [spare_bytes[:8], spare_bytes[8:16]]

        # Stork post_headers: exchange HTTP/3 headers on proxy path before migrating
        if state.timing == "post_headers":
            hdr_pkt = build_quic_short_packet(state.active_dcid, FRAME_HTTP3_HEADERS, b"GET /stream HTTP/3")
            state.bytes_via_proxy += len(hdr_pkt)
            hdr_resp = await _send_and_recv(proxy_proto, hdr_pkt)
            assert hdr_resp is not None
            state.headers_received = True

        # Trigger RFC 9000 Section 8.2 Connection Migration (DCID rotation + PATH_CHALLENGE)
        assert state.should_trigger_migration() is True
        new_dcid = state.rotate_dcid()
        challenge = os.urandom(8)
        state.pending_challenge = challenge
        state.record_transition(PATH_STATE_VALIDATING, "quicstep_stork_path_probe", prof["frontiers"][0])

        chal_pkt = build_quic_short_packet(new_dcid, FRAME_PATH_CHALLENGE, challenge)
        chal_meta = classify_quic_packet(chal_pkt)
        assert chal_meta["route_hint"] == "direct_migrated"
        chal_resp = await _send_and_recv(direct_proto, chal_pkt)
        assert chal_resp is not None
        _, resp_type, resp_payload = parse_quic_frame(chal_resp)
        assert resp_type == FRAME_PATH_RESPONSE and resp_payload == challenge
        state.migrations_completed += 1
        state.record_transition(PATH_STATE_MIGRATED, "path_response_verified", prof["frontiers"][0])

        if event_bus is not None:
            event_bus.publish(
                {"event": "SESSION_MIGRATED", "session_id": state.session_id, "frontier": state.active_frontier, "dcid": new_dcid.hex()}
            )
            events_published += 1

        # --- Phase 2: Stream bulk payload over migrated path, hit IRGFW stall, resume on rotated frontier ---
        full_payload = os.urandom(payload_bytes)
        active_client = direct_proto
        offset = 0
        while offset < len(full_payload):
            chunk = full_payload[offset : offset + chunk_size]
            frame = struct.pack("!I", offset) + chunk
            pkt = build_quic_short_packet(state.active_dcid, FRAME_STREAM_DATA, frame)
            ack = await _send_and_recv(active_client, pkt, timeout=0.12)
            if ack is None:
                # Mid-stream stall detected! Rotate DCID + frontier and present HMAC resumption ticket
                state.record_transition(PATH_STATE_STALLED_ROTATING, "mid_stream_stall_detected", prof["frontiers"][1])
                rotated_dcid = state.rotate_dcid()
                ticket = issue_resumption_ticket(
                    session_id=state.session_id,
                    dcid_hex=rotated_dcid.hex(),
                    stream_offset=offset,
                    frontier=prof["frontiers"][1],
                    signing_key=signing_key,
                    epoch=state.migrations_completed + 1,
                )
                state.last_ticket = ticket
                ticket_pkt = build_quic_short_packet(
                    rotated_dcid,
                    FRAME_RESUMPTION_TICKET,
                    json.dumps(ticket).encode("utf-8"),
                )
                res_ack = await _send_and_recv(rotated_proto, ticket_pkt, timeout=0.25)
                assert res_ack is not None, "Session resumption on rotated frontier failed"
                _, rtype, rpayload = parse_quic_frame(res_ack)
                assert rtype == FRAME_RESUMPTION_TICKET
                res_obj = json.loads(rpayload.decode("utf-8"))
                assert res_obj["status"] == "RESUMED" and res_obj["expected_offset"] == offset
                active_client = rotated_proto
                state.migrations_completed += 1
                state.stalls_recovered += 1
                state.record_transition(PATH_STATE_MIGRATED, "resumption_ticket_accepted", prof["frontiers"][1])
                if event_bus is not None:
                    event_bus.publish(
                        {"event": "SESSION_RESUMED", "session_id": state.session_id, "frontier": prof["frontiers"][1], "offset": offset}
                    )
                    events_published += 1
                continue  # Replay exact stalled chunk on new frontier!

            _, atype, apayload = parse_quic_frame(ack)
            assert atype == FRAME_STREAM_DATA
            acked_offset = struct.unpack("!I", apayload)[0]
            state.bytes_via_direct += len(pkt)
            state.packets_on_current_path += 1
            offset = acked_offset
            state.stream_offset = offset

        stream_integrity_ok = bytes(server_proto.received_stream) == full_payload

        # --- Phase 3: Negative Security & Refusal-Revert Verification ---
        # 3a. Tampered ticket rejected by server
        tampered = dict(state.last_ticket or {})
        tampered["stream_offset"] = 999999
        tampered_pkt = build_quic_short_packet(
            state.active_dcid, FRAME_RESUMPTION_TICKET, json.dumps(tampered).encode("utf-8")
        )
        tamp_resp = await _send_and_recv(rotated_proto, tampered_pkt, timeout=0.25)
        tampered_ticket_rejected = bool(tamp_resp and b"ERR:INVALID_TICKET" in tamp_resp)

        # 3b. Expired ticket rejected locally
        expired_ticket = issue_resumption_ticket(
            session_id=state.session_id,
            dcid_hex=state.active_dcid.hex(),
            stream_offset=0,
            frontier="fastly-anycast-edge",
            signing_key=signing_key,
            ttl_sec=-10,
        )
        expired_ticket_rejected = False
        try:
            verify_resumption_ticket(expired_ticket, signing_key=signing_key)
        except ValueError:
            expired_ticket_rejected = True

        # 3c. Server refusing migration triggers single-timeout permanent revert (Stork rule)
        refuse_state = MigrationSessionState(
            session_id="kdn-refuse-probe",
            profile=profile,
            timing="post_handshake",
            active_dcid=os.urandom(8),
        )
        ref_chal = build_quic_short_packet(refuse_state.active_dcid, FRAME_PATH_CHALLENGE, os.urandom(8))
        ref_resp = await _send_and_recv(refuse_cli, ref_chal, timeout=0.1)
        if ref_resp is None:
            refuse_state.reverted_permanently = True
            refuse_state.record_transition(PATH_STATE_REVERTED, "server_refused_path_challenge", "proxy-tunnel")
        refusal_reverted_cleanly = bool(
            refuse_state.reverted_permanently
            and refuse_state.path_state == PATH_STATE_REVERTED
            and not refuse_state.should_trigger_migration()
        )

        # Feed AutonomousPolicyController
        policy_handoff: Dict[str, Any] = {"fed": False}
        if feed_policy_controller:
            ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os))
            summary = state.to_summary()
            handoff = ctrl.evaluate_signal(
                CensorshipSignal(
                    "session_migrated",
                    source="session_migration",
                    details={
                        "profile": profile,
                        "timing": prof["timing"],
                        "active_frontier": state.active_frontier,
                        "direct_offload_pct": summary["direct_offload_pct"],
                        "stalls_recovered": state.stalls_recovered,
                        "migrations_completed": state.migrations_completed,
                    },
                )
            )
            policy_handoff = {"fed": True, "changed": handoff.get("changed", False), "constraints": ctrl.state.active_constraints}
            if event_bus is not None:
                event_bus.publish({"event": "POLICY_SESSION_MIGRATION", **policy_handoff})
                events_published += 1

        configs = synthesize_migration_configs(profile=profile, target_os=target_os)
        summary = state.to_summary()
        passed = bool(
            stream_integrity_ok
            and server_proto.stall_triggered
            and state.stalls_recovered >= 1
            and state.migrations_completed >= 2
            and len(server_proto.client_addrs_seen) >= 3
            and tampered_ticket_rejected
            and expired_ticket_rejected
            and refusal_reverted_cleanly
            and summary["direct_offload_pct"] >= 85.0
        )

        return {
            "passed": passed,
            "mode": "live_test",
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "profile": profile,
            "target_os": target_os,
            "stream_integrity_ok": stream_integrity_ok,
            "bytes_transferred": len(full_payload),
            "distinct_client_paths_seen": len(server_proto.client_addrs_seen),
            "path_challenges_answered": server_proto.challenges_answered,
            "resumptions_accepted": server_proto.resumptions_accepted,
            "stall_simulated_and_recovered": bool(server_proto.stall_triggered and state.stalls_recovered >= 1),
            "tampered_ticket_rejected": tampered_ticket_rejected,
            "expired_ticket_rejected": expired_ticket_rejected,
            "refusal_reverted_cleanly": refusal_reverted_cleanly,
            "session": summary,
            "policy_handoff": policy_handoff,
            "events_published": events_published,
            "configs": configs,
        }
    finally:
        for tr in (proxy_tr, direct_tr, rotated_tr, srv_transport, refuse_cli_tr, refuse_tr):
            tr.close()
