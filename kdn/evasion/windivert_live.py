"""
Windows WinDivert Live Packet-Splitting & Wrong-SEQ Injection Engine (`kdn.evasion.windivert_live`)
====================================================================================================

Provides a live, pluggable Windows WinDivert L3/L4 packet interception loop combining:
- Exact WinDivert 2.2 filter synthesis (multi-port TCP outbound, loopback-safe)
- Domestic / whitelisted SNI passthrough (so `.ir` / NIN banking & CDN flows stay unbroken)
- Wrong-SEQ / Low-TTL / Hybrid fake TLS ClientHello injection (`inject_wrong_seq_client_hello`)
- GoodbyeDPI / Zapret-style mid-SNI L4 packet splitting (`slice_ipv4_tcp_client_hello`)
- Pluggable `PacketTransport` (`PyDivertTransport` for live Windows Administrator hosts and
  `SimulatedWinDivertTransport` for deterministic cross-platform verification & CI)
"""

from __future__ import annotations

import socket
import struct
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Protocol, Sequence, Tuple

from .engine import locate_tls_sni
from .sni_spoof import (
    SNISpoofConfig,
    build_utls_style_client_hello,
    inject_wrong_seq_client_hello,
)
from ..platforms.windows_windivert import (
    TCP_ACK,
    TCP_PSH,
    build_ipv4_tcp_packet,
    generate_windivert_ps1_script,
    slice_ipv4_tcp_client_hello,
)

VALID_WINDIVERT_MODES = ("wrong-seq", "low-ttl", "hybrid", "sni-split")

DEFAULT_WHITELIST_SUFFIXES: Tuple[str, ...] = (
    ".ir",
    "aparat.com",
    "digikala.com",
    "telewebion.com",
    "shaparak.ir",
    "arvancloud.ir",
    "snapp.ir",
)


@dataclass
class WinDivertLiveConfig:
    mode: str = "wrong-seq"
    target_ports: Tuple[int, ...] = (443, 8443, 2053)
    fake_sni: str = "cdn.aparat.com"
    profile: str = "firefox"
    fake_ttl: int = 3
    seq_offset: int = 65536
    split_offset: int = 2
    fake_delay_ms: int = 12
    enable_fragment: bool = True
    whitelist_suffixes: Tuple[str, ...] = DEFAULT_WHITELIST_SUFFIXES
    exclude_loopback: bool = True

    def __post_init__(self) -> None:
        if self.mode not in VALID_WINDIVERT_MODES:
            raise ValueError(
                f"Unsupported WinDivert mode '{self.mode}'. Expected one of {VALID_WINDIVERT_MODES}."
            )
        if not self.target_ports:
            raise ValueError("target_ports must contain at least one TCP port.")
        for p in self.target_ports:
            if not (1 <= int(p) <= 65535):
                raise ValueError(f"Invalid TCP port: {p}")

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["target_ports"] = list(self.target_ports)
        data["whitelist_suffixes"] = list(self.whitelist_suffixes)
        return data


@dataclass
class WinDivertStats:
    packets_seen: int = 0
    tls_hellos_intercepted: int = 0
    packets_injected: int = 0
    fake_decoys_sent: int = 0
    sni_bypassed_whitelist: int = 0
    non_tls_passthrough: int = 0
    errors: int = 0
    last_sni: Optional[str] = None
    active_mode: str = "wrong-seq"
    audit_log: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "packets_seen": self.packets_seen,
            "tls_hellos_intercepted": self.tls_hellos_intercepted,
            "packets_injected": self.packets_injected,
            "fake_decoys_sent": self.fake_decoys_sent,
            "sni_bypassed_whitelist": self.sni_bypassed_whitelist,
            "non_tls_passthrough": self.non_tls_passthrough,
            "errors": self.errors,
            "last_sni": self.last_sni,
            "active_mode": self.active_mode,
            "audit_log": self.audit_log,
        }


class PacketTransport(Protocol):
    """Abstract packet capture & re-injection transport (PyDivert or Simulator)."""

    def recv_packet(self) -> Optional[Tuple[bytes, Any]]:
        """Returns (raw_ipv4_bytes, opaque_meta) or None when stream is exhausted."""
        ...

    def send_packet(self, raw_pkt: bytes, meta: Any = None, *, is_passthrough: bool = False) -> None:
        """Re-injects a raw IPv4 packet onto the network stack."""
        ...


class SimulatedWinDivertTransport:
    """In-memory cross-platform transport for testing and dry-run WinDivert audits."""

    def __init__(self, inbound_packets: Iterable[bytes]) -> None:
        self._queue: List[bytes] = list(inbound_packets)
        self.injected: List[bytes] = []
        self.passthrough: List[bytes] = []

    def recv_packet(self) -> Optional[Tuple[bytes, Any]]:
        if not self._queue:
            return None
        return self._queue.pop(0), {"simulated": True}

    def send_packet(self, raw_pkt: bytes, meta: Any = None, *, is_passthrough: bool = False) -> None:
        if is_passthrough:
            self.passthrough.append(raw_pkt)
        else:
            self.injected.append(raw_pkt)


class PyDivertTransport:
    """
    Live Windows Administrator transport backed by `pydivert.WinDivert`.
    Lazy-imports `pydivert` so non-Windows hosts can still import and test KDN cleanly.
    """

    def __init__(self, filter_expr: str) -> None:
        self.filter_expr = filter_expr
        self._handle: Any = None

    def __enter__(self) -> "PyDivertTransport":
        try:
            import pydivert  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "pydivert is required for live Windows WinDivert capture. "
                "Install with `pip install pydivert` in an elevated Administrator shell."
            ) from exc
        self._handle = pydivert.WinDivert(self.filter_expr)
        self._handle.open()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._handle is not None:
            try:
                self._handle.close()
            finally:
                self._handle = None

    def recv_packet(self) -> Optional[Tuple[bytes, Any]]:
        if self._handle is None:
            raise RuntimeError("PyDivertTransport is not open. Use as a context manager.")
        pkt = self._handle.recv()
        return bytes(pkt.raw), pkt

    def send_packet(self, raw_pkt: bytes, meta: Any = None, *, is_passthrough: bool = False) -> None:
        if self._handle is None:
            raise RuntimeError("PyDivertTransport is not open.")
        import pydivert  # type: ignore[import-not-found]

        if is_passthrough and meta is not None:
            self._handle.send(meta, recalculate_checksum=False)
            return
        if meta is not None:
            new_pkt = pydivert.Packet(
                memoryview(bytearray(raw_pkt)),
                interface=meta.interface,
                direction=meta.direction,
            )
            self._handle.send(new_pkt, recalculate_checksum=False)
        else:
            self._handle.send(raw_pkt)


def build_windivert_filter(cfg: Optional[WinDivertLiveConfig] = None) -> str:
    """Constructs a WinDivert 2.2 filter expression for outbound IPv4 TCP TLS traffic."""
    c = cfg or WinDivertLiveConfig()
    port_clause = " or ".join(f"tcp.DstPort == {int(p)}" for p in c.target_ports)
    if len(c.target_ports) > 1:
        port_clause = f"({port_clause})"
    parts = ["outbound", "ip"]
    if c.exclude_loopback:
        parts.append("!loopback")
    parts.extend(["tcp", port_clause, "tcp.PayloadLength > 0"])
    return " and ".join(parts)


def _extract_ipv4_tcp_payload(raw_pkt: bytes) -> Optional[bytes]:
    if len(raw_pkt) < 40:
        return None
    version = raw_pkt[0] >> 4
    ihl = (raw_pkt[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(raw_pkt) < ihl + 20:
        return None
    total_len = struct.unpack("!H", raw_pkt[2:4])[0]
    proto = raw_pkt[9]
    if proto != socket.IPPROTO_TCP:
        return None
    tcp_hdr_len = (raw_pkt[ihl + 12] >> 4) * 4
    if tcp_hdr_len < 20 or len(raw_pkt) < ihl + tcp_hdr_len:
        return None
    pkt_end = min(len(raw_pkt), total_len) if total_len > 0 else len(raw_pkt)
    return raw_pkt[ihl + tcp_hdr_len : pkt_end]


def is_whitelisted_sni(sni: str, suffixes: Sequence[str]) -> bool:
    host = sni.strip().lower().rstrip(".")
    if not host:
        return False
    for raw_suffix in suffixes:
        suf = raw_suffix.strip().lower().rstrip(".")
        if not suf:
            continue
        if suf.startswith("."):
            if host.endswith(suf) or host == suf[1:]:
                return True
        elif host == suf or host.endswith("." + suf):
            return True
    return False


class WinDivertLiveEngine:
    """
    Stateful WinDivert packet processor that transforms outbound TLS ClientHellos
    using Wrong-SEQ, Low-TTL, Hybrid, or SNI-Split evasion while passing domestic
    whitelisted SNIs and non-TLS flows through untouched.
    """

    def __init__(self, cfg: Optional[WinDivertLiveConfig] = None) -> None:
        self.cfg = cfg or WinDivertLiveConfig()
        self.stats = WinDivertStats(active_mode=self.cfg.mode)

    def process_packet(self, raw_pkt: bytes) -> Tuple[bool, List[Tuple[int, bytes]]]:
        """
        Inspects `raw_pkt` and returns `(was_transformed, [(delay_ms, pkt_bytes), ...])`.
        When `was_transformed` is False, the packet should be forwarded unmodified.
        """
        self.stats.packets_seen += 1
        payload = _extract_ipv4_tcp_payload(raw_pkt)
        if not payload:
            self.stats.non_tls_passthrough += 1
            return False, [(0, raw_pkt)]

        sni_info = locate_tls_sni(payload)
        if not sni_info.is_tls_client_hello:
            self.stats.non_tls_passthrough += 1
            return False, [(0, raw_pkt)]

        sni = sni_info.sni_hostname or ""
        if sni and is_whitelisted_sni(sni, self.cfg.whitelist_suffixes):
            self.stats.sni_bypassed_whitelist += 1
            self.stats.audit_log.append(
                {"action": "whitelist_passthrough", "sni": sni, "packets_out": 1}
            )
            return False, [(0, raw_pkt)]

        self.stats.tls_hellos_intercepted += 1
        self.stats.last_sni = sni or "<no-sni>"

        if self.cfg.mode == "sni-split":
            sliced = slice_ipv4_tcp_client_hello(
                raw_pkt,
                split_offset=self.cfg.split_offset,
                emit_fake_decoy=True,
                fake_ttl=self.cfg.fake_ttl,
                decoy_sni=self.cfg.fake_sni,
            )
            emitted: List[Tuple[int, bytes]] = []
            for idx, pkt_b in enumerate(sliced):
                delay = self.cfg.fake_delay_ms if idx == 1 else 0
                emitted.append((delay, pkt_b))
            self.stats.fake_decoys_sent += 1
        else:
            spoof_cfg = SNISpoofConfig(
                fake_sni=self.cfg.fake_sni,
                mode=self.cfg.mode,
                profile=self.cfg.profile,
                fake_ttl=self.cfg.fake_ttl,
                seq_offset=self.cfg.seq_offset,
                fake_delay_ms=self.cfg.fake_delay_ms,
                enable_fragment=self.cfg.enable_fragment,
            )
            emitted = inject_wrong_seq_client_hello(raw_pkt, spoof_cfg)
            self.stats.fake_decoys_sent += 1

        self.stats.packets_injected += len(emitted)
        self.stats.audit_log.append(
            {
                "action": f"evade:{self.cfg.mode}",
                "sni": self.stats.last_sni,
                "fake_sni": self.cfg.fake_sni,
                "packets_out": len(emitted),
                "delays_ms": [d for d, _ in emitted],
            }
        )
        return True, emitted

    def run(
        self,
        transport: PacketTransport,
        *,
        max_packets: Optional[int] = None,
        sleep_delays: bool = False,
    ) -> WinDivertStats:
        """Consumes packets from `transport`, transforms TLS ClientHellos, and re-injects."""
        processed = 0
        while max_packets is None or processed < max_packets:
            item = transport.recv_packet()
            if item is None:
                break
            raw_pkt, meta = item
            processed += 1
            try:
                transformed, out_packets = self.process_packet(raw_pkt)
                if not transformed:
                    transport.send_packet(raw_pkt, meta, is_passthrough=True)
                    continue
                for delay_ms, out_bytes in out_packets:
                    if sleep_delays and delay_ms > 0:
                        time.sleep(delay_ms / 1000.0)
                    transport.send_packet(out_bytes, meta, is_passthrough=False)
            except Exception:
                self.stats.errors += 1
                transport.send_packet(raw_pkt, meta, is_passthrough=True)
        return self.stats


def run_windivert_simulation(
    cfg: Optional[WinDivertLiveConfig] = None,
    sample_snis: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """
    Runs a deterministic cross-platform simulation of `WinDivertLiveEngine` across
    censored international SNIs, domestic Iranian whitelisted SNIs, and non-TLS HTTP traffic.
    """
    c = cfg or WinDivertLiveConfig()
    snis = list(sample_snis) if sample_snis else [
        "api.github.com",
        "www.youtube.com",
        "cdn.aparat.com",
        "shaparak.ir",
    ]
    inbound: List[bytes] = []
    seq = 100000
    for idx, sni in enumerate(snis):
        ch = build_utls_style_client_hello(sni, profile=c.profile)
        pkt = build_ipv4_tcp_packet(
            src_ip="192.168.1.50",
            dst_ip="1.1.1.1",
            src_port=52000 + idx,
            dst_port=c.target_ports[0],
            seq=seq + idx * 4096,
            ack=1,
            flags=TCP_PSH | TCP_ACK,
            payload=ch,
        )
        inbound.append(pkt)

    # Add one plain HTTP packet to verify non-TLS passthrough
    inbound.append(
        build_ipv4_tcp_packet(
            src_ip="192.168.1.50",
            dst_ip="1.1.1.1",
            src_port=52999,
            dst_port=80,
            seq=900000,
            ack=1,
            flags=TCP_PSH | TCP_ACK,
            payload=b"GET /health HTTP/1.1\r\nHost: example.com\r\n\r\n",
        )
    )

    transport = SimulatedWinDivertTransport(inbound)
    engine = WinDivertLiveEngine(c)
    stats = engine.run(transport, sleep_delays=False)
    filter_expr = build_windivert_filter(c)

    return {
        "filter_expression": filter_expr,
        "config": c.to_dict(),
        "stats": stats.to_dict(),
        "injected_packet_count": len(transport.injected),
        "passthrough_packet_count": len(transport.passthrough),
        "powershell_launcher_preview": generate_windivert_ps1_script(
            target_port=c.target_ports[0],
            fake_ttl=c.fake_ttl,
        )[:480],
    }
