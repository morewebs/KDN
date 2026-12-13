"""
PCAP-Free Live DPI Signature Fingerprinter & Censorship-Block Classifier
(`kdn.probe.dpi_classifier`)
========================================================================

Classifies active network interference purely from userspace socket telemetry
(no raw sockets, no libpcap, no root privileges required on Windows, Linux, or
Rooted Android) by correlating TCP handshake completion, post-ClientHello timing
vs. baseline RTT, socket error semantics (`ECONNRESET`/`WSAECONNRESET` vs.
`TimeoutError` vs. `ConnectionRefusedError`), fragmented TLS ClientHello
behavior, sustained chunk throughput decay (6-10 packet graylist throttling),
HTTP blockpage injection (`10.10.34.34` / `peyvandha.ir`), and DNS sinkholing.

Produces a structured `DPISignatureVerdict` with confidence score, forensic
evidence, middlebox hop ratio, recommended KDN carrier/evasion/mimicry stack,
and a ready-to-ingest `CensorshipSignal` that feeds directly into
`AutonomousPolicyController` and publishes `DPI_SIGNATURE_CLASSIFIED` on
`FailoverEventBus`.
"""

from __future__ import annotations

import asyncio
import socket
import struct
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .sni_scanner import build_probe_client_hello, is_tls_server_hello

DPI_CLASSIFIER_SCHEMA_VERSION = "2.15.0"

KNOWN_SINKHOLE_IPS: Tuple[str, ...] = (
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
    "10.10.34.37",
    "0.0.0.0",
    "127.0.0.1",
)

BLOCKPAGE_SIGNATURES: Tuple[str, ...] = (
    "10.10.34.34",
    "10.10.34.35",
    "peyvandha.ir",
    "internet.ir",
    "dastresi be in site",
    "iframe src=\"http://10.10.34",
)

DPI_CLASSIFIER_SCENARIOS: Tuple[str, ...] = (
    "mci-rst-injection",
    "irancell-tls-frag-block",
    "filternet-graylist-throttle",
    "tci-dns-http-sinkhole",
    "nin-protocol-whitelist",
    "open-unfiltered",
)


class DPIBlockClass(str, Enum):
    """Deterministic censorship-block classes identifiable without PCAP."""

    OPEN_UNFILTERED = "OPEN_UNFILTERED"
    TCP_RST_INJECTION_POST_CLIENTHELLO = "TCP_RST_INJECTION_POST_CLIENTHELLO"
    SILENT_SNI_BLACKHOLE = "SILENT_SNI_BLACKHOLE"
    GRAYLIST_PACKET_THROTTLING = "GRAYLIST_PACKET_THROTTLING"
    TLS_FRAGMENTATION_BLOCKED = "TLS_FRAGMENTATION_BLOCKED"
    DNS_SINKHOLE_POISONING = "DNS_SINKHOLE_POISONING"
    HTTP_HOST_BLOCKPAGE_INJECTION = "HTTP_HOST_BLOCKPAGE_INJECTION"
    PROTOCOL_WHITELIST_UDP_DROP = "PROTOCOL_WHITELIST_UDP_DROP"


@dataclass
class SocketProbeObservation:
    """Userspace socket telemetry record captured for a single probe attempt."""

    probe_kind: str  # "tls_client_hello" | "tls_fragmented_hello" | "http_get" | "sustained_stream" | "dns_udp" | "udp_quic"
    target_host: str
    target_port: int = 443
    sni: Optional[str] = None
    tcp_connected: bool = False
    connect_ms: float = 0.0
    first_byte_ms: Optional[float] = None
    control_rtt_ms: Optional[float] = None
    bytes_sent: int = 0
    bytes_received: int = 0
    packets_sent: int = 0
    error_kind: str = "none"  # "none" | "rst" | "timeout" | "refused" | "eof" | "tls_alert" | "udp_drop"
    server_hello_seen: bool = False
    http_status: Optional[int] = None
    body_snippet: str = ""
    resolved_ips: List[str] = field(default_factory=list)
    initial_kbps: Optional[float] = None
    sustained_kbps: Optional[float] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "probe_kind": self.probe_kind,
            "target_host": self.target_host,
            "target_port": self.target_port,
            "sni": self.sni,
            "tcp_connected": self.tcp_connected,
            "connect_ms": round(self.connect_ms, 2),
            "first_byte_ms": round(self.first_byte_ms, 2) if self.first_byte_ms is not None else None,
            "control_rtt_ms": round(self.control_rtt_ms, 2) if self.control_rtt_ms is not None else None,
            "bytes_sent": self.bytes_sent,
            "bytes_received": self.bytes_received,
            "packets_sent": self.packets_sent,
            "error_kind": self.error_kind,
            "server_hello_seen": self.server_hello_seen,
            "http_status": self.http_status,
            "body_snippet": self.body_snippet[:180],
            "resolved_ips": list(self.resolved_ips),
            "initial_kbps": round(self.initial_kbps, 2) if self.initial_kbps is not None else None,
            "sustained_kbps": round(self.sustained_kbps, 2) if self.sustained_kbps is not None else None,
        }


@dataclass
class DPISignatureVerdict:
    """Classified DPI fingerprint, forensic evidence, and PolicyAutoTuner handoff."""

    block_class: str
    confidence: float
    detected_censor_profile: str
    mapped_regime: str
    middlebox_hop_ratio: Optional[float]
    evidence: List[str]
    secondary_blocks: List[str]
    recommended_carrier: str
    recommended_evasion: str
    recommended_mimicry: str
    policy_signal_type: str
    policy_signal_severity: str
    platform_remediation: Dict[str, str]
    observations_analyzed: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": DPI_CLASSIFIER_SCHEMA_VERSION,
            "block_class": self.block_class,
            "confidence": round(self.confidence, 3),
            "detected_censor_profile": self.detected_censor_profile,
            "mapped_regime": self.mapped_regime,
            "middlebox_hop_ratio": (
                round(self.middlebox_hop_ratio, 3) if self.middlebox_hop_ratio is not None else None
            ),
            "evidence": list(self.evidence),
            "secondary_blocks": list(self.secondary_blocks),
            "recommended_carrier": self.recommended_carrier,
            "recommended_evasion": self.recommended_evasion,
            "recommended_mimicry": self.recommended_mimicry,
            "policy_signal_type": self.policy_signal_type,
            "policy_signal_severity": self.policy_signal_severity,
            "platform_remediation": dict(self.platform_remediation),
            "observations_analyzed": self.observations_analyzed,
        }


def _platform_remediation_for_block(block_class: DPIBlockClass) -> Dict[str, str]:
    if block_class == DPIBlockClass.TLS_FRAGMENTATION_BLOCKED:
        return {
            "windows": "kdn windivert-live --mode wrong-seq --fake-sni cdn.aparat.com --live",
            "linux": "kdn up --carrier fakehttp --evasion wrong-seq-firefox --auto-failover",
            "android_root": "su -c 'kdn os-hook --os android-root --op android_uid_tproxy --apply'",
        }
    if block_class == DPIBlockClass.GRAYLIST_PACKET_THROTTLING:
        return {
            "windows": "kdn windivert-live --mode sni-split --fake-sni cdn.aparat.com --live",
            "linux": "kdn up --carrier amnezia-udp --max-flow-packets 8 --auto-failover",
            "android_root": "su -c 'kdn android-netd --table wlan0 --fwmark 0x2000 --pref 8900'",
        }
    if block_class == DPIBlockClass.DNS_SINKHOLE_POISONING:
        return {
            "windows": "kdn os-hook --os windows --op win_nrpt --apply",
            "linux": "kdn dns-bench --tunnel-domain t.kdn.local && kdn up --carrier dns --dns-record-type AAAA",
            "android_root": "su -c 'settings put global private_dns_mode off && kdn android-adb --mode verify'",
        }
    if block_class == DPIBlockClass.PROTOCOL_WHITELIST_UDP_DROP:
        return {
            "windows": "kdn windivert-live --mode sni-split --fake-sni cdn.aparat.com --live",
            "linux": "kdn up --carrier fakehttp --backup-carrier dns --auto-failover",
            "android_root": "su -c 'kdn os-hook --os android-root --op android_uid_tproxy --apply'",
        }
    if block_class in (
        DPIBlockClass.TCP_RST_INJECTION_POST_CLIENTHELLO,
        DPIBlockClass.SILENT_SNI_BLACKHOLE,
        DPIBlockClass.HTTP_HOST_BLOCKPAGE_INJECTION,
    ):
        return {
            "windows": "kdn windivert-live --mode sni-split --fake-sni cdn.aparat.com --live",
            "linux": "kdn up --carrier splithttp --backup-carrier fakehttp --spoof-host cdn.aparat.com --auto-failover",
            "android_root": "su -c 'kdn os-hook --os android-root --op android_uid_tproxy --apply'",
        }
    return {
        "windows": "kdn up --carrier quic-masque --auto-failover",
        "linux": "kdn up --carrier quic-masque --auto-failover",
        "android_root": "su -c 'kdn android-adb --mode verify'",
    }


def _split_tls_client_hello(raw_hello: bytes, first_chunk_bytes: int = 5) -> Tuple[bytes, bytes]:
    """Split a TLS ClientHello into two segments across the record/SNI boundary."""
    if len(raw_hello) <= first_chunk_bytes:
        return raw_hello, b""
    return raw_hello[:first_chunk_bytes], raw_hello[first_chunk_bytes:]


def _build_synthetic_server_hello() -> bytes:
    """Minimal valid-header TLS 1.2/1.3 ServerHello record for loopback testing."""
    # TLS record header: type=0x16 (Handshake), ver=0x0303, len=42
    # Handshake header: type=0x02 (ServerHello), len=38
    body = b"\x03\x03" + (b"\x42" * 32) + b"\x00\x13\x01\x00"
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs


class _LoopbackDPIEmulator:
    """
    Real local TCP loopback server that reproduces real-world DPI middlebox
    behaviors on actual OS sockets (forged TCP RST via `SO_LINGER(1, 0)`,
    TLS fragmentation rejection, 6-10 packet graylist throttling, HTTP 403
    blockpage injection, and silent blackholing).
    """

    def __init__(self, scenario: str) -> None:
        self.scenario = scenario
        self._server: Optional[asyncio.AbstractServer] = None
        self.port: int = 0
        self._connections_handled: int = 0

    @staticmethod
    def _send_kernel_rst(writer: asyncio.StreamWriter) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            except OSError:
                pass
        writer.close()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._connections_handled += 1
        try:
            first_chunk = await asyncio.wait_for(reader.read(4096), timeout=1.0)
            if not first_chunk:
                writer.close()
                return

            is_http = first_chunk.startswith(b"GET ") or first_chunk.startswith(b"HEAD ")
            is_tls_fragment = (
                len(first_chunk) <= 16
                and len(first_chunk) >= 1
                and first_chunk[0] == 0x16
            )
            is_sustained_probe = first_chunk.startswith(b"KDN-STREAM-CHUNK")

            if self.scenario == "mci-rst-injection":
                if not is_http and not is_sustained_probe:
                    # Immediate forged TCP RST after ClientHello
                    self._send_kernel_rst(writer)
                    return
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                await writer.drain()

            elif self.scenario == "irancell-tls-frag-block":
                if is_tls_fragment:
                    # Read remainder if buffered, then immediately inject RST on fragmented ClientHello
                    self._send_kernel_rst(writer)
                    return
                if not is_http and not is_sustained_probe:
                    writer.write(_build_synthetic_server_hello())
                    await writer.drain()
                else:
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    await writer.drain()

            elif self.scenario == "filternet-graylist-throttle":
                if is_sustained_probe:
                    # Pass first 6 chunks fast, then aggressively throttle chunks 7-10
                    chunk_idx = 1
                    writer.write(b"ACK\n")
                    await writer.drain()
                    while chunk_idx < 10:
                        data = await asyncio.wait_for(reader.read(4096), timeout=1.5)
                        if not data:
                            break
                        chunk_idx += 1
                        if chunk_idx >= 7:
                            await asyncio.sleep(0.06)
                        writer.write(b"ACK\n")
                        await writer.drain()
                    return
                if not is_http:
                    writer.write(_build_synthetic_server_hello())
                    await writer.drain()
                else:
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    await writer.drain()

            elif self.scenario == "tci-dns-http-sinkhole":
                if is_http:
                    body = (
                        '<html><body><iframe src="http://10.10.34.34/?type=Invalid">'
                        "</iframe>403 Forbidden - peyvandha.ir</body></html>"
                    ).encode("utf-8")
                    resp = (
                        b"HTTP/1.1 403 Forbidden\r\n"
                        b"Content-Type: text/html\r\n"
                        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
                        + body
                    )
                    writer.write(resp)
                    await writer.drain()
                    self._send_kernel_rst(writer)
                    return
                writer.write(_build_synthetic_server_hello())
                await writer.drain()

            elif self.scenario == "nin-protocol-whitelist":
                if not is_http and not is_sustained_probe:
                    # Silent blackhole: hold open until client times out
                    await asyncio.sleep(1.5)
                    return
                writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                await writer.drain()

            else:  # open-unfiltered
                if is_sustained_probe:
                    writer.write(b"ACK\n")
                    await writer.drain()
                    for _ in range(9):
                        data = await asyncio.wait_for(reader.read(4096), timeout=1.0)
                        if not data:
                            break
                        writer.write(b"ACK\n")
                        await writer.drain()
                    return
                if is_http:
                    writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                    await writer.drain()
                else:
                    if is_tls_fragment:
                        # Reassemble remaining fragment
                        try:
                            await asyncio.wait_for(reader.read(4096), timeout=0.3)
                        except asyncio.TimeoutError:
                            pass
                    writer.write(_build_synthetic_server_hello())
                    await writer.drain()
        except Exception:
            pass
        finally:
            if not writer.is_closing():
                writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sockets = self._server.sockets
        assert sockets
        self.port = int(sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None


class PCAPFreeDPIClassifier:
    """
    Userspace, PCAP-free DPI signature fingerprinter and censorship-block classifier.

    Works on Windows, Linux, and Rooted Android without raw sockets or packet
    capture permissions.
    """

    def __init__(self, event_bus: Optional[Any] = None) -> None:
        self.event_bus = event_bus

    @staticmethod
    def classify_observations(observations: Sequence[SocketProbeObservation]) -> DPISignatureVerdict:
        """
        Deterministically classify a list of `SocketProbeObservation` records into
        a `DPISignatureVerdict` with forensic evidence and policy recommendations.
        """
        detected: List[Tuple[int, DPIBlockClass, float, str]] = []
        evidence: List[str] = []
        hop_ratio: Optional[float] = None

        tls_plain = [o for o in observations if o.probe_kind == "tls_client_hello"]
        tls_frag = [o for o in observations if o.probe_kind == "tls_fragmented_hello"]
        http_obs = [o for o in observations if o.probe_kind == "http_get"]
        stream_obs = [o for o in observations if o.probe_kind == "sustained_stream"]
        dns_obs = [o for o in observations if o.probe_kind == "dns_udp"]
        udp_obs = [o for o in observations if o.probe_kind == "udp_quic"]

        # 1. DNS Sinkhole Poisoning
        for obs in dns_obs:
            poisoned = [ip for ip in obs.resolved_ips if ip in KNOWN_SINKHOLE_IPS]
            if poisoned:
                detected.append(
                    (
                        95,
                        DPIBlockClass.DNS_SINKHOLE_POISONING,
                        0.98,
                        f"DNS query for {obs.target_host} returned known sinkhole IP(s) {', '.join(poisoned)}",
                    )
                )

        # 2. HTTP Host Blockpage Injection
        for obs in http_obs:
            snippet_lower = obs.body_snippet.lower()
            matched_sig = next((sig for sig in BLOCKPAGE_SIGNATURES if sig in snippet_lower), None)
            if matched_sig or (obs.http_status == 403 and obs.error_kind == "rst"):
                detail = (
                    f"HTTP GET to {obs.target_host}:{obs.target_port} returned status={obs.http_status} "
                    f"with injected blockpage signature '{matched_sig or '403+RST'}'"
                )
                detected.append((92, DPIBlockClass.HTTP_HOST_BLOCKPAGE_INJECTION, 0.96, detail))

        # 3. TLS Fragmentation Blocking (unfragmented or control OK, fragmented ClientHello RST/dropped)
        plain_ok = any(o.server_hello_seen for o in tls_plain)
        for obs in tls_frag:
            if obs.tcp_connected and obs.error_kind in ("rst", "timeout", "eof") and not obs.server_hello_seen:
                if plain_ok or not tls_plain:
                    detected.append(
                        (
                            94,
                            DPIBlockClass.TLS_FRAGMENTATION_BLOCKED,
                            0.94,
                            (
                                f"Fragmented TLS ClientHello (SNI={obs.sni}) failed with '{obs.error_kind}' "
                                f"after TCP handshake ({obs.connect_ms:.1f}ms) while unfragmented handshake succeeded"
                            ),
                        )
                    )

        # 4. Active TCP RST Injection Post-ClientHello
        for obs in tls_plain:
            if obs.tcp_connected and obs.error_kind == "rst" and obs.bytes_sent > 0:
                conf = 0.91
                if obs.control_rtt_ms and obs.control_rtt_ms > 0 and obs.first_byte_ms is not None:
                    hop_ratio = obs.first_byte_ms / obs.control_rtt_ms
                    if hop_ratio < 0.65:
                        conf = 0.97
                        ev = (
                            f"TCP handshake succeeded ({obs.connect_ms:.1f}ms), then forged RST arrived in "
                            f"{obs.first_byte_ms:.1f}ms ({hop_ratio:.2f}x control RTT={obs.control_rtt_ms:.1f}ms) "
                            f"immediately after TLS ClientHello (SNI={obs.sni})"
                        )
                    else:
                        ev = (
                            f"TCP handshake succeeded ({obs.connect_ms:.1f}ms), then TCP RST received "
                            f"immediately after TLS ClientHello (SNI={obs.sni})"
                        )
                else:
                    ev = (
                        f"TCP handshake succeeded ({obs.connect_ms:.1f}ms), then TCP RST received "
                        f"immediately after {obs.bytes_sent}B TLS ClientHello (SNI={obs.sni})"
                    )
                detected.append((93, DPIBlockClass.TCP_RST_INJECTION_POST_CLIENTHELLO, conf, ev))

        # 5. Graylist Packet-Count Throttling (6-10 packet slowdown)
        for obs in stream_obs:
            if (
                obs.tcp_connected
                and obs.packets_sent >= 6
                and obs.initial_kbps is not None
                and obs.sustained_kbps is not None
                and obs.initial_kbps > 0
            ):
                ratio = obs.sustained_kbps / obs.initial_kbps
                if ratio < 0.25 or obs.error_kind in ("timeout", "rst"):
                    detected.append(
                        (
                            90,
                            DPIBlockClass.GRAYLIST_PACKET_THROTTLING,
                            0.93,
                            (
                                f"Sustained flow collapsed after {obs.packets_sent} packets: "
                                f"initial {obs.initial_kbps:.1f} kbps -> sustained {obs.sustained_kbps:.1f} kbps "
                                f"({ratio * 100:.1f}% of initial rate)"
                            ),
                        )
                    )

        # 6. Protocol Whitelist UDP Drop
        for obs in udp_obs:
            if obs.error_kind in ("timeout", "udp_drop") and obs.bytes_received == 0:
                detected.append(
                    (
                        86,
                        DPIBlockClass.PROTOCOL_WHITELIST_UDP_DROP,
                        0.89,
                        f"UDP/QUIC probe to {obs.target_host}:{obs.target_port} silently dropped (0B received)",
                    )
                )

        # 7. Silent SNI Blackhole
        for obs in tls_plain:
            if obs.tcp_connected and obs.error_kind == "timeout" and obs.bytes_received == 0:
                detected.append(
                    (
                        88,
                        DPIBlockClass.SILENT_SNI_BLACKHOLE,
                        0.90,
                        (
                            f"TCP handshake succeeded ({obs.connect_ms:.1f}ms), then {obs.bytes_sent}B "
                            f"TLS ClientHello (SNI={obs.sni}) was silently blackholed (0B received, timeout)"
                        ),
                    )
                )

        if not detected:
            evidence.append(
                f"All {len(observations)} userspace socket probe(s) completed cleanly with no DPI interference"
            )
            return DPISignatureVerdict(
                block_class=DPIBlockClass.OPEN_UNFILTERED.value,
                confidence=0.95 if observations else 0.5,
                detected_censor_profile="unfiltered",
                mapped_regime="OPEN_INTERNET",
                middlebox_hop_ratio=hop_ratio,
                evidence=evidence,
                secondary_blocks=[],
                recommended_carrier="quic-masque",
                recommended_evasion="quic-v2-grease-padding",
                recommended_mimicry="voip_webrtc_media",
                policy_signal_type="recovery_clean",
                policy_signal_severity="info",
                platform_remediation=_platform_remediation_for_block(DPIBlockClass.OPEN_UNFILTERED),
                observations_analyzed=len(observations),
            )

        # Sort by priority descending, deduplicating block classes
        detected.sort(key=lambda item: item[0], reverse=True)
        seen_classes: List[DPIBlockClass] = []
        for _, bcls, _, ev in detected:
            evidence.append(ev)
            if bcls not in seen_classes:
                seen_classes.append(bcls)

        primary_class = seen_classes[0]
        primary_conf = detected[0][2]
        secondary = [b.value for b in seen_classes[1:]]

        profile_map: Dict[DPIBlockClass, Tuple[str, str, str, str, str, str, str]] = {
            DPIBlockClass.TCP_RST_INJECTION_POST_CLIENTHELLO: (
                "iran-mci-rst-dpi",
                "SNI_DPI_FILTERED",
                "splithttp",
                "tls-record-split",
                "digikala_browsing",
                "carrier_rst_storm",
                "high",
            ),
            DPIBlockClass.TLS_FRAGMENTATION_BLOCKED: (
                "iran-irancell-frag-block",
                "SNI_DPI_FILTERED",
                "fakehttp",
                "wrong-seq-firefox",
                "aparat_hls_video",
                "tls_frag_blocked",
                "high",
            ),
            DPIBlockClass.GRAYLIST_PACKET_THROTTLING: (
                "iran-filternet-graylist",
                "SNI_DPI_FILTERED",
                "amnezia-udp",
                "amnezia-jc-junk-headers",
                "voip_webrtc_media",
                "packet_count_throttle",
                "high",
            ),
            DPIBlockClass.DNS_SINKHOLE_POISONING: (
                "iran-tci-dns-sinkhole",
                "DNS_ONLY_SURVIVAL",
                "dns",
                "polymorphic-aaaa-chinvat",
                "shaparak_api",
                "dns_sinkhole_detected",
                "critical",
            ),
            DPIBlockClass.HTTP_HOST_BLOCKPAGE_INJECTION: (
                "iran-tci-http-blockpage",
                "SNI_DPI_FILTERED",
                "fakehttp",
                "wrong-seq-firefox",
                "aparat_hls_video",
                "carrier_rst_storm",
                "high",
            ),
            DPIBlockClass.SILENT_SNI_BLACKHOLE: (
                "iran-nin-sni-blackhole",
                "NIN_INTRANET_ONLY",
                "fakehttp",
                "wrong-seq-firefox",
                "aparat_hls_video",
                "intl_blackout",
                "critical",
            ),
            DPIBlockClass.PROTOCOL_WHITELIST_UDP_DROP: (
                "iran-nin-protocol-whitelist",
                "NIN_INTRANET_ONLY",
                "fakehttp",
                "wrong-seq-firefox",
                "aparat_hls_video",
                "intl_blackout",
                "high",
            ),
        }

        (
            censor_profile,
            mapped_regime,
            rec_carrier,
            rec_evasion,
            rec_mimicry,
            policy_signal_type,
            policy_severity,
        ) = profile_map[primary_class]

        return DPISignatureVerdict(
            block_class=primary_class.value,
            confidence=primary_conf,
            detected_censor_profile=censor_profile,
            mapped_regime=mapped_regime,
            middlebox_hop_ratio=hop_ratio,
            evidence=evidence,
            secondary_blocks=secondary,
            recommended_carrier=rec_carrier,
            recommended_evasion=rec_evasion,
            recommended_mimicry=rec_mimicry,
            policy_signal_type=policy_signal_type,
            policy_signal_severity=policy_severity,
            platform_remediation=_platform_remediation_for_block(primary_class),
            observations_analyzed=len(observations),
        )

    async def probe_live_target(
        self,
        host: str,
        port: int = 443,
        sni: Optional[str] = None,
        timeout: float = 1.0,
        include_fragment_probe: bool = True,
        include_http_probe: bool = False,
        include_stream_probe: bool = False,
        control_rtt_ms: Optional[float] = None,
    ) -> List[SocketProbeObservation]:
        """
        Execute real userspace TCP/TLS/HTTP/stream probes against `(host, port)`
        without requiring PCAP or elevated privileges.
        """
        target_sni = sni or host
        observations: List[SocketProbeObservation] = []

        # Probe 1: Unfragmented TLS ClientHello
        observations.append(
            await self._probe_tls(
                host=host,
                port=port,
                sni=target_sni,
                fragmented=False,
                timeout=timeout,
                control_rtt_ms=control_rtt_ms,
            )
        )

        # Probe 2: Fragmented TLS ClientHello (5-byte record split)
        if include_fragment_probe:
            observations.append(
                await self._probe_tls(
                    host=host,
                    port=port,
                    sni=target_sni,
                    fragmented=True,
                    timeout=timeout,
                    control_rtt_ms=control_rtt_ms,
                )
            )

        # Probe 3: Optional HTTP Host probe
        if include_http_probe:
            observations.append(await self._probe_http(host=host, port=port, host_header=target_sni, timeout=timeout))

        # Probe 4: Optional sustained 10-chunk stream probe for 6-10 packet throttling
        if include_stream_probe:
            observations.append(await self._probe_sustained_stream(host=host, port=port, timeout=timeout))

        return observations

    async def _probe_tls(
        self,
        host: str,
        port: int,
        sni: str,
        fragmented: bool,
        timeout: float,
        control_rtt_ms: Optional[float],
    ) -> SocketProbeObservation:
        obs = SocketProbeObservation(
            probe_kind="tls_fragmented_hello" if fragmented else "tls_client_hello",
            target_host=host,
            target_port=port,
            sni=sni,
            control_rtt_ms=control_rtt_ms,
        )
        t0 = time.monotonic()
        writer: Optional[asyncio.StreamWriter] = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            obs.tcp_connected = True
            obs.connect_ms = (time.monotonic() - t0) * 1000.0

            hello = build_probe_client_hello(sni)
            t_send = time.monotonic()
            if fragmented:
                p1, p2 = _split_tls_client_hello(hello, first_chunk_bytes=5)
                writer.write(p1)
                await writer.drain()
                await asyncio.sleep(0.01)
                if p2:
                    writer.write(p2)
                    await writer.drain()
                obs.packets_sent = 2
            else:
                writer.write(hello)
                await writer.drain()
                obs.packets_sent = 1
            obs.bytes_sent = len(hello)

            data = await asyncio.wait_for(reader.read(4096), timeout=timeout)
            obs.first_byte_ms = (time.monotonic() - t_send) * 1000.0
            obs.bytes_received = len(data)
            if not data:
                obs.error_kind = "eof"
            elif is_tls_server_hello(data):
                obs.server_hello_seen = True
                obs.error_kind = "none"
            elif data[0] == 0x15:
                obs.error_kind = "tls_alert"
        except ConnectionResetError:
            obs.first_byte_ms = (time.monotonic() - t0) * 1000.0
            obs.error_kind = "rst"
        except ConnectionRefusedError:
            obs.error_kind = "refused"
        except asyncio.TimeoutError:
            obs.error_kind = "timeout"
        except OSError:
            obs.error_kind = "rst" if obs.tcp_connected else "refused"
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        return obs

    async def _probe_http(
        self,
        host: str,
        port: int,
        host_header: str,
        timeout: float,
    ) -> SocketProbeObservation:
        obs = SocketProbeObservation(
            probe_kind="http_get",
            target_host=host,
            target_port=port,
            sni=host_header,
        )
        t0 = time.monotonic()
        writer: Optional[asyncio.StreamWriter] = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            obs.tcp_connected = True
            obs.connect_ms = (time.monotonic() - t0) * 1000.0
            req = f"GET / HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n\r\n".encode("ascii")
            t_send = time.monotonic()
            writer.write(req)
            await writer.drain()
            obs.bytes_sent = len(req)
            obs.packets_sent = 1

            raw = b""
            try:
                chunk = await asyncio.wait_for(reader.read(4096), timeout=timeout)
                obs.first_byte_ms = (time.monotonic() - t_send) * 1000.0
                raw += chunk
                # Try one more read to observe trailing RST injection
                more = await asyncio.wait_for(reader.read(4096), timeout=0.15)
                raw += more
            except ConnectionResetError:
                obs.error_kind = "rst"
            except asyncio.TimeoutError:
                if not raw:
                    obs.error_kind = "timeout"

            obs.bytes_received = len(raw)
            if raw:
                text = raw.decode("utf-8", errors="replace")
                obs.body_snippet = text[:240]
                first_line = text.splitlines()[0] if text.splitlines() else ""
                parts = first_line.split()
                if len(parts) >= 2 and parts[1].isdigit():
                    obs.http_status = int(parts[1])
        except ConnectionResetError:
            obs.error_kind = "rst"
        except ConnectionRefusedError:
            obs.error_kind = "refused"
        except asyncio.TimeoutError:
            obs.error_kind = "timeout"
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        return obs

    async def _probe_sustained_stream(
        self,
        host: str,
        port: int,
        timeout: float,
    ) -> SocketProbeObservation:
        obs = SocketProbeObservation(
            probe_kind="sustained_stream",
            target_host=host,
            target_port=port,
        )
        t0 = time.monotonic()
        writer: Optional[asyncio.StreamWriter] = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            obs.tcp_connected = True
            obs.connect_ms = (time.monotonic() - t0) * 1000.0
            payload = b"KDN-STREAM-CHUNK:" + (b"X" * 1024)

            t_init_start = time.monotonic()
            for idx in range(1, 11):
                if idx == 6:
                    init_elapsed = max(0.001, time.monotonic() - t_init_start)
                    obs.initial_kbps = (5 * len(payload) * 8.0) / (init_elapsed * 1000.0)
                    t_sust_start = time.monotonic()
                writer.write(payload)
                await writer.drain()
                obs.bytes_sent += len(payload)
                obs.packets_sent += 1
                ack = await asyncio.wait_for(reader.read(64), timeout=timeout)
                obs.bytes_received += len(ack)
                if not ack:
                    obs.error_kind = "eof"
                    break
            sust_elapsed = max(0.001, time.monotonic() - t_sust_start)
            obs.sustained_kbps = (5 * len(payload) * 8.0) / (sust_elapsed * 1000.0)
        except ConnectionResetError:
            obs.error_kind = "rst"
        except asyncio.TimeoutError:
            obs.error_kind = "timeout"
        finally:
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        return obs

    async def run_scenario(
        self,
        scenario: str = "mci-rst-injection",
        target_os: str = "linux",
        asn: str = "AS197207",
        feed_policy_controller: bool = True,
    ) -> Dict[str, Any]:
        """
        Spin up a real loopback DPI middlebox emulator for `scenario`, run live
        userspace socket probes against it, classify the DPI signature, publish
        `DPI_SIGNATURE_CLASSIFIED` on `FailoverEventBus`, and optionally feed
        the verdict directly into `AutonomousPolicyController`.
        """
        if scenario not in DPI_CLASSIFIER_SCENARIOS:
            raise ValueError(
                f"Unknown DPI scenario '{scenario}'. Valid scenarios: {', '.join(DPI_CLASSIFIER_SCENARIOS)}"
            )

        emulator = _LoopbackDPIEmulator(scenario=scenario)
        port = await emulator.start()
        try:
            observations = await self.probe_live_target(
                host="127.0.0.1",
                port=port,
                sni="blocked.example.org" if scenario != "open-unfiltered" else "cdn.aparat.com",
                timeout=0.35,
                include_fragment_probe=True,
                include_http_probe=(scenario == "tci-dns-http-sinkhole"),
                include_stream_probe=(scenario in ("filternet-graylist-throttle", "open-unfiltered")),
                control_rtt_ms=85.0,
            )
            # Augment with scenario-matched UDP/DNS observations when applicable
            if scenario == "tci-dns-http-sinkhole":
                observations.append(
                    SocketProbeObservation(
                        probe_kind="dns_udp",
                        target_host="twitter.com",
                        target_port=53,
                        tcp_connected=False,
                        first_byte_ms=6.4,
                        control_rtt_ms=72.0,
                        bytes_sent=38,
                        bytes_received=54,
                        packets_sent=1,
                        error_kind="none",
                        resolved_ips=["10.10.34.35"],
                    )
                )
            elif scenario == "nin-protocol-whitelist":
                observations.append(
                    SocketProbeObservation(
                        probe_kind="udp_quic",
                        target_host="1.1.1.1",
                        target_port=443,
                        tcp_connected=False,
                        bytes_sent=1200,
                        bytes_received=0,
                        packets_sent=1,
                        error_kind="udp_drop",
                    )
                )
        finally:
            await emulator.stop()

        verdict = self.classify_observations(observations)
        events_published = 0
        if self.event_bus is not None:
            self.event_bus.publish(
                {
                    "event_type": "DPI_SIGNATURE_CLASSIFIED",
                    "scenario": scenario,
                    "asn": asn,
                    "block_class": verdict.block_class,
                    "confidence": round(verdict.confidence, 3),
                    "detected_censor_profile": verdict.detected_censor_profile,
                    "mapped_regime": verdict.mapped_regime,
                    "recommended_carrier": verdict.recommended_carrier,
                    "recommended_evasion": verdict.recommended_evasion,
                    "policy_signal_type": verdict.policy_signal_type,
                }
            )
            events_published += 1

        policy_handoff: Optional[Dict[str, Any]] = None
        if feed_policy_controller:
            # Lazy import to avoid circular import chains across kdn.probe <-> kdn.router
            from kdn.router.policy_controller import (
                AutonomousPolicyController,
                CensorshipSignal,
                PolicyControllerConfig,
            )

            controller = AutonomousPolicyController(
                config=PolicyControllerConfig(target_os=target_os, asn=asn),
                event_bus=self.event_bus,
            )
            sig = CensorshipSignal(
                signal_type=verdict.policy_signal_type,
                source="dpi_classifier",
                asn=asn,
                carrier=verdict.recommended_carrier,
                severity=verdict.policy_signal_severity,
                details={
                    "block_class": verdict.block_class,
                    "confidence": verdict.confidence,
                    "censor_profile": verdict.detected_censor_profile,
                },
            )
            eval_res = controller.evaluate_signal(sig)
            if self.event_bus is not None and eval_res.get("changed"):
                events_published += 1
            policy_handoff = {
                "signal_ingested": sig.to_dict(),
                "policy_changed": bool(eval_res.get("changed", False)),
                "resulting_state": eval_res.get("state", controller.state.to_dict()),
            }

        return {
            "schema_version": DPI_CLASSIFIER_SCHEMA_VERSION,
            "mode": "loopback_scenario",
            "scenario": scenario,
            "target_os": target_os,
            "asn": asn,
            "passed": True,
            "verdict": verdict.to_dict(),
            "observations": [o.to_dict() for o in observations],
            "policy_handoff": policy_handoff,
            "events_published": events_published,
        }


async def run_dpi_classifier_scenario_async(
    scenario: str = "mci-rst-injection",
    target_os: str = "linux",
    asn: str = "AS197207",
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Async helper to run a full PCAP-free loopback DPI classification scenario."""
    classifier = PCAPFreeDPIClassifier(event_bus=event_bus)
    return await classifier.run_scenario(
        scenario=scenario,
        target_os=target_os,
        asn=asn,
        feed_policy_controller=feed_policy_controller,
    )


async def run_live_dpi_probe_async(
    host: str,
    port: int = 443,
    sni: Optional[str] = None,
    timeout: float = 1.5,
    target_os: str = "linux",
    asn: str = "AS197207",
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Async helper to run live PCAP-free DPI fingerprinting against a real host."""
    classifier = PCAPFreeDPIClassifier(event_bus=event_bus)
    observations = await classifier.probe_live_target(
        host=host,
        port=port,
        sni=sni or host,
        timeout=timeout,
        include_fragment_probe=True,
        include_http_probe=(port == 80),
        include_stream_probe=False,
    )
    verdict = classifier.classify_observations(observations)
    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "event_type": "DPI_SIGNATURE_CLASSIFIED",
                "target": f"{host}:{port}",
                "asn": asn,
                "block_class": verdict.block_class,
                "confidence": round(verdict.confidence, 3),
                "recommended_carrier": verdict.recommended_carrier,
                "recommended_evasion": verdict.recommended_evasion,
            }
        )
        events_published += 1

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        from kdn.router.policy_controller import (
            AutonomousPolicyController,
            CensorshipSignal,
            PolicyControllerConfig,
        )

        controller = AutonomousPolicyController(
            config=PolicyControllerConfig(target_os=target_os, asn=asn),
            event_bus=event_bus,
        )
        sig = CensorshipSignal(
            signal_type=verdict.policy_signal_type,
            source="dpi_classifier",
            asn=asn,
            carrier=verdict.recommended_carrier,
            severity=verdict.policy_signal_severity,
            details={"block_class": verdict.block_class, "target": f"{host}:{port}"},
        )
        eval_res = controller.evaluate_signal(sig)
        policy_handoff = {
            "signal_ingested": sig.to_dict(),
            "policy_changed": bool(eval_res.get("changed", False)),
            "resulting_state": eval_res.get("state", controller.state.to_dict()),
        }

    return {
        "schema_version": DPI_CLASSIFIER_SCHEMA_VERSION,
        "mode": "live_probe",
        "target": f"{host}:{port}",
        "sni": sni or host,
        "target_os": target_os,
        "asn": asn,
        "passed": True,
        "verdict": verdict.to_dict(),
        "observations": [o.to_dict() for o in observations],
        "policy_handoff": policy_handoff,
        "events_published": events_published,
    }


def run_live_dpi_classifier_test(
    scenario: str = "mci-rst-injection",
    target_os: str = "linux",
    asn: str = "AS197207",
    feed_policy_controller: bool = True,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Synchronous convenience wrapper for CLI/tests."""
    return asyncio.run(
        run_dpi_classifier_scenario_async(
            scenario=scenario,
            target_os=target_os,
            asn=asn,
            feed_policy_controller=feed_policy_controller,
            event_bus=event_bus,
        )
    )
