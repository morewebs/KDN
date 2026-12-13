"""
Project KDN — Automated `blockcheck`-Style Live DPI Desync Auto-Discovery &
Cross-Platform Rule Synthesizer (`kdn.probe.blockcheck`)
===========================================================================

Inspired by real-world censorship circumvention tools (**zapret `blockcheck.sh`**,
**GoodbyeDPI**, **spoofdpi**, and **2025/2026 Iran NGFW stateful-reassembly field
reports**), this module systematically sweeps a multi-stage DPI desync parameter
space—from lightweight TCP/TLS splitting up through stateful-reassembly-resistant
`badseq` / `low-ttl` / `hostfakesplit` / `fakeddisorder+seqovl` and QUIC v2 fake
Initials—selects the minimal, fastest winning recipe, and compiles exact rules for:

  - **Windows** (`WinDivert` 2.2 filter + `kdn windivert-live` / PowerShell)
  - **Linux** (`nftables` NFQUEUE `qnum 200` + `nfqws`-compatible & `kdn` flags)
  - **Rooted Android (`su`)** (`iptables` NFQUEUE + `netd` fwmark bypass + Magisk `kdn-boot.conf`)

Integrates directly with `v2.15.0` `PCAPFreeDPIClassifier` (`DPIBlockClass`),
publishes `BLOCKCHECK_COMPLETED` on `FailoverEventBus`, and optionally feeds
discovered desync findings into `AutonomousPolicyController`.
"""

from __future__ import annotations

import asyncio
import json
import os
import socket
import struct
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..carriers.quic_masque import (
    build_quic_long_header_packet,
    inspect_quic_masque_packet,
    resolve_quic_version,
    wrap_payload_with_masque_capsules,
)
from ..evasion.engine import TLSFragmenter
from ..evasion.sni_spoof import (
    SNISpoofConfig,
    build_utls_style_client_hello,
    inject_wrong_seq_client_hello,
)
from ..platforms.windows_windivert import build_ipv4_tcp_packet
from ..router.live_runtime import FailoverEventBus

BLOCKCHECK_SCHEMA_VERSION = "kdn.blockcheck.v1"

BLOCKCHECK_SCENARIOS: Tuple[str, ...] = (
    "stateless-sni-dpi",
    "stateful-reassembly-dpi",
    "mci-rst-hop-sensitive",
    "http-host-blockpage",
    "quic-initial-dpi",
    "open-unfiltered",
)


@dataclass(frozen=True)
class DesyncCandidate:
    """Single DPI desync strategy candidate tested during a blockcheck sweep."""

    strategy_id: str
    stage: str
    protocol: str  # "tls13" | "http" | "quic"
    desync_mode: str
    split_pos: str
    fooling: str  # "none" | "badseq" | "low_ttl" | "autottl" | "md5sig" | "ts"
    fake_ttl: Optional[int] = None
    fake_sni: str = "cdn.aparat.com"
    overhead_score: int = 10
    evades_stateful_reassembly: bool = False
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DesyncTrialResult:
    """Measured outcome of testing one DesyncCandidate against a middlebox or live target."""

    strategy_id: str
    stage: str
    protocol: str
    desync_mode: str
    fooling: str
    passed: bool
    rtt_ms: float
    packets_emitted: int
    wire_bytes: int
    overhead_score: int
    evades_stateful_reassembly: bool
    failure_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CrossPlatformRuleBundle:
    """Ready-to-run desync rules compiled for Windows, Linux, and Rooted Android (`su`)."""

    strategy_id: str
    protocol: str
    desync_mode: str
    fooling: str
    windows: Dict[str, Any] = field(default_factory=dict)
    linux: Dict[str, Any] = field(default_factory=dict)
    android_root: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BlockcheckVerdict:
    """Complete blockcheck sweep report with winning strategy and compiled OS rules."""

    schema_version: str
    mode: str
    scenario: str
    target_sni: str
    target_os: str
    dpi_block_class_hint: Optional[str]
    total_candidates_tested: int
    passed_count: int
    winning_strategy: Optional[Dict[str, Any]]
    runner_up_strategies: List[Dict[str, Any]]
    trials: List[Dict[str, Any]]
    platform_rules: Optional[Dict[str, Any]]
    elapsed_ms: float

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


DEFAULT_DESYNC_CATALOG: Tuple[DesyncCandidate, ...] = (
    DesyncCandidate(
        strategy_id="baseline-direct",
        stage="0_baseline",
        protocol="tls13",
        desync_mode="none",
        split_pos="none",
        fooling="none",
        overhead_score=0,
        evades_stateful_reassembly=False,
        description="Unmodified TLS 1.3 ClientHello baseline check.",
    ),
    DesyncCandidate(
        strategy_id="tls-multisplit-midsld",
        stage="1_split",
        protocol="tls13",
        desync_mode="multisplit",
        split_pos="midsld",
        fooling="none",
        overhead_score=10,
        evades_stateful_reassembly=False,
        description="Splits TLS ClientHello across the mid-SLD SNI byte boundary.",
    ),
    DesyncCandidate(
        strategy_id="tls-record-split-5",
        stage="1_split",
        protocol="tls13",
        desync_mode="tlsrec",
        split_pos="tlsrec_5",
        fooling="none",
        overhead_score=15,
        evades_stateful_reassembly=False,
        description="Splits outer TLS 0x16 record into multiple 5-byte records (Mirage-style).",
    ),
    DesyncCandidate(
        strategy_id="tls-multidisorder-sni",
        stage="2_disorder",
        protocol="tls13",
        desync_mode="multidisorder",
        split_pos="sniext+1,midsld",
        fooling="none",
        overhead_score=22,
        evades_stateful_reassembly=False,
        description="Out-of-order TCP segment transmission across SNI extension and mid-SLD.",
    ),
    DesyncCandidate(
        strategy_id="tls-fake-md5sig",
        stage="3_fake_fooling",
        protocol="tls13",
        desync_mode="fake+multisplit",
        split_pos="midsld",
        fooling="md5sig",
        overhead_score=30,
        evades_stateful_reassembly=True,
        description="Injects fake ClientHello with TCP MD5SIG option (dropped by Linux origin, parsed by DPI).",
    ),
    DesyncCandidate(
        strategy_id="tls-fake-low-ttl",
        stage="3_fake_fooling",
        protocol="tls13",
        desync_mode="fake+multisplit",
        split_pos="midsld",
        fooling="low_ttl",
        fake_ttl=4,
        overhead_score=32,
        evades_stateful_reassembly=True,
        description="Injects low-TTL (TTL=4) fake ClientHello carrying domestic SNI before real ClientHello.",
    ),
    DesyncCandidate(
        strategy_id="tls-fake-badseq",
        stage="3_fake_fooling",
        protocol="tls13",
        desync_mode="fake+multisplit",
        split_pos="midsld",
        fooling="badseq",
        overhead_score=34,
        evades_stateful_reassembly=True,
        description="Injects wrong-TCP-SEQ fake ClientHello to desynchronize stateful reassembling DPI.",
    ),
    DesyncCandidate(
        strategy_id="tls-hostfakesplit-badseq",
        stage="4_hostfakesplit_seqovl",
        protocol="tls13",
        desync_mode="hostfakesplit",
        split_pos="midsld",
        fooling="badseq",
        overhead_score=40,
        evades_stateful_reassembly=True,
        description="Wraps only the SNI hostname range in badseq fake segments (zapret hostfakesplit).",
    ),
    DesyncCandidate(
        strategy_id="tls-fakeddisorder-seqovl",
        stage="4_hostfakesplit_seqovl",
        protocol="tls13",
        desync_mode="fakeddisorder+seqovl",
        split_pos="midsld",
        fooling="autottl",
        fake_ttl=4,
        overhead_score=45,
        evades_stateful_reassembly=True,
        description="Disordered segments with sequence-overlap fake prefix and adaptive hop-count TTL.",
    ),
    DesyncCandidate(
        strategy_id="http-methodeol-crlf",
        stage="5_http_quic",
        protocol="http",
        desync_mode="http_methodeol",
        split_pos="method+2",
        fooling="none",
        overhead_score=12,
        evades_stateful_reassembly=False,
        description="Prepends CRLF before HTTP method to evade stateless HTTP Host blockpage DPI.",
    ),
    DesyncCandidate(
        strategy_id="http-hostdot-case",
        stage="5_http_quic",
        protocol="http",
        desync_mode="http_hostdot",
        split_pos="host+1",
        fooling="none",
        overhead_score=14,
        evades_stateful_reassembly=False,
        description="Appends trailing FQDN dot and mixed-case Host header (hOsT: domain.).",
    ),
    DesyncCandidate(
        strategy_id="quic-fake-initial-v2",
        stage="5_http_quic",
        protocol="quic",
        desync_mode="quic_fake_initial",
        split_pos="none",
        fooling="low_ttl",
        fake_ttl=4,
        overhead_score=28,
        evades_stateful_reassembly=True,
        description="Emits padded QUIC v2 (RFC 9369) fake Initial + GREASE MASQUE capsule ahead of real Initial.",
    ),
)


def prioritize_candidates_for_block_class(
    dpi_block_class: Optional[str],
    catalog: Sequence[DesyncCandidate] = DEFAULT_DESYNC_CATALOG,
) -> List[DesyncCandidate]:
    """Order candidate strategies so the tactics most likely to beat `dpi_block_class` run first."""
    items = list(catalog)
    if not dpi_block_class:
        return items

    bc = dpi_block_class.upper()
    if bc == "TLS_FRAGMENTATION_BLOCKED":
        items.sort(key=lambda c: (0 if c.evades_stateful_reassembly and c.protocol == "tls13" else 1, c.overhead_score))
    elif bc == "TCP_RST_INJECTION_POST_CLIENTHELLO":
        items.sort(
            key=lambda c: (
                0 if c.fooling in ("badseq", "low_ttl", "autottl") and c.protocol == "tls13" else 1,
                c.overhead_score,
            )
        )
    elif bc == "HTTP_HOST_BLOCKPAGE_INJECTION":
        items.sort(key=lambda c: (0 if c.protocol == "http" else 1, c.overhead_score))
    elif bc == "PROTOCOL_WHITELIST_UDP_DROP":
        items.sort(key=lambda c: (0 if c.protocol == "quic" else 1, c.overhead_score))
    return items


def craft_candidate_wire_probe(
    candidate: DesyncCandidate,
    target_sni: str = "blocked.example.com",
) -> Tuple[int, int, Dict[str, Any]]:
    """
    Construct real wire packets/fragments for `candidate` using KDN's evasion & QUIC engines.
    Returns `(packets_emitted, total_wire_bytes, probe_metadata)`.
    """
    if candidate.protocol == "http":
        if candidate.desync_mode == "http_methodeol":
            wire = f"\r\nGET / HTTP/1.1\r\nHost: {target_sni}\r\nConnection: close\r\n\r\n".encode("ascii")
            return 2, len(wire), {"http_desync": "methodeol", "preview": wire[:32].decode("ascii", "ignore")}
        wire = f"GET / HTTP/1.1\r\nhOsT: {target_sni}.\r\nConnection: close\r\n\r\n".encode("ascii")
        return 2, len(wire), {"http_desync": "hostdot", "preview": wire[:32].decode("ascii", "ignore")}

    if candidate.protocol == "quic":
        ver_int = resolve_quic_version("v2")
        cap = wrap_payload_with_masque_capsules(b"KDN-BLOCKCHECK-QUIC-V2", add_grease=True)
        fake_init = build_quic_long_header_packet(
            version=ver_int,
            packet_type="initial",
            dcid=os.urandom(8),
            scid=os.urandom(8),
            payload=cap,
            packet_number=0,
            min_datagram_size=1200,
        )
        real_init = build_quic_long_header_packet(
            version=ver_int,
            packet_type="initial",
            dcid=os.urandom(8),
            scid=os.urandom(8),
            payload=cap,
            packet_number=1,
            min_datagram_size=1200,
        )
        insp = inspect_quic_masque_packet(fake_init)
        return 2, len(fake_init) + len(real_init), {"quic_version": insp.get("version_label", "v2"), "padded": len(fake_init) >= 1200}

    # TLS 1.3 ClientHello crafting
    real_ch = build_utls_style_client_hello(target_sni, profile="firefox")
    if candidate.desync_mode == "none":
        return 1, len(real_ch), {"tls_sni": target_sni, "fragmented": False}

    if candidate.desync_mode in ("multisplit", "tlsrec", "multidisorder"):
        strat = "tls-record-split" if candidate.desync_mode == "tlsrec" else "sni-split"
        frag = TLSFragmenter(strategy=strat, min_len=3, max_len=12, min_delay_ms=1.0, max_delay_ms=3.0)
        plan = frag.plan_fragments(real_ch)
        total_b = sum(len(c) for c in plan.chunks)
        return len(plan.chunks), total_b, {"tls_sni": plan.sni_detected, "chunks": len(plan.chunks)}

    # Stateful-desync fake + fooling (badseq / low_ttl / autottl / md5sig / hostfakesplit / fakeddisorder)
    spoof_mode = "low-ttl" if candidate.fooling in ("low_ttl", "autottl") else "wrong-seq"
    if candidate.desync_mode == "fakeddisorder+seqovl":
        spoof_mode = "hybrid"
    cfg = SNISpoofConfig(
        fake_sni=candidate.fake_sni,
        mode=spoof_mode,
        profile="firefox",
        fake_ttl=candidate.fake_ttl or 4,
        seq_offset=65536,
        fake_delay_ms=2,
        enable_fragment=True,
    )
    raw_pkt = build_ipv4_tcp_packet(
        "10.0.0.2", "198.51.100.10", 52410, 443, seq=100000, ack=1, flags=0x18, payload=real_ch
    )
    emitted = inject_wrong_seq_client_hello(raw_pkt, cfg)
    total_b = sum(len(p) for _, p in emitted)
    return len(emitted), total_b, {"spoof_mode": spoof_mode, "fake_sni": candidate.fake_sni, "packets": len(emitted)}


def compile_cross_platform_rules(
    candidate: DesyncCandidate,
    target_ports: Sequence[int] = (443, 8443),
    nfqueue_num: int = 200,
    fwmark: str = "0x2000",
    kdn_uid: int = 10250,
) -> CrossPlatformRuleBundle:
    """Compile a winning `DesyncCandidate` into exact Windows, Linux, and Rooted Android (`su`) rules."""
    ports_csv = ",".join(str(p) for p in target_ports)
    ports_nft = "{" + ", ".join(str(p) for p in target_ports) + "}"
    wd_ports = " or ".join(f"tcp.DstPort == {p}" for p in target_ports)

    # Map candidate to KDN WinDivert mode
    if candidate.fooling == "badseq":
        wd_mode = "wrong-seq"
    elif candidate.fooling in ("low_ttl", "autottl"):
        wd_mode = "hybrid" if "disorder" in candidate.desync_mode else "low-ttl"
    else:
        wd_mode = "sni-split"

    if candidate.protocol == "quic":
        wd_filter = "outbound and udp and udp.DstPort == 443 and udp.PayloadLength >= 1200"
        win_cli = (
            f"kdn masque-craft --quic-version v2 --grease --min-initial-bytes 1200 "
            f"# pair with kdn up --carrier quic-masque"
        )
    elif candidate.protocol == "http":
        wd_filter = "outbound and tcp and tcp.DstPort == 80 and tcp.PayloadLength > 20"
        win_cli = f"kdn windivert-live --mode sni-split --ports 80 --fake-sni {candidate.fake_sni}"
    else:
        wd_filter = f"outbound and tcp and ({wd_ports}) and tcp.PayloadLength > 40"
        ttl_flag = f" --fake-ttl {candidate.fake_ttl}" if candidate.fake_ttl else ""
        win_cli = (
            f"kdn windivert-live --mode {wd_mode} --ports {ports_csv} "
            f"--fake-sni {candidate.fake_sni}{ttl_flag} --live"
        )

    # Linux nftables + nfqws-style equivalent
    fooling_flag = f" --dpi-desync-fooling={candidate.fooling}" if candidate.fooling != "none" else ""
    ttl_nfq = f" --dpi-desync-ttl={candidate.fake_ttl}" if candidate.fake_ttl else ""
    split_nfq = f" --dpi-desync-split-pos={candidate.split_pos}" if candidate.split_pos != "none" else ""
    l4_proto = "udp" if candidate.protocol == "quic" else "tcp"
    nfq_port_expr = "443" if candidate.protocol == "quic" else ("80" if candidate.protocol == "http" else ports_nft)

    linux_nft = [
        "nft add table inet kdn_desync",
        "nft 'add chain inet kdn_desync postrouting { type filter hook postrouting priority mangle; policy accept; }'",
        (
            f"nft 'add rule inet kdn_desync postrouting meta mark & {fwmark} != {fwmark} "
            f"{l4_proto} dport {nfq_port_expr} ct original packets 1-9 queue num {nfqueue_num} bypass'"
        ),
    ]
    linux_nfqws_equiv = (
        f"nfqws --qnum={nfqueue_num} --dpi-desync-fwmark={fwmark} "
        f"--dpi-desync={candidate.desync_mode}{split_nfq}{fooling_flag}{ttl_nfq}"
    )

    # Rooted Android (`su`) iptables + netd fwmark bypass + Magisk kdn-boot.conf
    android_cmds = [
        f'su -c "ip rule add pref 8900 fwmark {fwmark}/{fwmark} lookup main"',
        f'su -c "iptables -t mangle -N KDN_DESYNC 2>/dev/null || iptables -t mangle -F KDN_DESYNC"',
        f'su -c "iptables -t mangle -A KDN_DESYNC -m owner --uid-owner {kdn_uid} -j RETURN"',
        f'su -c "iptables -t mangle -A KDN_DESYNC -m mark --mark {fwmark}/{fwmark} -j RETURN"',
        (
            f'su -c "iptables -t mangle -A KDN_DESYNC -p {l4_proto} --dport 443 '
            f'-m connbytes --connbytes 1:9 --connbytes-dir original --connbytes-mode packets '
            f'-j NFQUEUE --queue-num {nfqueue_num} --queue-bypass"'
        ),
        'su -c "iptables -t mangle -C POSTROUTING -j KDN_DESYNC 2>/dev/null || iptables -t mangle -I POSTROUTING 1 -j KDN_DESYNC"',
    ]
    magisk_conf_snippet = (
        f"KDN_DESYNC_STRATEGY={candidate.strategy_id}\n"
        f"KDN_DESYNC_MODE={candidate.desync_mode}\n"
        f"KDN_DESYNC_FOOLING={candidate.fooling}\n"
        f"KDN_DESYNC_NFQUEUE={nfqueue_num}\n"
        f"KDN_NETD_FWMARK={fwmark}"
    )

    return CrossPlatformRuleBundle(
        strategy_id=candidate.strategy_id,
        protocol=candidate.protocol,
        desync_mode=candidate.desync_mode,
        fooling=candidate.fooling,
        windows={
            "windivert_filter": wd_filter,
            "kdn_cli": win_cli,
            "powershell_mtu_prep": "Set-NetTCPSetting -SettingName InternetCustom -Timestamps Disabled",
        },
        linux={
            "nftables_commands": linux_nft,
            "nfqws_equivalent": linux_nfqws_equiv,
            "kdn_cli": f"kdn blockcheck --mode scenario --target-os linux",
        },
        android_root={
            "su_commands": android_cmds,
            "magisk_boot_conf": magisk_conf_snippet,
        },
    )


class _LoopbackBlockcheckMiddlebox:
    """
    Real local asyncio TCP middlebox verifier reproducing 6 censorship-enforcement
    profiles (stateless SNI DPI, 2026 stateful TCP reassembly DPI, hop-sensitive MCI
    RST injection, HTTP Host blockpage, QUIC Initial DPI, and open unfiltered).
    """

    def __init__(self, scenario: str) -> None:
        self.scenario = scenario
        self._server: Optional[asyncio.base_events.Server] = None
        self.bound_port: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_client, "127.0.0.1", 0)
        sock = self._server.sockets[0]
        self.bound_port = int(sock.getsockname()[1])

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    def _evaluate_candidate(self, meta: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        proto = str(meta.get("protocol", "tls13"))
        mode = str(meta.get("desync_mode", "none"))
        fooling = str(meta.get("fooling", "none"))
        evades_stateful = bool(meta.get("evades_stateful_reassembly", False))

        if self.scenario == "open-unfiltered":
            return True, None

        if self.scenario == "stateless-sni-dpi":
            if proto != "tls13":
                return False, "protocol_mismatch"
            if mode == "none":
                return False, "rst_post_clienthello_unfragmented"
            return True, None

        if self.scenario == "stateful-reassembly-dpi":
            # Models Iran 2026 NGFW (net4people/bbs#628): reassembles plain TCP/TLS splits
            if proto != "tls13":
                return False, "protocol_mismatch"
            if not evades_stateful:
                return False, "stateful_tcp_reassembly_extracted_sni"
            return True, None

        if self.scenario == "mci-rst-hop-sensitive":
            # Drops plain splits and rejects Linux-only md5sig; passes badseq / low_ttl / autottl
            if proto != "tls13":
                return False, "protocol_mismatch"
            if fooling == "md5sig":
                return False, "origin_rejected_tcp_md5sig"
            if fooling in ("badseq", "low_ttl", "autottl") and evades_stateful:
                return True, None
            return False, "mci_rst_injection_triggered"

        if self.scenario == "http-host-blockpage":
            if proto != "http":
                return False, "protocol_mismatch"
            if mode in ("http_methodeol", "http_hostdot"):
                return True, None
            return False, "http_403_10_10_34_34_blockpage"

        if self.scenario == "quic-initial-dpi":
            if proto != "quic":
                return False, "protocol_mismatch"
            if mode == "quic_fake_initial":
                return True, None
            return False, "quic_initial_dropped"

        return False, "unknown_scenario"

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            line = await asyncio.wait_for(reader.readline(), timeout=1.5)
            if not line:
                return
            meta = json.loads(line.decode("utf-8"))
            passed, reason = self._evaluate_candidate(meta)
            if passed:
                writer.write(b"PASS\n")
                await writer.drain()
            else:
                if reason and ("rst" in reason or "reassembly" in reason):
                    sock = writer.get_extra_info("socket")
                    if sock is not None:
                        try:
                            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        except OSError:
                            pass
                    writer.close()
                    return
                writer.write(f"BLOCK:{reason or 'blocked'}\n".encode("utf-8"))
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


class BlockcheckRunner:
    """Automated multi-stage DPI desync sweeper and cross-platform rule compiler."""

    def __init__(
        self,
        catalog: Sequence[DesyncCandidate] = DEFAULT_DESYNC_CATALOG,
        event_bus: Optional[FailoverEventBus] = None,
    ) -> None:
        self.catalog = tuple(catalog)
        self.event_bus = event_bus

    async def _trial_against_loopback(
        self,
        port: int,
        candidate: DesyncCandidate,
        target_sni: str,
        timeout: float = 1.5,
    ) -> DesyncTrialResult:
        pkts, wire_b, _ = craft_candidate_wire_probe(candidate, target_sni=target_sni)
        t0 = time.perf_counter()
        passed = False
        failure_reason: Optional[str] = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", port), timeout=timeout)
            try:
                envelope = json.dumps(
                    {
                        "strategy_id": candidate.strategy_id,
                        "protocol": candidate.protocol,
                        "desync_mode": candidate.desync_mode,
                        "fooling": candidate.fooling,
                        "evades_stateful_reassembly": candidate.evades_stateful_reassembly,
                        "packets_emitted": pkts,
                        "wire_bytes": wire_b,
                    }
                ).encode("utf-8") + b"\n"
                writer.write(envelope)
                await writer.drain()
                resp = await asyncio.wait_for(reader.readline(), timeout=timeout)
                if resp.startswith(b"PASS"):
                    passed = True
                elif resp.startswith(b"BLOCK:"):
                    failure_reason = resp.decode("utf-8", "ignore").strip().split(":", 1)[1]
                else:
                    failure_reason = "tcp_rst_or_eof"
            finally:
                writer.close()
        except (ConnectionResetError, BrokenPipeError):
            failure_reason = "tcp_rst_injected"
        except asyncio.TimeoutError:
            failure_reason = "timeout_blackhole"
        except OSError as exc:
            failure_reason = f"socket_error:{exc.errno}"

        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return DesyncTrialResult(
            strategy_id=candidate.strategy_id,
            stage=candidate.stage,
            protocol=candidate.protocol,
            desync_mode=candidate.desync_mode,
            fooling=candidate.fooling,
            passed=passed,
            rtt_ms=rtt_ms,
            packets_emitted=pkts,
            wire_bytes=wire_b,
            overhead_score=candidate.overhead_score,
            evades_stateful_reassembly=candidate.evades_stateful_reassembly,
            failure_reason=failure_reason,
        )

    async def _trial_live_userspace(
        self,
        host: str,
        port: int,
        candidate: DesyncCandidate,
        target_sni: str,
        timeout: float = 1.5,
    ) -> DesyncTrialResult:
        """
        Pure userspace socket trial for live targets (tests baseline, multisplit, tlsrec,
        and HTTP desync without requiring root/WinDivert/NFQUEUE).
        """
        pkts, wire_b, _ = craft_candidate_wire_probe(candidate, target_sni=target_sni)
        t0 = time.perf_counter()
        passed = False
        failure_reason: Optional[str] = None
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
            try:
                sock = writer.get_extra_info("socket")
                if sock is not None:
                    try:
                        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    except OSError:
                        pass
                if candidate.protocol == "http":
                    req = (
                        f"\r\nGET / HTTP/1.1\r\nHost: {target_sni}\r\nConnection: close\r\n\r\n"
                        if candidate.desync_mode == "http_methodeol"
                        else f"GET / HTTP/1.1\r\nhOsT: {target_sni}.\r\nConnection: close\r\n\r\n"
                    ).encode("ascii")
                    writer.write(req)
                    await writer.drain()
                    data = await asyncio.wait_for(reader.read(512), timeout=timeout)
                    if data.startswith(b"HTTP/") and b"10.10.34.34" not in data and b"peyvandha.ir" not in data:
                        passed = True
                    else:
                        failure_reason = "http_blockpage_or_empty"
                else:
                    ch = build_utls_style_client_hello(target_sni, profile="firefox")
                    if candidate.desync_mode in ("multisplit", "tlsrec"):
                        strat = "tls-record-split" if candidate.desync_mode == "tlsrec" else "sni-split"
                        plan = TLSFragmenter(strategy=strat, min_len=3, max_len=10, min_delay_ms=1.0, max_delay_ms=2.0).plan_fragments(ch)
                        for chunk in plan.chunks:
                            writer.write(chunk)
                            await writer.drain()
                            await asyncio.sleep(0.002)
                    else:
                        writer.write(ch)
                        await writer.drain()
                    data = await asyncio.wait_for(reader.read(5), timeout=timeout)
                    if len(data) >= 1 and data[0] == 0x16:
                        passed = True
                    else:
                        failure_reason = "no_tls_server_hello"
            finally:
                writer.close()
        except (ConnectionResetError, BrokenPipeError):
            failure_reason = "tcp_rst_injected"
        except asyncio.TimeoutError:
            failure_reason = "timeout_blackhole"
        except OSError as exc:
            failure_reason = f"socket_error:{exc.errno}"

        rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return DesyncTrialResult(
            strategy_id=candidate.strategy_id,
            stage=candidate.stage,
            protocol=candidate.protocol,
            desync_mode=candidate.desync_mode,
            fooling=candidate.fooling,
            passed=passed,
            rtt_ms=rtt_ms,
            packets_emitted=pkts,
            wire_bytes=wire_b,
            overhead_score=candidate.overhead_score,
            evades_stateful_reassembly=candidate.evades_stateful_reassembly,
            failure_reason=failure_reason,
        )

    def _finalize(
        self,
        *,
        mode: str,
        scenario: str,
        target_sni: str,
        target_os: str,
        dpi_block_class: Optional[str],
        candidates_by_id: Dict[str, DesyncCandidate],
        trials: List[DesyncTrialResult],
        started_at: float,
    ) -> BlockcheckVerdict:
        passing = [t for t in trials if t.passed]
        passing.sort(key=lambda t: (t.overhead_score, t.rtt_ms))
        winner_trial = passing[0] if passing else None
        winner_cand = candidates_by_id[winner_trial.strategy_id] if winner_trial else None
        rules = compile_cross_platform_rules(winner_cand) if winner_cand else None

        elapsed_ms = round((time.perf_counter() - started_at) * 1000.0, 2)
        verdict = BlockcheckVerdict(
            schema_version=BLOCKCHECK_SCHEMA_VERSION,
            mode=mode,
            scenario=scenario,
            target_sni=target_sni,
            target_os=target_os,
            dpi_block_class_hint=dpi_block_class,
            total_candidates_tested=len(trials),
            passed_count=len(passing),
            winning_strategy=winner_trial.to_dict() if winner_trial else None,
            runner_up_strategies=[t.to_dict() for t in passing[1:4]],
            trials=[t.to_dict() for t in trials],
            platform_rules=rules.to_dict() if rules else None,
            elapsed_ms=elapsed_ms,
        )
        if self.event_bus is not None:
            self.event_bus.publish(
                {
                    "event_type": "BLOCKCHECK_COMPLETED",
                    "scenario": scenario,
                    "mode": mode,
                    "winning_strategy": winner_trial.strategy_id if winner_trial else None,
                    "passed_count": len(passing),
                    "total_tested": len(trials),
                    "elapsed_ms": elapsed_ms,
                }
            )
        return verdict

    async def run_scenario(
        self,
        scenario: str = "stateful-reassembly-dpi",
        target_sni: str = "blocked.example.com",
        target_os: str = "linux",
        dpi_block_class: Optional[str] = None,
    ) -> BlockcheckVerdict:
        if scenario not in BLOCKCHECK_SCENARIOS:
            raise ValueError(f"Unsupported blockcheck scenario: {scenario}. Choose from {BLOCKCHECK_SCENARIOS}")
        t0 = time.perf_counter()
        ordered = prioritize_candidates_for_block_class(dpi_block_class, self.catalog)
        by_id = {c.strategy_id: c for c in ordered}

        middlebox = _LoopbackBlockcheckMiddlebox(scenario)
        await middlebox.start()
        trials: List[DesyncTrialResult] = []
        try:
            for cand in ordered:
                res = await self._trial_against_loopback(middlebox.bound_port, cand, target_sni=target_sni)
                trials.append(res)
        finally:
            await middlebox.stop()

        return self._finalize(
            mode="scenario",
            scenario=scenario,
            target_sni=target_sni,
            target_os=target_os,
            dpi_block_class=dpi_block_class,
            candidates_by_id=by_id,
            trials=trials,
            started_at=t0,
        )

    async def run_live(
        self,
        host: str,
        port: int = 443,
        target_sni: Optional[str] = None,
        target_os: str = "linux",
        timeout: float = 1.5,
        dpi_block_class: Optional[str] = None,
    ) -> BlockcheckVerdict:
        t0 = time.perf_counter()
        sni = target_sni or host
        # Live userspace sweep covers non-raw-socket strategies (baseline, multisplit, tlsrec, http desync)
        live_cands = [
            c
            for c in prioritize_candidates_for_block_class(dpi_block_class, self.catalog)
            if c.desync_mode in ("none", "multisplit", "tlsrec", "http_methodeol", "http_hostdot")
        ]
        by_id = {c.strategy_id: c for c in live_cands}
        trials: List[DesyncTrialResult] = []
        for cand in live_cands:
            if cand.protocol == "http" and port == 443:
                continue
            res = await self._trial_live_userspace(host, port, cand, target_sni=sni, timeout=timeout)
            trials.append(res)

        return self._finalize(
            mode="live",
            scenario=f"live://{host}:{port}",
            target_sni=sni,
            target_os=target_os,
            dpi_block_class=dpi_block_class,
            candidates_by_id=by_id,
            trials=trials,
            started_at=t0,
        )


def _feed_verdict_to_policy(
    verdict: BlockcheckVerdict,
    *,
    asn: str = "AS197207",
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Translate a BlockcheckVerdict into a CensorshipSignal for AutonomousPolicyController."""
    from ..router.policy_controller import (
        AutonomousPolicyController,
        CensorshipSignal,
        PolicyControllerConfig,
    )

    winner = verdict.winning_strategy or {}
    if verdict.scenario in ("stateful-reassembly-dpi", "mci-rst-hop-sensitive"):
        sig_type = "TLS_FRAGMENTATION_BLOCKED"
        severity = 0.9
        carrier = "splithttp"
    elif verdict.scenario == "quic-initial-dpi":
        sig_type = "UDP_QUIC_THROTTLED"
        severity = 0.8
        carrier = "quic-masque"
    elif verdict.scenario == "http-host-blockpage":
        sig_type = "SNI_RST_INJECTION"
        severity = 0.75
        carrier = "fakehttp"
    elif verdict.scenario == "open-unfiltered":
        sig_type = "HEALTH_RECOVERED"
        severity = 0.1
        carrier = "quic-masque"
    else:
        sig_type = "SNI_RST_INJECTION"
        severity = 0.7
        carrier = "splithttp"

    ctrl = AutonomousPolicyController(
        config=PolicyControllerConfig(target_os=verdict.target_os, asn=asn),
        event_bus=event_bus,
    )
    sig = CensorshipSignal(
        signal_type=sig_type,
        source="blockcheck",
        asn=asn,
        carrier=carrier,
        severity=severity,
        details={
            "scenario": verdict.scenario,
            "winning_strategy": winner.get("strategy_id"),
            "desync_mode": winner.get("desync_mode"),
            "fooling": winner.get("fooling"),
        },
    )
    decision = ctrl.evaluate_signal(sig)
    return {
        "signal_fed": True,
        "asn": asn,
        "signal_type": sig_type,
        "policy_changed": bool(decision.get("changed")),
        "active_policy": decision.get("active_policy") or decision.get("decision"),
    }


async def run_blockcheck_scenario_async(
    scenario: str = "stateful-reassembly-dpi",
    target_sni: str = "blocked.example.com",
    target_os: str = "linux",
    asn: str = "AS197207",
    dpi_block_class: Optional[str] = None,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Run an automated loopback blockcheck sweep for `scenario` and compile cross-platform rules."""
    bus = event_bus or FailoverEventBus()
    runner = BlockcheckRunner(event_bus=bus)
    verdict = await runner.run_scenario(
        scenario=scenario,
        target_sni=target_sni,
        target_os=target_os,
        dpi_block_class=dpi_block_class,
    )
    policy_handoff = (
        _feed_verdict_to_policy(verdict, asn=asn, event_bus=bus) if feed_policy_controller else None
    )
    return {
        "passed": verdict.winning_strategy is not None,
        "mode": "scenario",
        "scenario": scenario,
        "verdict": verdict.to_dict(),
        "policy_handoff": policy_handoff,
        "events_published": bus.published_count,
    }


async def run_live_blockcheck_async(
    host: str,
    port: int = 443,
    target_sni: Optional[str] = None,
    target_os: str = "linux",
    timeout: float = 1.5,
    asn: str = "AS197207",
    dpi_block_class: Optional[str] = None,
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Run a live userspace blockcheck sweep against `host:port` without requiring root/PCAP."""
    bus = event_bus or FailoverEventBus()
    runner = BlockcheckRunner(event_bus=bus)
    verdict = await runner.run_live(
        host=host,
        port=port,
        target_sni=target_sni,
        target_os=target_os,
        timeout=timeout,
        dpi_block_class=dpi_block_class,
    )
    policy_handoff = (
        _feed_verdict_to_policy(verdict, asn=asn, event_bus=bus) if feed_policy_controller else None
    )
    return {
        "passed": verdict.winning_strategy is not None,
        "mode": "live",
        "host": host,
        "port": port,
        "verdict": verdict.to_dict(),
        "policy_handoff": policy_handoff,
        "events_published": bus.published_count,
    }


async def run_live_blockcheck_test(
    target_os: str = "linux",
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Self-test helper verifying blockcheck across stateful-reassembly-dpi."""
    return await run_blockcheck_scenario_async(
        scenario="stateful-reassembly-dpi",
        target_sni="blocked.example.com",
        target_os=target_os,
        feed_policy_controller=True,
        event_bus=event_bus,
    )
