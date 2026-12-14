"""
KDN Autonomous VayDNS v2 / NoizDNS + Soar DNS-Only Blackout Failover Orchestrator
(`kdn.router.vaydns_failover`)
=================================================================================

Coordinates real-socket autonomous failover from a blocked primary carrier
(`fakehttp` or `dns-txt`) onto **KDN-VayDNS v2 / NoizDNS + Soar**
(`kdn.carriers.vaydns_noiz`) when Iranian/national DPI triggers a DNS-only
blackout with:
  1. Per-RR-type DPI filtering (`TXT` blocked with REFUSED/timeout)
  2. Iran `10.10.34.34-36` DNS sinkhole poisoning on `CAA` records
  3. Total UDP/53 blackout forcing mid-session cutover to Soar RFC 1035 TCP/53

Integrates directly with `AdaptiveDNSBenchmarker.benchmark_rr_type_survivability`,
`SelfHealingFailoverDaemon`, `ContextualBanditRouter`, `FailoverEventBus`, and
cross-platform Windows / Linux / Rooted Android (`su`) deployment bundles.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from kdn.apps import KDNExitDispatcher
from kdn.carriers.fakehttp import (
    FakeHTTPCarrierClient,
    FakeHTTPCarrierServer,
    FakeHTTPConfig,
)
from kdn.carriers.vaydns_noiz import (
    VAYDNS_RR_TYPES,
    NoizDNSConfig,
    VayDNSNoizClient,
    VayDNSNoizConfig,
    VayDNSNoizServer,
    synthesize_vaydns_noiz_bundle,
)
from kdn.crypto import KeyPair
from kdn.probe.dns_bench import AdaptiveDNSBenchmarker
from kdn.router.bandit_selector import (
    BanditContext,
    BanditObservation,
    ContextualBanditRouter,
)
from kdn.router.failover_daemon import (
    NEXTGEN_FAILOVER_LADDER,
    FailoverDaemonConfig,
    ProbeObservation,
    SelfHealingFailoverDaemon,
)

VAYDNS_FAILOVER_SCHEMA_VERSION = "kdn.vaydns_failover.v1"
VAYDNS_SUPPORTED_PRIMARY_CARRIERS: Tuple[str, ...] = ("fakehttp", "dns-txt")
VAYDNS_FAILOVER_PRESETS: Tuple[str, ...] = (
    "iran-nin-survival",
    "mci-udp53-blackout",
    "noiz-max-stealth",
)


@dataclass
class VayDNSFailoverConfig:
    """Configuration for live VayDNS v2 / NoizDNS + Soar autonomous failover."""

    primary_carrier: str = "fakehttp"
    preset: str = "iran-nin-survival"
    platform: str = "linux"
    tunnel_domain: str = "t.kdn.local"
    blocked_rr_types: Tuple[str, ...] = ("TXT",)
    sinkholed_rr_types: Tuple[str, ...] = ("CAA",)
    inject_udp53_blackout: bool = True
    payload_bytes: int = 96
    asn: str = "AS197207"
    regime: str = "DNS_ONLY_SURVIVAL"
    time_bucket: str = "peak_evening"


@dataclass
class VayDNSFailoverOrchestrator:
    """Live 3-stage DNS-only blackout failover, RR-rotation & TCP/53 harness."""

    config: VayDNSFailoverConfig = field(default_factory=VayDNSFailoverConfig)
    event_bus: Optional[Any] = None

    def _publish(self, event_type: str, payload: Dict[str, Any], emitted: List[str]) -> None:
        if self.event_bus is not None:
            self.event_bus.publish({"event_type": event_type, **payload})
            emitted.append(event_type)

    async def _run_primary_baseline(self, payload: bytes) -> Dict[str, Any]:
        """Establish a live encrypted loopback echo over the primary carrier."""
        primary = self.config.primary_carrier
        if primary not in VAYDNS_SUPPORTED_PRIMARY_CARRIERS:
            raise ValueError(
                f"Unsupported primary_carrier '{primary}'. Valid: {VAYDNS_SUPPORTED_PRIMARY_CARRIERS}"
            )

        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        t0 = time.monotonic()

        if primary == "dns-txt":
            psk = b"kdn-vaydns-failover-baseline-psk"
            srv = VayDNSNoizServer(
                host="127.0.0.1",
                udp_port=0,
                tcp_port=0,
                tunnel_domain=self.config.tunnel_domain,
                server_keypair=kp,
                psk=psk,
                on_stream=disp.handle_stream,
            )
            await srv.start()
            try:
                cli = VayDNSNoizClient(
                    VayDNSNoizConfig(
                        remote_host="127.0.0.1",
                        udp_port=srv.bound_udp_port,
                        tcp_port=srv.bound_tcp_port,
                        tunnel_domain=self.config.tunnel_domain,
                        rr_order=("TXT",),
                        enable_tcp_fallback=False,
                        query_timeout=0.5,
                        poll_interval=0.01,
                        noiz=NoizDNSConfig(
                            cover_ratio=0.0,
                            min_jitter_ms=0.0,
                            max_jitter_ms=0.5,
                            seed=2430,
                        ),
                        psk=psk,
                    ),
                    server_static_pubkey=kp.public_bytes,
                )
                sess = await cli.connect()
                try:
                    rtt_ms = await sess.probe_rtt(timeout=5.0)
                    st = await sess.open_stream("subsys:echo", timeout=5.0)
                    await st.write(payload)
                    echoed = await asyncio.wait_for(st.readexactly(len(payload)), timeout=6.0)
                    await st.close()
                    return {
                        "carrier": "dns-txt",
                        "echo_ok": echoed == payload,
                        "rtt_ms": round(rtt_ms, 2),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                    }
                finally:
                    await sess.close()
            finally:
                await srv.stop()

        # Default: fakehttp
        srv = FakeHTTPCarrierServer(
            FakeHTTPConfig(host="127.0.0.1", port=0), kp, disp.handle_stream
        )
        await srv.start()
        try:
            cli = FakeHTTPCarrierClient(
                FakeHTTPConfig(
                    host="127.0.0.1",
                    port=srv.bound_port,
                    spoof_host="cdn.aparat.com",
                ),
                kp.public_bytes,
            )
            sess = await cli.connect()
            try:
                rtt_ms = await sess.probe_rtt(timeout=5.0)
                st = await sess.open_stream("subsys:echo", timeout=5.0)
                await st.write(payload)
                echoed = await asyncio.wait_for(st.readexactly(len(payload)), timeout=5.0)
                await st.close()
                return {
                    "carrier": "fakehttp",
                    "echo_ok": echoed == payload,
                    "rtt_ms": round(rtt_ms, 2),
                    "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                }
            finally:
                await sess.close()
        finally:
            await srv.stop()

    async def _run_rr_probe_and_vaydns_cutover(
        self,
        udp_payload: bytes,
        tcp_payload: bytes,
        emitted: List[str],
    ) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """
        Stage 2 & 3 on a live dual-stack VayDNSNoizServer:
          - Injects per-RR blocks (`TXT`) and Iran `10.10.34.34` sinkhole (`CAA`).
          - Benchmarks all 9 RR types + TCP/53 survivability via `AdaptiveDNSBenchmarker`.
          - Connects `VayDNSNoizClient` starting at `TXT`, proving live autonomous
            rotation across blocked `TXT` and sinkholed `CAA` onto surviving `SRV`.
          - Injects mid-session total UDP/53 blackout (`drop_udp=True`) and proves
            live Soar RFC 1035 TCP/53 fallback echo continuity.
        """
        kp = KeyPair.generate()
        psk = b"kdn-vaydns-v243-live-failover-psk"
        disp = KDNExitDispatcher()

        srv = VayDNSNoizServer(
            host="127.0.0.1",
            udp_port=0,
            tcp_port=0,
            tunnel_domain=self.config.tunnel_domain,
            server_keypair=kp,
            psk=psk,
            on_stream=disp.handle_stream,
        )
        srv.blocked_rr_types = {r.upper() for r in self.config.blocked_rr_types}
        srv.sinkhole_rr_types = {r.upper() for r in self.config.sinkholed_rr_types}

        await srv.start()
        try:
            # Stage 2: Live 9-RR survivability & sinkhole probe
            t_probe = time.monotonic()
            probe_res = await AdaptiveDNSBenchmarker.benchmark_rr_type_survivability(
                ip="127.0.0.1",
                udp_port=srv.bound_udp_port,
                tcp_port=srv.bound_tcp_port,
                tunnel_domain=self.config.tunnel_domain,
                rr_types=VAYDNS_RR_TYPES,
                timeout=0.35,
            )
            probe_res["elapsed_ms"] = round((time.monotonic() - t_probe) * 1000.0, 2)
            self._publish(
                "VAYDNS_RR_SURVIVABILITY_PROBED",
                {
                    "recommended_rr_type": probe_res["recommended_rr_type"],
                    "blocked_rr_types": probe_res["blocked_rr_types"],
                    "sinkholed_rr_types": probe_res["sinkholed_rr_types"],
                    "tcp53_fallback_ok": probe_res["tcp53_fallback_ok"],
                    "survival_ratio": probe_res["survival_ratio"],
                },
                emitted,
            )

            # Stage 3: Live VayDNS v2 / NoizDNS cutover (forced to start at TXT -> CAA -> SRV)
            t_cut = time.monotonic()
            cfg = VayDNSNoizConfig(
                remote_host="127.0.0.1",
                udp_port=srv.bound_udp_port,
                tcp_port=srv.bound_tcp_port,
                tunnel_domain=self.config.tunnel_domain,
                rr_order=VAYDNS_RR_TYPES,
                enable_tcp_fallback=True,
                udp_fail_threshold=1,
                query_timeout=0.25,
                poll_interval=0.01,
                noiz=NoizDNSConfig(
                    cover_ratio=0.25,
                    min_jitter_ms=0.2,
                    max_jitter_ms=1.5,
                    pad_label_min=4,
                    pad_label_max=10,
                    seed=2431,
                ),
                psk=psk,
                preset=self.config.preset,
            )
            cli = VayDNSNoizClient(cfg, server_static_pubkey=kp.public_bytes)
            sess = await cli.connect()
            try:
                rtt_ms = await sess.probe_rtt(timeout=5.0)
                st_udp = await sess.open_stream("subsys:echo", timeout=5.0)
                await st_udp.write(udp_payload)
                echoed_udp = await asyncio.wait_for(
                    st_udp.readexactly(len(udp_payload)), timeout=6.0
                )
                await st_udp.close()
                udp_echo_ok = echoed_udp == udp_payload

                mid_snap = cli.telemetry_snapshot()
                rotated_rr = mid_snap["rotator"]["active_rr"]
                rotation_count = mid_snap["rotator"]["rotation_count"]
                self._publish(
                    "VAYDNS_RR_ROTATED",
                    {
                        "active_rr": rotated_rr,
                        "rotation_count": rotation_count,
                        "blocked_rr_types": sorted(srv.blocked_rr_types),
                        "sinkholed_rr_types": sorted(srv.sinkhole_rr_types),
                    },
                    emitted,
                )

                # Mid-session total UDP/53 blackout -> Soar RFC 1035 TCP/53 fallback
                tcp_echo_ok = True
                if self.config.inject_udp53_blackout:
                    srv.drop_udp = True
                    st_tcp = await sess.open_stream("subsys:echo", timeout=6.0)
                    await st_tcp.write(tcp_payload)
                    echoed_tcp = await asyncio.wait_for(
                        st_tcp.readexactly(len(tcp_payload)), timeout=8.0
                    )
                    await st_tcp.close()
                    tcp_echo_ok = echoed_tcp == tcp_payload

                final_snap = cli.telemetry_snapshot()
                if final_snap["active_transport"] == "tcp" and final_snap["tcp_fallbacks"] >= 1:
                    self._publish(
                        "VAYDNS_TCP53_FALLBACK",
                        {
                            "active_transport": final_snap["active_transport"],
                            "tcp_fallbacks": final_snap["tcp_fallbacks"],
                            "server_tcp_queries": srv.stats["tcp_queries"],
                            "active_rr": final_snap["rotator"]["active_rr"],
                        },
                        emitted,
                    )

                cutover_res = {
                    "carrier": "vaydns-noiz",
                    "udp_echo_ok": udp_echo_ok,
                    "tcp53_echo_ok": tcp_echo_ok,
                    "rtt_ms": round(rtt_ms, 2),
                    "elapsed_ms": round((time.monotonic() - t_cut) * 1000.0, 2),
                    "active_rr_after_rotation": rotated_rr,
                    "rr_rotation_count": rotation_count,
                    "final_transport": final_snap["active_transport"],
                    "tcp_fallbacks": final_snap["tcp_fallbacks"],
                    "server_stats": dict(srv.stats),
                    "stealth_audit": final_snap["stealth_audit"],
                    "rotator": final_snap["rotator"],
                }
                return probe_res, cutover_res
            finally:
                await sess.close()
        finally:
            await srv.stop()

    async def run_live_failover(self) -> Dict[str, Any]:
        """Execute the full 3-stage live DNS-only blackout failover verification."""
        t0 = time.monotonic()
        emitted: List[str] = []
        udp_payload = bytes((i * 31 + 7) % 256 for i in range(max(32, self.config.payload_bytes)))
        tcp_payload = bytes((i * 19 + 11) % 256 for i in range(max(32, self.config.payload_bytes)))

        now_clock = [2000.0]
        daemon = SelfHealingFailoverDaemon(
            config=FailoverDaemonConfig(
                failure_threshold=1,
                recovery_threshold=2,
                cooldown_sec=30.0,
                hysteresis_min_dwell_sec=5.0,
                ladder=NEXTGEN_FAILOVER_LADDER,
            ),
            now_fn=lambda: now_clock[0],
        )
        bandit = ContextualBanditRouter(seed=2430)
        ctx = BanditContext(
            asn=self.config.asn,
            regime=self.config.regime,
            time_bucket=self.config.time_bucket,
            target_os=self.config.platform,
        )

        # Stage 1: Primary baseline echo
        primary_res = await self._run_primary_baseline(udp_payload)
        primary_arm = (
            "dns:vaydns-101b-aaaa"
            if self.config.primary_carrier == "dns-txt"
            else "fakehttp:cdn-hls-mimicry"
        )
        bandit.update(
            ctx,
            BanditObservation(
                arm_id=primary_arm,
                success=primary_res["echo_ok"],
                rtt_ms=primary_res["rtt_ms"],
                throughput_kbps=240.0 if self.config.primary_carrier == "dns-txt" else 1850.0,
            ),
        )

        # Simulate national DNS-only blackout blocking all non-VayDNS carriers above vaydns-noiz
        now_clock[0] += 5.0
        for blocked in (
            "quic-masque",
            "xhttp-dual",
            "anytls",
            "shadowtls-v3",
            "hysteria2",
            "amneziawg-v2",
            "splithttp",
            "amnezia-udp",
            "fakehttp",
            "dns-txt",
            "dns-aaaa",
        ):
            daemon.ingest_observation(
                ProbeObservation(
                    blocked,
                    ok=False,
                    dpi_rst_detected=(blocked not in ("dns-txt", "dns-aaaa")),
                    dns_poisoned=(blocked in ("dns-txt", "dns-aaaa")),
                    error="DNS-only national blackout: TXT blocked & CAA sinkholed",
                ),
                now=now_clock[0],
            )
            now_clock[0] += 0.2

        bandit.update(
            ctx,
            BanditObservation(
                arm_id=primary_arm,
                success=False,
                rtt_ms=1450.0,
                throughput_kbps=0.0,
                packet_loss_pct=95.0,
                dpi_fault="dns_rr_type_blocked",
            ),
        )
        if self.config.inject_udp53_blackout:
            bandit.update(
                ctx,
                BanditObservation(
                    arm_id="chinvat-dns:chinvat-stealth-nat",
                    success=False,
                    rtt_ms=1500.0,
                    throughput_kbps=0.0,
                    packet_loss_pct=98.0,
                    dpi_fault="udp53_blackout",
                ),
            )

        # Stage 2 & 3: Live 9-RR survivability probe + VayDNS cutover + Soar TCP/53 fallback
        probe_res, cutover_res = await self._run_rr_probe_and_vaydns_cutover(
            udp_payload, tcp_payload, emitted
        )

        now_clock[0] += 1.0
        cutover_ok = bool(cutover_res["udp_echo_ok"] and cutover_res["tcp53_echo_ok"])
        daemon.ingest_observation(
            ProbeObservation("vaydns-noiz", ok=cutover_ok, rtt_ms=cutover_res["rtt_ms"]),
            now=now_clock[0],
        )
        bandit_upd = bandit.update(
            ctx,
            BanditObservation(
                arm_id="vaydns-noiz:vaydns-9rr-noiz-tcp53",
                success=cutover_ok,
                rtt_ms=cutover_res["rtt_ms"],
                throughput_kbps=320.0,
            ),
        )
        self._publish(
            "VAYDNS_FAILOVER_ACTIVATED",
            {
                "from_carrier": self.config.primary_carrier,
                "to_carrier": daemon.active_carrier,
                "active_rr": cutover_res["active_rr_after_rotation"],
                "final_transport": cutover_res["final_transport"],
                "stealth_grade": cutover_res["stealth_audit"]["grade"],
            },
            emitted,
        )

        bundle_plat = "android" if self.config.platform.lower() in ("android", "android-root") else self.config.platform.lower()
        bundle = synthesize_vaydns_noiz_bundle(
            preset=self.config.preset,
            platform=bundle_plat,
            tunnel_domain=self.config.tunnel_domain,
        )
        snap = daemon.snapshot()

        expected_blocked = {r.upper() for r in self.config.blocked_rr_types}
        expected_sink = {r.upper() for r in self.config.sinkholed_rr_types}
        probe_verified = bool(
            expected_blocked.issubset(set(probe_res["blocked_rr_types"]))
            and expected_sink.issubset(set(probe_res["sinkholed_rr_types"]))
            and probe_res["tcp53_fallback_ok"]
            and len(probe_res["surviving_rr_types"]) >= 1
        )
        tcp_verified = (
            (cutover_res["final_transport"] == "tcp" and cutover_res["tcp_fallbacks"] >= 1)
            if self.config.inject_udp53_blackout
            else True
        )
        ok = bool(
            primary_res["echo_ok"]
            and probe_verified
            and cutover_res["udp_echo_ok"]
            and cutover_res["tcp53_echo_ok"]
            and cutover_res["rr_rotation_count"] >= 2
            and tcp_verified
            and snap["active_carrier"] == "vaydns-noiz"
        )

        return {
            "schema_version": VAYDNS_FAILOVER_SCHEMA_VERSION,
            "ok": ok,
            "primary_carrier": self.config.primary_carrier,
            "active_carrier": snap["active_carrier"],
            "active_evasion": snap["active_evasion"],
            "switch_count": snap["switch_count"],
            "platform": self.config.platform,
            "preset": self.config.preset,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "stage1_primary": primary_res,
            "stage2_rr_survivability": probe_res,
            "stage3_vaydns_noiz": cutover_res,
            "bandit_update": {
                "arm_id": "vaydns-noiz:vaydns-9rr-noiz-tcp53",
                "reward": bandit_upd["reward"],
                "posterior_mean": bandit_upd.get(
                    "posterior_mean", bandit_upd.get("stats", {}).get("posterior_mean")
                ),
            },
            "events_published": emitted,
            "platform_plan": {
                "platform": bundle["platform"],
                "requires_root_su": bundle["requires_root_su"],
                "apply_commands": bundle["apply_commands"],
                "rollback_commands": bundle["rollback_commands"],
            },
            "vaydns_bundle": bundle,
        }


async def run_live_vaydns_noiz_failover_test(
    *,
    primary_carrier: str = "fakehttp",
    platform: str = "linux",
    preset: str = "iran-nin-survival",
    tunnel_domain: str = "t.kdn.local",
    inject_udp53_blackout: bool = True,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run an end-to-end live VayDNS v2 / NoizDNS + Soar DNS-only blackout failover test."""
    cfg = VayDNSFailoverConfig(
        primary_carrier=primary_carrier,
        platform=platform,
        preset=preset,
        tunnel_domain=tunnel_domain,
        inject_udp53_blackout=inject_udp53_blackout,
    )
    orch = VayDNSFailoverOrchestrator(config=cfg, event_bus=event_bus)
    return await orch.run_live_failover()
