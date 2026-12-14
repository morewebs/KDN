"""
KDN Autonomous ShadowTLS v3 Live Failover & Active-Probe Defense Orchestrator
(`kdn.router.shadowtls_failover`)
=============================================================================

Coordinates real-socket autonomous failover from a compromised primary carrier
(`fakehttp` or `anytls`) onto **KDN-ShadowTLS v3** (`kdn.carriers.shadowtls_v3`)
when Iranian/national DPI launches:
  1. Active probing & self-signed TLS certificate fingerprinting
  2. TLS 1.2 downgrade MITM attacks (rejected under `strict_mode=True`)
  3. Cut-and-splice / tampered TLS record injection (`Alert(bad_record_mac)`)

Integrates directly with `SelfHealingFailoverDaemon`, `ContextualBanditRouter`,
`FailoverEventBus`, and cross-platform Windows / Linux / Rooted Android (`su`)
`sing-box` 1.12+ bundle synthesis.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from kdn.apps import KDNExitDispatcher
from kdn.carriers.anytls import (
    AnyTLSCarrierClient,
    AnyTLSCarrierServer,
    AnyTLSConfig,
)
from kdn.carriers.fakehttp import (
    FakeHTTPCarrierClient,
    FakeHTTPCarrierServer,
    FakeHTTPConfig,
)
from kdn.carriers.shadowtls_v3 import (
    SHADOWTLS_V3_PROTO_VERSION,
    TLS_CONTENT_ALERT,
    TLS_CONTENT_APPLICATION_DATA,
    TLS_CONTENT_HANDSHAKE,
    DecoyTLS13HandshakeServer,
    ShadowTLSV3CarrierClient,
    ShadowTLSV3CarrierServer,
    ShadowTLSV3Config,
    audit_shadowtls_v3_stealth,
    build_shadowtls_client_hello,
    encode_tls_record,
    parse_server_hello,
    read_tls_record,
    synthesize_shadowtls_v3_bundle,
)
from kdn.crypto import CryptoError, KeyPair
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

SHADOWTLS_FAILOVER_SCHEMA_VERSION = "kdn.shadowtls_failover.v1"
SUPPORTED_PRIMARY_CARRIERS = ("fakehttp", "anytls")


@dataclass
class ShadowTLSFailoverConfig:
    """Configuration for live ShadowTLS v3 autonomous failover verification."""

    primary_carrier: str = "fakehttp"
    sni: str = "gateway.icloud.com"
    preset: str = "strict-icloud-tls13"
    platform: str = "linux"
    password: str = "kdn-shadowtls-v3-failover-secret-2026"
    strict_mode: bool = True
    payload_bytes: int = 1024
    asn: str = "AS197207"
    regime: str = "SNI_DPI_FILTERED"
    time_bucket: str = "peak_evening"


@dataclass
class ShadowTLSFailoverOrchestrator:
    """Live multi-stage ShadowTLS v3 failover & active-probe defense harness."""

    config: ShadowTLSFailoverConfig = field(default_factory=ShadowTLSFailoverConfig)
    event_bus: Optional[Any] = None

    def _publish(self, event_type: str, payload: Dict[str, Any], emitted: List[str]) -> None:
        if self.event_bus is not None:
            self.event_bus.publish({"event_type": event_type, **payload})
            emitted.append(event_type)

    async def _run_primary_baseline(self, payload: bytes) -> Dict[str, Any]:
        """Establish a live encrypted loopback echo over the primary carrier."""
        primary = self.config.primary_carrier
        if primary not in SUPPORTED_PRIMARY_CARRIERS:
            raise ValueError(
                f"Unsupported primary_carrier '{primary}'. Valid: {SUPPORTED_PRIMARY_CARRIERS}"
            )
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        t0 = time.monotonic()

        if primary == "anytls":
            psk = b"kdn-stls-failover-anytls-psk"
            pw = "kdn-stls-failover-anytls-pass"
            srv = AnyTLSCarrierServer(
                host="127.0.0.1",
                port=0,
                server_keypair=kp,
                psk=psk,
                password=pw,
                padding_preset="aggressive-iran-dpi",
                on_stream=disp.handle_stream,
            )
            await srv.start()
            try:
                cli = AnyTLSCarrierClient(
                    AnyTLSConfig(
                        remote_host="127.0.0.1",
                        remote_port=srv.bound_port,
                        password=pw,
                        padding_preset="aggressive-iran-dpi",
                    )
                )
                sess = await cli.connect(server_static_pubkey=kp.public_bytes, psk=psk)
                try:
                    rtt_ms = await sess.probe_rtt(timeout=5.0)
                    st = await sess.open_stream("subsys:echo", timeout=5.0)
                    await st.write(payload)
                    echoed = await asyncio.wait_for(st.readexactly(len(payload)), timeout=5.0)
                    await st.close()
                    return {
                        "carrier": "anytls",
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

    async def _verify_tls12_downgrade_trap(self) -> Dict[str, Any]:
        """Spin up a TLS 1.2 downgrade decoy and verify strict_mode rejects it."""
        decoy_tls12 = DecoyTLS13HandshakeServer(
            host="127.0.0.1", port=0, decoy_banner=self.config.sni, force_tls12=True
        )
        await decoy_tls12.start()
        srv_kp = KeyPair.generate()
        cli_kp = KeyPair.generate()

        async def _noop(stream: Any) -> None:
            await stream.close()

        srv_cfg = ShadowTLSV3Config(
            host="127.0.0.1",
            port=0,
            sni=self.config.sni,
            handshake_server="127.0.0.1",
            handshake_port=decoy_tls12.port,
            password=self.config.password,
            strict_mode=True,
        )
        srv = ShadowTLSV3CarrierServer(srv_cfg, srv_kp, _noop)
        await srv.start()
        cli_cfg = ShadowTLSV3Config(
            host="127.0.0.1",
            port=srv.config.port,
            sni=self.config.sni,
            password=self.config.password,
            strict_mode=True,
        )
        cli = ShadowTLSV3CarrierClient(cli_cfg, cli_kp, srv_kp.public_bytes)
        rejected = False
        try:
            try:
                await cli.connect()
            except CryptoError:
                rejected = True
            await asyncio.sleep(0.03)
            return {
                "downgrade_rejected": rejected and srv.strict_tls12_rejections >= 1,
                "strict_tls12_rejections": srv.strict_tls12_rejections,
            }
        finally:
            await srv.stop()
            await decoy_tls12.stop()

    async def _run_shadowtls_cutover(self, payload: bytes) -> Dict[str, Any]:
        """Cut over onto clean TLS 1.3 ShadowTLS v3 and verify all defenses live."""
        decoy = DecoyTLS13HandshakeServer(
            host="127.0.0.1", port=0, decoy_banner=self.config.sni, force_tls12=False
        )
        await decoy.start()
        srv_kp = KeyPair.generate()
        cli_kp = KeyPair.generate()
        disp = KDNExitDispatcher()

        srv_cfg = ShadowTLSV3Config(
            host="127.0.0.1",
            port=0,
            sni=self.config.sni,
            handshake_server="127.0.0.1",
            handshake_port=decoy.port,
            password=self.config.password,
            strict_mode=self.config.strict_mode,
        )
        srv = ShadowTLSV3CarrierServer(srv_cfg, srv_kp, disp.handle_stream)
        await srv.start()
        t0 = time.monotonic()

        try:
            # 1) Unauthenticated active DPI probe -> must transparently proxy to decoy
            pr_r, pr_w = await asyncio.open_connection("127.0.0.1", srv.config.port)
            try:
                probe_ch = build_shadowtls_client_hello(
                    self.config.sni, "wrong-probe-secret", authenticated=False
                )
                pr_w.write(probe_ch)
                await pr_w.drain()
                p_ctype, _, p_sh = await read_tls_record(pr_r, timeout=3.0)
                parsed_probe_sh = parse_server_hello(p_sh)
                await read_tls_record(pr_r, timeout=3.0)
                await read_tls_record(pr_r, timeout=3.0)
                pr_w.write(encode_tls_record(TLS_CONTENT_APPLICATION_DATA, b"GET / HTTP/1.1\r\n\r\n"))
                await pr_w.drain()
                _, _, decoy_http = await read_tls_record(pr_r, timeout=3.0)
                active_probe_immune = (
                    p_ctype == TLS_CONTENT_HANDSHAKE
                    and parsed_probe_sh.negotiated_tls13
                    and b"HTTP/1.1 200 OK" in decoy_http
                )
            finally:
                pr_w.close()
                await pr_w.wait_closed()

            # 2) Authenticated ShadowTLS v3 -> Noise_NK -> KDNMux echo
            cli_cfg = ShadowTLSV3Config(
                host="127.0.0.1",
                port=srv.config.port,
                sni=self.config.sni,
                handshake_server="127.0.0.1",
                handshake_port=decoy.port,
                password=self.config.password,
                strict_mode=self.config.strict_mode,
            )
            cli = ShadowTLSV3CarrierClient(cli_cfg, cli_kp, srv_kp.public_bytes)
            sess = await cli.connect()
            try:
                rtt_ms = await sess.probe_rtt(timeout=5.0)
                st = await sess.open_stream("subsys:echo", timeout=5.0)
                await st.write(payload)
                echoed = await asyncio.wait_for(st.readexactly(len(payload)), timeout=5.0)
                await st.close()
                echo_ok = echoed == payload
            finally:
                await sess.close()

            # 3) Running-HMAC tamper / splice attack -> must emit fatal bad_record_mac
            tamper_r, tamper_w = await asyncio.open_connection("127.0.0.1", srv.config.port)
            try:
                auth_ch = build_shadowtls_client_hello(
                    self.config.sni, self.config.password, authenticated=True
                )
                tamper_w.write(auth_ch)
                await tamper_w.drain()
                # Drain ServerHello + ChangeCipherSpec + masked handshake ApplicationData
                await read_tls_record(tamper_r, timeout=3.0)
                await read_tls_record(tamper_r, timeout=3.0)
                await read_tls_record(tamper_r, timeout=3.0)
                # Inject forged ApplicationData record with invalid 4-byte HMAC tag
                tamper_w.write(
                    encode_tls_record(TLS_CONTENT_APPLICATION_DATA, b"\xde\xad\xbe\xef" + b"SPLICED-DATA")
                )
                await tamper_w.drain()
                alert_ctype, _, alert_payload = await read_tls_record(tamper_r, timeout=3.0)
                bad_record_mac_enforced = alert_ctype == TLS_CONTENT_ALERT and alert_payload == b"\x02\x14"
            finally:
                tamper_w.close()
                await tamper_w.wait_closed()

            await asyncio.sleep(0.03)
            audit = audit_shadowtls_v3_stealth(srv_cfg)
            return {
                "carrier": "shadowtls-v3",
                "echo_ok": echo_ok,
                "active_probe_immune": active_probe_immune,
                "bad_record_mac_enforced": bad_record_mac_enforced,
                "authenticated_sessions": srv.authenticated_sessions,
                "active_probes_proxied": srv.active_probes_proxied,
                "bad_record_mac_alerts_sent": srv.bad_record_mac_alerts_sent,
                "rtt_ms": round(rtt_ms, 2),
                "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
                "stealth_audit": audit,
            }
        finally:
            await srv.stop()
            await decoy.stop()

    async def run_live_failover(self) -> Dict[str, Any]:
        """Execute full 3-stage live ShadowTLS v3 autonomous failover verification."""
        t0 = time.monotonic()
        emitted: List[str] = []
        payload = (b"KDN-SHADOWTLS-V3-FAILOVER-ECHO-2026|" * ((self.config.payload_bytes // 36) + 1))[
            : self.config.payload_bytes
        ]

        # Initialize FailoverDaemon & ContextualBanditRouter
        now_clock = [1000.0]
        daemon = SelfHealingFailoverDaemon(
            config=FailoverDaemonConfig(
                failure_threshold=1,
                recovery_threshold=2,
                cooldown_sec=30.0,
                hysteresis_min_dwell_sec=0.0,
                ladder=NEXTGEN_FAILOVER_LADDER,
            ),
            now_fn=lambda: now_clock[0],
        )
        bandit = ContextualBanditRouter(algorithm="discounted_thompson", seed=2410)
        ctx = BanditContext(
            asn=self.config.asn,
            regime=self.config.regime,
            time_bucket=self.config.time_bucket,
            target_os="android-root" if self.config.platform == "android" else self.config.platform,
        )

        # Stage 1: Primary carrier live baseline
        primary_res = await self._run_primary_baseline(payload)
        primary_arm = (
            "anytls:anytls-padding-aggressive"
            if self.config.primary_carrier == "anytls"
            else "fakehttp:cdn-hls-mimicry"
        )
        daemon.ingest_observation(
            ProbeObservation(self.config.primary_carrier, ok=True, rtt_ms=primary_res["rtt_ms"]),
            now=now_clock[0],
        )
        bandit.update(
            ctx,
            BanditObservation(
                arm_id=primary_arm,
                success=True,
                rtt_ms=primary_res["rtt_ms"],
                throughput_kbps=2400.0,
            ),
        )

        # Stage 2: Active DPI probe compromises primary & higher-priority non-ShadowTLS carriers
        now_clock[0] += 5.0
        for blocked in ("quic-masque", "xhttp-dual", "anytls", "fakehttp"):
            daemon.ingest_observation(
                ProbeObservation(
                    blocked,
                    ok=False,
                    dpi_rst_detected=True,
                    error="Active DPI probe & self-signed cert block",
                ),
                now=now_clock[0],
            )
            now_clock[0] += 0.2
        bandit.update(
            ctx,
            BanditObservation(
                arm_id=primary_arm,
                success=False,
                rtt_ms=1150.0,
                throughput_kbps=0.0,
                packet_loss_pct=90.0,
                dpi_fault="active_probe_detected",
            ),
        )

        # Verify strict_mode rejects TLS 1.2 downgrade trap before accepting clean TLS 1.3 decoy
        downgrade_res = await self._verify_tls12_downgrade_trap()
        if downgrade_res["downgrade_rejected"]:
            self._publish(
                "SHADOWTLS_DOWNGRADE_REJECTED",
                {
                    "sni": self.config.sni,
                    "strict_tls12_rejections": downgrade_res["strict_tls12_rejections"],
                },
                emitted,
            )

        # Stage 3: Live ShadowTLS v3 cutover + active-probe deflection + anti-splice enforcement
        shadowtls_res = await self._run_shadowtls_cutover(payload)
        if shadowtls_res["active_probe_immune"]:
            self._publish(
                "SHADOWTLS_ACTIVE_PROBE_DEFLECTED",
                {
                    "sni": self.config.sni,
                    "active_probes_proxied": shadowtls_res["active_probes_proxied"],
                },
                emitted,
            )

        now_clock[0] += 1.0
        daemon.ingest_observation(
            ProbeObservation("shadowtls-v3", ok=shadowtls_res["echo_ok"], rtt_ms=shadowtls_res["rtt_ms"]),
            now=now_clock[0],
        )
        bandit_upd = bandit.update(
            ctx,
            BanditObservation(
                arm_id="shadowtls-v3:shadowtls-v3-strict-tls13",
                success=shadowtls_res["echo_ok"],
                rtt_ms=shadowtls_res["rtt_ms"],
                throughput_kbps=3200.0,
            ),
        )
        self._publish(
            "SHADOWTLS_FAILOVER_ACTIVATED",
            {
                "from_carrier": self.config.primary_carrier,
                "to_carrier": daemon.active_carrier,
                "rtt_ms": shadowtls_res["rtt_ms"],
                "stealth_grade": shadowtls_res["stealth_audit"]["grade"],
            },
            emitted,
        )

        bundle = synthesize_shadowtls_v3_bundle(
            preset=self.config.preset,
            platform=self.config.platform,
        )
        snap = daemon.snapshot()

        ok = bool(
            primary_res["echo_ok"]
            and downgrade_res["downgrade_rejected"]
            and shadowtls_res["echo_ok"]
            and shadowtls_res["active_probe_immune"]
            and shadowtls_res["bad_record_mac_enforced"]
            and snap["active_carrier"] == "shadowtls-v3"
        )

        return {
            "schema_version": SHADOWTLS_FAILOVER_SCHEMA_VERSION,
            "protocol_version": SHADOWTLS_V3_PROTO_VERSION,
            "ok": ok,
            "primary_carrier": self.config.primary_carrier,
            "active_carrier": snap["active_carrier"],
            "active_evasion": snap["active_evasion"],
            "switch_count": snap["switch_count"],
            "platform": self.config.platform,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "stage1_primary": primary_res,
            "stage2_downgrade_trap": downgrade_res,
            "stage3_shadowtls_v3": shadowtls_res,
            "bandit_update": {
                "arm_id": "shadowtls-v3:shadowtls-v3-strict-tls13",
                "reward": bandit_upd["reward"],
                "posterior_mean": bandit_upd.get("posterior_mean", bandit_upd.get("stats", {}).get("posterior_mean")),
            },
            "events_published": emitted,
            "platform_plan": bundle["platform_plan"],
            "sing_box_server": bundle["sing_box_server"],
            "sing_box_client": bundle["sing_box_client"],
        }


async def run_live_shadowtls_v3_failover_test(
    *,
    primary_carrier: str = "fakehttp",
    platform: str = "linux",
    preset: str = "strict-icloud-tls13",
    sni: str = "gateway.icloud.com",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """Run an end-to-end live ShadowTLS v3 autonomous failover & active-probe defense test."""
    cfg = ShadowTLSFailoverConfig(
        primary_carrier=primary_carrier,
        platform=platform,
        preset=preset,
        sni=sni,
    )
    orch = ShadowTLSFailoverOrchestrator(config=cfg, event_bus=event_bus)
    return await orch.run_live_failover()
