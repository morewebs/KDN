"""
KDN Live Carrier Benchmark Harness (`kdn.probe.benchmark`)
==========================================================

Quantitatively benchmarks all KDN covert carriers (`fakehttp`, `splithttp`, `amnezia-udp`,
`dns-txt`, `dns-aaaa`, `mesh-3hop`) over real local TCP/UDP sockets, reporting:
- `handshake_ms`: End-to-end Noise_NK+PSK handshake establishment time
- `rtt_ms`: Multiplexed PING/PONG round-trip latency
- `throughput_kbps`: Verified encrypted echo throughput (KB/s)
- `ok`: Byte-for-byte payload integrity verification
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, List, Optional

from kdn.apps import KDNExitDispatcher
from kdn.carriers import (
    AnyTLSCarrierClient,
    AnyTLSCarrierServer,
    AnyTLSConfig,
    AmneziaUDPCarrierClient,
    AmneziaUDPCarrierServer,
    AmneziaUDPConfig,
    AmneziaWGv2CarrierClient,
    AmneziaWGv2CarrierServer,
    AmneziaWGv2Config,
    Hysteria2CarrierClient,
    Hysteria2CarrierServer,
    Hysteria2Config,
    generate_awg_profile,
    DNSCarrierClient,
    DNSCarrierConfig,
    DNSCarrierServer,
    FakeHTTPCarrierClient,
    FakeHTTPCarrierServer,
    FakeHTTPConfig,
    MeshNode,
    QUICMasqueCarrierClient,
    QUICMasqueCarrierServer,
    QUICMasqueConfig,
    SplitHTTPCarrierClient,
    SplitHTTPCarrierServer,
    SplitHTTPConfig,
    XHTTPDualCarrierClient,
    XHTTPDualCarrierServer,
    XHTTPDualConfig,
    DecoyTLS13HandshakeServer,
    ShadowTLSV3CarrierClient,
    ShadowTLSV3CarrierServer,
    ShadowTLSV3Config,
    VayDNSNoizClient,
    VayDNSNoizConfig,
    VayDNSNoizServer,
)
from kdn.crypto import KeyPair


ALL_BENCH_CARRIERS = (
    "fakehttp",
    "splithttp",
    "amnezia-udp",
    "amneziawg-v2",
    "anytls",
    "xhttp-dual",
    "shadowtls-v3",
    "hysteria2",
    "quic-masque",
    "dns-txt",
    "dns-aaaa",
    "vaydns-noiz",
    "mesh-3hop",
)


class CarrierBenchmarkHarness:
    """Runs live loopback cryptographic benchmarks across selected KDN carriers."""

    @classmethod
    async def run(
        cls,
        carriers: Optional[List[str]] = None,
        payload_bytes: int = 4096,
    ) -> Dict[str, Any]:
        selected = [c for c in (carriers or list(ALL_BENCH_CARRIERS)) if c in ALL_BENCH_CARRIERS]
        results: List[Dict[str, Any]] = []
        for name in selected:
            if name == "fakehttp":
                results.append(await cls._bench_fakehttp(payload_bytes))
            elif name == "splithttp":
                results.append(await cls._bench_splithttp(payload_bytes))
            elif name == "amnezia-udp":
                results.append(await cls._bench_amnezia_udp(payload_bytes))
            elif name == "amneziawg-v2":
                results.append(await cls._bench_amneziawg_v2(payload_bytes))
            elif name == "anytls":
                results.append(await cls._bench_anytls(payload_bytes))
            elif name == "xhttp-dual":
                results.append(await cls._bench_xhttp_dual(payload_bytes))
            elif name == "shadowtls-v3":
                results.append(await cls._bench_shadowtls_v3(payload_bytes))
            elif name == "hysteria2":
                results.append(await cls._bench_hysteria2(payload_bytes))
            elif name == "quic-masque":
                results.append(await cls._bench_quic_masque(payload_bytes))
            elif name == "dns-txt":
                results.append(await cls._bench_dns("TXT", min(payload_bytes, 256)))
            elif name == "dns-aaaa":
                results.append(await cls._bench_dns("AAAA", min(payload_bytes, 256)))
            elif name == "vaydns-noiz":
                results.append(await cls._bench_vaydns_noiz(min(payload_bytes, 256)))
            elif name == "mesh-3hop":
                results.append(await cls._bench_mesh(payload_bytes))

        ranked = sorted(
            results,
            key=lambda r: (not r["ok"], -float(r.get("throughput_kbps", 0.0))),
        )
        return {
            "all_passed": all(r["ok"] for r in results),
            "carriers_tested": len(results),
            "fastest_carrier": ranked[0]["carrier"] if ranked and ranked[0]["ok"] else None,
            "results": ranked,
        }

    @staticmethod
    async def _measure_session(carrier: str, sess: Any, handshake_ms: float, nbytes: int) -> Dict[str, Any]:
        rtt_ms = await sess.probe_rtt(timeout=5.0)
        payload = (b"KDN-BENCH-DATA-0123456789ABCDEF" * ((nbytes // 31) + 1))[:nbytes]
        t0 = time.monotonic()
        st = await sess.open_stream("subsys:echo", timeout=8.0)
        await st.write(payload)
        echoed = await asyncio.wait_for(st.readexactly(len(payload)), timeout=8.0)
        elapsed = max(1e-6, time.monotonic() - t0)
        await st.close()
        from kdn.probe.impairment_harness import CARRIER_SUPPORT_LABELS

        # True kilobits per second (2 * payload bytes echoed round-trip * 8 bits / 1000)
        total_bits = 2.0 * len(payload) * 8.0
        kbps = (total_bits / 1000.0) / elapsed
        goodput_mbps = (total_bits / 1_000_000.0) / elapsed
        return {
            "carrier": carrier,
            "ok": echoed == payload,
            "evidence_type": "loopback",
            "support_label": CARRIER_SUPPORT_LABELS.get(carrier, "Experimental"),
            "payload_bytes": len(payload),
            "handshake_ms": round(handshake_ms, 2),
            "rtt_ms": round(rtt_ms, 2),
            "throughput_kbps": round(kbps, 1),
            "throughput_unit": "kbps (kilobits/s)",
            "goodput_mbps": round(goodput_mbps, 3),
        }

    @classmethod
    async def _bench_fakehttp(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        srv = FakeHTTPCarrierServer(FakeHTTPConfig(host="127.0.0.1", port=0), kp, disp.handle_stream)
        await srv.start()
        try:
            t0 = time.monotonic()
            cli = FakeHTTPCarrierClient(
                FakeHTTPConfig(host="127.0.0.1", port=srv.bound_port, spoof_host="cdn.aparat.com"),
                kp.public_bytes,
            )
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("fakehttp", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_splithttp(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        srv = SplitHTTPCarrierServer(SplitHTTPConfig(host="127.0.0.1", port=0), kp, disp.handle_stream)
        await srv.start()
        try:
            t0 = time.monotonic()
            cli = SplitHTTPCarrierClient(
                SplitHTTPConfig(host="127.0.0.1", port=srv.bound_port, frag_delay_ms=0.5),
                kp.public_bytes,
            )
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("splithttp", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_amnezia_udp(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        srv = AmneziaUDPCarrierServer(AmneziaUDPConfig(host="127.0.0.1", port=0), kp, disp.handle_stream)
        await srv.start()
        try:
            t0 = time.monotonic()
            cli = AmneziaUDPCarrierClient(
                AmneziaUDPConfig(host="127.0.0.1", port=srv.bound_port),
                kp.public_bytes,
            )
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("amnezia-udp", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_dns(cls, record_type: str, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        srv = DNSCarrierServer("127.0.0.1", 0, "t.kdn.local", kp, disp.handle_stream)
        await srv.start()
        try:
            t0 = time.monotonic()
            cfg = DNSCarrierConfig(
                tunnel_domain="t.kdn.local",
                resolvers=[("127.0.0.1", srv.bound_port)],
                record_type=record_type,
                poll_interval_ms=10,
            )
            cli = DNSCarrierClient(cfg, kp.public_bytes)
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session(f"dns-{record_type.lower()}", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_mesh(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        exit_node = MeshNode(keypair=kp, capabilities=["EXIT_WAN_FULL"], stream_handler=disp.handle_stream)
        relay = MeshNode(capabilities=["RELAY"])
        origin = MeshNode(capabilities=["CLIENT"])
        await exit_node.start()
        await relay.start()
        try:
            t0 = time.monotonic()
            sess = await origin.dial_multi_hop_circuit(
                [("127.0.0.1", relay.bound_port), ("127.0.0.1", exit_node.bound_port)],
                exit_public_key=kp.public_bytes,
            )
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("mesh-3hop", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await relay.stop()
            await exit_node.stop()

    @classmethod
    async def _bench_quic_masque(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        srv = QUICMasqueCarrierServer(
            QUICMasqueConfig(host="127.0.0.1", port=0, quic_version="v2"),
            kp,
            disp.handle_stream,
        )
        await srv.start()
        try:
            t0 = time.monotonic()
            cli = QUICMasqueCarrierClient(
                QUICMasqueConfig(host="127.0.0.1", port=srv.bound_port, quic_version="v2"),
                kp.public_bytes,
            )
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("quic-masque", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_amneziawg_v2(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        prof = generate_awg_profile(version="awg-2.0", cps_preset="quic_initial", seed="kdn-bench-awg2")
        srv = AmneziaWGv2CarrierServer(
            AmneziaWGv2Config(host="127.0.0.1", port=0, profile=prof),
            kp,
            disp.handle_stream,
        )
        await srv.start()
        try:
            t0 = time.monotonic()
            cli = AmneziaWGv2CarrierClient(
                AmneziaWGv2Config(host="127.0.0.1", port=srv.bound_port, profile=prof),
                kp.public_bytes,
            )
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("amneziawg-v2", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_hysteria2(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        srv = Hysteria2CarrierServer(
            Hysteria2Config(host="127.0.0.1", port=0, obfs_mode="gecko"),
            kp,
            disp.handle_stream,
        )
        await srv.start()
        try:
            t0 = time.monotonic()
            cli = Hysteria2CarrierClient(
                Hysteria2Config(host="127.0.0.1", port=srv.bound_port, obfs_mode="gecko"),
                kp.public_bytes,
            )
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("hysteria2", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_anytls(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        psk = b"kdn-bench-anytls-psk"
        password = "kdn-bench-anytls-pass"
        srv = AnyTLSCarrierServer(
            host="127.0.0.1",
            port=0,
            server_keypair=kp,
            psk=psk,
            password=password,
            padding_preset="aggressive-iran-dpi",
            on_stream=disp.handle_stream,
        )
        await srv.start()
        try:
            t0 = time.monotonic()
            cli = AnyTLSCarrierClient(
                AnyTLSConfig(
                    remote_host="127.0.0.1",
                    remote_port=srv.bound_port,
                    password=password,
                    padding_preset="aggressive-iran-dpi",
                )
            )
            sess = await cli.connect(server_static_pubkey=kp.public_bytes, psk=psk)
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("anytls", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_xhttp_dual(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        srv_cfg = XHTTPDualConfig.from_preset(
            preset="cdn-asymmetric-iran",
            uplink_host="127.0.0.1",
            uplink_port=0,
            downlink_host="127.0.0.1",
            downlink_port=0,
        )
        srv = XHTTPDualCarrierServer(srv_cfg, kp, disp.handle_stream)
        await srv.start()
        try:
            t0 = time.monotonic()
            cli_cfg = XHTTPDualConfig.from_preset(
                preset="cdn-asymmetric-iran",
                uplink_host="127.0.0.1",
                uplink_port=srv.uplink_bound_port,
                downlink_host="127.0.0.1",
                downlink_port=srv.downlink_bound_port,
            )
            cli = XHTTPDualCarrierClient(cli_cfg, kp.public_bytes, seed=238)
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("xhttp-dual", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()

    @classmethod
    async def _bench_shadowtls_v3(cls, nbytes: int) -> Dict[str, Any]:
        srv_kp = KeyPair.generate()
        cli_kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        decoy = DecoyTLS13HandshakeServer(host="127.0.0.1", port=0, decoy_banner="gateway.icloud.com")
        await decoy.start()
        pw = "kdn-bench-shadowtls-v3-secret"
        srv_cfg = ShadowTLSV3Config(
            host="127.0.0.1",
            port=0,
            sni="gateway.icloud.com",
            handshake_server="127.0.0.1",
            handshake_port=decoy.port,
            password=pw,
            strict_mode=True,
        )
        srv = ShadowTLSV3CarrierServer(srv_cfg, srv_kp, disp.handle_stream)
        await srv.start()
        try:
            t0 = time.monotonic()
            cli_cfg = ShadowTLSV3Config(
                host="127.0.0.1",
                port=srv.config.port,
                sni="gateway.icloud.com",
                handshake_server="127.0.0.1",
                handshake_port=decoy.port,
                password=pw,
                strict_mode=True,
            )
            cli = ShadowTLSV3CarrierClient(cli_cfg, cli_kp, srv_kp.public_bytes)
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("shadowtls-v3", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()
            await decoy.stop()

    @classmethod
    async def _bench_vaydns_noiz(cls, nbytes: int) -> Dict[str, Any]:
        kp = KeyPair.generate()
        disp = KDNExitDispatcher()
        psk = b"kdn-bench-vaydns-noiz-psk"
        srv = VayDNSNoizServer(
            host="127.0.0.1",
            udp_port=0,
            tcp_port=0,
            tunnel_domain="t.kdn.local",
            server_keypair=kp,
            psk=psk,
            on_stream=disp.handle_stream,
        )
        await srv.start()
        try:
            t0 = time.monotonic()
            cfg = VayDNSNoizConfig.from_preset(
                preset="iran-nin-survival",
                remote_host="127.0.0.1",
                udp_port=srv.bound_udp_port,
                tcp_port=srv.bound_tcp_port,
                tunnel_domain="t.kdn.local",
                psk=psk,
            )
            cfg.noiz.cover_ratio = 0.0
            cfg.noiz.min_jitter_ms = 0.0
            cfg.noiz.max_jitter_ms = 0.0
            cli = VayDNSNoizClient(cfg, server_static_pubkey=kp.public_bytes)
            sess = await cli.connect()
            hs_ms = (time.monotonic() - t0) * 1000.0
            try:
                return await cls._measure_session("vaydns-noiz", sess, hs_ms, nbytes)
            finally:
                await sess.close()
        finally:
            await srv.stop()
