"""
Tests for Project KDN v2.42.0 — KDN-VayDNS v2 / NoizDNS + Soar Multi-RR & TCP-53 Fallback Engine
=================================================================================================
Covers:
  1. 9-RR-Type VayDNS wire codec (TXT, CAA, SRV, CNAME, AAAA, MX, NS, A, NULL)
     including empty/binary round-trips & Iran 10.10.34.34-36 sinkhole rejection
  2. Adaptive RRTypeRotator circuit-breaker failover on DPI block & sinkhole poisoning
  3. NoizDNSShaper QNAME shaping, decoy label stripping, cover queries & stealth audit
  4. Live AdaptiveDNSBenchmarker.benchmark_rr_type_survivability (9 RR types + TCP/53)
  5. Live 3-stage VayDNSNoizServer <-> VayDNSNoizClient encrypted loopback self-test
     (UDP+TXT -> live TXT block & CAA sinkhole rotation -> live UDP blackout TCP/53 fallback)
  6. CarrierBenchmarkHarness integration ("vaydns-noiz")
  7. Cross-platform deployment bundles for Windows, Linux, and Rooted Android (su)
"""

from __future__ import annotations

import dns.rdataclass
import dns.rdatatype
import dns.rdata
import pytest

from kdn.carriers import (
    IRAN_SINKHOLE_IPS,
    SUPPORTED_VAYDNS_PRESETS,
    VAYDNS_NOIZ_SCHEMA_VERSION,
    VAYDNS_RR_TYPES,
    NoizDNSConfig,
    NoizDNSShaper,
    RRTypeRotator,
    VayDNSNoizServer,
    audit_dns_tunnel_stealth,
    decode_rr_payload,
    encode_rr_payload,
    run_live_vaydns_noiz_self_test,
    synthesize_vaydns_noiz_bundle,
)
from kdn.crypto import CryptoError
from kdn.probe.benchmark import ALL_BENCH_CARRIERS, CarrierBenchmarkHarness
from kdn.probe.dns_bench import AdaptiveDNSBenchmarker


@pytest.mark.parametrize("rr_type", VAYDNS_RR_TYPES)
def test_vaydns_all_9_rr_types_roundtrip(rr_type: str) -> None:
    for payload in (b"", b"A", b"KDN-v242-\x00\x01\xfe\xff-binary-payload-test-123456"):
        rdatas = encode_rr_payload(rr_type, payload, zone="t.kdn.local")
        assert rdatas
        decoded = decode_rr_payload(rr_type, rdatas, zone="t.kdn.local")
        assert decoded == payload


def test_vaydns_a_record_rejects_iran_sinkholes() -> None:
    for sink_ip in IRAN_SINKHOLE_IPS:
        rd = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, sink_ip)
        with pytest.raises(CryptoError):
            decode_rr_payload("A", [rd], zone="t.kdn.local")


def test_rr_type_rotator_circuit_breaker_and_sinkhole_failover() -> None:
    rot = RRTypeRotator(rr_order=("TXT", "CAA", "SRV", "CNAME"), fail_threshold=2, cooldown_sec=30.0)
    assert rot.current_rr == "TXT"
    # First non-sinkhole failure does not rotate yet
    assert rot.record_failure("TXT", reason="timeout") == "TXT"
    # Second failure trips circuit breaker -> rotates to CAA
    assert rot.record_failure("TXT", reason="rcode_REFUSED") == "CAA"
    # Immediate rotation on Iran sinkhole poisoning -> rotates to SRV
    assert rot.record_failure("CAA", reason="iran_sinkhole", sinkhole=True) == "SRV"
    snap = rot.snapshot()
    assert snap["active_rr"] == "SRV"
    assert snap["rotation_count"] == 2
    assert snap["rr_health"]["CAA"]["sinkholes"] == 1


def test_noiz_dns_shaper_and_stealth_audit() -> None:
    shaper = NoizDNSShaper(NoizDNSConfig(cover_ratio=0.35, max_qname_wire_bytes=120, seed=42))
    qnames = []
    iats = []
    for i in range(16):
        payload = f"pkt-{i:02d}".encode() + b"\xab" * (i % 6)
        q = shaper.shape_qname(payload, "t.kdn.local", msg_type="d")
        assert len(q) + 2 <= 120
        mtype, dec = NoizDNSShaper.decode_noiz_qname(q, "t.kdn.local")
        assert mtype == "d"
        assert dec == payload
        qnames.append(q)
        if shaper.should_emit_cover_query():
            cov_q, _ = shaper.build_cover_query()
            qnames.append(cov_q)
        iats.append(shaper.sample_jitter_ms())

    audit = audit_dns_tunnel_stealth(
        qnames=qnames,
        iats_ms=iats,
        cover_queries=shaper.cover_queries,
        tunnel_queries=shaper.tunnel_queries,
        rr_types_used=["TXT", "CAA", "SRV"],
        tcp_fallback_available=True,
    )
    assert audit["grade"] in ("A+", "A")
    assert audit["score"] >= 82
    assert audit["tcp53_fallback_ready"] is True


@pytest.mark.asyncio
async def test_dns_bench_9_rr_type_and_tcp53_survivability() -> None:
    srv = VayDNSNoizServer(host="127.0.0.1", udp_port=0, tcp_port=0, tunnel_domain="t.kdn.local")
    srv.blocked_rr_types.add("TXT")
    srv.sinkhole_rr_types.add("CAA")
    await srv.start()
    try:
        res = await AdaptiveDNSBenchmarker.benchmark_rr_type_survivability(
            ip="127.0.0.1",
            udp_port=srv.bound_udp_port,
            tcp_port=srv.bound_tcp_port,
            tunnel_domain="t.kdn.local",
            timeout=0.5,
        )
        assert "TXT" in res["blocked_rr_types"]
        assert "CAA" in res["sinkholed_rr_types"]
        assert "SRV" in res["surviving_rr_types"]
        assert len(res["surviving_rr_types"]) == 7
        assert res["tcp53_fallback_ok"] is True
        assert res["recommended_rr_type"] == "SRV"
    finally:
        await srv.stop()


@pytest.mark.asyncio
async def test_live_vaydns_noiz_self_test_and_benchmark() -> None:
    res = await run_live_vaydns_noiz_self_test(preset="iran-nin-survival", platform="linux")
    assert res["schema_version"] == VAYDNS_NOIZ_SCHEMA_VERSION
    assert res["ok"] is True
    assert res["all_9_rr_types_verified"] is True
    assert res["stage1_udp_txt_ok"] is True
    assert res["stage2_rr_rotation_ok"] is True
    assert res["stage3_tcp53_fallback_ok"] is True
    assert res["final_transport"] == "tcp"
    assert res["tcp_fallbacks"] >= 1
    assert res["stealth_audit"]["grade"] in ("A+", "A")

    assert "vaydns-noiz" in ALL_BENCH_CARRIERS
    bench = await CarrierBenchmarkHarness.run(carriers=["vaydns-noiz"], payload_bytes=256)
    assert bench["all_passed"] is True
    assert bench["carriers_tested"] == 1
    assert bench["results"][0]["carrier"] == "vaydns-noiz"


def test_vaydns_noiz_cross_platform_bundles() -> None:
    for preset in SUPPORTED_VAYDNS_PRESETS:
        for plat in ("windows", "linux", "android"):
            b = synthesize_vaydns_noiz_bundle(preset=preset, platform=plat)
            assert b["platform"] == plat
            assert b["preset"] == preset
            assert b["apply_commands"]
            assert b["rollback_commands"]
            if plat == "android":
                assert b["requires_root_su"] is True
                assert any("su -c" in cmd for cmd in b["apply_commands"])
            else:
                assert b["requires_root_su"] is False
