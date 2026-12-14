"""
Tests for Project KDN v2.40.0 — KDN-ShadowTLS v3 (13th Covert Carrier)
======================================================================
Covers:
  1. TLS 1.3 ClientHello SessionID HMAC multi-user authentication & parsing
  2. Stateful running HMAC-SHA1 anti-splice protection
  3. Strict-mode TLS 1.2 downgrade rejection against a TLS 1.2 decoy server
  4. sing-box 1.12+ wildcard_sni ('off', 'authed', 'all') & per-SNI routing
  5. Live localhost TLS 1.3 handshake hijack + Noise_NK + KDNMux echo +
     active-probe passthrough immunity + bad_record_mac alert enforcement
  6. Cross-platform sing-box 1.12+ bundle synthesis (Windows, Linux, Rooted Android)
  7. Live CarrierBenchmarkHarness integration (`shadowtls-v3` as 12th benchmarked carrier)
"""

from __future__ import annotations

import asyncio

import pytest

from kdn.carriers.shadowtls_v3 import (
    SHADOWTLS_V3_PROTO_VERSION,
    SHADOWTLS_V3_SCHEMA_VERSION,
    SUPPORTED_SHADOWTLS_V3_PRESETS,
    DecoyTLS13HandshakeServer,
    ShadowTLSRunningHMAC,
    ShadowTLSUser,
    ShadowTLSV3CarrierClient,
    ShadowTLSV3CarrierServer,
    ShadowTLSV3Config,
    audit_shadowtls_v3_stealth,
    authenticate_client_hello,
    build_shadowtls_client_hello,
    parse_client_hello,
    resolve_handshake_target,
    run_live_shadowtls_v3_test,
    synthesize_shadowtls_v3_bundle,
)
from kdn.crypto import CryptoError, KeyPair
from kdn.probe.benchmark import ALL_BENCH_CARRIERS, CarrierBenchmarkHarness


def test_client_hello_session_id_hmac_multi_user() -> None:
    users = [
        ShadowTLSUser(name="alice", password="alice-super-secret-key"),
        ShadowTLSUser(name="bob", password="bob-super-secret-key"),
    ]
    rec = build_shadowtls_client_hello("gateway.icloud.com", "bob-super-secret-key", authenticated=True)
    parsed = parse_client_hello(rec[5:])
    assert parsed.sni == "gateway.icloud.com"
    assert parsed.tls13_supported is True
    assert len(parsed.session_id) == 32

    matched = authenticate_client_hello(parsed, users)
    assert matched is not None
    assert matched.name == "bob"

    probe_rec = build_shadowtls_client_hello("gateway.icloud.com", "wrong-key", authenticated=False)
    parsed_probe = parse_client_hello(probe_rec[5:])
    assert authenticate_client_hello(parsed_probe, users) is None


def test_running_hmac_anti_splice_and_tamper() -> None:
    seed = b"\x11" * 32 + b"C"
    sender = ShadowTLSRunningHMAC("kdn-secret-pw-123456", seed)
    receiver = ShadowTLSRunningHMAC("kdn-secret-pw-123456", seed)

    tag1 = sender.sign_and_advance(b"frame-1")
    tag2 = sender.sign_and_advance(b"frame-2")

    assert receiver.verify_and_advance(b"frame-2", tag2) is False
    assert receiver.verify_and_advance(b"frame-1", tag1) is True
    assert receiver.verify_and_advance(b"frame-1", tag1) is False
    assert receiver.verify_and_advance(b"frame-2", tag2) is True


@pytest.mark.asyncio
async def test_strict_mode_rejects_tls12_downgrade() -> None:
    decoy = DecoyTLS13HandshakeServer(host="127.0.0.1", port=0, force_tls12=True)
    await decoy.start()
    srv_kp = KeyPair.generate()
    cli_kp = KeyPair.generate()

    async def _noop(stream) -> None:
        await stream.close()

    srv_cfg = ShadowTLSV3Config(
        host="127.0.0.1",
        port=0,
        sni="gateway.icloud.com",
        handshake_server="127.0.0.1",
        handshake_port=decoy.port,
        password="strict-mode-test-password",
        strict_mode=True,
    )
    server = ShadowTLSV3CarrierServer(srv_cfg, srv_kp, _noop)
    await server.start()
    cli_cfg = ShadowTLSV3Config(
        host="127.0.0.1",
        port=server.config.port,
        sni="gateway.icloud.com",
        password="strict-mode-test-password",
        strict_mode=True,
    )
    client = ShadowTLSV3CarrierClient(cli_cfg, cli_kp, srv_kp.public_bytes)
    try:
        with pytest.raises(CryptoError):
            await client.connect()
        await asyncio.sleep(0.05)
        assert server.strict_tls12_rejections == 1
    finally:
        await server.stop()
        await decoy.stop()


def test_wildcard_sni_routing_modes() -> None:
    cfg_off = ShadowTLSV3Config(
        handshake_server="gateway.icloud.com",
        handshake_port=443,
        wildcard_sni="off",
        handshake_for_server_name={"cdn.example.org": ("10.0.0.5", 8443)},
    )
    assert resolve_handshake_target("cdn.example.org", True, cfg_off) == ("10.0.0.5", 8443)
    assert resolve_handshake_target("other.example.com", True, cfg_off) == ("gateway.icloud.com", 443)

    cfg_authed = ShadowTLSV3Config(handshake_server="gateway.icloud.com", wildcard_sni="authed")
    assert resolve_handshake_target("www.microsoft.com", True, cfg_authed) == ("www.microsoft.com", 443)
    assert resolve_handshake_target("www.microsoft.com", False, cfg_authed) == ("gateway.icloud.com", 443)

    cfg_all = ShadowTLSV3Config(handshake_server="gateway.icloud.com", wildcard_sni="all")
    assert resolve_handshake_target("addons.mozilla.org", False, cfg_all) == ("addons.mozilla.org", 443)


@pytest.mark.asyncio
async def test_live_shadowtls_v3_end_to_end_and_active_probe_immunity() -> None:
    res = await run_live_shadowtls_v3_test(preset="strict-icloud-tls13", platform="linux")
    assert res["schema_version"] == SHADOWTLS_V3_SCHEMA_VERSION
    assert res["protocol_version"] == SHADOWTLS_V3_PROTO_VERSION
    assert res["ok"] is True
    assert res["echo_ok"] is True
    assert res["active_probe_immune"] is True
    assert res["bad_record_mac_enforced"] is True
    assert res["handshake_filtered_frames"] >= 1
    assert res["authenticated_sessions"] == 1
    assert res["active_probes_proxied"] == 1
    assert res["bad_record_mac_alerts_sent"] == 1
    assert res["stealth_audit"]["stealth_score"] == 100
    assert res["stealth_audit"]["grade"] == "A+"


def test_synthesize_bundle_windows_linux_rooted_android() -> None:
    for preset in SUPPORTED_SHADOWTLS_V3_PRESETS:
        for plat in ("windows", "linux", "android"):
            bundle = synthesize_shadowtls_v3_bundle(preset=preset, platform=plat)
            assert bundle["protocol_version"] == 3
            assert bundle["platform"] == plat
            assert bundle["sing_box_server"]["inbounds"][0]["type"] == "shadowtls"
            assert bundle["sing_box_server"]["inbounds"][0]["version"] == 3
            assert bundle["sing_box_client"]["outbounds"][1]["type"] == "shadowtls"
            assert bundle["platform_plan"]["apply_commands"]
            assert bundle["platform_plan"]["rollback_commands"]
            if plat == "android":
                assert bundle["platform_plan"]["requires_root_su"] is True
                assert any("su -c" in cmd for cmd in bundle["platform_plan"]["apply_commands"])

    weak_audit = audit_shadowtls_v3_stealth(
        ShadowTLSV3Config(sni="test.local", password="short", strict_mode=False, wildcard_sni="all")
    )
    assert weak_audit["stealth_score"] < 50
    assert len(weak_audit["findings"]) >= 3


@pytest.mark.asyncio
async def test_benchmark_harness_includes_shadowtls_v3() -> None:
    assert "shadowtls-v3" in ALL_BENCH_CARRIERS
    assert len(ALL_BENCH_CARRIERS) == 12
    report = await CarrierBenchmarkHarness.run(carriers=["shadowtls-v3"], payload_bytes=2048)
    assert report["all_passed"] is True
    assert report["carriers_tested"] == 1
    assert report["fastest_carrier"] == "shadowtls-v3"
    row = report["results"][0]
    assert row["carrier"] == "shadowtls-v3"
    assert row["ok"] is True
    assert row["throughput_kbps"] > 0
