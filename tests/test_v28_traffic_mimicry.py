"""
Tests for Project KDN v2.8.0 — Adaptive Traffic Mimicry & JA4/Timing Profile Engine.
"""

from __future__ import annotations

import hashlib
import os
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.cli.main import cli
from kdn.evasion import (
    BUILTIN_TRAFFIC_PROFILES,
    AdaptiveTrafficShaper,
    TrafficProfile,
    TrafficProfileRecorder,
    audit_kdn_ja4_profiles,
    build_utls_style_client_hello,
    compute_ja4,
    evaluate_mimicry_resistance,
    run_live_traffic_mimicry_test,
)
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


def test_ja4_fingerprint_firefox_chrome_legacy_distinct_and_grease_filtered():
    audit = audit_kdn_ja4_profiles(sni="cdn.aparat.com")
    assert audit["distinct_fingerprints"] == 3
    assert audit["chrome_grease_stripped"] is True

    ff = audit["profiles"]["firefox"]
    ch = audit["profiles"]["chrome"]
    lg = audit["profiles"]["legacy"]

    assert ff["tls_version"] == "13"
    assert ch["tls_version"] == "13"
    assert lg["tls_version"] == "12"
    assert ff["sni_indicator"] == "d"
    assert ff["sni_hostname"] == "cdn.aparat.com"
    assert ff["alpn_tag"] == "h2"
    assert len(ff["part_b"]) == 12
    assert len(ff["part_c"]) == 12
    assert ch["grease_filtered_count"] >= 3
    assert ff["ja4"] != ch["ja4"] != lg["ja4"]


def test_ja4_rejects_malformed_record():
    with pytest.raises(ValueError):
        compute_ja4(b"\x00\x01\x02")
    with pytest.raises(ValueError):
        compute_ja4(b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00")


def test_traffic_profile_recorder_roundtrip_serialization():
    rec = TrafficProfileRecorder("custom_cdn", decoy_host="edge.telewebion.com")
    for sz, iat in [(220, 12.0), (260, 15.5), (680, 28.0), (740, 34.0), (1250, 52.0), (1380, 68.0)]:
        rec.observe(sz, iat)
    assert rec.sample_count == 6
    summary = rec.summary()
    assert summary["samples"] == 6
    assert summary["size_min"] == 220
    assert summary["size_max"] == 1380

    prof = rec.build_profile(chaff_ratio=0.1)
    rehydrated = TrafficProfile.from_dict(prof.to_dict())
    assert rehydrated.name == "custom_cdn"
    assert rehydrated.decoy_host == "edge.telewebion.com"
    assert len(rehydrated.size_buckets) == 3
    assert len(rehydrated.iat_buckets_ms) == 3


def test_adaptive_traffic_shaper_lossless_roundtrip_and_chaff():
    profile = BUILTIN_TRAFFIC_PROFILES["digikala_browsing"]
    shaper = AdaptiveTrafficShaper(profile, chaff_ratio=0.2, seed=42)
    original = os.urandom(18_500)
    packets = shaper.shape_payload(original)
    assert len(packets) >= 15
    assert any(p.is_chaff for p in packets)

    packed = shaper.pack_stream(packets)
    recovered = shaper.unpack_stream(packed)
    assert hashlib.sha256(recovered).hexdigest() == hashlib.sha256(original).hexdigest()


def test_mimicry_resistance_metrics_improve_over_unshaped_burst():
    profile = BUILTIN_TRAFFIC_PROFILES["aparat_hls_video"]
    shaper = AdaptiveTrafficShaper(profile, chaff_ratio=0.08, seed=77)
    packets = shaper.shape_payload(os.urandom(32_768))

    raw_sizes = [512] * 64
    raw_iats = [1.0] * 64
    shaped_sizes = [p.wire_size for p in packets]
    shaped_iats = [p.iat_ms for p in packets]

    metrics = evaluate_mimicry_resistance(raw_sizes, raw_iats, shaped_sizes, shaped_iats, profile)
    assert metrics["shaped_combined_jsd"] < metrics["raw_combined_jsd"]
    assert metrics["mimicry_score"] >= 75.0
    assert metrics["ml_evasion_improvement_pct"] > 50.0


@pytest.mark.asyncio
async def test_live_traffic_mimicry_loopback_end_to_end():
    out = await run_live_traffic_mimicry_test(
        profile_name="aparat_hls_video",
        payload_bytes=16384,
        sni="cdn.aparat.com",
    )
    assert out["passed"] is True
    assert out["integrity_ok"] is True
    assert out["ja4_audit"]["distinct_fingerprints"] == 3
    assert out["mimicry_metrics"]["mimicry_score"] >= 70.0


@pytest.mark.asyncio
async def test_mcp_tool_and_agent_sdk_traffic_mimicry():
    assert len(TOOLS_SCHEMA) >= 28
    server = KDNMCPServer()
    ja4_res = await server.dispatch_tool("kdn_traffic_mimicry", {"action": "ja4", "sni": "shaparak.ir"})
    assert ja4_res["distinct_fingerprints"] == 3

    prof_res = await server.dispatch_tool("kdn_traffic_mimicry", {"action": "profiles"})
    assert prof_res["count"] == 4
    assert "aparat_hls_video" in prof_res["profiles"]

    agent = AutonomousBlackoutAgent(mcp_server=server)
    res = await agent.verify_traffic_mimicry(profile="shaparak_api", payload_bytes=8192)
    assert res["passed"] is True
    assert res["integrity_ok"] is True


def test_cli_mimicry_test_json():
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["--json", "mimicry-test", "--profile", "voip_webrtc_media", "--payload-bytes", "8192"],
    )
    assert res.exit_code == 0, res.output
    assert '"passed": true' in res.output
    assert '"integrity_ok": true' in res.output


def test_gui_telemetry_runtime_mimicry_endpoint():
    client = TestClient(app)
    resp = client.post(
        "/api/v2/runtime/mimicry-test",
        json={"profile": "digikala_browsing", "payload_bytes": 12288, "sni": "static.digikala.com"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["integrity_ok"] is True
    assert data["events_published"] == 1
