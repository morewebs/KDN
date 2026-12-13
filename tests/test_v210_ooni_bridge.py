"""Tests for Project KDN v2.10.0 — Pluggable Censorship Telemetry & OONI / CSV / KDN Bundle Bridge."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.diagnostic_bundle import collect_diagnostic_bundle, export_diagnostic_archive
from kdn.probe.ooni_bridge import (
    CensorshipIntelligenceEngine,
    generate_sample_ooni_dataset,
    normalize_ooni_record,
    parse_csv_measurements,
    parse_kdn_diagnostic_bundle,
    parse_ooni_jsonl,
    run_ooni_bridge_selftest,
)
from kdn.router.live_runtime import FailoverEventBus


def test_version_bumped_to_210() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (2, 10, 0)


def test_ooni_blocking_type_trap_and_iran_sinkhole_detection() -> None:
    # OONI blocking=False (bool) vs blocking="dns" (str) with 10.10.34.34 sinkhole
    open_rec = {
        "measurement_start_time": "2026-12-12 10:00:00",
        "probe_cc": "IR",
        "probe_asn": "AS44244",
        "test_name": "web_connectivity",
        "input": "https://cdn.aparat.com/video",
        "resolver_ip": "178.22.122.100",
        "test_keys": {
            "blocking": False,
            "accessible": True,
            "dns_consistency": "consistent",
            "queries": [{"hostname": "cdn.aparat.com", "answers": [{"ipv4": "185.147.178.1"}]}],
        },
    }
    obs_open = normalize_ooni_record(open_rec)
    assert obs_open.accessible is True
    assert obs_open.blocking_type == "none"
    assert obs_open.raw_blocking == "false"
    assert obs_open.is_domestic_target is True

    sinkhole_rec = {
        "measurement_start_time": "2026-12-12 10:05:00",
        "probe_cc": "IR",
        "probe_asn": "44244",
        "test_name": "web_connectivity",
        "input": "https://signal.org/",
        "resolver_ip": "5.200.200.200",
        "test_keys": {
            "blocking": "dns",
            "accessible": False,
            "dns_consistency": "inconsistent",
            "queries": [{"hostname": "signal.org", "answers": [{"ipv4": "10.10.34.34"}]}],
        },
    }
    obs_sink = normalize_ooni_record(sinkhole_rec)
    assert obs_sink.asn == "AS44244"
    assert obs_sink.accessible is False
    assert obs_sink.blocking_type == "dns_sinkhole"
    assert obs_sink.sinkhole_ips == ["10.10.34.34"]


def test_parse_ooni_jsonl_and_temporal_escalation_correlation() -> None:
    jsonl = generate_sample_ooni_dataset("iran-multi-asn")
    obs = parse_ooni_jsonl(jsonl)
    assert len(obs) >= 12

    engine = CensorshipIntelligenceEngine()
    engine.add_observations(obs)
    bus = FailoverEventBus()
    report = engine.correlate_by_asn(event_bus=bus)

    assert report["asns_analyzed"] == 3
    assert "AS44244" in report["escalating_asns"]
    assert "10.10.34.34" in report["global_sinkhole_ips"]
    assert "10.10.34.35" in report["global_sinkhole_ips"]
    assert "10.10.34.36" in report["global_sinkhole_ips"]

    # Irancell: clean resolver 178.22.122.100 ranked ahead of poisoned 5.200.200.200
    irancell = report["asn_reports"]["AS44244"]
    assert irancell["isp_name"].startswith("Irancell")
    assert irancell["temporal_drift"]["trend"] == "escalating"
    assert irancell["surviving_resolvers"][0]["resolver_ip"] == "178.22.122.100"
    assert irancell["surviving_resolvers"][0]["recommended"] is True
    assert irancell["bypass_profile"]["detected_regime"] == "SNI_DPI_FILTERED"

    # MCI: NIN intranet-only blackout -> FakeHTTP primary + DNS backup
    mci = report["asn_reports"]["AS197207"]
    assert mci["bypass_profile"]["detected_regime"] == "NIN_INTRANET_ONLY"
    assert mci["bypass_profile"]["primary_carrier"] == "fakehttp"
    assert mci["bypass_profile"]["backup_carrier"] == "dns"
    assert "shaparak.ir" in mci["bypass_profile"]["recommended_sni_candidates"]

    # Event bus received OONI_INTEL_CORRELATED
    assert bus.published_count >= 1
    assert any(ev.get("event_type") == "OONI_INTEL_CORRELATED" for ev in bus.recent(10))


def test_csv_and_kdn_bundle_archive_ingestion(tmp_path: Path) -> None:
    csv_text = "\n".join(
        [
            "timestamp,asn,cc,target,dns_ok,tcp_ok,tls_ok,http_ok,blocking,resolver_ip,rtt_ms,sinkhole_ip",
            "2026-12-12 12:00:00,AS31549,IR,https://cdn.aparat.com,true,true,true,true,false,178.22.122.100,15.2,",
            "2026-12-12 12:05:00,AS31549,IR,https://github.com,true,true,false,false,tls_sni_dpi,178.22.122.100,45.0,",
        ]
    )
    csv_path = tmp_path / "field_probes.csv"
    csv_path.write_text(csv_text, encoding="utf-8")

    csv_obs = parse_csv_measurements(csv_path)
    assert len(csv_obs) == 2
    assert csv_obs[0].accessible is True
    assert csv_obs[1].blocking_type == "tls_sni_dpi"

    import asyncio

    bundle = asyncio.run(collect_diagnostic_bundle(simulate_regime="DNS_ONLY_SURVIVAL"))
    archive_path = tmp_path / "diag.tar.gz"
    export_diagnostic_archive(bundle, archive_path)

    bundle_obs = parse_kdn_diagnostic_bundle(archive_path, default_asn="AS57218")
    assert len(bundle_obs) == 2
    assert bundle_obs[0].asn == "AS57218"
    assert bundle_obs[0].source == "kdn_bundle"


@pytest.mark.asyncio
async def test_ooni_bridge_selftest_and_mcp_sdk() -> None:
    res = await run_ooni_bridge_selftest()
    assert res["passed"] is True
    assert res["asns_analyzed"] >= 4
    assert res["ingested_counts"]["kdn_diagnostic_bundle"] == 2

    # MCP server schema & dispatch (30th tool)
    assert len(TOOLS_SCHEMA) >= 30
    assert any(t["name"] == "kdn_ooni_ingest" for t in TOOLS_SCHEMA)

    mcp = KDNMCPServer()
    sample_res = await mcp.dispatch_tool(
        "kdn_ooni_ingest",
        {"action": "ingest_sample", "scenario": "mci-nin-blackout", "asn_filter": "AS197207"},
    )
    assert sample_res["asns_analyzed"] == 1
    assert "AS197207" in sample_res["asn_reports"]

    # Agent SDK wrapper
    agent = AutonomousBlackoutAgent(mcp_server=mcp)
    sdk_res = await agent.correlate_censorship_intel(action="selftest")
    assert sdk_res["passed"] is True


def test_cli_ooni_ingest_and_telemetry_api() -> None:
    runner = CliRunner()
    res = runner.invoke(cli, ["--json", "ooni-ingest", "--selftest"])
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["passed"] is True
    assert data["asns_analyzed"] >= 4

    client = TestClient(app)
    resp = client.post("/api/v2/runtime/ooni-ingest", json={"scenario": "iran-multi-asn"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert "AS44244" in body["asn_profiles"]
    assert "AS197207" in body["asn_profiles"]
