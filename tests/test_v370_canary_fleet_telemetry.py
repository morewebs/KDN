"""
Tests for Project KDN v3.7.0 — Live Telemetry v3 Canary Fleet Aggregator &
Multi-Node Quorum Alerting Engine.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.gui.v370_canary_fleet_telemetry import (
    anonymize_ip,
    run_v370_canary_fleet_telemetry,
    run_v370_canary_fleet_telemetry_async,
)
from kdn.mcp import V370_TOOL_NAMES, V370_TOOLS_SCHEMA
from kdn.mcp.server import KDNMCPServer


def test_v370_privacy_ip_anonymization_and_pii_stripping() -> None:
    assert anonymize_ip("5.160.42.119") == "5.160.42.0"
    assert anonymize_ip("2a01:5ec0:9812:4432::19") == "2a01:5ec0:9812::/48"

    res = run_v370_canary_fleet_telemetry(
        profile="iran-multi-asn-cascade",
        run_live_canary_probe=False,
    )
    assert res["ok"] is True
    assert res["version"] == "3.7.0"
    assert res["privacy_audit"]["pii_stripped"] is True
    assert res["privacy_audit"]["raw_ip_retention"] is False
    assert res["privacy_audit"]["sanitized_fields_total"] >= 5

    serialized = json.dumps(res)
    # Raw host IPs, hostnames, and MAC addresses must never leak
    assert "5.160.42.119" not in serialized
    assert "2.177.91.203" not in serialized
    assert "pixel8-root-su" not in serialized
    assert "AA:BB:CC:DD:EE:01" not in serialized
    assert "5.160.42.0" in serialized
    assert "2.177.91.0" in serialized


@pytest.mark.parametrize(
    "profile,expected_quorum",
    [
        ("iran-multi-asn-cascade", "FLEET_RED_NATIONWIDE_CASCADE"),
        ("localized-mobile-evening-throttle", "FLEET_AMBER_LOCALIZED_DISRUPTION"),
        ("nominal-baseline", "FLEET_GREEN_NOMINAL"),
    ],
)
def test_v370_preset_fleet_quorum_profiles(profile: str, expected_quorum: str) -> None:
    res = run_v370_canary_fleet_telemetry(
        profile=profile,
        run_live_canary_probe=False,
    )
    assert res["quorum_status"] == expected_quorum
    assert res["quorum_summary"]["node_count"] >= 3
    assert res["quorum_summary"]["distinct_asns"] >= 3


def test_v370_custom_fleet_ingest_and_low_battery_alert() -> None:
    custom_reports = [
        {
            "node_id": "and-custom-01",
            "platform": "android-root",
            "asn": "AS197207",
            "isp": "MCI",
            "client_ip": "198.51.100.77",
            "imsi": "432110000000001",
            "battery_pct": 14,
            "last_canary": {
                "severity": "RED_PRE_BLACKOUT_IMMINENT",
                "composite_blackout_score": 92,
                "ipv6_drop_pct": 98.5,
                "sinkhole_hits": 3,
                "auto_staged_ed25519": True,
            },
            "last_mesh_handoff": {"triggered": True, "peers_reached": 4},
        },
        {
            "node_id": "win-custom-02",
            "platform": "windows",
            "asn": "AS58224",
            "isp": "TCI",
            "client_ip": "203.0.113.42",
            "last_canary": {
                "severity": "RED_PRE_BLACKOUT_IMMINENT",
                "composite_blackout_score": 88,
                "ipv6_drop_pct": 97.0,
                "sinkhole_hits": 3,
                "auto_staged_ed25519": True,
            },
            "last_mesh_handoff": {"triggered": True, "peers_reached": 3},
        },
    ]
    res = run_v370_canary_fleet_telemetry(
        fleet_reports=custom_reports,
        battery_alert_pct=20,
        run_live_canary_probe=False,
    )
    assert res["profile"] == "custom-fleet-ingest"
    assert res["quorum_status"] == "FLEET_RED_NATIONWIDE_CASCADE"
    assert res["quorum_summary"]["mesh_handoffs_total"] == 2
    alert_names = {a["alertname"] for a in res["firing_alerts"]}
    assert "KDNPreBlackoutQuorumRed" in alert_names
    assert "KDNAndroidWatchdogLowBattery" in alert_names
    assert "432110000000001" not in json.dumps(res)


def test_v370_prometheus_and_otlp_export_formats() -> None:
    res = run_v370_canary_fleet_telemetry(
        profile="iran-multi-asn-cascade",
        run_live_canary_probe=True,
    )
    assert res["live_canary_probe_attached"] is True
    prom = res["prometheus_metrics_text"]
    assert "kdn_v370_fleet_quorum_severity" in prom
    assert "kdn_v370_fleet_ipv6_drop_ratio" in prom
    assert "kdn_v370_node_blackout_score" in prom
    assert "kdn_v370_privacy_sanitized_fields_total" in prom

    otlp = res["otlp_metrics_payload"]
    assert "resourceMetrics" in otlp
    scope_metrics = otlp["resourceMetrics"][0]["scopeMetrics"][0]["metrics"]
    metric_names = {m["name"] for m in scope_metrics}
    assert {
        "kdn.fleet.quorum.severity",
        "kdn.fleet.composite_score.avg",
        "kdn.fleet.ipv6_drop.pct",
        "kdn.fleet.mesh_handoffs",
    }.issubset(metric_names)


def test_v370_fastapi_routes_and_supervised_section_56() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/v370-canary-fleet-telemetry",
        json={
            "profile": "localized-mobile-evening-throttle",
            "quorum_threshold": 0.5,
            "run_live_canary_probe": False,
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["quorum_status"] == "FLEET_AMBER_LOCALIZED_DISRUPTION"
    assert len(body["rolling_history"]) >= 1

    r_prom = client.get("/api/v2/eval/v370-canary-fleet-telemetry/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v370_fleet_quorum_severity" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v370-canary-fleet-telemetry" in r_ui.text
    assert "runV370CanaryFleetTelemetry()" in r_ui.text
    assert f"v{__version__}" in r_ui.text


@pytest.mark.asyncio
async def test_v370_mcp_tool_127_dispatch() -> None:
    assert V370_TOOL_NAMES == ("kdn_v370_canary_fleet_telemetry",)
    assert len(V370_TOOLS_SCHEMA) == 1

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_v370_canary_fleet_telemetry",
        {"profile": "nominal-baseline", "run_live_canary_probe": False},
    )
    assert res["ok"] is True
    assert res["quorum_status"] == "FLEET_GREEN_NOMINAL"


def test_v370_cli_subcommand_131() -> None:
    runner = CliRunner()
    out = runner.invoke(
        cli,
        [
            "v370-canary-fleet-telemetry",
            "--profile",
            "iran-multi-asn-cascade",
            "--no-live-probe",
        ],
    )
    assert out.exit_code == 0, out.output
    parsed = json.loads(out.output)
    assert parsed["quorum_status"] == "FLEET_RED_NATIONWIDE_CASCADE"

    out_prom = runner.invoke(
        cli,
        [
            "v370-canary-fleet-telemetry",
            "--profile",
            "nominal-baseline",
            "--no-live-probe",
            "--prometheus-only",
        ],
    )
    assert out_prom.exit_code == 0, out_prom.output
    assert "kdn_v370_fleet_quorum_severity" in out_prom.output
