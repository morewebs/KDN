"""Tests for Project KDN v2.63.0 Live Telemetry v3 Alert-to-Carrier Correlation & Diff Engine."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.gui.telemetry_diff import (
    TELEMETRY_DIFF_SCHEMA_VERSION,
    diff_telemetry_snapshots,
    parse_prometheus_exposition,
    run_preset_telemetry_diff,
)
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_version_and_mcp_cli_registration() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 63, 0)
    tool_names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_telemetry_diff" in tool_names
    assert len(tool_names) >= 83
    assert "telemetry-diff" in cli.commands
    assert len(cli.commands) >= 87


def test_prometheus_roundtrip_and_preset_escalation() -> None:
    res = run_preset_telemetry_diff(preset="iran-nin-2026-escalation", target_os="linux")
    assert res["ok"] is True
    assert res["schema_version"] == TELEMETRY_DIFF_SCHEMA_VERSION
    assert res["evidence_type"] == "preset_simulation_diff"
    assert res["verdict"] == "CRITICAL_BLACKOUT_ESCALATION"
    assert res["deltas"]["failover_switches"] == 4
    assert len(res["degraded_carriers"]) >= 2
    assert len(res["alert_correlations"]) >= 1
    assert len(res["diff_sha256"]) == 64
    assert "android-root" in res["os_commands"]["all_platforms"]
    assert "windows" in res["os_commands"]["all_platforms"]


def test_all_three_incident_presets() -> None:
    for preset in (
        "iran-nin-2026-escalation",
        "cellular-udp-throttle-storm",
        "multi-vector-dpi-middlebox",
    ):
        res = run_preset_telemetry_diff(preset=preset)
        assert res["ok"] is True
        assert res["preset"] == preset
        assert res["verdict"] in ("CRITICAL_BLACKOUT_ESCALATION", "ELEVATED_DPI_DEGRADATION")


def test_custom_live_prometheus_diff_and_nominal_case() -> None:
    baseline_prom = "\n".join(
        [
            "# HELP kdn_carrier_rtt_milliseconds Latest RTT",
            "# TYPE kdn_carrier_rtt_milliseconds gauge",
            'kdn_carrier_rtt_milliseconds{carrier="amneziawg-v2"} 95.0',
            'kdn_carrier_rtt_milliseconds{carrier="splithttp"} 110.0',
            "kdn_carrier_failover_switches_total 0",
            "kdn_incident_timeline_events_total 2",
        ]
    )
    incident_prom = "\n".join(
        [
            'kdn_carrier_rtt_milliseconds{carrier="amneziawg-v2"} 98.0',
            'kdn_carrier_rtt_milliseconds{carrier="splithttp"} 440.0',
            'kdn_dpi_faults_detected_total{asn="AS44244",fault_type="carrier_rst_storm"} 3',
            'kdn_incident_alerts_active{rule="carrier_rst_storm",severity="CRITICAL"} 1',
            "kdn_carrier_failover_switches_total 2",
            "kdn_incident_timeline_events_total 5",
        ]
    )
    parsed = parse_prometheus_exposition(incident_prom)
    assert parsed["carrier_rtt_ms"]["splithttp"] == 440.0
    assert parsed["failover_switches_total"] == 2

    diff = diff_telemetry_snapshots(baseline_prom, incident_prom, target_os="windows")
    assert diff["evidence_type"] == "live_telemetry_diff"
    assert diff["verdict"] == "CRITICAL_BLACKOUT_ESCALATION"
    assert "splithttp" in diff["degraded_carriers"]
    assert "amneziawg-v2" not in diff["degraded_carriers"]
    assert diff["alert_correlations"][0]["rule"] == "carrier_rst_storm"
    assert diff["alert_correlations"][0]["confidence"] == "HIGH"

    nominal = diff_telemetry_snapshots(baseline_prom, baseline_prom)
    assert nominal["verdict"] == "NOMINAL_STABLE"
    assert nominal["degraded_carriers"] == []


def test_cli_telemetry_diff_with_files(tmp_path: Path) -> None:
    b_file = tmp_path / "base.prom"
    i_file = tmp_path / "inc.prom"
    b_file.write_text('kdn_carrier_rtt_milliseconds{carrier="dns"} 150.0\nkdn_carrier_failover_switches_total 0\n', encoding="utf-8")
    i_file.write_text('kdn_carrier_rtt_milliseconds{carrier="dns"} 510.0\nkdn_carrier_failover_switches_total 3\n', encoding="utf-8")

    runner = CliRunner()
    out = runner.invoke(
        cli,
        ["telemetry-diff", "--baseline-file", str(b_file), "--incident-file", str(i_file), "--target-os", "android-root"],
    )
    assert out.exit_code == 0, out.output
    data = json.loads(out.output)
    assert data["evidence_type"] == "live_telemetry_diff"
    assert "dns" in data["degraded_carriers"]
    assert data["os_commands"]["target_os"] == "android-root"


def test_mcp_tool_dispatch() -> None:
    server = KDNMCPServer()
    res = asyncio.run(
        server.dispatch_tool(
            "kdn_telemetry_diff",
            {"mode": "preset_demo", "preset": "cellular-udp-throttle-storm", "target_os": "linux"},
        )
    )
    assert res["ok"] is True
    assert res["preset"] == "cellular-udp-throttle-storm"
    assert len(res["carrier_diffs"]) >= 2


def test_fastapi_route_and_supervised_section_12() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/telemetry-diff",
        json={"mode": "preset_demo", "preset": "iran-nin-2026-escalation", "target_os": "linux"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["ok"] is True
    assert body["verdict"] == "CRITICAL_BLACKOUT_ESCALATION"

    page = client.get("/supervised")
    assert page.status_code == 200
    assert "12. Live Telemetry v3 Alert-to-Carrier Correlation" in page.text
    assert "/api/v2/eval/telemetry-diff" in page.text
