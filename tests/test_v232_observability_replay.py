"""
Project KDN v2.32.0 — Real-Time Censorship Incident Replay & PCAP-Free Live
Telemetry Exporter (Prometheus 0.0.4 + OpenTelemetry OTLP/JSON + JSONL Replay)
Test Suite.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui import (
    INCIDENT_PRESETS,
    OBSERVABILITY_SCHEMA_VERSION,
    BlackoutAlertEngine,
    IncidentReplayEngine,
    IncidentTimelineRecorder,
    OTLPJsonExporter,
    PrometheusMetricsExporter,
    app,
    build_observability_platform_plan,
    generate_preset_incident_timeline,
    redact_secrets,
    run_live_observability_replay_test,
    run_observability_plan,
)
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_secret_redaction_and_signed_jsonl_roundtrip() -> None:
    rec = generate_preset_incident_timeline("iran-nin-2026-escalation")
    key = b"test-hmac-key-v232"
    blob = rec.export_jsonl(hmac_key=key)

    # Secret field inside preset details must be redacted
    assert "ephemeral-secret-123" not in blob
    assert "[REDACTED]" in blob

    events, meta = IncidentTimelineRecorder.import_jsonl(blob, hmac_key=key)
    assert len(events) == len(rec.events)
    assert meta["hmac_present"] is True
    assert meta["hmac_verified"] is True

    # Tampered JSONL must fail HMAC verification
    tampered = blob.replace("AS44244", "AS99999", 1)
    with pytest.raises(ValueError, match="HMAC-SHA256 verification failed"):
        IncidentTimelineRecorder.import_jsonl(tampered, hmac_key=key)

    nested = redact_secrets({"psk": "abc", "nested": {"private_key": "xyz", "ok": 42}})
    assert nested["psk"] == "[REDACTED]"
    assert nested["nested"]["private_key"] == "[REDACTED]"
    assert nested["nested"]["ok"] == 42


def test_prometheus_text_exposition_and_alert_engine() -> None:
    rec = generate_preset_incident_timeline("iran-nin-2026-escalation")
    alerts = BlackoutAlertEngine().evaluate(rec.events, carrier_switches=3)
    rules = {a.rule for a in alerts}
    assert "rtt_spike" in rules
    assert "dns_sinkhole_storm" in rules
    assert "dpi_rst_burst" in rules
    assert "carrier_flap" in rules

    prom = PrometheusMetricsExporter().render(
        uptime_sec=12.5,
        ops_by_kind={"observability_replay": 2},
        carrier_switches=3,
        events=rec.events,
        alerts=alerts,
    )
    assert "# TYPE kdn_engine_info gauge" in prom
    assert f'version="{kdn.__version__}"' in prom
    assert "kdn_dns_sinkhole_blocks_total{sinkhole_ip=\"10.10.34.34\"} 1" in prom
    assert "kdn_incident_alerts_active{" in prom


def test_otlp_json_2026_correlated_log_events_and_spans() -> None:
    rec = generate_preset_incident_timeline("multi-vector-dpi-middlebox")
    alerts = BlackoutAlertEngine().evaluate(rec.events)
    bundle = OTLPJsonExporter().export_bundle(events=rec.events, alerts=alerts, uptime_sec=5.0)

    assert bundle["otlp_schema"] == "1.3.0-2026-log-events"
    log_records = bundle["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
    spans = bundle["resourceSpans"][0]["scopeSpans"][0]["spans"]
    assert len(log_records) == len(rec.events)
    assert len(spans) == len(rec.events)
    # Every log record correlates to its span via traceId + spanId
    assert log_records[0]["traceId"] == spans[0]["traceId"]
    assert log_records[0]["spanId"] == spans[0]["spanId"]
    assert log_records[0]["eventName"].startswith("kdn.incident.")


def test_incident_replay_all_presets_and_platform_plans() -> None:
    assert OBSERVABILITY_SCHEMA_VERSION == "2.32.0"
    engine = IncidentReplayEngine()
    for preset in INCIDENT_PRESETS:
        rec = generate_preset_incident_timeline(preset)
        res = engine.replay_events(rec.events, target_os="linux", preset_name=preset)
        assert res["passed"] is True
        assert res["events_replayed"] == len(rec.events)
        assert res["transitions_triggered"] >= 1
        assert res["jsonl_integrity"]["hmac_verified"] is True

    plan = build_observability_platform_plan(target_os="android-root", bind_port=7337)
    assert any("netsh advfirewall" in c for c in plan["windows"])
    assert any("nft add rule" in c for c in plan["linux"])
    assert any("adb forward tcp:7337 tcp:7337" in c for c in plan["android_root"])

    with pytest.raises(ValueError, match="Unknown incident preset"):
        run_observability_plan(preset="nonexistent-preset")


@pytest.mark.asyncio
async def test_live_observability_replay_with_sse_bus() -> None:
    bus = FailoverEventBus()
    res = await run_live_observability_replay_test(
        preset="cellular-udp-throttle-storm",
        target_os="windows",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["events_published"] == 1
    assert res["policy_handoff"]["changed"] is True
    assert any(a["rule"] == "packet_loss_surge" for a in res["alerts"])


def test_policy_controller_incident_replay_completed_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="linux"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "incident_replay_completed",
            source="incident_replay",
            details={
                "preset": "iran-nin-2026-escalation",
                "events_replayed": 6,
                "alerts_fired": 4,
                "passed": True,
            },
        ),
        now_ts=1765680500.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["observability_replay_preset"] == "iran-nin-2026-escalation"
    assert c["observability_events_replayed"] == 6
    assert c["observability_alerts_fired"] == 4
    assert c["observability_replay_passed"] is True


@pytest.mark.asyncio
async def test_v232_mcp_sdk_telemetry_metrics_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 32, 0)
    assert len(TOOLS_SCHEMA) >= 52
    assert any(t["name"] == "kdn_observability_replay" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_observability_replay",
        {"mode": "plan", "preset": "iran-nin-2026-escalation", "target_os": "windows"},
    )
    assert mcp_res["passed"] is True

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_observability_replay(
        mode="live_test", preset="multi-vector-dpi-middlebox", target_os="android-root"
    )
    assert sdk_res["passed"] is True

    client = TestClient(app)
    rep = client.post(
        "/api/v2/observability/replay",
        json={"mode": "live_test", "preset": "iran-nin-2026-escalation", "target_os": "linux"},
    )
    assert rep.status_code == 200
    assert rep.json()["passed"] is True

    prom_root = client.get("/metrics")
    assert prom_root.status_code == 200
    assert "kdn_engine_info" in prom_root.text

    prom_v2 = client.get("/api/v2/observability/metrics")
    assert prom_v2.status_code == 200
    assert "kdn_engine_uptime_seconds" in prom_v2.text

    otlp = client.get("/api/v2/observability/otlp")
    assert otlp.status_code == 200
    assert otlp.json()["otlp_schema"] == "1.3.0-2026-log-events"

    hist = client.get("/api/v2/observability/history?limit=5")
    assert hist.status_code == 200
    assert hist.json()["count"] >= 1

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runObsReplayBtn" in html


def test_v232_cli_observability() -> None:
    runner = CliRunner()
    plan_res = runner.invoke(
        cli,
        ["--json", "observability", "--mode", "plan", "--preset", "iran-nin-2026-escalation", "--os", "windows"],
    )
    assert plan_res.exit_code == 0, plan_res.output
    assert json.loads(plan_res.output)["passed"] is True

    live_res = runner.invoke(
        cli,
        ["--json", "observability", "--mode", "live-test", "--preset", "cellular-udp-throttle-storm"],
    )
    assert live_res.exit_code == 0, live_res.output
    data = json.loads(live_res.output)
    assert data["passed"] is True
    assert data["events_replayed"] == 4
