"""Tests for Project KDN v2.12.0 Live Xray-core / sing-box Process Supervisor & Sidecar Failover Bridge."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.carriers.sidecar_supervisor import (
    SidecarProcessSupervisor,
    SidecarSupervisorConfig,
    build_platform_lifecycle_plan,
    build_rotation_ladder,
    detect_sidecar_binary,
    run_live_sidecar_supervisor_test,
    run_sidecar_supervisor_scenario,
)
from kdn.carriers.xray_bridge import SidecarProfile
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.live_runtime import FailoverEventBus


def test_version_and_rotation_ladder_non_empty_snis():
    ver = tuple(int(x) for x in kdn.__version__.split(".")[:3])
    assert ver >= (2, 12, 0)

    ladder = build_rotation_ladder(SidecarProfile(mode="reality-xhttp", sni="www.microsoft.com"))
    assert len(ladder) == 4
    assert ladder[0].mode == "reality-xhttp"
    assert ladder[1].xhttp_mode == "auto"
    assert ladder[2].mode == "reality-vision"
    assert ladder[3].mode == "singbox-reality"
    # Every stage must maintain a non-empty donor SNI (avoiding empty-SNI detection)
    assert all(p.sni and " " not in p.sni for p in ladder)
    assert len({p.sni for p in ladder}) >= 3


def test_platform_detection_and_lifecycle_plans():
    for plat in ("windows", "linux", "android"):
        det = detect_sidecar_binary(engine="xray", platform_target=plat)
        assert det["platform"] == plat
        assert det["engine"] == "xray"
        assert det["launch_command"]
        assert det["stop_command"]

        plan = build_platform_lifecycle_plan(
            engine="sing-box",
            config_path="singbox_client.json",
            socks_port=10808,
            http_port=10809,
            fallback_carrier="fakehttp",
            platform_target=plat,
        )
        assert plan["platform"] == plat
        assert "fakehttp" in plan["failover_cmd"]
        if plat == "android":
            assert "su -c" in plan["start_cmd"]
            assert "android-netd" in plan["routing_hook"]
        elif plat == "windows":
            assert "taskkill" in plan["stop_cmd"]
        else:
            assert "tproxy" in plan["routing_hook"]


def test_atomic_config_materialization_and_backoff(tmp_path: Path):
    cfg = SidecarSupervisorConfig(
        engine="xray",
        config_dir=str(tmp_path),
        backoff_base_sec=1.0,
        backoff_max_sec=4.0,
        seed="unit-test-seed",
    )
    sup = SidecarProcessSupervisor(config=cfg)
    bundle, cfg_file = sup.materialize_config()
    assert cfg_file.exists()
    assert cfg_file.name == "xray_client.json"
    parsed = json.loads(cfg_file.read_text(encoding="utf-8"))
    assert "outbounds" in parsed
    assert bundle.vless_uri.startswith("vless://")

    # Verify exponential backoff cap
    assert sup.compute_backoff_sec() == 1.0
    sup.restarts = 1
    assert sup.compute_backoff_sec() == 2.0
    sup.restarts = 2
    assert sup.compute_backoff_sec() == 4.0
    sup.restarts = 5
    assert sup.compute_backoff_sec() == 4.0


@pytest.mark.parametrize(
    "scenario,expected_state,expected_fallback",
    [
        ("dpi-xhttp-rotation-and-failover", "FAILED_OVER", True),
        ("crash-recovery-backoff", "HEALTHY", False),
        ("singbox-urltest-failover", "HEALTHY", False),
    ],
)
def test_sidecar_supervisor_deterministic_scenarios(
    scenario: str,
    expected_state: str,
    expected_fallback: bool,
):
    bus = FailoverEventBus(maxlen=50)
    out = run_sidecar_supervisor_scenario(
        scenario=scenario,
        platform_target="linux",
        event_bus=bus,
    )
    assert out["passed"] is True
    assert out["final_snapshot"]["state"] == expected_state
    assert out["final_snapshot"]["fallback_active"] is expected_fallback
    assert len(bus.recent(20)) >= 3


def test_live_sidecar_supervisor_loopback_and_kdn_failover():
    bus = FailoverEventBus(maxlen=100)
    out = asyncio.run(run_live_sidecar_supervisor_test(payload_bytes=512, event_bus=bus))
    assert out["passed"] is True
    assert out["phase1_initial_probe"]["action"] == "healthy"
    assert out["phase2_rotation_recovery"]["rotation_tick"] == "rotated_and_restarted"
    assert out["phase2_rotation_recovery"]["recovered_tick"] == "healthy"
    assert out["phase3_kdn_failover"]["action"] == "failed_over_to_kdn"
    assert out["phase3_kdn_failover"]["fallback_result"]["live_encrypted_roundtrip"] is True
    assert "SIDECAR_ROTATED" in out["event_types"]
    assert "SIDECAR_FAILED_OVER" in out["event_types"]
    assert any(ev["event_type"] == "SIDECAR_FAILED_OVER" for ev in bus.recent(30))


def test_cli_mcp_sdk_and_telemetry_v212_wiring():
    # 1. MCP Tool Registration & Execution
    server = KDNMCPServer()
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_sidecar_supervise" in tool_names
    assert len(tool_names) >= 32

    mcp_res = asyncio.run(
        server.dispatch_tool("kdn_sidecar_supervise", {"action": "scenario", "scenario": "crash-recovery-backoff"})
    )
    assert mcp_res["passed"] is True
    assert mcp_res["final_snapshot"]["state"] == "HEALTHY"

    # 2. CLI Subcommand
    runner = CliRunner()
    cli_plan = runner.invoke(cli, ["--json", "sidecar-supervise", "--mode", "plan", "--target-os", "android"])
    assert cli_plan.exit_code == 0, cli_plan.output
    plan_data = json.loads(cli_plan.output)
    assert plan_data["binary"]["platform"] == "android"
    assert "su -c" in plan_data["lifecycle_plan"]["start_cmd"]

    cli_live = runner.invoke(cli, ["--json", "sidecar-supervise", "--mode", "live", "--payload-bytes", "256"])
    assert cli_live.exit_code == 0, cli_live.output
    live_data = json.loads(cli_live.output)
    assert live_data["passed"] is True

    # 3. Agent SDK Helper
    agent = AutonomousBlackoutAgent()
    sdk_res = asyncio.run(agent.supervise_sidecar(action="detect_and_plan", engine="sing-box", platform_target="windows"))
    assert sdk_res["binary"]["engine"] == "sing-box"
    assert sdk_res["lifecycle_plan"]["platform"] == "windows"

    # 4. Telemetry v3 FastAPI Route
    client = TestClient(app)
    resp = client.post(
        "/api/v2/runtime/sidecar-supervise",
        json={"mode": "live_test", "payload_bytes": 256, "platform_target": "linux"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["final_snapshot"]["fallback_active"] is True
