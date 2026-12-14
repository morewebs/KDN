"""
Project KDN v2.52.0 — End-to-End Tests for Supervised Runtime Launcher & Workbench UI
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.supervised_launcher import (
    SupervisedRuntimeProfile,
    audit_profile_readiness,
    run_supervised_launch_selftest,
)


def test_supervised_profile_roundtrip_and_readiness(tmp_path: Path) -> None:
    prof = SupervisedRuntimeProfile.default_profile(target_os="android-root", listen_port=1085)
    pfile = tmp_path / "profile.json"
    pfile.write_text(json.dumps(prof.to_dict()), encoding="utf-8")

    loaded = SupervisedRuntimeProfile.from_json_file(pfile)
    assert loaded.profile_name == "kdn-diverse-3core"
    assert loaded.target_os == "android-root"
    assert loaded.listen_port == 1085
    assert len(loaded.endpoints) == 3

    audit = audit_profile_readiness(loaded)
    assert audit["total_endpoints"] == 3
    assert audit["unique_providers"] == 3
    assert audit["provider_diversity_ok"] is True


@pytest.mark.asyncio
async def test_supervised_launcher_live_crash_failover_and_field_summary() -> None:
    res = await run_supervised_launch_selftest(payload_bytes=4096, target_os="windows")
    assert res["ok"] is True
    assert res["passed"] is True
    assert res["socks5_sha256_ok"] is True
    assert res["http_connect_sha256_ok"] is True
    assert res["initial_active_endpoint"] != res["final_active_endpoint"]
    assert res["failover_retries"] >= 1
    summary = res["field_eval_summary"]
    assert summary["storage_backend"] == "sqlite_wal"
    assert summary["total_verified_outcomes"] >= 2
    assert len(summary["sha256"]) == 64
    assert res["os_plan"]["selected_os"] == "windows"


@pytest.mark.asyncio
async def test_v252_mcp_and_cli_integration() -> None:
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_supervised_launch" in names
    assert len(TOOLS_SCHEMA) >= 72

    server = KDNMCPServer()
    plan_res = await server.dispatch_tool(
        "kdn_supervised_launch",
        {"mode": "plan", "target_os": "linux", "listen_port": 1080},
    )
    assert plan_res["ok"] is True
    assert plan_res["readiness"]["provider_diversity_ok"] is True

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["up-supervised", "--mode", "plan", "--target-os", "android-root"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["os_plan"]["selected_os"] == "android-root"


def test_v252_gui_supervised_workbench_and_api() -> None:
    client = TestClient(app)

    r_root = client.get("/")
    assert r_root.status_code == 200
    assert "/supervised" in r_root.text
    assert f"v{__version__}" in r_root.text

    r_page = client.get("/supervised")
    assert r_page.status_code == 200
    assert "Supervised Runtime" in r_page.text
    assert "4-Phase Non-Stationary Censorship Drift Benchmark" in r_page.text

    r_state = client.get("/api/v2/runtime/workbench-state?target_os=linux")
    assert r_state.status_code == 200
    state = r_state.json()
    assert state["ok"] is True
    assert state["version"] == __version__
    assert "interop" in state and "os_plan" in state

    r_launch = client.post(
        "/api/v2/runtime/launch-supervised",
        json={"mode": "selftest", "target_os": "linux", "payload_bytes": 2048},
    )
    assert r_launch.status_code == 200
    ldata = r_launch.json()
    assert ldata["ok"] is True
    assert ldata["passed"] is True
