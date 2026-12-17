"""
Tests for Project KDN v4.0.0 — Autonomous Local-AI Blackout Drill Runner &
End-to-End MCP Playbook Harness.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import V400_TOOL_NAMES, V400_TOOLS_SCHEMA
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v400_blackout_drill_runner import (
    VALID_DRILL_SCENARIOS,
    build_os_cutover_and_rollback_plan,
    run_v400_blackout_drill_async,
    seal_v400_drill_transcript,
    verify_v400_drill_transcript,
)


@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", VALID_DRILL_SCENARIOS)
async def test_v400_all_4_scenarios_pass_end_to_end(scenario: str) -> None:
    res = await run_v400_blackout_drill_async(
        scenario=scenario,
        target_os="linux",
        autonomy_mode="dry_run",
    )
    assert res["ok"] is True
    assert res["version"] == "4.0.0"
    assert res["verdict"] == "DRILL_PASSED"
    assert res["readiness_score"] == 100.0
    assert res["stages_passed"] == 6
    assert res["total_stages"] == 6
    assert res["transcript_verification"]["ok"] is True
    assert res["mcp_well_known"]["total_mcp_tools"] == len(TOOLS_SCHEMA)
    assert scenario in res["markdown_report"]


@pytest.mark.asyncio
async def test_v400_graduated_autonomy_guardrails() -> None:
    # Supervised without approval -> pauses at AWAITING_OPERATOR_APPROVAL
    sup_wait = await run_v400_blackout_drill_async(
        scenario="iran-phased-nin-blackout-drill",
        target_os="windows",
        autonomy_mode="supervised",
        approve_high_risk=False,
    )
    assert sup_wait["ok"] is True
    assert sup_wait["verdict"] == "READY_AWAITING_APPROVAL"
    assert sup_wait["stages"][-1]["status"] == "AWAITING_OPERATOR_APPROVAL"

    # Supervised with approval -> APPROVED_EXECUTED
    sup_ok = await run_v400_blackout_drill_async(
        scenario="iran-phased-nin-blackout-drill",
        target_os="windows",
        autonomy_mode="supervised",
        approve_high_risk=True,
    )
    assert sup_ok["ok"] is True
    assert sup_ok["verdict"] == "DRILL_PASSED"
    assert sup_ok["stages"][-1]["status"] == "APPROVED_EXECUTED"

    # Autonomous -> AUTONOMOUS_READY
    auto = await run_v400_blackout_drill_async(
        scenario="total-rf-airgap-mesh-drill",
        target_os="android-root",
        autonomy_mode="autonomous",
    )
    assert auto["ok"] is True
    assert auto["verdict"] == "DRILL_PASSED"
    assert auto["stages"][-1]["status"] == "AUTONOMOUS_READY"


def test_v400_transcript_hmac_seal_and_tamper_rejection() -> None:
    records = [
        {"seq": 1, "stage_id": "pre_blackout_canary", "ok": True},
        {"seq": 2, "stage_id": "dpi_desync_packager", "ok": True},
    ]
    sealed = seal_v400_drill_transcript(records)
    check = verify_v400_drill_transcript(sealed["jsonl"], sealed["hmac_sha256"])
    assert check["ok"] is True
    assert check["signature_valid"] is True
    assert check["parsed_records"] == 2

    tampered_jsonl = sealed["jsonl"].replace('"ok":true', '"ok":false', 1)
    tampered_check = verify_v400_drill_transcript(tampered_jsonl, sealed["hmac_sha256"])
    assert tampered_check["ok"] is False
    assert tampered_check["signature_valid"] is False


@pytest.mark.parametrize("target_os", ["windows", "linux", "android-root"])
def test_v400_os_cutover_and_rollback_plans(target_os: str) -> None:
    plan = build_os_cutover_and_rollback_plan(target_os, "pq-clienthello-multisplit")
    assert plan["target_os"] == target_os
    assert len(plan["cutover_commands"]) >= 3
    assert len(plan["rollback_commands"]) >= 2


def test_v400_fastapi_route_and_supervised_section_59() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/v400-blackout-drill",
        json={
            "scenario": "russia-tspu-pq-dpi-drill",
            "target_os": "windows",
            "autonomy_mode": "dry_run",
        },
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["version"] == "4.0.0"
    assert body["transcript_verification"]["ok"] is True

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v400-blackout-drill" in r_ui.text
    assert "runV400BlackoutDrill()" in r_ui.text
    assert f"v{__version__}" in r_ui.text


@pytest.mark.asyncio
async def test_v400_mcp_tool_130_dispatch() -> None:
    assert V400_TOOL_NAMES == ("kdn_v400_blackout_drill",)
    assert len(V400_TOOLS_SCHEMA) == 1

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_v400_blackout_drill",
        {
            "scenario": "cellular-udp-throttle-sni-lockdown-drill",
            "target_os": "android-root",
            "autonomy_mode": "supervised",
            "approve_high_risk": True,
        },
    )
    assert res["ok"] is True
    assert res["verdict"] == "DRILL_PASSED"
    assert res["target_os"] == "android-root"


def test_v400_cli_subcommand_134() -> None:
    runner = CliRunner()
    out = runner.invoke(
        cli,
        [
            "v400-blackout-drill",
            "--scenario",
            "iran-phased-nin-blackout-drill",
            "--target-os",
            "linux",
            "--autonomy-mode",
            "autonomous",
        ],
    )
    assert out.exit_code == 0, out.output
    parsed = json.loads(out.output)
    assert parsed["ok"] is True
    assert parsed["verdict"] == "DRILL_PASSED"
    assert parsed["stages_passed"] == 6
