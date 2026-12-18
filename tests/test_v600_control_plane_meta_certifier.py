"""
Tests for Project KDN v6.0.0 — Autonomous Blackout Control-Plane Meta-Certifier
& SLSA/in-toto Release Attestation Gate.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import TOOLS_SCHEMA, AutonomousBlackoutAgent, KDNMCPServer
from kdn.probe.v600_control_plane_meta_certifier import (
    REQUIRED_OS_TARGETS,
    REQUIRED_STAGES,
    run_v600_control_plane_meta_certifier,
    verify_v600_release_attestation,
)


def test_v600_meta_certifier_end_to_end_and_slsa_gates() -> None:
    assert tuple(int(x) for x in __version__.split(".")[:2]) >= (6, 0)

    res = run_v600_control_plane_meta_certifier(
        cutover_epoch=9,
        revocation_epoch=5,
        target_asn="AS197207-MCI",
        carrier_plan="vaydns-tcp53-fallback+xhttp-dual",
        simulate_optical_jam=True,
    )

    assert res["ok"] is True
    assert res["release_verdict"] == "GO"
    assert set(res["stages"].keys()) == set(REQUIRED_STAGES)
    assert all(st["ok"] is True for st in res["stages"].values())
    assert set(res["certified_os_targets"]) == set(REQUIRED_OS_TARGETS)
    assert res["carrier_resilience"]["cascade_resilient"] is True

    # Offline SLSA/in-toto DSSE verification
    env = res["slsa_in_toto_envelope"]["envelope"]
    pub_hex = res["slsa_in_toto_envelope"]["pubkey_hex"]
    verified = verify_v600_release_attestation(env, expected_pubkey_hex=pub_hex)
    assert verified["verified"] is True
    assert verified["verdict"] == "GO"
    assert verified["subject_count"] == 7  # 4 stages + 3 OS watchdog bundles

    # All 5 fail-closed adversarial release gates blocked
    gates = res["security_gates"]
    assert gates["all_blocked"] is True
    assert gates["blocked_count"] == 5
    for gate_name in (
        "TAMPERED_SLSA_ENVELOPE_REJECTED",
        "MISSING_STAGE_QUORUM_GATE_BLOCKED",
        "EPOCH_ROLLBACK_REPLAY_BLOCKED",
        "BLACKOUT_CASCADE_CARRIER_GAP_BLOCKED",
        "CROSS_OS_PARITY_GAP_BLOCKED",
    ):
        assert gates["gates"][gate_name]["blocked"] is True

    prom = res["prometheus_metrics"]
    assert "kdn_v600_release_go 1" in prom
    assert "kdn_v600_stages_passed_total 4" in prom
    assert "kdn_v600_meta_gates_blocked_total 5" in prom
    assert "kdn_v600_certified_os_targets 3" in prom


@pytest.mark.asyncio
async def test_v600_mcp_and_agent_sdk_dispatch() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v600_control_plane_meta_certifier" in names
    assert len(names) >= 150

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_v600_control_plane_meta_certifier",
        {
            "cutover_epoch": 10,
            "revocation_epoch": 6,
            "target_asn": "AS44244-Irancell",
        },
    )
    assert res["ok"] is True
    assert res["release_verdict"] == "GO"

    agent = AutonomousBlackoutAgent()
    assert hasattr(agent, "v600_control_plane_meta_certifier")


def test_v600_cli_fastapi_prometheus_and_workbench_section() -> None:
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v600-control-plane-meta-certifier",
            "--cutover-epoch",
            "11",
            "--revocation-epoch",
            "7",
            "--target-asn",
            "AS58224-TCI",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["release_verdict"] == "GO"

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/eval/v600-control-plane-meta-certifier",
        json={"cutover_epoch": 12, "revocation_epoch": 8, "target_asn": "AS31549-Shatel"},
    )
    assert api_resp.status_code == 200
    body = api_resp.json()
    assert body["ok"] is True
    assert body["release_verdict"] == "GO"

    prom_resp = client.get("/api/v2/eval/v600-control-plane-meta-certifier/prometheus")
    assert prom_resp.status_code == 200
    assert "kdn_v600_release_go 1" in prom_resp.text

    wb_resp = client.get("/supervised")
    assert wb_resp.status_code == 200
    assert "sec-v600-control-plane-meta-certifier" in wb_resp.text
    assert "79. Autonomous Blackout Control-Plane Meta-Certifier" in wb_resp.text
