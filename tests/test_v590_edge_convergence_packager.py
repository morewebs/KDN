"""
Project KDN v5.9.0 — Automated Edge-Node Receipt & Revocation-Gossip Watchdog
Packager (Magisk/KernelSU, Linux systemd, Windows Task Scheduler) & Live
Convergence Drill Test Suite (`tests/test_v590_edge_convergence_packager.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms.v590_edge_convergence_packager import (
    run_v590_edge_convergence_packager,
)


def test_v590_all_os_bundles_five_gates_and_live_drill() -> None:
    res = run_v590_edge_convergence_packager(
        target_os="all",
        poll_interval_sec=45,
        battery_floor_pct=20,
        cutover_epoch=8,
        revocation_epoch=4,
        target_asn="AS197207-MCI",
        run_live_convergence_drill=True,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["bundles_verified_total"] == 3
    assert set(res["bundles"].keys()) == {"android-root", "linux", "windows"}
    for os_name in ("android-root", "linux", "windows"):
        meta = res["bundles"][os_name]
        assert meta["offline_verified"] is True
        assert meta["verification_errors"] == []
        assert meta["zip_bytes"] > 500
        assert len(meta["zip_sha256"]) == 64

    gates = res["security_gates"]
    assert gates["tampered_bundle_signature_rejected"] is True
    assert gates["android_customize_exit_trap_blocked"] is True
    assert gates["iran_sinkhole_ip_contamination_blocked"] is True
    assert gates["linux_systemd_unsafe_posture_blocked"] is True
    assert gates["windows_privilege_downgrade_blocked"] is True

    drill = res["live_convergence_drill"]
    assert drill is not None
    assert drill["ok"] is True
    assert drill["edge_nodes_converged"] == 3
    assert drill["airgap_capsules_decoded"] == 1
    assert drill["ledger_chain_valid"] is True

    prom = res["prometheus_metrics"]
    assert "kdn_v590_packager_ok 1" in prom
    assert "kdn_v590_bundles_verified_total 3" in prom
    assert "kdn_v590_security_gates_blocked_total 5" in prom
    assert "kdn_v590_live_drill_converged_nodes 3" in prom


def test_v590_single_os_target_without_live_drill() -> None:
    res = run_v590_edge_convergence_packager(
        target_os="android-root",
        poll_interval_sec=90,
        battery_floor_pct=25,
        cutover_epoch=11,
        revocation_epoch=5,
        target_asn="AS44244-Irancell",
        run_live_convergence_drill=False,
    )
    assert res["ok"] is True
    assert res["bundles_verified_total"] == 1
    assert list(res["bundles"].keys()) == ["android-root"]
    assert res["live_convergence_drill"] is None
    assert all(res["security_gates"].values())


def test_v590_mcp_cli_api_and_workbench_section78() -> None:
    # 1. MCP Tool #149 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v590_edge_convergence_packager" in tool_names
    assert len(TOOLS_SCHEMA) >= 149
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v590_edge_convergence_packager",
            {"target_os": "linux", "run_live_convergence_drill": False},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v590_edge_convergence_packager")

    # 2. CLI Subcommand #153
    assert "v590-edge-convergence-packager" in cli.commands
    assert len(cli.commands) >= 153
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v590-edge-convergence-packager", "--target-os", "windows", "--no-live-drill"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["bundles_verified_total"] == 1

    # 3. FastAPI JSON, Prometheus & Workbench Section 78
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v590-edge-convergence-packager",
        json={"target_os": "all", "run_live_convergence_drill": True},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v590-edge-convergence-packager/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v590_packager_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v590-edge-convergence-packager" in r_ui.text
    assert "78. Edge-Node Receipt &amp; Revocation-Gossip Watchdog Packager (v5.9.0)" in r_ui.text
