"""
Project KDN v5.7.0 — Live Hardware-Quorum Cutover Applier & Multi-Node
Revocation Gossip Synchronizer Test Suite
(`tests/test_v570_quorum_revocation_gossip.py`)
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
from kdn.router.v570_quorum_revocation_gossip import (
    run_v570_quorum_revocation_gossip,
)


def test_v570_revocation_gossip_partition_heal_and_five_gates() -> None:
    res = run_v570_quorum_revocation_gossip(
        cutover_epoch=6,
        revocation_epoch=2,
        target_asn="AS197207-MCI",
        simulate_partition_node="edge-and-03",
        threshold=2,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["edge_nodes_converged"] == 3
    assert res["revoked_serials_gset_size"] == 1
    assert "YK5-29481022" in res["revoked_serials"]
    assert res["partition_heals_completed"] >= 1
    assert res["quarantined_byzantine_peers"] == 1
    assert res["all_edge_chains_valid"] is True

    for nid in ("edge-win-01", "edge-lin-02", "edge-and-03"):
        assert res["edge_apply_results"][nid]["ok"] is True
        assert res["edge_apply_results"][nid]["receipt_verified"] is True
        assert res["edge_audit_chains"][nid]["ok"] is True

    gates = res["security_gates"]
    assert gates["stale_revocation_epoch_rejected"] is True
    assert gates["forged_gossip_receipt_quarantined"] is True
    assert gates["revoked_hardware_cutover_blocked_at_edge"] is True
    assert gates["partitioned_node_heal_required_before_cutover"] is True
    assert gates["os_hook_rollback_on_health_failure"] is True

    prom = res["prometheus_metrics"]
    assert "kdn_v570_gossip_cutover_ok 1" in prom
    assert "kdn_v570_edge_nodes_converged 3" in prom
    assert "kdn_v570_revoked_serials_gset_size 1" in prom
    assert "kdn_v570_security_gates_blocked_total 5" in prom
    assert "kdn_v570_edge_audit_chains_valid 1" in prom


def test_v570_alternate_windows_partition_node_heal() -> None:
    res = run_v570_quorum_revocation_gossip(
        cutover_epoch=7,
        revocation_epoch=3,
        target_asn="AS44244-Irancell",
        simulate_partition_node="edge-win-01",
        threshold=2,
    )
    assert res["ok"] is True
    assert res["partitioned_node"] == "edge-win-01"
    assert res["edge_nodes_converged"] == 3
    assert res["security_gates"]["partitioned_node_heal_required_before_cutover"] is True


def test_v570_mcp_cli_api_and_workbench_section76() -> None:
    # 1. MCP Tool #147 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v570_quorum_revocation_gossip" in tool_names
    assert len(TOOLS_SCHEMA) >= 147
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v570_quorum_revocation_gossip",
            {"cutover_epoch": 6, "revocation_epoch": 2},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v570_quorum_revocation_gossip")

    # 2. CLI Subcommand #151
    assert "v570-quorum-revocation-gossip" in cli.commands
    assert len(cli.commands) >= 151
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v570-quorum-revocation-gossip", "--cutover-epoch", "8", "--partition-node", "edge-lin-02"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["edge_nodes_converged"] == 3

    # 3. FastAPI JSON, Prometheus & Workbench Section 76
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v570-quorum-revocation-gossip",
        json={"cutover_epoch": 6, "revocation_epoch": 2},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v570-quorum-revocation-gossip/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v570_gossip_cutover_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v570-quorum-revocation-gossip" in r_ui.text
    assert "76. Live Hardware-Quorum Cutover Applier" in r_ui.text
