"""
Project KDN v6.6.0 Tests — Air-Gapped Fleet Certificate Field Auditor &
Offline Cross-Node Drift Diff Verifier
"""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import TOOLS_SCHEMA, AutonomousBlackoutAgent, KDNMCPServer
from kdn.probe.v660_offline_fleet_auditor import (
    compute_rfc6962_merkle_root,
    generate_rfc6962_consistency_proof,
    run_v660_offline_fleet_auditor,
    verify_rfc6962_consistency_proof,
)


def test_v660_rfc6962_consistency_proof_matrix() -> None:
    """Verify RFC 6962 consistency proofs across power-of-2 and non-power-of-2 sizes."""
    leaves = [f"kdn-leaf-{i}".encode("utf-8") for i in range(1, 10)]
    for first_size in range(1, len(leaves) + 1):
        first_root = compute_rfc6962_merkle_root(leaves[:first_size])
        for second_size in range(first_size, len(leaves) + 1):
            second_root = compute_rfc6962_merkle_root(leaves[:second_size])
            proof = generate_rfc6962_consistency_proof(first_size, leaves[:second_size])
            ok, msg = verify_rfc6962_consistency_proof(
                first_size, second_size, first_root, second_root, proof
            )
            assert ok, f"Failed consistency {first_size}->{second_size}: {msg}"

    # Mutating any hash in a non-trivial proof must fail closed
    first_root = compute_rfc6962_merkle_root(leaves[:3])
    second_root = compute_rfc6962_merkle_root(leaves[:7])
    proof = generate_rfc6962_consistency_proof(3, leaves[:7])
    assert len(proof) >= 2
    bad_proof = list(proof)
    bad_proof[0] = "ff" * 32
    ok_bad, _ = verify_rfc6962_consistency_proof(3, 7, first_root, second_root, bad_proof)
    assert not ok_bad


def test_v660_clean_and_simulated_drift_audits() -> None:
    """Verify full v6.5.0 -> v6.6.0 clean audit and simulated OS drift detection."""
    clean = run_v660_offline_fleet_auditor(
        fleet_id="kdn-test-fleet-v660",
        node_count=3,
        witness_quorum=2,
        tuf_root_version=7,
    )
    assert clean["ok"] is True
    assert clean["audit_compliant"] is True
    assert clean["version"] == "6.6.0"
    assert clean["platform_scope"] == ["android-root", "linux", "windows"]
    assert clean["trusted_root"]["verified_offline"] is True
    assert clean["rfc6962_consistency"]["verified_offline"] is True
    assert clean["rfc6962_consistency"]["first_size"] == 3
    assert clean["rfc6962_consistency"]["second_size"] == 6
    assert clean["slsa_dsse_verification"]["verified_offline"] is True
    assert clean["drift_diff"]["audited_os_targets_total"] == 9
    assert clean["drift_diff"]["drifted_os_targets"] == 0
    assert clean["drift_diff"]["zero_drift"] is True
    assert clean["offline_audit_report"]["verdict"] == "COMPLIANT"
    assert clean["offline_audit_report"]["signature_verified"] is True
    assert clean["audit_ledger"]["pragmas"]["journal_mode"] == "wal"
    assert clean["audit_ledger"]["chain_verified"] is True
    assert clean["security_gates_enforced"] == 5
    assert clean["security_gates_total"] == 5
    for gate_name, gate_info in clean["security_gates"].items():
        assert gate_info["blocked"] is True, f"Gate failed: {gate_name}"
    assert "kdn_v660_audit_compliant 1" in clean["prometheus_metrics"]

    # Simulated unauthorized drift on Rooted Android on Irancell node
    drifted = run_v660_offline_fleet_auditor(
        fleet_id="kdn-test-fleet-v660-drift",
        node_count=3,
        witness_quorum=2,
        tuf_root_version=7,
        simulate_drift_node_id="kdn-isfahan-irancell-02",
        simulate_drift_os="android-root",
    )
    assert drifted["ok"] is True
    assert drifted["audit_compliant"] is False
    assert drifted["drift_diff"]["drifted_os_targets"] == 1
    assert len(drifted["drift_diff"]["remediation_directives"]) == 1
    directive = drifted["drift_diff"]["remediation_directives"][0]
    assert directive["node_id"] == "kdn-isfahan-irancell-02"
    assert directive["target_os"] == "android-root"
    assert directive["action"] == "DISPATCH_V640_TARGETED_OS_DELTA"
    assert drifted["offline_audit_report"]["verdict"] == "DRIFT_OR_PROOF_FAILURE"
    assert "kdn_v660_drifted_os_targets_total 1" in drifted["prometheus_metrics"]


def test_v660_mcp_cli_fastapi_and_workbench_surfaces() -> None:
    """Verify v6.6.0 wiring across MCP #156, CLI #160, FastAPI, Prometheus, and Workbench Section 85."""
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (6, 6, 0)

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v660_offline_fleet_auditor" in tool_names

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v660_offline_fleet_auditor",
            {"fleet_id": "kdn-mcp-v660", "node_count": 2, "witness_quorum": 2},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["audit_compliant"] is True
    assert mcp_res["drift_diff"]["audited_os_targets_total"] == 6

    agent = AutonomousBlackoutAgent()
    assert hasattr(agent, "v660_offline_fleet_auditor")

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v660-offline-fleet-auditor", "--fleet-id", "kdn-cli-v660", "--node-count", "2"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed_cli = json.loads(cli_res.output)
    assert parsed_cli["ok"] is True
    assert parsed_cli["audit_compliant"] is True

    client = TestClient(app)
    post_res = client.post(
        "/api/v2/eval/v660-offline-fleet-auditor",
        json={"fleet_id": "kdn-api-v660", "node_count": 2, "witness_quorum": 2},
    )
    assert post_res.status_code == 200
    body = post_res.json()
    assert body["ok"] is True
    assert body["security_gates_enforced"] == 5

    prom_res = client.get("/api/v2/eval/v660-offline-fleet-auditor/prometheus")
    assert prom_res.status_code == 200
    assert "kdn_v660_audit_compliant 1" in prom_res.text
    assert "kdn_v660_consistency_proof_valid 1" in prom_res.text

    wb_res = client.get("/supervised")
    assert wb_res.status_code == 200
    assert "sec-v660-offline-fleet-auditor" in wb_res.text
    assert "85. Air-Gapped Fleet Certificate Field Auditor" in wb_res.text
