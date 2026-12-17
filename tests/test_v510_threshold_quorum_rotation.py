"""
Project KDN v5.1.0 — Multi-Operator Threshold Quorum Signing (M-of-N Ed25519
Root/Operator Key Rotation, Compromised-Key Revocation Lists & Air-Gapped
Standby Quorum Verification) Test Suite
(`tests/test_v510_threshold_quorum_rotation.py`)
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
from kdn.router.v510_threshold_quorum_rotation import (
    create_genesis_root_metadata,
    generate_operator_keypair,
    rotate_root_metadata,
    run_v510_threshold_quorum_rotation,
    validate_ed25519_public_key_canonical,
    verify_root_chain,
)


def test_v510_canonical_ed25519_and_tuf_root_chain_rotation() -> None:
    ops = [generate_operator_keypair(f"op-{i}") for i in range(1, 4)]
    for op in ops:
        chk = validate_ed25519_public_key_canonical(op["public_key_pem"])
        assert chk["ok"] is True
        assert chk["keyid"] == op["keyid"]
        assert len(chk["keyid"]) == 24

    # Invalid PEM must fail closed
    assert validate_ed25519_public_key_canonical("NOT A PEM")["ok"] is False

    root1 = create_genesis_root_metadata(ops, threshold=2)
    replacement = generate_operator_keypair("op-4-replacement")

    # Rotate revoking ops[0] using surviving honest quorum (ops[1], ops[2]) + replacement
    root2 = rotate_root_metadata(
        root1,
        revoked_keyids=[ops[0]["keyid"]],
        revocation_reason="KEY_COMPROMISED",
        new_operator_keys=[replacement],
        old_quorum_signers=[ops[1], ops[2]],
        new_quorum_signers=[ops[1], replacement],
        new_threshold=2,
    )
    ver = verify_root_chain(root1, [root1, root2])
    assert ver["ok"] is True
    assert ver["active_root_version"] == 2
    assert ops[0]["keyid"] in ver["revoked_keyids"]
    assert replacement["keyid"] in ver["active_keyids"]
    assert ops[0]["keyid"] not in ver["active_keyids"]

    # Unauthorized rotation signed by only 1 surviving key must fail closed
    bad_root2 = rotate_root_metadata(
        root1,
        revoked_keyids=[ops[0]["keyid"]],
        revocation_reason="UNAUTHORIZED_SINGLE_SIGNER",
        new_operator_keys=[replacement],
        old_quorum_signers=[ops[1]],
        new_quorum_signers=[replacement],
        new_threshold=2,
    )
    bad_ver = verify_root_chain(root1, [root1, bad_root2])
    assert bad_ver["ok"] is False
    assert bad_ver["error_code"] == "INSUFFICIENT_THRESHOLD_SIGNATURES"


def test_v510_end_to_end_quorum_cold_boot_and_4_adversarial_proofs() -> None:
    res = run_v510_threshold_quorum_rotation(
        threshold=2,
        total_operators=3,
        initial_policy_epoch=5,
        canary_os="android-root",
        simulate_optical_jam=False,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["active_root_version"] == 2
    assert res["threshold"] == 2
    assert res["cold_boot_ok"] is True
    assert res["airgap_sync_ok"] is True
    assert len(res["cold_boot_restore"]["os_scripts_restored"]) == 3
    gates = res["adversarial_gates"]
    assert gates["revoked_key_rejected"] is True
    assert gates["duplicate_keyid_rejected"] is True
    assert gates["under_threshold_rejected"] is True
    assert gates["root_rollback_rejected"] is True
    assert gates["standby_state_unmodified_after_attacks"] is True
    assert "kdn_v510_quorum_cold_boot_ok 1" in res["prometheus_metrics"]

    # Optical jam forces Acoustic-FSK failover on a 3-of-4 quorum
    res_jam = run_v510_threshold_quorum_rotation(
        threshold=3,
        total_operators=4,
        initial_policy_epoch=5,
        canary_os="windows",
        simulate_optical_jam=True,
        acoustic_profile="audible",
    )
    assert res_jam["ok"] is True
    assert res_jam["threshold"] == 3
    assert res_jam["airgap_sync"]["optical_jam_simulated"] is True
    assert "acoustic" in str(res_jam["airgap_sync"]["channel_used"]).lower()


def test_v510_mcp_cli_api_and_workbench_section70() -> None:
    # 1. MCP Tool #141 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v510_threshold_quorum_rotation" in tool_names
    assert len(TOOLS_SCHEMA) >= 141
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v510_threshold_quorum_rotation",
            {"threshold": 2, "total_operators": 3, "canary_os": "linux"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["canary_os"] == "linux"
    assert hasattr(AutonomousBlackoutAgent, "v510_threshold_quorum_rotation")

    # 2. CLI Subcommand #145
    assert "v510-threshold-quorum-rotation" in cli.commands
    assert len(cli.commands) >= 145
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v510-threshold-quorum-rotation", "--threshold", "2", "--total-operators", "3", "--canary-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["cold_boot_ok"] is True

    # 3. FastAPI JSON, Prometheus & Workbench Section 70
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v510-threshold-quorum-rotation",
        json={"threshold": 2, "total_operators": 3, "canary_os": "android-root"},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v510-threshold-quorum-rotation/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v510_quorum_cold_boot_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v510-threshold-quorum-rotation" in r_ui.text
    assert "70. Multi-Operator M-of-N Ed25519 Threshold Quorum" in r_ui.text
