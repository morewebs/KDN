"""
Project KDN v5.2.0 — Air-Gapped Split-Custody Co-Signing Ceremony &
Partial-Signature Aggregator Test Suite
(`tests/test_v520_airgap_cosigning_ceremony.py`)
"""

from __future__ import annotations

import asyncio
import base64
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
)
from kdn.router.v520_airgap_cosigning_ceremony import (
    aggregate_cosigning_ceremony,
    create_cosigning_ceremony_proposal,
    run_v520_airgap_cosigning_ceremony,
    sign_ceremony_partial_offline,
    validate_ed25519_signature_canonical,
)


def test_v520_rfc8032_canonical_s_and_split_custody_aggregation() -> None:
    ops = [generate_operator_keypair(f"op-{i}") for i in range(1, 4)]
    root1 = create_genesis_root_metadata(ops, threshold=2)
    replacement = generate_operator_keypair("op-4-android-root")

    proposal = create_cosigning_ceremony_proposal(
        root1,
        revoked_keyids=[ops[0]["keyid"]],
        revocation_reason="KEY_COMPROMISED",
        new_operator_keys=[replacement],
        new_threshold=2,
        ttl_seconds=1800,
        now_epoch=1_800_000_000,
    )
    assert set(proposal["os_checklists"].keys()) == {"windows", "linux", "android-root"}

    r1 = sign_ceremony_partial_offline(proposal, ops[1], host_os="windows", now_epoch=1_800_000_010)
    r2 = sign_ceremony_partial_offline(proposal, ops[2], host_os="linux", now_epoch=1_800_000_020)
    r3 = sign_ceremony_partial_offline(proposal, replacement, host_os="android-root", now_epoch=1_800_000_030)
    assert r1["ok"] and r2["ok"] and r3["ok"]
    assert validate_ed25519_signature_canonical(r1["ceremony_sig_b64"])["ok"] is True

    # Non-canonical S >= L (top byte 0xFF) must fail closed
    raw = bytearray(base64.b64decode(r1["ceremony_sig_b64"]))
    raw[63] = 0xFF
    bad_s_b64 = base64.b64encode(bytes(raw)).decode("ascii")
    bad_chk = validate_ed25519_signature_canonical(bad_s_b64)
    assert bad_chk["ok"] is False
    assert bad_chk["error_code"] == "NON_CANONICAL_ED25519_S"

    agg = aggregate_cosigning_ceremony(root1, proposal, [r1, r2, r3], now_epoch=1_800_000_060)
    assert agg["ok"] is True
    assert agg["active_root_version"] == 2
    assert agg["chain_verification"]["ok"] is True
    assert len(agg["accepted_signers"]) == 3


def test_v520_end_to_end_airgap_ceremony_and_5_adversarial_proofs() -> None:
    res = run_v520_airgap_cosigning_ceremony(
        threshold=2,
        total_operators=3,
        simulate_optical_jam=False,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["active_root_version"] == 2
    assert res["airgap_receipts_synced"] == 3
    assert res["aggregation"]["chain_verification_ok"] is True
    gates = res["adversarial_gates"]
    assert gates["nonce_replay_rejected"] is True
    assert gates["expired_ceremony_rejected"] is True
    assert gates["malleable_s_ge_l_rejected"] is True
    assert gates["revoked_operator_rejected"] is True
    assert gates["duplicate_keyid_under_threshold_rejected"] is True
    assert "kdn_v520_ceremony_ok 1" in res["prometheus_metrics"]
    assert "kdn_v520_ceremony_attacks_blocked_total 5" in res["prometheus_metrics"]

    # Optical jam forces Acoustic-FSK WAV failover across 3-of-4 operators
    res_jam = run_v520_airgap_cosigning_ceremony(
        threshold=3,
        total_operators=4,
        simulate_optical_jam=True,
        acoustic_profile="audible",
    )
    assert res_jam["ok"] is True
    assert res_jam["threshold"] == 3
    assert res_jam["airgap_receipts_synced"] == 4
    assert all("acoustic" in str(t["channel_used"]).lower() for t in res_jam["airgap_transports"])


def test_v520_mcp_cli_api_and_workbench_section71() -> None:
    # 1. MCP Tool #142 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v520_airgap_cosigning_ceremony" in tool_names
    assert len(TOOLS_SCHEMA) >= 142
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v520_airgap_cosigning_ceremony",
            {"threshold": 2, "total_operators": 3, "simulate_optical_jam": False},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v520_airgap_cosigning_ceremony")

    # 2. CLI Subcommand #146
    assert "v520-airgap-cosigning-ceremony" in cli.commands
    assert len(cli.commands) >= 146
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v520-airgap-cosigning-ceremony", "--threshold", "2", "--total-operators", "3"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["active_root_version"] == 2

    # 3. FastAPI JSON, Prometheus & Workbench Section 71
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v520-airgap-cosigning-ceremony",
        json={"threshold": 2, "total_operators": 3, "simulate_optical_jam": False},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v520-airgap-cosigning-ceremony/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v520_ceremony_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v520-airgap-cosigning-ceremony" in r_ui.text
    assert "71. Air-Gapped Split-Custody Co-Signing Ceremony" in r_ui.text
