"""
Project KDN v4.6.0 — Autonomous Drift-Triggered Bandit Policy Re-Compiler &
Air-Gapped Fleet Cutover Packager Test Suite (`tests/test_v460_drift_bandit_cutover.py`)
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import zipfile
from typing import Any, Dict

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v400_blackout_drill_runner import run_v400_blackout_drill
from kdn.mcp.v430_multiturn_ledger_bundle import generate_ed25519_keypair
from kdn.router.v460_drift_bandit_cutover import (
    package_signed_cutover_bundle,
    recompile_bandit_policy_from_drift,
    render_v460_cutover_prometheus,
    run_v460_drift_bandit_cutover,
    simulate_airgap_cutover_propagation,
    synthesize_os_cutover_artifacts,
    verify_signed_cutover_bundle,
)


@pytest.fixture(scope="module")
def cached_base_drill() -> Dict[str, Any]:
    return run_v400_blackout_drill(
        scenario="iran-phased-nin-blackout-drill",
        target_os="linux",
    )


def _sample_drift_report() -> Dict[str, Any]:
    return {
        "drift_status": "PERSISTENT_DEGRADATION_DRIFT",
        "rounds_analyzed": 3,
        "asn_drift": {
            "AS58224-TCI": {
                "pass_rate_delta": 0.0,
                "latest_pass_rate": 1.0,
                "degraded_rounds": 0,
            },
            "AS31549-Shatel": {
                "pass_rate_delta": -0.5,
                "latest_pass_rate": 0.5,
                "degraded_rounds": 1,
            },
            "AS197207-MCI": {
                "pass_rate_delta": -0.75,
                "latest_pass_rate": 0.25,
                "degraded_rounds": 2,
            },
            "AS44244-Irancell": {
                "pass_rate_delta": -0.4,
                "latest_pass_rate": 0.6,
                "degraded_rounds": 1,
            },
        },
    }


def test_v460_bandit_recompiler_triggers_cutover_on_drifted_asns() -> None:
    drift = _sample_drift_report()
    for algo in ("discounted_thompson", "discounted_ucb1"):
        policy = recompile_bandit_policy_from_drift(
            drift,
            algorithm=algo,
            policy_epoch=5,
            source_ledger_head_hash="f" * 64,
        )
        assert policy["policy_epoch"] == 5
        assert policy["asns_recompiled"] == 4
        assert policy["asns_shock_triggered"] == 3
        assert "AS197207-MCI" in policy["shock_triggered_asns"]
        assert "AS31549-Shatel" in policy["shock_triggered_asns"]
        assert "AS44244-Irancell" in policy["shock_triggered_asns"]
        assert "AS58224-TCI" not in policy["shock_triggered_asns"]

        # Drifted ASNs must cut over away from failing baseline arm
        mci = policy["asn_policies"]["AS197207-MCI"]
        assert mci["shock_triggered"] is True
        assert mci["selected_arm"] != mci["previous_arm"]
        assert mci["cutover_action"].startswith("CUTOVER:")

        # Healthy ASN holds baseline arm
        tci = policy["asn_policies"]["AS58224-TCI"]
        assert tci["shock_triggered"] is False
        assert tci["selected_arm"] == tci["previous_arm"]
        assert tci["cutover_action"].startswith("HOLD:")


def test_v460_signed_bundle_tamper_wrong_key_and_tuf_rollback_rejection() -> None:
    kp_op = generate_ed25519_keypair()
    kp_rogue = generate_ed25519_keypair()

    policy = recompile_bandit_policy_from_drift(_sample_drift_report(), policy_epoch=4)
    artifacts = synthesize_os_cutover_artifacts(policy)
    assert artifacts["ok"] is True
    assert set(artifacts["os_summary"].keys()) == {"windows", "linux", "android-root"}
    assert "windows/apply_cutover.ps1" in artifacts["files"]
    assert "linux/apply_cutover.sh" in artifacts["files"]
    assert "android-root/apply_cutover_su.sh" in artifacts["files"]
    assert "android-root/module.prop" in artifacts["files"]

    bundle = package_signed_cutover_bundle(
        policy, artifacts, operator_private_key_pem=kp_op["private_key_pem"]
    )
    zip_bytes = base64.b64decode(bundle["zip_bytes_b64"])

    # Valid bundle passes with min_policy_epoch == 4
    ver_ok = verify_signed_cutover_bundle(
        zip_bytes, pinned_pubkey_pem=kp_op["public_key_pem"], min_policy_epoch=4
    )
    assert ver_ok["ok"] is True
    assert ver_ok["rollback_guard_ok"] is True

    # TUF anti-rollback: same valid epoch-4 bundle MUST fail when min_policy_epoch == 5
    ver_rollback = verify_signed_cutover_bundle(
        zip_bytes, pinned_pubkey_pem=kp_op["public_key_pem"], min_policy_epoch=5
    )
    assert ver_rollback["ok"] is False
    assert ver_rollback["rollback_guard_ok"] is False
    assert any("rollback_detected:epoch_4_lt_5" in e for e in ver_rollback["errors"])

    # Wrong pinned public key fails closed
    ver_wrong_key = verify_signed_cutover_bundle(
        zip_bytes, pinned_pubkey_pem=kp_rogue["public_key_pem"], min_policy_epoch=4
    )
    assert ver_wrong_key["ok"] is False
    assert ver_wrong_key["pinned_key_matched"] is False

    # Tampering with a single OS cutover script inside the zip fails closed
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(zip_bytes), "r") as zin, zipfile.ZipFile(
        buf, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "linux/apply_cutover.sh":
                data += b"\n# evil-injected-line\n"
            zout.writestr(item, data)
    ver_tampered = verify_signed_cutover_bundle(
        buf.getvalue(), pinned_pubkey_pem=kp_op["public_key_pem"], min_policy_epoch=4
    )
    assert ver_tampered["ok"] is False
    assert ver_tampered["artifacts_valid"] is False
    assert any("artifact_tampered:linux/apply_cutover.sh" in e for e in ver_tampered["errors"])

    # Fountain-QR optical propagation at 25% drop rate succeeds and verifies signature
    airgap = simulate_airgap_cutover_propagation(
        bundle,
        operator_private_key_pem=kp_op["private_key_pem"],
        pinned_pubkey_pem=kp_op["public_key_pem"],
        drop_rate=0.25,
    )
    assert airgap["ok"] is True
    assert airgap["reconstructed"] is True
    assert airgap["ed25519_receipt_verified"] is True

    prom = render_v460_cutover_prometheus(policy, ver_ok, True)
    assert "kdn_v460_cutover_policy_epoch 4" in prom
    assert "kdn_v460_rollback_guard_passed 1" in prom


def test_v460_end_to_end_orchestrator_mcp_cli_api_and_workbench(
    cached_base_drill: Dict[str, Any],
) -> None:
    # 1. Orchestrator
    res = run_v460_drift_bandit_cutover(
        algorithm="discounted_thompson",
        rounds=3,
        policy_epoch=3,
        simulate_asn_drift=True,
        airgap_drop_rate=0.20,
        base_drill_override=cached_base_drill,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["ledger_chain_verified"] is True
    assert res["hygiene_ok"] is True
    assert res["signed_bundle"]["verification"]["ok"] is True
    assert res["signed_bundle"]["tuf_stale_epoch_rejected"] is True
    assert res["airgap_propagation"]["ok"] is True
    assert "kdn_v460_cutover_policy_epoch 3" in res["prometheus_metrics"]

    # 2. MCP Tool #136 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v460_drift_bandit_cutover" in tool_names
    assert len(TOOLS_SCHEMA) >= 136
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v460_drift_bandit_cutover",
            {"algorithm": "discounted_ucb1", "rounds": 2, "policy_epoch": 2},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v460_drift_bandit_cutover")

    # 3. CLI Subcommand #140
    assert "v460-drift-bandit-cutover" in cli.commands
    assert len(cli.commands) >= 140
    runner = CliRunner()
    cli_res = runner.invoke(
        cli, ["v460-drift-bandit-cutover", "--rounds", "2", "--policy-epoch", "2"]
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True

    # 4. FastAPI JSON, Prometheus & Workbench Section 65
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v460-drift-bandit-cutover",
        json={"rounds": 2, "policy_epoch": 2, "algorithm": "discounted_thompson"},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v460-drift-bandit-cutover/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v460_cutover_policy_epoch" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v460-drift-bandit-cutover" in r_ui.text
    assert "65. Drift-Triggered Bandit Policy Re-Compiler" in r_ui.text
