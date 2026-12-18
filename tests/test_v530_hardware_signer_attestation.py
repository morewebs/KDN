"""
Project KDN v5.3.0 — Hardware-Backed Split-Custody Signer Adapter &
YubiKey / TPM2 / Android-StrongBox Ceremony Verifier Test Suite
(`tests/test_v530_hardware_signer_attestation.py`)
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
)
from kdn.router.v520_airgap_cosigning_ceremony import create_cosigning_ceremony_proposal
from kdn.router.v530_hardware_signer_attestation import (
    ANDROID_SL_SOFTWARE,
    PIV_TOUCH_NEVER,
    aggregate_hardware_cosigning_ceremony,
    mint_hardware_attestation_chain,
    provision_hardware_attestation_ca,
    run_v530_hardware_signer_attestation,
    sign_ceremony_partial_hardware,
    verify_hardware_attestation_chain,
)


def test_v530_x509_hardware_attestation_and_fail_closed_gate() -> None:
    now = 1_800_000_000
    ca_win = provision_hardware_attestation_ca("windows_tpm2_cng", now_epoch=now)
    ca_lin = provision_hardware_attestation_ca("yubikey_piv_f9", now_epoch=now)
    ca_and = provision_hardware_attestation_ca("android_strongbox", now_epoch=now)
    trusted = {
        "windows_tpm2_cng": ca_win["root_cert_pem"],
        "yubikey_piv_f9": ca_lin["root_cert_pem"],
        "android_strongbox": ca_and["root_cert_pem"],
    }

    ops = [generate_operator_keypair(f"op-{i}") for i in range(1, 4)]
    root1 = create_genesis_root_metadata(ops, threshold=2)
    replacement = generate_operator_keypair("op-4-strongbox")
    proposal = create_cosigning_ceremony_proposal(
        root1,
        revoked_keyids=[ops[0]["keyid"]],
        revocation_reason="TOKEN_LOST",
        new_operator_keys=[replacement],
        new_threshold=2,
        ttl_seconds=1800,
        now_epoch=now,
    )
    nonce = proposal["proposal"]["ceremony_nonce"]

    att_win = mint_hardware_attestation_chain(ca_win, ops[1]["public_key_pem"], nonce, slot_or_alias="KDN-TPM", now_epoch=now)
    att_lin = mint_hardware_attestation_chain(ca_lin, ops[2]["public_key_pem"], nonce, slot_or_alias="9c", now_epoch=now)
    att_and = mint_hardware_attestation_chain(ca_and, replacement["public_key_pem"], nonce, slot_or_alias="sb_key", now_epoch=now)

    assert verify_hardware_attestation_chain(att_win, ops[1]["public_key_pem"], nonce, trusted, now_epoch=now)["ok"] is True
    assert verify_hardware_attestation_chain(att_lin, ops[2]["public_key_pem"], nonce, trusted, now_epoch=now)["ok"] is True
    assert verify_hardware_attestation_chain(att_and, replacement["public_key_pem"], nonce, trusted, now_epoch=now)["ok"] is True

    # Software-key downgrade on rooted Android must fail closed
    sw_att = mint_hardware_attestation_chain(
        ca_and,
        replacement["public_key_pem"],
        nonce,
        android_security_level=ANDROID_SL_SOFTWARE,
        now_epoch=now,
    )
    sw_chk = verify_hardware_attestation_chain(sw_att, replacement["public_key_pem"], nonce, trusted, now_epoch=now)
    assert sw_chk["ok"] is False
    assert sw_chk["error_code"] == "SOFTWARE_KEY_DOWNGRADE_REJECTED"

    # YubiKey PIV touch_policy=never must fail closed
    notouch = mint_hardware_attestation_chain(ca_lin, ops[2]["public_key_pem"], nonce, touch_policy=PIV_TOUCH_NEVER, now_epoch=now)
    nt_chk = verify_hardware_attestation_chain(notouch, ops[2]["public_key_pem"], nonce, trusted, now_epoch=now)
    assert nt_chk["ok"] is False
    assert nt_chk["error_code"] == "YUBIKEY_TOUCH_POLICY_DISABLED"

    r1 = sign_ceremony_partial_hardware(proposal, ops[1], att_win, host_os="windows", now_epoch=now + 10)
    r2 = sign_ceremony_partial_hardware(proposal, ops[2], att_lin, host_os="linux", now_epoch=now + 20)
    r3 = sign_ceremony_partial_hardware(proposal, replacement, att_and, host_os="android-root", now_epoch=now + 30)

    agg = aggregate_hardware_cosigning_ceremony(root1, proposal, [r1, r2, r3], trusted, now_epoch=now + 60)
    assert agg["ok"] is True
    assert agg["active_root_version"] == 2
    assert len(agg["hardware_verified_signers"]) == 3
    assert len(agg["hardware_rejected_receipts"]) == 0


def test_v530_end_to_end_hardware_ceremony_and_5_adversarial_proofs() -> None:
    res = run_v530_hardware_signer_attestation(
        threshold=2,
        total_operators=3,
        simulate_optical_jam=False,
    )
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["active_root_version"] == 2
    assert res["hardware_signers_verified"] == 3
    assert res["airgap_receipts_synced"] == 3
    assert res["aggregation"]["chain_verification_ok"] is True
    gates = res["adversarial_gates"]
    assert gates["software_key_downgrade_rejected"] is True
    assert gates["untrusted_attestation_ca_rejected"] is True
    assert gates["challenge_nonce_mismatch_rejected"] is True
    assert gates["pubkey_substitution_rejected"] is True
    assert gates["yubikey_touch_policy_disabled_rejected"] is True
    assert "kdn_v530_hardware_ceremony_ok 1" in res["prometheus_metrics"]
    assert "kdn_v530_hardware_attacks_blocked_total 5" in res["prometheus_metrics"]

    # Optical jam forces Acoustic-FSK WAV failover across 3-of-4 hardware signers
    res_jam = run_v530_hardware_signer_attestation(
        threshold=3,
        total_operators=4,
        simulate_optical_jam=True,
        acoustic_profile="audible",
    )
    assert res_jam["ok"] is True
    assert res_jam["hardware_signers_verified"] == 4
    assert all("acoustic" in str(t["channel_used"]).lower() for t in res_jam["airgap_transports"])


def test_v530_mcp_cli_api_and_workbench_section72() -> None:
    # 1. MCP Tool #143 + Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v530_hardware_signer_attestation" in tool_names
    assert len(TOOLS_SCHEMA) >= 143
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_v530_hardware_signer_attestation",
            {"threshold": 2, "total_operators": 3, "simulate_optical_jam": False},
        )
    )
    assert mcp_res["ok"] is True
    assert hasattr(AutonomousBlackoutAgent, "v530_hardware_signer_attestation")

    # 2. CLI Subcommand #147
    assert "v530-hardware-signer-attestation" in cli.commands
    assert len(cli.commands) >= 147
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v530-hardware-signer-attestation", "--threshold", "2", "--total-operators", "3"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_json = json.loads(cli_res.output)
    assert cli_json["ok"] is True
    assert cli_json["active_root_version"] == 2

    # 3. FastAPI JSON, Prometheus & Workbench Section 72
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v530-hardware-signer-attestation",
        json={"threshold": 2, "total_operators": 3, "simulate_optical_jam": False},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_prom = client.get("/api/v2/eval/v530-hardware-signer-attestation/prometheus")
    assert r_prom.status_code == 200
    assert "kdn_v530_hardware_ceremony_ok 1" in r_prom.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v530-hardware-signer-attestation" in r_ui.text
    assert "72. Hardware-Backed Split-Custody Signer Adapter" in r_ui.text
