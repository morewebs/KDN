"""
Project KDN v2.82.0 — Tests for VLESS Native Post-Quantum Encryption
(`mlkem768x25519plus`) & ML-DSA-65 Handshake Verifier
(`tests/test_v282_vless_pq_encryption.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.vless_pq_encryption import (
    MLDSA65_PUB_BYTES,
    MLDSA65_SEED_BYTES,
    MLKEM768_CLIENT_PUB_BYTES,
    MLKEM768_SERVER_SEED_BYTES,
    SUPPORTED_TARGET_OS,
    VLESS_PQ_SCENARIOS,
    VLESS_PQ_VERSION,
    audit_vless_pq_pair,
    generate_vless_pq_keypair,
    parse_vless_encryption_string,
    verify_vless_pq_handshake,
    verify_vless_pq_handshake_async,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v282_version_and_constants() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 82, 0)
    assert VLESS_PQ_VERSION == "2.82.0"
    assert SUPPORTED_TARGET_OS == ("windows", "linux", "android-root")
    assert MLKEM768_CLIENT_PUB_BYTES == 1184
    assert MLKEM768_SERVER_SEED_BYTES == 64
    assert MLDSA65_PUB_BYTES == 1952
    assert MLDSA65_SEED_BYTES == 32
    assert len(VLESS_PQ_SCENARIOS) == 3


def test_v282_grammar_parsing_and_padding_invariants() -> None:
    kp = generate_vless_pq_keypair(mode="xorpub", rtt="1rtt", chain_hops=2, seed="unit-test-seed")
    c_parsed = parse_vless_encryption_string(kp["client_encryption"], role="client")
    s_parsed = parse_vless_encryption_string(kp["server_decryption"], role="server")
    assert c_parsed["valid"] is True
    assert s_parsed["valid"] is True
    assert c_parsed["key_count"] == 4
    assert s_parsed["key_count"] == 4
    assert c_parsed["has_mlkem768"] is True

    # First padding segment with prob != 100 or min < 35 must fail
    bad_pad = kp["client_encryption"].replace("100-111-1111", "80-10-100")
    bad_parsed = parse_vless_encryption_string(bad_pad, role="client")
    assert bad_parsed["valid"] is False
    assert any("prob=100" in e for e in bad_parsed["errors"])


def test_v282_pair_audit_detects_mismatches_and_vision_grpc() -> None:
    kp_a = generate_vless_pq_keypair(mode="xorpub", rtt="0rtt", server_ticket="0s", seed="pair-a")
    res_0rtt = audit_vless_pq_pair(
        client_encryption=kp_a["client_encryption"],
        server_decryption=kp_a["server_decryption"],
        transport="grpc",
        flow="xtls-rprx-vision",
        outer_security="reality",
        mldsa65_verify=kp_a["mldsa65_verify"],
        mldsa65_seed=kp_a["mldsa65_seed"],
    )
    assert res_0rtt["compatible"] is False
    assert any("0-RTT disabled" in f for f in res_0rtt["findings"])
    assert any("gRPC" in f for f in res_0rtt["findings"])

    kp_b = generate_vless_pq_keypair(mode="native", rtt="1rtt", server_ticket="600s", seed="pair-b")
    res_ok = audit_vless_pq_pair(
        client_encryption=kp_b["client_encryption"],
        server_decryption=kp_b["server_decryption"],
        transport="xhttp",
        flow="xtls-rprx-vision",
        outer_security="reality",
        mldsa65_verify=kp_b["mldsa65_verify"],
        mldsa65_seed=kp_b["mldsa65_seed"],
    )
    assert res_ok["compatible"] is True
    assert res_ok["score"] == 100
    assert res_ok["mldsa65"]["valid"] is True


def test_v282_loopback_handshake_and_downgrade_gates() -> None:
    cdn = asyncio.run(
        verify_vless_pq_handshake_async(
            scenario="cdn-xhttp-e2e-pq",
            target_os="windows",
        )
    )
    assert cdn["ok"] is True
    assert cdn["downgrade_protection_verified"] is True
    assert cdn["recommended_bundle"]["os_deployment_plan"]["target_os"] == "windows"

    strict = verify_vless_pq_handshake(scenario="reality-mldsa65-strict", target_os="android-root")
    assert strict["ok"] is True
    assert strict["pair_audit"]["mldsa65"]["valid"] is True
    assert strict["recommended_bundle"]["os_deployment_plan"]["target_os"] == "android-root"

    relay = verify_vless_pq_handshake(scenario="relay-chain-2hop-pq", target_os="linux")
    assert relay["ok"] is True
    assert any(p["case"] == "truncated_1hop_chain" and p["passed"] for p in relay["loopback_probes"])


def test_v282_mcp_tool_102_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_vless_pq_verify" in names
    assert len(TOOLS_SCHEMA) >= 102

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool(
            "kdn_vless_pq_verify",
            {"scenario": "reality-mldsa65-strict", "target_os": "linux"},
        )
    )
    assert res["ok"] is True
    assert res["downgrade_protection_verified"] is True


def test_v282_cli_subcommand_106() -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["vless-pq-verify", "--scenario", "relay-chain-2hop-pq", "--target-os", "windows"],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["ok"] is True
    assert data["downgrade_protection_verified"] is True


def test_v282_fastapi_route_and_workbench_section_31() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/vless-pq-verify",
        json={"scenario": "cdn-xhttp-e2e-pq", "target_os": "android-root"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["downgrade_protection_verified"] is True

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-vless-pq-verify" in wb.text
    assert "runVlessPqVerify" in wb.text
