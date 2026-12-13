"""
Tests for Project KDN v2.6.0:
Offline Encrypted Bootstrap Bundle & `kdn://boot/v1/` URI / SMS-Chunk Exporter.
"""

from __future__ import annotations

import json
import time

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.crypto import (
    BOOTSTRAP_URI_PREFIX,
    BootstrapBundle,
    CryptoError,
    KeyPair,
    inspect_bootstrap_uri,
    open_bootstrap_bundle,
    reassemble_sms_chunks,
    run_bootstrap_roundtrip_test,
    seal_bootstrap_bundle,
    split_uri_into_sms_chunks,
)
from kdn.gui.app import app as gui_app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA


def test_version_and_tool_count_v26() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 6, 0)
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert len(tool_names) >= 26
    assert "kdn_bootstrap_bundle" in tool_names


def test_seal_and_open_bootstrap_bundle_roundtrip_and_cli_synthesis() -> None:
    kp = KeyPair.generate()
    bundle = BootstrapBundle(
        cluster_name="Shiraz Mesh #1",
        exit_host="198.51.100.77",
        exit_port=8080,
        exit_pubkey_hex=kp.public_hex,
        primary_carrier="fakehttp",
        spoof_host="cdn.aparat.com",
        backup_carriers=["amnezia-udp:198.51.100.77:8443"],
        dns_tunnel_domain="t.shiraz.kdn.org",
        dns_resolvers=["178.22.122.100:53"],
        chinvat_relays=["185.143.232.10:2053"],
    )
    uri = seal_bootstrap_bundle(bundle, "strong-blackout-pass")
    assert uri.startswith(BOOTSTRAP_URI_PREFIX)
    assert uri.endswith("#Shiraz-Mesh-1")

    unlocked = open_bootstrap_bundle(uri, "strong-blackout-pass")
    assert unlocked.to_dict() == bundle.to_dict()

    cli_cmd = unlocked.build_cli_up_command()
    assert "--carrier fakehttp" in cli_cmd
    assert "--auto-failover" in cli_cmd
    assert "--backup-carrier amnezia-udp:198.51.100.77:8443" in cli_cmd
    assert "--chinvat-relay 185.143.232.10:2053" in cli_cmd


def test_bootstrap_rejects_wrong_passphrase_tamper_and_expiry() -> None:
    kp = KeyPair.generate()
    now_ts = int(time.time())
    bundle = BootstrapBundle(
        cluster_name="tehran-sec",
        exit_host="203.0.113.10",
        exit_port=443,
        exit_pubkey_hex=kp.public_hex,
        expires_at=now_ts + 60,
    )
    uri = seal_bootstrap_bundle(bundle, "correct-horse-battery")

    with pytest.raises(CryptoError):
        open_bootstrap_bundle(uri, "wrong-passphrase")

    idx = len(BOOTSTRAP_URI_PREFIX) + 15
    tampered = uri[:idx] + ("Z" if uri[idx] != "Z" else "Y") + uri[idx + 1 :]
    with pytest.raises(CryptoError):
        open_bootstrap_bundle(tampered, "correct-horse-battery")

    with pytest.raises(CryptoError, match="expired"):
        open_bootstrap_bundle(uri, "correct-horse-battery", check_expiry=True, now=now_ts + 120)

    # check_expiry=False allows operator override
    unlocked = open_bootstrap_bundle(uri, "correct-horse-battery", check_expiry=False, now=now_ts + 120)
    assert unlocked.cluster_name == "tehran-sec"


def test_sms_chunk_split_out_of_order_reassembly_and_crc_check() -> None:
    kp = KeyPair.generate()
    bundle = BootstrapBundle(
        cluster_name="sms-test",
        exit_host="203.0.113.5",
        exit_port=8080,
        exit_pubkey_hex=kp.public_hex,
        backup_carriers=["amnezia-udp:203.0.113.5:8443", "dns:185.51.200.2:53"],
    )
    uri = seal_bootstrap_bundle(bundle, "sms-pass")
    chunks = split_uri_into_sms_chunks(uri, max_chars=120)
    assert len(chunks) >= 3

    # Out-of-order reassembly must match exactly
    reassembled = reassemble_sms_chunks(list(reversed(chunks)))
    assert reassembled == uri

    # Corrupted chunk checksum must fail
    bad_chunks = list(chunks)
    bad_chunks[0] = bad_chunks[0][:-1] + ("0" if bad_chunks[0][-1] != "0" else "1")
    with pytest.raises(CryptoError, match="Checksum mismatch"):
        reassemble_sms_chunks(bad_chunks)

    # Missing chunk must fail
    with pytest.raises(CryptoError, match="Missing SMS chunk"):
        reassemble_sms_chunks(chunks[1:])


def test_inspect_and_roundtrip_selftest() -> None:
    report = run_bootstrap_roundtrip_test(cluster_name="isfahan-blackout", passphrase="test-secret")
    assert report["passed"] is True
    assert report["sms_roundtrip_ok"] is True
    assert report["roundtrip_exact"] is True
    assert report["wrong_passphrase_rejected"] is True
    assert report["tampered_uri_rejected"] is True
    assert report["expired_bundle_rejected"] is True

    meta = inspect_bootstrap_uri(report["uri"])
    assert meta["valid_prefix"] is True
    assert meta["valid_magic"] is True
    assert meta["cluster_slug"] == "isfahan-blackout"
    assert meta["sms_chunk_count"] >= 2


@pytest.mark.asyncio
async def test_mcp_and_agent_sdk_bootstrap_bundle() -> None:
    server = KDNMCPServer()
    res = await server.dispatch_tool("kdn_bootstrap_bundle", {"action": "selftest"})
    assert res["passed"] is True

    agent = AutonomousBlackoutAgent(mcp_server=server)
    exported = await agent.export_bootstrap_bundle(
        cluster_name="agent-cluster",
        exit_host="198.51.100.9",
        exit_port=8080,
        passphrase="agent-pass",
    )
    assert exported["uri"].startswith(BOOTSTRAP_URI_PREFIX)
    imported = await server.dispatch_tool(
        "kdn_bootstrap_bundle",
        {"action": "import", "uri": exported["uri"], "passphrase": "agent-pass"},
    )
    assert imported["bundle"]["cluster_name"] == "agent-cluster"

    sdk_check = await agent.verify_bootstrap_bundle(cluster_name="sdk-check")
    assert sdk_check["passed"] is True


def test_cli_bootstrap_export_and_import() -> None:
    runner = CliRunner()
    exp = runner.invoke(
        cli,
        [
            "--json",
            "bootstrap-export",
            "--cluster",
            "cli-blackout",
            "--exit-host",
            "203.0.113.88",
            "--passphrase",
            "cli-secret",
        ],
    )
    assert exp.exit_code == 0, exp.output
    exp_data = json.loads(exp.output)
    assert exp_data["uri"].startswith(BOOTSTRAP_URI_PREFIX)
    assert len(exp_data["sms_chunks"]) >= 2

    imp = runner.invoke(
        cli,
        [
            "--json",
            "bootstrap-import",
            "--uri",
            exp_data["uri"],
            "--passphrase",
            "cli-secret",
        ],
    )
    assert imp.exit_code == 0, imp.output
    imp_data = json.loads(imp.output)
    assert imp_data["bundle"]["cluster_name"] == "cli-blackout"
    assert imp_data["bundle"]["exit_host"] == "203.0.113.88"


def test_gui_telemetry_v3_bootstrap_route() -> None:
    client = TestClient(gui_app)
    resp = client.post("/api/v2/runtime/bootstrap-test", json={"cluster_name": "gui-boot"})
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["events_published"] == 1

    hist = client.get("/api/v2/telemetry/history").json()
    kinds = [e["kind"] for e in hist["events"]]
    assert "bootstrap_bundle" in kinds
