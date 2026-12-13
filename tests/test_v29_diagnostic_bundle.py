"""Tests for Project KDN v2.9.0 Automated Censorship Diagnostic Bundle & Secret-Redacted Exporter."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.diagnostic_bundle import (
    BUNDLE_SCHEMA_VERSION,
    collect_diagnostic_bundle,
    export_diagnostic_archive,
    load_diagnostic_archive,
    redact_sensitive_data,
    run_diagnostic_bundle_selftest,
    verify_diagnostic_bundle,
)
from kdn.router.live_runtime import FailoverEventBus


def test_secret_redaction_and_ip_anonymization():
    sample = {
        "psk": "my-ultra-secret-psk",
        "private_key_hex": "deadbeef" * 8,
        "exit_pubkey_hex": "cafebabe" * 8,  # public key must be preserved
        "notes": (
            "Exit at 203.0.113.42 and LAN peer 192.168.1.55 with "
            "--passphrase hunter2 and Bearer abcdefgh12345678 and "
            "kdn://boot/v1/SECRETBOOTSTRAPDATA12345"
        ),
        "repeat_exit": "203.0.113.42",
        "resolvers": ["1.1.1.1", "8.8.8.8", "10.10.34.34"],
        "pem": "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBg==\n-----END PRIVATE KEY-----",
    }

    cleaned, stats = redact_sensitive_data(sample, anonymize_ips=True, salt=b"fixed-test-salt!")
    serialized = json.dumps(cleaned)

    assert "my-ultra-secret-psk" not in serialized
    assert "deadbeef" not in serialized
    assert "hunter2" not in serialized
    assert "abcdefgh12345678" not in serialized
    assert "SECRETBOOTSTRAPDATA12345" not in serialized
    assert "MIIBVQIBADANBg==" not in serialized
    assert "203.0.113.42" not in serialized
    assert "192.168.1.55" not in serialized

    # Public key & reference IPs preserved
    assert cleaned["exit_pubkey_hex"] == "cafebabe" * 8
    assert cleaned["resolvers"] == ["1.1.1.1", "8.8.8.8", "10.10.34.34"]

    # Deterministic per-bundle IP pseudonymization preserves correlation
    assert cleaned["repeat_exit"].startswith("anon-ip-")
    assert cleaned["repeat_exit"] in cleaned["notes"]
    assert stats.keys_redacted == 2
    assert stats.patterns_redacted >= 4
    assert stats.ips_anonymized == 3


@pytest.mark.asyncio
async def test_collect_bundle_and_event_bus():
    bus = FailoverEventBus()
    bundle = await collect_diagnostic_bundle(
        simulate_regime="DNS_ONLY_SURVIVAL",
        mimicry_profile="digikala_browsing",
        sni="www.digikala.com",
        anonymize_ips=True,
        extra_context={"operator_secret": "do-not-leak", "exit_ip": "198.51.100.9"},
        signing_key="unit-test-hmac-key",
        event_bus=bus,
    )

    manifest = bundle["manifest"]
    assert manifest["schema_version"] == BUNDLE_SCHEMA_VERSION
    assert manifest["kdn_version"] == __version__
    assert manifest["hmac_sha256"] is not None
    assert "blackout_autopsy" in bundle["sections"]
    assert "ja4_audit" in bundle["sections"]
    assert "traffic_mimicry" in bundle["sections"]
    assert "evasion_matrix" in bundle["sections"]
    assert "extra_context" in bundle["sections"]
    assert bundle["sections"]["blackout_autopsy"]["regime"] == "DNS_ONLY_SURVIVAL"
    assert "do-not-leak" not in json.dumps(bundle["sections"])
    assert "198.51.100.9" not in json.dumps(bundle["sections"])
    assert "# KDN Censorship Diagnostic Incident Report" in bundle["incident_report_md"]

    events = bus.recent(limit=5)
    assert any(ev["event_type"] == "DIAGNOSTIC_BUNDLE_EXPORTED" for ev in events)


@pytest.mark.asyncio
async def test_archive_roundtrip_tar_gz_and_zip_and_tamper_detection(tmp_path: Path):
    bundle = await collect_diagnostic_bundle(
        simulate_regime="NIN_INTRANET_ONLY",
        include_live_mimicry=False,
        include_evasion_matrix=True,
        signing_key="archive-key-42",
    )

    for ext in ("tar.gz", "zip"):
        out_file = tmp_path / f"diag.{ext}"
        info = export_diagnostic_archive(bundle, out_file)
        assert out_file.exists()
        assert info["size_bytes"] > 0
        assert info["file_count"] == len(bundle["sections"]) + 2

        ver_ok = verify_diagnostic_bundle(out_file, signing_key="archive-key-42")
        assert ver_ok["valid"] is True
        assert ver_ok["sections_ok"] is True
        assert ver_ok["bundle_hash_ok"] is True
        assert ver_ok["hmac_ok"] is True
        assert ver_ok["leak_check_clean"] is True

        ver_bad_key = verify_diagnostic_bundle(out_file, signing_key="wrong-key")
        assert ver_bad_key["valid"] is False
        assert ver_bad_key["hmac_ok"] is False

        loaded = load_diagnostic_archive(out_file)
        loaded["sections"]["host_environment"]["os"] = "TAMPERED_OS"
        ver_tampered = verify_diagnostic_bundle(loaded, signing_key="archive-key-42")
        assert ver_tampered["valid"] is False
        assert "host_environment" in ver_tampered["mismatched_sections"]


@pytest.mark.asyncio
async def test_selftest_end_to_end():
    res = await run_diagnostic_bundle_selftest()
    assert res["passed"] is True
    assert res["canaries_scrubbed"] is True
    assert res["verify_valid"] is True
    assert res["bad_hmac_rejected"] is True
    assert res["tamper_detected"] is True


def test_cli_bundle_export_and_verify(tmp_path: Path):
    runner = CliRunner()
    archive_path = tmp_path / "cli_diag.tar.gz"

    res_exp = runner.invoke(
        cli,
        [
            "--json",
            "bundle-export",
            "--simulate",
            "SNI_DPI_FILTERED",
            "--output",
            str(archive_path),
            "--signing-key",
            "cli-secret-key",
        ],
    )
    assert res_exp.exit_code == 0, res_exp.output
    data = json.loads(res_exp.output)
    assert data["verification"]["valid"] is True
    assert archive_path.exists()

    res_ver = runner.invoke(
        cli,
        [
            "--json",
            "bundle-export",
            "--verify",
            str(archive_path),
            "--signing-key",
            "cli-secret-key",
        ],
    )
    assert res_ver.exit_code == 0, res_ver.output
    ver_data = json.loads(res_ver.output)
    assert ver_data["valid"] is True
    assert ver_data["hmac_ok"] is True


@pytest.mark.asyncio
async def test_mcp_tool_and_agent_sdk(tmp_path: Path):
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_diagnostic_bundle" in tool_names
    assert len(tool_names) >= 29

    srv = KDNMCPServer()
    preview = await srv.dispatch_tool(
        "kdn_diagnostic_bundle",
        {
            "action": "redact_preview",
            "sample_payload": {"psk": "secret123", "ip": "203.0.113.88"},
        },
    )
    assert preview["redacted"]["psk"] == "[REDACTED:psk]"
    assert preview["redacted"]["ip"].startswith("anon-ip-")

    agent = AutonomousBlackoutAgent()
    res = await agent.export_diagnostic_bundle(action="selftest")
    assert res["passed"] is True
    assert res["tamper_detected"] is True


def test_telemetry_diagnostic_bundle_endpoint():
    client = TestClient(app)
    resp = client.post(
        "/api/v2/runtime/diagnostic-bundle",
        json={"simulate_regime": "NIN_INTRANET_ONLY", "profile": "aparat_hls_video"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["canaries_scrubbed"] is True
    assert body["tamper_detected"] is True
