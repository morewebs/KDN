"""Tests for Project KDN v2.62.0 — AmneziaWG 2.0/3.1 & QUIC/MASQUE UDP Fingerprint Auditor."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.udp_fingerprint_auditor import (
    UDP_AUDIT_SCHEMA_VERSION,
    audit_amneziawg_profile,
    audit_quic_masque_profile,
    audit_udp_carrier_suite,
    audit_vanilla_wireguard_baseline,
    build_udp_audit_os_commands,
    compute_shannon_entropy,
)


def test_shannon_entropy_bounds() -> None:
    assert compute_shannon_entropy(b"") == 0.0
    assert compute_shannon_entropy(b"\x00" * 128) == 0.0
    assert compute_shannon_entropy(bytes(range(256))) == 8.0


def test_vanilla_wireguard_baseline_flags_mod16_and_static_headers() -> None:
    res = audit_vanilla_wireguard_baseline(num_data_packets=20, seed=42)
    assert res["grade"] == "F_DETECTABLE_LEAK"
    assert res["mod16_zero_ratio"] == 1.0
    assert res["static_wg_header_hits"] == 21
    assert res["stealth_score"] < 30.0


def test_amneziawg_v31_beats_v20_and_baseline() -> None:
    v20 = audit_amneziawg_profile(version="awg-2.0", cps_preset="quic_initial", num_data_packets=24, seed=2026)
    v31 = audit_amneziawg_profile(version="awg-3.1", cps_preset="quic_initial", num_data_packets=24, seed=2026)
    assert v20["params_valid"] is True
    assert v31["params_valid"] is True
    assert v31["static_wg_header_hits"] == 0
    assert v31["stealth_score"] >= v20["stealth_score"]
    assert v31["grade"] == "A_STEALTH_HARDENED"


def test_quic_masque_v2_rfc9000_and_dcid_rotation() -> None:
    q2 = audit_quic_masque_profile(quic_version="v2", add_grease_capsules=True, rotate_dcid=True, num_data_packets=24, seed=2026)
    q1_static = audit_quic_masque_profile(quic_version="v1", add_grease_capsules=False, rotate_dcid=False, num_data_packets=24, seed=2026)
    assert q2["rfc9000_initial_pad_ok"] is True
    assert q2["initial_packet_bytes"] >= 1200
    assert q2["long_header_valid"] is True
    assert q2["distinct_dcids_observed"] >= 2
    assert q2["stealth_score"] > q1_static["stealth_score"]


def test_full_udp_carrier_suite_and_cross_os_plans() -> None:
    suite = audit_udp_carrier_suite(cps_preset="dns_reply", num_data_packets=20, seed=77, target_os="windows")
    assert suite["ok"] is True
    assert suite["schema_version"] == UDP_AUDIT_SCHEMA_VERSION
    assert suite["evidence_type"] == "local_wire_fingerprint_audit"
    assert suite["profiles_audited"] == 5
    assert suite["baseline_improvement_delta"] >= 60.0
    assert len(suite["audit_sha256"]) == 64

    for os_name in ("windows", "linux", "android-root"):
        plan = build_udp_audit_os_commands(os_name)
        assert plan["target_os"] == os_name
        assert "kdn udp-fingerprint-audit" in plan["cli_command"]


def test_mcp_tool_82_and_cli_subcommand_86() -> None:
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_udp_fingerprint_audit" in names
    assert len(TOOLS_SCHEMA) >= 82

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool(
            "kdn_udp_fingerprint_audit",
            {"cps_preset": "stun_binding", "num_data_packets": 16, "target_os": "android-root"},
        )
    )
    assert res["ok"] is True
    assert res["os_plan"]["target_os"] == "android-root"

    runner = CliRunner()
    out = runner.invoke(cli, ["udp-fingerprint-audit", "--cps-preset", "dtls_hello", "--target-os", "linux"])
    assert out.exit_code == 0, out.output
    data = json.loads(out.output)
    assert data["ok"] is True
    assert data["cps_preset"] == "dtls_hello"


def test_fastapi_route_and_supervised_section_11() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/udp-fingerprint-audit",
        json={"cps_preset": "quic_initial", "num_data_packets": 16, "target_os": "linux"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["profiles_audited"] == 5

    r_bad = client.post(
        "/api/v2/eval/udp-fingerprint-audit",
        json={"cps_preset": "nonexistent_preset"},
    )
    assert r_bad.status_code == 400

    r_html = client.get("/supervised")
    assert r_html.status_code == 200
    assert "11. AmneziaWG 2.0/3.1 &amp; QUIC/MASQUE UDP Fingerprint Auditor" in r_html.text
    assert "/api/v2/eval/udp-fingerprint-audit" in r_html.text
