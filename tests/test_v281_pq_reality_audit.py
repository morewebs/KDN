"""
Project KDN v2.81.0 — Tests for Post-Quantum X25519MLKEM768 REALITY
ClientHello & Sidecar Compatibility Auditor (`tests/test_v281_pq_reality_audit.py`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.carriers.pq_reality_audit import (
    GROUP_X25519MLKEM768,
    KEY_SHARE_LEN_X25519MLKEM768,
    PQ_REALITY_AUDIT_VERSION,
    PQ_REALITY_SCENARIOS,
    SUPPORTED_TARGET_OS,
    audit_pq_reality_compatibility,
    audit_pq_reality_compatibility_async,
    build_pq_reality_client_hello,
    inspect_tls_key_shares,
)
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA


def test_v281_version_and_constants() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 81, 0)
    assert PQ_REALITY_AUDIT_VERSION == "2.81.0"
    assert SUPPORTED_TARGET_OS == ("windows", "linux", "android-root")
    assert GROUP_X25519MLKEM768 == 0x11EC
    assert KEY_SHARE_LEN_X25519MLKEM768 == 1216
    assert len(PQ_REALITY_SCENARIOS) == 3


def test_v281_tls13_pq_client_hello_wire_inspection() -> None:
    ch_hybrid = build_pq_reality_client_hello(sni="www.microsoft.com", profile="xray-chrome155-hybrid")
    parsed_hybrid = inspect_tls_key_shares(ch_hybrid)
    assert parsed_hybrid["valid_client_hello"] is True
    assert parsed_hybrid["sni"] == "www.microsoft.com"
    assert parsed_hybrid["pq_key_share_first"] is True
    assert parsed_hybrid["spans_two_tcp_segments"] is True
    assert parsed_hybrid["hrr_mismatch_bug"] is False

    ch_bug = build_pq_reality_client_hello(sni="www.microsoft.com", profile="utls-randomized-hrr-bug")
    parsed_bug = inspect_tls_key_shares(ch_bug)
    assert parsed_bug["pq_advertised"] is True
    assert parsed_bug["pq_key_share_first"] is False
    assert parsed_bug["hrr_mismatch_bug"] is True


def test_v281_xray_strict_pq_loopback_gate() -> None:
    res = asyncio.run(
        audit_pq_reality_compatibility_async(
            scenario="xray-v26.9.8-strict-pq",
            target_os="android-root",
        )
    )
    assert res["ok"] is True
    assert "xray-chrome155-hybrid" in res["compatible_profiles"]
    assert "hiddify-auto-fallback" in res["compatible_profiles"]
    assert "singbox-stock-classical" in res["rejected_profiles"]
    assert "utls-randomized-hrr-bug" in res["rejected_profiles"]
    assert res["recommended_configs"]["clash_mihomo"]["reality-opts"]["support-x25519mlkem768"] is True
    assert res["recommended_configs"]["os_deployment_plan"]["target_os"] == "android-root"


def test_v281_dpi_2seg_drop_and_legacy_scenarios() -> None:
    dpi = audit_pq_reality_compatibility(scenario="dpi-2seg-reassembly-drop", target_os="windows")
    assert dpi["ok"] is True
    assert "xray-chrome155-hybrid" in dpi["compatible_profiles"]
    assert "xray-chrome133-legacy-hybrid" in dpi["rejected_profiles"]
    assert dpi["recommended_configs"]["os_deployment_plan"]["target_os"] == "windows"

    legacy = audit_pq_reality_compatibility(scenario="xray-v26.7.28-legacy-mixed", target_os="linux")
    assert legacy["ok"] is True
    assert "singbox-stock-classical" in legacy["compatible_profiles"]
    assert "utls-randomized-hrr-bug" in legacy["rejected_profiles"]


def test_v281_mcp_tool_101_registered_and_dispatchable() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_pq_reality_audit" in names
    assert len(TOOLS_SCHEMA) >= 101

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool(
            "kdn_pq_reality_audit",
            {"scenario": "xray-v26.9.8-strict-pq", "target_os": "linux"},
        )
    )
    assert res["ok"] is True
    assert "xray-chrome155-hybrid" in res["compatible_profiles"]


def test_v281_cli_subcommand_105() -> None:
    runner = CliRunner()
    res = runner.invoke(
        cli,
        ["pq-reality-audit", "--scenario", "dpi-2seg-reassembly-drop", "--target-os", "windows"],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["ok"] is True
    assert "xray-chrome133-legacy-hybrid" in data["rejected_profiles"]


def test_v281_fastapi_route_and_workbench_section_30() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/pq-reality-audit",
        json={"scenario": "xray-v26.9.8-strict-pq", "target_os": "android-root"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert "singbox-stock-classical" in body["rejected_profiles"]

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-pq-reality-audit" in wb.text
    assert "runPqRealityAudit" in wb.text
