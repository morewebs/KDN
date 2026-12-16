"""
Project KDN v2.85.0 — Tests for sing-box 1.12–1.15+ Native `Rule-Set`,
`Endpoint`, `DNS` & Deprecated-Field Migration Auditor
(`test_v285_singbox_migration_auditor.py`)
"""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.carriers.singbox_migration_auditor import (
    audit_singbox_config,
    build_legacy_scenario_config,
    migrate_singbox_config,
    parse_singbox_version,
    synthesize_singbox_migration_bundle,
    verify_singbox_migration,
    verify_singbox_migration_async,
)


def test_parse_version_and_audit_catches_1_12_to_1_15_removals() -> None:
    assert parse_singbox_version("1.14.0") == (1, 14, 0)
    assert parse_singbox_version("v1.15.2-rc1") == (1, 15, 2)
    with pytest.raises(ValueError):
        parse_singbox_version("invalid")

    legacy_cfg, _ = build_legacy_scenario_config("legacy-1.10-iran-tun-to-1.14")
    pre = audit_singbox_config(legacy_cfg, target_version="1.14.0", target_os="linux")
    codes = {f["code"] for f in pre["findings"]}
    assert not pre["passed"]
    assert "IRAN_SINKHOLE_ADDRESS" in codes
    assert "REMOVED_GEOIP_GEOSITE" in codes
    assert "REMOVED_SPECIAL_OUTBOUND" in codes
    assert "REMOVED_WIREGUARD_OUTBOUND" in codes
    assert "REMOVED_LEGACY_INBOUND_FIELD" in codes
    assert "REMOVED_DIRECT_OVERRIDE_FIELDS" in codes
    assert "REMOVED_LEGACY_DNS_SERVER_FORMAT" in codes
    assert "REMOVED_DNS_OUTBOUND_RULE_ITEM" in codes
    assert "DEPRECATED_DNS_INDEPENDENT_CACHE" in codes
    assert "DEPRECATED_CACHE_STORE_RDRC" in codes


def test_auto_migrator_produces_clean_1_14_config() -> None:
    legacy_cfg, ver = build_legacy_scenario_config("legacy-1.10-iran-tun-to-1.14")
    migrated, changes = migrate_singbox_config(legacy_cfg, target_version=ver)
    assert len(changes) >= 8
    post = audit_singbox_config(migrated, target_version=ver, target_os="linux")
    assert post["passed"] is True
    assert post["clean"] is True
    assert post["score"] == 100
    assert any(ep.get("type") == "wireguard" for ep in migrated.get("endpoints", []))
    assert all(ob.get("type") not in ("block", "dns", "wireguard") for ob in migrated.get("outbounds", []))
    assert migrated["experimental"]["cache_file"]["store_dns"] is True
    assert "store_rdrc" not in migrated["experimental"]["cache_file"]


def test_live_loopback_legacy_1_10_iran_tun_to_1_14() -> None:
    res = verify_singbox_migration(
        scenario="legacy-1.10-iran-tun-to-1.14",
        target_os="linux",
    )
    assert res["status"] == "ok"
    assert res["passed"] is True
    assert res["score"] == 100
    gate = res["loopback_gate"]
    assert gate["passed"] is True
    assert gate["sha256_match"] is True
    assert gate["iran_sinkhole_rejected"] is True
    assert gate["typed_dns_servers_verified"] is True
    assert gate["sniff_action_active"] is True
    assert gate["hijack_dns_action_active"] is True
    assert gate["endpoints_migrated"] == 1


def test_live_loopback_1_14_dns_evaluate_and_acme() -> None:
    res = asyncio.run(
        verify_singbox_migration_async(
            scenario="singbox-1.14-dns-evaluate-and-acme",
            target_os="windows",
        )
    )
    assert res["passed"] is True
    pre_codes = {f["code"] for f in res["pre_migration_audit"]["findings"]}
    assert "DNS_1_14_LEGACY_FILTER_CONFLICT" in pre_codes
    assert "DEPRECATED_INLINE_TLS_ACME" in pre_codes
    assert "DEPRECATED_RULESET_DOWNLOAD_DETOUR" in pre_codes
    assert "REMOVED_LEGACY_ECH_FIELD" in pre_codes

    mig = res["synthesized_bundle"]["migrated_config"]
    assert mig["inbounds"][0]["tls"]["certificate_provider"]["type"] == "acme"
    assert "acme" not in mig["inbounds"][0]["tls"]
    assert any(r.get("action") == "evaluate" for r in mig["dns"]["rules"])
    assert any(r.get("match_response") is True for r in mig["dns"]["rules"])
    assert "sing-box.exe check" in " ".join(res["synthesized_bundle"]["selected_os_plan"]["commands"])


def test_live_loopback_1_15_tun_native_stack_android() -> None:
    res = verify_singbox_migration(
        scenario="singbox-1.15-tun-native-stack-android",
        target_os="android-root",
    )
    assert res["passed"] is True
    pre_codes = {f["code"] for f in res["pre_migration_audit"]["findings"]}
    assert "DEPRECATED_TUN_STACK" in pre_codes
    assert "REMOVED_TUN_GSO" in pre_codes
    assert "DEPRECATED_NUMERIC_FALLBACK_DELAY" in pre_codes

    mig = res["synthesized_bundle"]["migrated_config"]
    assert "stack" not in mig["inbounds"][0]
    assert "gso" not in mig["inbounds"][0]
    assert any(r.get("fallback_delay") == "300ms" for r in mig["route"]["rules"])
    assert "pref 9000" in " ".join(res["synthesized_bundle"]["selected_os_plan"]["commands"])
    assert set(res["synthesized_bundle"]["os_deployment_plans"].keys()) == {"windows", "linux", "android-root"}


def test_mcp_tool_105_and_cli_109_wired() -> None:
    from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
    from kdn.cli import cli

    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_singbox_migration_audit" in tool_names
    assert len(tool_names) >= 105

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_singbox_migration_audit",
            {"scenario": "legacy-1.10-iran-tun-to-1.14", "target_os": "linux"},
        )
    )
    assert mcp_res["passed"] is True
    assert mcp_res["version"] == "2.85.0"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["singbox-migration-audit", "--scenario", "singbox-1.15-tun-native-stack-android", "--target-os", "android-root"],
    )
    assert cli_res.exit_code == 0
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["target_version"] == "1.15.0"


def test_fastapi_route_and_supervised_workbench_section_34() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/singbox-migration-audit",
        json={"scenario": "singbox-1.14-dns-evaluate-and-acme", "target_os": "windows"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["passed"] is True
    assert data["score"] == 100

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "sec-singbox-migration-audit" in wb.text
    assert "runSingboxMigrationAudit" in wb.text
