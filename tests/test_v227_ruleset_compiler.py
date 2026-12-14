"""
Project KDN v2.27.0 — Live GeoIP / GeoSite Rule-Set Compiler
& Iran NIN Whitelist Auto-Updater Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router import (
    RULESET_PROFILES,
    RULESET_URI_PREFIX,
    apply_ruleset_delta,
    build_ruleset_snapshot,
    compile_ruleset_bundle,
    compute_ruleset_delta,
    open_and_verify_delta_uri,
    run_live_ruleset_update_test,
    run_ruleset_compile_only,
    seal_delta_uri,
    split_delta_sms_chunks,
)
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)


def test_ruleset_cidr_collapse_and_sinkhole_sanitizer() -> None:
    snap = build_ruleset_snapshot(
        profile="iran-nin-full",
        revision="2026.12.13-r1",
        extra_direct_cidrs=[
            "185.143.232.0/24",  # Redundant inside 185.143.232.0/22
            "10.10.34.34/32",    # Iran DNS sinkhole -> MUST be stripped
            "10.10.34.35/32",    # Iran DNS sinkhole -> MUST be stripped
            "not-a-valid-cidr",  # Malformed -> ignored with warning
        ],
        signing_key="test-key",
    )
    assert "185.143.232.0/22" in snap.direct_cidrs
    assert "185.143.232.0/24" not in snap.direct_cidrs
    assert "10.10.34.34/32" not in snap.direct_cidrs
    assert "10.10.34.35/32" not in snap.direct_cidrs
    assert any("sinkhole_contamination_blocked:10.10.34.34/32" in w for w in snap.sanitized_warnings)
    assert any("invalid_cidr_ignored:not-a-valid-cidr" in w for w in snap.sanitized_warnings)
    assert len(snap.sha256) == 64
    assert snap.hmac_sha256 is not None and len(snap.hmac_sha256) == 64


def test_multi_format_ruleset_compilation_all_profiles() -> None:
    for prof in RULESET_PROFILES:
        res = run_ruleset_compile_only(profile=prof, target_os="linux")
        assert res["passed"] is True
        comp = res["compiled"]
        # sing-box v3 headless rule-set
        assert comp["singbox"]["geosite_ir_json"]["version"] == 3
        assert comp["singbox"]["geoip_ir_json"]["version"] == 3
        assert comp["singbox"]["block_sinkholes_json"]["version"] == 3
        assert any("sing-box rule-set compile" in c for c in comp["singbox"]["route_config"]["compile_commands"])
        # Xray-core routing pack
        assert comp["xray"]["routing"]["domainStrategy"] == "IPIfNonMatch"
        # Clash YAML
        assert comp["clash_provider_yaml"].startswith("payload:\n")
        assert "DOMAIN-SUFFIX," in comp["clash_provider_yaml"]
        # Windows / Linux / Rooted Android rules
        assert any("Add-DnsClientNrptRule" in c for c in comp["platform_rules"]["windows"])
        assert any("iran_nin_v4" in c for c in comp["platform_rules"]["linux"])
        assert any("KDN_GEO_NIN" in c for c in comp["platform_rules"]["android_root"])


def test_signed_offline_delta_uri_sms_chunks_and_tamper_rejection() -> None:
    key = "offline-mesh-signing-secret"
    r1 = build_ruleset_snapshot(profile="iran-banking-minimal", revision="r1", signing_key=key)
    r2 = build_ruleset_snapshot(
        profile="iran-banking-minimal",
        revision="r2",
        extra_direct_suffixes=["parsianbank.ir"],
        extra_direct_cidrs=["185.143.236.0/24"],
        signing_key=key,
    )
    delta = compute_ruleset_delta(r1, r2, signing_key=key)
    assert "parsianbank.ir" in delta.added_domain_suffixes
    assert "185.143.236.0/24" in delta.added_cidrs

    uri = seal_delta_uri(delta, signing_key=key)
    assert uri.startswith(RULESET_URI_PREFIX)
    chunks = split_delta_sms_chunks(uri, max_chars=140)
    assert len(chunks) >= 1
    assert all(len(c) <= 140 for c in chunks)

    # Valid verification & apply
    decoded = open_and_verify_delta_uri(uri, signing_key=key)
    applied = apply_ruleset_delta(r1, decoded, signing_key=key)
    assert applied.sha256 == r2.sha256
    assert "parsianbank.ir" in applied.direct_domain_suffixes

    # Wrong signing key rejected
    with pytest.raises(ValueError, match="HMAC-SHA256"):
        open_and_verify_delta_uri(uri, signing_key="wrong-key")

    # Tampered URI rejected
    bad_uri = uri[:-3] + ("XYZ" if not uri.endswith("XYZ") else "ABC")
    with pytest.raises(ValueError):
        open_and_verify_delta_uri(bad_uri, signing_key=key)


@pytest.mark.asyncio
async def test_live_ruleset_delta_hot_reload_and_sse_bus() -> None:
    bus = FailoverEventBus()
    res = await run_live_ruleset_update_test(
        profile="iran-nin-full",
        target_os="linux",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["sinkhole_contamination_sanitized"] is True
    assert res["tampered_delta_rejected"] is True
    assert res["flow_transitions"]["pre_newbank"] == "TUNNEL"
    assert res["flow_transitions"]["post_newbank"] == "DIRECT"
    assert res["flow_transitions"]["post_github_fakeip"] == "TUNNEL"
    assert res["flow_transitions"]["post_sinkhole"] == "BLOCK"
    assert res["hot_reload"]["flow_inspector_updated"] is True
    assert res["hot_reload"]["dns_proxy_updated"] is True
    assert res["policy_handoff"]["changed"] is True
    assert res["events_published"] >= 4


def test_policy_controller_ruleset_updated_signal() -> None:
    ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os="android-root"))
    res = ctrl.evaluate_signal(
        CensorshipSignal(
            "ruleset_updated",
            source="ruleset_compiler",
            details={
                "profile": "iran-nin-blackout-strict",
                "revision": "2026.12.13-r2",
                "sha256": "abcdef1234567890",
                "direct_domain_count": 12,
                "direct_cidr_count": 11,
            },
        ),
        now_ts=1765640000.0,
    )
    assert res["changed"] is True
    c = ctrl.state.active_constraints
    assert c["ruleset_active"] is True
    assert c["ruleset_profile"] == "iran-nin-blackout-strict"
    assert c["ruleset_revision"] == "2026.12.13-r2"


@pytest.mark.asyncio
async def test_v227_mcp_sdk_telemetry_gui_and_cli_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 27, 0)
    assert len(TOOLS_SCHEMA) >= 47
    assert any(t["name"] == "kdn_ruleset_compile" for t in TOOLS_SCHEMA)

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_ruleset_compile",
        {"mode": "live_test", "profile": "iran-nin-full", "target_os": "linux"},
    )
    assert mcp_res["passed"] is True

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_ruleset_compile(mode="compile", profile="dual-stack-custom", target_os="windows")
    assert sdk_res["passed"] is True

    client = TestClient(app)
    api_resp = client.post(
        "/api/v2/runtime/ruleset-compile",
        json={"mode": "live_test", "profile": "iran-nin-full", "target_os": "linux"},
    )
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    snaps_resp = client.get("/api/v2/runtime/rulesets?limit=5")
    assert snaps_resp.status_code == 200
    assert snaps_resp.json()["count"] >= 1

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runRulesetCompileBtn" in html


def test_v227_cli_ruleset_compile() -> None:
    runner = CliRunner()
    cli_comp = runner.invoke(
        cli,
        ["--json", "ruleset-compile", "--mode", "compile", "--profile", "iran-banking-minimal", "--os", "android-root"],
    )
    assert cli_comp.exit_code == 0, cli_comp.output
    assert json.loads(cli_comp.output)["passed"] is True

    cli_live = runner.invoke(cli, ["--json", "ruleset-compile", "--mode", "live-test"])
    assert cli_live.exit_code == 0, cli_live.output
    assert json.loads(cli_live.output)["passed"] is True
