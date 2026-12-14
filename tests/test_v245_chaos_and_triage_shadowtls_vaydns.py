"""
Tests for Project KDN v2.45.0 — End-to-End Chaos Harness & Local AI Incident
Triage Playbooks for Active-Probe/TLS-Downgrade (ShadowTLS v3) and DNS-Only
9-RR/UDP-53 Blackout (VayDNS v2 / NoizDNS + Soar), plus SKILL.md parity.
"""

from __future__ import annotations

from pathlib import Path

import pytest

import kdn
from kdn.mcp.triage_playbook import (
    TRIAGE_PRESETS,
    run_live_triage_playbook_test,
    run_triage_compile,
    verify_playbook_signature,
)
from kdn.probe.chaos_harness import (
    CHAOS_SUITES,
    run_chaos_plan_only,
    run_live_chaos_suite,
)
from kdn.router import FailoverEventBus


def test_v245_version_and_registrations() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 45, 0)
    assert "active-probe-and-tls-downgrade-shadowtls" in CHAOS_SUITES
    assert "dns-only-rr-block-and-udp53-blackout" in CHAOS_SUITES
    assert "active-probe-tls-downgrade-mitm" in TRIAGE_PRESETS
    assert "dns-only-rr-block-and-udp53-blackout" in TRIAGE_PRESETS

    skill_text = Path("skills/kdn-blackout-networking/SKILL.md").read_text(encoding="utf-8")
    assert "v2.45.0" in skill_text
    assert "kdn_shadowtls_v3" in skill_text
    assert "kdn_vaydns_noiz" in skill_text
    assert "kdn_live_shadowtls_failover" in skill_text
    assert "kdn_live_vaydns_failover" in skill_text


def test_chaos_plan_only_for_v245_suites() -> None:
    p1 = run_chaos_plan_only(
        suite="active-probe-and-tls-downgrade-shadowtls",
        target_os="windows",
    )
    assert p1["suite"] == "active-probe-and-tls-downgrade-shadowtls"
    assert len(p1["stages"]) == 4

    p2 = run_chaos_plan_only(
        suite="dns-only-rr-block-and-udp53-blackout",
        target_os="android-root",
    )
    assert p2["suite"] == "dns-only-rr-block-and-udp53-blackout"
    assert len(p2["stages"]) == 4


@pytest.mark.asyncio
async def test_live_chaos_suite_active_probe_shadowtls() -> None:
    bus = FailoverEventBus()
    res = await run_live_chaos_suite(
        suite="active-probe-and-tls-downgrade-shadowtls",
        target_os="linux",
        event_bus=bus,
    )
    assert res["suite"] == "active-probe-and-tls-downgrade-shadowtls"
    assert res["sla_passed"] is True
    assert res["passed"] is True
    assert res["grade"] in ("A+", "A")
    assert res["stages_passed"] == res["stages_total"] == 4
    stage_ids = {s["stage_id"] for s in res["stages"]}
    assert stage_ids == {
        "shadowtls_v3_active_probe_defense",
        "shadowtls_v3_autonomous_failover",
        "bandit_shadowtls_active_probe_drift",
        "tun_leak_audit",
    }


@pytest.mark.asyncio
async def test_live_chaos_suite_dns_only_rr_udp53_vaydns() -> None:
    bus = FailoverEventBus()
    res = await run_live_chaos_suite(
        suite="dns-only-rr-block-and-udp53-blackout",
        target_os="android-root",
        event_bus=bus,
    )
    assert res["suite"] == "dns-only-rr-block-and-udp53-blackout"
    assert res["sla_passed"] is True
    assert res["passed"] is True
    assert res["grade"] in ("A+", "A")
    assert res["stages_passed"] == res["stages_total"] == 4
    stage_ids = {s["stage_id"] for s in res["stages"]}
    assert stage_ids == {
        "vaydns_noiz_9rr_and_tcp53",
        "vaydns_autonomous_blackout_failover",
        "bandit_dns_only_rr_udp53_drift",
        "dns_sinkhole_shield",
    }


@pytest.mark.asyncio
async def test_triage_playbook_active_probe_tls_downgrade_mitm() -> None:
    compiled = run_triage_compile(
        preset="active-probe-tls-downgrade-mitm",
        target_os="windows",
        autonomy_level="supervised",
    )
    assert compiled["diagnosis"]["primary_root_cause"] == "ACTIVE_PROBE_AND_TLS_DOWNGRADE_MITM"
    assert compiled["diagnosis"]["recommended_primary_carrier"] == "shadowtls-v3"
    assert compiled["signature_verified"] is True
    tools = [s["mcp_tool"] for s in compiled["playbook"]["steps"]]
    assert "kdn_shadowtls_v3" in tools
    assert "kdn_live_shadowtls_failover" in tools

    live = await run_live_triage_playbook_test(
        preset="active-probe-tls-downgrade-mitm",
        target_os="linux",
        autonomy_level="supervised",
        approve_high_risk=False,
    )
    assert live["passed"] is True
    assert live["diagnosis"]["primary_root_cause"] == "ACTIVE_PROBE_AND_TLS_DOWNGRADE_MITM"
    assert live["signature_verified"] is True
    tampered = dict(compiled["playbook"])
    tampered["expected_mttr_ms"] = 1
    assert verify_playbook_signature(tampered, b"kdn-v233-triage-default-key") is False


@pytest.mark.asyncio
async def test_triage_playbook_dns_only_rr_block_and_udp53_blackout() -> None:
    compiled = run_triage_compile(
        preset="dns-only-rr-block-and-udp53-blackout",
        target_os="android-root",
        autonomy_level="supervised",
    )
    assert compiled["diagnosis"]["primary_root_cause"] == "DNS_ONLY_RR_FILTER_AND_UDP53_BLACKOUT"
    assert compiled["diagnosis"]["recommended_primary_carrier"] == "vaydns-noiz"
    assert compiled["signature_verified"] is True
    tools = [s["mcp_tool"] for s in compiled["playbook"]["steps"]]
    assert "kdn_vaydns_noiz" in tools
    assert "kdn_live_vaydns_failover" in tools

    live = await run_live_triage_playbook_test(
        preset="dns-only-rr-block-and-udp53-blackout",
        target_os="linux",
        autonomy_level="supervised",
        approve_high_risk=False,
    )
    assert live["passed"] is True
    assert live["diagnosis"]["primary_root_cause"] == "DNS_ONLY_RR_FILTER_AND_UDP53_BLACKOUT"
    assert live["signature_verified"] is True
    tampered = dict(compiled["playbook"])
    tampered["expected_mttr_ms"] = 1
    assert verify_playbook_signature(tampered, b"kdn-v233-triage-default-key") is False
