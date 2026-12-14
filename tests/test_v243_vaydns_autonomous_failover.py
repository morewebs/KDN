"""
Tests for Project KDN v2.43.0 — Autonomous VayDNS v2 / NoizDNS + Soar
DNS-Only Blackout Failover, Bandit Arm & RR-Rotation Orchestration.
"""

from __future__ import annotations

import pytest

import kdn
from kdn.router import (
    ARM_BY_ID,
    BANDIT_SCENARIOS,
    CARRIER_DEFAULTS,
    DEFAULT_BANDIT_ARMS,
    DPI_FAULT_PENALTIES,
    DRILL_SCENARIOS,
    EVASION_ESCALATION_PROFILES,
    NEXTGEN_FAILOVER_LADDER,
    VAYDNS_FAILOVER_SCHEMA_VERSION,
    FailoverEventBus,
    VayDNSFailoverConfig,
    VayDNSFailoverOrchestrator,
    run_failover_drill,
    run_live_bandit_simulation,
    run_live_vaydns_noiz_failover_test,
)


def test_v243_version_bump() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 43, 0)


def test_vaydns_noiz_registered_in_failover_daemon() -> None:
    assert "vaydns-noiz" in NEXTGEN_FAILOVER_LADDER
    assert "vaydns-noiz" in CARRIER_DEFAULTS
    assert "vaydns-noiz" in EVASION_ESCALATION_PROFILES
    assert "dns-only-rr-block-and-udp53-blackout" in DRILL_SCENARIOS

    evasions = EVASION_ESCALATION_PROFILES["vaydns-noiz"]
    assert "vaydns-9rr-rotate" in evasions
    assert "soar-tcp53-fallback" in evasions


def test_failover_drill_dns_only_rr_block_and_udp53_blackout() -> None:
    res = run_failover_drill("dns-only-rr-block-and-udp53-blackout")
    assert res["scenario"] == "dns-only-rr-block-and-udp53-blackout"
    assert res["final_carrier"] == "vaydns-noiz"
    assert res["switch_count"] >= 1
    assert res["evasion_escalations"] >= 1
    assert "vaydns-noiz" in res["recommended_cli"]
    assert "--tcp-fallback" in res["recommended_cli"]


def test_vaydns_noiz_bandit_arm_and_fault_penalties() -> None:
    assert DPI_FAULT_PENALTIES["dns_rr_type_blocked"] == pytest.approx(0.35)
    assert DPI_FAULT_PENALTIES["udp53_blackout"] == pytest.approx(0.35)
    assert len(DEFAULT_BANDIT_ARMS) >= 12
    assert "vaydns-noiz:vaydns-9rr-noiz-tcp53" in ARM_BY_ID
    arm = ARM_BY_ID["vaydns-noiz:vaydns-9rr-noiz-tcp53"]
    assert arm.carrier == "vaydns-noiz"
    assert "DNS_ONLY_SURVIVAL" in arm.best_regimes
    assert "dns-only-rr-block-udp53-drift" in BANDIT_SCENARIOS


@pytest.mark.asyncio
@pytest.mark.parametrize("algorithm", ["discounted_thompson", "discounted_ucb1"])
async def test_bandit_simulation_dns_only_rr_block_udp53_drift(algorithm: str) -> None:
    sim = await run_live_bandit_simulation(
        scenario="dns-only-rr-block-udp53-drift",
        algorithm=algorithm,
        rounds_per_phase=36,
        seed=2430,
    )
    assert sim["scenario"] == "dns-only-rr-block-udp53-drift"
    assert sim["passed"] is True
    assert sim["final_winning_arm"] == "vaydns-noiz:vaydns-9rr-noiz-tcp53"
    assert sim["final_carrier"] == "vaydns-noiz"
    assert sim["signature_verified"] is True
    assert sim["tamper_rejected"] is True


@pytest.mark.asyncio
async def test_live_vaydns_noiz_failover_from_fakehttp_with_udp53_blackout() -> None:
    bus = FailoverEventBus()
    res = await run_live_vaydns_noiz_failover_test(
        primary_carrier="fakehttp",
        platform="linux",
        preset="iran-nin-survival",
        inject_udp53_blackout=True,
        event_bus=bus,
    )
    assert res["schema_version"] == VAYDNS_FAILOVER_SCHEMA_VERSION
    assert res["ok"] is True
    assert res["primary_carrier"] == "fakehttp"
    assert res["active_carrier"] == "vaydns-noiz"
    assert res["switch_count"] >= 1

    # Stage 1: live encrypted FakeHTTP baseline
    assert res["stage1_primary"]["carrier"] == "fakehttp"
    assert res["stage1_primary"]["echo_ok"] is True

    # Stage 2: live 9-RR survivability probe detected TXT block + CAA sinkhole + TCP/53 ok
    probe = res["stage2_rr_survivability"]
    assert "TXT" in probe["blocked_rr_types"]
    assert "CAA" in probe["sinkholed_rr_types"]
    assert "SRV" in probe["surviving_rr_types"]
    assert probe["tcp53_fallback_ok"] is True

    # Stage 3: live VayDNS RR rotation + mid-session UDP/53 blackout -> Soar TCP/53 fallback
    s3 = res["stage3_vaydns_noiz"]
    assert s3["udp_echo_ok"] is True
    assert s3["tcp53_echo_ok"] is True
    assert s3["active_rr_after_rotation"] == "SRV"
    assert s3["rr_rotation_count"] >= 2
    assert s3["final_transport"] == "tcp"
    assert s3["tcp_fallbacks"] >= 1
    assert s3["server_stats"]["tcp_queries"] >= 1
    assert s3["stealth_audit"]["grade"] in ("A+", "A", "B", "C")

    # Telemetry events published to FailoverEventBus
    for evt_type in (
        "VAYDNS_RR_SURVIVABILITY_PROBED",
        "VAYDNS_RR_ROTATED",
        "VAYDNS_TCP53_FALLBACK",
        "VAYDNS_FAILOVER_ACTIVATED",
    ):
        assert evt_type in res["events_published"]

    # Bandit reward update
    assert res["bandit_update"]["arm_id"] == "vaydns-noiz:vaydns-9rr-noiz-tcp53"
    assert res["bandit_update"]["reward"] > 0.4


@pytest.mark.asyncio
async def test_live_vaydns_noiz_failover_from_dns_txt_windows() -> None:
    res = await run_live_vaydns_noiz_failover_test(
        primary_carrier="dns-txt",
        platform="windows",
        preset="mci-udp53-blackout",
        inject_udp53_blackout=True,
    )
    assert res["ok"] is True
    assert res["stage1_primary"]["carrier"] == "dns-txt"
    assert res["stage1_primary"]["echo_ok"] is True
    assert res["active_carrier"] == "vaydns-noiz"
    assert res["platform"] == "windows"
    assert res["stage3_vaydns_noiz"]["final_transport"] == "tcp"
    assert res["platform_plan"]["platform"] == "windows"
    assert res["platform_plan"]["apply_commands"]
    assert res["platform_plan"]["rollback_commands"]


@pytest.mark.asyncio
async def test_live_vaydns_noiz_failover_android_root_rr_rotation_only() -> None:
    res = await run_live_vaydns_noiz_failover_test(
        primary_carrier="fakehttp",
        platform="android-root",
        preset="noiz-max-stealth",
        inject_udp53_blackout=False,
    )
    assert res["ok"] is True
    assert res["platform"] == "android-root"
    assert res["platform_plan"]["platform"] == "android"
    assert res["platform_plan"]["requires_root_su"] is True
    assert any("su -c" in cmd for cmd in res["platform_plan"]["apply_commands"])
    assert res["stage3_vaydns_noiz"]["udp_echo_ok"] is True
    assert res["stage3_vaydns_noiz"]["active_rr_after_rotation"] == "SRV"
    assert res["stage3_vaydns_noiz"]["final_transport"] == "udp"


@pytest.mark.asyncio
async def test_live_vaydns_noiz_failover_rejects_invalid_primary() -> None:
    orch = VayDNSFailoverOrchestrator(
        config=VayDNSFailoverConfig(primary_carrier="invalid-carrier")
    )
    with pytest.raises(ValueError, match="Unsupported primary_carrier"):
        await orch.run_live_failover()
