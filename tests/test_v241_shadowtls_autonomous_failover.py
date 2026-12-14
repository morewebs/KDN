"""
Tests for Project KDN v2.41.0 — Autonomous ShadowTLS v3 Failover, Bandit Arm & Active-Probe Defense
===================================================================================================
Covers:
  1. SelfHealingFailoverDaemon NEXTGEN_FAILOVER_LADDER, CARRIER_DEFAULTS,
     EVASION_ESCALATION_PROFILES & active-probe-tls-downgrade-escalation drill
  2. ContextualBanditRouter shadowtls-v3:shadowtls-v3-strict-tls13 arm,
     active_probe_detected / tls_downgrade_attack fault penalties & live
     active-probe-tls-downgrade-drift convergence (dTS + D-UCB)
  3. Live 3-stage ShadowTLSFailoverOrchestrator (FakeHTTP -> ShadowTLS v3 &
     AnyTLS -> ShadowTLS v3): real loopback echo, strict TLS 1.2 downgrade
     rejection, active-probe passthrough immunity, bad_record_mac enforcement,
     FailoverEventBus telemetry, and FailoverDaemon + Bandit convergence
  4. Cross-platform recovery bundle verification for Windows, Linux, and Rooted Android (su)
"""

from __future__ import annotations

import pytest

from kdn.router import (
    ARM_BY_ID,
    BANDIT_SCENARIOS,
    CARRIER_DEFAULTS,
    DEFAULT_BANDIT_ARMS,
    DPI_FAULT_PENALTIES,
    DRILL_SCENARIOS,
    EVASION_ESCALATION_PROFILES,
    NEXTGEN_FAILOVER_LADDER,
    SHADOWTLS_FAILOVER_SCHEMA_VERSION,
    SUPPORTED_PRIMARY_CARRIERS,
    FailoverEventBus,
    run_failover_drill,
    run_live_bandit_simulation,
    run_live_shadowtls_v3_failover_test,
)


def test_failover_daemon_shadowtls_v3_registration_and_drill() -> None:
    assert "shadowtls-v3" in NEXTGEN_FAILOVER_LADDER
    assert "shadowtls-v3" in CARRIER_DEFAULTS
    assert CARRIER_DEFAULTS["shadowtls-v3"][1] >= 95
    assert "shadowtls-v3" in EVASION_ESCALATION_PROFILES
    assert "active-probe-tls-downgrade-escalation" in DRILL_SCENARIOS

    res = run_failover_drill("active-probe-tls-downgrade-escalation")
    assert res["scenario"] == "active-probe-tls-downgrade-escalation"
    assert res["final_carrier"] == "hysteria2"
    assert res["switch_count"] >= 2
    assert res["evasion_escalations"] >= 1
    assert res["open_circuits"] >= 4
    assert res["circuits"]["shadowtls-v3"]["state"] == "OPEN"
    assert any(
        ev.get("to_carrier") == "shadowtls-v3" or ev.get("carrier") == "shadowtls-v3"
        for ev in res["timeline"]
    )


@pytest.mark.asyncio
async def test_bandit_selector_shadowtls_v3_arm_and_drift_convergence() -> None:
    arm_id = "shadowtls-v3:shadowtls-v3-strict-tls13"
    assert arm_id in ARM_BY_ID
    assert any(a.arm_id == arm_id for a in DEFAULT_BANDIT_ARMS)
    assert "active_probe_detected" in DPI_FAULT_PENALTIES
    assert "tls_downgrade_attack" in DPI_FAULT_PENALTIES
    assert "active-probe-tls-downgrade-drift" in BANDIT_SCENARIOS

    for algo in ("discounted_thompson", "discounted_ucb1"):
        sim = await run_live_bandit_simulation(
            scenario="active-probe-tls-downgrade-drift",
            algorithm=algo,
            rounds_per_phase=36,
            seed=2410,
        )
        assert sim["passed"] is True
        assert sim["final_winning_arm"] == arm_id
        assert sim["final_carrier"] == "shadowtls-v3"
        assert sim["signature_verified"] is True
        assert sim["tamper_rejected"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("primary", SUPPORTED_PRIMARY_CARRIERS)
async def test_live_shadowtls_v3_autonomous_failover_loopback(primary: str) -> None:
    bus = FailoverEventBus()
    res = await run_live_shadowtls_v3_failover_test(
        primary_carrier=primary,
        platform="linux",
        preset="strict-icloud-tls13",
        event_bus=bus,
    )
    assert res["schema_version"] == SHADOWTLS_FAILOVER_SCHEMA_VERSION
    assert res["ok"] is True
    assert res["primary_carrier"] == primary
    assert res["active_carrier"] == "shadowtls-v3"
    assert res["stage1_primary"]["echo_ok"] is True
    assert res["stage2_downgrade_trap"]["downgrade_rejected"] is True
    assert res["stage2_downgrade_trap"]["strict_tls12_rejections"] >= 1
    assert res["stage3_shadowtls_v3"]["echo_ok"] is True
    assert res["stage3_shadowtls_v3"]["active_probe_immune"] is True
    assert res["stage3_shadowtls_v3"]["bad_record_mac_enforced"] is True
    assert res["stage3_shadowtls_v3"]["stealth_audit"]["grade"] == "A+"
    assert res["bandit_update"]["arm_id"] == "shadowtls-v3:shadowtls-v3-strict-tls13"
    assert res["bandit_update"]["reward"] > 0.7
    assert "SHADOWTLS_DOWNGRADE_REJECTED" in res["events_published"]
    assert "SHADOWTLS_ACTIVE_PROBE_DEFLECTED" in res["events_published"]
    assert "SHADOWTLS_FAILOVER_ACTIVATED" in res["events_published"]


@pytest.mark.asyncio
async def test_live_shadowtls_v3_failover_cross_platform_plans() -> None:
    for plat in ("windows", "linux", "android"):
        res = await run_live_shadowtls_v3_failover_test(
            primary_carrier="fakehttp",
            platform=plat,
        )
        assert res["ok"] is True
        assert res["platform"] == plat
        assert res["platform_plan"]["apply_commands"]
        assert res["platform_plan"]["rollback_commands"]
        if plat == "android":
            assert res["platform_plan"]["requires_root_su"] is True
            assert any("su -c" in cmd for cmd in res["platform_plan"]["apply_commands"])
