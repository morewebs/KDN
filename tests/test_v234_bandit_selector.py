"""Tests for Project KDN v2.34.0 Multi-Armed Bandit Adaptive Carrier & Evasion Selector."""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.cli.main import cli
from kdn.gui import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.bandit_selector import (
    ARM_BY_ID,
    BANDIT_SCENARIOS,
    SUPPORTED_ALGORITHMS,
    BanditContext,
    BanditObservation,
    ContextualBanditRouter,
    build_bandit_runtime_plan,
    compute_observation_reward,
    restore_bandit_state,
    run_bandit_select,
    run_live_bandit_simulation,
    seal_bandit_state,
    verify_bandit_state,
)
from kdn.router.policy_controller import AutonomousPolicyController, CensorshipSignal


def test_multi_objective_reward_bounds_and_dpi_penalties() -> None:
    """Reward function stays in [0, 1] and strongly penalizes DPI faults & failures."""
    r_clean = compute_observation_reward(
        BanditObservation(
            arm_id="fakehttp:cdn-hls-mimicry",
            success=True,
            rtt_ms=65.0,
            throughput_kbps=3500.0,
            packet_loss_pct=0.5,
            dpi_fault=None,
        )
    )
    r_throttled = compute_observation_reward(
        BanditObservation(
            arm_id="fakehttp:cdn-hls-mimicry",
            success=True,
            rtt_ms=340.0,
            throughput_kbps=600.0,
            packet_loss_pct=18.0,
            dpi_fault="udp_throttle",
        )
    )
    r_rst = compute_observation_reward(
        BanditObservation(
            arm_id="splithttp:tls-record-split",
            success=False,
            rtt_ms=1100.0,
            throughput_kbps=0.0,
            packet_loss_pct=100.0,
            dpi_fault="rst_injection",
        )
    )
    assert 0.85 <= r_clean <= 1.0
    assert 0.20 <= r_throttled < r_clean
    assert r_rst == 0.0


@pytest.mark.asyncio
async def test_all_scenarios_converge_under_discounted_thompson_and_ucb1() -> None:
    """Both dTS and D-UCB detect regime drift and converge on the true Phase 2 winner."""
    for alg in SUPPORTED_ALGORITHMS:
        for scenario in BANDIT_SCENARIOS:
            res = await run_live_bandit_simulation(
                scenario=scenario,
                algorithm=alg,
                rounds_per_phase=36,
                target_os="linux",
                feed_policy_controller=True,
            )
            assert res["passed"] is True, f"{alg}/{scenario} failed: {res}"
            assert res["final_winning_arm"] == res["expected_phase2_best"]
            assert res["drift_detected"] is True
            assert len(res["drift_events"]) >= 1
            assert res["signature_verified"] is True
            assert res["tamper_rejected"] is True
            assert res["policy_handoff"]["changed"] is True


def test_bandit_hmac_state_seal_restore_and_tamper_rejection() -> None:
    """Signed bandit state round-trips cleanly and rejects tampered payloads or wrong keys."""
    key = b"kdn-bandit-unit-test-key"
    ctx = BanditContext(asn="AS44244", regime="SNI_DPI_FILTERED", time_bucket="peak_evening")
    router = ContextualBanditRouter(algorithm="discounted_thompson", seed=42)
    for _ in range(5):
        router.update(
            ctx,
            BanditObservation(
                arm_id="hysteria2:hysteria2-gecko-brutal",
                success=True,
                rtt_ms=90.0,
                throughput_kbps=3200.0,
                packet_loss_pct=4.0,
            ),
        )

    signed = seal_bandit_state(router, hmac_key=key, ctx=ctx)
    assert verify_bandit_state(signed, hmac_key=key) is True
    assert verify_bandit_state(signed, hmac_key=b"wrong-key") is False

    restored = restore_bandit_state(signed, hmac_key=key)
    assert restored.total_updates == 5
    restored_tbl = restored._ensure_context(ctx)
    best_restored = max(restored_tbl.values(), key=lambda st: st.posterior_mean)
    assert best_restored.arm_id == "hysteria2:hysteria2-gecko-brutal"
    assert best_restored.raw_pulls == 5

    tampered = json.loads(json.dumps(signed))
    tampered["contexts"][ctx.key()]["hysteria2:hysteria2-gecko-brutal"]["alpha"] = 999.0
    assert verify_bandit_state(tampered, hmac_key=key) is False
    with pytest.raises(ValueError, match="HMAC-SHA256"):
        restore_bandit_state(tampered, hmac_key=key)


def test_concept_drift_shock_decay_reduces_stale_leader() -> None:
    """Consecutive DPI faults on a formerly winning arm trigger drift shock decay."""
    ctx = BanditContext(asn="AS197207", regime="SNI_DPI_FILTERED", time_bucket="peak_evening")
    router = ContextualBanditRouter(algorithm="discounted_thompson", drift_window=4, seed=99)

    for _ in range(6):
        router.update(
            ctx,
            BanditObservation(
                arm_id="splithttp:ech-doh-splithttp",
                success=True,
                rtt_ms=80.0,
                throughput_kbps=3400.0,
            ),
        )
    before_mean = router._ensure_context(ctx)["splithttp:ech-doh-splithttp"].posterior_mean
    assert before_mean > 0.70

    # Sudden ECH lockdown -> 2 consecutive DPI faults on incumbent leader
    drift_seen = False
    for _ in range(3):
        upd = router.update(
            ctx,
            BanditObservation(
                arm_id="splithttp:ech-doh-splithttp",
                success=False,
                rtt_ms=1100.0,
                throughput_kbps=0.0,
                packet_loss_pct=100.0,
                dpi_fault="ech_drop",
            ),
        )
        if upd["drift_detected"]:
            drift_seen = True
    after_mean = router._ensure_context(ctx)["splithttp:ech-doh-splithttp"].posterior_mean
    assert drift_seen is True
    assert after_mean < before_mean - 0.25


def test_cross_platform_runtime_plans_windows_linux_android() -> None:
    """Winning arm produces apply/verify/rollback plans for Windows, Linux, and Rooted Android."""
    spec = ARM_BY_ID["hysteria2:hysteria2-gecko-brutal"]
    plan = build_bandit_runtime_plan(spec, target_os="android-root")
    assert plan["selected_os"] == "android-root"
    all_p = plan["all_platforms"]
    assert any("su -c" in cmd for cmd in all_p["android-root"]["apply"])
    assert any("su -c" in cmd for cmd in all_p["android-root"]["rollback"])
    assert any("windivert" in cmd.lower() for cmd in all_p["windows"]["apply"])
    assert any("nft" in cmd for cmd in all_p["linux"]["rollback"])


def test_policy_controller_handles_bandit_arm_selected_signal() -> None:
    """AutonomousPolicyController records bandit_arm_selected constraints cleanly."""
    ctrl = AutonomousPolicyController()
    tr = ctrl.evaluate_signal(
        CensorshipSignal(
            signal_type="bandit_arm_selected",
            details={
                "arm_id": "fakehttp:cdn-hls-mimicry",
                "carrier": "fakehttp",
                "evasion_strategy": "cdn-hls-mimicry",
                "algorithm": "discounted_thompson",
                "asn": "AS197207",
                "time_bucket": "peak_evening",
                "posterior_mean": 0.912,
                "drift_events": 1,
                "passed": True,
            },
        )
    )
    assert tr["changed"] is True
    c = tr["state"]["active_constraints"]
    assert c["bandit_arm_id"] == "fakehttp:cdn-hls-mimicry"
    assert c["bandit_carrier"] == "fakehttp"
    assert c["bandit_algorithm"] == "discounted_thompson"
    assert c["bandit_asn"] == "AS197207"
    assert c["bandit_drift_events"] == 1
    assert c["bandit_passed"] is True


@pytest.mark.asyncio
async def test_mcp_sdk_fastapi_and_gui_workbench_integration() -> None:
    """54th MCP tool, Agent SDK wrapper, FastAPI /api/v2/bandit/*, and GUI button are wired."""
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_bandit_select" in tool_names
    assert len(tool_names) >= 54

    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool(
        "kdn_bandit_select",
        {
            "mode": "simulate",
            "scenario": "irancell-cellular-udp-loss",
            "algorithm": "discounted_ucb1",
            "target_os": "android-root",
        },
    )
    assert mcp_res["passed"] is True
    assert mcp_res["final_winning_arm"] == "hysteria2:hysteria2-gecko-brutal"

    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_bandit_selector(
        mode="select",
        asn="AS58224",
        regime="NIN_INTRANET_ONLY",
        time_bucket="midnight_window",
        target_os="windows",
    )
    assert sdk_res["passed"] is True
    assert sdk_res["signature_verified"] is True
    assert sdk_res["runtime_plan"]["selected_os"] == "windows"

    client = TestClient(app)
    post_resp = client.post(
        "/api/v2/bandit/select",
        json={
            "mode": "simulate",
            "scenario": "iran-evening-dpi-shift",
            "algorithm": "discounted_thompson",
            "target_os": "linux",
        },
    )
    assert post_resp.status_code == 200
    body = post_resp.json()
    assert body["passed"] is True
    assert body["final_winning_arm"] == "fakehttp:cdn-hls-mimicry"

    hist_resp = client.get("/api/v2/bandit/history?limit=8")
    assert hist_resp.status_code == 200
    hist = hist_resp.json()
    assert hist["count"] >= 1
    assert hist["runs"][-1]["winning_arm"] == "fakehttp:cdn-hls-mimicry"

    gui_resp = client.get("/")
    assert gui_resp.status_code == 200
    assert "runBanditSelectBtn" in gui_resp.text
    assert "v2.34.0" in gui_resp.text


def test_cli_bandit_command() -> None:
    """58th CLI command `kdn bandit` runs in simulate and select modes with JSON output."""
    runner = CliRunner()
    res = runner.invoke(
        cli,
        [
            "--json",
            "bandit",
            "--mode",
            "simulate",
            "--scenario",
            "shatel-quic-throttle-recovery",
            "--algorithm",
            "discounted-thompson",
            "--os",
            "windows",
        ],
    )
    assert res.exit_code == 0, res.output
    data = json.loads(res.output)
    assert data["passed"] is True
    assert data["final_winning_arm"] == "splithttp:tls-record-split"
    assert data["drift_detected"] is True
    assert data["signature_verified"] is True

    sel_res = runner.invoke(
        cli,
        [
            "--json",
            "bandit",
            "--mode",
            "select",
            "--asn",
            "AS44244",
            "--regime",
            "DNS_ONLY_SURVIVAL",
            "--os",
            "android-root",
        ],
    )
    assert sel_res.exit_code == 0, sel_res.output
    sel_data = json.loads(sel_res.output)
    assert sel_data["passed"] is True
    assert sel_data["signature_verified"] is True
