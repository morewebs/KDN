"""
Project KDN v2.22.0 — Live ECH-Wrapped SplitHTTP Carrier & Autonomous ECH Policy
Auto-Upgrade / TSPU Pivot Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.apps import KDNExitDispatcher
from kdn.carriers import (
    SplitHTTPCarrierClient,
    SplitHTTPCarrierServer,
    SplitHTTPConfig,
    run_live_ech_splithttp_test,
)
from kdn.cli.main import cli
from kdn.crypto import KeyPair
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
    run_policy_autotuner_scenario,
)


@pytest.mark.asyncio
async def test_live_doh_bootstrapped_ech_splithttp_loopback() -> None:
    bus = FailoverEventBus()
    res = await run_live_ech_splithttp_test(
        inner_sni="blocked-press.ir-bypass.org",
        public_name="cloudflare-ech.com",
        payload_bytes=1536,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["isp_plaintext_dns"]["sinkhole_detected"] is True
    assert res["doh_bootstrap"]["ech_present"] is True
    assert res["doh_bootstrap"]["doh_requests_served"] == 1
    sess = res["splithttp_session"]
    assert sess["mode"] == "splithttp-ech-sse"
    assert sess["ech_enabled"] is True
    assert sess["dpi_blind_to_inner_sni"] is True
    assert sess["server_recovered_inner_sni"] == "blocked-press.ir-bypass.org"
    assert sess["echo_ok"] is True
    assert sess["tampered_rejected"] is True
    assert sess["ech_accepted_count"] == 1
    assert sess["ech_rejected_count"] == 1
    assert res["events_published"] == 1


@pytest.mark.asyncio
async def test_splithttp_backward_compatible_non_ech_mode() -> None:
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    srv = SplitHTTPCarrierServer(
        SplitHTTPConfig(host="127.0.0.1", port=0, enable_ech=False),
        kp,
        dispatcher.handle_stream,
    )
    await srv.start()
    try:
        cli_inst = SplitHTTPCarrierClient(
            SplitHTTPConfig(host="127.0.0.1", port=srv.bound_port, frag_delay_ms=1.0, enable_ech=False),
            kp.public_bytes,
        )
        sess = await cli_inst.connect()
        assert sess.metrics.extra["ech_enabled"] is False
        assert sess.metrics.extra["mode"] == "splithttp-sse"
        st = await sess.mux.open_stream("subsys:echo")
        await st.write(b"CLASSIC-SPLITHTTP-OK")
        assert await st.readexactly(20) == b"CLASSIC-SPLITHTTP-OK"
        await st.close()
        await sess.close()
    finally:
        await srv.stop()


def test_policy_controller_ech_doh_upgrade_and_tspu_pivot() -> None:
    bus = FailoverEventBus()
    ctrl = AutonomousPolicyController(
        config=PolicyControllerConfig(target_os="android-root", asn="AS44244"),
        event_bus=bus,
    )
    # 1. DoH rescues DNS Type 65 HTTPS RR -> automatically upgrades to RFC 9849 ECH on SplitHTTP
    r1 = ctrl.evaluate_signal(
        CensorshipSignal(
            "ech_doh_rescued",
            source="ech_bootstrap",
            asn="AS44244",
            details={"public_name": "cloudflare-ech.com"},
        ),
        now_ts=1765584000.0,
    )
    assert r1["changed"] is True
    assert ctrl.state.primary_carrier == "splithttp"
    assert ctrl.state.evasion_strategy == "ech-rfc9849-doh-type65"
    assert ctrl.state.sni_candidate == "cloudflare-ech.com"
    assert ctrl.state.active_constraints["ech_doh_bootstrapped"] is True
    hooks1 = r1["transition"]["platform_hooks"]
    assert any("ech-bootstrap" in cmd for cmd in hooks1["windows"])
    assert any("ech-bootstrap" in cmd for cmd in hooks1["linux"])
    assert any("ech-bootstrap" in cmd for cmd in hooks1["android_root"])

    # 2. TSPU actively drops 0xfe0d ECH ClientHello -> quarantines ECH and pivots away
    r2 = ctrl.evaluate_signal(
        CensorshipSignal("ech_extension_dropped", source="ech_grease_probe", asn="AS44244"),
        now_ts=1765584010.0,
    )
    assert r2["changed"] is True
    assert "ech-doh-splithttp" in ctrl.state.quarantined_strategies
    assert ctrl.state.evasion_strategy != "ech-rfc9849-doh-type65"
    assert ctrl.state.active_constraints["ech_extension_blocked_tspu"] is True

    # 3. Built-in scenario drill passes cleanly
    drill = run_policy_autotuner_scenario("ech-doh-upgrade-and-tspu-pivot", target_os="windows")
    assert drill["passed"] is True
    assert drill["steps_executed"] == 3
    assert drill["snapshot"]["state"]["primary_carrier"] == "hysteria2"


@pytest.mark.asyncio
async def test_v222_ech_splithttp_mcp_sdk_cli_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 22, 0)
    assert len(TOOLS_SCHEMA) >= 42
    assert any(t["name"] == "kdn_ech_splithttp_test" for t in TOOLS_SCHEMA)

    # MCP direct dispatch
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool("kdn_ech_splithttp_test", {"mode": "combined", "payload_bytes": 512})
    assert mcp_res["passed"] is True
    assert mcp_res["live_ech_splithttp"]["splithttp_session"]["dpi_blind_to_inner_sni"] is True

    # Agent SDK
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_ech_splithttp_test(mode="policy_drill", target_os="linux")
    assert sdk_res["passed"] is True
    assert sdk_res["scenario"] == "ech-doh-upgrade-and-tspu-pivot"

    # CLI subcommand (sync policy-drill path inside async test)
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "ech-splithttp-test", "--mode", "policy-drill", "--os", "android-root"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["scenario"] == "ech-doh-upgrade-and-tspu-pivot"

    # FastAPI Telemetry v3 endpoint + GUI HTML check
    client = TestClient(app)
    api_resp = client.post("/api/v2/runtime/ech-splithttp-test", json={"mode": "combined", "payload_bytes": 256})
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runEchSplitHttpBtn" in html


def test_v222_cli_ech_splithttp_live_test() -> None:
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "ech-splithttp-test", "--mode", "live-test", "--payload-bytes", "256"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["splithttp_session"]["echo_ok"] is True
    assert parsed["splithttp_session"]["dpi_blind_to_inner_sni"] is True
