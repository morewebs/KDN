"""Tests for Project KDN v2.14.0 — Live Rooted Android (`su`) ADB & Magisk/KernelSU Runtime Verification Bridge."""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli.main import cli
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms.android_adb_bridge import (
    ANDROID_ADB_SCENARIOS,
    AndroidAdbBridge,
    SimulatedAndroidRootDevice,
    assess_dns_leak_risks,
    detect_root_framework,
    parse_adb_devices_output,
    parse_adb_port_list,
    run_android_adb_bridge_verification,
)
from kdn.router.live_runtime import FailoverEventBus


def test_v214_version_and_mcp_registration() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (2, 14, 0)
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_android_adb_bridge" in names
    assert len(TOOLS_SCHEMA) >= 34


def test_v214_adb_parsers_and_dns_leak_detector() -> None:
    raw_devices = (
        "List of devices attached\n"
        "emulator-5554\tdevice product:sdk_gphone model:Pixel_7 device:emu64x transport_id:1\n"
        "192.168.1.44:5555\tunauthorized transport_id:2\n"
    )
    devs = parse_adb_devices_output(raw_devices)
    assert len(devs) == 2
    assert devs[0].serial == "emulator-5554"
    assert devs[0].state == "device"
    assert devs[0].is_tcp is False
    assert devs[1].serial == "192.168.1.44:5555"
    assert devs[1].state == "unauthorized"
    assert devs[1].is_tcp is True

    ports = parse_adb_port_list("emulator-5554 tcp:1080 tcp:1080\nemulator-5554 tcp:5353 tcp:5353\n")
    assert len(ports) == 2
    assert ports[0]["local"] == "tcp:1080"

    assert detect_root_framework("28.1:MAGISK", "", "") == ("magisk", "28.1:MAGISK")
    assert detect_root_framework("", "ksud 1.0.2", "") == ("kernelsu", "ksud 1.0.2")
    assert detect_root_framework("", "", "apd 10910") == ("apatch", "apd 10910")
    assert detect_root_framework("", "", "") == ("none", "")

    risks = assess_dns_leak_risks(
        private_dns_mode="opportunistic",
        private_dns_specifier="dns.google",
        ipv6_route_out="default via fe80::1 dev rmnet_data0",
        nat_rules="",
        mangle_rules="",
    )
    assert len(risks) == 2
    assert any("Private DNS" in r for r in risks)
    assert any("IPv6" in r for r in risks)


def test_v214_healthy_magisk_hotspot_scenario() -> None:
    bus = FailoverEventBus()
    res = run_android_adb_bridge_verification(
        scenario="healthy-magisk-hotspot",
        auto_heal=True,
        deploy_module=True,
        bind_tunnels=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["capabilities"]["root_framework"] == "magisk"
    assert res["capabilities"]["ready_for_tproxy"] is True
    assert res["runtime_verification"]["healthy"] is True
    assert res["runtime_verification"]["drift_detected"] is False
    assert res["magisk_deploy"]["verified"] is True
    assert res["magisk_deploy"]["executed"] is True
    assert "magisk --install-module" in res["magisk_deploy"]["install_command"]
    assert res["adb_tunnels"]["verified"] is True
    assert res["events_published"] >= 3


def test_v214_netd_drift_and_private_dns_leak_auto_heal() -> None:
    bus = FailoverEventBus()
    # First check dry-run detection without healing
    sim = SimulatedAndroidRootDevice(scenario="netd-drift-private-dns-leak")
    bridge = AndroidAdbBridge(executor=sim, serial=sim.serial, event_bus=bus)
    caps = bridge.audit_device()
    assert caps.root_framework == "kernelsu"
    assert len(caps.dns_leak_risks) == 2

    dry_verify = bridge.verify_runtime(auto_heal=True, dry_run=True)
    assert dry_verify.drift_detected is True
    assert dry_verify.healthy is False
    assert dry_verify.applied_remediation is False
    assert len(dry_verify.remediation_commands) >= 6

    # Now execute full auto-heal + KernelSU deploy + ADB tunnels
    healed = run_android_adb_bridge_verification(
        scenario="netd-drift-private-dns-leak",
        auto_heal=True,
        deploy_module=True,
        bind_tunnels=True,
        event_bus=bus,
    )
    assert healed["passed"] is True
    rv = healed["runtime_verification"]
    assert rv["drift_detected"] is True
    assert rv["applied_remediation"] is True
    assert rv["post_heal_healthy"] is True
    assert rv["healthy"] is True
    assert "ksud module install" in healed["magisk_deploy"]["install_command"]
    assert healed["adb_tunnels"]["verified"] is True


def test_v214_unrooted_or_missing_tproxy_fallback() -> None:
    res = run_android_adb_bridge_verification(
        scenario="unrooted-or-missing-tproxy",
        auto_heal=True,
        deploy_module=True,
        bind_tunnels=True,
    )
    assert res["passed"] is True
    assert res["capabilities"]["root_granted"] is False
    assert res["capabilities"]["ready_for_tproxy"] is False
    assert res["capabilities"]["recommended_mode"] == "termux-userspace-adb-reverse"
    assert res["runtime_verification"] is None
    assert res["magisk_deploy"] is None
    assert res["adb_tunnels"]["verified"] is True


def test_v214_cli_mcp_sdk_and_telemetry_api() -> None:
    # 1. CLI
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["--json", "android-adb", "--mode", "verify", "--scenario", "netd-drift-private-dns-leak"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_data = json.loads(cli_res.output)
    assert cli_data["passed"] is True
    assert cli_data["runtime_verification"]["post_heal_healthy"] is True

    # 2. MCP Server + Agent SDK
    async def _run_mcp_and_sdk() -> None:
        server = KDNMCPServer()
        rpc_resp = await server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 214,
                "method": "tools/call",
                "params": {
                    "name": "kdn_android_adb_bridge",
                    "arguments": {
                        "action": "verify",
                        "scenario": "healthy-magisk-hotspot",
                    },
                },
            }
        )
        assert rpc_resp["result"]["isError"] is False
        mcp_payload = json.loads(rpc_resp["result"]["content"][0]["text"])
        assert mcp_payload["passed"] is True

        sdk = AutonomousBlackoutAgent()
        sdk_out = await sdk.android_adb_bridge(
            action="verify",
            scenario="netd-drift-private-dns-leak",
            auto_heal=True,
        )
        assert sdk_out["passed"] is True
        assert sdk_out["capabilities"]["root_framework"] == "kernelsu"

    asyncio.run(_run_mcp_and_sdk())

    # 3. Telemetry v3 API & GUI Workbench HTML
    client = TestClient(app)
    resp = client.post(
        "/api/v2/runtime/android-adb",
        json={"mode": "verify", "scenario": "netd-drift-private-dns-leak", "auto_heal": True},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["runtime_verification"]["post_heal_healthy"] is True

    html = client.get("/").text
    assert "runAndroidAdbBtn" in html
    assert f"v{__version__}" in html
    assert set(ANDROID_ADB_SCENARIOS) == {
        "healthy-magisk-hotspot",
        "netd-drift-private-dns-leak",
        "unrooted-or-missing-tproxy",
    }
