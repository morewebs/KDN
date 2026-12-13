"""Tests for Project KDN v2.15.0 — PCAP-Free Live DPI Signature Fingerprinter & Censorship-Block Classifier."""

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
from kdn.probe.dpi_classifier import (
    DPI_CLASSIFIER_SCENARIOS,
    DPIBlockClass,
    PCAPFreeDPIClassifier,
    SocketProbeObservation,
    run_dpi_classifier_scenario_async,
    run_live_dpi_classifier_test,
)
from kdn.router.live_runtime import FailoverEventBus


def test_v215_version_and_mcp_registration() -> None:
    assert tuple(int(p) for p in __version__.split(".")) >= (2, 15, 0)
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_dpi_classifier" in names
    assert len(TOOLS_SCHEMA) >= 35


def test_v215_deterministic_observation_classification() -> None:
    # 1. Forged TCP RST post-ClientHello with low middlebox hop ratio
    rst_verdict = PCAPFreeDPIClassifier.classify_observations(
        [
            SocketProbeObservation(
                probe_kind="tls_client_hello",
                target_host="example.org",
                target_port=443,
                sni="blocked.example.org",
                tcp_connected=True,
                connect_ms=48.0,
                first_byte_ms=11.0,
                control_rtt_ms=52.0,
                bytes_sent=517,
                bytes_received=0,
                packets_sent=1,
                error_kind="rst",
            )
        ]
    )
    assert rst_verdict.block_class == DPIBlockClass.TCP_RST_INJECTION_POST_CLIENTHELLO.value
    assert rst_verdict.confidence >= 0.95
    assert rst_verdict.middlebox_hop_ratio is not None and rst_verdict.middlebox_hop_ratio < 0.3
    assert rst_verdict.policy_signal_type == "carrier_rst_storm"

    # 2. DNS Sinkhole + HTTP Blockpage multi-signal
    sink_verdict = PCAPFreeDPIClassifier.classify_observations(
        [
            SocketProbeObservation(
                probe_kind="dns_udp",
                target_host="twitter.com",
                target_port=53,
                resolved_ips=["10.10.34.34"],
            ),
            SocketProbeObservation(
                probe_kind="http_get",
                target_host="twitter.com",
                target_port=80,
                tcp_connected=True,
                http_status=403,
                body_snippet='<iframe src="http://10.10.34.34/"></iframe>',
                error_kind="rst",
            ),
        ]
    )
    assert sink_verdict.block_class == DPIBlockClass.DNS_SINKHOLE_POISONING.value
    assert DPIBlockClass.HTTP_HOST_BLOCKPAGE_INJECTION.value in sink_verdict.secondary_blocks
    assert sink_verdict.recommended_carrier == "dns"

    # 3. Clean unfiltered observation
    clean_verdict = PCAPFreeDPIClassifier.classify_observations(
        [
            SocketProbeObservation(
                probe_kind="tls_client_hello",
                target_host="cdn.aparat.com",
                target_port=443,
                sni="cdn.aparat.com",
                tcp_connected=True,
                connect_ms=14.0,
                first_byte_ms=18.0,
                bytes_sent=517,
                bytes_received=128,
                packets_sent=1,
                error_kind="none",
                server_hello_seen=True,
            )
        ]
    )
    assert clean_verdict.block_class == DPIBlockClass.OPEN_UNFILTERED.value
    assert clean_verdict.mapped_regime == "OPEN_INTERNET"
    assert clean_verdict.policy_signal_type == "recovery_clean"


def test_v215_loopback_mci_rst_and_irancell_frag_scenarios() -> None:
    bus = FailoverEventBus()

    # Real local TCP socket RST injection via SO_LINGER(1, 0)
    mci = run_live_dpi_classifier_test(
        scenario="mci-rst-injection",
        target_os="linux",
        asn="AS197207",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert mci["passed"] is True
    assert mci["verdict"]["block_class"] == DPIBlockClass.TCP_RST_INJECTION_POST_CLIENTHELLO.value
    assert mci["policy_handoff"]["signal_ingested"]["signal_type"] == "carrier_rst_storm"
    assert mci["events_published"] >= 1

    # Real local TCP socket TLS fragmentation blocking (plain succeeds, 5B split resets)
    irancell = run_live_dpi_classifier_test(
        scenario="irancell-tls-frag-block",
        target_os="windows",
        asn="AS44244",
        feed_policy_controller=True,
        event_bus=bus,
    )
    assert irancell["passed"] is True
    assert irancell["verdict"]["block_class"] == DPIBlockClass.TLS_FRAGMENTATION_BLOCKED.value
    assert irancell["verdict"]["recommended_evasion"] == "wrong-seq-firefox"
    assert irancell["policy_handoff"]["policy_changed"] is True
    assert irancell["policy_handoff"]["resulting_state"]["active_constraints"]["tls_frag_blocked"] is True


def test_v215_loopback_graylist_throttle_sinkhole_and_nin_scenarios() -> None:
    # 1. 6-10 packet graylist throttling over live loopback sockets
    throttle = run_live_dpi_classifier_test(
        scenario="filternet-graylist-throttle",
        target_os="android-root",
        asn="AS58224",
        feed_policy_controller=True,
    )
    assert throttle["passed"] is True
    assert throttle["verdict"]["block_class"] == DPIBlockClass.GRAYLIST_PACKET_THROTTLING.value
    assert throttle["policy_handoff"]["resulting_state"]["active_constraints"]["packet_count_throttle"] is True

    # 2. TCI DNS sinkhole + HTTP blockpage injection
    sink = run_live_dpi_classifier_test(scenario="tci-dns-http-sinkhole", asn="AS58224")
    assert sink["passed"] is True
    assert sink["verdict"]["block_class"] == DPIBlockClass.DNS_SINKHOLE_POISONING.value
    assert DPIBlockClass.HTTP_HOST_BLOCKPAGE_INJECTION.value in sink["verdict"]["secondary_blocks"]

    # 3. NIN protocol whitelist + silent SNI blackhole
    nin = run_live_dpi_classifier_test(scenario="nin-protocol-whitelist", asn="AS43754")
    assert nin["passed"] is True
    assert nin["verdict"]["block_class"] == DPIBlockClass.SILENT_SNI_BLACKHOLE.value
    assert DPIBlockClass.PROTOCOL_WHITELIST_UDP_DROP.value in nin["verdict"]["secondary_blocks"]
    assert nin["verdict"]["mapped_regime"] == "NIN_INTRANET_ONLY"

    # 4. Clean open-unfiltered loopback
    clean = run_live_dpi_classifier_test(scenario="open-unfiltered")
    assert clean["passed"] is True
    assert clean["verdict"]["block_class"] == DPIBlockClass.OPEN_UNFILTERED.value
    assert len(DPI_CLASSIFIER_SCENARIOS) == 6


def test_v215_cli_mcp_sdk_and_telemetry_api() -> None:
    # 1. CLI
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["--json", "dpi-classify", "--mode", "scenario", "--scenario", "irancell-tls-frag-block"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    cli_data = json.loads(cli_res.output)
    assert cli_data["passed"] is True
    assert cli_data["verdict"]["block_class"] == DPIBlockClass.TLS_FRAGMENTATION_BLOCKED.value

    # 2. MCP Server + Agent SDK
    async def _run_mcp_and_sdk() -> None:
        server = KDNMCPServer()
        rpc_resp = await server.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 215,
                "method": "tools/call",
                "params": {
                    "name": "kdn_dpi_classifier",
                    "arguments": {
                        "mode": "scenario",
                        "scenario": "mci-rst-injection",
                        "asn": "AS197207",
                    },
                },
            }
        )
        assert rpc_resp is not None
        payload = json.loads(rpc_resp["result"]["content"][0]["text"])
        assert payload["passed"] is True
        assert payload["verdict"]["block_class"] == DPIBlockClass.TCP_RST_INJECTION_POST_CLIENTHELLO.value

        agent = AutonomousBlackoutAgent(mcp_server=server)
        sdk_res = await agent.dpi_classify(scenario="filternet-graylist-throttle", asn="AS44244")
        assert sdk_res["passed"] is True
        assert sdk_res["verdict"]["block_class"] == DPIBlockClass.GRAYLIST_PACKET_THROTTLING.value

    asyncio.run(_run_mcp_and_sdk())

    # 3. Telemetry v3 API & GUI Workbench
    client = TestClient(app)
    resp = client.post(
        "/api/v2/probe/dpi-classify",
        json={"mode": "scenario", "scenario": "tci-dns-http-sinkhole", "asn": "AS58224"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["passed"] is True
    assert body["verdict"]["block_class"] == DPIBlockClass.DNS_SINKHOLE_POISONING.value

    gui_resp = client.get("/")
    assert gui_resp.status_code == 200
    assert "runDpiClassifyBtn" in gui_resp.text
    assert f"v{__version__}" in gui_resp.text
