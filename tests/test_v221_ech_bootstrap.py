"""
Project KDN v2.21.0 — Encrypted Client Hello (ECH, RFC 9849) + DNS HTTPS RR (RFC 9460 Type 65)
& RFC 8484 DoH Bootstrap Engine Test Suite.
"""

from __future__ import annotations

import json
import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli.main import cli
from kdn.evasion import (
    ECH_SCENARIOS,
    ECH_VERSION_DRAFT_24,
    build_dns_https_query,
    build_dns_https_response,
    build_ech_outer_client_hello,
    classify_ech_censorship_scenario,
    decrypt_ech_outer_client_hello,
    encode_ech_config_list,
    encode_https_rr_rdata,
    generate_ech_keypair_and_config,
    inspect_wire_sni_visibility,
    parse_dns_https_response,
    parse_ech_config_list,
    parse_https_rr_rdata,
    run_live_ech_bootstrap_test,
    synthesize_ech_bundle,
)
from kdn.gui.app import app
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.live_runtime import FailoverEventBus


def test_rfc9849_ech_config_list_and_rfc9460_https_rr_roundtrip() -> None:
    _, rec, cfg_list, b64 = generate_ech_keypair_and_config(
        public_name="cloudflare-ech.com",
        config_id=0x77,
        seed="v221-codec-seed",
    )
    assert len(b64) > 20
    parsed_list = parse_ech_config_list(cfg_list)
    assert len(parsed_list) == 1
    assert parsed_list[0].version == ECH_VERSION_DRAFT_24
    assert parsed_list[0].config_id == 0x77
    assert parsed_list[0].public_name == "cloudflare-ech.com"
    assert parsed_list[0].public_key == rec.public_key
    assert encode_ech_config_list(parsed_list) == cfg_list

    # RFC 9460 DNS HTTPS (Type 65) RDATA roundtrip with SvcParam keys 1, 4, 5, 6
    rdata = encode_https_rr_rdata(
        priority=1,
        target_name=".",
        alpn=["h2", "h3"],
        ipv4hint=["104.16.132.229", "104.16.133.229"],
        ech_config_list=cfg_list,
        ipv6hint=["2606:4700::6810:84e5"],
    )
    parsed_rr = parse_https_rr_rdata(rdata)
    assert parsed_rr["priority"] == 1
    assert parsed_rr["alpn"] == ["h2", "h3"]
    assert parsed_rr["ipv4hint"] == ["104.16.132.229", "104.16.133.229"]
    assert parsed_rr["ipv6hint"] == ["2606:4700::6810:84e5"]
    assert parsed_rr["has_ech"] is True
    assert parsed_rr["ech_config_list_b64"] == b64

    # Full DNS Type 65 query/response + Iran Filternet 10.10.34.34 sinkhole detection
    q = build_dns_https_query("blocked-news.org", txid=0x1337)
    clean_resp = build_dns_https_response(q, rdata=rdata)
    parsed_clean = parse_dns_https_response(clean_resp)
    assert parsed_clean["ech_present"] is True
    assert parsed_clean["sinkhole_detected"] is False

    poison_resp = build_dns_https_response(q, poison_a_ip="10.10.34.34")
    parsed_poison = parse_dns_https_response(poison_resp)
    assert parsed_poison["ech_present"] is False
    assert parsed_poison["sinkhole_detected"] is True
    assert "10.10.34.34" in parsed_poison["a_records"]


def test_ech_outer_inner_client_hello_seal_open_dpi_blindness_and_grease() -> None:
    priv, rec, _, _ = generate_ech_keypair_and_config(
        public_name="cloudflare-ech.com",
        config_id=0x33,
        seed="v221-ch-seed",
    )
    outer_ch, meta = build_ech_outer_client_hello("secret-blocked.ir-bypass.org", rec)
    assert meta["outer_sni"] == "cloudflare-ech.com"
    assert meta["inner_sni"] == "secret-blocked.ir-bypass.org"

    # On-path DPI sees only cloudflare-ech.com, never the inner SNI
    audit = inspect_wire_sni_visibility(outer_ch, "secret-blocked.ir-bypass.org")
    assert audit["outer_sni_visible_on_wire"] == "cloudflare-ech.com"
    assert audit["inner_sni_leaked_on_wire"] is False
    assert audit["ech_extension_present"] is True
    assert audit["dpi_blind_to_inner_sni"] is True

    # Server decrypts and recovers exact inner SNI
    dec = decrypt_ech_outer_client_hello(outer_ch, priv, rec)
    assert dec["ok"] is True
    assert dec["outer_sni"] == "cloudflare-ech.com"
    assert dec["inner_sni"] == "secret-blocked.ir-bypass.org"

    # Tampered ciphertext fails AEAD authentication
    bad = bytearray(outer_ch)
    bad[-2] ^= 0xAA
    bad_dec = decrypt_ech_outer_client_hello(bytes(bad), priv, rec)
    assert bad_dec["ok"] is False

    # GREASE ECH probe carries 0xfe0d extension without inner SNI
    grease_ch, grease_meta = build_ech_outer_client_hello("unused.example", rec, grease_only=True)
    assert grease_meta["grease_only"] is True
    grease_audit = inspect_wire_sni_visibility(grease_ch, "unused.example")
    assert grease_audit["ech_extension_present"] is True
    assert grease_audit["inner_sni_leaked_on_wire"] is False


@pytest.mark.asyncio
async def test_live_doh_and_ech_tls_acceptor_loopback() -> None:
    bus = FailoverEventBus()
    res = await run_live_ech_bootstrap_test(
        inner_sni="blocked-journal.org",
        public_name="cloudflare-ech.com",
        simulate_isp_dns_poisoning=True,
        event_bus=bus,
    )
    assert res["passed"] is True
    assert res["isp_plaintext_dns"]["sinkhole_detected"] is True
    assert res["doh_bootstrap"]["ech_present"] is True
    assert res["doh_bootstrap"]["doh_requests_served"] == 1
    assert res["ech_handshake"]["dpi_audit"]["dpi_blind_to_inner_sni"] is True
    assert res["ech_handshake"]["server_ack"] == "ECH-OK:blocked-journal.org"
    assert res["ech_handshake"]["tampered_rejected"] is True
    assert res["events_published"] == 1


def test_ech_censorship_scenarios_and_cross_platform_synthesizer() -> None:
    for scen in ECH_SCENARIOS:
        res = classify_ech_censorship_scenario(scenario=scen, target_os="android-root")
        assert res["passed"] is True
        assert res["scenario"] == scen

    iran = classify_ech_censorship_scenario("iran-dns-type65-stripped")
    assert iran["ech_tls_viable"] is True
    assert iran["plaintext_type65_alive"] is False

    russia = classify_ech_censorship_scenario("russia-tspu-ech-dropped")
    assert russia["ech_tls_viable"] is False
    assert russia["recommended_carrier"] == "hysteria2"

    bundle = synthesize_ech_bundle(
        public_name="cloudflare-ech.com",
        inner_sni="blocked-news.org",
        target_os="windows",
        seed="v221-synth",
    )
    assert bundle["passed"] is True
    assert bundle["xray_tls_snippet"]["tlsSettings"]["echConfigList"] == bundle["ech_config_list_b64"]
    assert bundle["singbox_tls_snippet"]["ech"]["enabled"] is True
    assert set(bundle["all_platform_commands"].keys()) == {"linux", "windows", "android-root"}
    assert any("powershell" in cmd.lower() for cmd in bundle["platform_commands"])


@pytest.mark.asyncio
async def test_v221_ech_mcp_sdk_cli_and_gui_integration() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 21, 0)
    assert len(TOOLS_SCHEMA) >= 41
    assert any(t["name"] == "kdn_ech_bootstrap" for t in TOOLS_SCHEMA)

    # MCP direct dispatch
    srv = KDNMCPServer()
    mcp_res = await srv.dispatch_tool("kdn_ech_bootstrap", {"mode": "live_test", "inner_sni": "blocked.org"})
    assert mcp_res["passed"] is True

    # Agent SDK
    agent = AutonomousBlackoutAgent()
    sdk_res = await agent.run_ech_bootstrap(mode="scenario", scenario="russia-tspu-ech-dropped", target_os="linux")
    assert sdk_res["classification"] == "ECH_TLS_EXTENSION_BLOCKED_TSPU"

    # CLI subcommand
    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "ech-bootstrap", "--mode", "synth", "--os", "android-root"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["passed"] is True
    assert parsed["target_os"] == "android-root"

    # FastAPI Telemetry v3 endpoint + GUI HTML check
    client = TestClient(app)
    api_resp = client.post("/api/v2/evasion/ech-bootstrap", json={"mode": "live_test"})
    assert api_resp.status_code == 200
    assert api_resp.json()["passed"] is True

    html = client.get("/").text
    assert f"v{kdn.__version__}" in html
    assert "runEchBootstrapBtn" in html
