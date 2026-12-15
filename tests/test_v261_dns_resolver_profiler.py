"""Tests for Project KDN v2.61.0 — Chinvat / VayDNS Adaptive Resolver Fleet Profiler."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.dns_resolver_profiler import (
    DNS_PROFILER_SCHEMA_VERSION,
    ResolverProbeSample,
    build_dns_profiler_os_commands,
    build_sample_blackout_resolver_fleet,
    is_poisoned_answer_ip,
    profile_dns_resolver_fleet,
    score_resolver_sample,
)


def test_poisoned_sinkhole_ip_detection_and_quarantine() -> None:
    assert is_poisoned_answer_ip("10.10.34.35") is True
    assert is_poisoned_answer_ip("127.0.0.1") is True
    assert is_poisoned_answer_ip("192.168.1.1") is True
    assert is_poisoned_answer_ip("93.184.216.34") is False

    poisoned = ResolverProbeSample(
        resolver_id="bad-isp-dns",
        endpoint="203.0.113.53:53",
        rtt_p50_ms=10.0,
        rtt_p95_ms=15.0,
        canary_answer_ips=["10.10.34.35"],
        nxdomain_hijack_detected=True,
    )
    scored = score_resolver_sample(poisoned)
    assert scored["is_poisoned"] is True
    assert scored["tier"] == "QUARANTINED_POISONED"
    assert scored["score"] <= 12.0


def test_cname_fallback_and_edns512_mtu_scaling() -> None:
    cname_only = ResolverProbeSample(
        resolver_id="cname-only",
        endpoint="185.51.200.2:53",
        rtt_p50_ms=50.0,
        rtt_p95_ms=120.0,
        loss_pct=4.0,
        edns0_max_bytes=512,
        qtype_survival={"TXT": 0.0, "CNAME": 0.95, "AAAA": 0.90, "NULL": 0.0},
        burst_qps_sustained=12.0,
    )
    scored = score_resolver_sample(cname_only)
    params = scored["recommended_carrier_params"]
    assert params["qtype"] == "CNAME"
    assert params["tunnel_mtu_bytes"] <= 360
    assert params["max_label_len"] == 42


def test_sample_fleet_profiling_weights_and_quarantine() -> None:
    fleet = build_sample_blackout_resolver_fleet()
    res = profile_dns_resolver_fleet(fleet, target_os="windows", max_primary_pool=3)
    assert res["ok"] is True
    assert res["schema_version"] == DNS_PROFILER_SCHEMA_VERSION
    assert res["evidence_type"] == "loopback_resolver_simulation"
    assert res["total_resolvers_evaluated"] == 5
    assert "sinkhole-poisoned-isp" in res["quarantined_poisoned_ids"]

    pool = res["multiplex_pool"]
    assert len(pool) == 3
    pool_ids = {p["resolver_id"] for p in pool}
    assert "sinkhole-poisoned-isp" not in pool_ids
    assert "heavily-throttled-udp" not in pool_ids
    assert abs(sum(p["weight"] for p in pool) - 1.0) < 0.01
    assert res["recommended_primary"]["resolver_id"] == "edge-doh-primary"
    assert len(res["profile_sha256"]) == 64


def test_cross_os_commands_for_windows_linux_android() -> None:
    for os_name in ("windows", "linux", "android-root"):
        plan = build_dns_profiler_os_commands(os_name)
        assert plan["target_os"] == os_name
        assert "kdn dns-profile" in plan["cli_sample_demo"]


def test_mcp_tool_81_kdn_dns_resolver_profiler() -> None:
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_dns_resolver_profiler" in names
    assert len(TOOLS_SCHEMA) >= 81

    srv = KDNMCPServer()
    res = asyncio.run(
        srv.dispatch_tool(
            "kdn_dns_resolver_profiler",
            {"mode": "sample_demo", "target_os": "android-root", "max_primary_pool": 2},
        )
    )
    assert res["ok"] is True
    assert res["usable_pool_count"] == 2
    assert res["os_plan"]["target_os"] == "android-root"


def test_cli_subcommand_85_dns_profile(tmp_path: Path) -> None:
    runner = CliRunner()
    out_demo = runner.invoke(cli, ["dns-profile", "--sample-demo", "--target-os", "linux"])
    assert out_demo.exit_code == 0, out_demo.output
    data = json.loads(out_demo.output)
    assert data["ok"] is True
    assert data["evidence_type"] == "loopback_resolver_simulation"

    custom_file = tmp_path / "probes.json"
    custom_file.write_text(
        json.dumps(
            [
                {
                    "resolver_id": "live-isp-r1",
                    "endpoint": "178.22.122.100:53",
                    "transport": "udp53",
                    "rtt_p50_ms": 30.0,
                    "rtt_p95_ms": 60.0,
                    "loss_pct": 1.0,
                    "edns0_max_bytes": 1232,
                    "qtype_survival": {"TXT": 0.96, "CNAME": 0.98, "AAAA": 1.0, "NULL": 0.0},
                    "burst_qps_sustained": 20.0,
                    "canary_answer_ips": ["93.184.216.34"],
                }
            ]
        ),
        encoding="utf-8",
    )
    out_live = runner.invoke(cli, ["dns-profile", "--samples-json", str(custom_file)])
    assert out_live.exit_code == 0, out_live.output
    live_data = json.loads(out_live.output)
    assert live_data["ok"] is True
    assert live_data["evidence_type"] == "live_isp_measurement"
    assert live_data["recommended_primary"]["resolver_id"] == "live-isp-r1"


def test_fastapi_route_and_supervised_section_10() -> None:
    client = TestClient(app)
    r_demo = client.post(
        "/api/v2/eval/dns-resolver-profile",
        json={"mode": "sample_demo", "target_os": "linux"},
    )
    assert r_demo.status_code == 200
    body = r_demo.json()
    assert body["ok"] is True
    assert body["total_resolvers_evaluated"] == 5

    r_bad = client.post(
        "/api/v2/eval/dns-resolver-profile",
        json={"mode": "profile", "samples": []},
    )
    assert r_bad.status_code == 400

    r_html = client.get("/supervised")
    assert r_html.status_code == 200
    assert "10. Chinvat / VayDNS Adaptive Resolver Fleet Profiler" in r_html.text
    assert "/api/v2/eval/dns-resolver-profile" in r_html.text
