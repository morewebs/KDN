"""
Tests for Project KDN v2.65.0 — Offline Local AI Agent Triage &
MCP Tool-Call Benchmark Harness (`kdn.mcp.agent_bench`)
"""

from __future__ import annotations

import asyncio
import json

from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import (
    KDNMCPServer,
    TOOLS_SCHEMA,
    V265_TOOL_NAMES,
)
from kdn.mcp.agent_bench import (
    AGENT_BENCH_SCHEMA_VERSION,
    BLACKOUT_AGENT_BENCH_SCENARIOS,
    audit_mcp_tool_schemas,
    build_agent_bench_os_commands,
    run_agent_triage_benchmark,
)


def test_version_and_mcp_tool_registration() -> None:
    parts = tuple(int(x) for x in kdn.__version__.split("."))
    assert parts >= (2, 65, 0)
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_agent_bench" in names
    assert V265_TOOL_NAMES == ("kdn_agent_bench",)
    assert len(names) >= 85
    assert len(names) == len(set(names))


def test_mcp_tool_schema_audit_all_valid() -> None:
    audit = audit_mcp_tool_schemas()
    assert audit["total_registered_tools"] >= 85
    assert audit["duplicate_names"] == []
    assert audit["export_counts_match"] is True
    assert audit["openai_json_serializable"] is True
    assert audit["ollama_json_serializable"] is True
    assert audit["schema_issue_count"] == 0
    assert audit["schema_compliance_pct"] == 100.0
    assert sum(audit["domain_breakdown"].values()) == audit["total_registered_tools"]


def test_full_agent_triage_benchmark_both_formats() -> None:
    res = asyncio.run(run_agent_triage_benchmark(protocol_format="both", target_os="linux"))
    assert res["ok"] is True
    assert res["schema_version"] == AGENT_BENCH_SCHEMA_VERSION
    assert res["evidence_type"] == "local_mcp_agent_benchmark"
    assert res["total_runs"] == len(BLACKOUT_AGENT_BENCH_SCENARIOS) * 2
    assert res["passed_runs"] == res["total_runs"]
    assert res["pass_rate_pct"] == 100.0
    assert res["readiness_score"] == 100.0
    assert res["grade"] == "A_AGENT_READY"
    assert len(res["bench_sha256"]) == 64

    verdicts = {(r["scenario_id"], r["format"]): r["verdict"] for r in res["scenario_results"]}
    assert verdicts[("iran_nin_dns_blackout", "openai")] == "PASS"
    assert verdicts[("iran_nin_dns_blackout", "ollama")] == "PASS"
    assert verdicts[("unknown_tool_fallback_safety", "openai")] == "PASS_GRACEFUL_ERROR"
    assert verdicts[("unknown_tool_fallback_safety", "ollama")] == "PASS_GRACEFUL_ERROR"


def test_cross_os_commands_and_subset_filter() -> None:
    for os_name in ("windows", "linux", "android-root"):
        plan = build_agent_bench_os_commands(os_name)
        assert plan["target_os"] == os_name
        assert len(plan["commands"]) >= 2

    res = asyncio.run(
        run_agent_triage_benchmark(
            protocol_format="ollama",
            scenario_ids=["windows_sni_rst_desync", "unknown_tool_fallback_safety"],
            target_os="windows",
        )
    )
    assert res["total_runs"] == 2
    assert res["passed_runs"] == 2
    assert res["os_plan"]["target_os"] == "windows"


def test_mcp_dispatch_kdn_agent_bench() -> None:
    server = KDNMCPServer()
    res = asyncio.run(
        server.dispatch_tool(
            "kdn_agent_bench",
            {
                "protocol_format": "openai",
                "scenario_ids": ["iran_nin_dns_blackout", "outage_telemetry_escalation"],
                "target_os": "android-root",
            },
        )
    )
    assert res["ok"] is True
    assert res["total_runs"] == 2
    assert res["passed_runs"] == 2
    assert res["grade"] == "A_AGENT_READY"


def test_cli_agent_bench_subcommand() -> None:
    runner = CliRunner()
    result = runner.invoke(
        cli,
        ["agent-bench", "--format", "ollama", "--scenarios", "windows_sni_rst_desync", "--target-os", "windows"],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["ok"] is True
    assert data["passed_runs"] == 1
    assert data["grade"] == "A_AGENT_READY"


def test_fastapi_route_and_supervised_section_14() -> None:
    client = TestClient(app)
    r = client.post(
        "/api/v2/eval/agent-bench",
        json={"protocol_format": "openai", "scenario_ids": ["cellular_udp_dpi_fingerprint"], "target_os": "linux"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["passed_runs"] == 1
    assert body["grade"] == "A_AGENT_READY"

    r_bad = client.post("/api/v2/eval/agent-bench", json={"protocol_format": "invalid_fmt"})
    assert r_bad.status_code == 400

    page = client.get("/supervised")
    assert page.status_code == 200
    assert "sec-agent-bench" in page.text
    assert "/api/v2/eval/agent-bench" in page.text
