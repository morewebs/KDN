"""
Project KDN v2.65.0 — Offline Local AI Agent Triage & MCP Tool-Call Benchmark
Harness (`kdn.mcp.agent_bench`)
=============================================================================

Audits all registered KDN MCP tools (`TOOLS_SCHEMA`) and their exported
OpenAI/vLLM and Ollama function-calling schemas, then executes deterministic
multi-regime blackout triage scenarios directly through `dispatch_agent_tool_call`
to verify routing accuracy, argument schema conformance, OpenAI/Ollama parity,
and fail-closed unknown-tool rejection.

Strictly scoped to Windows, Linux, and Rooted Android (`su`) workflows.
Honest provenance: every benchmark emits `evidence_type: "local_mcp_agent_benchmark"`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Sequence

AGENT_BENCH_SCHEMA_VERSION = "kdn.agent_bench.v1"

VALID_PROTOCOL_FORMATS = ("openai", "ollama", "both")
VALID_TARGET_OSES = ("windows", "linux", "android-root")

BLACKOUT_AGENT_BENCH_SCENARIOS: List[Dict[str, Any]] = [
    {
        "scenario_id": "iran_nin_dns_blackout",
        "regime": "IRAN_NIN_DNS_SINKHOLE",
        "description": "Profile Chinvat/VayDNS resolvers and quarantine poisoned DNS sinkholes.",
        "tool_name": "kdn_dns_resolver_profiler",
        "arguments": {"mode": "sample_demo", "max_primary_pool": 3, "target_os": "linux"},
        "expected_keys": ["ranked_resolvers", "multiplex_pool", "quarantined_poisoned_ids"],
        "expect_error": False,
    },
    {
        "scenario_id": "cellular_udp_dpi_fingerprint",
        "regime": "CELLULAR_UDP_DPI_THROTTLE",
        "description": "Audit AmneziaWG 2.0/3.1 & QUIC/MASQUE wire entropy and mod-16 padding.",
        "tool_name": "kdn_udp_fingerprint_audit",
        "arguments": {"cps_preset": "quic_initial", "num_data_packets": 16, "target_os": "android-root"},
        "expected_keys": ["ranked_profiles", "recommended_profile", "audit_sha256"],
        "expect_error": False,
    },
    {
        "scenario_id": "windows_sni_rst_desync",
        "regime": "TLS_SNI_ACTIVE_RST",
        "description": "Verify Windows WinDivert filter safety and IPv4/TCP mid-SNI split integrity.",
        "tool_name": "kdn_windivert_audit",
        "arguments": {"target_sni": "api.github.com", "fake_ttl": 3, "target_os": "windows"},
        "expected_keys": ["ranked_modes", "recommended_mode", "packet_split_integrity"],
        "expect_error": False,
    },
    {
        "scenario_id": "outage_telemetry_escalation",
        "regime": "MULTI_VECTOR_BLACKOUT_ESCALATION",
        "description": "Diff pre/post outage Prometheus metrics and correlate alerts to carrier mitigations.",
        "tool_name": "kdn_telemetry_diff",
        "arguments": {"mode": "preset_demo", "preset": "iran-nin-2026-escalation", "target_os": "linux"},
        "expected_keys": ["carrier_diffs", "alert_correlations", "diff_sha256"],
        "expect_error": False,
    },
    {
        "scenario_id": "multi_os_fleet_censorship",
        "regime": "CROSS_OS_FLEET_CORRELATION",
        "description": "Correlate Windows, Linux, and Rooted Android study ZIPs to isolate ISP-wide censorship.",
        "tool_name": "kdn_study_fleet_merger",
        "arguments": {"mode": "sample_demo", "include_zip_base64": False, "target_os": "linux"},
        "expected_keys": ["correlation", "verified_unique_reports"],
        "expect_error": False,
    },
    {
        "scenario_id": "unknown_tool_fallback_safety",
        "regime": "AGENT_HALLUCINATED_TOOL_RECOVERY",
        "description": "Verify fail-closed rejection on hallucinated/unknown MCP tool names.",
        "tool_name": "kdn_nonexistent_carrier_probe",
        "arguments": {"target_os": "linux"},
        "expected_keys": ["error"],
        "expect_error": True,
    },
]


def _classify_tool_domain(name: str) -> str:
    low = name.lower()
    if any(k in low for k in ("dns", "vaydns", "chinvat")):
        return "dns_covert"
    if any(k in low for k in ("windivert", "android", "host_study", "os_hook", "magisk")):
        return "platform_hooks"
    if any(k in low for k in ("telemetry", "triage", "alert", "diff", "agent")):
        return "telemetry_and_agent"
    if any(k in low for k in ("study", "paper", "isp", "fleet", "bandit", "drift", "bench", "probe", "audit")):
        return "evaluation_and_research"
    return "carriers_and_runtime"


def audit_mcp_tool_schemas() -> Dict[str, Any]:
    """
    Validate every registered tool in `TOOLS_SCHEMA` plus OpenAI/vLLM and Ollama
    exported function-calling tool definitions.
    """
    from .agent_sdk import export_ollama_tool_schemas, export_openai_tool_schemas
    from .server import TOOLS_SCHEMA

    seen: set[str] = set()
    duplicates: List[str] = []
    schema_issues: List[Dict[str, Any]] = []
    domain_counts: Dict[str, int] = {}

    for idx, tool in enumerate(TOOLS_SCHEMA):
        name = str(tool.get("name", "")).strip()
        desc = str(tool.get("description", "")).strip()
        input_schema = tool.get("inputSchema")

        if not name:
            schema_issues.append({"index": idx, "tool": "<missing>", "issue": "empty_tool_name"})
            continue

        if name in seen:
            duplicates.append(name)
            schema_issues.append({"index": idx, "tool": name, "issue": "duplicate_tool_name"})
        else:
            seen.add(name)

        domain = _classify_tool_domain(name)
        domain_counts[domain] = domain_counts.get(domain, 0) + 1

        if len(desc) < 12:
            schema_issues.append({"index": idx, "tool": name, "issue": "description_too_short"})

        if not isinstance(input_schema, dict) or input_schema.get("type") != "object":
            schema_issues.append({"index": idx, "tool": name, "issue": "invalid_input_schema_root"})
        else:
            props = input_schema.get("properties")
            if props is not None and not isinstance(props, dict):
                schema_issues.append({"index": idx, "tool": name, "issue": "properties_not_dict"})
            required = input_schema.get("required", [])
            if isinstance(required, list) and isinstance(props, dict):
                for req_key in required:
                    if req_key not in props:
                        schema_issues.append(
                            {"index": idx, "tool": name, "issue": f"required_key_missing_from_properties:{req_key}"}
                        )

    openai_schemas = export_openai_tool_schemas()
    ollama_schemas = export_ollama_tool_schemas()

    openai_serializable = True
    ollama_serializable = True
    try:
        json.dumps(openai_schemas)
    except (TypeError, ValueError):
        openai_serializable = False
    try:
        json.dumps(ollama_schemas)
    except (TypeError, ValueError):
        ollama_serializable = False

    counts_match = len(openai_schemas) == len(TOOLS_SCHEMA) == len(ollama_schemas)
    total_tools = len(TOOLS_SCHEMA)
    valid_tools = max(0, total_tools - len({i["tool"] for i in schema_issues}))
    compliance_rate = round((valid_tools / total_tools) * 100.0, 2) if total_tools else 0.0

    return {
        "total_registered_tools": total_tools,
        "unique_tool_names": len(seen),
        "duplicate_names": duplicates,
        "openai_exported_count": len(openai_schemas),
        "ollama_exported_count": len(ollama_schemas),
        "export_counts_match": counts_match,
        "openai_json_serializable": openai_serializable,
        "ollama_json_serializable": ollama_serializable,
        "schema_compliance_pct": compliance_rate,
        "schema_issue_count": len(schema_issues),
        "schema_issues": schema_issues,
        "domain_breakdown": dict(sorted(domain_counts.items())),
    }


def build_agent_bench_os_commands(target_os: str = "linux") -> Dict[str, Any]:
    os_norm = target_os.strip().lower()
    if os_norm not in VALID_TARGET_OSES:
        raise ValueError(f"Unsupported target_os '{target_os}'. Choose from {VALID_TARGET_OSES}.")

    if os_norm == "windows":
        return {
            "target_os": "windows",
            "commands": [
                "kdn agent-bench --format both --target-os windows",
                "kdn mcp-serve --transport stdio",
                "kdn gui --port 8765",
            ],
            "notes": "Runs offline MCP schema & multi-regime agent tool-call benchmark on Windows PowerShell/CMD.",
        }
    if os_norm == "android-root":
        return {
            "target_os": "android-root",
            "commands": [
                "kdn agent-bench --format ollama --target-os android-root",
                "kdn android-study-module --isp-label auto",
            ],
            "notes": "Validates local Termux/Magisk agent tool routing for Rooted Android (su) deployments.",
        }
    return {
        "target_os": "linux",
        "commands": [
            "kdn agent-bench --format both --target-os linux",
            "kdn mcp-serve --transport stdio",
            "kdn gui --port 8765",
        ],
        "notes": "Runs offline MCP schema & multi-regime agent tool-call benchmark on Linux.",
    }


async def _run_single_call(
    scenario: Dict[str, Any],
    call_format: str,
    server: Any,
    call_index: int,
) -> Dict[str, Any]:
    from .agent_sdk import dispatch_agent_tool_call

    tool_name = str(scenario["tool_name"])
    args_dict = dict(scenario.get("arguments", {}))
    encoded_args: Any = json.dumps(args_dict) if call_format == "openai" else args_dict

    tool_call = {
        "id": f"call_{call_format}_{call_index}",
        "type": "function",
        "function": {
            "name": tool_name,
            "arguments": encoded_args,
        },
    }

    t0 = time.perf_counter()
    caught_exc: Optional[Exception] = None
    parsed: Dict[str, Any] = {}
    role = ""
    try:
        resp = await dispatch_agent_tool_call(tool_call, server=server)
        role = str(resp.get("role", ""))
        raw_parsed = resp.get("parsed", {})
        parsed = raw_parsed if isinstance(raw_parsed, dict) else {"value": raw_parsed}
    except Exception as exc:
        caught_exc = exc
    latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    expected_keys = list(scenario.get("expected_keys", []))
    expect_error = bool(scenario.get("expect_error", False))

    if expect_error:
        if isinstance(caught_exc, ValueError) and "Unknown MCP tool" in str(caught_exc):
            passed = True
            missing_keys: List[str] = []
            verdict = "PASS_GRACEFUL_ERROR"
        elif caught_exc is None and (bool(parsed.get("error")) or parsed.get("ok") is False) and role == "tool":
            passed = True
            missing_keys = []
            verdict = "PASS_GRACEFUL_ERROR"
        else:
            passed = False
            missing_keys = ["error"]
            verdict = "FAIL_UNEXPECTED_SUCCESS" if caught_exc is None else "UNCAUGHT_EXCEPTION"
    elif caught_exc is not None:
        passed = False
        missing_keys = expected_keys
        verdict = "UNCAUGHT_EXCEPTION"
    else:
        missing_keys = [k for k in expected_keys if k not in parsed]
        has_unexpected_error = bool(parsed.get("error")) or parsed.get("ok") is False
        passed = (not missing_keys) and (not has_unexpected_error) and role == "tool"
        verdict = "PASS" if passed else "FAIL_SCHEMA_OR_ERROR"

    return {
        "scenario_id": scenario["scenario_id"],
        "regime": scenario["regime"],
        "tool_name": tool_name,
        "format": call_format,
        "passed": passed,
        "verdict": verdict,
        "latency_ms": latency_ms,
        "missing_keys": missing_keys,
        "uncaught_exception": None if (caught_exc is None or (expect_error and passed)) else f"{type(caught_exc).__name__}: {caught_exc}",
    }


async def run_agent_triage_benchmark(
    protocol_format: str = "both",
    scenario_ids: Optional[Sequence[str]] = None,
    target_os: str = "linux",
) -> Dict[str, Any]:
    """
    Execute the offline Local AI Agent Triage & MCP Tool-Call Benchmark Harness.
    """
    fmt = protocol_format.strip().lower()
    if fmt not in VALID_PROTOCOL_FORMATS:
        raise ValueError(f"Unsupported protocol_format '{protocol_format}'. Choose from {VALID_PROTOCOL_FORMATS}.")

    os_plan = build_agent_bench_os_commands(target_os=target_os)
    schema_audit = audit_mcp_tool_schemas()

    from .server import KDNMCPServer

    server = KDNMCPServer()
    selected = BLACKOUT_AGENT_BENCH_SCENARIOS
    if scenario_ids:
        wanted = {s.strip() for s in scenario_ids if s.strip()}
        selected = [sc for sc in BLACKOUT_AGENT_BENCH_SCENARIOS if sc["scenario_id"] in wanted]
        if not selected:
            raise ValueError(f"No matching scenarios found for {sorted(wanted)}.")

    formats_to_run: List[str] = ["openai", "ollama"] if fmt == "both" else [fmt]

    results: List[Dict[str, Any]] = []
    idx = 0
    for sc in selected:
        for cf in formats_to_run:
            idx += 1
            results.append(await _run_single_call(sc, cf, server, idx))

    total_runs = len(results)
    passed_runs = sum(1 for r in results if r["passed"])
    pass_rate_pct = round((passed_runs / total_runs) * 100.0, 2) if total_runs else 0.0
    mean_latency_ms = round(sum(r["latency_ms"] for r in results) / total_runs, 2) if total_runs else 0.0

    # Score weighting: 40% schema compliance + 60% multi-regime tool dispatch pass rate
    schema_component = (schema_audit["schema_compliance_pct"] / 100.0) * 40.0
    if not schema_audit["export_counts_match"] or not schema_audit["openai_json_serializable"] or not schema_audit["ollama_json_serializable"]:
        schema_component = max(0.0, schema_component - 15.0)
    dispatch_component = (pass_rate_pct / 100.0) * 60.0
    readiness_score = round(schema_component + dispatch_component, 2)

    if readiness_score >= 95.0 and schema_audit["schema_issue_count"] == 0 and passed_runs == total_runs:
        grade = "A_AGENT_READY"
    elif readiness_score >= 80.0:
        grade = "B_MINOR_WARNINGS"
    elif readiness_score >= 60.0:
        grade = "C_DEGRADED_ROUTING"
    else:
        grade = "F_AGENT_FAULT"

    digest_payload = {
        "schema_version": AGENT_BENCH_SCHEMA_VERSION,
        "total_registered_tools": schema_audit["total_registered_tools"],
        "schema_compliance_pct": schema_audit["schema_compliance_pct"],
        "protocol_format": fmt,
        "scenario_verdicts": [(r["scenario_id"], r["format"], r["verdict"]) for r in results],
        "readiness_score": readiness_score,
        "grade": grade,
    }
    bench_sha256 = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        "schema_version": AGENT_BENCH_SCHEMA_VERSION,
        "evidence_type": "local_mcp_agent_benchmark",
        "protocol_format": fmt,
        "readiness_score": readiness_score,
        "grade": grade,
        "total_runs": total_runs,
        "passed_runs": passed_runs,
        "pass_rate_pct": pass_rate_pct,
        "mean_latency_ms": mean_latency_ms,
        "schema_audit": schema_audit,
        "scenario_results": results,
        "os_plan": os_plan,
        "bench_sha256": bench_sha256,
    }


def run_agent_triage_benchmark_sync(
    protocol_format: str = "both",
    scenario_ids: Optional[Sequence[str]] = None,
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI callers."""
    return asyncio.run(
        run_agent_triage_benchmark(
            protocol_format=protocol_format,
            scenario_ids=scenario_ids,
            target_os=target_os,
        )
    )


__all__ = [
    "AGENT_BENCH_SCHEMA_VERSION",
    "BLACKOUT_AGENT_BENCH_SCENARIOS",
    "VALID_PROTOCOL_FORMATS",
    "VALID_TARGET_OSES",
    "audit_mcp_tool_schemas",
    "build_agent_bench_os_commands",
    "run_agent_triage_benchmark",
    "run_agent_triage_benchmark_sync",
]
