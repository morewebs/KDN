"""
Project KDN v4.1.0 — Live `/.well-known/mcp.json` & SEP-2127 Discovery,
Offline Local-LLM (Ollama / vLLM) Tool-Call Loopback Harness & Signed
Drill-History Diff (`kdn.mcp.v410_discovery_llm_eval`)
======================================================================

Advances Project KDN v4.0.0 with three production capabilities:
  1. **RFC 8615 / SEP-2127 Auto-Discovery Documents**: Generates zero-secret
     `/.well-known/mcp.json`, `/.well-known/mcp/server-card.json`, and
     `/.well-known/ai-catalog.json` manifests over all registered MCP tools
     so local AI clients (Ollama, vLLM, Claude, Gemini, IDE agents) can
     auto-discover KDN without hard-coding tool lists.
  2. **Local-LLM (Ollama / vLLM) Tool-Call Loopback Harness**: Audits every
     registered MCP tool schema in both Ollama and OpenAI/vLLM tool-call
     formats, executes multi-step blackout triage scenarios through real
     JSON-RPC 2.0 `tools/call` dispatches, and verifies fail-closed rejection
     of hallucinated/unknown tool names.
  3. **Signed Drill-History Diff & Regression Detector**: Offline-verifies
     two HMAC-SHA256-sealed v4.0.0 JSONL blackout drill transcripts (baseline
     vs. current), rejects tampered histories, computes per-stage status
     regressions/improvements and readiness score deltas, and emits a
     Markdown report with Windows, Linux, and Rooted Android (`su`) actions.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from kdn import __version__

from .agent_sdk import export_ollama_tool_schemas, export_openai_tool_schemas
from .server import KDNMCPServer, TOOLS_SCHEMA
from .v400_blackout_drill_runner import (
    VALID_DRILL_SCENARIOS,
    run_v400_blackout_drill_async,
    verify_v400_drill_transcript,
)

MCP_PROTOCOL_VERSION = "2025-06-18"
SEP2127_SPEC_VERSION = "1.0"
VALID_LLM_BACKENDS: Tuple[str, ...] = ("ollama", "vllm", "llamacpp")
VALID_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(data.encode("utf-8")).hexdigest()


def _normalize_base_url(base_url: Optional[str]) -> str:
    raw = (base_url or "http://127.0.0.1:7337").strip().rstrip("/")
    if not raw:
        return "http://127.0.0.1:7337"
    return raw


def build_mcp_well_known_manifest(base_url: Optional[str] = None) -> Dict[str, Any]:
    """Build a zero-secret RFC 8615 `/.well-known/mcp.json` discovery manifest."""
    origin = _normalize_base_url(base_url)
    tool_names = [str(t.get("name", "")) for t in TOOLS_SCHEMA if t.get("name")]
    payload: Dict[str, Any] = {
        "$schema": "https://modelcontextprotocol.io/schemas/server-card/v1.0",
        "version": SEP2127_SPEC_VERSION,
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "serverInfo": {
            "name": "Project KDN Blackout Bypass MCP Server",
            "version": __version__,
            "description": (
                "Agent-drivable covert networking, DPI evasion, and national "
                "internet blackout bypass engine for Windows, Linux, and Rooted Android (su)."
            ),
        },
        "transports": [
            {"type": "stdio", "command": "kdn", "args": ["mcp"]},
            {"type": "http-jsonrpc", "url": f"{origin}/api/mcp/rpc"},
        ],
        "discovery": {
            "mcp_json": f"{origin}/.well-known/mcp.json",
            "server_card": f"{origin}/.well-known/mcp/server-card.json",
            "ai_catalog": f"{origin}/.well-known/ai-catalog.json",
        },
        "supportedPlatforms": list(VALID_TARGET_OS),
        "security": {
            "contains_secrets": False,
            "requires_operator_approval_for_high_risk": True,
            "fail_closed_unknown_tools": True,
        },
        "capabilities": {
            "tools": {"listChanged": False, "count": len(tool_names)},
            "resources": {"subscribe": False},
            "prompts": {"listChanged": False},
        },
        "toolNames": tool_names,
    }
    payload["manifestDigestSha256"] = _sha256_hex(_canonical_json(payload))
    return payload


def build_sep2127_server_card(base_url: Optional[str] = None) -> Dict[str, Any]:
    """Build SEP-2127 `/.well-known/mcp/server-card.json` metadata card."""
    origin = _normalize_base_url(base_url)
    tool_names = [str(t.get("name", "")) for t in TOOLS_SCHEMA if t.get("name")]
    card: Dict[str, Any] = {
        "name": "project-kdn",
        "title": "Project KDN Blackout Bypass Engine",
        "version": __version__,
        "description": (
            "130+ MCP tools for blackout autopsy, covert carriers, DPI desync, "
            "Xray/sing-box REALITY interop, Ed25519 attestation, and Magisk/WinDivert hooks."
        ),
        "endpoint": f"{origin}/api/mcp/rpc",
        "transport": "streamable-http",
        "supportedProtocolVersions": [MCP_PROTOCOL_VERSION],
        "capabilities": {
            "toolCount": len(tool_names),
            "platforms": list(VALID_TARGET_OS),
            "drillTool": "kdn_v400_blackout_drill",
            "evalTool": "kdn_v410_discovery_llm_eval",
        },
        "documentationUrl": "https://github.com/morewebs/KDN",
        "manifestRef": f"{origin}/.well-known/mcp.json",
    }
    card["cardDigestSha256"] = _sha256_hex(_canonical_json(card))
    return card


def build_sep2127_ai_catalog(base_url: Optional[str] = None) -> Dict[str, Any]:
    """Build SEP-2127 `/.well-known/ai-catalog.json` domain-level index."""
    origin = _normalize_base_url(base_url)
    return {
        "specVersion": SEP2127_SPEC_VERSION,
        "host": {
            "name": "Project KDN Local Workbench",
            "version": __version__,
        },
        "entries": [
            {
                "identifier": "urn:kdn:mcp:server-card",
                "type": "application/mcp-server-card+json",
                "url": f"{origin}/.well-known/mcp/server-card.json",
            },
            {
                "identifier": "urn:kdn:mcp:well-known",
                "type": "application/json",
                "url": f"{origin}/.well-known/mcp.json",
            },
        ],
    }


def audit_local_llm_tool_schemas(backend: str = "ollama") -> Dict[str, Any]:
    """Validate all exported MCP tool schemas for Ollama and OpenAI/vLLM parity."""
    norm_backend = backend.strip().lower()
    if norm_backend not in VALID_LLM_BACKENDS:
        raise ValueError(f"Unsupported backend: {backend!r}. Expected one of {VALID_LLM_BACKENDS}.")

    ollama_schemas = export_ollama_tool_schemas()
    openai_schemas = export_openai_tool_schemas()

    issues: List[Dict[str, Any]] = []
    seen_names: set[str] = set()
    for idx, entry in enumerate(openai_schemas):
        fn = entry.get("function", {}) if isinstance(entry, dict) else {}
        name = str(fn.get("name", "")).strip()
        desc = str(fn.get("description", "")).strip()
        params = fn.get("parameters", {})
        if not name:
            issues.append({"index": idx, "issue": "missing_tool_name"})
            continue
        if name in seen_names:
            issues.append({"tool": name, "issue": "duplicate_tool_name"})
        seen_names.add(name)
        if not desc:
            issues.append({"tool": name, "issue": "missing_description"})
        if not isinstance(params, dict) or params.get("type") != "object":
            issues.append({"tool": name, "issue": "invalid_parameters_type"})

    ollama_names = [
        str(e.get("function", {}).get("name", ""))
        for e in ollama_schemas
        if isinstance(e, dict)
    ]
    openai_names = [
        str(e.get("function", {}).get("name", ""))
        for e in openai_schemas
        if isinstance(e, dict)
    ]
    parity_ok = set(ollama_names) == set(openai_names) and len(ollama_names) == len(TOOLS_SCHEMA)

    return {
        "ok": parity_ok and len(issues) == 0,
        "backend": norm_backend,
        "backend_profile": (
            "single-user local GGUF / llama.cpp engine"
            if norm_backend in ("ollama", "llamacpp")
            else "high-concurrency continuous-batching GPU server"
        ),
        "total_mcp_tools": len(TOOLS_SCHEMA),
        "ollama_schema_count": len(ollama_schemas),
        "openai_vllm_schema_count": len(openai_schemas),
        "parity_ok": parity_ok,
        "issues": issues,
    }


def _extract_rpc_result(resp: Optional[Dict[str, Any]]) -> Tuple[bool, Any]:
    if not isinstance(resp, dict):
        return False, "empty_response"
    if "error" in resp:
        return False, resp["error"]
    result = resp.get("result", {})
    if isinstance(result, dict) and "content" in result:
        content = result.get("content", [])
        if isinstance(content, list) and content and isinstance(content[0], dict):
            text = content[0].get("text")
            if isinstance(text, str):
                try:
                    return not bool(result.get("isError", False)), json.loads(text)
                except json.JSONDecodeError:
                    return not bool(result.get("isError", False)), text
    return True, result


async def run_local_llm_tool_call_loopback(
    backend: str = "ollama",
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Execute a deterministic multi-step Local-LLM tool-call loop via JSON-RPC 2.0."""
    norm_backend = backend.strip().lower()
    if norm_backend not in VALID_LLM_BACKENDS:
        raise ValueError(f"Unsupported backend: {backend!r}.")
    if scenario not in VALID_DRILL_SCENARIOS:
        raise ValueError(f"Unsupported scenario: {scenario!r}.")
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os: {target_os!r}.")

    server = KDNMCPServer()
    planned_calls: List[Tuple[str, Dict[str, Any]]] = [
        ("kdn_env_inspect", {}),
        ("kdn_blackout_probe", {"simulate": "nin-blackout"}),
        (
            "kdn_v400_blackout_drill",
            {
                "scenario": scenario,
                "target_os": target_os,
                "autonomy_mode": "dry_run",
                "approve_high_risk": False,
            },
        ),
    ]

    steps: List[Dict[str, Any]] = []
    baseline_drill_result: Optional[Dict[str, Any]] = None
    for idx, (tool_name, arguments) in enumerate(planned_calls, start=1):
        rpc_req = {
            "jsonrpc": "2.0",
            "id": idx,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        }
        rpc_resp = await server.handle_jsonrpc(rpc_req)
        ok, payload = _extract_rpc_result(rpc_resp)
        if tool_name == "kdn_v400_blackout_drill" and isinstance(payload, dict):
            baseline_drill_result = payload
        steps.append(
            {
                "step": idx,
                "backend": norm_backend,
                "tool": tool_name,
                "ok": bool(ok),
                "has_payload": payload is not None,
            }
        )

    hallucinated_req = {
        "jsonrpc": "2.0",
        "id": 999,
        "method": "tools/call",
        "params": {"name": "kdn_nonexistent_hallucinated_tool", "arguments": {}},
    }
    hallucinated_resp = await server.handle_jsonrpc(hallucinated_req)
    hall_ok, hall_payload = _extract_rpc_result(hallucinated_resp)
    fail_closed_ok = not hall_ok

    all_steps_ok = all(s["ok"] for s in steps)
    return {
        "ok": all_steps_ok and fail_closed_ok,
        "backend": norm_backend,
        "scenario": scenario,
        "target_os": target_os,
        "steps_passed": sum(1 for s in steps if s["ok"]),
        "total_steps": len(steps),
        "steps": steps,
        "fail_closed_hallucination_guard": {
            "ok": fail_closed_ok,
            "rejected_tool": "kdn_nonexistent_hallucinated_tool",
            "error_preview": str(hall_payload)[:160],
        },
        "drill_result": baseline_drill_result,
    }


def _parse_jsonl_stages(jsonl_text: str) -> Dict[str, Dict[str, Any]]:
    stages: Dict[str, Dict[str, Any]] = {}
    for line in jsonl_text.splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        stage_id = str(rec.get("stage_id") or rec.get("stage") or f"seq_{rec.get('seq', 0)}")
        stages[stage_id] = rec
    return stages


def _build_os_remediation(target_os: str, regressed_stages: List[str]) -> List[str]:
    if not regressed_stages:
        return [f"[{target_os}] No stage regressions detected; retain current signed drill baseline."]
    joined = ", ".join(regressed_stages)
    if target_os == "windows":
        return [
            f"[windows] Re-verify WinDivert 2.2 HVCI/driver readiness after regression in: {joined}",
            "kdn --json v390-windivert-desync-pack --target-os windows",
            "kdn --json v400-blackout-drill --target-os windows --autonomy-mode dry_run",
        ]
    if target_os == "android-root":
        return [
            f"[android-root] Re-audit Magisk/KernelSU netd bypass & su TPROXY rules after regression in: {joined}",
            "su -c 'ip rule show | head -n 20'",
            "kdn --json v400-blackout-drill --target-os android-root --autonomy-mode dry_run",
        ]
    return [
        f"[linux] Re-check nftables TPROXY rules and loopback interop after regression in: {joined}",
        "kdn --json v380-crosscore-reality-interop --target-os linux",
        "kdn --json v400-blackout-drill --target-os linux --autonomy-mode dry_run",
    ]


def diff_signed_drill_transcripts(
    baseline_jsonl: str,
    baseline_hmac: str,
    current_jsonl: str,
    current_hmac: str,
    target_os: str = "linux",
    secret: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify two HMAC-SHA256-sealed v4.0.0 drill transcripts and diff stages."""
    if secret is None:
        base_ver = verify_v400_drill_transcript(baseline_jsonl, baseline_hmac)
        curr_ver = verify_v400_drill_transcript(current_jsonl, current_hmac)
    else:
        base_ver = verify_v400_drill_transcript(baseline_jsonl, baseline_hmac, signing_key=secret)
        curr_ver = verify_v400_drill_transcript(current_jsonl, current_hmac, signing_key=secret)

    if not base_ver.get("ok") or not curr_ver.get("ok"):
        return {
            "ok": False,
            "verdict": "TRANSCRIPT_SIGNATURE_INVALID",
            "baseline_verification": base_ver,
            "current_verification": curr_ver,
            "regressions": [],
            "improvements": [],
            "unchanged": [],
            "readiness_delta_pct": 0.0,
            "remediation": _build_os_remediation(target_os, ["transcript_hmac_seal"]),
            "markdown_summary": (
                "### Drill-History Diff Rejected\n\n"
                "- One or both HMAC-SHA256 transcript seals failed offline verification."
            ),
        }

    base_stages = _parse_jsonl_stages(baseline_jsonl)
    curr_stages = _parse_jsonl_stages(current_jsonl)
    all_ids = sorted(set(base_stages) | set(curr_stages))

    regressions: List[Dict[str, Any]] = []
    improvements: List[Dict[str, Any]] = []
    unchanged: List[str] = []

    for sid in all_ids:
        b = base_stages.get(sid)
        c = curr_stages.get(sid)
        b_ok = bool(b.get("ok", False)) if b is not None else False
        c_ok = bool(c.get("ok", False)) if c is not None else False
        if b is not None and b_ok and not c_ok:
            regressions.append(
                {
                    "stage_id": sid,
                    "baseline_ok": b_ok,
                    "current_ok": c_ok,
                    "baseline_status": b.get("status", "OK"),
                    "current_status": c.get("status", "MISSING") if c else "MISSING",
                }
            )
        elif (b is None or not b_ok) and c_ok:
            improvements.append(
                {
                    "stage_id": sid,
                    "baseline_ok": b_ok,
                    "current_ok": c_ok,
                    "baseline_status": b.get("status", "MISSING") if b else "MISSING",
                    "current_status": c.get("status", "OK") if c else "MISSING",
                }
            )
        else:
            unchanged.append(sid)

    base_pass_rate = (
        round(100.0 * sum(1 for v in base_stages.values() if v.get("ok", False)) / len(base_stages), 2)
        if base_stages
        else 0.0
    )
    curr_pass_rate = (
        round(100.0 * sum(1 for v in curr_stages.values() if v.get("ok", False)) / len(curr_stages), 2)
        if curr_stages
        else 0.0
    )
    delta = round(curr_pass_rate - base_pass_rate, 2)
    verdict = "REGRESSION_DETECTED" if regressions else "NO_REGRESSION"
    regressed_ids = [r["stage_id"] for r in regressions]

    md_lines = [
        f"### KDN v{__version__} Signed Drill-History Diff",
        "",
        f"- **Verdict**: `{verdict}`",
        f"- **Baseline Pass Rate**: {base_pass_rate:.1f}% ({len(base_stages)} stages)",
        f"- **Current Pass Rate**: {curr_pass_rate:.1f}% ({len(curr_stages)} stages)",
        f"- **Delta**: {delta:+.1f}%",
        f"- **Regressions**: {len(regressions)}",
        f"- **Improvements**: {len(improvements)}",
    ]
    if regressed_ids:
        md_lines.append(f"- **Regressed Stages**: {', '.join(f'`{s}`' for s in regressed_ids)}")

    return {
        "ok": True,
        "verdict": verdict,
        "baseline_verification": base_ver,
        "current_verification": curr_ver,
        "baseline_pass_rate_pct": base_pass_rate,
        "current_pass_rate_pct": curr_pass_rate,
        "readiness_delta_pct": delta,
        "regressions": regressions,
        "improvements": improvements,
        "unchanged": unchanged,
        "remediation": _build_os_remediation(target_os, regressed_ids),
        "markdown_summary": "\n".join(md_lines),
    }


async def run_v410_discovery_llm_eval_async(
    backend: str = "ollama",
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
    base_url: Optional[str] = None,
    baseline_jsonl: Optional[str] = None,
    baseline_hmac: Optional[str] = None,
    current_jsonl: Optional[str] = None,
    current_hmac: Optional[str] = None,
) -> Dict[str, Any]:
    """Run the unified v4.1.0 discovery, Local-LLM loopback, and drill-diff suite."""
    manifest = build_mcp_well_known_manifest(base_url=base_url)
    server_card = build_sep2127_server_card(base_url=base_url)
    ai_catalog = build_sep2127_ai_catalog(base_url=base_url)
    schema_audit = audit_local_llm_tool_schemas(backend=backend)
    llm_loopback = await run_local_llm_tool_call_loopback(
        backend=backend,
        scenario=scenario,
        target_os=target_os,
    )

    if baseline_jsonl and baseline_hmac and current_jsonl and current_hmac:
        drill_diff = diff_signed_drill_transcripts(
            baseline_jsonl=baseline_jsonl,
            baseline_hmac=baseline_hmac,
            current_jsonl=current_jsonl,
            current_hmac=current_hmac,
            target_os=target_os,
        )
    else:
        base_drill = llm_loopback.get("drill_result") or await run_v400_blackout_drill_async(
            scenario=scenario,
            target_os=target_os,
            autonomy_mode="dry_run",
        )
        curr_drill = await run_v400_blackout_drill_async(
            scenario=scenario,
            target_os=target_os,
            autonomy_mode="autonomous",
        )
        base_t = base_drill.get("audit_transcript", {})
        curr_t = curr_drill.get("audit_transcript", {})
        drill_diff = diff_signed_drill_transcripts(
            baseline_jsonl=str(base_t.get("jsonl", "")),
            baseline_hmac=str(base_t.get("hmac_sha256", "")),
            current_jsonl=str(curr_t.get("jsonl", "")),
            current_hmac=str(curr_t.get("hmac_sha256", "")),
            target_os=target_os,
        )

    llm_summary = {k: v for k, v in llm_loopback.items() if k != "drill_result"}

    all_ok = bool(schema_audit["ok"] and llm_summary["ok"] and drill_diff["ok"])
    return {
        "ok": all_ok,
        "version": __version__,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "backend": backend.strip().lower(),
        "scenario": scenario,
        "target_os": target_os,
        "verdict": (
            "EVAL_PASSED"
            if all_ok and drill_diff.get("verdict") == "NO_REGRESSION"
            else drill_diff.get("verdict", "EVAL_FAILED")
        ),
        "discovery": {
            "mcp_json": manifest,
            "server_card": server_card,
            "ai_catalog": ai_catalog,
        },
        "schema_audit": schema_audit,
        "llm_loopback": llm_summary,
        "drill_diff": drill_diff,
    }


def run_v410_discovery_llm_eval(
    backend: str = "ollama",
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
    base_url: Optional[str] = None,
    baseline_jsonl: Optional[str] = None,
    baseline_hmac: Optional[str] = None,
    current_jsonl: Optional[str] = None,
    current_hmac: Optional[str] = None,
) -> Dict[str, Any]:
    """Synchronous wrapper around `run_v410_discovery_llm_eval_async`."""
    return asyncio.run(
        run_v410_discovery_llm_eval_async(
            backend=backend,
            scenario=scenario,
            target_os=target_os,
            base_url=base_url,
            baseline_jsonl=baseline_jsonl,
            baseline_hmac=baseline_hmac,
            current_jsonl=current_jsonl,
            current_hmac=current_hmac,
        )
    )


__all__ = [
    "MCP_PROTOCOL_VERSION",
    "SEP2127_SPEC_VERSION",
    "VALID_LLM_BACKENDS",
    "VALID_TARGET_OS",
    "audit_local_llm_tool_schemas",
    "build_mcp_well_known_manifest",
    "build_sep2127_ai_catalog",
    "build_sep2127_server_card",
    "diff_signed_drill_transcripts",
    "run_local_llm_tool_call_loopback",
    "run_v410_discovery_llm_eval",
    "run_v410_discovery_llm_eval_async",
]
