"""
Project KDN v2.65.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v265_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 85):
  85. `kdn_agent_bench` — Audit all registered MCP tool schemas (OpenAI/vLLM &
      Ollama export parity) and run deterministic multi-regime blackout triage
      tool-call benchmarks offline.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V265_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_agent_bench",
        "description": (
            "Audit all registered KDN MCP tool schemas (OpenAI/vLLM and Ollama "
            "function-calling parity) and benchmark offline multi-regime blackout "
            "agent tool-call routing, latency, and unknown-tool fallback safety."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "protocol_format": {
                    "type": "string",
                    "enum": ["openai", "ollama", "both"],
                    "default": "both",
                },
                "scenario_ids": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional subset of blackout benchmark scenario IDs to execute.",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
]

V265_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V265_TOOLS_SCHEMA)


async def dispatch_v265_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_agent_bench":
        return None

    from .agent_bench import run_agent_triage_benchmark

    raw_scenarios = args.get("scenario_ids")
    scenario_ids = [str(s) for s in raw_scenarios] if isinstance(raw_scenarios, list) and raw_scenarios else None
    return await run_agent_triage_benchmark(
        protocol_format=str(args.get("protocol_format", "both")).strip().lower(),
        scenario_ids=scenario_ids,
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v265_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V265_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v265_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V265_TOOL_NAMES:
                res = await dispatch_v265_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v265_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v265_installed", False):
        async def agent_bench(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v265_tool("kdn_agent_bench", kwargs)  # type: ignore[return-value]

        agent_cls.agent_bench = agent_bench
        agent_cls._kdn_v265_installed = True


__all__ = [
    "V265_TOOLS_SCHEMA",
    "V265_TOOL_NAMES",
    "dispatch_v265_tool",
    "install_v265_mcp_extensions",
]
