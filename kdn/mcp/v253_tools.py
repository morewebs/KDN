"""
Project KDN v2.53.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v253_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 73):
  73. `kdn_bandit_scheduler` — Live WAL-backed Drift-Aware Bandit Scheduler
      (Garivier-Moulines Discounted UCB1 & Discounted Thompson Sampling) with
      concept-drift shock detection, hysteresis priority reordering, and SSE telemetry.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V253_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_bandit_scheduler",
        "description": (
            "Run or plan the Live Drift-Aware Bandit Scheduler reading fresh verified "
            "outcomes from WAL-mode SQLiteOutcomeStore, detecting censorship drift shocks, "
            "reordering EndpointSupervisor priorities with hysteresis, and emitting SSE events."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "plan"], "default": "live_test"},
                "algorithm": {"type": "string", "enum": ["discounted_ucb", "discounted_thompson"], "default": "discounted_ucb"},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "network_context": {"type": "string", "default": "AS197207:SNI_DPI_FILTERED"},
            },
        },
    },
]

V253_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V253_TOOLS_SCHEMA)


async def dispatch_v253_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name == "kdn_bandit_scheduler":
        from ..router.bandit_scheduler import (
            GLOBAL_BANDIT_EVENT_BUS,
            build_bandit_scheduler_os_plan,
            run_live_bandit_scheduler_test,
        )

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "plan":
            return {
                "ok": True,
                "os_plan": build_bandit_scheduler_os_plan(target_os=target_os),
                "recent_events": GLOBAL_BANDIT_EVENT_BUS.replay(limit=10),
            }
        return run_live_bandit_scheduler_test(
            algorithm=str(args.get("algorithm", "discounted_ucb")),
            target_os=target_os,
            network_context=str(args.get("network_context", "AS197207:SNI_DPI_FILTERED")),
        )

    return None


def install_v253_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V253_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v253_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V253_TOOL_NAMES:
                res = await dispatch_v253_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v253_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v253_installed", False):
        async def run_bandit_scheduler(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v253_tool("kdn_bandit_scheduler", kwargs)  # type: ignore[return-value]

        agent_cls.run_bandit_scheduler = run_bandit_scheduler
        agent_cls._kdn_v253_installed = True


__all__ = [
    "V253_TOOLS_SCHEMA",
    "V253_TOOL_NAMES",
    "dispatch_v253_tool",
    "install_v253_mcp_extensions",
]
