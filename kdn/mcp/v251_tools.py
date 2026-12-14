"""
Project KDN v2.51.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v251_tools`)
========================================================

Registers 2 new Local AI MCP tools (bringing total MCP tools to 71):
  70. `kdn_core_process_bridge`  — Real-Core Subprocess Bridge & Upstream
      SOCKS5 Chainer with live core-crash failover into SQLite WAL.
  71. `kdn_bandit_drift_eval`    — Controlled 4-Phase Non-Stationary Censor
      Drift & 6-Policy Baseline Evaluator with LaTeX table synthesis.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V251_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_core_process_bridge",
        "description": (
            "Run or plan the Real-Core Subprocess Bridge chaining upstream "
            "SOCKS5 cores (xray, sing-box, hysteria2) into MultiCoreSupervisedProxyDaemon "
            "with zero-downtime crash failover and WAL-mode SQLite persistence."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "plan"], "default": "live_test"},
                "payload_bytes": {"type": "integer", "default": 8192},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "listen_port": {"type": "integer", "default": 1080},
            },
        },
    },
    {
        "name": "kdn_bandit_drift_eval",
        "description": (
            "Run the controlled 4-phase non-stationary censorship drift benchmark "
            "comparing Static, Round-Robin, Epsilon-Greedy, Stationary UCB1, "
            "KDN Discounted UCB, and KDN Discounted Thompson Sampling with LaTeX table output."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "steps_per_phase": {"type": "integer", "default": 50},
                "gamma": {"type": "number", "default": 0.92},
                "epsilon": {"type": "number", "default": 0.10},
                "seed": {"type": "integer", "default": 2026},
            },
        },
    },
]

V251_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V251_TOOLS_SCHEMA)


async def dispatch_v251_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name == "kdn_core_process_bridge":
        from ..router.core_process_bridge import (
            build_core_bridge_os_plan,
            run_core_process_bridge_test,
        )

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "plan":
            return {
                "ok": True,
                "os_plan": build_core_bridge_os_plan(
                    target_os=target_os,
                    listen_port=int(args.get("listen_port", 1080)),
                ),
            }
        return await run_core_process_bridge_test(
            payload_bytes=int(args.get("payload_bytes", 8192)),
            target_os=target_os,
        )

    if name == "kdn_bandit_drift_eval":
        from ..probe.bandit_drift_eval import run_bandit_drift_eval

        return run_bandit_drift_eval(
            steps_per_phase=int(args.get("steps_per_phase", 50)),
            gamma=float(args.get("gamma", 0.92)),
            epsilon=float(args.get("epsilon", 0.10)),
            seed=int(args.get("seed", 2026)),
        )

    return None


def install_v251_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V251_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v251_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V251_TOOL_NAMES:
                res = await dispatch_v251_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v251_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v251_installed", False):
        async def run_core_process_bridge(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v251_tool("kdn_core_process_bridge", kwargs)  # type: ignore[return-value]

        async def run_bandit_drift_benchmark(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v251_tool("kdn_bandit_drift_eval", kwargs)  # type: ignore[return-value]

        agent_cls.run_core_process_bridge = run_core_process_bridge
        agent_cls.run_bandit_drift_benchmark = run_bandit_drift_benchmark
        agent_cls._kdn_v251_installed = True


__all__ = [
    "V251_TOOLS_SCHEMA",
    "V251_TOOL_NAMES",
    "dispatch_v251_tool",
    "install_v251_mcp_extensions",
]
