"""
Project KDN v4.9.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v490_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 139):
  139. `kdn_v490_canary_wave_rollout` — Executes canary-staged multi-wave
       fleet rollouts (`canary -> half_fleet -> full_fleet`) across Windows,
       Linux, and Rooted Android (`su`) with automatic pause-on-quorum-regression,
       WAL-mode SQLite `BanditPenaltyStore` persistence, targeted `epoch + 1`
       re-planning, TUF anti-rollback verification, MCP `2026-07-28` monotonic
       progress SSE frames, and Prometheus 0.0.4 telemetry.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V490_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v490_canary_wave_rollout",
        "description": (
            "Run v4.9.0 Canary-Staged Multi-Wave Fleet Rollout Controller: execute "
            "canary -> 50% -> 100% progressive rollouts across Windows/Linux/Rooted-Android (su), "
            "auto-pause on Wave 1 quorum regression, persist failed carrier penalties in WAL-mode "
            "SQLite BanditPenaltyStore, re-plan at epoch+1, emit MCP 2026-07-28 monotonic SSE "
            "progress frames, and export Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "initial_policy_epoch": {"type": "integer", "default": 5, "minimum": 2, "maximum": 998},
                "canary_os": {
                    "type": "string",
                    "enum": ["android-root", "windows", "linux"],
                    "default": "android-root",
                },
                "simulate_canary_failure": {"type": "boolean", "default": True},
                "min_wave_quorum": {"type": "number", "default": 1.0, "minimum": 0.5, "maximum": 1.0},
                "autonomy_mode": {
                    "type": "string",
                    "enum": ["dry_run", "supervised"],
                    "default": "supervised",
                },
                "algorithm": {
                    "type": "string",
                    "enum": ["discounted_thompson", "discounted_ucb1"],
                    "default": "discounted_thompson",
                },
                "include_rogue_receipt": {"type": "boolean", "default": True},
                "progress_token": {"type": "string", "default": "kdn-v490-wave-rollout-1"},
            },
        },
    },
]

V490_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V490_TOOLS_SCHEMA)


async def dispatch_v490_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v490_canary_wave_rollout":
        return None

    from ..router.v490_canary_wave_rollout import run_v490_canary_wave_rollout_async

    return await run_v490_canary_wave_rollout_async(
        initial_policy_epoch=int(args.get("initial_policy_epoch", 5)),
        canary_os=str(args.get("canary_os", "android-root")).strip().lower(),
        simulate_canary_failure=bool(args.get("simulate_canary_failure", True)),
        min_wave_quorum=float(args.get("min_wave_quorum", 1.0)),
        autonomy_mode=str(args.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(args.get("algorithm", "discounted_thompson")).strip().lower(),
        include_rogue_receipt=bool(args.get("include_rogue_receipt", True)),
        progress_token=str(args.get("progress_token", "kdn-v490-wave-rollout-1")),
    )


def install_v490_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V490_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v490_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V490_TOOL_NAMES:
                res = await dispatch_v490_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v490_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v490_installed", False):
        async def v490_canary_wave_rollout(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v490_tool("kdn_v490_canary_wave_rollout", kwargs)  # type: ignore[return-value]

        agent_cls.v490_canary_wave_rollout = v490_canary_wave_rollout
        agent_cls._kdn_v490_installed = True


__all__ = [
    "V490_TOOLS_SCHEMA",
    "V490_TOOL_NAMES",
    "dispatch_v490_tool",
    "install_v490_mcp_extensions",
]
