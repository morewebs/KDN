"""
Project KDN v4.8.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v480_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 138):
  138. `kdn_v480_rollback_feedback_replanner` — Ingests verified v4.7.0
       Ed25519 edge confirmation and rollback receipts into v4.5.0's
       persistent WAL-mode SHA-256 `FleetQuorumLedger`, penalizes carriers
       that triggered `ROLLED_BACK_ON_HEALTH_FAILURE` in `ContextualBanditRouter`,
       emits a targeted `policy_epoch + 1` remediation bundle only for
       affected Windows/Linux/Rooted-Android (`su`) hosts, verifies
       post-remediation TUF anti-rollback, and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V480_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v480_rollback_feedback_replanner",
        "description": (
            "Run v4.8.0 Fleet Receipt Ingestion & Automatic Rollback-Feedback Bandit "
            "Re-Planner: verify v4.7.0 Ed25519 edge receipts into v4.5.0 FleetQuorumLedger, "
            "penalize carriers that caused health-check rollbacks in ContextualBanditRouter, "
            "issue a targeted policy_epoch+1 remediation bundle only for affected "
            "Windows/Linux/Rooted-Android (su) nodes, verify TUF replay rejection, and export Prometheus metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "initial_policy_epoch": {"type": "integer", "default": 3, "minimum": 2, "maximum": 998},
                "simulate_health_failure_os": {
                    "type": "string",
                    "enum": ["none", "windows", "linux", "android-root"],
                    "default": "android-root",
                },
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
            },
        },
    },
]

V480_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V480_TOOLS_SCHEMA)


async def dispatch_v480_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v480_rollback_feedback_replanner":
        return None

    from ..router.v480_rollback_feedback_replanner import run_v480_rollback_feedback_replanner_async

    return await run_v480_rollback_feedback_replanner_async(
        initial_policy_epoch=int(args.get("initial_policy_epoch", 3)),
        simulate_health_failure_os=str(args.get("simulate_health_failure_os", "android-root")).strip().lower(),
        autonomy_mode=str(args.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(args.get("algorithm", "discounted_thompson")).strip().lower(),
        include_rogue_receipt=bool(args.get("include_rogue_receipt", True)),
    )


def install_v480_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V480_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v480_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V480_TOOL_NAMES:
                res = await dispatch_v480_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v480_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v480_installed", False):
        async def v480_rollback_feedback_replanner(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v480_tool("kdn_v480_rollback_feedback_replanner", kwargs)  # type: ignore[return-value]

        agent_cls.v480_rollback_feedback_replanner = v480_rollback_feedback_replanner
        agent_cls._kdn_v480_installed = True


__all__ = [
    "V480_TOOLS_SCHEMA",
    "V480_TOOL_NAMES",
    "dispatch_v480_tool",
    "install_v480_mcp_extensions",
]
