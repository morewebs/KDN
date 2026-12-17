"""
Project KDN v4.7.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v470_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 137):
  137. `kdn_v470_edge_cutover_agent` — Executes dual-channel air-gapped
       cutover sync (Fountain-QR + Acoustic-FSK WAV), persistent WAL-SQLite
       TUF anti-rollback edge cutover across Windows/Linux/Rooted-Android
       (`su`), live loopback post-cutover health probing with automatic
       OS rollback on failure, Ed25519 confirmation receipt aggregation,
       and Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V470_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v470_edge_cutover_agent",
        "description": (
            "Run v4.7.0 Edge-Node Offline Cutover Applier: dual-channel Fountain-QR + "
            "Acoustic-FSK WAV sync, persistent TUF anti-rollback EdgeEpochStore across "
            "Windows/Linux/Rooted-Android (su), live loopback health probe with automatic "
            "OS rollback on failure, Ed25519 receipt quorum aggregation, and Prometheus metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "policy_epoch": {"type": "integer", "default": 3, "minimum": 2, "maximum": 999},
                "autonomy_mode": {
                    "type": "string",
                    "enum": ["dry_run", "supervised"],
                    "default": "supervised",
                },
                "simulate_optical_jam": {"type": "boolean", "default": False},
                "simulate_health_failure_os": {
                    "type": "string",
                    "enum": ["none", "windows", "linux", "android-root"],
                    "default": "none",
                },
                "include_rogue_receipt": {"type": "boolean", "default": True},
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
            },
        },
    },
]

V470_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V470_TOOLS_SCHEMA)


async def dispatch_v470_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v470_edge_cutover_agent":
        return None

    from ..router.v470_edge_cutover_agent import run_v470_edge_cutover_agent_async

    return await run_v470_edge_cutover_agent_async(
        policy_epoch=int(args.get("policy_epoch", 3)),
        autonomy_mode=str(args.get("autonomy_mode", "supervised")).strip().lower(),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        simulate_health_failure_os=str(args.get("simulate_health_failure_os", "none")).strip().lower(),
        include_rogue_receipt=bool(args.get("include_rogue_receipt", True)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
    )


def install_v470_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V470_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v470_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V470_TOOL_NAMES:
                res = await dispatch_v470_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v470_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v470_installed", False):
        async def v470_edge_cutover_agent(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v470_tool("kdn_v470_edge_cutover_agent", kwargs)  # type: ignore[return-value]

        agent_cls.v470_edge_cutover_agent = v470_edge_cutover_agent
        agent_cls._kdn_v470_installed = True


__all__ = [
    "V470_TOOLS_SCHEMA",
    "V470_TOOL_NAMES",
    "dispatch_v470_tool",
    "install_v470_mcp_extensions",
]
