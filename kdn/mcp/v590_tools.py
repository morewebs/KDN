"""
Project KDN v5.9.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v590_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 149):
  149. `kdn_v590_edge_convergence_packager` — Packages the v5.7.0 revocation
       gossip applier and v5.8.0 signed edge-receipt return/air-gap capsule
       emitter into Ed25519-signed deterministic deployment bundles for
       Rooted Android (Magisk/KernelSU), Linux (hardened systemd + nftables),
       and Windows (Task Scheduler 1.2 + WinDivert 2.2), enforces 5 fail-closed
       packaging/posture gates, and runs a chained live convergence drill.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V590_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v590_edge_convergence_packager",
        "description": (
            "Run v5.9.0 Automated Edge-Node Receipt & Revocation-Gossip Watchdog "
            "Packager: build and offline-verify Ed25519-signed deterministic "
            "deployment bundles for Rooted Android (Magisk/KernelSU), Linux "
            "(hardened systemd + nftables), and Windows (Task Scheduler 1.2 + "
            "WinDivert 2.2), enforce 5 fail-closed packaging/posture gates, "
            "optionally chain a live v5.8.0 loopback convergence drill, and "
            "export Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["all", "android-root", "linux", "windows"],
                    "default": "all",
                },
                "poll_interval_sec": {"type": "integer", "default": 60, "minimum": 10, "maximum": 3600},
                "battery_floor_pct": {"type": "integer", "default": 15, "minimum": 5, "maximum": 80},
                "cutover_epoch": {"type": "integer", "default": 8, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 4, "minimum": 1, "maximum": 1000},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "run_live_convergence_drill": {"type": "boolean", "default": True},
            },
        },
    },
]

V590_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V590_TOOLS_SCHEMA)


async def dispatch_v590_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v590_edge_convergence_packager":
        return None

    from ..platforms.v590_edge_convergence_packager import (
        run_v590_edge_convergence_packager_async,
    )

    return await run_v590_edge_convergence_packager_async(
        target_os=str(args.get("target_os", "all")),
        poll_interval_sec=int(args.get("poll_interval_sec", 60)),
        battery_floor_pct=int(args.get("battery_floor_pct", 15)),
        cutover_epoch=int(args.get("cutover_epoch", 8)),
        revocation_epoch=int(args.get("revocation_epoch", 4)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        run_live_convergence_drill=bool(args.get("run_live_convergence_drill", True)),
    )


def install_v590_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V590_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v590_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V590_TOOL_NAMES:
                res = await dispatch_v590_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v590_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v590_installed", False):
        async def v590_edge_convergence_packager(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v590_tool("kdn_v590_edge_convergence_packager", kwargs)  # type: ignore[return-value]

        agent_cls.v590_edge_convergence_packager = v590_edge_convergence_packager
        agent_cls._kdn_v590_installed = True


__all__ = [
    "V590_TOOLS_SCHEMA",
    "V590_TOOL_NAMES",
    "dispatch_v590_tool",
    "install_v590_mcp_extensions",
]
