"""
Project KDN v3.6.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v360_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 126):
  126. `kdn_v360_canary_watchdog_pack` — Packages the v3.5.0 pre-blackout
       canary detector + v3.4.0 Ceno/LAN-mesh handoff into deterministic,
       SHA-256-verified Magisk/KernelSU (.zip), Linux systemd, or Windows
       Task Scheduler watchdog bundles with optional live loopback escalation
       drill verification.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V360_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v360_canary_watchdog_pack",
        "description": (
            "Package Project KDN's FOCI-2026 pre-blackout canary watchdog daemon "
            "into a SHA-256-verified Rooted Android Magisk/KernelSU flashable .zip, "
            "Linux hardened systemd service/timer bundle, or Windows Task Scheduler "
            "bundle with optional live loopback escalation drill (v3.5.0 -> v3.4.0)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["android-root", "linux", "windows"],
                    "default": "android-root",
                },
                "scenario": {
                    "type": "string",
                    "enum": [
                        "foci2026-pre-shutdown-cascade",
                        "jan2026-ipv6-bgp-withdrawal-precursor",
                        "post-shutdown-partial-recovery",
                        "normal-baseline",
                    ],
                    "default": "foci2026-pre-shutdown-cascade",
                },
                "poll_interval_sec": {
                    "type": "integer",
                    "default": 300,
                },
                "battery_floor_pct": {
                    "type": "integer",
                    "default": 20,
                },
                "mesh_handoff_enabled": {
                    "type": "boolean",
                    "default": True,
                },
                "run_escalation_drill": {
                    "type": "boolean",
                    "default": True,
                },
            },
        },
    },
]

V360_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V360_TOOLS_SCHEMA)


async def dispatch_v360_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v360_canary_watchdog_pack":
        return None

    from ..platforms.v360_canary_watchdog_packager import (
        run_v360_canary_watchdog_pack_async,
    )

    return await run_v360_canary_watchdog_pack_async(
        target_os=str(args.get("target_os", "android-root")).strip().lower(),
        scenario=str(args.get("scenario", "foci2026-pre-shutdown-cascade")).strip(),
        poll_interval_sec=int(args.get("poll_interval_sec", 300)),
        battery_floor_pct=int(args.get("battery_floor_pct", 20)),
        mesh_handoff_enabled=bool(args.get("mesh_handoff_enabled", True)),
        run_escalation_drill=bool(args.get("run_escalation_drill", True)),
        out_zip=args.get("out_zip"),
    )


def install_v360_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V360_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v360_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V360_TOOL_NAMES:
                res = await dispatch_v360_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v360_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v360_installed", False):
        async def v360_canary_watchdog_pack(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v360_tool("kdn_v360_canary_watchdog_pack", kwargs)  # type: ignore[return-value]

        agent_cls.v360_canary_watchdog_pack = v360_canary_watchdog_pack
        agent_cls._kdn_v360_installed = True


__all__ = [
    "V360_TOOLS_SCHEMA",
    "V360_TOOL_NAMES",
    "dispatch_v360_tool",
    "install_v360_mcp_extensions",
]
