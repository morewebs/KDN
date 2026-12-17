"""
Project KDN v3.0.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v300_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 120):
  120. `kdn_v300_blackout_orchestrator` — Executes the 6-tier Grand Blackout
       Readiness Meta-Orchestrator & Multi-Tier Failover Matrix across CDN
       Fronting/Workers (v2.99), Enterprise TLS VPN (v2.98), SSH/SSLH/Chisel
       (v2.97), Hysteria2/WARP MASQUE (v2.88/v2.92), Covert DNS/Tor PT
       (v2.89/v2.91), and OS Kernel/TUN Leak Baseline (v2.78) with 3 live
       async loopback gates across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V300_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v300_blackout_orchestrator",
        "description": (
            "Run the Project KDN v3.0.0 6-tier Grand Blackout Readiness "
            "Meta-Orchestrator & Multi-Tier Failover Matrix across CDN "
            "Fronting/Workers, Enterprise TLS VPN, SSH/SSLH/Chisel, "
            "Hysteria2/WARP MASQUE, Covert DNS/Tor PT, and OS Kernel/TUN "
            "Leak Baseline with 3 live async loopback failover gates for "
            "Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {
                    "type": "string",
                    "enum": [
                        "iran-nin-tiered-failover",
                        "total-blackout-survival-stack",
                        "enterprise-multi-carrier-go-nogo",
                    ],
                    "default": "iran-nin-tiered-failover",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "min_go_score": {
                    "type": "number",
                    "default": 92.0,
                },
            },
        },
    },
]

V300_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V300_TOOLS_SCHEMA)


async def dispatch_v300_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v300_blackout_orchestrator":
        return None

    from ..probe.v300_blackout_orchestrator import run_v300_blackout_orchestrator_async

    return await run_v300_blackout_orchestrator_async(
        profile=str(args.get("profile", "iran-nin-tiered-failover")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        min_go_score=float(args.get("min_go_score", 92.0)),
    )


def install_v300_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V300_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v300_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V300_TOOL_NAMES:
                res = await dispatch_v300_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v300_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v300_installed", False):
        async def v300_blackout_orchestrator(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v300_tool("kdn_v300_blackout_orchestrator", kwargs)  # type: ignore[return-value]

        agent_cls.v300_blackout_orchestrator = v300_blackout_orchestrator
        agent_cls._kdn_v300_installed = True


__all__ = [
    "V300_TOOLS_SCHEMA",
    "V300_TOOL_NAMES",
    "dispatch_v300_tool",
    "install_v300_mcp_extensions",
]
