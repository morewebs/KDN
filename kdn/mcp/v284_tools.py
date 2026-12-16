"""
Project KDN v2.84.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v284_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 104):
  104. `kdn_xhttp_xmux_audit` — Audits Xray-core v26.10+ XHTTP v2
       `downloadSettings`, `xmux` pool bounds, and `xPaddingObfsMode` /
       `uplinkDataPlacement` hygiene, executes live loopback asymmetric CDN,
       XMUX stall-recovery, and HTTP 431 header-limit gates, and synthesizes
       aligned Windows/Linux/Rooted Android (`su`) deployment bundles.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V284_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_xhttp_xmux_audit",
        "description": (
            "Audit Xray-core v26.10+ XHTTP v2 downloadSettings asymmetric CDN split, "
            "xmux pool invariants (maxConcurrency vs maxConnections, hMaxReusableSecs), "
            "and xPaddingObfsMode / uplinkDataPlacement 431 header safety, run live "
            "loopback stall-recovery gates, and synthesize Windows/Linux/Rooted Android bundles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-cdn-asymmetric-split",
                        "iran-dpi-xmux-stall-recovery",
                        "cdn-header-limit-431-gate",
                    ],
                    "default": "iran-cdn-asymmetric-split",
                },
                "uplink_host": {
                    "type": "string",
                    "default": "up.cdn-edge.example",
                },
                "downlink_host": {
                    "type": "string",
                    "default": "dl.cdn-edge.example",
                },
                "path": {
                    "type": "string",
                    "default": "/api/v2/assets",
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

V284_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V284_TOOLS_SCHEMA)


async def dispatch_v284_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_xhttp_xmux_audit":
        return None

    from ..carriers.xhttp_xmux_auditor import verify_xhttp_xmux_async

    return await verify_xhttp_xmux_async(
        scenario=str(args.get("scenario", "iran-cdn-asymmetric-split")).strip(),
        uplink_host=str(args.get("uplink_host", "up.cdn-edge.example")).strip(),
        downlink_host=str(args.get("downlink_host", "dl.cdn-edge.example")).strip(),
        path=str(args.get("path", "/api/v2/assets")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v284_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V284_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v284_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V284_TOOL_NAMES:
                res = await dispatch_v284_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v284_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v284_installed", False):
        async def xhttp_xmux_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v284_tool("kdn_xhttp_xmux_audit", kwargs)  # type: ignore[return-value]

        agent_cls.xhttp_xmux_audit = xhttp_xmux_audit
        agent_cls._kdn_v284_installed = True


__all__ = [
    "V284_TOOLS_SCHEMA",
    "V284_TOOL_NAMES",
    "dispatch_v284_tool",
    "install_v284_mcp_extensions",
]
