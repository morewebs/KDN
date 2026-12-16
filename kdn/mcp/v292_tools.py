"""
Project KDN v2.92.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v292_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 112):
  112. `kdn_warp_masque_audit` — Audits and hardens Cloudflare WARP over
       MASQUE (HTTP/3 -> HTTP/2 CONNECT-IP fallback, pinned SNI, edge CIDRs,
       enrolled device keys), WireGuard-over-WARP / AmneziaWG nested MTU &
       disjoint H1..H4/reserved hygiene, and Rooted Android (`su`) kill-switch
       leak guards with 3 live async loopback gates.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V292_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_warp_masque_audit",
        "description": (
            "Audit and harden Cloudflare WARP over MASQUE (HTTP/3 -> HTTP/2 "
            "CONNECT-IP fallback, pinned SNI, edge CIDRs, enrolled device keys), "
            "WireGuard-over-WARP / AmneziaWG nested MTU & disjoint H1..H4/reserved "
            "hygiene, and Rooted Android (su) kill-switch guards with 3 live async "
            "loopback gates across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "warp-masque-h3-to-h2-fragment",
                        "wow-amneziawg-nested-mtu-clamp",
                        "android-root-warp-masque-killswitch",
                    ],
                    "default": "warp-masque-h3-to-h2-fragment",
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

V292_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V292_TOOLS_SCHEMA)


async def dispatch_v292_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_warp_masque_audit":
        return None

    from ..carriers.warp_masque_auditor import verify_warp_masque_audit_async

    return await verify_warp_masque_audit_async(
        scenario=str(args.get("scenario", "warp-masque-h3-to-h2-fragment")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v292_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V292_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v292_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V292_TOOL_NAMES:
                res = await dispatch_v292_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v292_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v292_installed", False):
        async def warp_masque_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v292_tool("kdn_warp_masque_audit", kwargs)  # type: ignore[return-value]

        agent_cls.warp_masque_audit = warp_masque_audit
        agent_cls._kdn_v292_installed = True


__all__ = [
    "V292_TOOLS_SCHEMA",
    "V292_TOOL_NAMES",
    "dispatch_v292_tool",
    "install_v292_mcp_extensions",
]
