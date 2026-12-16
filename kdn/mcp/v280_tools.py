"""
Project KDN v2.80.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v280_tools`)
========================================================

Registers 1 new Local AI MCP tool (reaching 100 total MCP tools!):
  100. `kdn_dns_mtu_optimize` — Binary-searches DNS QNAME wire-length and
       EDNS0 UDP ceilings against length-dropping blackout resolvers,
       quarantines sinkholed (`10.10.34.34-36`) or NXDOMAIN-burned apex
       domains, and synthesizes tuned VayDNS v2 / Xray XDNS / OS configs.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V280_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_dns_mtu_optimize",
        "description": (
            "Binary-search DNS tunnel QNAME wire-length and EDNS0 UDP response "
            "ceilings against length-dropping blackout resolvers, quarantine "
            "Iran 10.10.34.34-36 sinkholed or NXDOMAIN-burned apex domains, "
            "and synthesize VayDNS v2 / Xray XDNS short-MTU profiles for "
            "Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-strict-short-mtu-68b",
                        "iran-moderate-101b-edns512",
                        "open-edns-1232b",
                    ],
                    "default": "iran-strict-short-mtu-68b",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of candidate tunnel apex domains.",
                },
                "min_qname_bytes": {
                    "type": "integer",
                    "default": 36,
                },
                "max_qname_bytes": {
                    "type": "integer",
                    "default": 220,
                },
            },
        },
    },
]

V280_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V280_TOOLS_SCHEMA)


async def dispatch_v280_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_dns_mtu_optimize":
        return None

    from ..carriers.dns_mtu_optimizer import optimize_dns_mtu_async

    domains = args.get("domains")
    return await optimize_dns_mtu_async(
        scenario=str(args.get("scenario", "iran-strict-short-mtu-68b")).strip(),
        domains=domains if isinstance(domains, list) else None,
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        min_qname_bytes=int(args.get("min_qname_bytes", 36)),
        max_qname_bytes=int(args.get("max_qname_bytes", 220)),
    )


def install_v280_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V280_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v280_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V280_TOOL_NAMES:
                res = await dispatch_v280_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v280_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v280_installed", False):
        async def dns_mtu_optimize(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v280_tool("kdn_dns_mtu_optimize", kwargs)  # type: ignore[return-value]

        agent_cls.dns_mtu_optimize = dns_mtu_optimize
        agent_cls._kdn_v280_installed = True


__all__ = [
    "V280_TOOLS_SCHEMA",
    "V280_TOOL_NAMES",
    "dispatch_v280_tool",
    "install_v280_mcp_extensions",
]
