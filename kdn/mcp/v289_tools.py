"""
Project KDN v2.89.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v289_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 109):
  109. `kdn_dns_tunnel_audit` — Audits and hardens DNSTT/VayDNS/Slipstream
       authoritative NS delegation & glue records, port-53 multi-tunnel DNS
       router & RFC 7766 TCP/53 fallback, and multi-resolver 6-check bandwidth
       bottlenecks with live UDP & TCP/53 loopback gates across Windows, Linux,
       and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V289_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_dns_tunnel_audit",
        "description": (
            "Audit and harden DNSTT/VayDNS/Slipstream authoritative NS delegation "
            "& glue records, port-53 multi-tunnel DNS router & RFC 7766 TCP/53 "
            "fallback, and multi-resolver 6-check bandwidth bottlenecks with live "
            "UDP & TCP/53 loopback gates across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-dns-only-blackout-multitunnel",
                        "slipstream-quic-vs-vaydns-edns-bottleneck",
                        "android-root-soar-tcp53-fallback",
                    ],
                    "default": "iran-dns-only-blackout-multitunnel",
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

V289_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V289_TOOLS_SCHEMA)


async def dispatch_v289_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_dns_tunnel_audit":
        return None

    from ..carriers.dns_tunnel_auditor import verify_dns_tunnel_audit_async

    return await verify_dns_tunnel_audit_async(
        scenario=str(args.get("scenario", "iran-dns-only-blackout-multitunnel")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v289_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V289_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v289_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V289_TOOL_NAMES:
                res = await dispatch_v289_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v289_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v289_installed", False):
        async def dns_tunnel_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v289_tool("kdn_dns_tunnel_audit", kwargs)  # type: ignore[return-value]

        agent_cls.dns_tunnel_audit = dns_tunnel_audit
        agent_cls._kdn_v289_installed = True


__all__ = [
    "V289_TOOLS_SCHEMA",
    "V289_TOOL_NAMES",
    "dispatch_v289_tool",
    "install_v289_mcp_extensions",
]
