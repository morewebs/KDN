"""
Project KDN v2.83.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v283_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 103):
  103. `kdn_finalmask_audit` — Validates Xray-core v26.10.31+ & Hiddify
       sing-box v5+ `finalmask` UDP/TCP obfuscation chains, executes live
       loopback Iran DPI protocol-whitelist gates, and synthesizes aligned
       client/server & Windows/Linux/Rooted Android deployment bundles.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V283_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_finalmask_audit",
        "description": (
            "Audit Xray-core v26.10.31+ & Hiddify sing-box v5+ finalmask UDP/TCP "
            "header obfuscation chains (mkcp-legacy, mirage, sudoku, xdns, udphop, "
            "fragment, filter, quicParams), run live loopback Iran DPI "
            "protocol-whitelist gates, and synthesize Windows/Linux/Rooted Android bundles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-udp-whitelist-mkcp-dns",
                        "iran-mci-mirage-tcp-sni",
                        "iran-ip-block-xdns-udphop",
                    ],
                    "default": "iran-udp-whitelist-mkcp-dns",
                },
                "sni": {
                    "type": "string",
                    "default": "www.microsoft.com",
                },
                "dns_cover_domain": {
                    "type": "string",
                    "default": "cdn.aparat.com",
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

V283_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V283_TOOLS_SCHEMA)


async def dispatch_v283_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_finalmask_audit":
        return None

    from ..carriers.finalmask_auditor import verify_finalmask_chain_async

    return await verify_finalmask_chain_async(
        scenario=str(args.get("scenario", "iran-udp-whitelist-mkcp-dns")).strip(),
        sni=str(args.get("sni", "www.microsoft.com")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        dns_cover_domain=str(args.get("dns_cover_domain", "cdn.aparat.com")).strip(),
    )


def install_v283_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V283_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v283_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V283_TOOL_NAMES:
                res = await dispatch_v283_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v283_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v283_installed", False):
        async def finalmask_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v283_tool("kdn_finalmask_audit", kwargs)  # type: ignore[return-value]

        agent_cls.finalmask_audit = finalmask_audit
        agent_cls._kdn_v283_installed = True


__all__ = [
    "V283_TOOLS_SCHEMA",
    "V283_TOOL_NAMES",
    "dispatch_v283_tool",
    "install_v283_mcp_extensions",
]
