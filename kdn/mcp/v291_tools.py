"""
Project KDN v2.91.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v291_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 111):
  111. `kdn_tor_pt_audit` — Audits and hardens Tor Pluggable Transports
       (WebTunnel Nginx Upgrade probe shield & secret path, Snowflake AMP cache
       rendezvous / uTLS `hellorandomizedalpn` / UDP blackout fallback, and
       private obfs4 `cert` + `iat-mode`) with 3 live async loopback gates
       across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V291_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_tor_pt_audit",
        "description": (
            "Audit and harden Tor Pluggable Transports (WebTunnel Nginx Upgrade "
            "probe shield & secret path, Snowflake AMP cache rendezvous, uTLS "
            "hellorandomizedalpn & UDP blackout fallback, and private obfs4 cert "
            "& iat-mode) with 3 live async loopback gates across Windows, Linux, "
            "and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "webtunnel-nginx-probe-resistance",
                        "snowflake-ampcache-front-hygiene",
                        "obfs4-iat-private-bridge-android",
                    ],
                    "default": "webtunnel-nginx-probe-resistance",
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

V291_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V291_TOOLS_SCHEMA)


async def dispatch_v291_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_tor_pt_audit":
        return None

    from ..carriers.tor_pt_auditor import verify_tor_pt_audit_async

    return await verify_tor_pt_audit_async(
        scenario=str(args.get("scenario", "webtunnel-nginx-probe-resistance")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v291_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V291_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v291_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V291_TOOL_NAMES:
                res = await dispatch_v291_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v291_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v291_installed", False):
        async def tor_pt_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v291_tool("kdn_tor_pt_audit", kwargs)  # type: ignore[return-value]

        agent_cls.tor_pt_audit = tor_pt_audit
        agent_cls._kdn_v291_installed = True


__all__ = [
    "V291_TOOLS_SCHEMA",
    "V291_TOOL_NAMES",
    "dispatch_v291_tool",
    "install_v291_mcp_extensions",
]
