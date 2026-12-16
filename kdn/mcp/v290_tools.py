"""
Project KDN v2.90.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v290_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 110):
  110. `kdn_naiveproxy_audit` — Audits and hardens NaiveProxy Chrome-stack
       HTTPS/HTTP3 forwardproxy & Caddy decoy active-probe resistance
       (`probe_resistance`, `hide_ip`/`hide_via`, `klzgrad/forwardproxy@naive`
       padding, `sing-box 1.14+` Cronet QUIC CC & H2 fallback) with 3 live
       async loopback gates across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V290_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_naiveproxy_audit",
        "description": (
            "Audit and harden NaiveProxy Chrome-stack HTTPS/HTTP3 forwardproxy "
            "& Caddy decoy active-probe resistance (probe_resistance, hide_ip, "
            "hide_via, klzgrad/forwardproxy@naive padding, sing-box 1.14+ Cronet "
            "QUIC CC & H2 fallback) with 3 live async loopback gates across "
            "Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "caddy-forwardproxy-active-probe-decoy",
                        "singbox-cronet-h3-quic-padding-audit",
                        "android-root-naive-h2-fallback",
                    ],
                    "default": "caddy-forwardproxy-active-probe-decoy",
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

V290_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V290_TOOLS_SCHEMA)


async def dispatch_v290_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_naiveproxy_audit":
        return None

    from ..carriers.naiveproxy_auditor import verify_naiveproxy_audit_async

    return await verify_naiveproxy_audit_async(
        scenario=str(args.get("scenario", "caddy-forwardproxy-active-probe-decoy")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v290_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V290_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v290_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V290_TOOL_NAMES:
                res = await dispatch_v290_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v290_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v290_installed", False):
        async def naiveproxy_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v290_tool("kdn_naiveproxy_audit", kwargs)  # type: ignore[return-value]

        agent_cls.naiveproxy_audit = naiveproxy_audit
        agent_cls._kdn_v290_installed = True


__all__ = [
    "V290_TOOLS_SCHEMA",
    "V290_TOOL_NAMES",
    "dispatch_v290_tool",
    "install_v290_mcp_extensions",
]
