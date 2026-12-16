"""
Project KDN v2.93.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v293_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 113):
  113. `kdn_ss2022_cloak_audit` — Audits and hardens Shadowsocks-2022
       (SIP022/SIP023 exact PSK length, AES-GCM multi-user EIH, +-30s clock
       skew & >=60s seen-salt replay protection, TCP mux padding + UoT),
       Cloak (`cbeuw/Cloak`) RedirAddr active-probe decoy & ProxyBook hygiene,
       and ShadowQUIC JLS 0-RTT SNI camouflage with 3 live async loopback gates.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V293_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_ss2022_cloak_audit",
        "description": (
            "Audit and harden Shadowsocks-2022 (SIP022/SIP023 exact PSK length, "
            "multi-user EIH AES-GCM check, +-30s clock skew & 60s salt replay "
            "filter, TCP mux padding + UoT), Cloak RedirAddr active-probe decoy "
            "& ProxyBook hygiene, and ShadowQUIC JLS 0-RTT SNI camouflage with "
            "3 live async loopback gates across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "ss2022-multiuser-eih-replay",
                        "cloak-ss2022-active-probe-decoy",
                        "shadowquic-jls-0rtt-android-root",
                    ],
                    "default": "ss2022-multiuser-eih-replay",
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

V293_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V293_TOOLS_SCHEMA)


async def dispatch_v293_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_ss2022_cloak_audit":
        return None

    from ..carriers.ss2022_cloak_auditor import verify_ss2022_cloak_audit_async

    return await verify_ss2022_cloak_audit_async(
        scenario=str(args.get("scenario", "ss2022-multiuser-eih-replay")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v293_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V293_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v293_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V293_TOOL_NAMES:
                res = await dispatch_v293_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v293_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v293_installed", False):
        async def ss2022_cloak_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v293_tool("kdn_ss2022_cloak_audit", kwargs)  # type: ignore[return-value]

        agent_cls.ss2022_cloak_audit = ss2022_cloak_audit
        agent_cls._kdn_v293_installed = True


__all__ = [
    "V293_TOOLS_SCHEMA",
    "V293_TOOL_NAMES",
    "dispatch_v293_tool",
    "install_v293_mcp_extensions",
]
