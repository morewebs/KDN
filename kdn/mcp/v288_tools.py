"""
Project KDN v2.88.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v288_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 108):
  108. `kdn_hysteria2_audit` — Audits and hardens Hysteria 2 Brutal congestion
       caps & TCP fallback, Salamander/Gecko obfuscation & HTTP/3 masquerade
       active-probe immunity, and UDP port-hopping firewall/NAT DNAT parity
       with live UDP loopback gates and Windows/Linux/Rooted Android plans.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V288_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_hysteria2_audit",
        "description": (
            "Audit and harden Hysteria 2 Brutal congestion control & TCP fallback, "
            "Salamander/Gecko obfuscation & HTTP/3 masquerade active-probe immunity, "
            "and UDP port-hopping firewall/NAT DNAT parity with live UDP loopback "
            "continuity gates and Windows/Linux/Rooted Android plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-cellular-udp-port-hop",
                        "salamander-gecko-and-masquerade-probe",
                        "brutal-vs-bbr-nat-rebind-android-root",
                    ],
                    "default": "iran-cellular-udp-port-hop",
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

V288_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V288_TOOLS_SCHEMA)


async def dispatch_v288_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_hysteria2_audit":
        return None

    from ..carriers.hysteria2_auditor import verify_hysteria2_audit_async

    return await verify_hysteria2_audit_async(
        scenario=str(args.get("scenario", "iran-cellular-udp-port-hop")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v288_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V288_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v288_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V288_TOOL_NAMES:
                res = await dispatch_v288_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v288_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v288_installed", False):
        async def hysteria2_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v288_tool("kdn_hysteria2_audit", kwargs)  # type: ignore[return-value]

        agent_cls.hysteria2_audit = hysteria2_audit
        agent_cls._kdn_v288_installed = True


__all__ = [
    "V288_TOOLS_SCHEMA",
    "V288_TOOL_NAMES",
    "dispatch_v288_tool",
    "install_v288_mcp_extensions",
]
