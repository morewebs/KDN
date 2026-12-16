"""
Project KDN v2.86.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v286_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 106):
  106. `kdn_anytls_masque_audit` — Audits and hardens sing-box 1.14+ AnyTLS
       (`client_metadata` leak, `padding_scheme` dispersion, session-pool
       timers, uTLS) and RFC 9298 HTTP/3 CONNECT-UDP MASQUE (`SETTINGS_H3_DATAGRAM`,
       QUIC Initial >= 1200B, MTU <= 1280B, HTTP/2 capsule fallback), runs live
       TCP/UDP loopback gates, and synthesizes Windows/Linux/Rooted Android plans.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V286_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_anytls_masque_audit",
        "description": (
            "Audit and harden sing-box 1.14+ AnyTLS (empty client_metadata, "
            "stop=8 variable padding_scheme, uTLS, session-pool timers) and "
            "RFC 9298 HTTP/3 CONNECT-UDP MASQUE (Extended CONNECT, SETTINGS_H3_DATAGRAM, "
            "QUIC Initial >= 1200B, MTU <= 1280B, HTTP/2 capsule fallback) with live "
            "loopback gates and Windows/Linux/Rooted Android deployment plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "anytls-1.14-metadata-leak-hardening",
                        "masque-h3-connect-udp-iran-throttle",
                        "dual-anytls-masque-android-root-blackout",
                    ],
                    "default": "anytls-1.14-metadata-leak-hardening",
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

V286_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V286_TOOLS_SCHEMA)


async def dispatch_v286_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_anytls_masque_audit":
        return None

    from ..carriers.anytls_masque_auditor import verify_anytls_masque_async

    return await verify_anytls_masque_async(
        scenario=str(args.get("scenario", "anytls-1.14-metadata-leak-hardening")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v286_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V286_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v286_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V286_TOOL_NAMES:
                res = await dispatch_v286_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v286_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v286_installed", False):
        async def anytls_masque_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v286_tool("kdn_anytls_masque_audit", kwargs)  # type: ignore[return-value]

        agent_cls.anytls_masque_audit = anytls_masque_audit
        agent_cls._kdn_v286_installed = True


__all__ = [
    "V286_TOOLS_SCHEMA",
    "V286_TOOL_NAMES",
    "dispatch_v286_tool",
    "install_v286_mcp_extensions",
]
