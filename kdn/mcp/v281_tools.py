"""
Project KDN v2.81.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v281_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 101):
  101. `kdn_pq_reality_audit` — Audits TLS 1.3 ClientHello `X25519MLKEM768`
       (`0x11EC`) key_share ordering, uTLS randomized HRR bugs, 2-segment
       DPI reassembly drops, and Xray v26.9.8+ / sing-box / Mihomo / 3-OS
       compatibility.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V281_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_pq_reality_audit",
        "description": (
            "Audit TLS 1.3 ClientHello X25519MLKEM768 (0x11EC) key_share "
            "ordering against Xray-core v26.9.8+ REALITY requirements, detect "
            "uTLS randomized HRR bugs and 2-segment DPI drops, and synthesize "
            "Xray/sing-box/Mihomo and Windows/Linux/Rooted Android configs."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "xray-v26.9.8-strict-pq",
                        "dpi-2seg-reassembly-drop",
                        "xray-v26.7.28-legacy-mixed",
                    ],
                    "default": "xray-v26.9.8-strict-pq",
                },
                "sni": {
                    "type": "string",
                    "default": "www.microsoft.com",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "profiles": {
                    "type": "array",
                    "items": {"type": "string"},
                },
            },
        },
    },
]

V281_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V281_TOOLS_SCHEMA)


async def dispatch_v281_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_pq_reality_audit":
        return None

    from ..carriers.pq_reality_audit import audit_pq_reality_compatibility_async

    profiles = args.get("profiles")
    return await audit_pq_reality_compatibility_async(
        scenario=str(args.get("scenario", "xray-v26.9.8-strict-pq")).strip(),
        sni=str(args.get("sni", "www.microsoft.com")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        profiles=profiles if isinstance(profiles, list) else None,
    )


def install_v281_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V281_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v281_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V281_TOOL_NAMES:
                res = await dispatch_v281_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v281_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v281_installed", False):
        async def pq_reality_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v281_tool("kdn_pq_reality_audit", kwargs)  # type: ignore[return-value]

        agent_cls.pq_reality_audit = pq_reality_audit
        agent_cls._kdn_v281_installed = True


__all__ = [
    "V281_TOOLS_SCHEMA",
    "V281_TOOL_NAMES",
    "dispatch_v281_tool",
    "install_v281_mcp_extensions",
]
