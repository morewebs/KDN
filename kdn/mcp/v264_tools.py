"""
Project KDN v2.64.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v264_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 84):
  84. `kdn_windivert_audit` — Audit Windows WinDivert filter safety,
      IPv4/TCP packet-split checksums, TCP sequence contiguity, mid-SNI
      fragmentation, and low-TTL decoys across all 4 WinDivert modes.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V264_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_windivert_audit",
        "description": (
            "Audit Windows WinDivert live packet-splitting profiles (`wrong-seq`, "
            "`low-ttl`, `hybrid`, `sni-split`) for filter safety, IPv4/TCP checksum "
            "validity, TCP sequence contiguity, mid-SNI split verification, and "
            "cross-OS desync parity across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_sni": {"type": "string", "default": "api.github.com"},
                "decoy_sni": {"type": "string", "default": "cdn.aparat.com"},
                "target_ports": {
                    "type": "array",
                    "items": {"type": "integer"},
                    "default": [443, 8443, 2053],
                },
                "fake_ttl": {"type": "integer", "default": 3},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "windows",
                },
            },
        },
    },
]

V264_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V264_TOOLS_SCHEMA)


async def dispatch_v264_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_windivert_audit":
        return None

    from ..evasion.windivert_auditor import audit_windivert_profile_suite

    raw_ports = args.get("target_ports", [443, 8443, 2053])
    ports = tuple(int(p) for p in raw_ports)
    return audit_windivert_profile_suite(
        target_sni=str(args.get("target_sni", "api.github.com")).strip(),
        decoy_sni=str(args.get("decoy_sni", "cdn.aparat.com")).strip(),
        target_ports=ports,
        fake_ttl=int(args.get("fake_ttl", 3)),
        target_os=str(args.get("target_os", "windows")).strip().lower(),
    )


def install_v264_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V264_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v264_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V264_TOOL_NAMES:
                res = await dispatch_v264_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v264_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v264_installed", False):
        async def windivert_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v264_tool("kdn_windivert_audit", kwargs)  # type: ignore[return-value]

        agent_cls.windivert_audit = windivert_audit
        agent_cls._kdn_v264_installed = True


__all__ = [
    "V264_TOOLS_SCHEMA",
    "V264_TOOL_NAMES",
    "dispatch_v264_tool",
    "install_v264_mcp_extensions",
]
