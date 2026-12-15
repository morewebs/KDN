"""
Project KDN v2.69.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v269_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 89):
  89. `kdn_split_ruleset_audit` — Audit per-app split-tunnel compilation parity,
      6-flow domestic/tunnel/sinkhole verdicts, GeoIP/GeoSite bundle hygiene,
      and HMAC-SHA256 OOB SMS delta integrity across Windows, Linux, and
      Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V269_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_split_ruleset_audit",
        "description": (
            "Audit per-app split-tunnel compilation parity (Windows NRPT, Linux nftables, "
            "Rooted Android su/applist.conf, sing-box, Xray-core), 6-flow domestic/tunnel/block "
            "verdicts, GeoIP/GeoSite sinkhole sanitization, and HMAC-SHA256 OOB SMS delta integrity offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-nin-banking-direct",
                        "android-root-per-uid-tproxy",
                        "linux-cgroupv2-split",
                        "windows-process-strict-tunnel",
                    ],
                    "default": "iran-nin-banking-direct",
                },
                "profile": {"type": "string", "default": "iran-nin-full"},
            },
        },
    },
]

V269_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V269_TOOLS_SCHEMA)


async def dispatch_v269_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_split_ruleset_audit":
        return None

    from ..router.split_ruleset_auditor import audit_split_ruleset_suite

    return audit_split_ruleset_suite(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        scenario=str(args.get("scenario", "iran-nin-banking-direct")).strip(),
        profile=str(args.get("profile", "iran-nin-full")).strip(),
    )


def install_v269_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V269_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v269_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V269_TOOL_NAMES:
                res = await dispatch_v269_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v269_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v269_installed", False):
        async def split_ruleset_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v269_tool("kdn_split_ruleset_audit", kwargs)  # type: ignore[return-value]

        agent_cls.split_ruleset_audit = split_ruleset_audit
        agent_cls._kdn_v269_installed = True


__all__ = [
    "V269_TOOLS_SCHEMA",
    "V269_TOOL_NAMES",
    "dispatch_v269_tool",
    "install_v269_mcp_extensions",
]
