"""
Project KDN v2.85.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v285_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 105):
  105. `kdn_singbox_migration_audit` — Audits and auto-migrates sing-box
       1.8–1.13 configurations to sing-box 1.14+/1.15+ (`rule_set`,
       `endpoints[]`, typed `dns.servers`, `evaluate` + `match_response`,
       `tls.certificate_provider`, native `sing-tun`), verifies Iran sinkhole
       & TUN anti-loop safety with a live loopback gate, and synthesizes
       Windows/Linux/Rooted Android (`su`) deployment plans.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V285_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_singbox_migration_audit",
        "description": (
            "Audit and auto-migrate sing-box configurations for 1.12-1.15+ breaking "
            "changes (geoip/geosite -> rule_set, block/dns outbounds -> rule actions, "
            "wireguard outbound -> endpoints[], legacy DNS server strings -> typed objects, "
            "DNS evaluate + match_response, tls.acme -> certificate_provider, tun.stack removal), "
            "run live loopback verification, and synthesize Windows/Linux/Rooted Android plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "legacy-1.10-iran-tun-to-1.14",
                        "singbox-1.14-dns-evaluate-and-acme",
                        "singbox-1.15-tun-native-stack-android",
                    ],
                    "default": "legacy-1.10-iran-tun-to-1.14",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "target_version": {
                    "type": "string",
                    "default": "1.14.0",
                },
            },
        },
    },
]

V285_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V285_TOOLS_SCHEMA)


async def dispatch_v285_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_singbox_migration_audit":
        return None

    from ..carriers.singbox_migration_auditor import verify_singbox_migration_async

    return await verify_singbox_migration_async(
        scenario=str(args.get("scenario", "legacy-1.10-iran-tun-to-1.14")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        target_version=args.get("target_version"),
    )


def install_v285_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V285_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v285_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V285_TOOL_NAMES:
                res = await dispatch_v285_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v285_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v285_installed", False):
        async def singbox_migration_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v285_tool("kdn_singbox_migration_audit", kwargs)  # type: ignore[return-value]

        agent_cls.singbox_migration_audit = singbox_migration_audit
        agent_cls._kdn_v285_installed = True


__all__ = [
    "V285_TOOLS_SCHEMA",
    "V285_TOOL_NAMES",
    "dispatch_v285_tool",
    "install_v285_mcp_extensions",
]
