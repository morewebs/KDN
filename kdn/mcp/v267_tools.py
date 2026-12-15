"""
Project KDN v2.67.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v267_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 87):
  87. `kdn_android_module_audit` — Package and audit a flashable Magisk/KernelSU
      `.zip` module offline for ZIP CRC/LF/shebang integrity, `netd` pref<=9000
      fwmark bypass, per-UID TPROXY loop exclusion, TTL normalization, hotspot
      gateway REDIRECT, and Iran 10.10.34.34-36 sinkhole hygiene.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V267_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_android_module_audit",
        "description": (
            "Package and audit a Rooted Android Magisk/KernelSU flashable .zip module "
            "offline for ZIP integrity, Unix LF/shebangs, netd fwmark preemption "
            "(pref<=9000), per-UID TPROXY loop exclusion, TTL normalization, and "
            "Iran 10.10.34.34-36 sinkhole hygiene."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "kdn_uid": {"type": "integer", "default": 10250},
                "tproxy_port": {"type": "integer", "default": 12345},
                "dns_port": {"type": "integer", "default": 5353},
                "fwmark": {"type": "string", "default": "0x2000"},
                "route_table": {"type": "integer", "default": 200},
                "enable_hotspot_gateway": {"type": "boolean", "default": True},
                "hotspot_iface": {"type": "string", "default": "wlan1"},
                "normalize_ttl": {"type": "integer", "default": 64},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "android-root",
                },
            },
        },
    },
]

V267_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V267_TOOLS_SCHEMA)


async def dispatch_v267_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_android_module_audit":
        return None

    from ..platforms.android_module_auditor import audit_android_module_suite

    return audit_android_module_suite(
        kdn_uid=int(args.get("kdn_uid", 10250)),
        tproxy_port=int(args.get("tproxy_port", 12345)),
        dns_port=int(args.get("dns_port", 5353)),
        fwmark=str(args.get("fwmark", "0x2000")).strip(),
        route_table=int(args.get("route_table", 200)),
        enable_hotspot_gateway=bool(args.get("enable_hotspot_gateway", True)),
        hotspot_iface=str(args.get("hotspot_iface", "wlan1")).strip(),
        normalize_ttl=int(args.get("normalize_ttl", 64)),
        target_os=str(args.get("target_os", "android-root")).strip().lower(),
    )


def install_v267_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V267_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v267_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V267_TOOL_NAMES:
                res = await dispatch_v267_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v267_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v267_installed", False):
        async def android_module_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v267_tool("kdn_android_module_audit", kwargs)  # type: ignore[return-value]

        agent_cls.android_module_audit = android_module_audit
        agent_cls._kdn_v267_installed = True


__all__ = [
    "V267_TOOLS_SCHEMA",
    "V267_TOOL_NAMES",
    "dispatch_v267_tool",
    "install_v267_mcp_extensions",
]
