"""
Project KDN v2.68.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v268_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 88):
  88. `kdn_dns_tun_audit` — Audit RFC 2544/ULA FakeIP allocation, Split-Horizon
      NIN classification, Iran 10.10.34.34-36 sinkhole interception, and all 6
      blackout TUN leak vectors offline across Windows, Linux, and Rooted Android.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V268_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_dns_tun_audit",
        "description": (
            "Audit RFC 2544/ULA FakeIP allocation, Split-Horizon NIN routing, "
            "Iran 10.10.34.34-36 DNS sinkhole interception, and all 6 blackout "
            "TUN leak vectors offline across Windows, Linux, and Rooted Android (su)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "inet4_range": {"type": "string", "default": "198.18.0.0/15"},
                "inet6_range": {"type": "string", "default": "fc00::/18"},
                "block_plaintext_dns53": {"type": "boolean", "default": True},
                "block_dot_853": {"type": "boolean", "default": True},
                "block_ipv6_leaks": {"type": "boolean", "default": True},
                "block_quic_udp443": {"type": "boolean", "default": True},
                "block_webrtc_stun": {"type": "boolean", "default": True},
                "protect_hotspot": {"type": "boolean", "default": True},
                "hotspot_iface": {"type": "string", "default": "wlan1"},
            },
        },
    },
]

V268_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V268_TOOLS_SCHEMA)


async def dispatch_v268_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_dns_tun_audit":
        return None

    from ..apps.dns_tun_auditor import audit_dns_tun_suite

    return audit_dns_tun_suite(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        inet4_range=str(args.get("inet4_range", "198.18.0.0/15")).strip(),
        inet6_range=str(args.get("inet6_range", "fc00::/18")).strip(),
        block_plaintext_dns53=bool(args.get("block_plaintext_dns53", True)),
        block_dot_853=bool(args.get("block_dot_853", True)),
        block_ipv6_leaks=bool(args.get("block_ipv6_leaks", True)),
        block_quic_udp443=bool(args.get("block_quic_udp443", True)),
        block_webrtc_stun=bool(args.get("block_webrtc_stun", True)),
        protect_hotspot=bool(args.get("protect_hotspot", True)),
        hotspot_iface=str(args.get("hotspot_iface", "wlan1")).strip(),
    )


def install_v268_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V268_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v268_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V268_TOOL_NAMES:
                res = await dispatch_v268_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v268_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v268_installed", False):
        async def dns_tun_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v268_tool("kdn_dns_tun_audit", kwargs)  # type: ignore[return-value]

        agent_cls.dns_tun_audit = dns_tun_audit
        agent_cls._kdn_v268_installed = True


__all__ = [
    "V268_TOOLS_SCHEMA",
    "V268_TOOL_NAMES",
    "dispatch_v268_tool",
    "install_v268_mcp_extensions",
]
