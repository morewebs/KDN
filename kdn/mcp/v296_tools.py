"""
Project KDN v2.96.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v296_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 116):
  116. `kdn_trojan_cdn_audit` — Audits and hardens Trojan-GFW (TLS 1.3,
       58-byte SHA224 fallback to loopback decoy, h2 ALPN parity, uTLS,
       h2mux+padding), Trojan-Go WebSocket+CDN (secret WS path, Host/SNI
       parity, <=2048B early data, Cloudflare HTTPS ports, inner Shadowsocks
       AEAD), and sing-box Trojan-Mux (anti double-mux, h2mux+padding,
       <=4 max connections, Iran DNS sinkhole guard) with 3 live async
       loopback gates.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V296_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_trojan_cdn_audit",
        "description": (
            "Audit and harden Trojan-GFW (TLS 1.3, 58-byte SHA224 loopback "
            "fallback decoy, h2 ALPN parity, uTLS, h2mux+padding), Trojan-Go "
            "WebSocket+CDN (secret WS path, Host/SNI parity, <=2048B early "
            "data, Cloudflare HTTPS ports, inner Shadowsocks AEAD), and "
            "sing-box Trojan-Mux (anti double-mux, h2mux+padding, <=4 max "
            "connections, sinkhole DNS guard) with 3 live async loopback gates "
            "across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "trojan-gfw-fallback-alpn-hardening",
                        "trojan-go-ws-cdn-shadowsocks-stealth",
                        "singbox-trojan-h2mux-padding-blackout",
                    ],
                    "default": "trojan-gfw-fallback-alpn-hardening",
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

V296_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V296_TOOLS_SCHEMA)


async def dispatch_v296_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_trojan_cdn_audit":
        return None

    from ..carriers.trojan_cdn_auditor import verify_trojan_audit_async

    return await verify_trojan_audit_async(
        scenario=str(args.get("scenario", "trojan-gfw-fallback-alpn-hardening")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v296_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V296_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v296_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V296_TOOL_NAMES:
                res = await dispatch_v296_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v296_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v296_installed", False):
        async def trojan_cdn_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v296_tool("kdn_trojan_cdn_audit", kwargs)  # type: ignore[return-value]

        agent_cls.trojan_cdn_audit = trojan_cdn_audit
        agent_cls._kdn_v296_installed = True


__all__ = [
    "V296_TOOLS_SCHEMA",
    "V296_TOOL_NAMES",
    "dispatch_v296_tool",
    "install_v296_mcp_extensions",
]
