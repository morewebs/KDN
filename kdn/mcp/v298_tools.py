"""
Project KDN v2.98.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v298_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 118):
  118. `kdn_enterprise_tls_vpn_audit` — Audits and hardens OpenConnect
       (`ocserv`) camouflage mode (`camouflage = true`, `camouflage_secret`,
       `switch-to-tcp-timeout = 25`, `dtls-legacy = false`), SoftEther HTTPS
       port-443 active-probe resistance (port 443 only, `DisableNatTraversal`,
       DDNS/VPN Azure off, custom Virtual Hub, TLS 1.3 decoy proxy), and SSTP
       port-443 TLS 1.3 + `SSTP_DUPLEX_POST` decoy & TCP-meltdown MSS clamping
       with 3 live async loopback gates across Windows, Linux, and Rooted
       Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V298_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_enterprise_tls_vpn_audit",
        "description": (
            "Audit and harden OpenConnect (ocserv) camouflage mode & "
            "switch-to-tcp-timeout fallback, SoftEther HTTPS port-443 "
            "active-probe resistance (DisableNatTraversal, DDNS/VPN Azure "
            "isolation, custom Virtual Hub, TLS 1.3 decoy proxy), and SSTP "
            "port-443 TLS 1.3 + SSTP_DUPLEX_POST SNI decoy & TCP-meltdown "
            "MSS clamping with 3 live async loopback gates across Windows, "
            "Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "ocserv-camouflage-dtls-tcp-fallback",
                        "softether-https-443-active-probe-hardening",
                        "sstp-port443-tls13-meltdown-hardening",
                    ],
                    "default": "ocserv-camouflage-dtls-tcp-fallback",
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

V298_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V298_TOOLS_SCHEMA)


async def dispatch_v298_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_enterprise_tls_vpn_audit":
        return None

    from ..carriers.enterprise_tls_vpn_auditor import verify_enterprise_tls_vpn_audit_async

    return await verify_enterprise_tls_vpn_audit_async(
        scenario=str(args.get("scenario", "ocserv-camouflage-dtls-tcp-fallback")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v298_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V298_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v298_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V298_TOOL_NAMES:
                res = await dispatch_v298_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v298_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v298_installed", False):
        async def enterprise_tls_vpn_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v298_tool("kdn_enterprise_tls_vpn_audit", kwargs)  # type: ignore[return-value]

        agent_cls.enterprise_tls_vpn_audit = enterprise_tls_vpn_audit
        agent_cls._kdn_v298_installed = True


__all__ = [
    "V298_TOOLS_SCHEMA",
    "V298_TOOL_NAMES",
    "dispatch_v298_tool",
    "install_v298_mcp_extensions",
]
