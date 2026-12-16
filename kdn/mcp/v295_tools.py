"""
Project KDN v2.95.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v295_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 115):
  115. `kdn_wg_over_tcp_audit` — Audits and hardens WireGuard-over-TCP
       blackout encapsulation profiles for wstunnel (HTTPS/H2 TLS cert,
       secret upgrade path prefix, --restrict-to SSRF guard, host-route loop
       prevention, <=1280B MTU), udp2raw (mandatory TCP RST drop rule,
       aes128cbc + hmac_sha1, anti-replay, --seq-mode 3|4, --fix-gro, <=1342B
       MTU), and phantun (IP forwarding, SNAT/MASQUERADE + DNAT, 12B FakeTCP
       MTU ceiling <=1428/1408B) with 3 live async loopback gates.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V295_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_wg_over_tcp_audit",
        "description": (
            "Audit and harden WireGuard-over-TCP encapsulation for UDP-blackout "
            "networks: wstunnel (TLS/H2, secret upgrade path prefix, --restrict-to "
            "SSRF guard, host-route loop prevention, <=1280B MTU), udp2raw (TCP "
            "RST drop rule, aes128cbc+hmac_sha1, anti-replay, seq-mode 3|4, "
            "fix-gro, <=1342B MTU), and phantun (IP forwarding, MASQUERADE/DNAT, "
            "12B FakeTCP MTU <=1428/1408B) with 3 live async loopback gates across "
            "Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "wstunnel-h2-sni-routing-loop",
                        "udp2raw-faketcp-rst-crypto-hardening",
                        "phantun-faketcp-nat-mtu-blackout",
                    ],
                    "default": "wstunnel-h2-sni-routing-loop",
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

V295_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V295_TOOLS_SCHEMA)


async def dispatch_v295_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_wg_over_tcp_audit":
        return None

    from ..carriers.wg_over_tcp_auditor import verify_wg_tcp_audit_async

    return await verify_wg_tcp_audit_async(
        scenario=str(args.get("scenario", "wstunnel-h2-sni-routing-loop")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v295_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V295_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v295_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V295_TOOL_NAMES:
                res = await dispatch_v295_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v295_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v295_installed", False):
        async def wg_over_tcp_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v295_tool("kdn_wg_over_tcp_audit", kwargs)  # type: ignore[return-value]

        agent_cls.wg_over_tcp_audit = wg_over_tcp_audit
        agent_cls._kdn_v295_installed = True


__all__ = [
    "V295_TOOLS_SCHEMA",
    "V295_TOOL_NAMES",
    "dispatch_v295_tool",
    "install_v295_mcp_extensions",
]
