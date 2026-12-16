"""
Project KDN v2.97.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v297_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 117):
  117. `kdn_ssh_sslh_chisel_audit` — Audits and hardens `sslh` port-443
       demux (`--on-timeout tls`, loopback backends, privilege drop, TLS
       wrapping), SSH-over-TLS HAProxy/Nginx/stunnel wrappers (TLS 1.3,
       browser ALPN parity, HTTPS decoy fallback, 15–30s keepalive,
       key-only auth), and `chisel` HTTP/WS-over-TLS reverse-tunnel pivots
       (TLS cert verify, SHA-256 `--fingerprint`, `--auth`, `127.0.0.1`
       reverse bind, browser `User-Agent`, 25s keepalive) with 3 live async
       loopback gates across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V297_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_ssh_sslh_chisel_audit",
        "description": (
            "Audit and harden sslh port-443 demux (--on-timeout tls, loopback "
            "backends, privilege drop, TLS wrapping), SSH-over-TLS "
            "HAProxy/Nginx/stunnel wrappers (TLS 1.3, browser ALPN parity, "
            "HTTPS decoy fallback, 15-30s keepalive, key-only auth), and "
            "chisel HTTP/WS-over-TLS reverse-tunnel pivots (strict TLS, "
            "SHA-256 --fingerprint, --auth, 127.0.0.1 reverse bind, browser "
            "User-Agent, 25s keepalive) with 3 live async loopback gates "
            "across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "sslh-port443-alpn-demux-hardening",
                        "ssh-over-tls-haproxy-stunnel-stealth",
                        "chisel-ws-tls-reverse-pivot-stealth",
                    ],
                    "default": "sslh-port443-alpn-demux-hardening",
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

V297_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V297_TOOLS_SCHEMA)


async def dispatch_v297_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_ssh_sslh_chisel_audit":
        return None

    from ..carriers.ssh_sslh_chisel_auditor import verify_ssh_chisel_audit_async

    return await verify_ssh_chisel_audit_async(
        scenario=str(args.get("scenario", "sslh-port443-alpn-demux-hardening")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v297_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V297_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v297_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V297_TOOL_NAMES:
                res = await dispatch_v297_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v297_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v297_installed", False):
        async def ssh_sslh_chisel_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v297_tool("kdn_ssh_sslh_chisel_audit", kwargs)  # type: ignore[return-value]

        agent_cls.ssh_sslh_chisel_audit = ssh_sslh_chisel_audit
        agent_cls._kdn_v297_installed = True


__all__ = [
    "V297_TOOLS_SCHEMA",
    "V297_TOOL_NAMES",
    "dispatch_v297_tool",
    "install_v297_mcp_extensions",
]
