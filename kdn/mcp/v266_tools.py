"""
Project KDN v2.66.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v266_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 86):
  86. `kdn_sidecar_audit` — Validate synthesized Xray-core (`REALITY`+`XHTTP`),
      sing-box (`VLESS`+`REALITY`+`uTLS`), and AmneziaWG 2.0/3.1 (`awg0.conf`)
      profiles offline for schema validity, anti-fingerprint invariants, Iran
      DNS sinkhole hygiene, and cross-core parity.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V266_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_sidecar_audit",
        "description": (
            "Audit synthesized Xray-core (REALITY+XHTTP client/server), sing-box "
            "(VLESS+REALITY+uTLS), and AmneziaWG 2.0/3.1 (awg0.conf) configs offline "
            "for structural schema validity, Iran 10.10.34.34-36 sinkhole hygiene, "
            "anti-fingerprint invariants, and cross-core parity."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "sni": {"type": "string", "default": "www.microsoft.com"},
                "server_host": {"type": "string", "default": "203.0.113.10"},
                "server_port": {"type": "integer", "default": 443},
                "awg_version": {
                    "type": "string",
                    "enum": ["awg-2.0", "awg-3.1"],
                    "default": "awg-3.1",
                },
                "cps_preset": {
                    "type": "string",
                    "enum": ["quic_initial", "dns_reply", "sip_invite", "stun_binding", "dtls_hello"],
                    "default": "quic_initial",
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

V266_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V266_TOOLS_SCHEMA)


async def dispatch_v266_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_sidecar_audit":
        return None

    from ..carriers.sidecar_auditor import audit_sidecar_parity_suite

    return audit_sidecar_parity_suite(
        sni=str(args.get("sni", "www.microsoft.com")).strip(),
        server_host=str(args.get("server_host", "203.0.113.10")).strip(),
        server_port=int(args.get("server_port", 443)),
        awg_version=str(args.get("awg_version", "awg-3.1")).strip().lower(),
        cps_preset=str(args.get("cps_preset", "quic_initial")).strip().lower(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v266_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V266_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v266_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V266_TOOL_NAMES:
                res = await dispatch_v266_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v266_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v266_installed", False):
        async def sidecar_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v266_tool("kdn_sidecar_audit", kwargs)  # type: ignore[return-value]

        agent_cls.sidecar_audit = sidecar_audit
        agent_cls._kdn_v266_installed = True


__all__ = [
    "V266_TOOLS_SCHEMA",
    "V266_TOOL_NAMES",
    "dispatch_v266_tool",
    "install_v266_mcp_extensions",
]
