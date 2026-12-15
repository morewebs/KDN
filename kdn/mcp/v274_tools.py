"""
Project KDN v2.74.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v274_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 94):
  94. `kdn_nextgen_carrier_audit` — Offline Next-Gen Covert Carrier Suite
      Auditor cross-validating ShadowTLS v3 active-probe immunity &
      `bad_record_mac` anti-splice, AnyTLS TLS-in-TLS padding & idle pooling,
      XHTTP v2 Dual-Path asymmetric XMUX/X-Padding, VayDNS v2 / NoizDNS + Soar
      9-RR rotation & TCP/53 fallback, and Windows/Linux/Rooted Android parity.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V274_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_nextgen_carrier_audit",
        "description": (
            "Audit ShadowTLS v3 active-probe immunity & bad_record_mac anti-splice, "
            "AnyTLS TLS-in-TLS padding & idle-session pooling, XHTTP v2 Dual-Path "
            "asymmetric XMUX/X-Padding, VayDNS v2 / NoizDNS + Soar 9-RR rotation & "
            "TCP/53 blackout fallback, and Windows/Linux/Rooted Android/Xray/sing-box parity offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "shadowtls_preset": {
                    "type": "string",
                    "default": "strict-icloud-tls13",
                },
                "anytls_preset": {
                    "type": "string",
                    "enum": ["default", "aggressive-iran-dpi", "low-overhead-mobile"],
                    "default": "default",
                },
                "xhttp_preset": {
                    "type": "string",
                    "default": "cdn-asymmetric-iran",
                },
                "vaydns_preset": {
                    "type": "string",
                    "default": "iran-nin-survival",
                },
                "payload_bytes": {
                    "type": "integer",
                    "minimum": 128,
                    "maximum": 4096,
                    "default": 512,
                },
            },
        },
    },
]

V274_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V274_TOOLS_SCHEMA)


async def dispatch_v274_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_nextgen_carrier_audit":
        return None

    from ..carriers.nextgen_carrier_auditor import audit_nextgen_carriers_async

    return await audit_nextgen_carriers_async(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        shadowtls_preset=str(args.get("shadowtls_preset", "strict-icloud-tls13")).strip(),
        anytls_preset=str(args.get("anytls_preset", "default")).strip(),
        xhttp_preset=str(args.get("xhttp_preset", "cdn-asymmetric-iran")).strip(),
        vaydns_preset=str(args.get("vaydns_preset", "iran-nin-survival")).strip(),
        payload_bytes=int(args.get("payload_bytes", 512)),
    )


def install_v274_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V274_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v274_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V274_TOOL_NAMES:
                res = await dispatch_v274_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v274_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v274_installed", False):
        async def nextgen_carrier_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v274_tool("kdn_nextgen_carrier_audit", kwargs)  # type: ignore[return-value]

        agent_cls.nextgen_carrier_audit = nextgen_carrier_audit
        agent_cls._kdn_v274_installed = True


__all__ = [
    "V274_TOOLS_SCHEMA",
    "V274_TOOL_NAMES",
    "dispatch_v274_tool",
    "install_v274_mcp_extensions",
]
