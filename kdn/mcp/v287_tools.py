"""
Project KDN v2.87.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v287_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 107):
  107. `kdn_active_probe_audit` — Audits and hardens ShadowTLS v3 (`strict_mode`,
       `wildcard_sni`, running HMAC `bad_record_mac`), Xray REALITY (`dest`/SNI
       cert parity, `h2`/X25519, strict `shortIds`, bounded `maxTimeDiff`), and
       Tor WebTunnel (Nov 2026 nginx HTTP/2 CVE-2026-123633/123007 guard,
       high-entropy secret path, clean 200/404 decoy), runs live loopback active-
       probe gates, and synthesizes Windows/Linux/Rooted Android plans.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V287_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_active_probe_audit",
        "description": (
            "Audit and harden active-probe & decoy-certificate resilience for "
            "ShadowTLS v3 (strict_mode TLS 1.3, wildcard_sni, bad_record_mac HMAC), "
            "Xray REALITY (dest/SNI cert parity, h2+X25519, strict shortIds, bounded "
            "maxTimeDiff), and Tor WebTunnel (Nov 2026 nginx HTTP/2 CVE guard, secret "
            "path entropy, clean decoy) with live loopback gates and 3-OS plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "shadowtls-v3-strict-active-probe",
                        "reality-dest-cert-and-shortid-probe",
                        "webtunnel-nginx-http2-cve-hardening",
                    ],
                    "default": "shadowtls-v3-strict-active-probe",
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

V287_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V287_TOOLS_SCHEMA)


async def dispatch_v287_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_active_probe_audit":
        return None

    from ..carriers.active_probe_auditor import verify_active_probe_async

    return await verify_active_probe_async(
        scenario=str(args.get("scenario", "shadowtls-v3-strict-active-probe")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v287_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V287_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v287_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V287_TOOL_NAMES:
                res = await dispatch_v287_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v287_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v287_installed", False):
        async def active_probe_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v287_tool("kdn_active_probe_audit", kwargs)  # type: ignore[return-value]

        agent_cls.active_probe_audit = active_probe_audit
        agent_cls._kdn_v287_installed = True


__all__ = [
    "V287_TOOLS_SCHEMA",
    "V287_TOOL_NAMES",
    "dispatch_v287_tool",
    "install_v287_mcp_extensions",
]
