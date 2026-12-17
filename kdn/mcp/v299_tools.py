"""
Project KDN v2.99.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v299_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 119):
  119. `kdn_cdn_fronting_worker_audit` — Audits and hardens Cloudflare Workers
       WebSocket tunnels (custom domain + backup hosts, SNI==Host parity,
       ed<=2048 & subrequest/conn limits, proxyip fallback, >=16-char admin
       key), Azure Front Door (`SSLMismatchedSNI` parity & custom domain),
       and Fastly domain-fronting (verified front SNI, Fastly anycast edge IP,
       TLS 1.3 uTLS, wrong-seq TCP-reassembly DPI desync) with 3 live async
       loopback gates across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V299_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_cdn_fronting_worker_audit",
        "description": (
            "Audit and harden Cloudflare Workers WebSocket tunnels (custom "
            "domain, SNI==Host parity, ed<=2048, subrequest/conn bounds, "
            "proxyip fallback), Azure Front Door (SSLMismatchedSNI parity & "
            "custom domain), and Fastly domain-fronting (clean front SNI, "
            "anycast edge IP, TLS 1.3 uTLS, wrong-seq DPI desync) with 3 live "
            "async loopback gates across Windows, Linux, and Rooted Android."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "cloudflare-worker-ws-custom-domain-hardening",
                        "azure-front-door-sni-parity-hardening",
                        "fastly-domain-fronting-ws-stealth",
                    ],
                    "default": "cloudflare-worker-ws-custom-domain-hardening",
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

V299_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V299_TOOLS_SCHEMA)


async def dispatch_v299_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_cdn_fronting_worker_audit":
        return None

    from ..carriers.cdn_fronting_worker_auditor import verify_cdn_fronting_audit_async

    return await verify_cdn_fronting_audit_async(
        scenario=str(args.get("scenario", "cloudflare-worker-ws-custom-domain-hardening")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v299_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V299_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v299_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V299_TOOL_NAMES:
                res = await dispatch_v299_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v299_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v299_installed", False):
        async def cdn_fronting_worker_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v299_tool("kdn_cdn_fronting_worker_audit", kwargs)  # type: ignore[return-value]

        agent_cls.cdn_fronting_worker_audit = cdn_fronting_worker_audit
        agent_cls._kdn_v299_installed = True


__all__ = [
    "V299_TOOLS_SCHEMA",
    "V299_TOOL_NAMES",
    "dispatch_v299_tool",
    "install_v299_mcp_extensions",
]
