"""
Project KDN v2.75.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v275_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 95):
  95. `kdn_dpi_recon_audit` — Offline Active DPI Recon, `blockcheck` Desync &
      Multi-CDN Edge Hygiene Auditor cross-validating PCAP-free DPI signature
      classification, `blockcheck` minimal desync winner ranking, stall-resistant
      Multi-CDN edge filtering & exports, OONI per-ASN drift & Iran sinkhole
      correlation, and Windows/Linux/Rooted Android rule parity.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V275_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_dpi_recon_audit",
        "description": (
            "Audit PCAP-free DPI signature fingerprinting, blockcheck minimal desync "
            "winner ranking, stall-resistant Multi-CDN clean edge filtering & carrier "
            "exports, OONI per-ASN censorship drift & Iran 10.10.34.34-36 sinkhole "
            "correlation, and Windows/Linux/Rooted Android rule parity offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "asn": {
                    "type": "string",
                    "default": "AS197207",
                },
                "dpi_scenario": {
                    "type": "string",
                    "enum": [
                        "mci-rst-injection",
                        "irancell-tls-frag-block",
                        "filternet-graylist-throttle",
                        "tci-dns-http-sinkhole",
                        "nin-protocol-whitelist",
                        "open-unfiltered",
                    ],
                    "default": "mci-rst-injection",
                },
                "blockcheck_scenario": {
                    "type": "string",
                    "enum": [
                        "stateless-sni-dpi",
                        "stateful-reassembly-dpi",
                        "mci-rst-hop-sensitive",
                        "http-host-blockpage",
                        "quic-initial-dpi",
                        "open-unfiltered",
                    ],
                    "default": "stateful-reassembly-dpi",
                },
                "cdn_scenario": {
                    "type": "string",
                    "enum": [
                        "iran-nov2026-cf-throttle",
                        "mixed-cloudflare-clean",
                        "asiatech-cf-timeout",
                        "multi-cdn-healthy",
                        "total-cdn-blackout",
                    ],
                    "default": "iran-nov2026-cf-throttle",
                },
                "ooni_scenario": {
                    "type": "string",
                    "default": "iran-multi-asn",
                },
                "target_sni": {
                    "type": "string",
                    "default": "blocked.example.com",
                },
                "cdn_sni": {
                    "type": "string",
                    "default": "speed.cloudflare.com",
                },
            },
        },
    },
]

V275_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V275_TOOLS_SCHEMA)


async def dispatch_v275_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_dpi_recon_audit":
        return None

    from ..probe.dpi_recon_auditor import audit_dpi_recon_pipeline_async

    return await audit_dpi_recon_pipeline_async(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        asn=str(args.get("asn", "AS197207")).strip(),
        dpi_scenario=str(args.get("dpi_scenario", "mci-rst-injection")).strip(),
        blockcheck_scenario=str(args.get("blockcheck_scenario", "stateful-reassembly-dpi")).strip(),
        cdn_scenario=str(args.get("cdn_scenario", "iran-nov2026-cf-throttle")).strip(),
        ooni_scenario=str(args.get("ooni_scenario", "iran-multi-asn")).strip(),
        target_sni=str(args.get("target_sni", "blocked.example.com")).strip(),
        cdn_sni=str(args.get("cdn_sni", "speed.cloudflare.com")).strip(),
    )


def install_v275_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V275_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v275_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V275_TOOL_NAMES:
                res = await dispatch_v275_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v275_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v275_installed", False):
        async def dpi_recon_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v275_tool("kdn_dpi_recon_audit", kwargs)  # type: ignore[return-value]

        agent_cls.dpi_recon_audit = dpi_recon_audit
        agent_cls._kdn_v275_installed = True


__all__ = [
    "V275_TOOLS_SCHEMA",
    "V275_TOOL_NAMES",
    "dispatch_v275_tool",
    "install_v275_mcp_extensions",
]
