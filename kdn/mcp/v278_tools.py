"""
Project KDN v2.78.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v278_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 98):
  98. `kdn_master_readiness_audit` — Offline Unified Blackout Readiness &
      Master Compliance Rollup Auditor aggregating 6 offline pillars (DTN Mesh/
      Crypto, Traffic Mimicry/JA4/Relays, Active DPI/CDN Recon, FakeIP/6-Vector
      TUN Leak Matrix, Next-Gen Carriers, and OS-specific Kernel/Packaging
      Readiness) into a single deterministic 0–100 Go/No-Go scorecard and
      Markdown pre-deployment checklist.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V278_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_master_readiness_audit",
        "description": (
            "Run the 6-pillar Offline Unified Blackout Readiness & Master "
            "Compliance Rollup Auditor (DTN Mesh & Noise_NK+PSK Crypto, "
            "Traffic Mimicry/JA4/Tor/Chinvat Relays, Active DPI/blockcheck/CDN "
            "Recon, FakeIP/6-Vector TUN Leak Immunity, Next-Gen Covert Carriers, "
            "and Windows/Linux/Rooted Android kernel/packaging readiness) "
            "returning a deterministic 0-100 Go/No-Go verdict and Markdown report."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "traffic_profile": {
                    "type": "string",
                    "enum": [
                        "aparat_hls_video",
                        "digikala_browsing",
                        "shaparak_api",
                        "voip_webrtc_media",
                    ],
                    "default": "aparat_hls_video",
                },
                "dpi_scenario": {
                    "type": "string",
                    "default": "mci-rst-injection",
                },
                "cdn_scenario": {
                    "type": "string",
                    "default": "iran-nov2026-cf-throttle",
                },
                "block_dot_853": {
                    "type": "boolean",
                    "default": True,
                },
                "block_webrtc_stun": {
                    "type": "boolean",
                    "default": True,
                },
                "min_go_score": {
                    "type": "number",
                    "default": 90.0,
                },
            },
        },
    },
]

V278_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V278_TOOLS_SCHEMA)


async def dispatch_v278_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_master_readiness_audit":
        return None

    from ..probe.master_readiness_auditor import audit_master_readiness_async

    return await audit_master_readiness_async(
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        traffic_profile=str(args.get("traffic_profile", "aparat_hls_video")).strip(),
        dpi_scenario=str(args.get("dpi_scenario", "mci-rst-injection")).strip(),
        cdn_scenario=str(args.get("cdn_scenario", "iran-nov2026-cf-throttle")).strip(),
        block_dot_853=bool(args.get("block_dot_853", True)),
        block_webrtc_stun=bool(args.get("block_webrtc_stun", True)),
        min_go_score=float(args.get("min_go_score", 90.0)),
    )


def install_v278_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V278_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v278_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V278_TOOL_NAMES:
                res = await dispatch_v278_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v278_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v278_installed", False):
        async def master_readiness_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v278_tool("kdn_master_readiness_audit", kwargs)  # type: ignore[return-value]

        agent_cls.master_readiness_audit = master_readiness_audit
        agent_cls._kdn_v278_installed = True


__all__ = [
    "V278_TOOLS_SCHEMA",
    "V278_TOOL_NAMES",
    "dispatch_v278_tool",
    "install_v278_mcp_extensions",
]
