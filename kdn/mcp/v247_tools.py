"""
Project KDN v2.47.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v247_tools`)
========================================================

Registers 2 new Local AI MCP tools (bringing total MCP tools to 67):
  66. `kdn_meta_converter` — Unified 10-scheme Share-Link & Multi-Core Config
      Meta-Converter (Xray-core JSON, sing-box 1.12+ JSON, Clash/Mihomo YAML)
      with Iran `10.10.34.34-36` sinkhole filtering & fragment injection.
  67. `kdn_fragment_ping_ip_audit` — Real-Core Subprocess Fragment Ping
      (`generate_204` + grid sweep) & IP-Security / Clean-IP Analyzer.
"""

from __future__ import annotations

from dataclasses import asdict
from typing import Any, Dict, List, Optional, Tuple


V247_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_meta_converter",
        "description": (
            "Parse, sanitize (strip Iran 10.10.34.34-36 sinkholes), deduplicate, and "
            "convert proxy share links (vless, vmess, trojan, ss, hy2, awg, slipnet, "
            "kdn-p2p, nipovpn) or Base64/Xray/sing-box/Clash configs across cores."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "convert"], "default": "live_test"},
                "source_text": {"type": "string", "default": ""},
                "target_format": {"type": "string", "enum": ["all", "xray", "sing-box", "clash"], "default": "all"},
                "inject_fragment": {"type": "boolean", "default": True},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
            },
        },
    },
    {
        "name": "kdn_fragment_ping_ip_audit",
        "description": (
            "Run real-core fragmented SOCKS5 /generate_204 latency & stall-resistance "
            "sweeps (SIMORGH/xray-knife style) or score candidate exit/CDN IPs for "
            "cleanliness, CDN ownership, and Iran sinkhole/TLS-MITM risk."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "analyze_ip", "worker_js"], "default": "live_test"},
                "ip": {"type": "string", "default": "104.16.10.5"},
                "rtt_ms": {"type": "number", "default": 45.0},
                "packet_loss_pct": {"type": "number", "default": 0.0},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
            },
        },
    },
]

V247_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V247_TOOLS_SCHEMA)


async def dispatch_v247_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name == "kdn_meta_converter":
        from ..router.meta_converter import convert_proxy_bundle, run_live_meta_converter_test

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "convert" and str(args.get("source_text", "")).strip():
            return convert_proxy_bundle(
                source_text=str(args["source_text"]),
                target_format=str(args.get("target_format", "all")),
                inject_fragment=bool(args.get("inject_fragment", True)),
                target_os=target_os,
            )
        return run_live_meta_converter_test(target_os=target_os)

    if name == "kdn_fragment_ping_ip_audit":
        from ..probe.fragment_ping import IPSecurityAnalyzer, run_live_fragment_ping_and_ip_audit

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "analyze_ip":
            analyzer = IPSecurityAnalyzer()
            rep = analyzer.analyze_ip(
                str(args.get("ip", "104.16.10.5")),
                rtt_ms=float(args.get("rtt_ms", 45.0)),
                packet_loss_pct=float(args.get("packet_loss_pct", 0.0)),
            )
            return {"ok": True, "report": asdict(rep)}
        if mode == "worker_js":
            return {"ok": True, "worker_js": IPSecurityAnalyzer.synthesize_ip_security_worker_js()}
        return await run_live_fragment_ping_and_ip_audit(target_os=target_os)

    return None


def install_v247_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V247_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v247_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V247_TOOL_NAMES:
                res = await dispatch_v247_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v247_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v247_installed", False):
        async def run_meta_converter(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v247_tool("kdn_meta_converter", kwargs)  # type: ignore[return-value]

        async def run_fragment_ping_ip_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v247_tool("kdn_fragment_ping_ip_audit", kwargs)  # type: ignore[return-value]

        agent_cls.run_meta_converter = run_meta_converter
        agent_cls.run_fragment_ping_ip_audit = run_fragment_ping_ip_audit
        agent_cls._kdn_v247_installed = True


__all__ = [
    "V247_TOOLS_SCHEMA",
    "V247_TOOL_NAMES",
    "dispatch_v247_tool",
    "install_v247_mcp_extensions",
]
