"""
Project KDN v2.46.0 — Modular MCP & Agent SDK Extensions for Ecosystem Expansion
(`kdn.mcp.ecosystem_v246_tools`)
=================================================================================

Registers 3 new Local AI MCP tools (bringing total MCP tools to 65):
  63. `kdn_dns_multiplex_router` — Multi-Tunnel Port-53 QNAME Router, RFC 7766
      pipelined TCP/53->UDP/53 bridge, DNS-native 8-byte ARQ & `slipnet://` URI.
  64. `kdn_warp_worker` — Handshake-verified Cloudflare WARP/MASQUE endpoint
      scanner, Zero-VPS Worker/Pages VLESS+DoH, WARP-in-WARP & L7 Domain Fronting.
  65. `kdn_p2p_tg_bridge` — NATProxy P2P WebRTC/UPnP peer sharing, local
      MTProto-over-WebSocket Telegram bridge & Linux `netns`/Windows Wintun kill-switch.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


ECOSYSTEM_V246_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_dns_multiplex_router",
        "description": (
            "Run or synthesize KDN's Multi-Tunnel Port-53 QNAME Subdomain Router "
            "(SlipGate/SlipNet-style), RFC 7766 pipelined TCP/53->UDP/53 bridge, "
            "MasterDnsVPN-style 8-byte DNS-native ARQ, and +SSH zero-leak layering."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "synth"], "default": "live_test"},
                "domain": {"type": "string", "default": "v.kdn.local"},
                "tunnel_type": {"type": "string", "default": "vaydns"},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
            },
        },
    },
    {
        "name": "kdn_warp_worker",
        "description": (
            "Run handshake-verified Cloudflare WARP/MASQUE endpoint scanning or "
            "synthesize Zero-VPS Serverless Cloudflare Worker/Pages (VLESS + Private DoH), "
            "WARP-in-WARP chains, SIMORGH ServerLess fragment, and L7 Domain Fronting."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "synth"], "default": "live_test"},
                "worker_domain": {"type": "string", "default": "edge-relay.workers.dev"},
                "clean_ip": {"type": "string", "default": "162.159.192.1"},
                "cdn_provider": {"type": "string", "enum": ["cloudflare", "cloudfront"], "default": "cloudflare"},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
            },
        },
    },
    {
        "name": "kdn_p2p_tg_bridge",
        "description": (
            "Run or plan NATProxy-style P2P WebRTC/UPnP internet sharing (`kdn-p2p://`), "
            "local MTProto-over-WebSocket Telegram rescue bridge, and Linux `ip netns` / "
            "Windows Wintun / Rooted Android (`su`) hard kill-switch plans."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "plan"], "default": "live_test"},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "namespace": {"type": "string", "default": "kdn_ns"},
            },
        },
    },
]

ECOSYSTEM_V246_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in ECOSYSTEM_V246_TOOLS_SCHEMA)


async def dispatch_ecosystem_v246_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name == "kdn_dns_multiplex_router":
        from ..carriers.dns_multiplex_router import run_live_dns_router_test, synthesize_slipnet_bundle

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "synth":
            return synthesize_slipnet_bundle(
                domain=str(args.get("domain", "v.kdn.local")),
                tunnel_type=str(args.get("tunnel_type", "vaydns")),
                target_os=target_os,
            )
        return await run_live_dns_router_test(target_os=target_os)

    if name == "kdn_warp_worker":
        from ..carriers.warp_worker import run_live_warp_worker_test, synthesize_warp_worker_bundle

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "synth":
            return synthesize_warp_worker_bundle(
                worker_domain=str(args.get("worker_domain", "edge-relay.workers.dev")),
                clean_ip=str(args.get("clean_ip", "162.159.192.1")),
                cdn_provider=str(args.get("cdn_provider", "cloudflare")),
                target_os=target_os,
            )
        return await run_live_warp_worker_test(target_os=target_os)

    if name == "kdn_p2p_tg_bridge":
        from ..carriers.p2p_nat_and_tg_bridge import (
            build_isolation_and_killswitch_plan,
            run_live_p2p_and_tg_bridge_test,
        )

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "plan":
            plan = build_isolation_and_killswitch_plan(
                target_os=target_os,
                namespace=str(args.get("namespace", "kdn_ns")),
            )
            return {"ok": True, "passed": True, "isolation_plan": plan}
        return await run_live_p2p_and_tg_bridge_test(target_os=target_os)

    return None


def install_ecosystem_v246_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in ECOSYSTEM_V246_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v246_ecosystem_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in ECOSYSTEM_V246_TOOL_NAMES:
                res = await dispatch_ecosystem_v246_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v246_ecosystem_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v246_ecosystem_installed", False):
        async def run_dns_multiplex_router(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_ecosystem_v246_tool("kdn_dns_multiplex_router", kwargs)  # type: ignore[return-value]

        async def run_warp_worker(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_ecosystem_v246_tool("kdn_warp_worker", kwargs)  # type: ignore[return-value]

        async def run_p2p_tg_bridge(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_ecosystem_v246_tool("kdn_p2p_tg_bridge", kwargs)  # type: ignore[return-value]

        agent_cls.run_dns_multiplex_router = run_dns_multiplex_router
        agent_cls.run_warp_worker = run_warp_worker
        agent_cls.run_p2p_tg_bridge = run_p2p_tg_bridge
        agent_cls._kdn_v246_ecosystem_installed = True


__all__ = [
    "ECOSYSTEM_V246_TOOLS_SCHEMA",
    "ECOSYSTEM_V246_TOOL_NAMES",
    "dispatch_ecosystem_v246_tool",
    "install_ecosystem_v246_mcp_extensions",
]
