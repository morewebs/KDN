"""
Project KDN v3.8.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v380_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 128):
  128. `kdn_v380_crosscore_reality_interop` — Synthesizes and bidirectionally
       verifies Xray-core 26.10+ <-> sing-box 1.14+ VLESS REALITY + Hysteria2
       server/client configs with cryptographic X25519 keypair derivation
       checks, sing-box 1.13–1.15 schema drift auditing, and a live asyncio
       loopback SNI parity gate.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V380_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v380_crosscore_reality_interop",
        "description": (
            "Synthesize and bidirectionally verify Xray-core 26.10+ & sing-box "
            "1.14+ VLESS REALITY + Hysteria2 dual-stack configs with X25519 "
            "keypair verification, sing-box 1.13–1.15 schema drift auditing, "
            "clock-skew trap detection, and a live loopback SNI parity gate."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": [
                        "xray-server-to-singbox-client",
                        "singbox-server-to-xray-client",
                        "dual-core-fleet-bundle",
                    ],
                    "default": "xray-server-to-singbox-client",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "sni": {
                    "type": "string",
                    "default": "www.microsoft.com",
                },
                "server_host": {
                    "type": "string",
                    "default": "203.0.113.10",
                },
                "server_config": {"type": "object"},
                "client_config": {"type": "object"},
                "run_loopback_gate": {
                    "type": "boolean",
                    "default": True,
                },
            },
        },
    },
]

V380_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V380_TOOLS_SCHEMA)


async def dispatch_v380_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v380_crosscore_reality_interop":
        return None

    from ..carriers.v380_crosscore_reality_interop import (
        run_v380_crosscore_reality_interop_async,
    )

    return await run_v380_crosscore_reality_interop_async(
        mode=str(args.get("mode", "xray-server-to-singbox-client")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        sni=str(args.get("sni", "www.microsoft.com")).strip(),
        server_host=str(args.get("server_host", "203.0.113.10")).strip(),
        server_config=args.get("server_config"),
        client_config=args.get("client_config"),
        run_loopback_gate=bool(args.get("run_loopback_gate", True)),
    )


def install_v380_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V380_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v380_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V380_TOOL_NAMES:
                res = await dispatch_v380_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v380_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v380_installed", False):
        async def v380_crosscore_reality_interop(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v380_tool("kdn_v380_crosscore_reality_interop", kwargs)  # type: ignore[return-value]

        agent_cls.v380_crosscore_reality_interop = v380_crosscore_reality_interop
        agent_cls._kdn_v380_installed = True


__all__ = [
    "V380_TOOLS_SCHEMA",
    "V380_TOOL_NAMES",
    "dispatch_v380_tool",
    "install_v380_mcp_extensions",
]
