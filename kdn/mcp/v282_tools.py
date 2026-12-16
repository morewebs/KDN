"""
Project KDN v2.82.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v282_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 102):
  102. `kdn_vless_pq_verify` — Validates VLESS Native Post-Quantum Encryption
       (`mlkem768x25519plus`) client/server strings, FIPS 204 ML-DSA-65
       (`mldsa65Verify`/`mldsa65Seed`) pairing, downgrade/tamper rejection,
       and synthesizes Xray/Hiddify sing-box/Mihomo & 3-OS deployment bundles.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V282_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_vless_pq_verify",
        "description": (
            "Verify VLESS Native Post-Quantum Encryption (mlkem768x25519plus) "
            "client/server grammar, ML-DSA-65 server handshake auth, loopback "
            "downgrade/tamper rejection, and synthesize Xray/sing-box/Mihomo "
            "and Windows/Linux/Rooted Android deployment bundles."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "cdn-xhttp-e2e-pq",
                        "reality-mldsa65-strict",
                        "relay-chain-2hop-pq",
                    ],
                    "default": "cdn-xhttp-e2e-pq",
                },
                "sni": {
                    "type": "string",
                    "default": "www.microsoft.com",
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

V282_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V282_TOOLS_SCHEMA)


async def dispatch_v282_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_vless_pq_verify":
        return None

    from ..carriers.vless_pq_encryption import verify_vless_pq_handshake_async

    return await verify_vless_pq_handshake_async(
        scenario=str(args.get("scenario", "cdn-xhttp-e2e-pq")).strip(),
        sni=str(args.get("sni", "www.microsoft.com")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
    )


def install_v282_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V282_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v282_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V282_TOOL_NAMES:
                res = await dispatch_v282_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v282_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v282_installed", False):
        async def vless_pq_verify(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v282_tool("kdn_vless_pq_verify", kwargs)  # type: ignore[return-value]

        agent_cls.vless_pq_verify = vless_pq_verify
        agent_cls._kdn_v282_installed = True


__all__ = [
    "V282_TOOLS_SCHEMA",
    "V282_TOOL_NAMES",
    "dispatch_v282_tool",
    "install_v282_mcp_extensions",
]
