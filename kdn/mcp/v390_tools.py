"""
Project KDN v3.9.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v390_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 129):
  129. `kdn_v390_windivert_desync_pack` — Audits Windows 11 Oct-2026 HVCI /
       ARM64 / driver-signing readiness, synthesizes dual-plane TCP + QUIC
       WinDivert 2.2 filters, verifies evasion in an inline stateless+stateful
       DPI simulator, and packages a deterministic SHA-256-verified deployment
       bundle for Windows, Linux (`nftables`), and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V390_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v390_windivert_desync_pack",
        "description": (
            "Audit Windows 11 HVCI/driver-signing/ARM64 readiness, synthesize "
            "dual-plane TCP+QUIC WinDivert 2.2 DPI desync filters, verify against "
            "an inline stateless+stateful DPI simulator, and build a deterministic "
            "SHA-256 deployment bundle for Windows, Linux, and Rooted Android (su)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {
                    "type": "string",
                    "enum": [
                        "pq-clienthello-multisplit",
                        "stateful-dpi-fake-autottl",
                        "wrong-seq-disorder",
                        "tls-record-frag-padding",
                        "quic-udp443-fake-initial",
                        "iran-nin-whitelisted-hybrid",
                    ],
                    "default": "pq-clienthello-multisplit",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "windows",
                },
                "decoy_sni": {
                    "type": "string",
                    "default": "www.microsoft.com",
                },
                "blocked_sni": {
                    "type": "string",
                    "default": "discord.com",
                },
                "host": {"type": "object"},
                "out_zip_path": {"type": "string"},
                "run_dpi_simulation": {
                    "type": "boolean",
                    "default": True,
                },
            },
        },
    },
]

V390_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V390_TOOLS_SCHEMA)


async def dispatch_v390_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v390_windivert_desync_pack":
        return None

    from ..platforms.v390_windivert_desync_packager import (
        run_v390_windivert_desync_pack,
    )

    return run_v390_windivert_desync_pack(
        profile=str(args.get("profile", "pq-clienthello-multisplit")).strip(),
        target_os=str(args.get("target_os", "windows")).strip().lower(),
        decoy_sni=str(args.get("decoy_sni", "www.microsoft.com")).strip(),
        blocked_sni=str(args.get("blocked_sni", "discord.com")).strip(),
        host=args.get("host"),
        out_zip_path=args.get("out_zip_path"),
        run_dpi_simulation=bool(args.get("run_dpi_simulation", True)),
    )


def install_v390_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V390_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v390_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V390_TOOL_NAMES:
                res = await dispatch_v390_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v390_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v390_installed", False):
        async def v390_windivert_desync_pack(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v390_tool("kdn_v390_windivert_desync_pack", kwargs)  # type: ignore[return-value]

        agent_cls.v390_windivert_desync_pack = v390_windivert_desync_pack
        agent_cls._kdn_v390_installed = True


__all__ = [
    "V390_TOOLS_SCHEMA",
    "V390_TOOL_NAMES",
    "dispatch_v390_tool",
    "install_v390_mcp_extensions",
]
