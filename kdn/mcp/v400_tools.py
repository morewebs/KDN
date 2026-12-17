"""
Project KDN v4.0.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v400_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 130):
  130. `kdn_v400_blackout_drill` — Executes a 6-stage JSON-RPC 2.0 MCP
       blackout drill chaining pre-blackout canary detection, WinDivert 2.2
       DPI desync packaging, cross-core Xray/sing-box REALITY interop, Ed25519
       attestation packaging, multi-node fleet quorum telemetry, and graduated
       autonomy cutover guardrails with an HMAC-SHA256-sealed JSONL transcript.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V400_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v400_blackout_drill",
        "description": (
            "Run a 6-stage Autonomous Local-AI Blackout Drill chaining "
            "pre-blackout canary detection, WinDivert 2.2 / nftables DPI desync, "
            "cross-core Xray/sing-box REALITY interop, Ed25519 attestation, "
            "fleet quorum telemetry, and graduated autonomy cutover guardrails "
            "with an HMAC-SHA256-sealed JSONL audit transcript."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-phased-nin-blackout-drill",
                        "russia-tspu-pq-dpi-drill",
                        "cellular-udp-throttle-sni-lockdown-drill",
                        "total-rf-airgap-mesh-drill",
                    ],
                    "default": "iran-phased-nin-blackout-drill",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "autonomy_mode": {
                    "type": "string",
                    "enum": ["dry_run", "supervised", "autonomous"],
                    "default": "dry_run",
                },
                "approve_high_risk": {
                    "type": "boolean",
                    "default": False,
                },
                "host": {"type": "object"},
            },
        },
    },
]

V400_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V400_TOOLS_SCHEMA)


async def dispatch_v400_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v400_blackout_drill":
        return None

    from .v400_blackout_drill_runner import run_v400_blackout_drill_async

    return await run_v400_blackout_drill_async(
        scenario=str(args.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        autonomy_mode=str(args.get("autonomy_mode", "dry_run")).strip().lower(),
        approve_high_risk=bool(args.get("approve_high_risk", False)),
        host=args.get("host"),
    )


def install_v400_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V400_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v400_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V400_TOOL_NAMES:
                res = await dispatch_v400_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v400_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v400_installed", False):
        async def v400_blackout_drill(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v400_tool("kdn_v400_blackout_drill", kwargs)  # type: ignore[return-value]

        agent_cls.v400_blackout_drill = v400_blackout_drill
        agent_cls._kdn_v400_installed = True


__all__ = [
    "V400_TOOLS_SCHEMA",
    "V400_TOOL_NAMES",
    "dispatch_v400_tool",
    "install_v400_mcp_extensions",
]
