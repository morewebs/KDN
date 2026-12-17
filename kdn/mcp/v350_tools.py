"""
Project KDN v3.5.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v350_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 125):
  125. `kdn_v350_pre_blackout_canary` — Runs live loopback RFC 9000 QUIC
       Initial and RFC 1035 DNS-over-TCP canary probes plus IPv6 BGP
       withdrawal precursor classification (FOCI 2026 / Jan 2026 Iran
       phased shutdown signatures) and automatically pre-stages a verified
       v3.1.0 Ed25519 attestation bundle across Windows, Linux, and Rooted
       Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V350_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v350_pre_blackout_canary",
        "description": (
            "Run FOCI-2026 pre-blackout canary probes (QUIC Initial, DNS-over-TCP, "
            "DNS-over-UDP, and IPv6 BGP withdrawal precursors) over live loopback "
            "sockets and automatically pre-stage a verified v3.1.0 Ed25519 bundle "
            "for Windows, Linux, and Rooted Android (su)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "scenario": {
                    "type": "string",
                    "enum": [
                        "foci2026-pre-shutdown-cascade",
                        "jan2026-ipv6-bgp-withdrawal-precursor",
                        "post-shutdown-partial-recovery",
                        "normal-baseline",
                    ],
                    "default": "foci2026-pre-shutdown-cascade",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "auto_stage": {
                    "type": "boolean",
                    "default": True,
                },
            },
        },
    },
]

V350_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V350_TOOLS_SCHEMA)


async def dispatch_v350_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v350_pre_blackout_canary":
        return None

    from ..probe.v310_attestation_packager import DEFAULT_OPERATOR_SEED
    from ..probe.v350_pre_blackout_canary import (
        run_v350_pre_blackout_canary_async,
    )

    return await run_v350_pre_blackout_canary_async(
        scenario=str(args.get("scenario", "foci2026-pre-shutdown-cascade")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        auto_stage=bool(args.get("auto_stage", True)),
        operator_seed=str(args.get("operator_seed", DEFAULT_OPERATOR_SEED)),
    )


def install_v350_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V350_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v350_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V350_TOOL_NAMES:
                res = await dispatch_v350_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v350_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v350_installed", False):
        async def v350_pre_blackout_canary(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v350_tool("kdn_v350_pre_blackout_canary", kwargs)  # type: ignore[return-value]

        agent_cls.v350_pre_blackout_canary = v350_pre_blackout_canary
        agent_cls._kdn_v350_installed = True


__all__ = [
    "V350_TOOLS_SCHEMA",
    "V350_TOOL_NAMES",
    "dispatch_v350_tool",
    "install_v350_mcp_extensions",
]
