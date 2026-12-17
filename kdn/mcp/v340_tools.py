"""
Project KDN v3.4.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v340_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 124):
  124. `kdn_v340_mesh_propagation` — Simulates multi-hop propagation of a
       real v3.1.0 Ed25519-signed Grand Readiness Attestation bundle across
       Ceno/LAN-mesh and DTN-mule topologies over a live asyncio TCP loopback
       relay, verifying per-hop Ed25519 signatures and Byzantine rogue peer
       quarantine across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V340_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v340_mesh_propagation",
        "description": (
            "Simulate multi-peer Ceno/LAN-mesh and DTN-mule propagation of a "
            "real v3.1.0 Ed25519-signed attestation bundle over a live loopback "
            "relay, verifying 100% honest-peer coverage and Byzantine rogue-peer "
            "tamper rejection across Windows, Linux, and Rooted Android (su)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "topology": {
                    "type": "string",
                    "enum": [
                        "iran-nin-campus-lan-mesh",
                        "total-blackout-dtn-mule-chain",
                        "multi-asn-ceno-cache-swarm",
                    ],
                    "default": "iran-nin-campus-lan-mesh",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "profile": {
                    "type": "string",
                    "enum": [
                        "iran-nin-tiered-failover",
                        "total-blackout-survival-stack",
                        "enterprise-multi-carrier-go-nogo",
                    ],
                    "default": "iran-nin-tiered-failover",
                },
            },
        },
    },
]

V340_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V340_TOOLS_SCHEMA)


async def dispatch_v340_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v340_mesh_propagation":
        return None

    from ..probe.v310_attestation_packager import DEFAULT_OPERATOR_SEED
    from ..probe.v340_mesh_propagation_sim import (
        run_v340_mesh_propagation_sim_async,
    )

    return await run_v340_mesh_propagation_sim_async(
        topology=str(args.get("topology", "iran-nin-campus-lan-mesh")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        profile=str(args.get("profile", "iran-nin-tiered-failover")).strip(),
        operator_seed=str(args.get("operator_seed", DEFAULT_OPERATOR_SEED)),
    )


def install_v340_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V340_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v340_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V340_TOOL_NAMES:
                res = await dispatch_v340_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v340_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v340_installed", False):
        async def v340_mesh_propagation(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v340_tool("kdn_v340_mesh_propagation", kwargs)  # type: ignore[return-value]

        agent_cls.v340_mesh_propagation = v340_mesh_propagation
        agent_cls._kdn_v340_installed = True


__all__ = [
    "V340_TOOLS_SCHEMA",
    "V340_TOOL_NAMES",
    "dispatch_v340_tool",
    "install_v340_mcp_extensions",
]
