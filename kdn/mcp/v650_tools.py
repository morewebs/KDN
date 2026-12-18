"""
Project KDN v6.5.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v650_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 155):
  155. `kdn_v650_fleet_convergence_certifier` — Aggregates live `v6.4.0`
       targeted OS delta remediation proofs across multiple heterogeneous
       Windows/Linux/Rooted Android field nodes over air-gap Fountain-QR /
       Acoustic-FSK return channels, mints a C2SP-aligned k-of-n witness-
       cosigned transparency checkpoint and offline-verifiable in-toto /
       SLSA v1.2 DSSE fleet convergence certificate, persists a SHA-256
       hash-chained certification ledger in WAL-mode SQLite, enforces 5
       fail-closed adversarial gates, and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V650_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v650_fleet_convergence_certifier",
        "description": (
            "Run v6.5.0 Air-Gapped Convergence Proof Aggregator & Cross-Node "
            "Fleet Certification Packager: chains live v6.4.0 targeted OS delta "
            "remediation waves across multiple heterogeneous Windows/Linux/"
            "Rooted Android field nodes, transports Ed25519 node proofs over "
            "Fountain-QR / Acoustic-FSK return channels, mints a C2SP k-of-n "
            "witness-cosigned checkpoint and offline-verifiable in-toto / SLSA "
            "v1.2 DSSE fleet certificate, persists a hash-chained WAL-mode "
            "SQLite certification ledger, enforces 5 fail-closed adversarial "
            "gates, and exports Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fleet_id": {"type": "string", "default": "kdn-iran-nin-fleet-alpha"},
                "cutover_epoch": {"type": "integer", "default": 12, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 6, "minimum": 1, "maximum": 1000},
                "initial_device_epoch": {"type": "integer", "default": 11, "minimum": 0, "maximum": 999},
                "carrier_plan": {
                    "type": "string",
                    "default": "vaydns-tcp53-fallback+xhttp-dual",
                },
                "node_count": {"type": "integer", "default": 3, "minimum": 1, "maximum": 3},
                "witness_quorum": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
                "simulate_return_optical_jam": {"type": "boolean", "default": False},
                "threshold": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
            },
        },
    },
]

V650_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V650_TOOLS_SCHEMA)


async def dispatch_v650_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v650_fleet_convergence_certifier":
        return None

    from ..probe.v650_fleet_convergence_certifier import (
        run_v650_fleet_convergence_certifier_async,
    )

    return await run_v650_fleet_convergence_certifier_async(
        fleet_id=str(args.get("fleet_id", "kdn-iran-nin-fleet-alpha")),
        cutover_epoch=int(args.get("cutover_epoch", 12)),
        revocation_epoch=int(args.get("revocation_epoch", 6)),
        initial_device_epoch=int(args.get("initial_device_epoch", 11)),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        node_count=int(args.get("node_count", 3)),
        witness_quorum=int(args.get("witness_quorum", 2)),
        simulate_return_optical_jam=bool(args.get("simulate_return_optical_jam", False)),
        threshold=int(args.get("threshold", 2)),
    )


def install_v650_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V650_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v650_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V650_TOOL_NAMES:
                res = await dispatch_v650_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v650_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v650_installed", False):
        async def v650_fleet_convergence_certifier(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v650_tool("kdn_v650_fleet_convergence_certifier", kwargs)  # type: ignore[return-value]

        agent_cls.v650_fleet_convergence_certifier = v650_fleet_convergence_certifier
        agent_cls._kdn_v650_installed = True


__all__ = [
    "V650_TOOLS_SCHEMA",
    "V650_TOOL_NAMES",
    "dispatch_v650_tool",
    "install_v650_mcp_extensions",
]
