"""
Project KDN v5.8.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v580_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 148):
  148. `kdn_v580_fleet_receipt_convergence` — Aggregates signed edge apply &
       rollback receipts over Ceno/LAN-mesh or air-gap Fountain-QR/Acoustic-FSK
       capsules, verifies trust anchors, step_id anti-replay, revocation G-Set
       parity, and triggers targeted bandit re-planning across Windows, Linux,
       and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V580_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v580_fleet_receipt_convergence",
        "description": (
            "Run v5.8.0 Cross-Fleet Signed Edge Receipt Aggregator, Quorum "
            "Convergence Verifier & Stalled-Epoch Drift Re-Planner: ingest "
            "Ed25519-signed edge apply and rollback receipts over a live TCP "
            "loopback mesh relay with air-gap CRC-32 capsule failover across "
            "Windows, Linux, and Rooted Android (su), enforce 5 fail-closed "
            "security gates (forged receipt quarantine, step_id replay guard, "
            "stalled revocation epoch detection, G-Set divergence detection, "
            "rollback-triggered targeted bandit replan), verify WAL SQLite "
            "SHA-256 chain, and export Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 7, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 3, "minimum": 1, "maximum": 1000},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "carrier_plan": {"type": "string", "default": "vaydns-tcp53-fallback+xhttp-dual"},
                "simulate_rollback_node": {
                    "type": "string",
                    "enum": ["edge-win-01", "edge-lin-02", "edge-and-03"],
                    "default": "edge-and-03",
                },
                "airgap_failover_node": {
                    "type": "string",
                    "enum": ["edge-win-01", "edge-lin-02", "edge-and-03"],
                    "default": "edge-win-01",
                },
            },
        },
    },
]

V580_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V580_TOOLS_SCHEMA)


async def dispatch_v580_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v580_fleet_receipt_convergence":
        return None

    from ..router.v580_fleet_receipt_convergence import run_v580_fleet_receipt_convergence_async

    return await run_v580_fleet_receipt_convergence_async(
        cutover_epoch=int(args.get("cutover_epoch", 7)),
        revocation_epoch=int(args.get("revocation_epoch", 3)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_rollback_node=str(args.get("simulate_rollback_node", "edge-and-03")),
        airgap_failover_node=str(args.get("airgap_failover_node", "edge-win-01")),
    )


def install_v580_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V580_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v580_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V580_TOOL_NAMES:
                res = await dispatch_v580_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v580_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v580_installed", False):
        async def v580_fleet_receipt_convergence(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v580_tool("kdn_v580_fleet_receipt_convergence", kwargs)  # type: ignore[return-value]

        agent_cls.v580_fleet_receipt_convergence = v580_fleet_receipt_convergence
        agent_cls._kdn_v580_installed = True


__all__ = [
    "V580_TOOLS_SCHEMA",
    "V580_TOOL_NAMES",
    "dispatch_v580_tool",
    "install_v580_mcp_extensions",
]
