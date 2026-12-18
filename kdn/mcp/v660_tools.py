"""
Project KDN v6.6.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v660_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 156):
  156. `kdn_v660_offline_fleet_auditor` — Runs the v6.6.0 Air-Gapped Fleet
       Certificate Field Auditor & Offline Cross-Node Drift Diff Verifier:
       consumes a live v6.5.0 SLSA v1.2 DSSE fleet certificate + authenticated
       TUF air-gap trusted root, verifies RFC 6962 / C2SP Merkle consistency
       proofs across consecutive certified fleet epochs (Epoch E -> E+1),
       diffs Windows/Linux/Rooted Android field OS snapshots against pinned
       @sha256: digests with v6.4.0 remediation directives, signs an offline
       compliance report, persists a hash-chained WAL-mode SQLite ledger,
       enforces 5 fail-closed adversarial audit gates, and exports Prometheus
       0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V660_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v660_offline_fleet_auditor",
        "description": (
            "Run v6.6.0 Air-Gapped Fleet Certificate Field Auditor & Offline "
            "Cross-Node Drift Diff Verifier: verifies an air-gapped TUF trusted "
            "root, validates RFC 6962 / C2SP Merkle consistency proofs across "
            "Epoch E -> E+1, audits Windows/Linux/Rooted Android field OS "
            "snapshots against SLSA v1.2 pinned @sha256: digests, signs an "
            "offline compliance report, persists a hash-chained WAL-mode SQLite "
            "ledger, enforces 5 fail-closed adversarial audit gates, and exports "
            "Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "fleet_id": {"type": "string", "default": "kdn-iran-nin-fleet-alpha"},
                "auditor_id": {"type": "string", "default": "kdn-airgap-auditor-tehran-01"},
                "cutover_epoch": {"type": "integer", "default": 12, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 6, "minimum": 1, "maximum": 1000},
                "initial_device_epoch": {"type": "integer", "default": 11, "minimum": 0, "maximum": 999},
                "carrier_plan": {
                    "type": "string",
                    "default": "vaydns-tcp53-fallback+xhttp-dual",
                },
                "node_count": {"type": "integer", "default": 3, "minimum": 1, "maximum": 3},
                "witness_quorum": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
                "tuf_root_version": {"type": "integer", "default": 7, "minimum": 1, "maximum": 1000},
                "simulate_drift_node_id": {"type": ["string", "null"], "default": None},
                "simulate_drift_os": {
                    "type": ["string", "null"],
                    "enum": ["windows", "linux", "android-root", None],
                    "default": None,
                },
                "threshold": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
            },
        },
    },
]

V660_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V660_TOOLS_SCHEMA)


async def dispatch_v660_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v660_offline_fleet_auditor":
        return None

    from ..probe.v660_offline_fleet_auditor import (
        run_v660_offline_fleet_auditor_async,
    )

    sim_node = args.get("simulate_drift_node_id") or None
    sim_os = args.get("simulate_drift_os") or None
    return await run_v660_offline_fleet_auditor_async(
        fleet_id=str(args.get("fleet_id", "kdn-iran-nin-fleet-alpha")),
        auditor_id=str(args.get("auditor_id", "kdn-airgap-auditor-tehran-01")),
        cutover_epoch=int(args.get("cutover_epoch", 12)),
        revocation_epoch=int(args.get("revocation_epoch", 6)),
        initial_device_epoch=int(args.get("initial_device_epoch", 11)),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        node_count=int(args.get("node_count", 3)),
        witness_quorum=int(args.get("witness_quorum", 2)),
        tuf_root_version=int(args.get("tuf_root_version", 7)),
        simulate_drift_node_id=str(sim_node) if sim_node else None,
        simulate_drift_os=str(sim_os) if sim_os else None,
        threshold=int(args.get("threshold", 2)),
    )


def install_v660_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V660_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v660_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V660_TOOL_NAMES:
                res = await dispatch_v660_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v660_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v660_installed", False):
        async def v660_offline_fleet_auditor(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v660_tool("kdn_v660_offline_fleet_auditor", kwargs)  # type: ignore[return-value]

        agent_cls.v660_offline_fleet_auditor = v660_offline_fleet_auditor
        agent_cls._kdn_v660_installed = True


__all__ = [
    "V660_TOOLS_SCHEMA",
    "V660_TOOL_NAMES",
    "dispatch_v660_tool",
    "install_v660_mcp_extensions",
]
