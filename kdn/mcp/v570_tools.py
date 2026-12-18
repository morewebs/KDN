"""
Project KDN v5.7.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v570_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 147):
  147. `kdn_v570_quorum_revocation_gossip` — Runs live loopback Ceno/LAN-mesh
       hardware revocation G-Set gossip, anti-entropy partition healing, and
       hardware-quorum emergency cutover enforcement with automatic OS-hook
       rollback across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V570_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v570_quorum_revocation_gossip",
        "description": (
            "Run v5.7.0 Live Hardware-Quorum Cutover Applier & Multi-Node "
            "Revocation Gossip Synchronizer: propagate grow-only hardware "
            "revocation G-Sets over a live TCP loopback Ceno/LAN-mesh relay "
            "across Windows, Linux, and Rooted Android (su), heal partitioned "
            "edge nodes via anti-entropy sync before cutover admission, prove "
            "5 fail-closed security gates (stale epoch, forged gossip, revoked "
            "hardware cutover, pre-heal partition gate, health-probe OS-hook "
            "auto-rollback), verify WAL SQLite SHA-256 chains, and export "
            "Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 6, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 2, "minimum": 1, "maximum": 1000},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "carrier_plan": {"type": "string", "default": "vaydns-tcp53-fallback+xhttp-dual"},
                "simulate_partition_node": {
                    "type": "string",
                    "enum": ["edge-win-01", "edge-lin-02", "edge-and-03"],
                    "default": "edge-and-03",
                },
                "threshold": {"type": "integer", "default": 2, "minimum": 2, "maximum": 5},
            },
        },
    },
]

V570_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V570_TOOLS_SCHEMA)


async def dispatch_v570_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v570_quorum_revocation_gossip":
        return None

    from ..router.v570_quorum_revocation_gossip import run_v570_quorum_revocation_gossip_async

    return await run_v570_quorum_revocation_gossip_async(
        cutover_epoch=int(args.get("cutover_epoch", 6)),
        revocation_epoch=int(args.get("revocation_epoch", 2)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_partition_node=str(args.get("simulate_partition_node", "edge-and-03")),
        threshold=int(args.get("threshold", 2)),
    )


def install_v570_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V570_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v570_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V570_TOOL_NAMES:
                res = await dispatch_v570_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v570_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v570_installed", False):
        async def v570_quorum_revocation_gossip(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v570_tool("kdn_v570_quorum_revocation_gossip", kwargs)  # type: ignore[return-value]

        agent_cls.v570_quorum_revocation_gossip = v570_quorum_revocation_gossip
        agent_cls._kdn_v570_installed = True


__all__ = [
    "V570_TOOLS_SCHEMA",
    "V570_TOOL_NAMES",
    "dispatch_v570_tool",
    "install_v570_mcp_extensions",
]
