"""
Project KDN v6.4.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v640_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 154):
  154. `kdn_v640_remediation_wave_dispatcher` — Consumes a live `v6.3.0`
       reconciled targeted remediation manifest, packages an Uptane PURE-2 /
       TUF-hardened Ed25519-signed OS-scoped delta wave bundle, transports it
       across an air gap via Fountain-QR (with automatic Acoustic-FSK WAV
       failover), executes second-wave atomic re-cutovers strictly on
       rolled-back Windows/Linux/Rooted Android targets while proving zero-touch
       preservation on healthy OS targets, persists hash-chained convergence in
       WAL-mode SQLite, enforces 5 fail-closed adversarial gates, and exports
       Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V640_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v640_remediation_wave_dispatcher",
        "description": (
            "Run v6.4.0 Multi-Node Air-Gapped Remediation Wave Dispatcher & "
            "Targeted OS Delta Re-Cutover Verifier: chains v6.3.0 reconciliation, "
            "packages an Uptane PURE-2 Ed25519-signed OS-scoped delta bundle, "
            "transports via Fountain-QR / Acoustic-FSK WAV failover, applies "
            "second-wave atomic cutovers strictly on rolled-back Windows/Linux/"
            "Rooted Android hosts while proving zero-touch preservation on healthy "
            "hosts, verifies 3/3 multi-OS convergence in WAL-mode SQLite, enforces "
            "5 fail-closed gates, and exports Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 12, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 6, "minimum": 1, "maximum": 1000},
                "initial_device_epoch": {"type": "integer", "default": 11, "minimum": 0, "maximum": 999},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "carrier_plan": {
                    "type": "string",
                    "default": "vaydns-tcp53-fallback+xhttp-dual",
                },
                "simulate_health_failure_os": {
                    "type": "string",
                    "default": "linux",
                    "enum": ["", "android-root", "linux", "windows"],
                },
                "simulate_wave_optical_jam": {"type": "boolean", "default": False},
                "threshold": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
                "node_id": {"type": "string", "default": "kdn-field-node-01"},
                "wave_ttl_seconds": {"type": "integer", "default": 3600, "minimum": 60, "maximum": 86400},
            },
        },
    },
]

V640_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V640_TOOLS_SCHEMA)


async def dispatch_v640_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v640_remediation_wave_dispatcher":
        return None

    from ..platforms.v640_remediation_wave_dispatcher import (
        run_v640_remediation_wave_dispatcher_async,
    )

    return await run_v640_remediation_wave_dispatcher_async(
        cutover_epoch=int(args.get("cutover_epoch", 12)),
        revocation_epoch=int(args.get("revocation_epoch", 6)),
        initial_device_epoch=int(args.get("initial_device_epoch", 11)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_health_failure_os=str(args.get("simulate_health_failure_os", "linux")),
        simulate_wave_optical_jam=bool(args.get("simulate_wave_optical_jam", False)),
        threshold=int(args.get("threshold", 2)),
        node_id=str(args.get("node_id", "kdn-field-node-01")),
        wave_ttl_seconds=int(args.get("wave_ttl_seconds", 3600)),
    )


def install_v640_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V640_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v640_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V640_TOOL_NAMES:
                res = await dispatch_v640_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v640_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v640_installed", False):
        async def v640_remediation_wave_dispatcher(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v640_tool("kdn_v640_remediation_wave_dispatcher", kwargs)  # type: ignore[return-value]

        agent_cls.v640_remediation_wave_dispatcher = v640_remediation_wave_dispatcher
        agent_cls._kdn_v640_installed = True


__all__ = [
    "V640_TOOLS_SCHEMA",
    "V640_TOOL_NAMES",
    "dispatch_v640_tool",
    "install_v640_mcp_extensions",
]
