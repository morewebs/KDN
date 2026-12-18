"""
Project KDN v6.2.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v620_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 152):
  152. `kdn_v620_atomic_staging_executor` — Consumes a live v6.1.0 verified
       air-gapped SLSA/in-toto DSSE field-import staging plan, persists
       monotonic anti-rollback epochs and SHA-256 hash-chained receipts in
       crash-safe WAL-mode SQLite (`SQLiteEdgeEpochStore`), executes atomic
       multi-OS cutovers (Rooted Android `su` Magisk/KernelSU, Linux `systemd`
       + `nftables`, Windows Task Scheduler 1.2 + WinDivert 2.2) with live
       loopback health probes and automatic self-healing rollback, emits
       Ed25519-signed post-cutover receipts, enforces 5 fail-closed adversarial
       execution gates, and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V620_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v620_atomic_staging_executor",
        "description": (
            "Run v6.2.0 Offline Multi-OS Atomic Staging Applier, Persistent SQLite "
            "EdgeEpochStore & Post-Cutover Self-Healing Rollback Executor: consumes "
            "a live v6.1.0 verified air-gapped SLSA/in-toto DSSE staging plan, "
            "persists monotonic anti-rollback epochs and hash-chained audit receipts "
            "in WAL-mode SQLite, executes atomic Windows/Linux/Rooted Android "
            "cutovers with live post-cutover loopback health probes and automatic "
            "self-healing rollback, signs offline-verifiable Ed25519 post-cutover "
            "receipts, enforces 5 fail-closed adversarial gates, and exports "
            "Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 11, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 6, "minimum": 1, "maximum": 1000},
                "initial_device_epoch": {"type": "integer", "default": 10, "minimum": 0, "maximum": 999},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "carrier_plan": {
                    "type": "string",
                    "default": "vaydns-tcp53-fallback+xhttp-dual",
                },
                "simulate_optical_jam": {"type": "boolean", "default": False},
                "simulate_health_failure_os": {
                    "type": "string",
                    "default": "",
                    "enum": ["", "android-root", "linux", "windows"],
                },
                "threshold": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
                "node_id": {"type": "string", "default": "kdn-field-node-01"},
            },
        },
    },
]

V620_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V620_TOOLS_SCHEMA)


async def dispatch_v620_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v620_atomic_staging_executor":
        return None

    from ..platforms.v620_atomic_staging_executor import (
        run_v620_atomic_staging_executor_async,
    )

    return await run_v620_atomic_staging_executor_async(
        cutover_epoch=int(args.get("cutover_epoch", 11)),
        revocation_epoch=int(args.get("revocation_epoch", 6)),
        initial_device_epoch=int(args.get("initial_device_epoch", 10)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        simulate_health_failure_os=str(args.get("simulate_health_failure_os", "")),
        threshold=int(args.get("threshold", 2)),
        node_id=str(args.get("node_id", "kdn-field-node-01")),
    )


def install_v620_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V620_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v620_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V620_TOOL_NAMES:
                res = await dispatch_v620_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v620_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v620_installed", False):
        async def v620_atomic_staging_executor(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v620_tool("kdn_v620_atomic_staging_executor", kwargs)  # type: ignore[return-value]

        agent_cls.v620_atomic_staging_executor = v620_atomic_staging_executor
        agent_cls._kdn_v620_installed = True


__all__ = [
    "V620_TOOLS_SCHEMA",
    "V620_TOOL_NAMES",
    "dispatch_v620_tool",
    "install_v620_mcp_extensions",
]
