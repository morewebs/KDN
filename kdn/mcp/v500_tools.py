"""
Project KDN v5.0.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v500_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 140):
  140. `kdn_v500_control_plane_recovery` — Exports an Ed25519-signed
       deterministic control-plane state snapshot `.zip` using consistent
       WAL-mode `sqlite3.Connection.backup()` (`BanditPenaltyStore` +
       `FleetQuorumLedger`), syncs the recovery receipt over dual-channel
       Fountain-QR / Acoustic-FSK WAV, cold-boots a standby control plane
       across Windows, Linux, and Rooted Android (`su`), and verifies tamper
       and `CVE-2025-2888` stale-epoch rollback cache-poisoning rejection.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V500_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v500_control_plane_recovery",
        "description": (
            "Run v5.0.0 Ed25519-Signed Control-Plane State Snapshot Exporter, "
            "Air-Gapped Standby Cold-Boot Recovery & Anti-Rollback Replay Verifier: "
            "hot-backup WAL SQLite BanditPenaltyStore + FleetQuorumLedger via sqlite3.backup(), "
            "sync over Fountain-QR / Acoustic-FSK WAV, cold-boot a standby control plane "
            "across Windows/Linux/Rooted-Android (su), verify tamper & CVE-2025-2888 "
            "rollback cache-poisoning rejection, and export Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "initial_policy_epoch": {"type": "integer", "default": 5, "minimum": 2, "maximum": 998},
                "canary_os": {
                    "type": "string",
                    "enum": ["android-root", "windows", "linux"],
                    "default": "android-root",
                },
                "simulate_canary_failure": {"type": "boolean", "default": True},
                "simulate_optical_jam": {"type": "boolean", "default": False},
                "optical_drop_rate": {"type": "number", "default": 0.2, "minimum": 0.0, "maximum": 0.4},
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "autonomy_mode": {
                    "type": "string",
                    "enum": ["dry_run", "supervised"],
                    "default": "supervised",
                },
                "algorithm": {
                    "type": "string",
                    "enum": ["discounted_thompson", "discounted_ucb1"],
                    "default": "discounted_thompson",
                },
            },
        },
    },
]

V500_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V500_TOOLS_SCHEMA)


async def dispatch_v500_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v500_control_plane_recovery":
        return None

    from ..router.v500_control_plane_recovery import run_v500_control_plane_recovery_async

    return await run_v500_control_plane_recovery_async(
        initial_policy_epoch=int(args.get("initial_policy_epoch", 5)),
        canary_os=str(args.get("canary_os", "android-root")).strip().lower(),
        simulate_canary_failure=bool(args.get("simulate_canary_failure", True)),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        optical_drop_rate=float(args.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        autonomy_mode=str(args.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(args.get("algorithm", "discounted_thompson")).strip().lower(),
    )


def install_v500_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V500_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v500_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V500_TOOL_NAMES:
                res = await dispatch_v500_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v500_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v500_installed", False):
        async def v500_control_plane_recovery(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v500_tool("kdn_v500_control_plane_recovery", kwargs)  # type: ignore[return-value]

        agent_cls.v500_control_plane_recovery = v500_control_plane_recovery
        agent_cls._kdn_v500_installed = True


__all__ = [
    "V500_TOOLS_SCHEMA",
    "V500_TOOL_NAMES",
    "dispatch_v500_tool",
    "install_v500_mcp_extensions",
]
