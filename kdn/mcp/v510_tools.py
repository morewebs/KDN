"""
Project KDN v5.1.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v510_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 141):
  141. `kdn_v510_threshold_quorum_rotation` — Runs M-of-N Ed25519 operator
       threshold quorum signing, TUF-style chained root rotation
       (`1.root.json -> 2.root.json`) with compromised-key revocation list
       (CRL), air-gapped Fountain-QR / Acoustic-FSK standby cold-boot across
       Windows, Linux, and Rooted Android (`su`), and 4 adversarial fail-closed
       proofs (revoked key, duplicate keyid stuffing, under-threshold, and
       stale root-version rollback).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V510_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v510_threshold_quorum_rotation",
        "description": (
            "Run v5.1.0 Multi-Operator Threshold Quorum Signing (M-of-N Ed25519 "
            "Root/Operator Key Rotation, Compromised-Key Revocation Lists & Air-Gapped "
            "Standby Quorum Verification): enforce RFC 8032 canonical Ed25519 keys and "
            "TUF chained root rotation (1.root.json -> 2.root.json), cold-boot a standby "
            "control plane over Fountain-QR / Acoustic-FSK WAV across Windows/Linux/Rooted "
            "Android (su), prove fail-closed rejection of revoked-key, duplicate-keyid, "
            "under-threshold, and stale-root rollback attacks, and export Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "threshold": {"type": "integer", "default": 2, "minimum": 2, "maximum": 5},
                "total_operators": {"type": "integer", "default": 3, "minimum": 3, "maximum": 7},
                "initial_policy_epoch": {"type": "integer", "default": 5, "minimum": 2, "maximum": 998},
                "canary_os": {
                    "type": "string",
                    "enum": ["android-root", "windows", "linux"],
                    "default": "android-root",
                },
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

V510_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V510_TOOLS_SCHEMA)


async def dispatch_v510_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v510_threshold_quorum_rotation":
        return None

    from ..router.v510_threshold_quorum_rotation import run_v510_threshold_quorum_rotation_async

    return await run_v510_threshold_quorum_rotation_async(
        threshold=int(args.get("threshold", 2)),
        total_operators=int(args.get("total_operators", 3)),
        initial_policy_epoch=int(args.get("initial_policy_epoch", 5)),
        canary_os=str(args.get("canary_os", "android-root")).strip().lower(),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        optical_drop_rate=float(args.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        autonomy_mode=str(args.get("autonomy_mode", "supervised")).strip().lower(),
        algorithm=str(args.get("algorithm", "discounted_thompson")).strip().lower(),
    )


def install_v510_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V510_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v510_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V510_TOOL_NAMES:
                res = await dispatch_v510_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v510_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v510_installed", False):
        async def v510_threshold_quorum_rotation(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v510_tool("kdn_v510_threshold_quorum_rotation", kwargs)  # type: ignore[return-value]

        agent_cls.v510_threshold_quorum_rotation = v510_threshold_quorum_rotation
        agent_cls._kdn_v510_installed = True


__all__ = [
    "V510_TOOLS_SCHEMA",
    "V510_TOOL_NAMES",
    "dispatch_v510_tool",
    "install_v510_mcp_extensions",
]
