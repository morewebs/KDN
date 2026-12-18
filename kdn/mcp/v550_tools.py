"""
Project KDN v5.5.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v550_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 145):
  145. `kdn_v550_operator_kit_importer` — Transports an epoch-stamped Ed25519
       Pre-Blackout Operator Kit receipt over Fountain-QR / Acoustic-FSK WAV,
       imports and verifies the kit offline across Windows, Linux, and Rooted
       Android (`su`), binds hardware-attested operator devices into a WAL-mode
       hash-chained SQLite quorum roster, proves 5 fail-closed security gates,
       and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V550_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v550_operator_kit_importer",
        "description": (
            "Run v5.5.0 Hardware-Attested Pre-Blackout Operator Kit Air-Gap Field "
            "Importer & Multi-Device Enrollment Synchronizer: transport an epoch-stamped "
            "Ed25519 Operator Kit receipt over Fountain-QR optical droplets with automatic "
            "Acoustic-FSK WAV failover, verify and stage across Windows (TPM 2.0/CNG), "
            "Linux (YubiKey PIV slot 9c/f9), and Rooted Android (su StrongBox/KeyMint with "
            "2026 RKP + legacy dual-root trust), bind attested hardware operators into a "
            "WAL-mode SHA-256 hash-chained SQLite quorum roster, prove 5 fail-closed "
            "security gates (epoch rollback, active-wave lock, duplicate hardware serial, "
            "revoked Android keybox, tampered manifest), and export Prometheus 0.0.4."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "kit_epoch": {"type": "integer", "default": 2, "minimum": 1, "maximum": 1000},
                "simulate_optical_jam": {"type": "boolean", "default": False},
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "threshold": {"type": "integer", "default": 2, "minimum": 2, "maximum": 5},
            },
        },
    },
]

V550_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V550_TOOLS_SCHEMA)


async def dispatch_v550_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v550_operator_kit_importer":
        return None

    from ..router.v550_operator_kit_importer import run_v550_operator_kit_importer_async

    return await run_v550_operator_kit_importer_async(
        kit_epoch=int(args.get("kit_epoch", 2)),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        threshold=int(args.get("threshold", 2)),
    )


def install_v550_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V550_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v550_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V550_TOOL_NAMES:
                res = await dispatch_v550_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v550_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v550_installed", False):
        async def v550_operator_kit_importer(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v550_tool("kdn_v550_operator_kit_importer", kwargs)  # type: ignore[return-value]

        agent_cls.v550_operator_kit_importer = v550_operator_kit_importer
        agent_cls._kdn_v550_installed = True


__all__ = [
    "V550_TOOLS_SCHEMA",
    "V550_TOOL_NAMES",
    "dispatch_v550_tool",
    "install_v550_mcp_extensions",
]
