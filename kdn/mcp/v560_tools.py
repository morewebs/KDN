"""
Project KDN v5.6.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v560_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 146):
  146. `kdn_v560_quorum_emergency_cutover` — Executes hardware-attested
       M-of-N quorum-signed compromised-device revocation and emergency
       blackout carrier cutover across Windows (TPM 2.0/CNG), Linux
       (YubiKey PIV), and Rooted Android (`su` StrongBox/KeyMint), syncs
       receipts over Fountain-QR / Acoustic-FSK WAV, verifies triple
       hash-chained WAL SQLite ledgers and 5 fail-closed security gates,
       and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V560_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v560_quorum_emergency_cutover",
        "description": (
            "Run v5.6.0 Hardware-Attested Quorum-Signed Emergency Cutover & "
            "Compromised-Device Revocation Synchronizer: bind 3-OS hardware-attested "
            "operators in WAL-mode SQLite, revoke a compromised hardware serial via "
            "M-of-N quorum, authorize a transaction-ID-bound emergency carrier cutover "
            "across Windows, Linux, and Rooted Android (su), transport receipts over "
            "Fountain-QR optical droplets with Acoustic-FSK WAV failover, prove 5 "
            "fail-closed security gates (revoked signer, unenrolled rogue, duplicate "
            "serial stuffing, epoch rollback, expired txn), and export Prometheus 0.0.4."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 5, "minimum": 1, "maximum": 1000},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "carrier_plan": {"type": "string", "default": "vaydns-tcp53-fallback+xhttp-dual"},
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

V560_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V560_TOOLS_SCHEMA)


async def dispatch_v560_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v560_quorum_emergency_cutover":
        return None

    from ..router.v560_quorum_emergency_cutover import run_v560_quorum_emergency_cutover_async

    return await run_v560_quorum_emergency_cutover_async(
        cutover_epoch=int(args.get("cutover_epoch", 5)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        threshold=int(args.get("threshold", 2)),
    )


def install_v560_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V560_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v560_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V560_TOOL_NAMES:
                res = await dispatch_v560_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v560_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v560_installed", False):
        async def v560_quorum_emergency_cutover(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v560_tool("kdn_v560_quorum_emergency_cutover", kwargs)  # type: ignore[return-value]

        agent_cls.v560_quorum_emergency_cutover = v560_quorum_emergency_cutover
        agent_cls._kdn_v560_installed = True


__all__ = [
    "V560_TOOLS_SCHEMA",
    "V560_TOOL_NAMES",
    "dispatch_v560_tool",
    "install_v560_mcp_extensions",
]
