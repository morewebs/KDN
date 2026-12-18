"""
Project KDN v6.1.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v610_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 151):
  151. `kdn_v610_airgap_slsa_field_importer` — Transports a v6.0.0 Ed25519-
       signed SLSA Provenance v1.0 / in-toto v1 DSSE release attestation
       across an air gap via Fountain-QR optical droplets (with automatic
       Acoustic-FSK WAV failover), performs offline fail-closed verification
       against a pinned trusted root, revocation list, monotonic epoch store,
       and multi-OS SHA-256 subject bindings (Windows, Linux, Rooted Android),
       enforces 5 fail-closed adversarial gates, and exports Prometheus 0.0.4
       metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V610_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v610_airgap_slsa_field_importer",
        "description": (
            "Run v6.1.0 Air-Gapped SLSA Release Attestation Verifier & Multi-OS "
            "Watchdog Field-Import Gate: transfers a v6.0.0 Ed25519-signed SLSA "
            "v1.0 / in-toto v1 DSSE release attestation across an air gap via "
            "drop-tolerant Fountain-QR optical droplets (with automatic "
            "Acoustic-FSK WAV failover), verifies offline against pinned "
            "trusted-root key, key-revocation list, anti-rollback epoch store, "
            "and Windows/Linux/Rooted Android bundle SHA-256 subject bindings, "
            "enforces 5 fail-closed adversarial gates, and exports Prometheus "
            "0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 10, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 6, "minimum": 1, "maximum": 1000},
                "initial_device_epoch": {"type": "integer", "default": 9, "minimum": 0, "maximum": 999},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "carrier_plan": {
                    "type": "string",
                    "default": "vaydns-tcp53-fallback+xhttp-dual",
                },
                "simulate_optical_jam": {"type": "boolean", "default": False},
                "threshold": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
            },
        },
    },
]

V610_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V610_TOOLS_SCHEMA)


async def dispatch_v610_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v610_airgap_slsa_field_importer":
        return None

    from ..platforms.v610_airgap_slsa_field_importer import (
        run_v610_airgap_slsa_field_importer_async,
    )

    return await run_v610_airgap_slsa_field_importer_async(
        cutover_epoch=int(args.get("cutover_epoch", 10)),
        revocation_epoch=int(args.get("revocation_epoch", 6)),
        initial_device_epoch=int(args.get("initial_device_epoch", 9)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        threshold=int(args.get("threshold", 2)),
    )


def install_v610_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V610_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v610_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V610_TOOL_NAMES:
                res = await dispatch_v610_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v610_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v610_installed", False):
        async def v610_airgap_slsa_field_importer(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v610_tool("kdn_v610_airgap_slsa_field_importer", kwargs)  # type: ignore[return-value]

        agent_cls.v610_airgap_slsa_field_importer = v610_airgap_slsa_field_importer
        agent_cls._kdn_v610_installed = True


__all__ = [
    "V610_TOOLS_SCHEMA",
    "V610_TOOL_NAMES",
    "dispatch_v610_tool",
    "install_v610_mcp_extensions",
]
