"""
Project KDN v6.0.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v600_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 150):
  150. `kdn_v600_control_plane_meta_certifier` — Runs all 4 autonomous blackout
       control-plane stages (v5.6.0 hardware-attested quorum cutover, v5.7.0
       revocation gossip, v5.8.0 fleet receipt convergence, and v5.9.0 signed
       multi-OS watchdog packager for Windows, Linux, and Rooted Android),
       emits an Ed25519-signed SLSA Provenance v1.0 / in-toto v1 DSSE
       attestation envelope, enforces 5 fail-closed release gates, and exports
       Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V600_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v600_control_plane_meta_certifier",
        "description": (
            "Run v6.0.0 Autonomous Blackout Control-Plane Meta-Certifier & "
            "SLSA/in-toto Release Attestation Gate: chains v5.6.0 quorum "
            "cutover, v5.7.0 revocation gossip, v5.8.0 fleet receipt "
            "convergence, and v5.9.0 signed multi-OS watchdog packaging "
            "(Windows, Linux, Rooted Android), signs an in-toto v1 / SLSA "
            "Provenance v1.0 DSSE attestation envelope with Ed25519, verifies "
            "5 fail-closed adversarial release gates, and exports Prometheus "
            "0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 9, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 5, "minimum": 1, "maximum": 1000},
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

V600_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V600_TOOLS_SCHEMA)


async def dispatch_v600_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v600_control_plane_meta_certifier":
        return None

    from ..probe.v600_control_plane_meta_certifier import (
        run_v600_control_plane_meta_certifier_async,
    )

    return await run_v600_control_plane_meta_certifier_async(
        cutover_epoch=int(args.get("cutover_epoch", 9)),
        revocation_epoch=int(args.get("revocation_epoch", 5)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        threshold=int(args.get("threshold", 2)),
    )


def install_v600_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V600_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v600_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V600_TOOL_NAMES:
                res = await dispatch_v600_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v600_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v600_installed", False):
        async def v600_control_plane_meta_certifier(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v600_tool("kdn_v600_control_plane_meta_certifier", kwargs)  # type: ignore[return-value]

        agent_cls.v600_control_plane_meta_certifier = v600_control_plane_meta_certifier
        agent_cls._kdn_v600_installed = True


__all__ = [
    "V600_TOOLS_SCHEMA",
    "V600_TOOL_NAMES",
    "dispatch_v600_tool",
    "install_v600_mcp_extensions",
]
