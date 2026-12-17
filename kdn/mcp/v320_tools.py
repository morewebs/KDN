"""
Project KDN v3.2.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v320_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 122):
  122. `kdn_v320_airgap_attestation` — Transports and offline-verifies a v3.1.0
       Ed25519-signed Grand Readiness Attestation bundle over lossy Fountain-QR
       optical droplets and noisy Acoustic-FSK WAV audio capsules with zero
       network or SMS dependency across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V320_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v320_airgap_attestation",
        "description": (
            "Bridge a Project KDN v3.1.0 Ed25519-signed Grand Readiness Attestation "
            "bundle over air-gapped Fountain-QR optical droplets (drop-tolerant + "
            "mixed-session rejection) and Acoustic-FSK WAV audio capsules (audible "
            "or ultrasound with CRC-8 + Ed25519 tamper rejection) across Windows, "
            "Linux, and Rooted Android (su)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {
                    "type": "string",
                    "enum": [
                        "iran-nin-tiered-failover",
                        "total-blackout-survival-stack",
                        "enterprise-multi-carrier-go-nogo",
                    ],
                    "default": "iran-nin-tiered-failover",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "channel": {
                    "type": "string",
                    "enum": ["both", "fountain-qr", "acoustic-fsk"],
                    "default": "both",
                },
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "drop_rate": {
                    "type": "number",
                    "default": 0.25,
                },
                "noise_stddev": {
                    "type": "number",
                    "default": 0.04,
                },
            },
        },
    },
]

V320_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V320_TOOLS_SCHEMA)


async def dispatch_v320_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v320_airgap_attestation":
        return None

    from ..probe.v310_attestation_packager import DEFAULT_OPERATOR_SEED
    from ..probe.v320_airgap_attestation_bridge import (
        run_v320_airgap_attestation_bridge_async,
    )

    return await run_v320_airgap_attestation_bridge_async(
        profile=str(args.get("profile", "iran-nin-tiered-failover")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        channel=str(args.get("channel", "both")).strip().lower(),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        drop_rate=float(args.get("drop_rate", 0.25)),
        noise_stddev=float(args.get("noise_stddev", 0.04)),
        operator_seed=str(args.get("operator_seed", DEFAULT_OPERATOR_SEED)),
    )


def install_v320_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V320_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v320_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V320_TOOL_NAMES:
                res = await dispatch_v320_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v320_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v320_installed", False):
        async def v320_airgap_attestation(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v320_tool("kdn_v320_airgap_attestation", kwargs)  # type: ignore[return-value]

        agent_cls.v320_airgap_attestation = v320_airgap_attestation
        agent_cls._kdn_v320_installed = True


__all__ = [
    "V320_TOOLS_SCHEMA",
    "V320_TOOL_NAMES",
    "dispatch_v320_tool",
    "install_v320_mcp_extensions",
]
