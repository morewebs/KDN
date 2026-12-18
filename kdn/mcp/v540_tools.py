"""
Project KDN v5.4.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v540_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 144):
  144. `kdn_v540_hardware_driver_bridge` — Probes live host hardware signers
       (Windows TPM 2.0/CNG, Linux YubiKey PIV/PKCS#11, Rooted Android `su`
       KeyMint/StrongBox HAL) with honest offline fallback, enforces 5
       fail-closed driver posture gates, runs a v5.3.0 hardware ceremony
       dry-run, and packages/verifies an Ed25519-signed Pre-Blackout Operator
       Kit `.zip`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V540_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v540_hardware_driver_bridge",
        "description": (
            "Run v5.4.0 Live Hardware Signer Driver Bridge & Pre-Blackout Operator Kit "
            "Attestation Packager: honestly probe local host hardware signers (Windows "
            "TPM 2.0/CNG EKCert, Linux YubiKey PIV slot 9c/f9, Rooted Android su "
            "KeyMint/StrongBox HAL), audit 3-OS driver posture against 5 fail-closed "
            "hazards (software KSP fallback, old YubiKey firmware, disabled touch policy, "
            "missing StrongBox/TEE HAL, private-key export flags), execute a v5.3.0 "
            "hardware ceremony dry-run, package & offline-verify an Ed25519-signed "
            "Operator Kit ZIP with tamper-rejection proof, and export Prometheus 0.0.4."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "live_probe": {"type": "boolean", "default": True},
                "simulate_optical_jam": {"type": "boolean", "default": False},
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "threshold": {"type": "integer", "default": 2, "minimum": 2, "maximum": 5},
                "total_operators": {"type": "integer", "default": 3, "minimum": 3, "maximum": 7},
            },
        },
    },
]

V540_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V540_TOOLS_SCHEMA)


async def dispatch_v540_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v540_hardware_driver_bridge":
        return None

    from ..router.v540_hardware_driver_bridge import run_v540_hardware_driver_bridge_async

    return await run_v540_hardware_driver_bridge_async(
        live_probe=bool(args.get("live_probe", True)),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        threshold=int(args.get("threshold", 2)),
        total_operators=int(args.get("total_operators", 3)),
    )


def install_v540_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V540_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v540_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V540_TOOL_NAMES:
                res = await dispatch_v540_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v540_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v540_installed", False):
        async def v540_hardware_driver_bridge(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v540_tool("kdn_v540_hardware_driver_bridge", kwargs)  # type: ignore[return-value]

        agent_cls.v540_hardware_driver_bridge = v540_hardware_driver_bridge
        agent_cls._kdn_v540_installed = True


__all__ = [
    "V540_TOOLS_SCHEMA",
    "V540_TOOL_NAMES",
    "dispatch_v540_tool",
    "install_v540_mcp_extensions",
]
