"""
Project KDN v5.3.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v530_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 143):
  143. `kdn_v530_hardware_signer_attestation` — Runs a hardware-backed
       split-custody M-of-N Ed25519 co-signing ceremony with real X.509
       attestation verification across Windows TPM 2.0/CNG, Linux YubiKey PIV
       slot f9, and Rooted Android (`su`) Keystore/StrongBox, Fountain-QR /
       Acoustic-FSK transport, and 5 fail-closed hardware-attestation proofs.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V530_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v530_hardware_signer_attestation",
        "description": (
            "Run v5.3.0 Hardware-Backed Split-Custody Signer Adapter & YubiKey/TPM2/"
            "Android-StrongBox Ceremony Verifier: verify real X.509 hardware attestation "
            "chains (Windows TPM 2.0/CNG EKCert, Linux YubiKey PIV slot f9 PIN+Touch, "
            "Rooted Android su StrongBox/TEE) before v5.2.0 zero-private-key quorum "
            "aggregation over Fountain-QR / Acoustic-FSK WAV, prove fail-closed rejection "
            "of 5 hardware-attestation attacks (software downgrade, untrusted CA, nonce "
            "mismatch, pubkey substitution, disabled YubiKey touch), and export Prometheus 0.0.4."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "threshold": {"type": "integer", "default": 2, "minimum": 2, "maximum": 5},
                "total_operators": {"type": "integer", "default": 3, "minimum": 3, "maximum": 7},
                "simulate_optical_jam": {"type": "boolean", "default": False},
                "optical_drop_rate": {"type": "number", "default": 0.2, "minimum": 0.0, "maximum": 0.4},
                "acoustic_profile": {
                    "type": "string",
                    "enum": ["audible", "ultrasound"],
                    "default": "audible",
                },
                "require_yubikey_touch": {"type": "boolean", "default": True},
                "allow_rooted_unlocked_bootloader": {"type": "boolean", "default": True},
            },
        },
    },
]

V530_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V530_TOOLS_SCHEMA)


async def dispatch_v530_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v530_hardware_signer_attestation":
        return None

    from ..router.v530_hardware_signer_attestation import run_v530_hardware_signer_attestation_async

    return await run_v530_hardware_signer_attestation_async(
        threshold=int(args.get("threshold", 2)),
        total_operators=int(args.get("total_operators", 3)),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        optical_drop_rate=float(args.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        require_yubikey_touch=bool(args.get("require_yubikey_touch", True)),
        allow_rooted_unlocked_bootloader=bool(args.get("allow_rooted_unlocked_bootloader", True)),
    )


def install_v530_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V530_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v530_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V530_TOOL_NAMES:
                res = await dispatch_v530_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v530_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v530_installed", False):
        async def v530_hardware_signer_attestation(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v530_tool("kdn_v530_hardware_signer_attestation", kwargs)  # type: ignore[return-value]

        agent_cls.v530_hardware_signer_attestation = v530_hardware_signer_attestation
        agent_cls._kdn_v530_installed = True


__all__ = [
    "V530_TOOLS_SCHEMA",
    "V530_TOOL_NAMES",
    "dispatch_v530_tool",
    "install_v530_mcp_extensions",
]
