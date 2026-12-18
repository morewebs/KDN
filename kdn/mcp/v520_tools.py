"""
Project KDN v5.2.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v520_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 142):
  142. `kdn_v520_airgap_cosigning_ceremony` — Runs an air-gapped split-custody
       M-of-N Ed25519 co-signing ceremony across isolated Windows, Linux, and
       Rooted Android (`su`) operator hosts with Fountain-QR / Acoustic-FSK
       partial-receipt transport, zero-private-key aggregation, RFC 8032 S < L
       non-malleability enforcement, and 5 fail-closed adversarial proofs.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V520_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v520_airgap_cosigning_ceremony",
        "description": (
            "Run v5.2.0 Air-Gapped Split-Custody Co-Signing Ceremony & Partial-Signature "
            "Aggregator: build a nonce-bound domain-separated TUF root-rotation proposal, "
            "collect isolated single-key Ed25519 partial signatures across Windows, Linux, "
            "and Rooted Android (su) hosts over Fountain-QR / Acoustic-FSK WAV, aggregate "
            "with zero private keys into a verified 2.root.json chain, prove fail-closed "
            "rejection of 5 adversarial attacks (nonce replay, expiry, malleable S >= L, "
            "revoked operator, duplicate keyid stuffing), and export Prometheus 0.0.4 metrics."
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
                "ceremony_ttl_seconds": {"type": "integer", "default": 3600, "minimum": 60, "maximum": 86400},
            },
        },
    },
]

V520_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V520_TOOLS_SCHEMA)


async def dispatch_v520_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v520_airgap_cosigning_ceremony":
        return None

    from ..router.v520_airgap_cosigning_ceremony import run_v520_airgap_cosigning_ceremony_async

    return await run_v520_airgap_cosigning_ceremony_async(
        threshold=int(args.get("threshold", 2)),
        total_operators=int(args.get("total_operators", 3)),
        simulate_optical_jam=bool(args.get("simulate_optical_jam", False)),
        optical_drop_rate=float(args.get("optical_drop_rate", 0.2)),
        acoustic_profile=str(args.get("acoustic_profile", "audible")).strip().lower(),
        ceremony_ttl_seconds=int(args.get("ceremony_ttl_seconds", 3600)),
    )


def install_v520_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V520_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v520_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V520_TOOL_NAMES:
                res = await dispatch_v520_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v520_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v520_installed", False):
        async def v520_airgap_cosigning_ceremony(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v520_tool("kdn_v520_airgap_cosigning_ceremony", kwargs)  # type: ignore[return-value]

        agent_cls.v520_airgap_cosigning_ceremony = v520_airgap_cosigning_ceremony
        agent_cls._kdn_v520_installed = True


__all__ = [
    "V520_TOOLS_SCHEMA",
    "V520_TOOL_NAMES",
    "dispatch_v520_tool",
    "install_v520_mcp_extensions",
]
