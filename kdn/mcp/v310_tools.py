"""
Project KDN v3.1.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v310_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 121):
  121. `kdn_v310_attestation_pack` — Packages the 6-tier v3.0.0 Grand Blackout
       Readiness Scorecard, failover cascade, supply-chain anti-trojan hygiene
       audit, and OS deployment kit (Windows/Linux/Rooted Android `su`) into a
       deterministic Ed25519-signed `.zip` bundle and verifies offline integrity
       and tamper rejection.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V310_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v310_attestation_pack",
        "description": (
            "Package the Project KDN v3.0.0 6-tier Grand Blackout Readiness "
            "Scorecard, active failover cascade, supply-chain anti-trojan audit "
            "(blocking encryption=none, .ir exits, and trojanized APK lures), "
            "and OS deployment kit into an Ed25519-signed offline `.zip` bundle "
            "and run zero-network signature + tamper-rejection verification."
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
                "operator_seed": {
                    "type": "string",
                    "default": "kdn-v310-ed25519-operator-attestation-seed",
                },
                "run_tamper_selftest": {
                    "type": "boolean",
                    "default": True,
                },
            },
        },
    },
]

V310_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V310_TOOLS_SCHEMA)


async def dispatch_v310_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v310_attestation_pack":
        return None

    from ..probe.v310_attestation_packager import (
        DEFAULT_OPERATOR_SEED,
        build_and_verify_v310_attestation_bundle_async,
    )

    return await build_and_verify_v310_attestation_bundle_async(
        profile=str(args.get("profile", "iran-nin-tiered-failover")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        operator_seed=str(args.get("operator_seed", DEFAULT_OPERATOR_SEED)),
        run_tamper_selftest=bool(args.get("run_tamper_selftest", True)),
    )


def install_v310_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V310_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v310_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V310_TOOL_NAMES:
                res = await dispatch_v310_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v310_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v310_installed", False):
        async def v310_attestation_pack(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v310_tool("kdn_v310_attestation_pack", kwargs)  # type: ignore[return-value]

        agent_cls.v310_attestation_pack = v310_attestation_pack
        agent_cls._kdn_v310_installed = True


__all__ = [
    "V310_TOOLS_SCHEMA",
    "V310_TOOL_NAMES",
    "dispatch_v310_tool",
    "install_v310_mcp_extensions",
]
