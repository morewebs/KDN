"""
Project KDN v4.6.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v460_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 136):
  136. `kdn_v460_drift_bandit_cutover` — Consumes v4.5.0 longitudinal per-ASN
       fleet drift alerts, re-compiles non-stationary ContextualBanditRouter
       carrier cutover policies per ASN, synthesizes Windows/Linux/Rooted-Android
       (`su`) cutover & rollback scripts, seals them into a TUF-style
       anti-rollback Ed25519-signed `.zip` bundle, verifies Fountain-QR
       optical propagation, and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V460_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v460_drift_bandit_cutover",
        "description": (
            "Re-compile per-ASN non-stationary bandit carrier policies from v4.5.0 "
            "FleetQuorumLedger longitudinal drift, synthesize Windows/Linux/Rooted-Android "
            "(su) cutover & rollback bundles, seal & offline-verify a TUF anti-rollback "
            "Ed25519-signed .zip bundle, test drop-tolerant Fountain-QR propagation, and "
            "emit Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "algorithm": {
                    "type": "string",
                    "enum": ["discounted_thompson", "discounted_ucb1"],
                    "default": "discounted_thompson",
                },
                "discount_gamma": {
                    "type": "number",
                    "default": 0.90,
                    "minimum": 0.5,
                    "maximum": 0.99,
                },
                "rounds": {"type": "integer", "default": 3, "minimum": 2, "maximum": 5},
                "policy_epoch": {"type": "integer", "default": 2, "minimum": 2, "maximum": 999},
                "simulate_asn_drift": {"type": "boolean", "default": True},
                "airgap_drop_rate": {
                    "type": "number",
                    "default": 0.20,
                    "minimum": 0.0,
                    "maximum": 0.45,
                },
                "target_oses": {
                    "type": "array",
                    "items": {"type": "string", "enum": ["windows", "linux", "android-root"]},
                    "default": ["windows", "linux", "android-root"],
                },
            },
        },
    },
]

V460_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V460_TOOLS_SCHEMA)


async def dispatch_v460_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v460_drift_bandit_cutover":
        return None

    from ..router.v460_drift_bandit_cutover import run_v460_drift_bandit_cutover_async

    return await run_v460_drift_bandit_cutover_async(
        algorithm=str(args.get("algorithm", "discounted_thompson")).strip().lower(),
        discount_gamma=float(args.get("discount_gamma", 0.90)),
        rounds=int(args.get("rounds", 3)),
        policy_epoch=int(args.get("policy_epoch", 2)),
        simulate_asn_drift=bool(args.get("simulate_asn_drift", True)),
        airgap_drop_rate=float(args.get("airgap_drop_rate", 0.20)),
        target_oses=tuple(args.get("target_oses") or ("windows", "linux", "android-root")),
    )


def install_v460_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V460_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v460_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V460_TOOL_NAMES:
                res = await dispatch_v460_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v460_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v460_installed", False):
        async def v460_drift_bandit_cutover(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v460_tool("kdn_v460_drift_bandit_cutover", kwargs)  # type: ignore[return-value]

        agent_cls.v460_drift_bandit_cutover = v460_drift_bandit_cutover
        agent_cls._kdn_v460_installed = True


__all__ = [
    "V460_TOOLS_SCHEMA",
    "V460_TOOL_NAMES",
    "dispatch_v460_tool",
    "install_v460_mcp_extensions",
]
