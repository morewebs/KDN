"""
Project KDN v6.3.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v630_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 153):
  153. `kdn_v630_airgap_receipt_reconciler` — Transports v6.2.0 Ed25519-signed
       post-cutover confirmation/rollback receipts back across an air gap
       (Fountain-QR optical droplets with automatic Acoustic-FSK WAV failover)
       into a persistent WAL-mode SQLite `ControlPlaneReconciliationStore`,
       runs missingness-aware discounted bandit penalty updates on rolled-back
       carriers, emits a targeted `epoch + 1` Ed25519 remediation manifest for
       only affected Windows/Linux/Rooted Android targets (zero churn on healthy
       hosts), enforces 5 fail-closed gates, and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V630_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v630_airgap_receipt_reconciler",
        "description": (
            "Run v6.3.0 Air-Gapped Post-Cutover Receipt Return-Channel Bridge & "
            "Closed-Loop Bandit Fleet Reconciler: transports v6.2.0 Ed25519-signed "
            "APPLIED_HEALTHY / ROLLED_BACK_ON_HEALTH_FAILURE receipts across an air "
            "gap via Fountain-QR (with automatic Acoustic-FSK WAV failover), verifies "
            "and persists them in a WAL-mode SQLite anti-replay hash-chained ledger, "
            "updates missingness-aware discounted bandit weights, emits a targeted "
            "epoch+1 remediation manifest for rolled-back OS targets only (Windows, "
            "Linux, Rooted Android), enforces 5 fail-closed adversarial gates, and "
            "exports Prometheus 0.0.4 metrics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cutover_epoch": {"type": "integer", "default": 12, "minimum": 1, "maximum": 1000},
                "revocation_epoch": {"type": "integer", "default": 6, "minimum": 1, "maximum": 1000},
                "initial_device_epoch": {"type": "integer", "default": 11, "minimum": 0, "maximum": 999},
                "target_asn": {"type": "string", "default": "AS197207-MCI"},
                "carrier_plan": {
                    "type": "string",
                    "default": "vaydns-tcp53-fallback+xhttp-dual",
                },
                "simulate_health_failure_os": {
                    "type": "string",
                    "default": "linux",
                    "enum": ["", "android-root", "linux", "windows"],
                },
                "simulate_return_optical_jam": {"type": "boolean", "default": False},
                "threshold": {"type": "integer", "default": 2, "minimum": 1, "maximum": 3},
                "node_id": {"type": "string", "default": "kdn-field-node-01"},
            },
        },
    },
]

V630_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V630_TOOLS_SCHEMA)


async def dispatch_v630_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v630_airgap_receipt_reconciler":
        return None

    from ..router.v630_airgap_receipt_reconciler import (
        run_v630_airgap_receipt_reconciler_async,
    )

    return await run_v630_airgap_receipt_reconciler_async(
        cutover_epoch=int(args.get("cutover_epoch", 12)),
        revocation_epoch=int(args.get("revocation_epoch", 6)),
        initial_device_epoch=int(args.get("initial_device_epoch", 11)),
        target_asn=str(args.get("target_asn", "AS197207-MCI")),
        carrier_plan=str(args.get("carrier_plan", "vaydns-tcp53-fallback+xhttp-dual")),
        simulate_health_failure_os=str(args.get("simulate_health_failure_os", "linux")),
        simulate_return_optical_jam=bool(args.get("simulate_return_optical_jam", False)),
        threshold=int(args.get("threshold", 2)),
        node_id=str(args.get("node_id", "kdn-field-node-01")),
    )


def install_v630_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V630_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v630_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V630_TOOL_NAMES:
                res = await dispatch_v630_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v630_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v630_installed", False):
        async def v630_airgap_receipt_reconciler(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v630_tool("kdn_v630_airgap_receipt_reconciler", kwargs)  # type: ignore[return-value]

        agent_cls.v630_airgap_receipt_reconciler = v630_airgap_receipt_reconciler
        agent_cls._kdn_v630_installed = True


__all__ = [
    "V630_TOOLS_SCHEMA",
    "V630_TOOL_NAMES",
    "dispatch_v630_tool",
    "install_v630_mcp_extensions",
]
