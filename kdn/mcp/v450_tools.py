"""
Project KDN v4.5.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v450_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 135):
  135. `kdn_v450_fleet_ledger_store` — Persists multi-round Ed25519 fleet
       quorum rounds into a WAL-mode sequential SHA-256 hash-chained SQLite
       store across Windows, Linux, and Rooted Android (`su`), detects
       longitudinal per-ASN and per-OS pass-rate drift, exports & verifies an
       Ed25519-signed fleet ledger bundle, renders Prometheus 0.0.4 drift
       metrics, and streams MCP 2026-07-28 `notifications/progress` SSE frames
       during multi-node autonomous remediation.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V450_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v450_fleet_ledger_store",
        "description": (
            "Persist multi-round cross-host Ed25519 fleet quorum rounds into a "
            "WAL-mode sequential SHA-256 hash-chained SQLite store across Windows, "
            "Linux, and Rooted Android (su), detect longitudinal per-ASN / per-OS "
            "drift, verify an Ed25519-signed fleet ledger bundle, emit Prometheus "
            "0.0.4 metrics, and stream MCP 2026-07-28 SSE remediation progress."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "backend": {
                    "type": "string",
                    "enum": ["ollama", "vllm", "llamacpp"],
                    "default": "ollama",
                },
                "model": {"type": "string"},
                "endpoint": {"type": "string"},
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-phased-nin-blackout-drill",
                        "russia-tspu-pq-dpi-drill",
                        "cellular-udp-throttle-sni-lockdown-drill",
                        "total-rf-airgap-mesh-drill",
                    ],
                    "default": "iran-phased-nin-blackout-drill",
                },
                "rounds": {"type": "integer", "default": 3, "minimum": 2, "maximum": 5},
                "ledger_path": {"type": "string", "default": ":memory:"},
                "simulate_asn_drift": {"type": "boolean", "default": True},
                "include_rogue_node": {"type": "boolean", "default": True},
                "auto_remediate": {"type": "boolean", "default": True},
                "max_turns": {"type": "integer", "default": 4, "minimum": 1, "maximum": 8},
                "progress_token": {"type": "string", "default": "kdn-v450-fleet-sse-1"},
                "live_probe": {"type": "boolean", "default": False},
                "allow_lan": {"type": "boolean", "default": False},
            },
        },
    },
]

V450_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V450_TOOLS_SCHEMA)


async def dispatch_v450_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v450_fleet_ledger_store":
        return None

    from .v450_fleet_ledger_store_sse import run_v450_fleet_ledger_store_async

    return await run_v450_fleet_ledger_store_async(
        backend=str(args.get("backend", "ollama")).strip().lower(),
        model=args.get("model"),
        endpoint=args.get("endpoint"),
        scenario=str(args.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        rounds=int(args.get("rounds", 3)),
        ledger_path=str(args.get("ledger_path", ":memory:")),
        simulate_asn_drift=bool(args.get("simulate_asn_drift", True)),
        include_rogue_node=bool(args.get("include_rogue_node", True)),
        auto_remediate=bool(args.get("auto_remediate", True)),
        max_turns=int(args.get("max_turns", 4)),
        progress_token=args.get("progress_token", "kdn-v450-fleet-sse-1"),
        live_probe=bool(args.get("live_probe", False)),
        allow_lan=bool(args.get("allow_lan", False)),
    )


def install_v450_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V450_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v450_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V450_TOOL_NAMES:
                res = await dispatch_v450_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v450_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v450_installed", False):
        async def v450_fleet_ledger_store(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v450_tool("kdn_v450_fleet_ledger_store", kwargs)  # type: ignore[return-value]

        agent_cls.v450_fleet_ledger_store = v450_fleet_ledger_store
        agent_cls._kdn_v450_installed = True


__all__ = [
    "V450_TOOLS_SCHEMA",
    "V450_TOOL_NAMES",
    "dispatch_v450_tool",
    "install_v450_mcp_extensions",
]
