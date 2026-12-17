"""
Project KDN v3.7.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v370_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 127):
  127. `kdn_v370_canary_fleet_telemetry` — Aggregates privacy-sanitized
       `last_canary.json` and `last_mesh_handoff.json` watchdog reports across
       Windows, Linux, and Rooted Android nodes, computes cross-ASN blackout
       quorum severity, maintains rolling alert history, and exports
       Prometheus 0.0.4 + OpenTelemetry OTLP/JSON alerting payloads.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V370_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v370_canary_fleet_telemetry",
        "description": (
            "Aggregate cross-platform pre-blackout canary watchdog telemetry "
            "(Windows, Linux, Rooted Android) with OONI v1.8.0 /24 IP & PII "
            "sanitization, cross-ASN blackout quorum correlation, rolling alert "
            "history, and Prometheus 0.0.4 + OpenTelemetry OTLP/JSON alert export."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile": {
                    "type": "string",
                    "enum": [
                        "iran-multi-asn-cascade",
                        "localized-mobile-evening-throttle",
                        "nominal-baseline",
                    ],
                    "default": "iran-multi-asn-cascade",
                },
                "fleet_reports": {
                    "type": "array",
                    "description": "Optional list of raw node watchdog reports (last_canary + last_mesh_handoff).",
                    "items": {"type": "object"},
                },
                "quorum_threshold": {
                    "type": "number",
                    "default": 0.5,
                },
                "battery_alert_pct": {
                    "type": "integer",
                    "default": 20,
                },
                "run_live_canary_probe": {
                    "type": "boolean",
                    "default": True,
                },
                "record_history": {
                    "type": "boolean",
                    "default": True,
                },
            },
        },
    },
]

V370_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V370_TOOLS_SCHEMA)


async def dispatch_v370_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v370_canary_fleet_telemetry":
        return None

    from ..gui.v370_canary_fleet_telemetry import (
        run_v370_canary_fleet_telemetry_async,
    )

    return await run_v370_canary_fleet_telemetry_async(
        profile=str(args.get("profile", "iran-multi-asn-cascade")).strip(),
        fleet_reports=args.get("fleet_reports"),
        quorum_threshold=float(args.get("quorum_threshold", 0.5)),
        battery_alert_pct=int(args.get("battery_alert_pct", 20)),
        run_live_canary_probe=bool(args.get("run_live_canary_probe", True)),
        record_history=bool(args.get("record_history", True)),
    )


def install_v370_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V370_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v370_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V370_TOOL_NAMES:
                res = await dispatch_v370_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v370_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v370_installed", False):
        async def v370_canary_fleet_telemetry(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v370_tool("kdn_v370_canary_fleet_telemetry", kwargs)  # type: ignore[return-value]

        agent_cls.v370_canary_fleet_telemetry = v370_canary_fleet_telemetry
        agent_cls._kdn_v370_installed = True


__all__ = [
    "V370_TOOLS_SCHEMA",
    "V370_TOOL_NAMES",
    "dispatch_v370_tool",
    "install_v370_mcp_extensions",
]
