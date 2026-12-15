"""
Project KDN v2.63.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v263_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 83):
  83. `kdn_telemetry_diff` — Diff pre- vs. post-outage Prometheus / incident
      telemetry snapshots and correlate BlackoutAlertEngine alerts with
      per-carrier RTT, DPI fault, and failover regressions.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V263_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_telemetry_diff",
        "description": (
            "Diff pre-outage baseline vs. post-outage incident Prometheus /metrics "
            "or incident timeline snapshots, correlating BlackoutAlertEngine alerts "
            "with per-carrier RTT regressions, DNS sinkhole storms, and failover switches."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["preset_demo", "live_diff"],
                    "default": "preset_demo",
                },
                "preset": {
                    "type": "string",
                    "enum": [
                        "iran-nin-2026-escalation",
                        "cellular-udp-throttle-storm",
                        "multi-vector-dpi-middlebox",
                    ],
                    "default": "iran-nin-2026-escalation",
                },
                "baseline_prometheus": {"type": "string"},
                "incident_prometheus": {"type": "string"},
                "rtt_regression_pct": {"type": "number", "default": 25.0},
                "rtt_severe_pct": {"type": "number", "default": 75.0},
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
            },
        },
    },
]

V263_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V263_TOOLS_SCHEMA)


async def dispatch_v263_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_telemetry_diff":
        return None

    from ..gui.telemetry_diff import diff_telemetry_snapshots, run_preset_telemetry_diff

    mode = str(args.get("mode", "preset_demo")).strip().lower()
    target_os = str(args.get("target_os", "linux")).strip().lower()
    rtt_regression_pct = float(args.get("rtt_regression_pct", 25.0))
    rtt_severe_pct = float(args.get("rtt_severe_pct", 75.0))

    if mode == "live_diff" or ("baseline_prometheus" in args and "incident_prometheus" in args):
        return diff_telemetry_snapshots(
            args["baseline_prometheus"],
            args["incident_prometheus"],
            rtt_regression_pct=rtt_regression_pct,
            rtt_severe_pct=rtt_severe_pct,
            evidence_type="live_telemetry_diff",
            target_os=target_os,
        )

    return run_preset_telemetry_diff(
        preset=str(args.get("preset", "iran-nin-2026-escalation")).strip().lower(),
        rtt_regression_pct=rtt_regression_pct,
        rtt_severe_pct=rtt_severe_pct,
        target_os=target_os,
    )


def install_v263_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V263_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v263_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V263_TOOL_NAMES:
                res = await dispatch_v263_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v263_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v263_installed", False):
        async def telemetry_diff(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v263_tool("kdn_telemetry_diff", kwargs)  # type: ignore[return-value]

        agent_cls.telemetry_diff = telemetry_diff
        agent_cls._kdn_v263_installed = True


__all__ = [
    "V263_TOOLS_SCHEMA",
    "V263_TOOL_NAMES",
    "dispatch_v263_tool",
    "install_v263_mcp_extensions",
]
