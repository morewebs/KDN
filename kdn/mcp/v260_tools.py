"""
Project KDN v2.60.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v260_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 80):
  80. `kdn_study_fleet_merger` — Verify, deduplicate, and correlate study ZIP
      bundles across Windows, Linux, and Rooted Android hosts to separate
      ISP-wide censorship events from local host anomalies and emit a unified
      `kdn paper-build`-compatible `.zip` sealed with `FLEET_MANIFEST.json`.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V260_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_study_fleet_merger",
        "description": (
            "Ingest and cryptographically verify multiple sanitized study `.zip` "
            "bundles collected across Windows, Linux, and Rooted Android hosts, "
            "correlate concurrent ISP time windows to distinguish ISP-wide "
            "censorship from local host anomalies, and emit a unified "
            "`kdn paper-build`-compatible `.zip` sealed with `FLEET_MANIFEST.json`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["merge", "sample_demo"], "default": "sample_demo"},
                "zip_paths": {"type": "array", "items": {"type": "string"}},
                "require_live_evidence": {"type": "boolean", "default": True},
                "window_minutes": {"type": "integer", "default": 60},
                "anomaly_spread_pct": {"type": "number", "default": 35.0},
                "out_zip_path": {"type": "string"},
                "include_zip_base64": {"type": "boolean", "default": False},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
            },
        },
    },
]

V260_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V260_TOOLS_SCHEMA)


async def dispatch_v260_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_study_fleet_merger":
        return None

    from ..probe.study_fleet_merger import (
        build_fleet_merger_os_plan,
        build_sample_fleet_demo_zips,
        merge_study_fleet_zips,
    )

    mode = str(args.get("mode", "sample_demo")).strip().lower()
    if mode == "sample_demo":
        zip_items = build_sample_fleet_demo_zips()
        require_live = False
    else:
        require_live = bool(args.get("require_live_evidence", True))
        zip_items = []
        for raw_p in args.get("zip_paths") or []:
            p = Path(str(raw_p))
            if p.is_file():
                zip_items.append((p.name, p.read_bytes()))

    out_zip = Path(str(args["out_zip_path"])) if args.get("out_zip_path") else None
    res = merge_study_fleet_zips(
        zip_items,
        require_live_evidence=require_live,
        window_minutes=int(args.get("window_minutes", 60)),
        anomaly_spread_pct=float(args.get("anomaly_spread_pct", 35.0)),
        out_zip_path=out_zip,
    )
    raw_zip = res.pop("_merged_zip_bytes", None)
    if bool(args.get("include_zip_base64", False)) and isinstance(raw_zip, (bytes, bytearray)):
        res["merged_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_fleet_merger_os_plan(target_os=str(args.get("target_os", "linux")))
    return res


def install_v260_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V260_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v260_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V260_TOOL_NAMES:
                res = await dispatch_v260_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v260_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v260_installed", False):
        async def study_fleet_merger(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v260_tool("kdn_study_fleet_merger", kwargs)  # type: ignore[return-value]

        agent_cls.study_fleet_merger = study_fleet_merger
        agent_cls._kdn_v260_installed = True


__all__ = [
    "V260_TOOLS_SCHEMA",
    "V260_TOOL_NAMES",
    "dispatch_v260_tool",
    "install_v260_mcp_extensions",
]
