"""
Project KDN v2.59.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v259_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 79):
  79. `kdn_host_study_service` — Build and cryptographically verify an
      unattended multi-day zero-PII ISP field-study collector `.zip` bundle
      for Linux (`systemd` service + timer) or Windows (Task Scheduler XML +
      PowerShell scripts).
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V259_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_host_study_service",
        "description": (
            "Build and cryptographically verify an unattended multi-day zero-PII "
            "ISP field-study collector `.zip` bundle for Linux (hardened systemd "
            "service + timer with RandomizedDelaySec jitter) or Windows (Task "
            "Scheduler 1.2 XML + PowerShell collector/installer scripts)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "target_os": {"type": "string", "enum": ["linux", "windows"], "default": "linux"},
                "isp_label": {"type": "string", "default": "isp-field"},
                "interval_sec": {"type": "integer", "default": 3600},
                "randomized_delay_sec": {"type": "integer", "default": 180},
                "max_bundles_retained": {"type": "integer", "default": 48},
                "output_dir": {"type": "string", "default": ""},
                "kdn_python_bin": {"type": "string", "default": ""},
                "service_name": {"type": "string", "default": "kdn-field-study"},
                "require_default_route": {"type": "boolean", "default": True},
                "disallow_on_battery": {"type": "boolean", "default": False},
                "dry_run_demo": {"type": "boolean", "default": False},
                "out_zip_path": {"type": "string"},
                "include_zip_base64": {"type": "boolean", "default": False},
            },
        },
    },
]

V259_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V259_TOOLS_SCHEMA)


async def dispatch_v259_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_host_study_service":
        return None

    from ..platforms.host_study_service import (
        HostStudyServiceConfig,
        build_host_study_service_bundle,
        build_host_study_service_os_plan,
    )

    cfg = HostStudyServiceConfig(
        target_os=str(args.get("target_os", "linux")),
        isp_label=str(args.get("isp_label", "isp-field")),
        interval_sec=int(args.get("interval_sec", 3600)),
        randomized_delay_sec=int(args.get("randomized_delay_sec", 180)),
        max_bundles_retained=int(args.get("max_bundles_retained", 48)),
        output_dir=str(args.get("output_dir", "")),
        kdn_python_bin=str(args.get("kdn_python_bin", "")),
        service_name=str(args.get("service_name", "kdn-field-study")),
        require_default_route=bool(args.get("require_default_route", True)),
        disallow_on_battery=bool(args.get("disallow_on_battery", False)),
        dry_run_demo=bool(args.get("dry_run_demo", False)),
    )
    out_zip = Path(str(args["out_zip_path"])) if args.get("out_zip_path") else None
    res = build_host_study_service_bundle(cfg, out_zip_path=out_zip)
    raw_zip = res.pop("_bundle_zip_bytes", None)
    if bool(args.get("include_zip_base64", False)) and isinstance(raw_zip, (bytes, bytearray)):
        res["bundle_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_host_study_service_os_plan(
        target_os=res["target_os"],
        service_name=res["service_name"],
    )
    return res


def install_v259_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V259_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v259_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V259_TOOL_NAMES:
                res = await dispatch_v259_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v259_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v259_installed", False):
        async def host_study_service(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v259_tool("kdn_host_study_service", kwargs)  # type: ignore[return-value]

        agent_cls.host_study_service = host_study_service
        agent_cls._kdn_v259_installed = True


__all__ = [
    "V259_TOOLS_SCHEMA",
    "V259_TOOL_NAMES",
    "dispatch_v259_tool",
    "install_v259_mcp_extensions",
]
