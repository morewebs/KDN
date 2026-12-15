"""
Project KDN v2.58.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v258_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 78):
  78. `kdn_android_study_module` — Build and verify a flashable Magisk/KernelSU
      unattended multi-day ISP field-study collector `.zip` module for Rooted
      Android (`su`) with zero-PII script auditing and MCC/MNC carrier tagging.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V258_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_android_study_module",
        "description": (
            "Build and cryptographically verify a flashable Magisk/KernelSU `.zip` "
            "module for Rooted Android (`su`) that runs unattended multi-day zero-PII "
            "ISP censorship snapshots into `/sdcard/Download/kdn_study_bundles/`."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "isp_label": {"type": "string", "default": "auto"},
                "interval_sec": {"type": "integer", "default": 3600},
                "min_battery_pct": {"type": "integer", "default": 25},
                "max_bundles_retained": {"type": "integer", "default": 48},
                "only_on_cellular": {"type": "boolean", "default": False},
                "dry_run_demo": {"type": "boolean", "default": False},
                "out_zip_path": {"type": "string"},
                "include_zip_base64": {"type": "boolean", "default": False},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "android-root"},
            },
        },
    },
]

V258_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V258_TOOLS_SCHEMA)


async def dispatch_v258_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_android_study_module":
        return None

    from ..platforms.android_study_module import (
        AndroidStudyModuleConfig,
        build_android_study_module_os_plan,
        build_android_study_module_zip,
    )

    cfg = AndroidStudyModuleConfig(
        isp_label=str(args.get("isp_label", "auto")),
        interval_sec=int(args.get("interval_sec", 3600)),
        min_battery_pct=int(args.get("min_battery_pct", 25)),
        max_bundles_retained=int(args.get("max_bundles_retained", 48)),
        only_on_cellular=bool(args.get("only_on_cellular", False)),
        dry_run_demo=bool(args.get("dry_run_demo", False)),
    )
    out_zip = Path(str(args["out_zip_path"])) if args.get("out_zip_path") else None
    res = build_android_study_module_zip(cfg, out_zip_path=out_zip)
    raw_zip = res.pop("_module_zip_bytes", None)
    if bool(args.get("include_zip_base64", False)) and isinstance(raw_zip, (bytes, bytearray)):
        res["module_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_android_study_module_os_plan(target_os=str(args.get("target_os", "android-root")))
    return res


def install_v258_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V258_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v258_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V258_TOOL_NAMES:
                res = await dispatch_v258_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v258_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v258_installed", False):
        async def android_study_module(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v258_tool("kdn_android_study_module", kwargs)  # type: ignore[return-value]

        agent_cls.android_study_module = android_study_module
        agent_cls._kdn_v258_installed = True


__all__ = [
    "V258_TOOLS_SCHEMA",
    "V258_TOOL_NAMES",
    "dispatch_v258_tool",
    "install_v258_mcp_extensions",
]
