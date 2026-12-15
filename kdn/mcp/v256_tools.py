"""
Project KDN v2.56.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v256_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 76):
  76. `kdn_study_bundle_importer` — Import and cryptographically verify exported
      `.zip` multi-ISP study bundles (`MANIFEST.json` + report SHA-256 + zero-PII),
      merge multi-day runs into a longitudinal drift timeline, and export
      publication-ready TikZ/PGFPlots + SVG figures.
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V256_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_study_bundle_importer",
        "description": (
            "Import and verify SHA-256 MANIFEST.json digests and zero-PII guarantees of "
            "multi-ISP `.zip` study bundles, merge longitudinal snapshots across days/ISPs, "
            "detect censorship regime transitions, and export TikZ/PGFPlots + SVG figures."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["sample_demo", "import_paths", "import_base64"],
                    "default": "sample_demo",
                },
                "zip_paths": {"type": "array", "items": {"type": "string"}},
                "zip_base64": {"type": "string"},
                "filename": {"type": "string", "default": "uploaded_study_bundle.zip"},
                "require_live_evidence": {"type": "boolean", "default": True},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
            },
        },
    },
]

V256_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V256_TOOLS_SCHEMA)


async def dispatch_v256_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_study_bundle_importer":
        return None

    from ..probe.study_bundle_importer import (
        build_sample_longitudinal_zip_bytes,
        build_study_importer_os_plan,
        import_study_zip_paths,
        merge_study_zip_bundles,
    )

    mode = str(args.get("mode", "sample_demo"))
    target_os = str(args.get("target_os", "linux"))
    require_live = bool(args.get("require_live_evidence", True))

    if mode == "import_paths" and args.get("zip_paths"):
        res = import_study_zip_paths(
            [Path(str(p)) for p in args["zip_paths"]],
            require_live_evidence=require_live,
        )
    elif mode == "import_base64" and args.get("zip_base64"):
        raw = base64.b64decode(str(args["zip_base64"]))
        res = merge_study_zip_bundles(
            [(str(args.get("filename", "uploaded_study_bundle.zip")), raw)],
            require_live_evidence=require_live,
        )
    else:
        zbytes, _ = build_sample_longitudinal_zip_bytes()
        res = merge_study_zip_bundles(
            [("kdn_demo_longitudinal_bundle.zip", zbytes)],
            require_live_evidence=False,
        )
        res["demo_notice"] = "Sample longitudinal bundle tagged evidence_type=loopback_demo (not live_isp_measurement)."

    res["os_plan"] = build_study_importer_os_plan(target_os=target_os)
    return res


def install_v256_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V256_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v256_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V256_TOOL_NAMES:
                res = await dispatch_v256_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v256_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v256_installed", False):
        async def study_bundle_importer(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v256_tool("kdn_study_bundle_importer", kwargs)  # type: ignore[return-value]

        agent_cls.study_bundle_importer = study_bundle_importer
        agent_cls._kdn_v256_installed = True


__all__ = [
    "V256_TOOLS_SCHEMA",
    "V256_TOOL_NAMES",
    "dispatch_v256_tool",
    "install_v256_mcp_extensions",
]
