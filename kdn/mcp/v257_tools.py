"""
Project KDN v2.57.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v257_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 77):
  77. `kdn_paper_artifact_compiler` — Compile verified multi-ISP `.zip` study
      bundles and the 4-phase CRN bandit drift benchmark into a provenance-sealed
      LaTeX/Markdown evaluation artifact package (`evaluation_section.tex`,
      `bandit_drift_table.tex`, `multi_isp_table.tex`, `longitudinal_timeline.tex`,
      `evaluation_summary.md`, `PROVENANCE.json`).
"""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V257_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_paper_artifact_compiler",
        "description": (
            "Compile cryptographically verified multi-ISP `.zip` study bundles together "
            "with the deterministic 4-phase CRN bandit drift benchmark into ready-to-submit "
            "LaTeX/Markdown paper evaluation artifacts with SHA-256 PROVENANCE.json."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["sample_demo", "compile_paths", "compile_base64"],
                    "default": "sample_demo",
                },
                "zip_paths": {"type": "array", "items": {"type": "string"}},
                "zip_base64": {"type": "string"},
                "filename": {"type": "string", "default": "uploaded_study_bundle.zip"},
                "require_live_evidence": {"type": "boolean", "default": True},
                "paper_venue": {"type": "string", "enum": ["foci", "pets", "usenix"], "default": "foci"},
                "steps_per_phase": {"type": "integer", "default": 50},
                "seed": {"type": "integer", "default": 2026},
                "gamma": {"type": "number", "default": 0.92},
                "include_zip_base64": {"type": "boolean", "default": False},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
            },
        },
    },
]

V257_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V257_TOOLS_SCHEMA)


async def dispatch_v257_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_paper_artifact_compiler":
        return None

    from ..probe.paper_artifact_compiler import (
        build_paper_compiler_os_plan,
        compile_paper_artifacts,
    )

    mode = str(args.get("mode", "sample_demo"))
    target_os = str(args.get("target_os", "linux"))
    require_live = bool(args.get("require_live_evidence", True))
    paper_venue = str(args.get("paper_venue", "foci"))
    steps_per_phase = int(args.get("steps_per_phase", 50))
    seed = int(args.get("seed", 2026))
    gamma = float(args.get("gamma", 0.92))
    include_zip_base64 = bool(args.get("include_zip_base64", False))

    zip_paths = None
    zip_blobs = None
    if mode == "compile_paths" and args.get("zip_paths"):
        zip_paths = [Path(str(p)) for p in args["zip_paths"]]
    elif mode == "compile_base64" and args.get("zip_base64"):
        raw = base64.b64decode(str(args["zip_base64"]))
        zip_blobs = [(str(args.get("filename", "uploaded_study_bundle.zip")), raw)]

    res = compile_paper_artifacts(
        mode="compile" if (zip_paths or zip_blobs) else "sample_demo",
        zip_paths=zip_paths,
        zip_blobs=zip_blobs,
        require_live_evidence=require_live,
        steps_per_phase=steps_per_phase,
        seed=seed,
        gamma=gamma,
        paper_venue=paper_venue,
    )
    raw_zip = res.pop("_paper_zip_bytes", None)
    if include_zip_base64 and isinstance(raw_zip, (bytes, bytearray)):
        res["paper_zip_base64"] = base64.b64encode(bytes(raw_zip)).decode("ascii")
    res["os_plan"] = build_paper_compiler_os_plan(target_os=target_os)
    return res


def install_v257_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V257_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v257_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V257_TOOL_NAMES:
                res = await dispatch_v257_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v257_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v257_installed", False):
        async def paper_artifact_compiler(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v257_tool("kdn_paper_artifact_compiler", kwargs)  # type: ignore[return-value]

        agent_cls.paper_artifact_compiler = paper_artifact_compiler
        agent_cls._kdn_v257_installed = True


__all__ = [
    "V257_TOOLS_SCHEMA",
    "V257_TOOL_NAMES",
    "dispatch_v257_tool",
    "install_v257_mcp_extensions",
]
