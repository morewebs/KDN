"""
Project KDN v2.55.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v255_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 75):
  75. `kdn_field_study_runner` — Orchestrate sanitized multi-ISP field studies
      (plan, loopback selftest, PII leak audit, or deterministic ZIP study bundle export)
      across Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V255_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_field_study_runner",
        "description": (
            "Orchestrate sanitized multi-ISP field studies across Windows, Linux, and "
            "Rooted Android (su): generate OS execution plans, run offline-safe loopback "
            "selftests, audit reports for accidental PII leaks, or export deterministic "
            "SHA-256-verified ZIP study bundles (JSON + LaTeX + Markdown + MANIFEST.json)."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["plan", "selftest", "pii_audit", "export_bundle"],
                    "default": "selftest",
                },
                "isp_label": {"type": "string", "default": "loopback-lab"},
                "run_tag": {"type": "string", "default": "selftest"},
                "reports_dir": {"type": "string"},
                "reports": {"type": "array", "items": {"type": "object"}},
                "report": {"type": "object"},
                "out_zip_path": {"type": "string"},
                "require_live_evidence": {"type": "boolean", "default": True},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "rounds": {"type": "integer", "default": 3},
            },
        },
    },
]

V255_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V255_TOOLS_SCHEMA)


async def dispatch_v255_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_field_study_runner":
        return None

    from ..probe.field_study_orchestrator import (
        audit_report_pii,
        build_field_study_os_plan,
        export_sanitized_study_zip,
        load_reports_from_dir,
        run_field_study_selftest,
    )
    from ..probe.isp_report_comparator import build_sample_multi_isp_bundle

    mode = str(args.get("mode", "selftest"))
    target_os = str(args.get("target_os", "linux"))
    isp_label = str(args.get("isp_label", "loopback-lab"))
    run_tag = str(args.get("run_tag", "selftest"))

    if mode == "plan":
        return {
            "ok": True,
            "mode": "plan",
            "os_plan": build_field_study_os_plan(
                target_os=target_os,
                isp_label=isp_label,
                run_tag=run_tag,
                rounds=int(args.get("rounds", 3)),
            ),
        }

    if mode == "pii_audit":
        return {
            "ok": True,
            "mode": "pii_audit",
            "pii_audit": audit_report_pii(args.get("report") or {}),
        }

    if mode == "export_bundle":
        require_live = bool(args.get("require_live_evidence", True))
        if args.get("reports_dir"):
            reports, _ = load_reports_from_dir(Path(str(args["reports_dir"])))
        elif args.get("reports"):
            reports = list(args["reports"])
        else:
            reports = build_sample_multi_isp_bundle()
            require_live = False
        out_zip = Path(str(args["out_zip_path"])) if args.get("out_zip_path") else None
        _, summary = export_sanitized_study_zip(
            reports=reports,
            out_zip_path=out_zip,
            require_live_evidence=require_live,
        )
        summary["os_plan"] = build_field_study_os_plan(target_os=target_os, isp_label=isp_label, run_tag=run_tag)
        return summary

    return await run_field_study_selftest(
        isp_label=isp_label,
        run_tag=run_tag,
        target_os=target_os,
    )


def install_v255_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V255_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v255_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V255_TOOL_NAMES:
                res = await dispatch_v255_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v255_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v255_installed", False):
        async def field_study_runner(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v255_tool("kdn_field_study_runner", kwargs)  # type: ignore[return-value]

        agent_cls.field_study_runner = field_study_runner
        agent_cls._kdn_v255_installed = True


__all__ = [
    "V255_TOOLS_SCHEMA",
    "V255_TOOL_NAMES",
    "dispatch_v255_tool",
    "install_v255_mcp_extensions",
]
