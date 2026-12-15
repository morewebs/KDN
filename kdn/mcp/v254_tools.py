"""
Project KDN v2.54.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v254_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 74):
  74. `kdn_compare_isp_reports` — Verify SHA-256 integrity of sanitized multi-ISP
      field reports, replay empirical transport traces, and synthesize LaTeX +
      Markdown paper comparison tables (or run the background-bandit launcher selftest).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V254_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_compare_isp_reports",
        "description": (
            "Verify SHA-256 integrity of sanitized multi-ISP field reports, compare "
            "cross-ISP DPI/DNS/QUIC metrics and empirical bandit policies, and export "
            "Markdown + LaTeX tables; or run the live background-bandit launcher selftest."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["sample_demo", "compare_dir", "compare_inline", "bg_bandit_selftest"],
                    "default": "sample_demo",
                },
                "reports_dir": {"type": "string"},
                "reports": {"type": "array", "items": {"type": "object"}},
                "require_live_evidence": {"type": "boolean", "default": True},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "algorithm": {"type": "string", "enum": ["discounted_ucb", "discounted_thompson"], "default": "discounted_ucb"},
            },
        },
    },
]

V254_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V254_TOOLS_SCHEMA)


async def dispatch_v254_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name == "kdn_compare_isp_reports":
        mode = str(args.get("mode", "sample_demo"))
        target_os = str(args.get("target_os", "linux"))

        if mode == "bg_bandit_selftest":
            from ..router.supervised_launcher import run_supervised_bandit_background_selftest

            return await run_supervised_bandit_background_selftest(
                target_os=target_os,
                bandit_algorithm=str(args.get("algorithm", "discounted_ucb")),
            )

        from ..probe.isp_report_comparator import (
            build_isp_comparator_os_plan,
            build_sample_multi_isp_bundle,
            compare_isp_reports,
            compare_isp_reports_dir,
        )

        require_live = bool(args.get("require_live_evidence", True))
        if mode == "compare_dir" and args.get("reports_dir"):
            res = compare_isp_reports_dir(Path(str(args["reports_dir"])), require_live_evidence=require_live)
        elif mode == "compare_inline":
            res = compare_isp_reports(list(args.get("reports") or []), require_live_evidence=require_live)
        else:
            res = compare_isp_reports(build_sample_multi_isp_bundle(), require_live_evidence=False)
            res["demo_notice"] = "Sample bundle tagged evidence_type=loopback_demo (not live_isp_measurement)."
        res["os_plan"] = build_isp_comparator_os_plan(target_os=target_os)
        return res

    return None


def install_v254_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V254_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v254_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V254_TOOL_NAMES:
                res = await dispatch_v254_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v254_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v254_installed", False):
        async def compare_isp_reports(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v254_tool("kdn_compare_isp_reports", kwargs)  # type: ignore[return-value]

        agent_cls.compare_isp_reports = compare_isp_reports
        agent_cls._kdn_v254_installed = True


__all__ = [
    "V254_TOOLS_SCHEMA",
    "V254_TOOL_NAMES",
    "dispatch_v254_tool",
    "install_v254_mcp_extensions",
]
