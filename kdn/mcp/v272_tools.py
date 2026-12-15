"""
Project KDN v2.72.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v272_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 92):
  92. `kdn_chaos_sla_audit` — Offline Censorship Chaos & Multi-Fault Resilience
      SLA Auditor cross-validating `chaos_harness` MTTR/fault-injection gates,
      `triage_playbook` alert-storm correlation, HMAC-SHA256 signature & tamper
      rejection, graduated autonomy guardrails (`dry_run`/`supervised`), and
      Windows/Linux/Rooted Android (`su`) rollback parity.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V272_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_chaos_sla_audit",
        "description": (
            "Audit Censorship Chaos Harness MTTR/SLA & fail-closed fault-injection gates, "
            "alert-storm root-cause triage correlation, HMAC-SHA256 playbook tamper rejection, "
            "graduated autonomy guardrails (dry_run/supervised), and Windows/Linux/Rooted Android rollback parity offline."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "suite": {
                    "type": "string",
                    "enum": [
                        "iran-2026-stealth-blackout",
                        "total-dpi-protocol-sabotage",
                        "mobile-android-root-blackout",
                        "full-stack-ci-regression",
                        "asymmetric-cdn-and-tls-in-tls-dpi",
                        "active-probe-and-tls-downgrade-shadowtls",
                        "dns-only-rr-block-and-udp53-blackout",
                    ],
                    "default": "iran-2026-stealth-blackout",
                },
                "triage_preset": {
                    "type": "string",
                    "enum": [
                        "iran-nin-2026-escalation",
                        "cellular-udp-throttle-storm",
                        "multi-vector-dpi-middlebox",
                        "regional-isp-sni-whitelist-lockdown",
                        "asymmetric-cdn-upload-throttle-and-tls-dpi",
                        "active-probe-tls-downgrade-mitm",
                        "dns-only-rr-block-and-udp53-blackout",
                    ],
                    "default": "iran-nin-2026-escalation",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "sla_min_score": {
                    "type": "number",
                    "minimum": 10.0,
                    "maximum": 100.0,
                    "default": 90.0,
                },
                "max_mttr_ms": {
                    "type": "number",
                    "minimum": 50.0,
                    "default": 15000.0,
                },
            },
        },
    },
]

V272_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V272_TOOLS_SCHEMA)


async def dispatch_v272_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_chaos_sla_audit":
        return None

    from ..probe.chaos_sla_auditor import audit_chaos_sla_suite_async

    return await audit_chaos_sla_suite_async(
        suite=str(args.get("suite", "iran-2026-stealth-blackout")).strip(),
        triage_preset=str(args.get("triage_preset", "iran-nin-2026-escalation")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        sla_min_score=float(args.get("sla_min_score", 90.0)),
        max_mttr_ms=float(args.get("max_mttr_ms", 15000.0)),
    )


def install_v272_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V272_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v272_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V272_TOOL_NAMES:
                res = await dispatch_v272_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v272_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v272_installed", False):
        async def chaos_sla_audit(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v272_tool("kdn_chaos_sla_audit", kwargs)  # type: ignore[return-value]

        agent_cls.chaos_sla_audit = chaos_sla_audit
        agent_cls._kdn_v272_installed = True


__all__ = [
    "V272_TOOLS_SCHEMA",
    "V272_TOOL_NAMES",
    "dispatch_v272_tool",
    "install_v272_mcp_extensions",
]
