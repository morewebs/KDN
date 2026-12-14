"""
Project KDN v2.52.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v252_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 72):
  72. `kdn_supervised_launch` — Config-Driven Supervised Runtime Launcher,
      profile readiness auditor, live crash-failover self-test, and zero-PII
      field-study summary exporter.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V252_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_supervised_launch",
        "description": (
            "Audit, plan, or live-verify the config-driven Multi-Core Supervised "
            "Runtime Launcher (`kdn up-supervised`) chaining diverse upstream SOCKS5 "
            "cores into MultiCoreSupervisedProxyDaemon with WAL-mode SQLite persistence "
            "and zero-PII field-study summary export."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["selftest", "plan", "audit"], "default": "selftest"},
                "profile_path": {"type": "string"},
                "payload_bytes": {"type": "integer", "default": 8192},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "listen_port": {"type": "integer", "default": 1080},
                "asn": {"type": "string", "default": "AS197207"},
                "isp_label": {"type": "string", "default": "loopback-lab"},
            },
        },
    },
]

V252_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V252_TOOLS_SCHEMA)


async def dispatch_v252_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name == "kdn_supervised_launch":
        from ..router.supervised_launcher import (
            SupervisedRuntimeProfile,
            audit_profile_readiness,
            build_supervised_launcher_os_plan,
            run_supervised_launch_selftest,
        )

        mode = str(args.get("mode", "selftest"))
        target_os = str(args.get("target_os", "linux"))
        listen_port = int(args.get("listen_port", 1080))
        profile_path = args.get("profile_path")

        if mode in ("plan", "audit"):
            profile = (
                SupervisedRuntimeProfile.from_json_file(Path(profile_path))
                if profile_path
                else SupervisedRuntimeProfile.default_profile(target_os=target_os, listen_port=listen_port)
            )
            return {
                "ok": True,
                "profile": profile.to_dict(),
                "readiness": audit_profile_readiness(profile),
                "os_plan": build_supervised_launcher_os_plan(
                    target_os=target_os,
                    listen_port=listen_port,
                    profile_path=str(profile_path or "kdn_profile.json"),
                ),
            }

        return await run_supervised_launch_selftest(
            payload_bytes=int(args.get("payload_bytes", 8192)),
            target_os=target_os,
            asn=str(args.get("asn", "AS197207")),
            isp_label=str(args.get("isp_label", "loopback-lab")),
        )

    return None


def install_v252_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V252_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v252_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V252_TOOL_NAMES:
                res = await dispatch_v252_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v252_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v252_installed", False):
        async def launch_supervised_runtime(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v252_tool("kdn_supervised_launch", kwargs)  # type: ignore[return-value]

        agent_cls.launch_supervised_runtime = launch_supervised_runtime
        agent_cls._kdn_v252_installed = True


__all__ = [
    "V252_TOOLS_SCHEMA",
    "V252_TOOL_NAMES",
    "dispatch_v252_tool",
    "install_v252_mcp_extensions",
]
