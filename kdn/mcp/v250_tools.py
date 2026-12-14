"""
Project KDN v2.50.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v250_tools`)
========================================================

Registers 2 new Local AI MCP tools (bringing total MCP tools to 69):
  68. `kdn_supervised_proxy_daemon` — Live Dual-Protocol (SOCKS5 + HTTP CONNECT)
      Multi-Core Supervised Proxy Daemon with SQLite WAL outcome persistence and
      automatic mid-transfer stall failover.
  69. `kdn_real_binary_interop` — Real-Binary Upstream Interop Harness probing
      installed `xray`, `sing-box`, and `hysteria` binaries with minimal config
      validation and honest interop verdicts.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V250_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_supervised_proxy_daemon",
        "description": (
            "Run or plan the live Multi-Core Supervised Proxy Daemon (dual-protocol "
            "SOCKS5 + HTTP CONNECT) backed by EndpointSupervisor and WAL-mode "
            "SQLiteOutcomeStore with automatic mid-transfer stall failover."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["live_test", "plan"], "default": "live_test"},
                "payload_bytes": {"type": "integer", "default": 8192},
                "target_os": {"type": "string", "enum": ["linux", "windows", "android-root"], "default": "linux"},
                "listen_port": {"type": "integer", "default": 1080},
            },
        },
    },
    {
        "name": "kdn_real_binary_interop",
        "description": (
            "Probe host for real installed xray, sing-box, and hysteria binaries, "
            "validate synthesized configs against real binaries, and report honest "
            "independent_interop vs. binary_not_installed verdicts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "cores": {
                    "type": "array",
                    "items": {"type": "string"},
                    "default": ["xray", "sing-box", "hysteria2", "kdn-dns-fallback"],
                },
            },
        },
    },
]

V250_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V250_TOOLS_SCHEMA)


async def dispatch_v250_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name == "kdn_supervised_proxy_daemon":
        from ..router.supervised_proxy_daemon import (
            build_supervised_daemon_os_plan,
            run_supervised_proxy_daemon_test,
        )

        mode = str(args.get("mode", "live_test"))
        target_os = str(args.get("target_os", "linux"))
        if mode == "plan":
            return {
                "ok": True,
                "os_plan": build_supervised_daemon_os_plan(
                    target_os=target_os,
                    listen_port=int(args.get("listen_port", 1080)),
                ),
            }
        return await run_supervised_proxy_daemon_test(
            payload_bytes=int(args.get("payload_bytes", 8192)),
            target_os=target_os,
        )

    if name == "kdn_real_binary_interop":
        from ..router.supervised_proxy_daemon import RealBinaryInteropHarness

        cores = args.get("cores")
        core_list = [str(c) for c in cores] if isinstance(cores, list) and cores else None
        return RealBinaryInteropHarness().run(cores=core_list)

    return None


def install_v250_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V250_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v250_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V250_TOOL_NAMES:
                res = await dispatch_v250_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v250_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v250_installed", False):
        async def run_supervised_proxy_daemon(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v250_tool("kdn_supervised_proxy_daemon", kwargs)  # type: ignore[return-value]

        async def run_real_binary_interop(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v250_tool("kdn_real_binary_interop", kwargs)  # type: ignore[return-value]

        agent_cls.run_supervised_proxy_daemon = run_supervised_proxy_daemon
        agent_cls.run_real_binary_interop = run_real_binary_interop
        agent_cls._kdn_v250_installed = True


__all__ = [
    "V250_TOOLS_SCHEMA",
    "V250_TOOL_NAMES",
    "dispatch_v250_tool",
    "install_v250_mcp_extensions",
]
