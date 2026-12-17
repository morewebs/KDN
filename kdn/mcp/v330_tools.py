"""
Project KDN v3.3.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v330_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 123):
  123. `kdn_v330_ab_port_prefix` — Runs a BeePass-style live loopback A/B
       censorship experiment across (port, obfuscation-prefix) arms with
       Outline <=16B AEAD salt-collision validation, Wilson 95% lower-bound
       ranking, and Windows/Linux/Rooted-Android (`su`) deployment synthesis.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V330_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v330_ab_port_prefix",
        "description": (
            "Run a BeePass-style live loopback A/B Port & Obfuscation-Prefix "
            "censorship prober across Iran protocol-whitelist, border-node "
            "port-throttle, and Russia TSPU entropy regimes, enforcing Outline "
            "<=16B prefix safety and synthesizing Windows, Linux, and Rooted "
            "Android (su) deployment commands."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "regime": {
                    "type": "string",
                    "enum": [
                        "iran-protocol-whitelist-2026",
                        "iran-border-node-port-throttle",
                        "russia-tspu-entropy-prefix-filter",
                    ],
                    "default": "iran-protocol-whitelist-2026",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "trials_per_arm": {
                    "type": "integer",
                    "default": 4,
                },
            },
        },
    },
]

V330_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V330_TOOLS_SCHEMA)


async def dispatch_v330_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v330_ab_port_prefix":
        return None

    from ..probe.v330_ab_port_prefix_prober import (
        run_v330_ab_port_prefix_prober_async,
    )

    return await run_v330_ab_port_prefix_prober_async(
        regime=str(args.get("regime", "iran-protocol-whitelist-2026")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        trials_per_arm=int(args.get("trials_per_arm", 4)),
    )


def install_v330_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V330_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v330_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V330_TOOL_NAMES:
                res = await dispatch_v330_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v330_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v330_installed", False):
        async def v330_ab_port_prefix(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v330_tool("kdn_v330_ab_port_prefix", kwargs)  # type: ignore[return-value]

        agent_cls.v330_ab_port_prefix = v330_ab_port_prefix
        agent_cls._kdn_v330_installed = True


__all__ = [
    "V330_TOOLS_SCHEMA",
    "V330_TOOL_NAMES",
    "dispatch_v330_tool",
    "install_v330_mcp_extensions",
]
