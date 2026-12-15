"""
Project KDN v2.61.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v261_tools`)
========================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 81):
  81. `kdn_dns_resolver_profiler` — Score and rank DNS resolvers (UDP/53, DoT,
      DoH, DoQ) for Chinvat / VayDNS covert DNS tunneling, quarantining poisoned
      sinkhole resolvers and compiling optimal weighted multiplex pool parameters.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


V261_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_dns_resolver_profiler",
        "description": (
            "Profile and rank candidate DNS resolvers (UDP/53, DoT, DoH, DoQ) for "
            "Chinvat / VayDNS blackout tunneling: detects censor sinkhole poisoning, "
            "scores EDNS0 payload size, QTYPE survival (TXT/CNAME/AAAA/NULL), RTT, "
            "and burst QPS, and compiles a weighted multiplex pool."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "mode": {"type": "string", "enum": ["sample_demo", "profile"], "default": "sample_demo"},
                "samples": {"type": "array", "items": {"type": "object"}},
                "samples_json_path": {"type": "string"},
                "evidence_type": {"type": "string", "default": "live_isp_measurement"},
                "target_os": {"type": "string", "enum": ["windows", "linux", "android-root"], "default": "linux"},
                "max_primary_pool": {"type": "integer", "default": 3},
            },
        },
    },
]

V261_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V261_TOOLS_SCHEMA)


async def dispatch_v261_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_dns_resolver_profiler":
        return None

    from ..probe.dns_resolver_profiler import (
        build_sample_blackout_resolver_fleet,
        parse_resolver_samples_payload,
        profile_dns_resolver_fleet,
    )

    mode = str(args.get("mode", "sample_demo")).strip().lower()
    target_os = str(args.get("target_os", "linux")).strip().lower()
    max_primary_pool = int(args.get("max_primary_pool", 3))

    if mode == "sample_demo":
        samples = build_sample_blackout_resolver_fleet()
        evidence_type = "loopback_resolver_simulation"
    else:
        raw_list = args.get("samples")
        if not raw_list and args.get("samples_json_path"):
            p = Path(str(args["samples_json_path"]))
            raw_list = json.loads(p.read_text(encoding="utf-8"))
        samples = parse_resolver_samples_payload(raw_list or [])
        evidence_type = str(args.get("evidence_type", "live_isp_measurement"))

    return profile_dns_resolver_fleet(
        samples,
        evidence_type=evidence_type,
        target_os=target_os,
        max_primary_pool=max_primary_pool,
    )


def install_v261_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V261_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v261_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V261_TOOL_NAMES:
                res = await dispatch_v261_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v261_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v261_installed", False):
        async def dns_resolver_profiler(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v261_tool("kdn_dns_resolver_profiler", kwargs)  # type: ignore[return-value]

        agent_cls.dns_resolver_profiler = dns_resolver_profiler
        agent_cls._kdn_v261_installed = True


__all__ = [
    "V261_TOOLS_SCHEMA",
    "V261_TOOL_NAMES",
    "dispatch_v261_tool",
    "install_v261_mcp_extensions",
]
