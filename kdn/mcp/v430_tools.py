"""
Project KDN v4.3.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v430_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 133):
  133. `kdn_v430_multiturn_ledger_bundle` — Executes the bounded multi-turn
       local-LLM autonomous recovery loop (Ollama `/api/chat` & vLLM/llama.cpp
       `/v1/chat/completions`) with tool-result feedback, cycle circuit breaker,
       hallucination rejection, OS rollback plan emission, and Ed25519-signed
       drill-ledger `.zip` snapshot export, offline verification, and fleet diff.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V430_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v430_multiturn_ledger_bundle",
        "description": (
            "Run a bounded multi-turn local-LLM blackout recovery loop (Ollama / vLLM / "
            "llama.cpp) with real KDN MCP tool-result feedback, cycle circuit breaker, "
            "OS rollback plan (Windows/Linux/Rooted Android), and Ed25519-signed "
            "drill-ledger snapshot export, offline verification, and cross-host fleet diff."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "backend": {
                    "type": "string",
                    "enum": ["ollama", "vllm", "llamacpp"],
                    "default": "ollama",
                },
                "model": {"type": "string"},
                "endpoint": {"type": "string"},
                "scenario": {
                    "type": "string",
                    "enum": [
                        "iran-phased-nin-blackout-drill",
                        "russia-tspu-pq-dpi-drill",
                        "cellular-udp-throttle-sni-lockdown-drill",
                        "total-rf-airgap-mesh-drill",
                    ],
                    "default": "iran-phased-nin-blackout-drill",
                },
                "target_os": {
                    "type": "string",
                    "enum": ["windows", "linux", "android-root"],
                    "default": "linux",
                },
                "max_turns": {"type": "integer", "default": 4, "minimum": 1, "maximum": 8},
                "max_tool_calls": {"type": "integer", "default": 8, "minimum": 1, "maximum": 16},
                "max_tokens_budget": {"type": "integer", "default": 8192, "minimum": 256},
                "live_probe": {"type": "boolean", "default": False},
                "allow_lan": {"type": "boolean", "default": False},
                "allow_remote": {"type": "boolean", "default": False},
                "host_id": {"type": "string", "default": "kdn-node-primary"},
                "peer_host_id": {"type": "string", "default": "kdn-node-canary"},
                "progress_token": {"type": "string", "default": "kdn-v430-multiturn-1"},
                "ledger_path": {"type": "string", "default": ":memory:"},
            },
        },
    },
]

V430_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V430_TOOLS_SCHEMA)


async def dispatch_v430_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v430_multiturn_ledger_bundle":
        return None

    from .v430_multiturn_ledger_bundle import run_v430_multiturn_ledger_bundle_async

    return await run_v430_multiturn_ledger_bundle_async(
        backend=str(args.get("backend", "ollama")).strip().lower(),
        model=args.get("model"),
        endpoint=args.get("endpoint"),
        scenario=str(args.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        max_turns=int(args.get("max_turns", 4)),
        max_tool_calls=int(args.get("max_tool_calls", 8)),
        max_tokens_budget=int(args.get("max_tokens_budget", 8192)),
        live_probe=bool(args.get("live_probe", False)),
        allow_lan=bool(args.get("allow_lan", False)),
        allow_remote=bool(args.get("allow_remote", False)),
        host_id=str(args.get("host_id", "kdn-node-primary")),
        peer_host_id=str(args.get("peer_host_id", "kdn-node-canary")),
        progress_token=str(args.get("progress_token", "kdn-v430-multiturn-1")),
        ledger_path=str(args.get("ledger_path", ":memory:")),
    )


def install_v430_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V430_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v430_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V430_TOOL_NAMES:
                res = await dispatch_v430_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v430_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v430_installed", False):
        async def v430_multiturn_ledger_bundle(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v430_tool("kdn_v430_multiturn_ledger_bundle", kwargs)  # type: ignore[return-value]

        agent_cls.v430_multiturn_ledger_bundle = v430_multiturn_ledger_bundle
        agent_cls._kdn_v430_installed = True


__all__ = [
    "V430_TOOLS_SCHEMA",
    "V430_TOOL_NAMES",
    "dispatch_v430_tool",
    "install_v430_mcp_extensions",
]
