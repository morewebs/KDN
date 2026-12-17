"""
Project KDN v4.2.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v420_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 132):
  132. `kdn_v420_live_llm_sse_ledger` — Executes the Live Ollama / vLLM HTTP
       endpoint tool-calling adapter with loopback fail-closed SSRF guard,
       emits MCP 2026-07-28 Streamable HTTP `notifications/progress` SSE frames,
       and persists HMAC-SHA256-sealed v4.0.0 blackout drill transcripts into a
       WAL-mode hash-chained SQLite ledger with multi-run regression tracking.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V420_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v420_live_llm_sse_ledger",
        "description": (
            "Connect KDN blackout drills to live Ollama (/api/chat) or vLLM/llama.cpp "
            "(/v1/chat/completions) endpoints with loopback SSRF guard and hallucination "
            "rejection, stream MCP 2026-07-28 notifications/progress SSE frames, and "
            "persist HMAC-SHA256-sealed transcripts in a WAL-mode hash-chained SQLite ledger."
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
                "live_probe": {"type": "boolean", "default": False},
                "allow_lan": {"type": "boolean", "default": False},
                "allow_remote": {"type": "boolean", "default": False},
                "progress_token": {"type": "string", "default": "kdn-v420-progress-1"},
                "ledger_path": {"type": "string", "default": ":memory:"},
            },
        },
    },
]

V420_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V420_TOOLS_SCHEMA)


async def dispatch_v420_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v420_live_llm_sse_ledger":
        return None

    from .v420_live_llm_sse_ledger import run_v420_live_llm_sse_ledger_async

    return await run_v420_live_llm_sse_ledger_async(
        backend=str(args.get("backend", "ollama")).strip().lower(),
        model=args.get("model"),
        endpoint=args.get("endpoint"),
        scenario=str(args.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        live_probe=bool(args.get("live_probe", False)),
        allow_lan=bool(args.get("allow_lan", False)),
        allow_remote=bool(args.get("allow_remote", False)),
        progress_token=args.get("progress_token", "kdn-v420-progress-1"),
        ledger_path=str(args.get("ledger_path", ":memory:")),
    )


def install_v420_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V420_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v420_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V420_TOOL_NAMES:
                res = await dispatch_v420_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v420_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v420_installed", False):
        async def v420_live_llm_sse_ledger(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v420_tool("kdn_v420_live_llm_sse_ledger", kwargs)  # type: ignore[return-value]

        agent_cls.v420_live_llm_sse_ledger = v420_live_llm_sse_ledger
        agent_cls._kdn_v420_installed = True


__all__ = [
    "V420_TOOLS_SCHEMA",
    "V420_TOOL_NAMES",
    "dispatch_v420_tool",
    "install_v420_mcp_extensions",
]
