"""
Project KDN v4.1.0 — Modular MCP & Agent SDK Extensions
(`kdn.mcp.v410_tools`)
=======================================================

Registers 1 new Local AI MCP tool (bringing total MCP tools to 131):
  131. `kdn_v410_discovery_llm_eval` — Generates RFC 8615 /.well-known/mcp.json
       & SEP-2127 server-card/ai-catalog discovery manifests, audits Ollama &
       OpenAI/vLLM tool schemas, runs a multi-step JSON-RPC 2.0 tool-call
       loopback evaluation with hallucination rejection, and diffs signed
       HMAC-SHA256 v4.0.0 blackout drill transcripts.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple


V410_TOOLS_SCHEMA: List[Dict[str, Any]] = [
    {
        "name": "kdn_v410_discovery_llm_eval",
        "description": (
            "Generate RFC 8615 /.well-known/mcp.json & SEP-2127 discovery "
            "documents, audit Ollama/vLLM tool schemas across all MCP tools, "
            "run a multi-step JSON-RPC 2.0 tool-call loopback harness with "
            "hallucination fail-closed checks, and diff HMAC-SHA256-sealed "
            "blackout drill transcripts."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "backend": {
                    "type": "string",
                    "enum": ["ollama", "vllm", "llamacpp"],
                    "default": "ollama",
                },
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
                "base_url": {"type": "string"},
                "baseline_jsonl": {"type": "string"},
                "baseline_hmac": {"type": "string"},
                "current_jsonl": {"type": "string"},
                "current_hmac": {"type": "string"},
            },
        },
    },
]

V410_TOOL_NAMES: Tuple[str, ...] = tuple(t["name"] for t in V410_TOOLS_SCHEMA)


async def dispatch_v410_tool(name: str, args: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if name != "kdn_v410_discovery_llm_eval":
        return None

    from .v410_discovery_llm_eval import run_v410_discovery_llm_eval_async

    return await run_v410_discovery_llm_eval_async(
        backend=str(args.get("backend", "ollama")).strip().lower(),
        scenario=str(args.get("scenario", "iran-phased-nin-blackout-drill")).strip(),
        target_os=str(args.get("target_os", "linux")).strip().lower(),
        base_url=args.get("base_url"),
        baseline_jsonl=args.get("baseline_jsonl"),
        baseline_hmac=args.get("baseline_hmac"),
        current_jsonl=args.get("current_jsonl"),
        current_hmac=args.get("current_hmac"),
    )


def install_v410_mcp_extensions(
    server_cls: Any,
    tools_schema: List[Dict[str, Any]],
    agent_cls: Any = None,
) -> None:
    existing = {t["name"] for t in tools_schema}
    for schema in V410_TOOLS_SCHEMA:
        if schema["name"] not in existing:
            tools_schema.append(schema)
            existing.add(schema["name"])

    if not getattr(server_cls, "_kdn_v410_installed", False):
        orig_dispatch = server_cls.dispatch_tool

        async def _wrapped_dispatch(self: Any, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
            if name in V410_TOOL_NAMES:
                res = await dispatch_v410_tool(name, args)
                if res is not None:
                    return res
            return await orig_dispatch(self, name, args)

        server_cls.dispatch_tool = _wrapped_dispatch
        server_cls._kdn_v410_installed = True

    if agent_cls is not None and not getattr(agent_cls, "_kdn_v410_installed", False):
        async def v410_discovery_llm_eval(self: Any, **kwargs: Any) -> Dict[str, Any]:
            return await dispatch_v410_tool("kdn_v410_discovery_llm_eval", kwargs)  # type: ignore[return-value]

        agent_cls.v410_discovery_llm_eval = v410_discovery_llm_eval
        agent_cls._kdn_v410_installed = True


__all__ = [
    "V410_TOOLS_SCHEMA",
    "V410_TOOL_NAMES",
    "dispatch_v410_tool",
    "install_v410_mcp_extensions",
]
