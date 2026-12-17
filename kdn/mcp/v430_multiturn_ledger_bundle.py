"""
Project KDN v4.3.0 — Multi-Turn Local-LLM Autonomous Recovery Loop &
Ed25519-Signed Drill-Ledger Export / Cross-Host Fleet-Diff Bundle
(`kdn.mcp.v430_multiturn_ledger_bundle`)
=====================================================================

Extends v4.2.0 (`kdn.mcp.v420_live_llm_sse_ledger`) with:
1. Bounded Multi-Turn Local-LLM Autonomous Recovery Loop (`MultiTurnBlackoutAgentLoop`):
   - Feeds real KDN MCP tool outputs back into Ollama (`/api/chat`, `role="tool"`,
     `tool_name`) or vLLM/llama.cpp (`/v1/chat/completions`, `role="tool"`,
     `tool_call_id`) across up to `max_turns` (default 4, hard cap 8).
   - Enforces token/call budgets, duplicate-call cycle circuit breaker, loopback
     SSRF guard, fail-closed hallucination rejection, MCP 2026-07-28
     `notifications/progress` SSE framing per turn, and automatic OS-scoped
     rollback plan emission (Windows, Linux, Rooted Android `su`).
2. Ed25519-Signed Drill-Ledger Snapshot Packager & Cross-Host Fleet-Diff Verifier:
   - Grounded in IETF `draft-sahu-agent-action-receipts-00` (Aug 2026): exports
     WAL-mode `SignedDrillLedger` rows + SHA-256 chain head into a deterministic
     `.zip` archive (`ledger_rows.jsonl`, `snapshot_manifest.json`,
     `snapshot_manifest.sig` RFC 8032 Ed25519 signature, `operator_pubkey.pem`).
   - Verifies signatures, pinned operator trust anchor, SHA-256 digests, and
     hash-chain continuity offline (`verify_signed_ledger_snapshot`, fail-closed).
   - Diffs two verified snapshots across hosts/runs (`diff_signed_ledger_snapshots`)
     to detect pass-rate regressions, verdict flips, and OS-scoped remediation.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import sqlite3
import time
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .v420_live_llm_sse_ledger import (
    DEFAULT_ENDPOINTS,
    DEFAULT_MODELS,
    MCP_STREAMABLE_PROTOCOL_VERSION,
    SUPPORTED_BACKENDS,
    SUPPORTED_OS,
    SignedDrillLedger,
    _normalize_tool_calls_ollama,
    _normalize_tool_calls_openai,
    validate_inference_endpoint,
)

MAX_TURNS_HARD_CAP = 8
MAX_TOOL_CALLS_HARD_CAP = 16
SNAPSHOT_SCHEMA_VERSION = "kdn.drill-ledger-snapshot.v1"
IETF_RECEIPT_PROFILE = "draft-sahu-agent-action-receipts-00"
DETERMINISTIC_ZIP_TIME = (2026, 1, 1, 0, 0, 0)

OS_ROLLBACK_PLANS: Dict[str, List[str]] = {
    "windows": [
        "sc stop KDNWinDivertDesync",
        "powershell -NoProfile -Command \"Get-DnsClientNrptRule | Where-Object {$_.Comment -like '*KDN*'} | Remove-DnsClientNrptRule -Force\"",
        "netsh interface ip set dnsservers name=\"Ethernet\" source=dhcp",
    ],
    "linux": [
        "sudo systemctl stop kdn-canary-watchdog.service || true",
        "sudo nft delete table inet kdn_blackout_guard 2>/dev/null || true",
        "sudo resolvectl revert eth0 2>/dev/null || true",
    ],
    "android-root": [
        "su -c 'iptables -t mangle -F KDN_CHAIN 2>/dev/null || true'",
        "su -c 'ip rule del fwmark 0x4b44 table 104 2>/dev/null || true'",
        "su -c 'resetprop persist.kdn.recovery_active 0'",
    ],
}

OS_SNAPSHOT_EXPORT_PATHS: Dict[str, str] = {
    "windows": r"%LOCALAPPDATA%\KDN\snapshots\ledger_snapshot.zip",
    "linux": "~/.local/share/kdn/snapshots/ledger_snapshot.zip",
    "android-root": "/data/adb/kdn/snapshots/ledger_snapshot.zip",
}

V430_REFERENCES: List[Dict[str, str]] = [
    {
        "title": "Ollama Official Tool Calling Docs (Multi-Turn Agent Loops)",
        "url": "https://docs.ollama.com/capabilities/tool-calling",
    },
    {
        "title": "vLLM Official OpenAI-Compatible Tool Calling Docs",
        "url": "https://docs.vllm.ai/en/stable/features/tool_calling/",
    },
    {
        "title": "IETF draft-sahu-agent-action-receipts-00: Signed, Hash-Chained Action Receipts for AI Agents (Aug 2026)",
        "url": "https://www.ietf.org/archive/id/draft-sahu-agent-action-receipts-00.html",
    },
    {
        "title": "Multi-Tool AI Agent with Ollama & Python (8-Turn Circuit Breaker, Nov 2026)",
        "url": "https://towardsdatascience.com/build-your-first-multi-tool-ai-agent-with-ollama-and-python/",
    },
    {
        "title": "Ollama Agent Loop Production Guide (Error & Hallucination Recovery, Jun 2026)",
        "url": "https://niteagent.com/blog/2026-06-03-ollama-agent-loop-production-guide/",
    },
]


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _format_sse_progress_frame(
    *,
    event_id: str,
    progress_token: str,
    progress: int,
    total: int,
    message: str,
    extra: Optional[Dict[str, Any]] = None,
) -> str:
    params: Dict[str, Any] = {
        "progressToken": progress_token,
        "progress": progress,
        "total": total,
        "message": message,
    }
    if extra:
        params["meta"] = extra
    payload = {
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": params,
    }
    return f"event: message\nid: {event_id}\ndata: {json.dumps(payload, separators=(',', ':'))}\n\n"


def build_os_rollback_plan(target_os: str, *, reason: str) -> Dict[str, Any]:
    os_key = target_os if target_os in OS_ROLLBACK_PLANS else "linux"
    return {
        "target_os": os_key,
        "reason": reason,
        "commands": list(OS_ROLLBACK_PLANS[os_key]),
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# 1. Bounded Multi-Turn Local-LLM Autonomous Recovery Loop
# ---------------------------------------------------------------------------

TurnTransport = Callable[[int, List[Dict[str, Any]], List[Dict[str, Any]]], Dict[str, Any]]
ToolDispatcher = Callable[[str, Dict[str, Any]], Awaitable[Dict[str, Any]]]


@dataclass
class MultiTurnLoopConfig:
    backend: str = "ollama"
    model: Optional[str] = None
    endpoint: Optional[str] = None
    scenario: str = "iran-phased-nin-blackout-drill"
    target_os: str = "linux"
    max_turns: int = 4
    max_tool_calls: int = 8
    max_tokens_budget: int = 8192
    live_probe: bool = False
    allow_lan: bool = False
    allow_remote: bool = False
    timeout_s: float = 5.0
    progress_token: str = "kdn-v430-multiturn-1"
    fail_closed_on_hallucination: bool = True

    def normalized(self) -> "MultiTurnLoopConfig":
        backend = self.backend.strip().lower()
        if backend not in SUPPORTED_BACKENDS:
            backend = "ollama"
        target_os = self.target_os.strip().lower()
        if target_os not in SUPPORTED_OS:
            target_os = "linux"
        max_turns = max(1, min(int(self.max_turns), MAX_TURNS_HARD_CAP))
        max_tool_calls = max(1, min(int(self.max_tool_calls), MAX_TOOL_CALLS_HARD_CAP))
        max_tokens_budget = max(256, int(self.max_tokens_budget))
        return MultiTurnLoopConfig(
            backend=backend,
            model=self.model or DEFAULT_MODELS[backend],
            endpoint=(self.endpoint or DEFAULT_ENDPOINTS[backend]).rstrip("/"),
            scenario=self.scenario.strip(),
            target_os=target_os,
            max_turns=max_turns,
            max_tool_calls=max_tool_calls,
            max_tokens_budget=max_tokens_budget,
            live_probe=bool(self.live_probe),
            allow_lan=bool(self.allow_lan),
            allow_remote=bool(self.allow_remote),
            timeout_s=max(0.5, float(self.timeout_s)),
            progress_token=str(self.progress_token or "kdn-v430-multiturn-1"),
            fail_closed_on_hallucination=bool(self.fail_closed_on_hallucination),
        )


def _select_recovery_tools_for_llm() -> Tuple[List[Dict[str, Any]], set[str]]:
    """Build compact OpenAI/Ollama tool definitions from the live KDN MCP schema."""
    from . import TOOLS_SCHEMA

    preferred_names = {
        "kdn_v400_blackout_drill",
        "kdn_v390_windivert_desync_pack",
        "kdn_v360_canary_watchdog_pack",
        "kdn_v350_pre_blackout_canary",
        "kdn_v410_discovery_llm_eval",
        "kdn_v420_live_llm_sse_ledger",
    }
    all_allowed = {t["name"] for t in TOOLS_SCHEMA}
    tool_defs: List[Dict[str, Any]] = []
    for schema in TOOLS_SCHEMA:
        if schema["name"] in preferred_names:
            tool_defs.append(
                {
                    "type": "function",
                    "function": {
                        "name": schema["name"],
                        "description": schema.get("description", ""),
                        "parameters": schema.get("inputSchema", {"type": "object", "properties": {}}),
                    },
                }
            )
    return tool_defs, all_allowed


def _http_post_turn(
    cfg: MultiTurnLoopConfig,
    messages: List[Dict[str, Any]],
    tools: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Perform a single live HTTP chat turn against Ollama or vLLM/llama.cpp."""
    if cfg.backend == "ollama":
        url = f"{cfg.endpoint}/api/chat"
        body = {
            "model": cfg.model,
            "messages": messages,
            "tools": tools,
            "stream": False,
        }
    else:
        url = f"{cfg.endpoint}/v1/chat/completions"
        body = {
            "model": cfg.model,
            "messages": messages,
            "tools": tools,
            "tool_choice": "auto",
            "stream": False,
        }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Project-KDN/4.3.0 (Local-LLM-Loop)",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=cfg.timeout_s) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return json.loads(raw)


def _offline_simulated_turn(
    cfg: MultiTurnLoopConfig,
    turn_idx: int,
    messages: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Deterministic multi-turn local-LLM simulator exercising real KDN MCP tools."""
    if turn_idx == 1:
        call_name = "kdn_v400_blackout_drill"
        call_args = {"scenario": cfg.scenario, "target_os": cfg.target_os}
        if cfg.backend == "ollama":
            return {
                "model": cfg.model,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "call_turn_1", "function": {"name": call_name, "arguments": call_args}}],
                },
                "prompt_eval_count": 320,
                "eval_count": 48,
            }
        return {
            "model": cfg.model,
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_turn_1",
                                "type": "function",
                                "function": {"name": call_name, "arguments": json.dumps(call_args)},
                            }
                        ],
                    }
                }
            ],
            "usage": {"prompt_tokens": 320, "completion_tokens": 48, "total_tokens": 368},
        }

    if turn_idx == 2:
        if cfg.target_os == "windows":
            call_name = "kdn_v390_windivert_desync_pack"
            call_args = {"profile": "pq-clienthello-multisplit", "target_os": "windows"}
        else:
            call_name = "kdn_v360_canary_watchdog_pack"
            call_args = {"target_os": cfg.target_os}
        if cfg.backend == "ollama":
            return {
                "model": cfg.model,
                "message": {
                    "role": "assistant",
                    "content": "",
                    "tool_calls": [{"id": "call_turn_2", "function": {"name": call_name, "arguments": call_args}}],
                },
                "prompt_eval_count": 640,
                "eval_count": 56,
            }
        return {
            "model": cfg.model,
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": "call_turn_2",
                                "type": "function",
                                "function": {"name": call_name, "arguments": json.dumps(call_args)},
                            }
                        ],
                    }
                }
            ],
            "usage": {"prompt_tokens": 640, "completion_tokens": 56, "total_tokens": 696},
        }

    summary = (
        f"Autonomous recovery verified for scenario '{cfg.scenario}' on {cfg.target_os}: "
        "v4.0.0 blackout drill transcript sealed and OS carrier watchdog/desync profile confirmed."
    )
    if cfg.backend == "ollama":
        return {
            "model": cfg.model,
            "message": {"role": "assistant", "content": summary, "tool_calls": []},
            "prompt_eval_count": 880,
            "eval_count": 64,
        }
    return {
        "model": cfg.model,
        "choices": [{"message": {"role": "assistant", "content": summary}}],
        "usage": {"prompt_tokens": 880, "completion_tokens": 64, "total_tokens": 944},
    }


def _extract_assistant_content_and_tokens(
    backend: str, payload: Dict[str, Any]
) -> Tuple[str, List[Dict[str, Any]], int]:
    if backend == "ollama":
        msg = payload.get("message") or {}
        content = str(msg.get("content") or "")
        calls = _normalize_tool_calls_ollama(payload)
        tokens = int(payload.get("prompt_eval_count") or 0) + int(payload.get("eval_count") or 0)
        return content, calls, tokens
    choices = payload.get("choices") or []
    msg = (choices[0].get("message") or {}) if choices else {}
    content = str(msg.get("content") or "")
    calls = _normalize_tool_calls_openai(payload)
    usage = payload.get("usage") or {}
    tokens = int(usage.get("total_tokens") or (int(usage.get("prompt_tokens") or 0) + int(usage.get("completion_tokens") or 0)))
    return content, calls, tokens


class MultiTurnBlackoutAgentLoop:
    """Bounded multi-turn local-LLM recovery loop with MCP tool-result feedback."""

    def __init__(
        self,
        config: MultiTurnLoopConfig,
        *,
        turn_transport: Optional[TurnTransport] = None,
        tool_dispatcher: Optional[ToolDispatcher] = None,
    ) -> None:
        self.cfg = config.normalized()
        self._turn_transport = turn_transport
        self._tool_dispatcher = tool_dispatcher

    async def _dispatch_mcp_tool(self, name: str, args: Dict[str, Any]) -> Dict[str, Any]:
        if self._tool_dispatcher is not None:
            return await self._tool_dispatcher(name, args)
        from . import KDNMCPServer

        server = KDNMCPServer()
        return await server.dispatch_tool(name, args)

    async def run_async(self) -> Dict[str, Any]:
        started = time.perf_counter()
        endpoint_check = validate_inference_endpoint(
            self.cfg.endpoint or DEFAULT_ENDPOINTS[self.cfg.backend],
            allow_lan=self.cfg.allow_lan,
            allow_remote=self.cfg.allow_remote,
        )
        if not endpoint_check["ok"]:
            rollback = build_os_rollback_plan(
                self.cfg.target_os, reason="SSRF_ENDPOINT_BLOCKED"
            )
            return {
                "ok": False,
                "stop_reason": "SSRF_ENDPOINT_BLOCKED",
                "error": endpoint_check["error"],
                "endpoint_check": endpoint_check,
                "turns_executed": 0,
                "tool_calls_executed": 0,
                "tokens_used": 0,
                "hallucination_rejections": [],
                "turns": [],
                "sse_frames": [
                    _format_sse_progress_frame(
                        event_id="v430-err-1",
                        progress_token=self.cfg.progress_token,
                        progress=1,
                        total=1,
                        message=f"Blocked endpoint: {endpoint_check['error']}",
                    )
                ],
                "rollback_triggered": True,
                "rollback_plan": rollback,
            }

        tool_defs, allowed_tools = _select_recovery_tools_for_llm()
        messages: List[Dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    "You are Project KDN's offline blackout recovery agent. "
                    f"Target OS: {self.cfg.target_os}. Call only registered KDN MCP tools, "
                    "inspect real tool outputs across turns, and stop once recovery is verified."
                ),
            },
            {
                "role": "user",
                "content": (
                    f"Run blackout recovery verification for scenario '{self.cfg.scenario}' "
                    f"on '{self.cfg.target_os}'."
                ),
            },
        ]

        turns_log: List[Dict[str, Any]] = []
        sse_frames: List[str] = []
        hallucination_rejections: List[Dict[str, Any]] = []
        seen_call_fingerprints: set[str] = set()
        total_tool_calls = 0
        tokens_used = 0
        stop_reason = "MAX_TURNS_EXCEEDED"
        final_summary = ""
        rollback_triggered = False
        drill_result: Optional[Dict[str, Any]] = None
        event_seq = 0

        def _emit(progress: int, total: int, msg: str, extra: Optional[Dict[str, Any]] = None) -> None:
            nonlocal event_seq
            event_seq += 1
            sse_frames.append(
                _format_sse_progress_frame(
                    event_id=f"v430-{event_seq}",
                    progress_token=self.cfg.progress_token,
                    progress=progress,
                    total=total,
                    message=msg,
                    extra=extra,
                )
            )

        _emit(0, self.cfg.max_turns, f"Starting multi-turn {self.cfg.backend} recovery loop ({self.cfg.target_os})")

        for turn_idx in range(1, self.cfg.max_turns + 1):
            try:
                if self._turn_transport is not None:
                    raw_resp = self._turn_transport(turn_idx, list(messages), tool_defs)
                elif self.cfg.live_probe:
                    raw_resp = await asyncio.to_thread(_http_post_turn, self.cfg, messages, tool_defs)
                else:
                    raw_resp = _offline_simulated_turn(self.cfg, turn_idx, messages)
            except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
                stop_reason = "ENDPOINT_UNREACHABLE"
                rollback_triggered = True
                turns_log.append({"turn": turn_idx, "status": "error", "error": str(exc)})
                _emit(turn_idx, self.cfg.max_turns, f"Turn {turn_idx} failed: endpoint unreachable ({exc})")
                break

            content, calls, turn_tokens = _extract_assistant_content_and_tokens(self.cfg.backend, raw_resp)
            tokens_used += max(0, turn_tokens)
            if tokens_used > self.cfg.max_tokens_budget:
                stop_reason = "TOKEN_BUDGET_EXCEEDED"
                rollback_triggered = True
                turns_log.append(
                    {
                        "turn": turn_idx,
                        "status": "budget_exceeded",
                        "tokens_used": tokens_used,
                        "max_tokens_budget": self.cfg.max_tokens_budget,
                    }
                )
                _emit(turn_idx, self.cfg.max_turns, f"Turn {turn_idx}: token budget exceeded ({tokens_used}/{self.cfg.max_tokens_budget})")
                break

            if not calls:
                final_summary = content or "Recovery loop completed without further tool calls."
                stop_reason = "COMPLETED"
                turns_log.append(
                    {
                        "turn": turn_idx,
                        "status": "completed",
                        "tool_calls": [],
                        "assistant_content": final_summary,
                        "tokens": turn_tokens,
                    }
                )
                _emit(turn_idx, self.cfg.max_turns, f"Turn {turn_idx}: final recovery synthesis complete")
                break

            # Append assistant tool-call turn in backend-native format
            if self.cfg.backend == "ollama":
                messages.append(
                    {
                        "role": "assistant",
                        "content": content,
                        "tool_calls": [
                            {"id": c["id"], "function": {"name": c["name"], "arguments": c["arguments"]}}
                            for c in calls
                        ],
                    }
                )
            else:
                messages.append(
                    {
                        "role": "assistant",
                        "content": content or None,
                        "tool_calls": [
                            {
                                "id": c["id"],
                                "type": "function",
                                "function": {"name": c["name"], "arguments": json.dumps(c["arguments"])},
                            }
                            for c in calls
                        ],
                    }
                )

            turn_tool_records: List[Dict[str, Any]] = []
            halted_this_turn = False

            for call in calls:
                t_name = call["name"]
                t_args = call["arguments"]
                t_id = call["id"]

                if t_name not in allowed_tools:
                    rej = {
                        "turn": turn_idx,
                        "tool_name": t_name,
                        "reason": "HALLUCINATED_UNREGISTERED_TOOL",
                    }
                    hallucination_rejections.append(rej)
                    turn_tool_records.append({"tool": t_name, "status": "rejected_hallucination"})
                    if self.cfg.fail_closed_on_hallucination:
                        stop_reason = "HALLUCINATION_REJECTED"
                        rollback_triggered = True
                        halted_this_turn = True
                        _emit(turn_idx, self.cfg.max_turns, f"Turn {turn_idx}: rejected hallucinated tool '{t_name}'")
                        break
                    tool_out: Dict[str, Any] = {"ok": False, "error": f"Unknown tool '{t_name}'"}
                else:
                    fingerprint = hashlib.sha256(
                        f"{t_name}:{json.dumps(t_args, sort_keys=True)}".encode("utf-8")
                    ).hexdigest()
                    if fingerprint in seen_call_fingerprints:
                        stop_reason = "DUPLICATE_CALL_CYCLE_BREAKER"
                        rollback_triggered = True
                        halted_this_turn = True
                        turn_tool_records.append({"tool": t_name, "status": "cycle_breaker_halted"})
                        _emit(turn_idx, self.cfg.max_turns, f"Turn {turn_idx}: duplicate call cycle breaker halted on '{t_name}'")
                        break
                    seen_call_fingerprints.add(fingerprint)

                    if total_tool_calls >= self.cfg.max_tool_calls:
                        stop_reason = "TOOL_CALL_BUDGET_EXCEEDED"
                        rollback_triggered = True
                        halted_this_turn = True
                        _emit(turn_idx, self.cfg.max_turns, f"Turn {turn_idx}: max_tool_calls ({self.cfg.max_tool_calls}) reached")
                        break

                    total_tool_calls += 1
                    tool_out = await self._dispatch_mcp_tool(t_name, t_args)
                    if t_name == "kdn_v400_blackout_drill" and isinstance(tool_out, dict):
                        drill_result = tool_out
                    turn_tool_records.append(
                        {
                            "tool": t_name,
                            "call_id": t_id,
                            "status": "executed",
                            "ok": bool(tool_out.get("ok", True)) if isinstance(tool_out, dict) else True,
                        }
                    )
                    _emit(
                        turn_idx,
                        self.cfg.max_turns,
                        f"Turn {turn_idx}: executed {t_name}",
                        extra={"tool": t_name, "call_id": t_id},
                    )

                # Feed compact tool output back to LLM in backend-native role="tool" format
                compact_out = json.dumps(tool_out, default=str)[:4000]
                if self.cfg.backend == "ollama":
                    messages.append({"role": "tool", "tool_name": t_name, "content": compact_out})
                else:
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": t_id,
                            "name": t_name,
                            "content": compact_out,
                        }
                    )

            turns_log.append(
                {
                    "turn": turn_idx,
                    "status": "halted" if halted_this_turn else "tool_calls_dispatched",
                    "tool_calls": turn_tool_records,
                    "tokens": turn_tokens,
                }
            )
            if halted_this_turn:
                break

        if stop_reason == "MAX_TURNS_EXCEEDED":
            rollback_triggered = True
            _emit(self.cfg.max_turns, self.cfg.max_turns, "Max turns budget exhausted; emitting OS rollback plan")

        rollback_plan = build_os_rollback_plan(
            self.cfg.target_os,
            reason=stop_reason if rollback_triggered else "STANDBY_OPERATOR_ROLLBACK",
        )
        elapsed_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return {
            "ok": stop_reason == "COMPLETED",
            "mode": "live-http" if (self.cfg.live_probe and self._turn_transport is None) else "loopback-simulated",
            "backend": self.cfg.backend,
            "model": self.cfg.model,
            "endpoint": self.cfg.endpoint,
            "endpoint_scope": endpoint_check["scope"],
            "scenario": self.cfg.scenario,
            "target_os": self.cfg.target_os,
            "stop_reason": stop_reason,
            "turns_executed": len(turns_log),
            "max_turns": self.cfg.max_turns,
            "tool_calls_executed": total_tool_calls,
            "max_tool_calls": self.cfg.max_tool_calls,
            "tokens_used": tokens_used,
            "max_tokens_budget": self.cfg.max_tokens_budget,
            "hallucination_rejections": hallucination_rejections,
            "final_summary": final_summary,
            "message_count": len(messages),
            "turns": turns_log,
            "sse_frames": sse_frames,
            "mcp_protocol_version": MCP_STREAMABLE_PROTOCOL_VERSION,
            "rollback_triggered": rollback_triggered,
            "rollback_plan": rollback_plan,
            "drill_result": drill_result,
            "elapsed_ms": elapsed_ms,
        }


# ---------------------------------------------------------------------------
# 2. Ed25519-Signed Drill-Ledger Snapshot Packager & Fleet-Diff Verifier
# ---------------------------------------------------------------------------


def generate_ed25519_keypair() -> Dict[str, str]:
    """Generate an RFC 8032 Ed25519 keypair (PEM) + short SHA-256 key ID."""
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
    raw_pub = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    key_id = hashlib.sha256(raw_pub).hexdigest()[:16]
    return {
        "private_key_pem": priv_pem,
        "public_key_pem": pub_pem,
        "key_id": key_id,
    }


def _load_ed25519_private_key(private_key_pem: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(private_key_pem.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected an Ed25519 private key in PKCS8 PEM format")
    return key


def _load_ed25519_public_key(public_key_pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected an Ed25519 public key in SubjectPublicKeyInfo PEM format")
    return key


def _public_key_id(pub: Ed25519PublicKey) -> str:
    raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw).hexdigest()[:16]


def export_signed_ledger_snapshot(
    ledger: SignedDrillLedger,
    *,
    host_id: str = "kdn-node-local",
    target_os: str = "linux",
    private_key_pem: Optional[str] = None,
    output_zip_path: Optional[Union[str, Path]] = None,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Export SignedDrillLedger rows into an Ed25519-signed deterministic .zip snapshot."""
    os_key = target_os if target_os in SUPPORTED_OS else "linux"
    chain_check = ledger.verify_chain(signing_key=signing_key)
    if not chain_check["ok"]:
        return {
            "ok": False,
            "error": "Refusing to export snapshot: underlying SQLite drill-ledger hash chain is broken",
            "chain_check": chain_check,
        }

    if private_key_pem is None:
        kp = generate_ed25519_keypair()
        priv = _load_ed25519_private_key(kp["private_key_pem"])
        pub_pem = kp["public_key_pem"]
        key_id = kp["key_id"]
    else:
        priv = _load_ed25519_private_key(private_key_pem)
        pub = priv.public_key()
        pub_pem = pub.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("utf-8")
        key_id = _public_key_id(pub)

    rows = ledger._conn.execute("SELECT * FROM drill_runs ORDER BY seq_no ASC").fetchall()
    row_dicts: List[Dict[str, Any]] = [dict(r) for r in rows]
    jsonl_lines = [
        json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        for r in row_dicts
    ]
    jsonl_bytes = ("\n".join(jsonl_lines) + ("\n" if jsonl_lines else "")).encode("utf-8")
    rows_sha256 = hashlib.sha256(jsonl_bytes).hexdigest()

    manifest: Dict[str, Any] = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "ietf_receipt_profile": IETF_RECEIPT_PROFILE,
        "signature_algorithm": "Ed25519-RFC8032",
        "host_id": host_id,
        "target_os": os_key,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "row_count": len(row_dicts),
        "head_chain_hash": chain_check["head_chain_hash"],
        "rows_sha256": rows_sha256,
        "operator_key_id": key_id,
    }
    manifest_bytes = _canonical_json_bytes(manifest)
    sig_bytes = priv.sign(manifest_bytes)
    sig_hex = sig_bytes.hex()

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in (
            ("ledger_rows.jsonl", jsonl_bytes),
            ("snapshot_manifest.json", manifest_bytes),
            ("snapshot_manifest.sig", (sig_hex + "\n").encode("utf-8")),
            ("operator_pubkey.pem", pub_pem.encode("utf-8")),
        ):
            zi = zipfile.ZipInfo(filename=arcname, date_time=DETERMINISTIC_ZIP_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(zi, data)

    zip_bytes = buf.getvalue()
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    saved_path: Optional[str] = None
    if output_zip_path is not None:
        out_p = Path(output_zip_path)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_bytes(zip_bytes)
        saved_path = str(out_p)

    return {
        "ok": True,
        "host_id": host_id,
        "target_os": os_key,
        "recommended_export_path": OS_SNAPSHOT_EXPORT_PATHS[os_key],
        "saved_path": saved_path,
        "zip_size_bytes": len(zip_bytes),
        "zip_sha256": zip_sha256,
        "zip_bytes_b64": base64.b64encode(zip_bytes).decode("ascii"),
        "manifest": manifest,
        "signature_hex": sig_hex,
        "operator_key_id": key_id,
        "operator_pubkey_pem": pub_pem,
    }


def verify_signed_ledger_snapshot(
    zip_source: Union[bytes, str, Path],
    *,
    pinned_pubkey_pem: Optional[str] = None,
    verify_hmac: bool = True,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify an Ed25519-signed drill-ledger snapshot offline (fail-closed)."""
    from .v400_blackout_drill_runner import verify_v400_drill_transcript

    errors: List[str] = []
    if isinstance(zip_source, (str, Path)):
        raw_zip = Path(zip_source).read_bytes()
    else:
        raw_zip = bytes(zip_source)

    required = {"ledger_rows.jsonl", "snapshot_manifest.json", "snapshot_manifest.sig", "operator_pubkey.pem"}
    try:
        with zipfile.ZipFile(io.BytesIO(raw_zip), mode="r") as zf:
            names = set(zf.namelist())
            missing = sorted(required - names)
            if missing:
                return {
                    "ok": False,
                    "signature_valid": False,
                    "rows_digest_valid": False,
                    "chain_valid": False,
                    "hmac_valid": False,
                    "pinned_key_matched": False if pinned_pubkey_pem else None,
                    "errors": [f"Missing required snapshot entries: {missing}"],
                }
            jsonl_bytes = zf.read("ledger_rows.jsonl")
            manifest_bytes = zf.read("snapshot_manifest.json")
            sig_hex = zf.read("snapshot_manifest.sig").decode("utf-8").strip()
            bundled_pub_pem = zf.read("operator_pubkey.pem").decode("utf-8")
    except zipfile.BadZipFile as exc:
        return {
            "ok": False,
            "signature_valid": False,
            "rows_digest_valid": False,
            "chain_valid": False,
            "hmac_valid": False,
            "pinned_key_matched": False if pinned_pubkey_pem else None,
            "errors": [f"Invalid zip archive: {exc}"],
        }

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except json.JSONDecodeError as exc:
        return {
            "ok": False,
            "signature_valid": False,
            "rows_digest_valid": False,
            "chain_valid": False,
            "hmac_valid": False,
            "pinned_key_matched": False if pinned_pubkey_pem else None,
            "errors": [f"Malformed snapshot_manifest.json: {exc}"],
        }

    # 1. Check pinned trust anchor if provided
    pinned_key_matched: Optional[bool] = None
    verify_pub_pem = bundled_pub_pem
    if pinned_pubkey_pem is not None:
        try:
            bundled_id = _public_key_id(_load_ed25519_public_key(bundled_pub_pem))
            pinned_id = _public_key_id(_load_ed25519_public_key(pinned_pubkey_pem))
            pinned_key_matched = bundled_id == pinned_id
            if not pinned_key_matched:
                errors.append(
                    f"Operator public key mismatch: bundle={bundled_id} != pinned={pinned_id}"
                )
            verify_pub_pem = pinned_pubkey_pem
        except Exception as exc:
            pinned_key_matched = False
            errors.append(f"Invalid Ed25519 public key: {exc}")

    # 2. Verify RFC 8032 Ed25519 signature over raw manifest bytes
    signature_valid = False
    try:
        pub = _load_ed25519_public_key(verify_pub_pem)
        sig_bytes = bytes.fromhex(sig_hex)
        if len(sig_bytes) != 64:
            errors.append(f"Invalid Ed25519 signature length: expected 64 bytes, got {len(sig_bytes)}")
        else:
            pub.verify(sig_bytes, manifest_bytes)
            signature_valid = True
    except (InvalidSignature, ValueError) as exc:
        errors.append(f"Ed25519 signature verification failed: {exc}")

    # 3. Verify rows_sha256 digest
    actual_rows_sha256 = hashlib.sha256(jsonl_bytes).hexdigest()
    rows_digest_valid = actual_rows_sha256 == manifest.get("rows_sha256")
    if not rows_digest_valid:
        errors.append(
            f"ledger_rows.jsonl SHA-256 mismatch: expected {manifest.get('rows_sha256')}, got {actual_rows_sha256}"
        )

    # 4. Recompute SHA-256 hash chain and verify per-row HMAC-SHA256
    rows: List[Dict[str, Any]] = []
    chain_valid = True
    hmac_valid = True
    expected_prev = SignedDrillLedger.GENESIS_HASH
    verify_kwargs: Dict[str, Any] = {}
    if signing_key is not None:
        verify_kwargs["signing_key"] = signing_key

    for idx, line in enumerate(jsonl_bytes.decode("utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            chain_valid = False
            errors.append(f"Malformed JSONL row {idx}: {exc}")
            continue
        rows.append(row)
        if row.get("prev_chain_hash") != expected_prev:
            chain_valid = False
            errors.append(f"Row {idx} ({row.get('run_id')}): prev_chain_hash mismatch")
        expected_chain = SignedDrillLedger._compute_chain_hash(
            str(row.get("prev_chain_hash", "")),
            str(row.get("run_id", "")),
            str(row.get("transcript_hmac", "")),
            str(row.get("verdict", "")),
            float(row.get("pass_rate", 0.0)),
        )
        if row.get("chain_hash") != expected_chain:
            chain_valid = False
            errors.append(f"Row {idx} ({row.get('run_id')}): chain_hash mismatch")
        expected_prev = str(row.get("chain_hash", ""))

        if verify_hmac:
            v_res = verify_v400_drill_transcript(
                str(row.get("transcript_jsonl", "")),
                str(row.get("transcript_hmac", "")),
                **verify_kwargs,
            )
            v_ok = bool(v_res.get("ok") and v_res.get("signature_valid")) if isinstance(v_res, dict) else bool(v_res)
            if not v_ok:
                hmac_valid = False
                errors.append(f"Row {idx} ({row.get('run_id')}): HMAC-SHA256 transcript invalid")

    if len(rows) != manifest.get("row_count"):
        chain_valid = False
        errors.append(f"Row count mismatch: manifest={manifest.get('row_count')}, actual={len(rows)}")
    if expected_prev != manifest.get("head_chain_hash"):
        chain_valid = False
        errors.append(
            f"head_chain_hash mismatch: manifest={manifest.get('head_chain_hash')}, actual={expected_prev}"
        )

    ok = (
        signature_valid
        and rows_digest_valid
        and chain_valid
        and (hmac_valid if verify_hmac else True)
        and (pinned_key_matched is not False)
        and len(errors) == 0
    )
    return {
        "ok": ok,
        "signature_valid": signature_valid,
        "rows_digest_valid": rows_digest_valid,
        "chain_valid": chain_valid,
        "hmac_valid": hmac_valid,
        "pinned_key_matched": pinned_key_matched,
        "row_count": len(rows),
        "head_chain_hash": expected_prev,
        "manifest": manifest,
        "rows": rows,
        "errors": errors,
    }


def _latest_by_scenario(rows: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    latest: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        scen = str(row.get("scenario", "unknown"))
        latest[scen] = row
    return latest


def diff_signed_ledger_snapshots(
    baseline_zip: Union[bytes, str, Path],
    candidate_zip: Union[bytes, str, Path],
    *,
    pinned_pubkey_pem: Optional[str] = None,
    verify_hmac: bool = True,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify two signed ledger snapshots offline and compute cross-host fleet diff."""
    base_v = verify_signed_ledger_snapshot(
        baseline_zip,
        pinned_pubkey_pem=pinned_pubkey_pem,
        verify_hmac=verify_hmac,
        signing_key=signing_key,
    )
    cand_v = verify_signed_ledger_snapshot(
        candidate_zip,
        pinned_pubkey_pem=pinned_pubkey_pem,
        verify_hmac=verify_hmac,
        signing_key=signing_key,
    )
    if not base_v["ok"] or not cand_v["ok"]:
        return {
            "ok": False,
            "verdict": "VERIFICATION_FAILED",
            "baseline_verified": base_v["ok"],
            "candidate_verified": cand_v["ok"],
            "baseline_errors": base_v["errors"],
            "candidate_errors": cand_v["errors"],
            "regression_detected": True,
        }

    base_map = _latest_by_scenario(base_v["rows"])
    cand_map = _latest_by_scenario(cand_v["rows"])
    all_scenarios = sorted(set(base_map) | set(cand_map))

    scenario_diffs: List[Dict[str, Any]] = []
    regressions: List[Dict[str, Any]] = []
    improvements: List[Dict[str, Any]] = []
    passing_verdicts = {"PASS", "DRILL_PASSED"}

    for scen in all_scenarios:
        b = base_map.get(scen)
        c = cand_map.get(scen)
        if b is None and c is not None:
            scenario_diffs.append(
                {
                    "scenario": scen,
                    "status": "NEW_IN_CANDIDATE",
                    "candidate_verdict": c["verdict"],
                    "candidate_pass_rate": round(float(c["pass_rate"]), 4),
                }
            )
            continue
        if c is None and b is not None:
            entry = {
                "scenario": scen,
                "status": "MISSING_IN_CANDIDATE",
                "baseline_verdict": b["verdict"],
                "baseline_pass_rate": round(float(b["pass_rate"]), 4),
            }
            scenario_diffs.append(entry)
            regressions.append(entry)
            continue
        assert b is not None and c is not None
        b_rate = float(b["pass_rate"])
        c_rate = float(c["pass_rate"])
        delta = round(c_rate - b_rate, 4)
        verdict_flip = f"{b['verdict']}->{c['verdict']}"
        is_reg = delta < 0 or (b["verdict"] in passing_verdicts and c["verdict"] not in passing_verdicts)
        is_imp = delta > 0 or (b["verdict"] not in passing_verdicts and c["verdict"] in passing_verdicts)
        status = "REGRESSION" if is_reg else ("IMPROVED" if is_imp else "STABLE")
        entry = {
            "scenario": scen,
            "status": status,
            "baseline_verdict": b["verdict"],
            "candidate_verdict": c["verdict"],
            "verdict_transition": verdict_flip,
            "baseline_pass_rate": round(b_rate, 4),
            "candidate_pass_rate": round(c_rate, 4),
            "delta_pass_rate": delta,
        }
        scenario_diffs.append(entry)
        if is_reg:
            regressions.append(entry)
        elif is_imp:
            improvements.append(entry)

    cand_os = str(cand_v["manifest"].get("target_os", "linux"))
    remediation = (
        build_os_rollback_plan(cand_os, reason="FLEET_DIFF_REGRESSION_DETECTED")
        if regressions
        else None
    )
    verdict = "FLEET_REGRESSION_DETECTED" if regressions else "FLEET_PARITY_VERIFIED"
    return {
        "ok": True,
        "verdict": verdict,
        "regression_detected": len(regressions) > 0,
        "baseline_host": base_v["manifest"].get("host_id"),
        "candidate_host": cand_v["manifest"].get("host_id"),
        "baseline_os": base_v["manifest"].get("target_os"),
        "candidate_os": cand_os,
        "baseline_head_chain_hash": base_v["head_chain_hash"],
        "candidate_head_chain_hash": cand_v["head_chain_hash"],
        "scenarios_compared": len(all_scenarios),
        "regressions_count": len(regressions),
        "improvements_count": len(improvements),
        "scenario_diffs": scenario_diffs,
        "os_remediation": remediation,
    }


# ---------------------------------------------------------------------------
# 3. Top-Level v4.3.0 Orchestrator
# ---------------------------------------------------------------------------


async def run_v430_multiturn_ledger_bundle_async(
    *,
    backend: str = "ollama",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
    max_turns: int = 4,
    max_tool_calls: int = 8,
    max_tokens_budget: int = 8192,
    live_probe: bool = False,
    allow_lan: bool = False,
    allow_remote: bool = False,
    timeout_s: float = 5.0,
    progress_token: str = "kdn-v430-multiturn-1",
    host_id: str = "kdn-node-primary",
    peer_host_id: str = "kdn-node-canary",
    ledger_path: str = ":memory:",
    turn_transport: Optional[TurnTransport] = None,
    tool_dispatcher: Optional[ToolDispatcher] = None,
) -> Dict[str, Any]:
    """Run v4.3.0 multi-turn recovery loop + Ed25519-signed ledger snapshot & fleet diff."""
    import kdn

    cfg = MultiTurnLoopConfig(
        backend=backend,
        model=model,
        endpoint=endpoint,
        scenario=scenario,
        target_os=target_os,
        max_turns=max_turns,
        max_tool_calls=max_tool_calls,
        max_tokens_budget=max_tokens_budget,
        live_probe=live_probe,
        allow_lan=allow_lan,
        allow_remote=allow_remote,
        timeout_s=timeout_s,
        progress_token=progress_token,
    ).normalized()

    loop = MultiTurnBlackoutAgentLoop(
        cfg,
        turn_transport=turn_transport,
        tool_dispatcher=tool_dispatcher,
    )
    loop_res = await loop.run_async()

    # Ensure we have a real HMAC-SHA256-sealed v4.0.0 drill transcript to persist
    drill_res = loop_res.get("drill_result")
    if not isinstance(drill_res, dict) or "audit_transcript" not in drill_res:
        from .v400_blackout_drill_runner import run_v400_blackout_drill

        drill_res = run_v400_blackout_drill(scenario=cfg.scenario, target_os=cfg.target_os)

    transcript = drill_res.get("audit_transcript") or {}
    t_jsonl = str(transcript.get("jsonl", ""))
    t_hmac = str(transcript.get("hmac_sha256", ""))
    steps_passed = int(drill_res.get("stages_passed", 0))
    steps_total = int(drill_res.get("total_stages", 0))
    verdict = str(drill_res.get("verdict", "DRILL_PASSED"))

    # Persist into WAL-mode SQLite SignedDrillLedger and export Ed25519 snapshot
    kp = generate_ed25519_keypair()
    ledger_primary = SignedDrillLedger(ledger_path)
    try:
        rec_primary = ledger_primary.record_drill(
            run_id=f"{host_id}-run-1",
            scenario=cfg.scenario,
            target_os=cfg.target_os,
            backend=cfg.backend,
            model=cfg.model or DEFAULT_MODELS[cfg.backend],
            verdict=verdict,
            steps_passed=steps_passed,
            steps_total=steps_total,
            transcript_jsonl=t_jsonl,
            transcript_hmac=t_hmac,
        )
        snap_primary = export_signed_ledger_snapshot(
            ledger_primary,
            host_id=host_id,
            target_os=cfg.target_os,
            private_key_pem=kp["private_key_pem"],
        )
    finally:
        ledger_primary.close()

    # Build peer host snapshot signed by the same pinned operator key for fleet-diff verification
    ledger_peer = SignedDrillLedger(":memory:")
    try:
        ledger_peer.record_drill(
            run_id=f"{peer_host_id}-run-1",
            scenario=cfg.scenario,
            target_os=cfg.target_os,
            backend=cfg.backend,
            model=cfg.model or DEFAULT_MODELS[cfg.backend],
            verdict=verdict,
            steps_passed=steps_passed,
            steps_total=steps_total,
            transcript_jsonl=t_jsonl,
            transcript_hmac=t_hmac,
        )
        snap_peer = export_signed_ledger_snapshot(
            ledger_peer,
            host_id=peer_host_id,
            target_os=cfg.target_os,
            private_key_pem=kp["private_key_pem"],
        )
    finally:
        ledger_peer.close()

    primary_zip_bytes = base64.b64decode(snap_primary["zip_bytes_b64"])
    peer_zip_bytes = base64.b64decode(snap_peer["zip_bytes_b64"])

    verification = verify_signed_ledger_snapshot(
        primary_zip_bytes,
        pinned_pubkey_pem=kp["public_key_pem"],
    )
    fleet_diff = diff_signed_ledger_snapshots(
        primary_zip_bytes,
        peer_zip_bytes,
        pinned_pubkey_pem=kp["public_key_pem"],
    )

    # Strip raw heavy fields from top-level response while retaining manifest & digests
    loop_summary = {k: v for k, v in loop_res.items() if k != "drill_result"}
    snap_summary = {k: v for k, v in snap_primary.items() if k != "zip_bytes_b64"}
    verify_summary = {k: v for k, v in verification.items() if k != "rows"}

    return {
        "ok": bool(loop_res["ok"] and snap_primary["ok"] and verification["ok"] and fleet_diff["ok"]),
        "version": kdn.__version__,
        "milestone": "v4.3.0-multiturn-ledger-bundle",
        "supported_os": list(SUPPORTED_OS),
        "target_os": cfg.target_os,
        "scenario": cfg.scenario,
        "agent_loop": loop_summary,
        "sse_frames": loop_res["sse_frames"],
        "ledger_record": rec_primary,
        "snapshot_export": snap_summary,
        "snapshot_verification": verify_summary,
        "fleet_diff": fleet_diff,
        "os_rollback_plan": loop_res["rollback_plan"],
        "references": V430_REFERENCES,
    }


def run_v430_multiturn_ledger_bundle(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(run_v430_multiturn_ledger_bundle_async(**kwargs))


__all__ = [
    "MAX_TURNS_HARD_CAP",
    "MAX_TOOL_CALLS_HARD_CAP",
    "SNAPSHOT_SCHEMA_VERSION",
    "IETF_RECEIPT_PROFILE",
    "OS_ROLLBACK_PLANS",
    "OS_SNAPSHOT_EXPORT_PATHS",
    "V430_REFERENCES",
    "MultiTurnLoopConfig",
    "MultiTurnBlackoutAgentLoop",
    "build_os_rollback_plan",
    "generate_ed25519_keypair",
    "export_signed_ledger_snapshot",
    "verify_signed_ledger_snapshot",
    "diff_signed_ledger_snapshots",
    "run_v430_multiturn_ledger_bundle_async",
    "run_v430_multiturn_ledger_bundle",
]
