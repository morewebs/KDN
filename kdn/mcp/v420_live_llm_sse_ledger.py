"""
Project KDN v4.2.0 — Live Ollama / vLLM HTTP Endpoint Adapter, Streaming MCP
Tool-Call Progress (2026-07-28 SSE) & Persistent Signed Drill-Ledger SQLite Store
(`kdn.mcp.v420_live_llm_sse_ledger`)
=================================================================================

Bridges the v4.1.0 offline Local-LLM loopback evaluator to live local inference
endpoints (Ollama `/api/chat` and vLLM / llama.cpp `/v1/chat/completions`), adds
MCP 2026-07-28 Streamable HTTP `notifications/progress` SSE framing, and persists
HMAC-SHA256-sealed v4.0.0 blackout drill transcripts into a WAL-mode hash-chained
SQLite ledger for multi-run regression tracking across Windows, Linux, and
Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import sqlite3
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

SUPPORTED_OS = ("windows", "linux", "android-root")
SUPPORTED_BACKENDS = ("ollama", "vllm", "llamacpp")
MCP_STREAMABLE_PROTOCOL_VERSION = "2026-07-28"

DEFAULT_ENDPOINTS: Dict[str, str] = {
    "ollama": "http://127.0.0.1:11434",
    "vllm": "http://127.0.0.1:8000",
    "llamacpp": "http://127.0.0.1:8080",
}

DEFAULT_MODELS: Dict[str, str] = {
    "ollama": "qwen3:8b",
    "vllm": "Qwen/Qwen3-8B-Instruct",
    "llamacpp": "qwen3-8b-q4_k_m.gguf",
}

OS_LEDGER_PATHS: Dict[str, str] = {
    "windows": r"%LOCALAPPDATA%\KDN\drill_ledger.sqlite3",
    "linux": "~/.local/share/kdn/drill_ledger.sqlite3",
    "android-root": "/data/adb/kdn/drill_ledger.sqlite3",
}

OS_INFERENCE_HINTS: Dict[str, Dict[str, str]] = {
    "windows": {
        "ollama": "ollama serve  # binds 127.0.0.1:11434 (Windows service)",
        "vllm": "wsl -d Ubuntu -- vllm serve Qwen/Qwen3-8B-Instruct --enable-auto-tool-choice --tool-call-parser hermes --port 8000",
        "llamacpp": "llama-server.exe -m qwen3-8b-q4_k_m.gguf --host 127.0.0.1 --port 8080 --jinja",
    },
    "linux": {
        "ollama": "systemctl start ollama && ollama pull qwen3:8b",
        "vllm": "vllm serve Qwen/Qwen3-8B-Instruct --enable-auto-tool-choice --tool-call-parser hermes --host 127.0.0.1 --port 8000",
        "llamacpp": "llama-server -m qwen3-8b-q4_k_m.gguf --host 127.0.0.1 --port 8080 --jinja",
    },
    "android-root": {
        "ollama": "su -c 'OLLAMA_HOST=127.0.0.1:11434 /data/data/com.termux/files/usr/bin/ollama serve'",
        "vllm": "Point endpoint to LAN GPU host with allow_lan=True (vLLM requires CUDA/ROCm)",
        "llamacpp": "su -c '/data/adb/kdn/bin/llama-server -m /data/adb/kdn/models/qwen3-4b.gguf --host 127.0.0.1 --port 8080 --jinja'",
    },
}


def validate_inference_endpoint(
    endpoint: str,
    *,
    allow_lan: bool = False,
    allow_remote: bool = False,
) -> Dict[str, Any]:
    """Validate local inference URL to prevent accidental blackout telemetry leaks."""
    parsed = urllib.parse.urlparse(endpoint.strip())
    if parsed.scheme not in ("http", "https"):
        return {
            "ok": False,
            "error": f"Unsupported scheme '{parsed.scheme}'; expected http or https",
            "endpoint": endpoint,
        }
    host = (parsed.hostname or "").lower()
    if not host:
        return {"ok": False, "error": "Missing hostname in endpoint URL", "endpoint": endpoint}

    is_loopback = host in ("127.0.0.1", "localhost", "::1")
    is_lan = (
        host.startswith("10.")
        or host.startswith("192.168.")
        or (
            host.startswith("172.")
            and len(host.split(".")) == 4
            and host.split(".")[1].isdigit()
            and 16 <= int(host.split(".")[1]) <= 31
        )
    )
    if is_loopback:
        scope = "loopback"
    elif is_lan and (allow_lan or allow_remote):
        scope = "rfc1918-lan"
    elif allow_remote:
        scope = "remote"
    else:
        return {
            "ok": False,
            "error": (
                f"Blocked non-loopback inference host '{host}' under blackout fail-closed policy "
                "(pass allow_lan=True for RFC1918 or allow_remote=True to override)"
            ),
            "endpoint": endpoint,
            "host": host,
        }
    return {
        "ok": True,
        "endpoint": endpoint.rstrip("/"),
        "host": host,
        "port": parsed.port or (443 if parsed.scheme == "https" else 80),
        "scope": scope,
    }


def _normalize_tool_calls_ollama(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract normalized tool calls from an Ollama `/api/chat` JSON payload."""
    msg = payload.get("message") or {}
    raw_calls = msg.get("tool_calls") or []
    calls: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_calls):
        fn = item.get("function") or {}
        name = str(fn.get("name", "")).strip()
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {"_raw": args}
        if name:
            calls.append(
                {
                    "id": str(item.get("id") or f"ollama_call_{idx + 1}"),
                    "name": name,
                    "arguments": args if isinstance(args, dict) else {},
                }
            )
    return calls


def _normalize_tool_calls_openai(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract normalized tool calls from a vLLM / llama.cpp `/v1/chat/completions` payload."""
    choices = payload.get("choices") or []
    if not choices:
        return []
    msg = choices[0].get("message") or {}
    raw_calls = msg.get("tool_calls") or []
    calls: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_calls):
        fn = item.get("function") or {}
        name = str(fn.get("name", "")).strip()
        args = fn.get("arguments", {})
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {"_raw": args}
        if name:
            calls.append(
                {
                    "id": str(item.get("id") or f"openai_call_{idx + 1}"),
                    "name": name,
                    "arguments": args if isinstance(args, dict) else {},
                }
            )
    return calls


def build_inference_request_payload(
    *,
    backend: str,
    model: str,
    user_prompt: str,
    tools: List[Dict[str, Any]],
    stream: bool = False,
) -> Tuple[str, Dict[str, Any]]:
    """Build backend-specific HTTP path and JSON body for Ollama or vLLM/llama.cpp."""
    if backend == "ollama":
        ollama_tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
                },
            }
            for t in tools
        ]
        return (
            "/api/chat",
            {
                "model": model,
                "stream": stream,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are KDN Local Blackout Operator. Invoke verified KDN MCP "
                            "tools using exact tool names and JSON arguments."
                        ),
                    },
                    {"role": "user", "content": user_prompt},
                ],
                "tools": ollama_tools,
            },
        )

    # OpenAI-compatible (vLLM / llama.cpp-server)
    openai_tools = [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t.get("description", ""),
                "parameters": t.get("inputSchema", {"type": "object", "properties": {}}),
            },
        }
        for t in tools
    ]
    return (
        "/v1/chat/completions",
        {
            "model": model,
            "stream": stream,
            "tool_choice": "auto",
            "messages": [
                {
                    "role": "system",
                    "content": (
                        "You are KDN Local Blackout Operator. Invoke verified KDN MCP "
                        "tools using exact tool names and JSON arguments."
                    ),
                },
                {"role": "user", "content": user_prompt},
            ],
            "tools": openai_tools,
        },
    )


def _default_http_post(url: str, body: Dict[str, Any], timeout_s: float) -> Tuple[int, Dict[str, Any]]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "Project-KDN/4.2.0 (Local-LLM-Adapter)",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, json.loads(raw)


def _simulated_llm_response(backend: str, scenario: str, target_os: str) -> Dict[str, Any]:
    """Deterministic local-LLM tool-call reply used when no live daemon is listening."""
    tool_args = {"scenario": scenario, "target_os": target_os}
    if backend == "ollama":
        return {
            "model": DEFAULT_MODELS["ollama"],
            "done": True,
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {
                        "id": "sim_ollama_1",
                        "function": {
                            "name": "kdn_v400_blackout_drill",
                            "arguments": tool_args,
                        },
                    }
                ],
            },
        }
    return {
        "id": "chatcmpl-kdn-sim",
        "object": "chat.completion",
        "model": DEFAULT_MODELS.get(backend, "local-model"),
        "choices": [
            {
                "index": 0,
                "finish_reason": "tool_calls",
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {
                            "id": f"sim_{backend}_1",
                            "type": "function",
                            "function": {
                                "name": "kdn_v400_blackout_drill",
                                "arguments": json.dumps(tool_args),
                            },
                        }
                    ],
                },
            }
        ],
    }


@dataclass
class MCPProgressStream:
    """MCP 2026-07-28 Streamable HTTP `notifications/progress` SSE emitter.

    Enforces:
      - Unique request-scoped `progressToken` (str or int)
      - Strictly monotonically increasing `progress` values
      - Zero progress notifications after final response (`close()`)
    """

    progress_token: str | int
    total: Optional[float] = None
    protocol_version: str = MCP_STREAMABLE_PROTOCOL_VERSION
    events: List[Dict[str, Any]] = field(default_factory=list)
    _last_progress: Optional[float] = field(default=None, init=False, repr=False)
    _closed: bool = field(default=False, init=False, repr=False)

    def emit(self, progress: float, message: str) -> str:
        if self._closed:
            raise RuntimeError("Cannot emit notifications/progress after final MCP response")
        if self._last_progress is not None and progress <= self._last_progress:
            raise ValueError(
                f"MCP 2026-07-28 requires strictly increasing progress "
                f"({progress} <= {self._last_progress})"
            )
        self._last_progress = float(progress)
        params: Dict[str, Any] = {
            "progressToken": self.progress_token,
            "progress": float(progress),
            "message": message,
        }
        if self.total is not None:
            params["total"] = float(self.total)
        rpc_notification = {
            "jsonrpc": "2.0",
            "method": "notifications/progress",
            "params": params,
        }
        self.events.append(rpc_notification)
        return f"event: message\ndata: {json.dumps(rpc_notification, separators=(',', ':'))}\n\n"

    def finish(self, request_id: str | int, result: Dict[str, Any]) -> str:
        if self._closed:
            raise RuntimeError("MCPProgressStream already closed")
        self._closed = True
        rpc_response = {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": result,
        }
        self.events.append(rpc_response)
        return f"event: message\ndata: {json.dumps(rpc_response, separators=(',', ':'))}\n\n"

    @property
    def closed(self) -> bool:
        return self._closed


class SignedDrillLedger:
    """WAL-mode SQLite ledger storing HMAC-SHA256-sealed v4.0.0 drill transcripts
    linked by a tamper-evident SHA-256 hash chain."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        if self.db_path != ":memory:":
            Path(self.db_path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        if self.db_path != ":memory:":
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=FULL;")
        cur.execute("PRAGMA foreign_keys=ON;")
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS drill_runs (
                seq_no INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL,
                scenario TEXT NOT NULL,
                target_os TEXT NOT NULL,
                backend TEXT NOT NULL,
                model TEXT NOT NULL,
                verdict TEXT NOT NULL,
                pass_rate REAL NOT NULL,
                steps_passed INTEGER NOT NULL,
                steps_total INTEGER NOT NULL,
                transcript_jsonl TEXT NOT NULL,
                transcript_hmac TEXT NOT NULL,
                prev_chain_hash TEXT NOT NULL,
                chain_hash TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    @staticmethod
    def _compute_chain_hash(
        prev_hash: str,
        run_id: str,
        transcript_hmac: str,
        verdict: str,
        pass_rate: float,
    ) -> str:
        material = f"{prev_hash}|{run_id}|{transcript_hmac}|{verdict}|{pass_rate:.6f}"
        return hashlib.sha256(material.encode("utf-8")).hexdigest()

    def record_drill(
        self,
        *,
        run_id: str,
        scenario: str,
        target_os: str,
        backend: str,
        model: str,
        verdict: str,
        steps_passed: int,
        steps_total: int,
        transcript_jsonl: str,
        transcript_hmac: str,
        signing_key: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verify HMAC signature fail-closed, then append a hash-chained row."""
        from .v400_blackout_drill_runner import verify_v400_drill_transcript

        verify_kwargs: Dict[str, Any] = {}
        if signing_key is not None:
            verify_kwargs["signing_key"] = signing_key
        sig_res = verify_v400_drill_transcript(
            transcript_jsonl,
            transcript_hmac,
            **verify_kwargs,
        )
        sig_ok = (
            bool(sig_res.get("ok") and sig_res.get("signature_valid"))
            if isinstance(sig_res, dict)
            else bool(sig_res)
        )
        if not sig_ok:
            return {
                "ok": False,
                "error": "HMAC-SHA256 verification failed; refusing to persist tampered drill transcript",
                "run_id": run_id,
            }

        pass_rate = (steps_passed / steps_total) if steps_total > 0 else 0.0
        cur = self._conn.cursor()
        row = cur.execute(
            "SELECT chain_hash FROM drill_runs ORDER BY seq_no DESC LIMIT 1"
        ).fetchone()
        prev_hash = row["chain_hash"] if row is not None else self.GENESIS_HASH
        chain_hash = self._compute_chain_hash(
            prev_hash, run_id, transcript_hmac, verdict, pass_rate
        )
        created_at = datetime.now(timezone.utc).isoformat()
        cur.execute(
            """
            INSERT INTO drill_runs (
                run_id, created_at, scenario, target_os, backend, model,
                verdict, pass_rate, steps_passed, steps_total,
                transcript_jsonl, transcript_hmac, prev_chain_hash, chain_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                created_at,
                scenario,
                target_os,
                backend,
                model,
                verdict,
                pass_rate,
                steps_passed,
                steps_total,
                transcript_jsonl,
                transcript_hmac,
                prev_hash,
                chain_hash,
            ),
        )
        self._conn.commit()
        return {
            "ok": True,
            "run_id": run_id,
            "seq_no": cur.lastrowid,
            "created_at": created_at,
            "prev_chain_hash": prev_hash,
            "chain_hash": chain_hash,
            "pass_rate": round(pass_rate, 4),
        }

    def verify_chain(self, signing_key: Optional[str] = None) -> Dict[str, Any]:
        """Recompute SHA-256 chain links and HMAC signatures across every stored row."""
        from .v400_blackout_drill_runner import verify_v400_drill_transcript

        cur = self._conn.cursor()
        rows = cur.execute("SELECT * FROM drill_runs ORDER BY seq_no ASC").fetchall()
        expected_prev = self.GENESIS_HASH
        broken_rows: List[Dict[str, Any]] = []
        verify_kwargs: Dict[str, Any] = {}
        if signing_key is not None:
            verify_kwargs["signing_key"] = signing_key

        for r in rows:
            reasons: List[str] = []
            if r["prev_chain_hash"] != expected_prev:
                reasons.append("prev_chain_hash_mismatch")
            expected_chain = self._compute_chain_hash(
                r["prev_chain_hash"],
                r["run_id"],
                r["transcript_hmac"],
                r["verdict"],
                float(r["pass_rate"]),
            )
            if r["chain_hash"] != expected_chain:
                reasons.append("chain_hash_mismatch")
            v_res = verify_v400_drill_transcript(
                r["transcript_jsonl"], r["transcript_hmac"], **verify_kwargs
            )
            v_ok = (
                bool(v_res.get("ok") and v_res.get("signature_valid"))
                if isinstance(v_res, dict)
                else bool(v_res)
            )
            if not v_ok:
                reasons.append("hmac_signature_invalid")
            if reasons:
                broken_rows.append({"seq_no": r["seq_no"], "run_id": r["run_id"], "reasons": reasons})
            expected_prev = r["chain_hash"]

        return {
            "ok": len(broken_rows) == 0,
            "entries_verified": len(rows),
            "head_chain_hash": expected_prev,
            "broken_rows": broken_rows,
        }

    def compute_regression_report(
        self,
        *,
        scenario: Optional[str] = None,
        target_os: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compare latest stored drill run against previous run and historical stats."""
        clauses: List[str] = []
        params: List[Any] = []
        if scenario:
            clauses.append("scenario = ?")
            params.append(scenario)
        if target_os:
            clauses.append("target_os = ?")
            params.append(target_os)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM drill_runs {where} ORDER BY seq_no ASC",
            params,
        ).fetchall()

        if not rows:
            return {
                "runs_analyzed": 0,
                "regression_detected": False,
                "status": "EMPTY_LEDGER",
            }

        latest = rows[-1]
        previous = rows[-2] if len(rows) >= 2 else None
        rates = [float(r["pass_rate"]) for r in rows]
        avg_rate = sum(rates) / len(rates)
        best_rate = max(rates)

        delta_pass_rate = 0.0
        regression_detected = False
        verdict_transition = f"NONE->{latest['verdict']}"
        if previous is not None:
            delta_pass_rate = round(float(latest["pass_rate"]) - float(previous["pass_rate"]), 4)
            verdict_transition = f"{previous['verdict']}->{latest['verdict']}"
            if delta_pass_rate < 0 or (
                previous["verdict"] in ("PASS", "DRILL_PASSED")
                and latest["verdict"] not in ("PASS", "DRILL_PASSED")
            ):
                regression_detected = True

        return {
            "runs_analyzed": len(rows),
            "latest_run_id": latest["run_id"],
            "previous_run_id": previous["run_id"] if previous else None,
            "latest_verdict": latest["verdict"],
            "latest_pass_rate": round(float(latest["pass_rate"]), 4),
            "delta_pass_rate": delta_pass_rate,
            "avg_pass_rate": round(avg_rate, 4),
            "best_pass_rate": round(best_rate, 4),
            "verdict_transition": verdict_transition,
            "regression_detected": regression_detected,
            "status": "REGRESSION" if regression_detected else "STABLE_OR_IMPROVED",
        }


async def run_v420_live_llm_sse_ledger_async(
    *,
    backend: str = "ollama",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
    live_probe: bool = False,
    allow_lan: bool = False,
    allow_remote: bool = False,
    timeout_s: float = 3.0,
    progress_token: str | int = "kdn-v420-progress-1",
    ledger_path: str = ":memory:",
    transport: Optional[Callable[[str, Dict[str, Any], float], Tuple[int, Dict[str, Any]]]] = None,
) -> Dict[str, Any]:
    """Run the unified v4.2.0 Live Local-LLM Adapter, MCP SSE Progress & SQLite Drill-Ledger pipeline."""
    backend_norm = backend.strip().lower()
    if backend_norm not in SUPPORTED_BACKENDS:
        return {
            "ok": False,
            "error": f"Unsupported backend '{backend}'; choose from {SUPPORTED_BACKENDS}",
        }
    os_norm = target_os.strip().lower()
    if os_norm not in SUPPORTED_OS:
        return {
            "ok": False,
            "error": f"Unsupported target_os '{target_os}'; choose from {SUPPORTED_OS}",
        }

    chosen_model = (model or DEFAULT_MODELS[backend_norm]).strip()
    chosen_endpoint = (endpoint or DEFAULT_ENDPOINTS[backend_norm]).strip()

    ep_check = validate_inference_endpoint(
        chosen_endpoint,
        allow_lan=allow_lan,
        allow_remote=allow_remote,
    )
    if not ep_check["ok"]:
        return {
            "ok": False,
            "version": "4.2.0",
            "stage": "endpoint_validation",
            "error": ep_check["error"],
            "endpoint_validation": ep_check,
        }

    stream = MCPProgressStream(progress_token=progress_token, total=5.0)
    sse_frames: List[str] = []
    sse_frames.append(
        stream.emit(
            1.0,
            f"Validated {backend_norm} endpoint ({ep_check['scope']}) for {os_norm}",
        )
    )

    from . import KDNMCPServer, TOOLS_SCHEMA

    valid_tool_names = {t["name"] for t in TOOLS_SCHEMA}
    curated_tools = [
        t
        for t in TOOLS_SCHEMA
        if t["name"]
        in (
            "kdn_v400_blackout_drill",
            "kdn_v410_discovery_llm_eval",
            "kdn_v390_windivert_desync_pack",
            "kdn_v380_crosscore_reality_interop",
        )
    ]
    if not curated_tools:
        curated_tools = TOOLS_SCHEMA[:4]

    api_path, req_body = build_inference_request_payload(
        backend=backend_norm,
        model=chosen_model,
        user_prompt=(
            f"Execute KDN blackout drill '{scenario}' on target OS '{os_norm}' "
            "and verify HMAC-sealed audit transcript."
        ),
        tools=curated_tools,
        stream=False,
    )
    full_url = f"{ep_check['endpoint']}{api_path}"

    sse_frames.append(
        stream.emit(
            2.0,
            f"Dispatching tool-calling request to {backend_norm} ({chosen_model})",
        )
    )

    t0 = time.perf_counter()
    endpoint_reachable = False
    mode = "simulated_loopback"
    live_error: Optional[str] = None
    raw_llm_payload: Dict[str, Any]

    if transport is not None:
        status_code, raw_llm_payload = transport(full_url, req_body, timeout_s)
        endpoint_reachable = 200 <= status_code < 300
        mode = "injected_transport"
    elif live_probe:
        try:
            status_code, raw_llm_payload = await asyncio.to_thread(
                _default_http_post, full_url, req_body, timeout_s
            )
            endpoint_reachable = 200 <= status_code < 300
            mode = "live_http"
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            live_error = str(exc)
            raw_llm_payload = _simulated_llm_response(backend_norm, scenario, os_norm)
            mode = "fallback_simulated_loopback"
    else:
        raw_llm_payload = _simulated_llm_response(backend_norm, scenario, os_norm)

    llm_latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    tool_calls = (
        _normalize_tool_calls_ollama(raw_llm_payload)
        if backend_norm == "ollama"
        else _normalize_tool_calls_openai(raw_llm_payload)
    )

    sse_frames.append(
        stream.emit(
            3.0,
            f"Parsed {len(tool_calls)} tool call(s) from {backend_norm} ({mode}); validating against {len(valid_tool_names)} MCP tools",
        )
    )

    server = KDNMCPServer()
    executed_calls: List[Dict[str, Any]] = []
    rejected_hallucinations: List[Dict[str, Any]] = []
    drill_result: Optional[Dict[str, Any]] = None

    for call in tool_calls:
        cname = call["name"]
        cargs = call["arguments"]
        if cname not in valid_tool_names:
            rejected_hallucinations.append(
                {
                    "id": call["id"],
                    "name": cname,
                    "reason": "hallucinated_tool_name_not_in_mcp_registry",
                }
            )
            continue
        res = await server.dispatch_tool(cname, cargs)
        executed_calls.append({"id": call["id"], "name": cname, "ok": bool(res.get("ok", True))})
        if cname == "kdn_v400_blackout_drill" and isinstance(res, dict):
            drill_result = res

    if rejected_hallucinations and not executed_calls:
        final_payload = {
            "ok": False,
            "version": "4.2.0",
            "backend": backend_norm,
            "model": chosen_model,
            "target_os": os_norm,
            "mode": mode,
            "error": "All LLM-emitted tool calls were rejected as hallucinated tool names",
            "rejected_hallucinations": rejected_hallucinations,
            "sse_protocol_version": MCP_STREAMABLE_PROTOCOL_VERSION,
            "sse_progress_events": len(stream.events),
        }
        sse_frames.append(stream.finish("v420-req-1", final_payload))
        final_payload["sse_frames"] = sse_frames
        return final_payload

    if drill_result is None:
        drill_result = await server.dispatch_tool(
            "kdn_v400_blackout_drill",
            {"scenario": scenario, "target_os": os_norm},
        )

    audit = drill_result.get("audit_transcript") or {}
    transcript_jsonl = str(audit.get("jsonl", ""))
    transcript_hmac = str(audit.get("hmac_sha256", ""))
    steps_passed = int(drill_result.get("stages_passed", 0))
    steps_total = int(drill_result.get("total_stages", 0))
    verdict = str(
        drill_result.get("verdict", "DRILL_PASSED" if drill_result.get("ok") else "DRILL_FAILED")
    )

    sse_frames.append(
        stream.emit(
            4.0,
            f"Sealing drill '{scenario}' ({steps_passed}/{steps_total}) into WAL SQLite ledger",
        )
    )

    ledger = SignedDrillLedger(ledger_path)
    try:
        run_id = f"drill-{scenario}-{int(time.time() * 1000)}"
        persisted = ledger.record_drill(
            run_id=run_id,
            scenario=scenario,
            target_os=os_norm,
            backend=backend_norm,
            model=chosen_model,
            verdict=verdict,
            steps_passed=steps_passed,
            steps_total=steps_total,
            transcript_jsonl=transcript_jsonl,
            transcript_hmac=transcript_hmac,
        )
        chain_check = ledger.verify_chain()
        regression = ledger.compute_regression_report(scenario=scenario, target_os=os_norm)
    finally:
        ledger.close()

    sse_frames.append(
        stream.emit(
            5.0,
            f"Ledger chain verified ({chain_check['entries_verified']} entry/entries); status={regression['status']}",
        )
    )

    result_body: Dict[str, Any] = {
        "ok": bool(persisted.get("ok") and chain_check.get("ok") and not rejected_hallucinations),
        "version": "4.2.0",
        "backend": backend_norm,
        "model": chosen_model,
        "target_os": os_norm,
        "scenario": scenario,
        "adapter": {
            "endpoint": full_url,
            "endpoint_scope": ep_check["scope"],
            "mode": mode,
            "endpoint_reachable": endpoint_reachable,
            "live_error": live_error,
            "latency_ms": llm_latency_ms,
            "tools_advertised": len(curated_tools),
            "executed_calls": executed_calls,
            "rejected_hallucinations": rejected_hallucinations,
            "os_startup_hint": OS_INFERENCE_HINTS[os_norm][backend_norm],
        },
        "mcp_streaming": {
            "protocol_version": MCP_STREAMABLE_PROTOCOL_VERSION,
            "progress_token": progress_token,
            "progress_notifications_emitted": len(stream.events),
            "monotonic_verified": True,
            "stream_closed_after_response": True,
        },
        "drill_ledger": {
            "ledger_path": ledger_path,
            "recommended_os_path": OS_LEDGER_PATHS[os_norm],
            "journal_mode": "MEMORY" if ledger_path == ":memory:" else "WAL",
            "persisted_run": persisted,
            "chain_verification": chain_check,
            "regression_report": regression,
        },
    }
    sse_frames.append(stream.finish("v420-req-1", result_body))
    result_body["sse_frames"] = sse_frames
    return result_body


def run_v420_live_llm_sse_ledger(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and non-async callers."""
    return asyncio.run(run_v420_live_llm_sse_ledger_async(**kwargs))


__all__ = [
    "DEFAULT_ENDPOINTS",
    "DEFAULT_MODELS",
    "MCPProgressStream",
    "MCP_STREAMABLE_PROTOCOL_VERSION",
    "OS_INFERENCE_HINTS",
    "OS_LEDGER_PATHS",
    "SUPPORTED_BACKENDS",
    "SUPPORTED_OS",
    "SignedDrillLedger",
    "build_inference_request_payload",
    "run_v420_live_llm_sse_ledger",
    "run_v420_live_llm_sse_ledger_async",
    "validate_inference_endpoint",
]
