"""Tests for Project KDN v4.2.0 — Live Ollama / vLLM HTTP Endpoint Adapter,
MCP 2026-07-28 Streamable HTTP Progress SSE & Persistent Signed Drill-Ledger SQLite Store."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, Tuple

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn.mcp.v400_blackout_drill_runner import run_v400_blackout_drill
from kdn.mcp.v420_live_llm_sse_ledger import (
    MCPProgressStream,
    MCP_STREAMABLE_PROTOCOL_VERSION,
    SignedDrillLedger,
    build_inference_request_payload,
    run_v420_live_llm_sse_ledger,
    validate_inference_endpoint,
)


def test_v420_endpoint_ssrf_loopback_guard() -> None:
    assert validate_inference_endpoint("http://127.0.0.1:11434")["ok"] is True
    assert validate_inference_endpoint("http://localhost:8000")["scope"] == "loopback"

    blocked_lan = validate_inference_endpoint("http://192.168.1.50:11434", allow_lan=False)
    assert blocked_lan["ok"] is False
    allowed_lan = validate_inference_endpoint("http://192.168.1.50:11434", allow_lan=True)
    assert allowed_lan["ok"] is True
    assert allowed_lan["scope"] == "rfc1918-lan"

    blocked_remote = validate_inference_endpoint("https://api.example.com/v1")
    assert blocked_remote["ok"] is False


def test_v420_inference_request_payload_builders() -> None:
    sample_tools = [
        {
            "name": "kdn_v400_blackout_drill",
            "description": "Run blackout drill",
            "inputSchema": {"type": "object", "properties": {"scenario": {"type": "string"}}},
        }
    ]
    ollama_path, ollama_body = build_inference_request_payload(
        backend="ollama",
        model="qwen3:8b",
        user_prompt="Run drill",
        tools=sample_tools,
    )
    assert ollama_path == "/api/chat"
    assert ollama_body["model"] == "qwen3:8b"
    assert ollama_body["tools"][0]["function"]["name"] == "kdn_v400_blackout_drill"

    vllm_path, vllm_body = build_inference_request_payload(
        backend="vllm",
        model="Qwen/Qwen3-8B-Instruct",
        user_prompt="Run drill",
        tools=sample_tools,
    )
    assert vllm_path == "/v1/chat/completions"
    assert vllm_body["tool_choice"] == "auto"


def test_v420_mcp_progress_stream_monotonic_and_close_guards() -> None:
    stream = MCPProgressStream(progress_token="tok-420", total=3.0)
    f1 = stream.emit(1.0, "step 1")
    assert "notifications/progress" in f1
    assert '"progressToken":"tok-420"' in f1

    with pytest.raises(ValueError, match="strictly increasing"):
        stream.emit(1.0, "stagnant progress must fail")
    with pytest.raises(ValueError, match="strictly increasing"):
        stream.emit(0.5, "regressing progress must fail")

    f2 = stream.emit(2.0, "step 2")
    assert '"progress":2.0' in f2
    final_frame = stream.finish("req-1", {"ok": True})
    assert '"id":"req-1"' in final_frame
    assert stream.closed is True

    with pytest.raises(RuntimeError, match="after final MCP response"):
        stream.emit(3.0, "cannot emit after close")


def test_v420_sqlite_wal_drill_ledger_persistence_tamper_and_regression(tmp_path: Path) -> None:
    db_file = tmp_path / "kdn_drill_ledger.sqlite3"
    drill1 = run_v400_blackout_drill(scenario="iran-phased-nin-blackout-drill", target_os="linux")
    drill2 = run_v400_blackout_drill(scenario="iran-phased-nin-blackout-drill", target_os="linux")

    ledger = SignedDrillLedger(db_file)
    try:
        # 1. Tampered HMAC must be rejected fail-closed
        bad = ledger.record_drill(
            run_id="bad-run-1",
            scenario="iran-phased-nin-blackout-drill",
            target_os="linux",
            backend="ollama",
            model="qwen3:8b",
            verdict="PASS",
            steps_passed=drill1["stages_passed"],
            steps_total=drill1["total_stages"],
            transcript_jsonl=drill1["audit_transcript"]["jsonl"],
            transcript_hmac="0" * 64,
        )
        assert bad["ok"] is False

        # 2. Persist two valid HMAC-sealed runs and verify hash chain + regression report
        r1 = ledger.record_drill(
            run_id="run-1",
            scenario="iran-phased-nin-blackout-drill",
            target_os="linux",
            backend="ollama",
            model="qwen3:8b",
            verdict=drill1["verdict"],
            steps_passed=drill1["stages_passed"],
            steps_total=drill1["total_stages"],
            transcript_jsonl=drill1["audit_transcript"]["jsonl"],
            transcript_hmac=drill1["audit_transcript"]["hmac_sha256"],
        )
        r2 = ledger.record_drill(
            run_id="run-2",
            scenario="iran-phased-nin-blackout-drill",
            target_os="linux",
            backend="vllm",
            model="Qwen/Qwen3-8B-Instruct",
            verdict=drill2["verdict"],
            steps_passed=drill2["stages_passed"],
            steps_total=drill2["total_stages"],
            transcript_jsonl=drill2["audit_transcript"]["jsonl"],
            transcript_hmac=drill2["audit_transcript"]["hmac_sha256"],
        )
        assert r1["ok"] is True
        assert r2["ok"] is True
        assert r2["prev_chain_hash"] == r1["chain_hash"]

        chain_ok = ledger.verify_chain()
        assert chain_ok["ok"] is True
        assert chain_ok["entries_verified"] == 2

        reg = ledger.compute_regression_report(
            scenario="iran-phased-nin-blackout-drill", target_os="linux"
        )
        assert reg["runs_analyzed"] == 2
        assert reg["regression_detected"] is False
        assert reg["status"] == "STABLE_OR_IMPROVED"
    finally:
        ledger.close()

    # 3. Direct post-hoc SQLite tampering must be caught by verify_chain()
    raw_conn = sqlite3.connect(str(db_file))
    raw_conn.execute("UPDATE drill_runs SET verdict = 'TAMPERED' WHERE run_id = 'run-1'")
    raw_conn.commit()
    raw_conn.close()

    ledger2 = SignedDrillLedger(db_file)
    try:
        tampered_check = ledger2.verify_chain()
        assert tampered_check["ok"] is False
        assert len(tampered_check["broken_rows"]) >= 1
        assert "chain_hash_mismatch" in tampered_check["broken_rows"][0]["reasons"]
    finally:
        ledger2.close()


@pytest.mark.parametrize("backend", ["ollama", "vllm", "llamacpp"])
@pytest.mark.parametrize("target_os", ["windows", "linux", "android-root"])
def test_v420_orchestrator_across_backends_and_os(backend: str, target_os: str) -> None:
    res = run_v420_live_llm_sse_ledger(
        backend=backend,
        scenario="iran-phased-nin-blackout-drill",
        target_os=target_os,
    )
    assert res["ok"] is True
    assert res["version"] == "4.2.0"
    assert res["mcp_streaming"]["protocol_version"] == MCP_STREAMABLE_PROTOCOL_VERSION
    assert res["mcp_streaming"]["progress_notifications_emitted"] == 5
    assert len(res["sse_frames"]) == 6  # 5 progress notifications + 1 final JSON-RPC response
    assert res["drill_ledger"]["chain_verification"]["ok"] is True


def test_v420_injected_transport_hallucination_fail_closed() -> None:
    def _hallucinating_transport(
        _url: str, _body: Dict[str, Any], _timeout: float
    ) -> Tuple[int, Dict[str, Any]]:
        return (
            200,
            {
                "message": {
                    "role": "assistant",
                    "tool_calls": [
                        {"id": "bad_1", "function": {"name": "kdn_nonexistent_magic_tool", "arguments": {}}}
                    ],
                }
            },
        )

    res = run_v420_live_llm_sse_ledger(
        backend="ollama",
        target_os="linux",
        transport=_hallucinating_transport,
    )
    assert res["ok"] is False
    assert len(res["rejected_hallucinations"]) == 1
    assert res["rejected_hallucinations"][0]["name"] == "kdn_nonexistent_magic_tool"


def test_v420_fastapi_json_sse_and_supervised_section_61() -> None:
    from kdn.gui.app import app

    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v420-live-llm-sse-ledger",
        json={"backend": "vllm", "target_os": "android-root"},
    )
    assert r_json.status_code == 200
    body = r_json.json()
    assert body["ok"] is True
    assert body["drill_ledger"]["recommended_os_path"] == "/data/adb/kdn/drill_ledger.sqlite3"

    r_sse = client.post(
        "/api/v2/mcp/v420-stream-progress",
        json={"backend": "ollama", "target_os": "windows", "progress_token": "sse-win-1"},
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert r_sse.headers["mcp-protocol-version"] == MCP_STREAMABLE_PROTOCOL_VERSION
    assert "notifications/progress" in r_sse.text
    assert '"progressToken":"sse-win-1"' in r_sse.text

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v420-live-llm-sse-ledger" in r_ui.text
    assert "streamV420McpProgress" in r_ui.text


def test_v420_mcp_tool_132_and_cli_136() -> None:
    import asyncio
    from kdn.cli import cli
    from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA

    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v420_live_llm_sse_ledger" in names
    assert len(names) >= 132

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v420_live_llm_sse_ledger",
            {"backend": "ollama", "target_os": "linux"},
        )
    )
    assert mcp_res["ok"] is True

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v420-live-llm-sse-ledger", "--backend", "llamacpp", "--target-os", "windows"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["backend"] == "llamacpp"
