"""
Comprehensive pytest suite for Project KDN v4.3.0:
  - Bounded Multi-Turn Local-LLM Autonomous Recovery Loop (Ollama / vLLM / llama.cpp)
  - Tool-result feedback, cycle circuit breaker, hallucination rejection, token/call budgets
  - OS-scoped rollback plan emission (Windows, Linux, Rooted Android su)
  - Ed25519-signed drill-ledger .zip snapshot export & offline verification
  - Tamper detection & pinned operator key enforcement (fail-closed)
  - Cross-host fleet-diff regression detection & remediation
  - FastAPI JSON + MCP 2026-07-28 SSE endpoints, MCP tool #133, CLI #137, Workbench Section 62
"""

from __future__ import annotations

import asyncio
import base64
import io
import json
import zipfile
from pathlib import Path

from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import AutonomousBlackoutAgent, KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v400_blackout_drill_runner import run_v400_blackout_drill
from kdn.mcp.v420_live_llm_sse_ledger import (
    MCP_STREAMABLE_PROTOCOL_VERSION,
    SignedDrillLedger,
)
from kdn.mcp.v430_multiturn_ledger_bundle import (
    IETF_RECEIPT_PROFILE,
    MAX_TURNS_HARD_CAP,
    SNAPSHOT_SCHEMA_VERSION,
    MultiTurnBlackoutAgentLoop,
    MultiTurnLoopConfig,
    diff_signed_ledger_snapshots,
    export_signed_ledger_snapshot,
    generate_ed25519_keypair,
    run_v430_multiturn_ledger_bundle,
    verify_signed_ledger_snapshot,
)


def _seed_ledger(
    *,
    scenario: str = "iran-phased-nin-blackout-drill",
    target_os: str = "linux",
    run_id: str = "run-1",
    verdict_override: str | None = None,
    steps_passed_override: int | None = None,
) -> SignedDrillLedger:
    drill = run_v400_blackout_drill(scenario=scenario, target_os=target_os)
    transcript = drill["audit_transcript"]
    ledger = SignedDrillLedger(":memory:")
    rec = ledger.record_drill(
        run_id=run_id,
        scenario=scenario,
        target_os=target_os,
        backend="ollama",
        model="qwen3:8b",
        verdict=verdict_override or drill["verdict"],
        steps_passed=steps_passed_override if steps_passed_override is not None else drill["stages_passed"],
        steps_total=drill["total_stages"],
        transcript_jsonl=transcript["jsonl"],
        transcript_hmac=transcript["hmac_sha256"],
    )
    assert rec["ok"] is True
    return ledger


def test_v430_multiturn_loop_ollama_and_vllm_complete():
    for backend, target_os in (("ollama", "linux"), ("vllm", "windows"), ("llamacpp", "android-root")):
        cfg = MultiTurnLoopConfig(backend=backend, target_os=target_os, max_turns=4)
        res = asyncio.run(MultiTurnBlackoutAgentLoop(cfg).run_async())
        assert res["ok"] is True
        assert res["stop_reason"] == "COMPLETED"
        assert res["turns_executed"] == 3
        assert res["tool_calls_executed"] == 2
        assert res["rollback_triggered"] is False
        assert res["rollback_plan"]["target_os"] == target_os
        assert len(res["sse_frames"]) >= 4
        assert all("notifications/progress" in f for f in res["sse_frames"])


def test_v430_multiturn_loop_ssrf_guard_blocks_remote_host():
    cfg = MultiTurnLoopConfig(
        backend="ollama",
        endpoint="http://198.51.100.42:11434",
        target_os="windows",
        allow_lan=False,
        allow_remote=False,
    )
    res = asyncio.run(MultiTurnBlackoutAgentLoop(cfg).run_async())
    assert res["ok"] is False
    assert res["stop_reason"] == "SSRF_ENDPOINT_BLOCKED"
    assert res["rollback_triggered"] is True
    assert "WinDivert" in " ".join(res["rollback_plan"]["commands"])


def test_v430_multiturn_loop_rejects_hallucinated_tool_fail_closed():
    def _hallucinating_transport(turn_idx, messages, tools):
        return {
            "model": "qwen3:8b",
            "message": {
                "role": "assistant",
                "content": "",
                "tool_calls": [
                    {"id": "bad_1", "function": {"name": "kdn_nonexistent_magic_tool", "arguments": {}}}
                ],
            },
            "prompt_eval_count": 100,
            "eval_count": 20,
        }

    cfg = MultiTurnLoopConfig(backend="ollama", target_os="android-root", max_turns=4)
    res = asyncio.run(
        MultiTurnBlackoutAgentLoop(cfg, turn_transport=_hallucinating_transport).run_async()
    )
    assert res["ok"] is False
    assert res["stop_reason"] == "HALLUCINATION_REJECTED"
    assert len(res["hallucination_rejections"]) == 1
    assert res["hallucination_rejections"][0]["tool_name"] == "kdn_nonexistent_magic_tool"
    assert res["rollback_triggered"] is True
    assert any("su -c" in cmd for cmd in res["rollback_plan"]["commands"])


def test_v430_multiturn_loop_duplicate_call_cycle_breaker():
    def _stuck_transport(turn_idx, messages, tools):
        return {
            "model": "Qwen/Qwen3-8B-Instruct",
            "choices": [
                {
                    "message": {
                        "role": "assistant",
                        "content": None,
                        "tool_calls": [
                            {
                                "id": f"dup_{turn_idx}",
                                "type": "function",
                                "function": {
                                    "name": "kdn_v400_blackout_drill",
                                    "arguments": json.dumps(
                                        {"scenario": "iran-phased-nin-blackout-drill", "target_os": "linux"}
                                    ),
                                },
                            }
                        ],
                    }
                }
            ],
            "usage": {"total_tokens": 200},
        }

    cfg = MultiTurnLoopConfig(backend="vllm", target_os="linux", max_turns=5)
    res = asyncio.run(MultiTurnBlackoutAgentLoop(cfg, turn_transport=_stuck_transport).run_async())
    assert res["ok"] is False
    assert res["stop_reason"] == "DUPLICATE_CALL_CYCLE_BREAKER"
    assert res["turns_executed"] == 2
    assert res["tool_calls_executed"] == 1
    assert res["rollback_triggered"] is True


def test_v430_multiturn_loop_enforces_token_budget_and_hard_cap():
    cfg_cap = MultiTurnLoopConfig(max_turns=99).normalized()
    assert cfg_cap.max_turns == MAX_TURNS_HARD_CAP

    def _huge_token_transport(turn_idx, messages, tools):
        return {
            "model": "qwen3:8b",
            "message": {"role": "assistant", "content": "ok", "tool_calls": []},
            "prompt_eval_count": 5000,
            "eval_count": 5000,
        }

    cfg = MultiTurnLoopConfig(backend="ollama", max_tokens_budget=512, target_os="linux")
    res = asyncio.run(MultiTurnBlackoutAgentLoop(cfg, turn_transport=_huge_token_transport).run_async())
    assert res["ok"] is False
    assert res["stop_reason"] == "TOKEN_BUDGET_EXCEEDED"
    assert res["rollback_triggered"] is True


def test_v430_ed25519_snapshot_export_verify_and_tamper_detection(tmp_path: Path):
    kp = generate_ed25519_keypair()
    foreign_kp = generate_ed25519_keypair()
    ledger = _seed_ledger(run_id="node-a-1", target_os="linux")
    zip_path = tmp_path / "node_a_snapshot.zip"
    try:
        exp = export_signed_ledger_snapshot(
            ledger,
            host_id="node-a",
            target_os="linux",
            private_key_pem=kp["private_key_pem"],
            output_zip_path=zip_path,
        )
    finally:
        ledger.close()

    assert exp["ok"] is True
    assert zip_path.exists()
    assert len(exp["signature_hex"]) == 128
    assert exp["manifest"]["schema_version"] == SNAPSHOT_SCHEMA_VERSION
    assert exp["manifest"]["ietf_receipt_profile"] == IETF_RECEIPT_PROFILE

    # Valid offline verification with pinned operator key
    ok_res = verify_signed_ledger_snapshot(zip_path, pinned_pubkey_pem=kp["public_key_pem"])
    assert ok_res["ok"] is True
    assert ok_res["signature_valid"] is True
    assert ok_res["rows_digest_valid"] is True
    assert ok_res["chain_valid"] is True
    assert ok_res["hmac_valid"] is True
    assert ok_res["pinned_key_matched"] is True

    # Fail-closed when verified against a foreign pinned key
    foreign_res = verify_signed_ledger_snapshot(zip_path, pinned_pubkey_pem=foreign_kp["public_key_pem"])
    assert foreign_res["ok"] is False
    assert foreign_res["pinned_key_matched"] is False

    # Fail-closed when ledger_rows.jsonl is tampered inside the zip
    tampered_buf = io.BytesIO()
    with zipfile.ZipFile(zip_path, "r") as src, zipfile.ZipFile(tampered_buf, "w") as dst:
        for item in src.infolist():
            data = src.read(item.filename)
            if item.filename == "ledger_rows.jsonl":
                data = data.replace(b"node-a-1", b"node-a-X")
            dst.writestr(item, data)
    tampered_res = verify_signed_ledger_snapshot(
        tampered_buf.getvalue(), pinned_pubkey_pem=kp["public_key_pem"]
    )
    assert tampered_res["ok"] is False
    assert tampered_res["rows_digest_valid"] is False


def test_v430_fleet_diff_parity_and_regression_detection():
    kp = generate_ed25519_keypair()
    l_base = _seed_ledger(run_id="base-1", target_os="windows")
    l_good = _seed_ledger(run_id="cand-good-1", target_os="windows")
    l_bad = _seed_ledger(
        run_id="cand-bad-1",
        target_os="windows",
        verdict_override="DRILL_FAILED",
        steps_passed_override=1,
    )
    try:
        z_base = base64.b64decode(
            export_signed_ledger_snapshot(
                l_base, host_id="win-base", target_os="windows", private_key_pem=kp["private_key_pem"]
            )["zip_bytes_b64"]
        )
        z_good = base64.b64decode(
            export_signed_ledger_snapshot(
                l_good, host_id="win-good", target_os="windows", private_key_pem=kp["private_key_pem"]
            )["zip_bytes_b64"]
        )
        z_bad = base64.b64decode(
            export_signed_ledger_snapshot(
                l_bad, host_id="win-bad", target_os="windows", private_key_pem=kp["private_key_pem"]
            )["zip_bytes_b64"]
        )
    finally:
        l_base.close()
        l_good.close()
        l_bad.close()

    parity = diff_signed_ledger_snapshots(z_base, z_good, pinned_pubkey_pem=kp["public_key_pem"])
    assert parity["ok"] is True
    assert parity["verdict"] == "FLEET_PARITY_VERIFIED"
    assert parity["regression_detected"] is False
    assert parity["os_remediation"] is None

    reg = diff_signed_ledger_snapshots(z_base, z_bad, pinned_pubkey_pem=kp["public_key_pem"])
    assert reg["ok"] is True
    assert reg["verdict"] == "FLEET_REGRESSION_DETECTED"
    assert reg["regression_detected"] is True
    assert reg["regressions_count"] == 1
    assert reg["os_remediation"]["target_os"] == "windows"


def test_v430_orchestrator_mcp_cli_routes_and_workbench():
    # 1. Orchestrator
    res = run_v430_multiturn_ledger_bundle(backend="ollama", target_os="linux")
    assert res["ok"] is True
    assert res["version"] == kdn.__version__
    assert res["snapshot_verification"]["ok"] is True
    assert res["fleet_diff"]["verdict"] == "FLEET_PARITY_VERIFIED"

    # 2. MCP Tool #133 & Agent SDK
    tool_names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v430_multiturn_ledger_bundle" in tool_names
    assert len(tool_names) >= 133
    mcp_res = asyncio.run(
        KDNMCPServer().dispatch_tool(
            "kdn_v430_multiturn_ledger_bundle",
            {"backend": "vllm", "target_os": "windows", "max_turns": 4},
        )
    )
    assert mcp_res["ok"] is True
    agent_res = asyncio.run(
        AutonomousBlackoutAgent().v430_multiturn_ledger_bundle(
            backend="llamacpp", target_os="android-root"
        )
    )
    assert agent_res["ok"] is True

    # 3. CLI Subcommand #137
    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        ["v430-multiturn-ledger-bundle", "--backend", "ollama", "--target-os", "linux"],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True

    # 4. FastAPI JSON + SSE routes + Workbench Section 62
    client = TestClient(app)
    r_json = client.post(
        "/api/v2/eval/v430-multiturn-ledger-bundle",
        json={"backend": "ollama", "target_os": "linux", "max_turns": 4},
    )
    assert r_json.status_code == 200
    assert r_json.json()["ok"] is True

    r_sse = client.post(
        "/api/v2/mcp/v430-multiturn-stream",
        json={"backend": "vllm", "target_os": "android-root", "max_turns": 4},
    )
    assert r_sse.status_code == 200
    assert "text/event-stream" in r_sse.headers["content-type"]
    assert r_sse.headers["mcp-protocol-version"] == MCP_STREAMABLE_PROTOCOL_VERSION
    assert "notifications/progress" in r_sse.text

    r_wb = client.get("/supervised")
    assert r_wb.status_code == 200
    assert "sec-v430-multiturn-ledger-bundle" in r_wb.text
    assert "62. Multi-Turn Local-LLM Recovery Loop" in r_wb.text
