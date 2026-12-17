"""
Tests for Project KDN v4.1.0 — Live `/.well-known/mcp.json` & SEP-2127
Discovery, Offline Local-LLM (Ollama / vLLM) Tool-Call Loopback Harness &
Signed Drill-History Diff.
"""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import V410_TOOL_NAMES, V410_TOOLS_SCHEMA
from kdn.mcp.server import KDNMCPServer, TOOLS_SCHEMA
from kdn.mcp.v400_blackout_drill_runner import seal_v400_drill_transcript
from kdn.mcp.v410_discovery_llm_eval import (
    VALID_LLM_BACKENDS,
    audit_local_llm_tool_schemas,
    build_mcp_well_known_manifest,
    build_sep2127_ai_catalog,
    build_sep2127_server_card,
    diff_signed_drill_transcripts,
    run_local_llm_tool_call_loopback,
)


def test_v410_well_known_discovery_documents() -> None:
    manifest = build_mcp_well_known_manifest(base_url="http://127.0.0.1:7337")
    assert manifest["version"] == "1.0"
    assert manifest["serverInfo"]["version"] == __version__
    assert manifest["security"]["contains_secrets"] is False
    assert manifest["capabilities"]["tools"]["count"] == len(TOOLS_SCHEMA)
    assert "kdn_v410_discovery_llm_eval" in manifest["toolNames"]
    assert len(manifest["manifestDigestSha256"]) == 64

    card = build_sep2127_server_card(base_url="http://127.0.0.1:7337")
    assert card["name"] == "project-kdn"
    assert card["capabilities"]["toolCount"] == len(TOOLS_SCHEMA)
    assert len(card["cardDigestSha256"]) == 64

    catalog = build_sep2127_ai_catalog(base_url="http://127.0.0.1:7337")
    assert catalog["specVersion"] == "1.0"
    assert len(catalog["entries"]) == 2
    assert any(e["type"] == "application/mcp-server-card+json" for e in catalog["entries"])


@pytest.mark.parametrize("backend", VALID_LLM_BACKENDS)
def test_v410_local_llm_schema_audit_all_backends(backend: str) -> None:
    res = audit_local_llm_tool_schemas(backend=backend)
    assert res["ok"] is True
    assert res["parity_ok"] is True
    assert res["total_mcp_tools"] == len(TOOLS_SCHEMA)
    assert res["ollama_schema_count"] == len(TOOLS_SCHEMA)
    assert res["openai_vllm_schema_count"] == len(TOOLS_SCHEMA)
    assert res["issues"] == []


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", ["ollama", "vllm"])
async def test_v410_local_llm_tool_call_loopback_and_hallucination_guard(backend: str) -> None:
    res = await run_local_llm_tool_call_loopback(
        backend=backend,
        scenario="iran-phased-nin-blackout-drill",
        target_os="linux",
    )
    assert res["ok"] is True
    assert res["steps_passed"] == 3
    assert res["total_steps"] == 3
    assert res["fail_closed_hallucination_guard"]["ok"] is True
    assert res["fail_closed_hallucination_guard"]["rejected_tool"] == "kdn_nonexistent_hallucinated_tool"


def test_v410_signed_drill_history_diff_regression_and_tamper_rejection() -> None:
    base_sealed = seal_v400_drill_transcript(
        [
            {"seq": 1, "stage_id": "pre_blackout_canary", "ok": True, "status": "OK"},
            {"seq": 2, "stage_id": "dpi_desync_packager", "ok": True, "status": "OK"},
        ]
    )
    curr_sealed = seal_v400_drill_transcript(
        [
            {"seq": 1, "stage_id": "pre_blackout_canary", "ok": True, "status": "OK"},
            {"seq": 2, "stage_id": "dpi_desync_packager", "ok": False, "status": "FAILED"},
        ]
    )

    diff = diff_signed_drill_transcripts(
        baseline_jsonl=base_sealed["jsonl"],
        baseline_hmac=base_sealed["hmac_sha256"],
        current_jsonl=curr_sealed["jsonl"],
        current_hmac=curr_sealed["hmac_sha256"],
        target_os="windows",
    )
    assert diff["ok"] is True
    assert diff["verdict"] == "REGRESSION_DETECTED"
    assert diff["readiness_delta_pct"] == -50.0
    assert len(diff["regressions"]) == 1
    assert diff["regressions"][0]["stage_id"] == "dpi_desync_packager"
    assert any("windows" in line.lower() for line in diff["remediation"])

    tampered_jsonl = curr_sealed["jsonl"].replace('"ok":false', '"ok":true', 1)
    bad = diff_signed_drill_transcripts(
        baseline_jsonl=base_sealed["jsonl"],
        baseline_hmac=base_sealed["hmac_sha256"],
        current_jsonl=tampered_jsonl,
        current_hmac=curr_sealed["hmac_sha256"],
        target_os="windows",
    )
    assert bad["ok"] is False
    assert bad["verdict"] == "TRANSCRIPT_SIGNATURE_INVALID"


def test_v410_fastapi_well_known_endpoints_and_supervised_section_60() -> None:
    client = TestClient(app)

    r_mcp = client.get("/.well-known/mcp.json")
    assert r_mcp.status_code == 200
    assert r_mcp.json()["capabilities"]["tools"]["count"] == len(TOOLS_SCHEMA)

    r_card = client.get("/.well-known/mcp/server-card.json")
    assert r_card.status_code == 200
    assert "application/mcp-server-card+json" in r_card.headers["content-type"]

    r_cat = client.get("/.well-known/ai-catalog.json")
    assert r_cat.status_code == 200
    assert "application/ai-catalog+json" in r_cat.headers["content-type"]

    r_eval = client.post(
        "/api/v2/eval/v410-discovery-llm-eval",
        json={"backend": "ollama", "scenario": "russia-tspu-pq-dpi-drill", "target_os": "windows"},
    )
    assert r_eval.status_code == 200
    body = r_eval.json()
    assert body["ok"] is True
    import kdn
    assert body["version"] == kdn.__version__
    assert body["verdict"] == "EVAL_PASSED"

    r_ui = client.get("/supervised")
    assert r_ui.status_code == 200
    assert "sec-v410-discovery-llm-eval" in r_ui.text
    assert "runV410DiscoveryLlmEval()" in r_ui.text
    assert f"v{__version__}" in r_ui.text


@pytest.mark.asyncio
async def test_v410_mcp_tool_131_dispatch() -> None:
    assert V410_TOOL_NAMES == ("kdn_v410_discovery_llm_eval",)
    assert len(V410_TOOLS_SCHEMA) == 1

    server = KDNMCPServer()
    res = await server.dispatch_tool(
        "kdn_v410_discovery_llm_eval",
        {
            "backend": "llamacpp",
            "scenario": "cellular-udp-throttle-sni-lockdown-drill",
            "target_os": "android-root",
        },
    )
    assert res["ok"] is True
    assert res["verdict"] == "EVAL_PASSED"
    assert res["target_os"] == "android-root"


def test_v410_cli_subcommand_135() -> None:
    runner = CliRunner()
    out = runner.invoke(
        cli,
        [
            "v410-discovery-llm-eval",
            "--backend",
            "ollama",
            "--scenario",
            "total-rf-airgap-mesh-drill",
            "--target-os",
            "linux",
        ],
    )
    assert out.exit_code == 0, out.output
    parsed = json.loads(out.output)
    assert parsed["ok"] is True
    assert parsed["verdict"] == "EVAL_PASSED"
    assert parsed["schema_audit"]["parity_ok"] is True
