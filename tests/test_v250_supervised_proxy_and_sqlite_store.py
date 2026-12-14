"""
Tests for Project KDN v2.50.0 — Multi-Core Supervised Proxy Daemon (SOCKS5 + HTTP CONNECT),
WAL-Mode SQLiteOutcomeStore, and Real-Binary Interop Harness across MCP, CLI & FastAPI.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.router.persistent_runtime import OutcomeRecord, PersistentRuntimeOwner
from kdn.router.sqlite_outcome_store import SQLiteOutcomeStore
from kdn.router.supervised_proxy_daemon import (
    RealBinaryInteropHarness,
    build_supervised_daemon_os_plan,
    run_supervised_proxy_daemon_test,
)


def test_v250_sqlite_outcome_store_persistence_and_simulation_rejection(tmp_path: Path) -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 50, 0)
    db_file = tmp_path / "kdn_outcomes.db"
    store = SQLiteOutcomeStore(db_file, max_rows_per_endpoint=15)

    # Simulation records MUST be rejected at the SQLite boundary
    with pytest.raises(ValueError):
        store.record_outcome(
            endpoint_id="ep-sim",
            protocol="xray",
            evidence_type="simulation",
            authenticated_handshake=True,
            transfer_completed=True,
            goodput_mbps=99.0,
            ttfb_ms=5.0,
        )
    assert store.rejected_simulated_records == 1
    assert store.total_verified_outcomes() == 0

    now = time.time()
    # Record fresh impaired_network outcomes across two endpoints
    store.record_outcome(
        endpoint_id="ep-xray-a",
        protocol="xray",
        evidence_type="impaired_network",
        authenticated_handshake=True,
        transfer_completed=True,
        goodput_mbps=11.2,
        ttfb_ms=55.0,
        network_context="as197207-mci",
        timestamp=now,
    )
    store.record_outcome(
        endpoint_id="ep-sb-b",
        protocol="sing-box",
        evidence_type="impaired_network",
        authenticated_handshake=True,
        transfer_completed=False,
        goodput_mbps=0.4,
        ttfb_ms=390.0,
        stalled=True,
        network_context="as197207-mci",
        timestamp=now,
    )
    store.record_event("FAILOVER_SWITCH", endpoint_id="ep-xray-a", details={"from": "ep-sb-b"})
    store.close()

    # Reopen from disk and verify WAL persistence, SQL aggregation, and context scoping
    store2 = SQLiteOutcomeStore(db_file)
    try:
        summary = store2.endpoint_summary(network_context="as197207-mci", ttl_sec=300.0, now=now + 10.0)
        assert len(summary) == 2
        assert summary[0]["endpoint_id"] == "ep-xray-a"
        assert summary[0]["completion_rate"] == 1.0
        assert summary[1]["stall_rate"] == 1.0
        assert store2.endpoint_summary(network_context="as44244-irancell", ttl_sec=300.0, now=now + 10.0) == []
        evts = store2.recent_events(limit=5)
        assert any(e["type"] == "FAILOVER_SWITCH" for e in evts)

        # Pruning old records works cleanly
        deleted = store2.prune_older_than(age_sec=10.0, now=now + 60.0)
        assert deleted == 2
        assert store2.total_verified_outcomes() == 0
    finally:
        store2.close()


def test_v250_persistent_runtime_owner_backed_by_sqlite(tmp_path: Path) -> None:
    db_file = tmp_path / "owner.db"
    owner = PersistentRuntimeOwner(db_path=db_file, observation_ttl_sec=600.0)
    owner.set_network_context("as31549-shatel")
    owner.record_outcome(
        OutcomeRecord(
            endpoint_id="ep-hy2-1",
            protocol="hysteria2",
            evidence_type="impaired_network",
            authenticated_handshake=True,
            transfer_completed=True,
            goodput_mbps=8.8,
            ttfb_ms=72.0,
        )
    )
    snap = owner.status_snapshot()
    assert snap["storage_backend"] == "sqlite_wal"
    assert snap["total_verified_outcomes"] == 1
    owner.close()

    # Reopen a fresh owner instance on the same SQLite DB
    owner2 = PersistentRuntimeOwner(db_path=db_file, observation_ttl_sec=600.0)
    try:
        owner2.set_network_context("as31549-shatel")
        sel = owner2.select_best_endpoint(["ep-unseen", "ep-hy2-1"])
        assert sel["selected_endpoint"] == "ep-hy2-1"
    finally:
        owner2.close()


@pytest.mark.asyncio
async def test_v250_supervised_proxy_daemon_live_socks5_http_connect_and_failover() -> None:
    res = await run_supervised_proxy_daemon_test(payload_bytes=8192, target_os="android-root")
    assert res["ok"] is True
    assert res["passed"] is True
    assert res["socks5_sha256_ok"] is True
    assert res["http_connect_sha256_ok"] is True
    assert res["failover_retries"] >= 1
    assert res["initial_active_endpoint"] != res["final_active_endpoint"]
    assert res["runtime_owner"]["storage_backend"] == "sqlite_wal"
    assert res["runtime_owner"]["total_verified_outcomes"] >= 2
    assert res["os_plan"]["selected_os"] == "android-root"
    assert "su -c" in res["os_plan"]["plan"]["netd_bypass"]


def test_v250_real_binary_interop_harness_and_os_plans() -> None:
    rep = RealBinaryInteropHarness().run()
    assert rep["ok"] is True
    for name in ("xray", "sing-box", "hysteria2", "kdn-dns-fallback"):
        assert name in rep["results"]
        assert rep["results"][name]["verdict"] in (
            "independent_interop_verified",
            "binary_not_installed",
            "config_validation_failed",
            "loopback_constrained_ready",
        )
    assert rep["results"]["kdn-dns-fallback"]["verdict"] == "loopback_constrained_ready"

    for os_name in ("linux", "windows", "android-root"):
        plan = build_supervised_daemon_os_plan(target_os=os_name)
        assert plan["selected_os"] == os_name


@pytest.mark.asyncio
async def test_v250_mcp_cli_and_fastapi_integration() -> None:
    tool_names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_supervised_proxy_daemon" in tool_names
    assert "kdn_real_binary_interop" in tool_names
    assert len(tool_names) >= 69

    srv = KDNMCPServer()
    mcp_plan = await srv.dispatch_tool("kdn_supervised_proxy_daemon", {"mode": "plan", "target_os": "windows"})
    assert mcp_plan["ok"] is True
    assert mcp_plan["os_plan"]["selected_os"] == "windows"

    mcp_interop = await srv.dispatch_tool("kdn_real_binary_interop", {})
    assert mcp_interop["ok"] is True
    assert "xray" in mcp_interop["results"]

    # CLI commands
    runner = CliRunner()
    r_plan = runner.invoke(cli, ["supervised-proxy", "--mode", "plan", "--target-os", "linux"])
    assert r_plan.exit_code == 0, r_plan.output
    assert json.loads(r_plan.output)["ok"] is True

    r_interop = runner.invoke(cli, ["interop-check", "--cores", "xray,kdn-dns-fallback"])
    assert r_interop.exit_code == 0, r_interop.output
    parsed_interop = json.loads(r_interop.output)
    assert parsed_interop["ok"] is True
    assert set(parsed_interop["results"].keys()) == {"xray", "kdn-dns-fallback"}

    # FastAPI routes
    client = TestClient(app)
    r_api_interop = client.get("/api/v2/runtime/interop-check")
    assert r_api_interop.status_code == 200
    assert r_api_interop.json()["ok"] is True

    r_api_sqlite = client.get("/api/v2/runtime/sqlite-outcomes")
    assert r_api_sqlite.status_code == 200
    assert r_api_sqlite.json()["ok"] is True

    r_api_proxy = client.post(
        "/api/v2/runtime/supervised-proxy",
        json={"mode": "live_test", "payload_bytes": 4096, "target_os": "linux"},
    )
    assert r_api_proxy.status_code == 200
    assert r_api_proxy.json()["passed"] is True
