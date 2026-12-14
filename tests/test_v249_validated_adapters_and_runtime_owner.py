"""
Tests for Project KDN v2.49.0 — Validated Upstream Transport Adapter Contract (Order 4),
Single Persistent Runtime Owner & Trustworthy GUI Status (Order 6), and Recurring
Release Resilience Demonstration.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import kdn
from kdn.carriers.validated_adapters import (
    DNSFallbackValidatedAdapter,
    Hysteria2ValidatedAdapter,
    PINNED_BACKEND_VERSIONS,
    SingBoxValidatedAdapter,
    XrayValidatedAdapter,
    build_production_endpoint_specs,
    inspect_host_adapter_capabilities,
)
from kdn.gui import app
from kdn.router.endpoint_supervisor import EndpointSpec, EndpointSupervisor
from kdn.router.persistent_runtime import OutcomeRecord, PersistentRuntimeOwner


def test_v249_version_and_pinned_adapter_capabilities() -> None:
    assert tuple(int(x) for x in kdn.__version__.split(".")) >= (2, 49, 0)
    caps = inspect_host_adapter_capabilities()
    assert caps["pinned_versions"] == PINNED_BACKEND_VERSIONS
    for name in ("xray", "sing-box", "hysteria2", "kdn-dns-fallback"):
        assert name in caps["adapters"]
        assert "support_label" in caps["adapters"][name]
        assert "pinned_version" in caps["adapters"][name]

    dns_adp = DNSFallbackValidatedAdapter("dns-fb-1", "127.0.0.1:53", max_bandwidth_kbps=128, max_inflight_queries=8)
    val = dns_adp.validate_config()
    assert val["valid"] is True
    assert val["constraints"]["max_bandwidth_kbps"] == 128

    xray_adp = XrayValidatedAdapter("xray-1", "198.51.100.1:443")
    missing = xray_adp.validate_config(Path("/nonexistent/config.json"))
    assert missing["valid"] is False


@pytest.mark.asyncio
async def test_validated_adapter_lifecycle_and_recurring_release_demo() -> None:
    """
    Recurring release demonstration:
      1. Start with primary route unavailable.
      2. Connect through secondary validated adapter within deadline.
      3. Record sustained transfer stats.
      4. Interrupt active route (stall) and recover to tertiary route within deadline.
    """
    primary_down = EndpointSpec(
        "ep-xray-primary",
        "xray",
        "198.51.100.1:443",
        dial_fn=lambda: (_ for _ in ()).throw(ConnectionRefusedError("primary blocked")),
        provider="hetzner",
        priority=1,
    )
    sb_adapter = SingBoxValidatedAdapter("ep-singbox-backup", "203.0.113.2:443")
    dns_adapter = DNSFallbackValidatedAdapter("ep-dns-fallback", "198.51.100.53:53")
    specs = [primary_down] + build_production_endpoint_specs([sb_adapter, dns_adapter])

    sup = EndpointSupervisor(specs)
    t0 = time.monotonic()
    winner = await sup.start(overall_deadline_sec=2.0)
    assert winner in ("ep-singbox-backup", "ep-dns-fallback")
    assert (time.monotonic() - t0) < 1.0

    # Allow remaining healthy standby to finish connecting in background
    await asyncio.sleep(0.05)
    sb_adapter.record_transfer(tx_bytes=131072, rx_bytes=131072)
    h = sb_adapter.health_and_stats()
    assert h.healthy is True
    assert h.bytes_tx == 131072

    # Interrupt active route and verify recovery within deadline
    t_fail = time.monotonic()
    recovered = sup.report_stall(winner, reason="mid_transfer_route_outage")
    assert recovered is not None and recovered != winner
    assert (time.monotonic() - t_fail) < 0.25

    # Reconnect lifecycle check
    assert await sb_adapter.reconnect() is True
    assert sb_adapter.health_and_stats().reconnect_count == 1
    await sup.stop()


def test_persistent_runtime_owner_rejects_simulation_and_persists(tmp_path: Path) -> None:
    state_file = tmp_path / "runtime_state.json"
    owner = PersistentRuntimeOwner(state_path=state_file, observation_ttl_sec=600.0)
    assert owner.verify_api_token(owner.api_token) is True
    assert owner.verify_api_token("wrong-token") is False

    # Simulated results MUST be rejected from production health/learning
    with pytest.raises(ValueError):
        owner.record_outcome(
            OutcomeRecord(
                endpoint_id="ep-sim",
                protocol="xray",
                evidence_type="simulation",
                authenticated_handshake=True,
                transfer_completed=True,
                goodput_mbps=50.0,
                ttfb_ms=10.0,
            )
        )
    assert owner.rejected_simulated_records == 1

    # Real outcomes persist and drive deterministic selection
    owner.record_outcome(
        OutcomeRecord(
            endpoint_id="ep-fast",
            protocol="xray",
            evidence_type="impaired_network",
            authenticated_handshake=True,
            transfer_completed=True,
            goodput_mbps=9.5,
            ttfb_ms=65.0,
        )
    )
    owner.record_outcome(
        OutcomeRecord(
            endpoint_id="ep-stalled",
            protocol="sing-box",
            evidence_type="impaired_network",
            authenticated_handshake=True,
            transfer_completed=False,
            goodput_mbps=0.2,
            ttfb_ms=420.0,
            stalled=True,
        )
    )
    sel = owner.select_best_endpoint(["ep-stalled", "ep-fast"])
    assert sel["selected_endpoint"] == "ep-fast"

    # Reload from disk and verify persistence + network context expiration
    owner2 = PersistentRuntimeOwner(state_path=state_file, observation_ttl_sec=600.0)
    assert owner2.select_best_endpoint(["ep-stalled", "ep-fast"])["selected_endpoint"] == "ep-fast"
    owner2.set_network_context("as44244-irancell-lte")
    sel_new_net = owner2.select_best_endpoint(["ep-fast"])
    assert sel_new_net["ranking"][0]["samples"] == 0


def test_v249_fastapi_routes_and_trustworthy_gui_fallback() -> None:
    client = TestClient(app)
    r_status = client.get("/api/v2/runtime/owner/status")
    assert r_status.status_code == 200
    assert r_status.json()["mode"] == "live"

    r_caps = client.get("/api/v2/adapters/capabilities")
    assert r_caps.status_code == 200
    assert "xray" in r_caps.json()["adapters"]

    # Reject simulated outcome via HTTP API
    r_sim = client.post(
        "/api/v2/runtime/owner/outcome",
        json={"endpoint_id": "ep-sim", "evidence_type": "simulation", "goodput_mbps": 100.0},
    )
    assert r_sim.status_code == 400

    # Accept real impaired_network outcome via HTTP API
    r_real = client.post(
        "/api/v2/runtime/owner/outcome",
        json={"endpoint_id": "ep-xray-1", "evidence_type": "impaired_network", "goodput_mbps": 8.4, "ttfb_ms": 80.0},
    )
    assert r_real.status_code == 200
    assert r_real.json()["recorded"] is True

    # Verify GUI static HTML no longer returns fake status: 'executed' with isError: false on fallback
    html = Path("kdn/gui/static/index.html").read_text(encoding="utf-8")
    assert "status: 'executed'" not in html
    assert "offline_demo_fallback" in html
