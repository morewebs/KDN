"""
Regression & Hardening Tests for Project KDN Audit Fixes (v2.48.0):
  1. MuxStream drains queued data before returning EOF (17B + immediate FIN, multi-chunk, partial, readexactly).
  2. PacketARQSession stops retaining already-delivered data (4 MiB transfer -> 0 bytes retained) & enforces byte bounds.
  3. DNSCarrierClient acquires semaphore before creating tasks (<= max_inflight_queries tasks) & cancels on close.
  4. Native XHTTP Dual-Path upload pipelining removes the 1-frame-per-RTT bottleneck under external delay.
  5. Server security defaults: SFTP disabled by default, sibling-prefix path escape blocked, random persisted identity,
     public default PSK rejected, explicit ClientAuthRegistry authorization & revocation.
  6. EndpointSupervisor: unique endpoint_id (same protocol), dead primary/backup isolation, shared deadline, stall failover.
  7. Benchmark units (true kbps + goodput_mbps + evidence_type + support_label) & honest autopsy uncertainty.
"""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from kdn.apps.server_handler import KDNExitDispatcher
from kdn.carriers.dns_carrier import DNSCarrierClient, DNSCarrierConfig
from kdn.crypto import KeyPair
from kdn.crypto.auth import (
    PUBLIC_DEFAULT_PSK,
    ClientAuthRegistry,
    load_or_create_server_identity,
    reject_public_default_psk,
)
from kdn.mux.engine import KDNMux, MuxStream, PacketARQSession
from kdn.probe.autopsy import BlackoutAutopsyProbe
from kdn.probe.benchmark import CarrierBenchmarkHarness
from kdn.probe.impairment_harness import measure_xhttp_upload_under_delay
from kdn.router.endpoint_supervisor import EndpointSpec, EndpointSupervisor


@pytest.mark.asyncio
async def test_mux_stream_drains_queued_data_before_eof() -> None:
    async def noop_send(_: bytes) -> None:
        return None

    mux = KDNMux(send_raw_fn=noop_send, is_client=True)
    # Case 1: Exact audit reproduction — 17 bytes queued, FIN delivered immediately afterward
    st = MuxStream(1, mux)
    st._on_data(b"0123456789abcdef!")
    st._on_fin()
    first = await st.read()
    assert first == b"0123456789abcdef!"
    assert await st.read() == b""

    # Case 2: Multiple queued chunks + partial reads + FIN
    st2 = MuxStream(3, mux)
    st2._on_data(b"hello ")
    st2._on_data(b"world!")
    st2._on_fin()
    assert await st2.read(5) == b"hello"
    assert await st2.read(4) == b" "
    assert await st2.read(100) == b"world!"
    assert await st2.read() == b""

    # Case 3: readexactly succeeds for buffered bytes even after FIN, then raises IncompleteReadError
    st3 = MuxStream(5, mux)
    st3._on_data(b"ABCDEF")
    st3._on_fin()
    assert await st3.readexactly(6) == b"ABCDEF"
    with pytest.raises(asyncio.IncompleteReadError):
        await st3.readexactly(1)
    await mux.close()


def test_arq_does_not_retain_delivered_bytes_and_enforces_bounds() -> None:
    tx = PacketARQSession(b"TEST", mtu_payload=1024, max_tx_buffer_bytes=64 * 1024)
    rx = PacketARQSession(b"TEST", mtu_payload=1024)

    # Deliver and consume 4 MiB in 32 KiB batches; _rx_stream_queue must stay empty!
    chunk = b"X" * 1024
    total_delivered = 0
    for _ in range(4096):
        tx.enqueue_send(chunk)
        pkt = tx.pop_next_outbound_packet()
        assert pkt is not None
        out = rx.receive_packet(pkt)
        total_delivered += len(out)
        ack = rx.pop_next_outbound_packet(force_poll=True)
        if ack:
            tx.receive_packet(ack)

    assert total_delivered == 4 * 1024 * 1024
    assert rx._rx_stream_queue.qsize() == 0
    assert rx.ooo_buffered_bytes == 0

    # Verify byte-bounded tx buffer raises BufferError on overflow
    bounded = PacketARQSession(b"BOND", mtu_payload=64, max_tx_buffer_bytes=256)
    bounded.enqueue_send(b"A" * 200)
    with pytest.raises(BufferError):
        bounded.enqueue_send(b"B" * 100)


@pytest.mark.asyncio
async def test_dns_pump_bounds_pending_tasks_and_cleans_up() -> None:
    kp = KeyPair.generate()
    cfg = DNSCarrierConfig(max_inflight_queries=8, poll_interval_ms=10)
    cli = DNSCarrierClient(cfg, kp.public_bytes)

    active_rpc_count = 0
    max_active_rpc = 0
    all_created_rpc_calls = 0

    # Mock handshake response once, then delay data RPCs by 120ms
    from kdn.crypto import NoiseHandshake
    hs_srv = NoiseHandshake(psk=cfg.psk)

    async def fake_dns_rpc(msg_type: str, payload: bytes):
        nonlocal active_rpc_count, max_active_rpc, all_created_rpc_calls
        if msg_type == "h":
            sh_pkt, _, _ = hs_srv.process_client_hello(kp, payload)
            return sh_pkt
        all_created_rpc_calls += 1
        active_rpc_count += 1
        max_active_rpc = max(max_active_rpc, active_rpc_count)
        try:
            await asyncio.sleep(0.12)
            return b""
        finally:
            active_rpc_count -= 1

    cli._dns_rpc = fake_dns_rpc  # type: ignore[method-assign]
    sess = await cli.connect()
    try:
        # Enqueue 16 KiB directly into mux raw sender
        await sess.mux._send_raw(b"Z" * 16384)
        await asyncio.sleep(0.25)
        # Active RPCs and concurrent tasks must remain strictly <= max_inflight_queries (8), never 272!
        assert max_active_rpc <= 8
        assert active_rpc_count <= 8
        assert all_created_rpc_calls <= 24
    finally:
        await sess.close()
        await asyncio.sleep(0.02)
        assert active_rpc_count == 0


@pytest.mark.asyncio
async def test_xhttp_pipelined_upload_under_external_100ms_rtt() -> None:
    res = await measure_xhttp_upload_under_delay(payload_bytes=131072, one_way_delay_ms=50.0)
    assert res["ok"] is True
    assert res["evidence_type"] == "impaired_network"
    # Before pipelining, 128 KiB at 100ms RTT was ~0.63 Mbit/s (>1.6s).
    # With bounded HTTP pipelining, 128 KiB must exceed 2.5 Mbit/s.
    assert res["upload_goodput_mbps"] >= 2.5, f"Expected >=2.5 Mbit/s, got {res}"


@pytest.mark.asyncio
async def test_server_security_defaults_and_sftp_containment(tmp_path: Path) -> None:
    # 1. SFTP must be disabled by default
    disp_default = KDNExitDispatcher()
    rejected_reasons = []

    async def noop_send(_: bytes) -> None:
        return None

    mux = KDNMux(send_raw_fn=noop_send, is_client=False)
    orig_reject = mux.reject_stream

    async def capture_reject(stream: MuxStream, reason: str) -> None:
        rejected_reasons.append(reason)
        await orig_reject(stream, reason)

    mux.reject_stream = capture_reject  # type: ignore[method-assign]
    st = MuxStream(2, mux, target_spec="subsys:sftp")
    await disp_default.handle_stream(st)
    assert rejected_reasons and "disabled" in rejected_reasons[0].lower()

    # 2. Sibling directory prefix bypass (/tmp/.../root vs /tmp/.../root_secret/file.txt) must be blocked
    root_dir = tmp_path / "root"
    sibling_dir = tmp_path / "root_secret"
    root_dir.mkdir()
    sibling_dir.mkdir()
    (sibling_dir / "leak.txt").write_text("secret", encoding="utf-8")

    disp_sftp = KDNExitDispatcher(allow_sftp=True, sftp_root=str(root_dir))
    with pytest.raises(PermissionError):
        disp_sftp._safe_path("../root_secret/leak.txt")

    # 3. Random persisted server identity & public default PSK rejection
    id_file = tmp_path / "server_identity.json"
    kp1, psk1 = load_or_create_server_identity(id_file)
    kp2, psk2 = load_or_create_server_identity(id_file)
    assert kp1.public_bytes == kp2.public_bytes
    assert psk1 == psk2
    assert psk1 != PUBLIC_DEFAULT_PSK
    with pytest.raises(ValueError):
        reject_public_default_psk(PUBLIC_DEFAULT_PSK)

    # 4. Explicit client authorization & revocation
    reg = ClientAuthRegistry()
    tok = reg.authorize_client("client-alice", allow_tcp_egress=True, allow_sftp=False)
    assert reg.verify("client-alice", tok, capability="tcp") is True
    assert reg.verify("client-alice", tok, capability="sftp") is False
    assert reg.verify("client-alice", "wrong-token", capability="tcp") is False
    assert reg.revoke_client("client-alice") is True
    assert reg.verify("client-alice", tok, capability="tcp") is False
    await mux.close()


@pytest.mark.asyncio
async def test_endpoint_supervisor_resilience_and_deadlines() -> None:
    class _DummySession:
        def __init__(self, name: str) -> None:
            self.name = name
            self.closed = False

        async def close(self) -> None:
            self.closed = True

    async def fail_fast():
        raise ConnectionRefusedError("blocked")

    async def silent_blackhole():
        await asyncio.sleep(30.0)

    async def healthy_ep(name: str, delay: float = 0.02):
        await asyncio.sleep(delay)
        return _DummySession(name)

    # Case 1: Dead primary + healthy backup using the SAME protocol ('fakehttp')
    sup = EndpointSupervisor([
        EndpointSpec("ep-primary", "fakehttp", "198.51.100.1:443", dial_fn=fail_fast, provider="hetzner", priority=1),
        EndpointSpec("ep-backup", "fakehttp", "203.0.113.2:443", dial_fn=lambda: healthy_ep("backup", 0.02), provider="ovh", priority=2),
    ])
    winner = await sup.start(overall_deadline_sec=1.0)
    assert winner == "ep-backup"
    assert sup.active_session.name == "backup"
    # Verify both same-protocol endpoints coexist without overwriting
    div = sup.dependency_diversity_report()
    assert div["total_endpoints"] == 2
    assert len(div["unique_providers"]) == 2
    await sup.stop()

    # Case 2: Dead backup (silent blackhole) must NOT block healthy primary
    sup2 = EndpointSupervisor([
        EndpointSpec("ep-good", "fakehttp", "198.51.100.10:443", dial_fn=lambda: healthy_ep("good", 0.01), priority=1),
        EndpointSpec("ep-blackhole", "dns", "198.51.100.11:53", dial_fn=silent_blackhole, priority=2),
    ])
    t0 = time.monotonic()
    winner2 = await sup2.start(overall_deadline_sec=1.5)
    assert winner2 == "ep-good"
    assert (time.monotonic() - t0) < 0.5
    await sup2.stop()

    # Case 3: Multiple silent blackholes respect ONE shared overall deadline
    sup3 = EndpointSupervisor([
        EndpointSpec(f"bh-{i}", "fakehttp", f"198.51.100.{20+i}:443", dial_fn=silent_blackhole, timeout_sec=5.0)
        for i in range(4)
    ])
    t0 = time.monotonic()
    with pytest.raises(TimeoutError):
        await sup3.start(overall_deadline_sec=0.25)
    assert (time.monotonic() - t0) < 0.6
    await sup3.stop()

    # Case 4: Mid-transfer stall fails over to standby endpoint
    sup4 = EndpointSupervisor([
        EndpointSpec("ep-a", "fakehttp", "198.51.100.30:443", dial_fn=lambda: healthy_ep("a", 0.01), priority=1),
        EndpointSpec("ep-b", "xhttp-dual", "203.0.113.31:443", dial_fn=lambda: healthy_ep("b", 0.02), priority=2),
    ])
    await sup4.start(overall_deadline_sec=1.0)
    await asyncio.sleep(0.05)  # allow ep-b background dial to finish
    new_active = sup4.report_stall("ep-a", reason="read_timeout_stall")
    assert new_active == "ep-b"
    assert sup4.get_state("ep-a").stall_count == 1
    await sup4.stop()


@pytest.mark.asyncio
async def test_benchmark_units_and_autopsy_uncertainty() -> None:
    bench = await CarrierBenchmarkHarness.run(carriers=["fakehttp"], payload_bytes=4096)
    row = bench["results"][0]
    assert row["ok"] is True
    assert row["evidence_type"] == "loopback"
    assert row["throughput_unit"] == "kbps (kilobits/s)"
    assert row["support_label"] == "Experimental"
    assert row["goodput_mbps"] > 0

    obs = BlackoutAutopsyProbe._build_observations(dom_ok=True, intl_ok=True, dns_ok=False, dns_poisoned=True)
    assert "not directly verified" in obs["uncertainty"].lower()
    assert "tls" in obs["next_discriminating_check"].lower()
