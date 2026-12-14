"""
Tests for Project KDN Paper Field Evaluation Kit (`paper/field_eval/`).
"""

from __future__ import annotations

import asyncio
import json
import socket
import struct
import sys
from pathlib import Path

import pytest

FIELD_EVAL_DIR = Path(__file__).resolve().parent.parent / "paper" / "field_eval"
if str(FIELD_EVAL_DIR) not in sys.path:
    sys.path.insert(0, str(FIELD_EVAL_DIR))

import aggregate_reports  # type: ignore[import-not-found]
import run_isp_study  # type: ignore[import-not-found]


def test_dns_wire_and_sinkhole_detection() -> None:
    txid, wire = run_isp_study.build_dns_query("example.com", qtype=1)
    assert len(wire) > 12

    # Craft minimal DNS A response pointing to Iran sinkhole 10.10.34.36
    qname = wire[12:-4]
    resp = (
        struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
        + wire[12:]
        + b"\xc0\x0c"
        + struct.pack("!HHIH", 1, 1, 60, 4)
        + socket.inet_aton("10.10.34.36")
    )
    parsed = run_isp_study.parse_dns_response(resp, txid)
    assert parsed["ok"] is True
    assert parsed["sinkholed"] is True
    assert parsed["answers_a"] == ["10.10.34.36"]
    assert run_isp_study._sanitize_error("connect failed to 192.168.1.55") == "connect failed to <IP_REDACTED>"


@pytest.mark.asyncio
async def test_field_study_runner_and_aggregator_end_to_end(tmp_path: Path) -> None:
    # 1. Start a local loopback HTTP echo target
    async def _http_target(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(r.read(2048), timeout=2.0)
            w.write(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            await w.drain()
        finally:
            w.close()
            try:
                await asyncio.wait_for(w.wait_closed(), timeout=0.5)
            except Exception:
                pass

    http_srv = await asyncio.start_server(_http_target, "127.0.0.1", 0)
    http_port = int(http_srv.sockets[0].getsockname()[1])

    # 2. Start a minimal local SOCKS5 proxy server (healthy arm)
    async def _socks5_handler(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        up_w = None
        try:
            hdr = await asyncio.wait_for(r.readexactly(2), timeout=2.0)
            await asyncio.wait_for(r.readexactly(hdr[1]), timeout=2.0)
            w.write(b"\x05\x00")
            await w.drain()
            req = await asyncio.wait_for(r.readexactly(4), timeout=2.0)
            if req[3] == 3:
                dlen = (await asyncio.wait_for(r.readexactly(1), timeout=2.0))[0]
                _host = (await asyncio.wait_for(r.readexactly(dlen), timeout=2.0)).decode("ascii")
            else:
                await asyncio.wait_for(r.readexactly(4), timeout=2.0)
            tport = struct.unpack("!H", await asyncio.wait_for(r.readexactly(2), timeout=2.0))[0]
            up_r, up_w = await asyncio.open_connection("127.0.0.1", tport)
            w.write(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            await w.drain()
            data = await asyncio.wait_for(r.read(4096), timeout=2.0)
            up_w.write(data)
            await up_w.drain()
            resp = await asyncio.wait_for(up_r.read(4096), timeout=2.0)
            w.write(resp)
            await w.drain()
        finally:
            for s in (up_w, w):
                if s is not None:
                    s.close()
                    try:
                        await asyncio.wait_for(s.wait_closed(), timeout=0.5)
                    except Exception:
                        pass

    socks_ok = await asyncio.start_server(_socks5_handler, "127.0.0.1", 0)
    socks_ok_port = int(socks_ok.sockets[0].getsockname()[1])

    # 3. Start a local TLS ServerHello responder for loopback DPI probe
    async def _tls_ok_responder(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(r.read(4096), timeout=2.0)
            # Minimal TLS 1.3 ServerHello record header (0x16 0x03 0x03 ...)
            w.write(b"\x16\x03\x03\x00\x05\x02\x00\x00\x01\x00")
            await w.drain()
        finally:
            w.close()
            try:
                await asyncio.wait_for(w.wait_closed(), timeout=0.5)
            except Exception:
                pass

    tls_srv = await asyncio.start_server(_tls_ok_responder, "127.0.0.1", 0)
    tls_port = int(tls_srv.sockets[0].getsockname()[1])

    try:
        reports_dir = tmp_path / "reports"
        endpoints = [
            {
                "endpoint_id": "arm-xray-good",
                "protocol": "xray",
                "proxy_host": "127.0.0.1",
                "proxy_port": socks_ok_port,
                "test_host": "127.0.0.1",
                "test_port": http_port,
                "test_path": "/generate_204",
            },
            {
                "endpoint_id": "arm-dead-port",
                "protocol": "hysteria2",
                "proxy_host": "127.0.0.1",
                "proxy_port": 1,  # guaranteed connection refused
                "test_host": "127.0.0.1",
                "test_port": http_port,
                "test_path": "/generate_204",
            },
        ]

        j1, m1, rep1 = await run_isp_study.run_study(
            isp_label="isp-alpha-lte",
            run_tag="round1",
            out_dir=reports_dir,
            dns_resolvers=[],
            dns_domains=[],
            tls_targets=[("127.0.0.1", tls_port)],
            quic_targets=[],
            endpoints=endpoints,
            rounds=3,
            skip_doh_dot=True,
        )
        assert j1.exists() and m1.exists()
        assert aggregate_reports.verify_report_integrity(rep1) is True
        assert rep1["summary"]["tls_normal_ok"] == 1
        assert rep1["summary"]["endpoint_trials_ok"] == 3
        assert rep1["summary"]["endpoint_trials_total"] == 6

        # Drop a tampered report to verify integrity enforcement
        bad = reports_dir / "kdn_isp_report_tampered_20260101.json"
        tampered = dict(rep1)
        tampered["meta"] = {**rep1["meta"], "isp_label": "evil-tampered"}
        bad.write_text(json.dumps(tampered), encoding="utf-8")

        out_tables = tmp_path / "tables"
        agg = aggregate_reports.aggregate(reports_dir, out_tables)
        assert agg["verified_reports"] == 1
        assert len(agg["rejected_reports"]) == 1
        assert agg["policy_evaluation"]["available"] is True
        assert (
            agg["policy_evaluation"]["policies"]["kdn_discounted_ucb"]["total_reward"]
            >= agg["policy_evaluation"]["policies"]["round_robin"]["total_reward"]
        )
        tex = (out_tables / "isp_summary_table.tex").read_text(encoding="utf-8")
        assert "\\begin{table*}" in tex
        assert "isp-alpha-lte" in tex
    finally:
        for srv in (http_srv, socks_ok, tls_srv):
            srv.close()
            try:
                await asyncio.wait_for(srv.wait_closed(), timeout=0.5)
            except Exception:
                pass
