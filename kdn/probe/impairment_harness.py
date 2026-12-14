"""
Project KDN — External Network Impairment Harness & Honest Evidence Taxonomy
(`kdn.probe.impairment_harness`)
============================================================================

Provides an external TCP/UDP impairment relay that sits *outside* KDN so
handshakes, ACKs, control frames, and application payloads all experience
controlled RTT, asymmetric uplink/downlink delay, and mid-transfer outages.

Also defines explicit `evidence_type` and carrier `support_label` classifications
so users and adaptive controllers never confuse simulations or experimental
native framing with independently validated interoperable transports.
"""

from __future__ import annotations

import asyncio
import statistics
import time
import tracemalloc
from dataclasses import asdict, dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple


EVIDENCE_TYPES = (
    "simulation",
    "loopback",
    "independent_interop",
    "impaired_network",
    "field_observation",
)

CARRIER_SUPPORT_LABELS: Dict[str, str] = {
    # External validated upstream sidecars
    "xray-reality-xhttp": "Interoperable",
    "sing-box-anytls": "Interoperable",
    "hysteria2-upstream": "Interoperable",
    # Native Python KDN transports
    "fakehttp": "Experimental",
    "splithttp": "Experimental",
    "xhttp-dual": "Experimental",
    "anytls": "Experimental",
    "shadowtls-v3": "Experimental",
    "hysteria2": "Experimental",
    "amnezia-udp": "Experimental",
    "amneziawg-v2": "Experimental",
    "quic-masque": "Experimental",
    "dns-txt": "Experimental",
    "dns-aaaa": "Experimental",
    "vaydns-noiz": "Experimental",
    "mesh-3hop": "Experimental",
}


@dataclass
class ImpairmentProfile:
    uplink_delay_ms: float = 0.0
    downlink_delay_ms: float = 0.0
    cut_after_bytes: Optional[int] = None
    stall_after_bytes: Optional[int] = None


class ExternalImpairmentRelay:
    """
    External TCP proxy that injects independent uplink/downlink delay,
    mid-transfer connection cuts, or payload stalls outside KDN.
    """

    def __init__(
        self,
        target_host: str,
        target_port: int,
        profile: ImpairmentProfile,
    ) -> None:
        self.target_host = target_host
        self.target_port = target_port
        self.profile = profile
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = 0
        self.bytes_uplink: int = 0
        self.bytes_downlink: int = 0
        self.active_writers: List[asyncio.StreamWriter] = []
        self._handler_tasks: set[asyncio.Task] = set()

    async def start(self) -> int:
        self._server = await asyncio.start_server(self._handle_conn, "127.0.0.1", 0)
        self.bound_port = self._server.sockets[0].getsockname()[1]
        return self.bound_port

    async def cut_all(self) -> None:
        for w in list(self.active_writers):
            try:
                w.close()
            except Exception:
                pass
        self.active_writers.clear()

    async def stop(self) -> None:
        await self.cut_all()
        for t in list(self._handler_tasks):
            t.cancel()
        if self._handler_tasks:
            await asyncio.gather(*list(self._handler_tasks), return_exceptions=True)
        self._handler_tasks.clear()
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=1.0)
            except Exception:
                pass
            self._server = None

    async def _pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        delay_ms: float,
        is_uplink: bool,
    ) -> None:
        # True FIFO propagation-delay pipe: chunks remain in flight concurrently
        # and are delivered in strict order at (arrival_time + delay_ms).
        q: asyncio.Queue[Optional[Tuple[float, bytes]]] = asyncio.Queue()

        async def _deliver() -> None:
            sent_total = 0
            try:
                while True:
                    item = await q.get()
                    if item is None:
                        break
                    deliver_at, chunk = item
                    rem = deliver_at - time.monotonic()
                    if rem > 0:
                        await asyncio.sleep(rem)
                    if is_uplink:
                        self.bytes_uplink += len(chunk)
                    else:
                        self.bytes_downlink += len(chunk)
                    sent_total += len(chunk)
                    if self.profile.cut_after_bytes is not None and sent_total >= self.profile.cut_after_bytes:
                        break
                    if self.profile.stall_after_bytes is not None and sent_total >= self.profile.stall_after_bytes:
                        await asyncio.sleep(30.0)
                        break
                    writer.write(chunk)
                    await writer.drain()
            except Exception:
                pass
            finally:
                try:
                    writer.close()
                except Exception:
                    pass

        deliver_task = asyncio.create_task(_deliver())
        try:
            while True:
                chunk = await reader.read(16384)
                if not chunk:
                    break
                await q.put((time.monotonic() + (delay_ms / 1000.0), chunk))
            await q.put(None)
            await deliver_task
        except Exception:
            deliver_task.cancel()
            await asyncio.gather(deliver_task, return_exceptions=True)

    async def _handle_conn(
        self, client_reader: asyncio.StreamReader, client_writer: asyncio.StreamWriter
    ) -> None:
        try:
            up_reader, up_writer = await asyncio.open_connection(self.target_host, self.target_port)
        except Exception:
            client_writer.close()
            return
        self.active_writers.extend([client_writer, up_writer])
        t1 = asyncio.create_task(self._pipe(client_reader, up_writer, self.profile.uplink_delay_ms, is_uplink=True))
        t2 = asyncio.create_task(self._pipe(up_reader, client_writer, self.profile.downlink_delay_ms, is_uplink=False))
        self._handler_tasks.update({t1, t2})
        try:
            await asyncio.gather(t1, t2, return_exceptions=True)
        finally:
            self._handler_tasks.discard(t1)
            self._handler_tasks.discard(t2)
            for w in (client_writer, up_writer):
                if w in self.active_writers:
                    self.active_writers.remove(w)


async def measure_xhttp_upload_under_delay(
    payload_bytes: int = 131072,
    one_way_delay_ms: float = 50.0,
) -> Dict[str, Any]:
    """
    Reproduces the exact audit experiment: uploads `payload_bytes` through
    native XHTTP Dual-Path with an external relay delaying both directions of
    the upload connection, verifying hash integrity, goodput (Mbit/s), and peak memory.
    """
    import hashlib
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.xhttp_dual import XHTTPDualCarrierClient, XHTTPDualConfig, XHTTPDualCarrierServer
    from kdn.crypto import KeyPair

    kp = KeyPair.generate()
    disp = KDNExitDispatcher(allow_tcp_egress=False)
    srv = XHTTPDualCarrierServer(
        XHTTPDualConfig(
            uplink_host="127.0.0.1",
            uplink_port=0,
            downlink_host="127.0.0.1",
            downlink_port=0,
            uplink_sni="upload.cdn.example.com",
            downlink_sni="download.cdn.example.com",
        ),
        kp,
        disp.handle_stream,
    )
    await srv.start()
    relay = ExternalImpairmentRelay(
        "127.0.0.1",
        srv.uplink_bound_port,
        ImpairmentProfile(uplink_delay_ms=one_way_delay_ms, downlink_delay_ms=one_way_delay_ms),
    )
    await relay.start()

    tracemalloc.start()
    try:
        cli = XHTTPDualCarrierClient(
            XHTTPDualConfig(
                uplink_host="127.0.0.1",
                uplink_port=relay.bound_port,
                downlink_host="127.0.0.1",
                downlink_port=srv.downlink_bound_port,
                uplink_sni="upload.cdn.example.com",
                downlink_sni="download.cdn.example.com",
            ),
            kp.public_bytes,
        )
        sess = await cli.connect()
        try:
            payload = (b"KDN-IMPAIR-TEST-0123456789ABCDEF" * ((payload_bytes // 32) + 1))[:payload_bytes]
            expected_hash = hashlib.sha256(payload).hexdigest()

            st = await sess.open_stream("subsys:echo", timeout=10.0)
            t0 = time.monotonic()
            await st.write(payload)
            echoed = await asyncio.wait_for(st.readexactly(len(payload)), timeout=15.0)
            elapsed = max(1e-6, time.monotonic() - t0)
            await st.close()

            _, peak_bytes = tracemalloc.get_traced_memory()
            upload_mbps = (len(payload) * 8.0) / 1_000_000.0 / elapsed
            return {
                "ok": hashlib.sha256(echoed).hexdigest() == expected_hash,
                "evidence_type": "impaired_network",
                "support_label": CARRIER_SUPPORT_LABELS["xhttp-dual"],
                "payload_bytes": len(payload),
                "added_rtt_ms": one_way_delay_ms * 2.0,
                "elapsed_sec": round(elapsed, 4),
                "upload_goodput_mbps": round(upload_mbps, 2),
                "peak_memory_kib": round(peak_bytes / 1024.0, 1),
                "wire_uplink_bytes": relay.bytes_uplink,
            }
        finally:
            try:
                await asyncio.wait_for(sess.close(), timeout=1.5)
            except Exception:
                pass
    finally:
        tracemalloc.stop()
        for fn in (relay.stop, srv.stop):
            try:
                await asyncio.wait_for(fn(), timeout=1.5)
            except Exception:
                pass


__all__ = [
    "EVIDENCE_TYPES",
    "CARRIER_SUPPORT_LABELS",
    "ImpairmentProfile",
    "ExternalImpairmentRelay",
    "measure_xhttp_upload_under_delay",
]
