"""KDN-FragmentTLS & SplitHTTP Carrier (`kdn.carriers.splithttp_tls`).

Supports both classic SplitHTTP (asymmetric SSE downlink + fragmented POST uplink)
and **RFC 9849 Encrypted Client Hello (ECH) Outer-SNI Wrapping** (`enable_ech=True`),
where the downlink TCP handshake opens with a real TLS 1.3 ClientHello carrying an
innocuous outer SNI (`public_name`, e.g. `cloudflare-ech.com`) and extension `0xfe0d`
sealing the real inner SNI via X25519 + ChaCha20-Poly1305.
"""

from __future__ import annotations

import asyncio
import base64
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Dict, Optional, Tuple

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.carriers.fakehttp import read_http_headers
from kdn.crypto import KeyPair, NoiseHandshake, SessionCipher
from kdn.evasion import DecoyResponder, NoiseInjector, TLSFragmenter
from kdn.evasion.ech_bootstrap import (
    ECHConfigRecord,
    build_dns_https_query,
    build_dns_https_response,
    build_ech_outer_client_hello,
    decrypt_ech_outer_client_hello,
    encode_https_rr_rdata,
    generate_ech_keypair_and_config,
    inspect_wire_sni_visibility,
    parse_dns_https_response,
    parse_ech_config_list,
)
from kdn.mux import KDNMux, MuxStream


ECH_ACK_LINE = b"KDN-ECH-OK\r\n"
TLS_ALERT_DECRYPT_ERROR = b"\x15\x03\x03\x00\x02\x02\x33"


async def _read_http_headers_with_prefix(
    reader: asyncio.StreamReader,
    prefix: bytes,
    max_bytes: int = 16384,
) -> Tuple[str, Dict[str, str], bytes]:
    """Read HTTP/1.1 request line + headers when 1+ initial bytes were already peeked."""
    buf = bytearray(prefix)
    while b"\r\n\r\n" not in buf:
        chunk = await reader.read(4096)
        if not chunk:
            raise ConnectionError("EOF before HTTP header terminator")
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise ValueError("HTTP headers exceed maximum allowed size")
    idx = buf.index(b"\r\n\r\n")
    raw_head = bytes(buf[:idx]).decode("iso-8859-1", errors="replace")
    leftover = bytes(buf[idx + 4 :])
    lines = raw_head.split("\r\n")
    first_line = lines[0]
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return first_line, headers, leftover


@dataclass
class SplitHTTPConfig:
    host: str = "127.0.0.1"
    port: int = 8443
    spoof_host: str = "static.digikala.com"
    psk: bytes = b"kdn-default-community-psk-v1"
    fragment_strategy: str = "random-chunks"
    frag_min_len: int = 8
    frag_max_len: int = 24
    frag_delay_ms: float = 5.0
    udp_noise_count: int = 0
    # v2.22.0: Live RFC 9849 ECH Outer-SNI Wrapping
    enable_ech: bool = False
    ech_inner_sni: str = ""
    ech_public_name: str = "cloudflare-ech.com"
    ech_config_list: Optional[bytes] = None
    ech_record: Optional[ECHConfigRecord] = None
    ech_private_key: Optional[bytes] = None
    ech_required: bool = False


class SplitHTTPCarrierClient(CarrierClient):
    carrier_type = "splithttp"

    def __init__(
        self,
        config: SplitHTTPConfig,
        server_public_key: bytes,
        carrier_id: Optional[str] = None,
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id or f"splithttp-{secrets.token_hex(3)}"

    def _resolve_ech_record(self) -> Optional[ECHConfigRecord]:
        if self.config.ech_record is not None:
            return self.config.ech_record
        if self.config.ech_config_list:
            parsed = parse_ech_config_list(self.config.ech_config_list)
            if parsed:
                return parsed[0]
        return None

    async def connect(self) -> CarrierSession:
        if self.config.udp_noise_count > 0:
            NoiseInjector.send_udp_noise(self.config.host, self.config.port, count=self.config.udp_noise_count)
        hs = NoiseHandshake(psk=self.config.psk)
        ch_pkt, hs_state = hs.create_client_hello(self.server_public_key, meta=b"KDN-SPLITHTTP/1.0")
        ch_b64 = base64.urlsafe_b64encode(ch_pkt).decode("ascii")

        dl_reader, dl_writer = await asyncio.open_connection(self.config.host, self.config.port)
        fragmenter = TLSFragmenter(
            strategy=self.config.fragment_strategy,
            min_len=self.config.frag_min_len,
            max_len=self.config.frag_max_len,
            min_delay_ms=self.config.frag_delay_ms,
            max_delay_ms=self.config.frag_delay_ms * 1.5,
        )

        ech_meta: Dict[str, Any] = {"ech_enabled": False}
        if self.config.enable_ech:
            ech_rec = self._resolve_ech_record()
            if ech_rec is None:
                dl_writer.close()
                raise ValueError("SplitHTTPConfig.enable_ech=True requires ech_config_list or ech_record")
            inner_sni = self.config.ech_inner_sni or self.config.spoof_host
            outer_ch, meta = build_ech_outer_client_hello(inner_sni, ech_rec)
            dpi_audit = inspect_wire_sni_visibility(outer_ch, inner_sni)
            await fragmenter.write_fragmented(dl_writer, outer_ch)
            ack = await asyncio.wait_for(dl_reader.readline(), timeout=5.0)
            if ack != ECH_ACK_LINE:
                dl_writer.close()
                raise ConnectionError(f"SplitHTTP ECH handshake rejected by server: {ack!r}")
            ech_meta = {
                "ech_enabled": True,
                "ech_outer_sni": meta["outer_sni"],
                "ech_inner_sni": meta["inner_sni"],
                "ech_config_id": ech_rec.config_id,
                "dpi_blind_to_inner_sni": dpi_audit["dpi_blind_to_inner_sni"],
            }

        wire_host = ech_meta["ech_outer_sni"] if ech_meta.get("ech_enabled") else self.config.spoof_host
        dl_req = (
            f"GET /api/v1/events/stream HTTP/1.1\r\n"
            f"Host: {wire_host}\r\n"
            f"Accept: text/event-stream\r\n"
            f"X-Stream-Init: {ch_b64}\r\n"
            f"Connection: keep-alive\r\n\r\n"
        ).encode("ascii")
        await fragmenter.write_fragmented(dl_writer, dl_req)

        status_line, headers, leftover = await read_http_headers(dl_reader)
        if "200" not in status_line or "x-stream-ack" not in headers or "x-stream-id" not in headers:
            dl_writer.close()
            raise ConnectionError(f"SplitHTTP downlink rejected: {status_line}")

        stream_token = headers["x-stream-id"]
        sh_pkt = base64.urlsafe_b64decode(headers["x-stream-ack"].encode("ascii"))
        cipher = hs.finalize_client_handshake(hs_state, sh_pkt)
        extra_metrics: Dict[str, Any] = {
            "spoof_host": wire_host,
            "mode": "splithttp-ech-sse" if ech_meta.get("ech_enabled") else "splithttp-sse",
        }
        extra_metrics.update(ech_meta)
        metrics = CarrierMetrics(
            carrier_name=self.carrier_id,
            extra=extra_metrics,
        )

        async def send_encrypted(mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(mux_bytes)
            body = base64.b64encode(enc)
            ul_reader, ul_writer = await asyncio.open_connection(self.config.host, self.config.port)
            try:
                req = (
                    f"POST /api/v1/events/push HTTP/1.1\r\n"
                    f"Host: {wire_host}\r\n"
                    f"X-Stream-Id: {stream_token}\r\n"
                    f"Content-Type: text/plain\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    f"Connection: close\r\n\r\n"
                ).encode("ascii") + body
                ul_writer.write(req)
                await ul_writer.drain()
                await asyncio.wait_for(ul_reader.read(256), timeout=5.0)
                metrics.bytes_tx += len(body)
                metrics.packets_tx += 1
            finally:
                ul_writer.close()

        mux = KDNMux(send_raw_fn=send_encrypted, is_client=True)

        async def rx_sse_loop() -> None:
            buf = bytearray(leftover)
            try:
                while True:
                    while b"\n\n" not in buf:
                        data = await dl_reader.read(4096)
                        if not data:
                            return
                        buf.extend(data)
                    idx = buf.index(b"\n\n")
                    event_block = bytes(buf[:idx]).decode("ascii", errors="ignore")
                    del buf[: idx + 2]
                    for line in event_block.split("\n"):
                        if line.startswith("data: "):
                            raw_ct = base64.b64decode(line[6:].strip())
                            metrics.bytes_rx += len(raw_ct)
                            metrics.packets_rx += 1
                            pt = cipher.decrypt_frame(raw_ct)
                            await mux.feed_data(pt)
            except Exception:
                metrics.healthy = False
            finally:
                await mux.close()

        rx_task = asyncio.create_task(rx_sse_loop())

        async def close_cb() -> None:
            rx_task.cancel()
            try:
                dl_writer.close()
            except Exception:
                pass

        return CarrierSession(
            carrier_id=self.carrier_id,
            carrier_type=self.carrier_type,
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=close_cb,
        )


class SplitHTTPCarrierServer(CarrierServer):
    carrier_type = "splithttp"

    def __init__(
        self,
        config: SplitHTTPConfig,
        server_keypair: KeyPair,
        stream_handler: Callable[[MuxStream], Awaitable[None]],
    ) -> None:
        self.config = config
        self.server_keypair = server_keypair
        self.stream_handler = stream_handler
        self._server: Optional[asyncio.AbstractServer] = None
        self._sessions: Dict[str, tuple[SessionCipher, KDNMux]] = {}
        self.bound_port: int = config.port
        self.ech_accepted_count: int = 0
        self.ech_rejected_count: int = 0
        self.last_recovered_inner_sni: Optional[str] = None

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle_conn, host=self.config.host, port=self.config.port)
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        for _, mux in list(self._sessions.values()):
            await mux.close()
        self._sessions.clear()

    async def _handle_conn(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        ech_verified = False
        try:
            if (
                self.config.enable_ech
                and self.config.ech_private_key is not None
                and self.config.ech_record is not None
            ):
                first_byte = await asyncio.wait_for(reader.readexactly(1), timeout=10.0)
                if first_byte == b"\x16":
                    hdr_rest = await asyncio.wait_for(reader.readexactly(4), timeout=5.0)
                    rec_len = struct.unpack("!H", hdr_rest[2:4])[0]
                    rec_body = await asyncio.wait_for(reader.readexactly(rec_len), timeout=5.0)
                    outer_ch = first_byte + hdr_rest + rec_body
                    dec = decrypt_ech_outer_client_hello(
                        outer_ch,
                        self.config.ech_private_key,
                        self.config.ech_record,
                    )
                    if not dec.get("ok"):
                        self.ech_rejected_count += 1
                        writer.write(TLS_ALERT_DECRYPT_ERROR)
                        await writer.drain()
                        writer.close()
                        return
                    self.ech_accepted_count += 1
                    self.last_recovered_inner_sni = str(dec.get("inner_sni") or "")
                    ech_verified = True
                    writer.write(ECH_ACK_LINE)
                    await writer.drain()
                    req_line, headers, leftover = await asyncio.wait_for(read_http_headers(reader), timeout=10.0)
                else:
                    req_line, headers, leftover = await asyncio.wait_for(
                        _read_http_headers_with_prefix(reader, first_byte),
                        timeout=10.0,
                    )
            else:
                req_line, headers, leftover = await asyncio.wait_for(read_http_headers(reader), timeout=10.0)
        except Exception:
            writer.close()
            return

        if req_line.startswith("GET /api/v1/events/stream") and "x-stream-init" in headers:
            if self.config.enable_ech and self.config.ech_required and not ech_verified:
                self.ech_rejected_count += 1
                writer.write(DecoyResponder.build_decoy_http_response(host_header=headers.get("host", "localhost")))
                await writer.drain()
                writer.close()
                return
            hs = NoiseHandshake(psk=self.config.psk)
            try:
                ch_pkt = base64.urlsafe_b64decode(headers["x-stream-init"].encode("ascii"))
                sh_pkt, cipher, _ = hs.process_client_hello(self.server_keypair, ch_pkt)
            except Exception:
                writer.write(DecoyResponder.build_decoy_http_response(host_header=headers.get("host", "localhost")))
                await writer.drain()
                writer.close()
                return

            stream_token = secrets.token_hex(12)
            sh_b64 = base64.urlsafe_b64encode(sh_pkt).decode("ascii")
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Server: nginx/1.24.0\r\n"
                "Content-Type: text/event-stream\r\n"
                "Cache-Control: no-cache\r\n"
                f"X-Stream-Id: {stream_token}\r\n"
                f"X-Stream-Ack: {sh_b64}\r\n\r\n"
            ).encode("ascii")
            writer.write(resp)
            await writer.drain()

            write_lock = asyncio.Lock()

            async def send_sse(mux_bytes: bytes) -> None:
                enc = cipher.encrypt_frame(mux_bytes)
                msg = f"data: {base64.b64encode(enc).decode('ascii')}\n\n".encode("ascii")
                async with write_lock:
                    writer.write(msg)
                    await writer.drain()

            mux = KDNMux(send_raw_fn=send_sse, is_client=False, on_incoming_stream=self.stream_handler)
            self._sessions[stream_token] = (cipher, mux)
            try:
                while not reader.at_eof():
                    if not await reader.read(256):
                        break
            except Exception:
                pass
            finally:
                self._sessions.pop(stream_token, None)
                await mux.close()
                writer.close()
            return

        if req_line.startswith("POST /api/v1/events/push") and "x-stream-id" in headers:
            sess = self._sessions.get(headers["x-stream-id"])
            if not sess:
                writer.write(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                writer.close()
                return
            clen = int(headers.get("content-length", "0"))
            body = bytearray(leftover)
            while len(body) < clen:
                chunk = await reader.read(clen - len(body))
                if not chunk:
                    break
                body.extend(chunk)
            cipher, mux = sess
            try:
                pt = cipher.decrypt_frame(base64.b64decode(bytes(body[:clen])))
                await mux.feed_data(pt)
                writer.write(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
            except Exception:
                writer.write(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")
            await writer.drain()
            writer.close()
            return

        writer.write(DecoyResponder.build_decoy_http_response(host_header=headers.get("host", "localhost")))
        await writer.drain()
        writer.close()



class _LocalDoHBootstrapServer:
    """Minimal RFC 8484 DNS-over-HTTPS loopback server serving Type 65 HTTPS RRs."""

    def __init__(self, rdata_by_domain: Dict[str, bytes]) -> None:
        self.rdata_by_domain = dict(rdata_by_domain)
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = 0
        self.requests_served: int = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, host="127.0.0.1", port=0)
        if self._server.sockets:
            self.bound_port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        if self._server:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            _, headers, leftover = await asyncio.wait_for(read_http_headers(reader), timeout=5.0)
            clen = int(headers.get("content-length", "0"))
            body = bytearray(leftover)
            while len(body) < clen:
                chunk = await reader.read(clen - len(body))
                if not chunk:
                    break
                body.extend(chunk)
            query = bytes(body[:clen])
            # Pick matching rdata (fallback to first configured domain)
            rdata = next(iter(self.rdata_by_domain.values()))
            resp_wire = build_dns_https_response(query, rdata=rdata)
            self.requests_served += 1
            http_resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/dns-message\r\n"
                f"Content-Length: {len(resp_wire)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii") + resp_wire
            writer.write(http_resp)
            await writer.drain()
        finally:
            writer.close()


async def _fetch_https_rr_over_doh(host: str, port: int, domain: str) -> Dict[str, Any]:
    q_wire = build_dns_https_query(domain)
    reader, writer = await asyncio.open_connection(host, port)
    try:
        req = (
            "POST /dns-query HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/dns-message\r\n"
            "Accept: application/dns-message\r\n"
            f"Content-Length: {len(q_wire)}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii") + q_wire
        writer.write(req)
        await writer.drain()
        _, headers, leftover = await asyncio.wait_for(read_http_headers(reader), timeout=5.0)
        clen = int(headers.get("content-length", "0"))
        body = bytearray(leftover)
        while len(body) < clen:
            chunk = await reader.read(clen - len(body))
            if not chunk:
                break
            body.extend(chunk)
        return parse_dns_https_response(bytes(body[:clen]))
    finally:
        writer.close()


async def run_live_ech_splithttp_test(
    inner_sni: str = "blocked-news.org",
    public_name: str = "cloudflare-ech.com",
    payload_bytes: int = 1024,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    End-to-end live loopback verification of **DoH Type 65 ECH Bootstrap + ECH-Wrapped SplitHTTP**:
    1. Simulates ISP plaintext DNS poisoning (`10.10.34.34` sinkhole stripping Type 65 `HTTPS` RR).
    2. Bootstraps `ECHConfigList` cleanly over a live RFC 8484 `LocalDoHServer`.
    3. Connects `SplitHTTPCarrierClient(enable_ech=True)` to `SplitHTTPCarrierServer(enable_ech=True, ech_required=True)`.
    4. Verifies on-wire DPI blindness (`inner_sni` never exposed), exact encrypted `KDNMux` echo round-trip,
       tampered ECH handshake rejection (`TLS_ALERT_DECRYPT_ERROR`), and publishes `ECH_SPLITHTTP_VERIFIED`.
    """
    from kdn.apps import KDNExitDispatcher

    t0 = time.monotonic()
    ech_priv, ech_rec, cfg_list, cfg_b64 = generate_ech_keypair_and_config(
        public_name=public_name,
        config_id=0x5A,
    )
    rdata = encode_https_rr_rdata(
        priority=1,
        target_name=".",
        alpn=["h2", "h3"],
        ipv4hint=["104.16.132.229"],
        ech_config_list=cfg_list,
    )

    # 1. Verify simulated ISP plaintext DNS strips Type 65 and returns 10.10.34.34 sinkhole
    q_wire = build_dns_https_query(inner_sni)
    poisoned_resp = build_dns_https_response(q_wire, poison_a_ip="10.10.34.34")
    isp_dns = parse_dns_https_response(poisoned_resp)

    # 2. Live RFC 8484 DoH bootstrap
    doh_srv = _LocalDoHBootstrapServer({inner_sni: rdata})
    await doh_srv.start()

    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    srv_cfg = SplitHTTPConfig(
        host="127.0.0.1",
        port=0,
        spoof_host=public_name,
        enable_ech=True,
        ech_inner_sni=inner_sni,
        ech_public_name=public_name,
        ech_record=ech_rec,
        ech_private_key=ech_priv,
        ech_required=True,
    )
    split_srv = SplitHTTPCarrierServer(srv_cfg, kp, dispatcher.handle_stream)
    await split_srv.start()

    try:
        doh_res = await _fetch_https_rr_over_doh("127.0.0.1", doh_srv.bound_port, inner_sni)
        bootstrapped_cfg = base64.b64decode(doh_res["https_records"][0]["ech_config_list_b64"])

        # 3. Live ECH-wrapped SplitHTTP encrypted tunnel echo
        cli_cfg = SplitHTTPConfig(
            host="127.0.0.1",
            port=split_srv.bound_port,
            spoof_host=public_name,
            frag_delay_ms=1.0,
            enable_ech=True,
            ech_inner_sni=inner_sni,
            ech_public_name=public_name,
            ech_config_list=bootstrapped_cfg,
        )
        client = SplitHTTPCarrierClient(cli_cfg, kp.public_bytes)
        sess = await client.connect()

        payload = (b"KDN-ECH-SPLITHTTP-V222-" * ((payload_bytes // 23) + 1))[:payload_bytes]
        st = await sess.mux.open_stream("subsys:echo")
        await st.write(payload)
        echoed = await st.readexactly(len(payload))
        await st.close()
        echo_ok = echoed == payload
        extra = dict(sess.metrics.extra)
        await sess.close()

        # 4. Verify tampered ECH ClientHello is rejected with TLS alert
        outer_ch, _ = build_ech_outer_client_hello(inner_sni, ech_rec)
        tampered = bytearray(outer_ch)
        tampered[-3] ^= 0x55
        tr, tw = await asyncio.open_connection("127.0.0.1", split_srv.bound_port)
        tw.write(bytes(tampered))
        await tw.drain()
        alert = await asyncio.wait_for(tr.read(32), timeout=3.0)
        tw.close()
        tampered_rejected = alert == TLS_ALERT_DECRYPT_ERROR

        events_published = 0
        if event_bus is not None and hasattr(event_bus, "publish"):
            event_bus.publish(
                {
                    "event_type": "ECH_SPLITHTTP_VERIFIED",
                    "inner_sni": inner_sni,
                    "outer_sni": public_name,
                    "dpi_blind_to_inner_sni": bool(extra.get("dpi_blind_to_inner_sni")),
                    "echo_ok": echo_ok,
                    "tampered_rejected": tampered_rejected,
                    "ech_accepted_count": split_srv.ech_accepted_count,
                }
            )
            events_published = 1

        passed = (
            isp_dns["sinkhole_detected"]
            and doh_res["ech_present"]
            and echo_ok
            and bool(extra.get("ech_enabled"))
            and bool(extra.get("dpi_blind_to_inner_sni"))
            and split_srv.last_recovered_inner_sni == inner_sni
            and tampered_rejected
        )
        return {
            "passed": passed,
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
            "inner_sni": inner_sni,
            "outer_sni": public_name,
            "ech_config_list_b64": cfg_b64,
            "isp_plaintext_dns": {
                "sinkhole_detected": isp_dns["sinkhole_detected"],
                "ech_present": isp_dns["ech_present"],
            },
            "doh_bootstrap": {
                "ech_present": doh_res["ech_present"],
                "doh_requests_served": doh_srv.requests_served,
            },
            "splithttp_session": {
                "mode": extra.get("mode"),
                "ech_enabled": extra.get("ech_enabled"),
                "dpi_blind_to_inner_sni": extra.get("dpi_blind_to_inner_sni"),
                "server_recovered_inner_sni": split_srv.last_recovered_inner_sni,
                "echo_ok": echo_ok,
                "payload_bytes": len(payload),
                "tampered_rejected": tampered_rejected,
                "ech_accepted_count": split_srv.ech_accepted_count,
                "ech_rejected_count": split_srv.ech_rejected_count,
            },
            "events_published": events_published,
        }
    finally:
        await split_srv.stop()
        await doh_srv.stop()
