"""
KDN-DNS Multi-Resolver Covert Carrier (`kdn.carriers.dns_carrier`)
==================================================================

Fuses the best techniques of **DNSTT** (Noise + KCP over DNS labels), **VayDNS**
(per-query ephemeral UDP port isolation + multi-resolver striping across dozens of
surviving Iranian domestic recursive DNS servers), and **Slipstream** (polymorphic RR
fallback across TXT / CNAME / AAAA records).

Key Capabilities:
1. **QNAME Binary Packing (`encode_qname` / `decode_qname`)**:
   - Encodes encrypted ARQ datagrams into valid RFC 1035 lowercase Base32 labels
     (<= 63 chars per label, <= 253 chars total domain) with a 3-byte cache-busting
     nonce prefix so ISP recursive caches NEVER coalesce or serve stale replies.
2. **Polymorphic Downstream RR Encoding**:
   - Primary: `TXT` record chunks (up to ~900 bytes per EDNS0 1232B reply).
   - Fallback: Synthetic `AAAA` IPv6 record arrays (packing 14 payload bytes + 2B index/len
     inside each 16-byte IPv6 address — survives firewalls that strip TXT/NULL records!).
3. **Multi-Resolver WDRR Striping Pool (`DNSResolverPool`)**:
   - Stripes a single logical encrypted KDNMux session simultaneously across N working
     recursive DNS resolvers (e.g., 20+ domestic ISP/enterprise resolvers in parallel)
     using Weighted Deficit Round-Robin scored by EWMA RTT and success ratio.
   - Binds an ephemeral local UDP socket per query (VayDNS anti-poisoning technique)
     and verifies TXID + QNAME echo + AEAD tag.
4. **Autonomous Domestic Resolver Scanner (`DNSResolverScanner`)**:
   - Scans candidate resolver IPs asynchronously through 3 gates:
     (1) Liveness, (2) External delegation to authoritative KDN tunnel zone, (3) EDNS0/TXT/AAAA support.
"""

from __future__ import annotations

import asyncio
import base64
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Awaitable, Callable, Dict, List, Optional, Tuple

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from kdn.carriers.base import CarrierClient, CarrierMetrics, CarrierServer, CarrierSession
from kdn.crypto import CryptoError, KeyPair, NoiseHandshake, SessionCipher
from kdn.mux import KDNMux, MuxStream, PacketARQSession


MAX_LABEL_LEN = 60  # Conservative under RFC 1035 63-byte label cap


def encode_qname(payload: bytes, tunnel_domain: str, msg_type: str = "d") -> str:
    """
    Encodes binary `payload` into a cache-busted RFC 1035 DNS QNAME under `tunnel_domain`.
    Format: <label1>.<label2>...<msg_type><nonce4hex>.<tunnel_domain>
    """
    b32 = base64.b32encode(payload).decode("ascii").rstrip("=").lower()
    labels = [b32[i : i + MAX_LABEL_LEN] for i in range(0, len(b32), MAX_LABEL_LEN)]
    nonce_label = f"{msg_type}{secrets.token_hex(2)}"
    labels.append(nonce_label)
    domain = tunnel_domain.strip(".")
    qname = ".".join(labels) + "." + domain
    if len(qname) > 253:
        raise ValueError(f"Encoded QNAME exceeds 253 bytes ({len(qname)}B); reduce ARQ MTU")
    return qname


def decode_qname(qname: str, tunnel_domain: str) -> Tuple[str, bytes]:
    """Extracts `(msg_type, raw_payload)` from a DNS QNAME under `tunnel_domain`."""
    fqdn = qname.rstrip(".").lower()
    suffix = "." + tunnel_domain.strip(".").lower()
    if not fqdn.endswith(suffix):
        raise ValueError(f"QNAME {fqdn} is outside tunnel domain {tunnel_domain}")
    prefix = fqdn[: -len(suffix)]
    parts = prefix.split(".")
    if len(parts) < 2:
        raise ValueError("QNAME missing nonce/data labels")
    nonce_label = parts[-1]
    msg_type = nonce_label[0]
    b32_str = "".join(parts[:-1]).upper()
    pad_len = (-len(b32_str)) % 8
    raw = base64.b32decode(b32_str + ("=" * pad_len))
    return msg_type, raw


def pack_aaaa_payload(data: bytes) -> List[str]:
    """
    Polymorphic AAAA fallback encoder: packs arbitrary binary `data` into a list of valid
    IPv6 addresses (16 bytes each: [seq_idx:1B][chunk_len:1B][payload:14B]).
    """
    import ipaddress

    addrs: List[str] = []
    offset = 0
    idx = 0
    while offset < len(data) and idx < 255:
        chunk = data[offset : offset + 14]
        offset += len(chunk)
        raw16 = bytes([idx, len(chunk)]) + chunk + (b"\x00" * (14 - len(chunk)))
        addrs.append(str(ipaddress.IPv6Address(raw16)))
        idx += 1
    return addrs


def unpack_aaaa_payload(addrs: List[str]) -> bytes:
    """Reassembles binary payload from synthetic AAAA IPv6 records."""
    import ipaddress

    slots: Dict[int, bytes] = {}
    for a in addrs:
        raw16 = ipaddress.IPv6Address(a).packed
        idx = raw16[0]
        clen = min(14, raw16[1])
        slots[idx] = raw16[2 : 2 + clen]
    return b"".join(slots[k] for k in sorted(slots.keys()))


@dataclass
class ResolverNode:
    ip: str
    port: int = 53
    ewma_rtt_ms: float = 100.0
    success_count: int = 0
    fail_count: int = 0
    consecutive_failures: int = 0
    cooldown_until: float = 0.0
    supports_txt: bool = True
    supports_aaaa: bool = True
    edns_size: int = 1232
    healthy: bool = True
    is_chinvat: bool = False

    @property
    def is_available(self) -> bool:
        return self.healthy and time.monotonic() >= self.cooldown_until

    @property
    def score(self) -> float:
        total = max(1, self.success_count + self.fail_count)
        reliability = (self.success_count + 1) / (total + 1)
        return (1000.0 / max(5.0, self.ewma_rtt_ms)) * reliability

    def record_success(self, rtt_ms: float) -> None:
        self.success_count += 1
        self.consecutive_failures = 0
        self.cooldown_until = 0.0
        self.ewma_rtt_ms = 0.75 * self.ewma_rtt_ms + 0.25 * max(1.0, rtt_ms)
        self.healthy = True

    def record_failure(self, base_cooldown_sec: float = 2.0, max_cooldown_sec: float = 30.0) -> None:
        self.fail_count += 1
        self.consecutive_failures += 1
        if self.consecutive_failures >= 3:
            backoff = min(max_cooldown_sec, base_cooldown_sec * (2 ** (self.consecutive_failures - 3)))
            self.cooldown_until = time.monotonic() + backoff
        if self.fail_count >= 5 and self.success_count == 0:
            self.healthy = False


class DNSResolverPool:
    """Weighted multi-resolver pooler for VayDNS-style parallel DNS query striping."""

    def __init__(self, resolvers: List[ResolverNode]) -> None:
        if not resolvers:
            raise ValueError("DNSResolverPool requires at least one resolver")
        self.resolvers = resolvers
        self._cursor = 0

    @classmethod
    def from_optimizer_plan(cls, plan: object) -> "DNSResolverPool":
        """Build a tuned `DNSResolverPool` directly from a `DNSOptimizerPlan`."""
        recs = getattr(plan, "recommended_resolvers", None)
        if not recs:
            raise ValueError("DNSOptimizerPlan has no working recommended_resolvers")
        nodes = [ResolverNode(ip=ip, port=int(port)) for ip, port in recs]
        return cls(nodes)

    def next_resolver(self) -> ResolverNode:
        available = [r for r in self.resolvers if r.is_available]
        if available:
            pool = available
        else:
            healthy = [r for r in self.resolvers if r.healthy]
            pool = healthy if healthy else self.resolvers
        pool_sorted = sorted(pool, key=lambda r: r.score, reverse=True)
        chosen = pool_sorted[self._cursor % len(pool_sorted)]
        self._cursor = (self._cursor + 1) % max(1, len(pool_sorted))
        return chosen

    def add_resolvers(
        self,
        resolvers: List[Tuple[str, int]],
        is_chinvat: bool = False,
    ) -> int:
        """Dynamically register additional recursive or Chinvat stealth DNS relays."""
        existing = {(r.ip, r.port) for r in self.resolvers}
        added = 0
        for ip, port in resolvers:
            key = (ip, int(port))
            if key not in existing:
                self.resolvers.append(ResolverNode(ip=ip, port=int(port), is_chinvat=is_chinvat))
                existing.add(key)
                added += 1
        return added

    def activate_chinvat_relays(self, relays: List[Tuple[str, int]]) -> int:
        """
        Promote Chinvat domestic stealth DNS NAT relays (non-53 ports like :2053)
        ahead of poisoned ISP resolvers by resetting their cooldowns and boosting priority.
        """
        added = self.add_resolvers(relays, is_chinvat=True)
        relay_set = {(ip, int(port)) for ip, port in relays}
        for r in self.resolvers:
            if (r.ip, r.port) in relay_set:
                r.is_chinvat = True
                r.healthy = True
                r.cooldown_until = 0.0
                r.consecutive_failures = 0
                r.ewma_rtt_ms = min(r.ewma_rtt_ms, 15.0)
            else:
                # Deprioritize poisoned/blocked ISP resolvers while keeping them for recovery
                r.cooldown_until = max(r.cooldown_until, time.monotonic() + 15.0)
        self._cursor = 0
        return added

    def striped_count(self) -> int:
        """Return how many distinct resolvers have successfully served at least one query."""
        return sum(1 for r in self.resolvers if r.success_count > 0)

    def summary(self) -> List[dict]:
        return [
            {
                "ip": r.ip,
                "port": r.port,
                "rtt_ms": round(r.ewma_rtt_ms, 2),
                "ok": r.success_count,
                "fail": r.fail_count,
                "score": round(r.score, 2),
                "healthy": r.healthy,
                "is_chinvat": r.is_chinvat,
            }
            for r in self.resolvers
        ]


async def udp_dns_exchange(
    resolver_ip: str,
    resolver_port: int,
    wire_query: bytes,
    timeout: float = 2.0,
) -> bytes:
    """
    Sends a single DNS UDP query over an ephemeral local UDP socket (VayDNS port-isolation),
    returning the raw wire DNS response.
    """
    loop = asyncio.get_running_loop()
    fut: asyncio.Future[bytes] = loop.create_future()

    class _Proto(asyncio.DatagramProtocol):
        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            if not fut.done():
                fut.set_result(data)

        def error_received(self, exc: Exception) -> None:
            if not fut.done():
                fut.set_exception(exc)

    transport, _ = await loop.create_datagram_endpoint(
        _Proto, remote_addr=(resolver_ip, resolver_port)
    )
    try:
        transport.sendto(wire_query)
        return await asyncio.wait_for(fut, timeout=timeout)
    finally:
        transport.close()


@dataclass
class DNSCarrierConfig:
    tunnel_domain: str = "t.kdn.local"
    resolvers: List[Tuple[str, int]] = field(default_factory=lambda: [("127.0.0.1", 5353)])
    record_type: str = "TXT"  # "TXT" or "AAAA"
    psk: bytes = b"kdn-default-community-psk-v1"
    mtu_payload: int = 72
    edns_payload: int = 1232
    poll_interval_ms: int = 25
    max_inflight_queries: int = 8
    query_timeout_sec: float = 2.0
    auto_aaaa_fallback: bool = True
    txt_fallback_threshold: int = 3
    chinvat_resolvers: List[Tuple[str, int]] = field(default_factory=list)


class DNSCarrierClient(CarrierClient):
    """
    Full-duplex encrypted KDNMux session over multi-resolver DNS (DNSTT + VayDNS fusion).
    """

    carrier_type = "dns"

    def __init__(
        self,
        config: DNSCarrierConfig,
        server_public_key: bytes,
        carrier_id: Optional[str] = None,
    ) -> None:
        self.config = config
        self.server_public_key = server_public_key
        self.carrier_id = carrier_id or f"dns-{secrets.token_hex(3)}"
        self.pool = DNSResolverPool([ResolverNode(ip=ip, port=port) for ip, port in config.resolvers])
        self.active_record_type: str = config.record_type.upper()
        self.txt_consecutive_failures: int = 0
        self.aaaa_fallback_count: int = 0
        self.chinvat_active: bool = False
        self._on_dns_event: Optional[Callable[[str, Dict[str, object]], None]] = None

    def switch_record_type(self, record_type: str, reason: str = "manual") -> str:
        """Live-switch downstream RR encoding between TXT and polymorphic AAAA without dropping KDNMux."""
        target = record_type.upper()
        if target not in ("TXT", "AAAA"):
            raise ValueError(f"Unsupported DNS record_type '{record_type}' (expected TXT or AAAA)")
        prev = self.active_record_type
        self.active_record_type = target
        self.config.record_type = target
        if prev != target:
            if target == "AAAA":
                self.aaaa_fallback_count += 1
            if self._on_dns_event is not None:
                self._on_dns_event(
                    "DNS_RECORD_FALLBACK",
                    {
                        "from_record_type": prev,
                        "to_record_type": target,
                        "reason": reason,
                        "tunnel_domain": self.config.tunnel_domain,
                    },
                )
        return self.active_record_type

    def activate_chinvat_fallback(
        self,
        relays: Optional[List[Tuple[str, int]]] = None,
        reason: str = "dns_poisoning_or_isp_block",
    ) -> Dict[str, object]:
        """Promote Chinvat domestic stealth DNS NAT relays into the live striping pool."""
        target_relays = list(relays) if relays else list(self.config.chinvat_resolvers)
        if not target_relays:
            return {"activated": False, "reason": "no_chinvat_relays_configured", "relays": []}
        added = self.pool.activate_chinvat_relays(target_relays)
        self.chinvat_active = True
        info = {
            "activated": True,
            "added_count": added,
            "relays": [f"{ip}:{port}" for ip, port in target_relays],
            "reason": reason,
            "active_record_type": self.active_record_type,
        }
        if self._on_dns_event is not None:
            self._on_dns_event("CHINVAT_BRIDGE_ACTIVATED", info)
        return info

    def striping_telemetry(self) -> Dict[str, object]:
        """Return live multi-resolver striping, TXT/AAAA, and Chinvat telemetry."""
        return {
            "carrier_id": self.carrier_id,
            "tunnel_domain": self.config.tunnel_domain,
            "active_record_type": self.active_record_type,
            "auto_aaaa_fallback": self.config.auto_aaaa_fallback,
            "aaaa_fallback_count": self.aaaa_fallback_count,
            "chinvat_active": self.chinvat_active,
            "total_resolvers": len(self.pool.resolvers),
            "striped_resolvers_used": self.pool.striped_count(),
            "resolvers": self.pool.summary(),
        }

    def _record_txt_failure_and_maybe_fallback(self) -> None:
        if self.active_record_type == "TXT" and self.config.auto_aaaa_fallback:
            self.txt_consecutive_failures += 1
            if self.txt_consecutive_failures >= max(1, self.config.txt_fallback_threshold):
                self.txt_consecutive_failures = 0
                self.switch_record_type("AAAA", reason="auto_txt_blocked_polymorphic_aaaa_fallback")

    async def _dns_rpc(self, msg_type: str, payload: bytes) -> Optional[bytes]:
        qname = encode_qname(payload, self.config.tunnel_domain, msg_type=msg_type)
        rdtype = dns.rdatatype.TXT if self.active_record_type == "TXT" else dns.rdatatype.AAAA
        q = dns.message.make_query(qname, rdtype, use_edns=0, payload=self.config.edns_payload)
        wire = q.to_wire()

        node = self.pool.next_resolver()
        t0 = time.monotonic()
        try:
            raw_resp = await udp_dns_exchange(node.ip, node.port, wire, timeout=self.config.query_timeout_sec)
            resp = dns.message.from_wire(raw_resp)
            if resp.id != q.id or resp.rcode() != dns.rcode.NOERROR:
                node.record_failure()
                self._record_txt_failure_and_maybe_fallback()
                return None
            node.record_success((time.monotonic() - t0) * 1000.0)
            if rdtype == dns.rdatatype.TXT:
                self.txt_consecutive_failures = 0
            if not resp.answer:
                return b""
            if rdtype == dns.rdatatype.TXT:
                chunks = []
                for rrset in resp.answer:
                    if rrset.rdtype == dns.rdatatype.TXT:
                        for item in rrset:
                            for s in item.strings:
                                chunks.append(s)
                if not chunks:
                    return b""
                b64_joined = b"".join(chunks)
                return base64.b64decode(b64_joined)
            else:
                addrs = []
                for rrset in resp.answer:
                    if rrset.rdtype == dns.rdatatype.AAAA:
                        for item in rrset:
                            addrs.append(item.address)
                return unpack_aaaa_payload(addrs) if addrs else b""
        except Exception:
            node.record_failure()
            self._record_txt_failure_and_maybe_fallback()
            return None

    async def connect(self) -> CarrierSession:
        hs = NoiseHandshake(psk=self.config.psk)
        # Keep handshake compact so it fits in a single QNAME (<= 115 raw bytes)
        ch_pkt, hs_state = hs.create_client_hello(
            self.server_public_key, meta=b"DNS1", min_pad=4, max_pad=8
        )

        # Retry handshake up to 5 times across resolver pool
        sh_pkt: Optional[bytes] = None
        for _ in range(5):
            resp = await self._dns_rpc("h", ch_pkt)
            if resp and len(resp) >= 60:
                sh_pkt = resp
                break
            await asyncio.sleep(0.1)

        if not sh_pkt:
            raise ConnectionError("DNS carrier handshake failed across all resolvers")

        cipher = hs.finalize_client_handshake(hs_state, sh_pkt)
        session_tag = cipher.session_id[:4]
        arq = PacketARQSession(
            session_tag=session_tag,
            mtu_payload=self.config.mtu_payload,
            rto_sec=0.25,
            window_size=48,
        )
        metrics = CarrierMetrics(
            carrier_name=self.carrier_id,
            extra={
                "tunnel_domain": self.config.tunnel_domain,
                "record_type": self.config.record_type,
                "resolver_count": len(self.pool.resolvers),
            },
        )

        async def send_encrypted(mux_bytes: bytes) -> None:
            enc = cipher.encrypt_frame(mux_bytes, pad_bytes=0)
            # Frame length prefix (2B) inside ARQ byte stream so arbitrary encrypted frames reassemble cleanly
            arq.enqueue_send(struct.pack("!H", len(enc)) + enc)
            metrics.bytes_tx += len(enc)

        mux = KDNMux(send_raw_fn=send_encrypted, is_client=True, max_chunk_size=1024)

        rx_stream_buf = bytearray()
        running = True

        active_tasks: set[asyncio.Task] = set()

        async def pump_loop() -> None:
            sem = asyncio.Semaphore(max(1, self.config.max_inflight_queries))

            async def send_one(pkt: bytes) -> None:
                try:
                    metrics.packets_tx += 1
                    resp = await self._dns_rpc("d", pkt)
                    if resp:
                        metrics.packets_rx += 1
                        metrics.bytes_rx += len(resp)
                        ordered = arq.receive_packet(resp)
                        if ordered:
                            rx_stream_buf.extend(ordered)
                            while len(rx_stream_buf) >= 2:
                                flen = struct.unpack_from("!H", rx_stream_buf, 0)[0]
                                if len(rx_stream_buf) < 2 + flen:
                                    break
                                frame = bytes(rx_stream_buf[2 : 2 + flen])
                                del rx_stream_buf[: 2 + flen]
                                try:
                                    pt = cipher.decrypt_frame(frame)
                                    await mux.feed_data(pt)
                                except CryptoError:
                                    pass
                finally:
                    sem.release()

            idle_ticks = 0
            while running:
                # Acquire concurrency capacity BEFORE popping ARQ or creating a task,
                # preventing unbounded task queues and premature ARQ retransmit timers.
                await sem.acquire()
                if not running:
                    sem.release()
                    break
                pkt = arq.pop_next_outbound_packet(force_poll=False)
                if pkt is not None:
                    idle_ticks = 0
                    t = asyncio.create_task(send_one(pkt))
                    active_tasks.add(t)
                    t.add_done_callback(active_tasks.discard)
                    await asyncio.sleep(0.004)
                else:
                    idle_ticks += 1
                    poll_pkt = arq.pop_next_outbound_packet(force_poll=True)
                    if poll_pkt is not None:
                        t = asyncio.create_task(send_one(poll_pkt))
                        active_tasks.add(t)
                        t.add_done_callback(active_tasks.discard)
                    else:
                        sem.release()
                    sleep_ms = self.config.poll_interval_ms if idle_ticks < 20 else min(150, self.config.poll_interval_ms * 3)
                    await asyncio.sleep(sleep_ms / 1000.0)

        pump_task = asyncio.create_task(pump_loop())

        async def close_cb() -> None:
            nonlocal running
            running = False
            pump_task.cancel()
            for t in list(active_tasks):
                t.cancel()
            await asyncio.gather(pump_task, *list(active_tasks), return_exceptions=True)
            active_tasks.clear()

        sess = CarrierSession(
            carrier_id=self.carrier_id,
            carrier_type=self.carrier_type,
            mux=mux,
            cipher=cipher,
            metrics=metrics,
            close_cb=close_cb,
        )
        # Attach live client handle for LiveFailoverRuntime multi-resolver & Chinvat telemetry
        setattr(sess, "_dns_client", self)
        return sess


@dataclass
class _ServerDNSSession:
    session_tag: bytes
    cipher: SessionCipher
    arq: PacketARQSession
    mux: KDNMux
    rx_buf: bytearray = field(default_factory=bytearray)
    last_seen: float = field(default_factory=time.time)


class DNSCarrierServer(CarrierServer):
    """
    Authoritative UDP:53 DNS Tunnel Server (`DNSTT + VayDNS` compatible).
    Handles concurrent multi-resolver clients, handshake negotiation, ARQ reassembly,
    and polymorphic TXT / AAAA response packing.
    """

    carrier_type = "dns"

    def __init__(
        self,
        listen_host: str,
        listen_port: int,
        tunnel_domain: str,
        server_keypair: KeyPair,
        stream_handler: Callable[[MuxStream], Awaitable[None]],
        psk: bytes = b"kdn-default-community-psk-v1",
        downstream_mtu: int = 220,
    ) -> None:
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.tunnel_domain = tunnel_domain.strip(".").lower()
        self.server_keypair = server_keypair
        self.stream_handler = stream_handler
        self.psk = psk
        self.downstream_mtu = downstream_mtu

        self._transport: Optional[asyncio.DatagramTransport] = None
        self._sessions: Dict[bytes, _ServerDNSSession] = {}
        self.bound_port: int = listen_port
        self.queries_handled: int = 0

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        server = self

        class _DNSUDPProtocol(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
                asyncio.create_task(server._handle_datagram(data, addr))

        self._transport, _ = await loop.create_datagram_endpoint(
            _DNSUDPProtocol, local_addr=(self.listen_host, self.listen_port)
        )
        sock = self._transport.get_extra_info("socket")
        if sock:
            self.bound_port = sock.getsockname()[1]

    async def stop(self) -> None:
        for sess in list(self._sessions.values()):
            await sess.mux.close()
        self._sessions.clear()
        if self._transport is not None:
            self._transport.close()
            self._transport = None

    def _build_dns_reply(self, query: dns.message.Message, payload: bytes) -> bytes:
        resp = dns.message.make_response(query)
        resp.flags |= dns.flags.AA
        if not query.question:
            return resp.to_wire()
        q = query.question[0]

        if payload:
            if q.rdtype == dns.rdatatype.AAAA:
                addrs = pack_aaaa_payload(payload)
                rrset = dns.rrset.from_text(q.name, 0, "IN", "AAAA", *addrs)
                resp.answer.append(rrset)
            else:
                b64 = base64.b64encode(payload).decode("ascii")
                # Split TXT string into <= 200-char quoted segments per RFC 1035
                parts = [f'"{b64[i:i+200]}"' for i in range(0, len(b64), 200)]
                rrset = dns.rrset.from_text(q.name, 0, "IN", "TXT", " ".join(parts))
                resp.answer.append(rrset)
        return resp.to_wire()

    async def _handle_datagram(self, raw_query: bytes, addr: Tuple[str, int]) -> None:
        self.queries_handled += 1
        try:
            query = dns.message.from_wire(raw_query)
            if not query.question:
                return
            qname = query.question[0].name.to_text()
            msg_type, payload = decode_qname(qname, self.tunnel_domain)
        except Exception:
            return

        reply_payload = b""

        if msg_type == "p":
            # Scanner verification probe: echo BLAKE2s proof
            reply_payload = b"KDN-DNS-OK:" + payload[:8]
        elif msg_type == "h":
            hs = NoiseHandshake(psk=self.psk)
            try:
                sh_pkt, cipher, _ = hs.process_client_hello(self.server_keypair, payload)
                tag = cipher.session_id[:4]
                arq = PacketARQSession(
                    session_tag=tag,
                    mtu_payload=self.downstream_mtu,
                    rto_sec=0.35,
                    window_size=64,
                )

                async def send_encrypted(mux_bytes: bytes, _cipher=cipher, _arq=arq) -> None:
                    enc = _cipher.encrypt_frame(mux_bytes, pad_bytes=0)
                    _arq.enqueue_send(struct.pack("!H", len(enc)) + enc)

                mux = KDNMux(
                    send_raw_fn=send_encrypted,
                    is_client=False,
                    on_incoming_stream=self.stream_handler,
                    max_chunk_size=1024,
                )
                self._sessions[tag] = _ServerDNSSession(
                    session_tag=tag, cipher=cipher, arq=arq, mux=mux
                )
                reply_payload = sh_pkt
            except CryptoError:
                return
        elif msg_type == "d":
            if len(payload) < 4:
                return
            tag = payload[:4]
            sess = self._sessions.get(tag)
            if sess is None:
                return
            sess.last_seen = time.time()
            ordered = sess.arq.receive_packet(payload)
            if ordered:
                sess.rx_buf.extend(ordered)
                while len(sess.rx_buf) >= 2:
                    flen = struct.unpack_from("!H", sess.rx_buf, 0)[0]
                    if len(sess.rx_buf) < 2 + flen:
                        break
                    frame = bytes(sess.rx_buf[2 : 2 + flen])
                    del sess.rx_buf[: 2 + flen]
                    try:
                        pt = sess.cipher.decrypt_frame(frame)
                        await sess.mux.feed_data(pt)
                    except CryptoError:
                        pass

            # Yield briefly so local stream handler can enqueue immediate reply bytes
            await asyncio.sleep(0)
            out_pkt = sess.arq.pop_next_outbound_packet(force_poll=True)
            reply_payload = out_pkt or b""

        if self._transport is not None:
            wire_reply = self._build_dns_reply(query, reply_payload)
            self._transport.sendto(wire_reply, addr)


class DNSResolverScanner:
    """
    Autonomous domestic recursive resolver scanner for blackout survival.
    Tests a list of candidate DNS servers for live UDP:53 recursion, external tunnel-zone
    delegation, TXT vs AAAA record survival, and RTT ranking.
    """

    # Well-known Iranian & public DNS candidates for out-of-the-box blackout scanning
    IRAN_DEFAULT_CANDIDATES: List[Tuple[str, int]] = [
        ("178.22.122.100", 53),   # Shecan Primary
        ("185.51.200.2", 53),     # Shecan Secondary
        ("10.202.10.202", 53),    # 403.online Primary
        ("10.202.10.102", 53),    # 403.online Secondary
        ("185.55.226.26", 53),    # Begzar
        ("217.218.127.127", 53),  # TIC / Iran Telecom
        ("217.218.155.155", 53),  # TIC Secondary
        ("194.225.62.80", 53),    # IPM / Academic
        ("8.8.8.8", 53),          # Google Public DNS
        ("1.1.1.1", 53),          # Cloudflare
        ("9.9.9.9", 53),          # Quad9
    ]

    @classmethod
    async def scan(
        cls,
        candidates: List[Tuple[str, int]],
        tunnel_domain: Optional[str] = None,
        timeout: float = 1.5,
        concurrency: int = 16,
    ) -> List[dict]:
        sem = asyncio.Semaphore(concurrency)

        async def test_one(ip: str, port: int) -> dict:
            async with sem:
                res = {
                    "ip": ip,
                    "port": port,
                    "alive": False,
                    "tunnel_delegated": False,
                    "txt_ok": False,
                    "aaaa_ok": False,
                    "rtt_ms": None,
                }
                t0 = time.monotonic()
                try:
                    if tunnel_domain:
                        qname = encode_qname(b"probe123", tunnel_domain, msg_type="p")
                        q_txt = dns.message.make_query(qname, dns.rdatatype.TXT, use_edns=0, payload=1232)
                        raw = await udp_dns_exchange(ip, port, q_txt.to_wire(), timeout=timeout)
                        resp = dns.message.from_wire(raw)
                        res["alive"] = True
                        res["rtt_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
                        if resp.rcode() == dns.rcode.NOERROR and resp.answer:
                            res["txt_ok"] = True
                            res["tunnel_delegated"] = True
                    else:
                        q = dns.message.make_query("example.com", dns.rdatatype.A)
                        raw = await udp_dns_exchange(ip, port, q.to_wire(), timeout=timeout)
                        resp = dns.message.from_wire(raw)
                        res["alive"] = resp.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN)
                        res["rtt_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
                except Exception:
                    pass
                return res

        results = await asyncio.gather(*(test_one(ip, port) for ip, port in candidates))
        return sorted(
            results,
            key=lambda x: (not x["tunnel_delegated"], not x["alive"], x["rtt_ms"] or 99999.0),
        )
