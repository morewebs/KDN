"""
KDN DPI Evasion, TLS Fragmentation & Decoy Engine (`kdn.evasion`)
=================================================================

1. TLS ClientHello SNI Parser & Byte-Boundary / TLS-Record Fragmenter (`TLSFragmenter`)
2. UDP / QUIC Noise & Decoy Packet Injector (`NoiseInjector`)
3. Active-Probe Decoy Responder (`DecoyResponder`)
"""

from __future__ import annotations

import asyncio
import datetime
import os
import random
import socket
import struct
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class SNILocation:
    is_tls_client_hello: bool
    sni_hostname: Optional[str] = None
    sni_start_offset: int = -1
    sni_end_offset: int = -1
    record_length: int = 0


def locate_tls_sni(data: bytes) -> SNILocation:
    if len(data) < 44:
        return SNILocation(False)
    content_type = data[0]
    tls_major = data[1]
    if content_type != 0x16 or tls_major != 0x03:
        return SNILocation(False)
    rec_len = struct.unpack("!H", data[3:5])[0]
    handshake_type = data[5]
    if handshake_type != 0x01:
        return SNILocation(False)
    pos = 5 + 4 + 2 + 32
    if pos >= len(data):
        return SNILocation(True, record_length=rec_len)
    sid_len = data[pos]
    pos += 1 + sid_len
    if pos + 2 > len(data):
        return SNILocation(True, record_length=rec_len)
    cs_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > len(data):
        return SNILocation(True, record_length=rec_len)
    comp_len = data[pos]
    pos += 1 + comp_len
    if pos + 2 > len(data):
        return SNILocation(True, record_length=rec_len)
    ext_total_len = struct.unpack("!H", data[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(data), pos + ext_total_len)

    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack("!HH", data[pos : pos + 4])
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0x0000 and ext_len >= 5:
            list_len = struct.unpack("!H", data[pos : pos + 2])[0]
            sni_pos = pos + 2
            list_end = min(pos + ext_len, sni_pos + list_len)
            while sni_pos + 3 <= list_end:
                name_type = data[sni_pos]
                name_len = struct.unpack("!H", data[sni_pos + 1 : sni_pos + 3])[0]
                name_start = sni_pos + 3
                name_end = name_start + name_len
                if name_type == 0x00 and name_end <= list_end:
                    hostname = data[name_start:name_end].decode("ascii", errors="replace")
                    return SNILocation(
                        is_tls_client_hello=True,
                        sni_hostname=hostname,
                        sni_start_offset=name_start,
                        sni_end_offset=name_end,
                        record_length=rec_len,
                    )
                sni_pos = name_end
        pos += ext_len
    return SNILocation(is_tls_client_hello=True, record_length=rec_len)


@dataclass
class FragmentPlan:
    chunks: List[bytes]
    delays_ms: List[float]
    sni_detected: Optional[str] = None
    strategy: str = "sni-split"


class TLSFragmenter:
    def __init__(
        self,
        strategy: str = "sni-split",
        min_len: int = 4,
        max_len: int = 24,
        min_delay_ms: float = 8.0,
        max_delay_ms: float = 22.0,
    ) -> None:
        self.strategy = strategy
        self.min_len = max(1, min_len)
        self.max_len = max(self.min_len, max_len)
        self.min_delay_ms = max(0.0, min_delay_ms)
        self.max_delay_ms = max(self.min_delay_ms, max_delay_ms)

    def _rand_delay(self) -> float:
        return round(random.uniform(self.min_delay_ms, self.max_delay_ms), 2)

    def plan_fragments(self, payload: bytes) -> FragmentPlan:
        if not payload:
            return FragmentPlan(chunks=[], delays_ms=[], strategy=self.strategy)
        sni_info = locate_tls_sni(payload)

        if self.strategy == "tls-record-split" and sni_info.is_tls_client_hello and len(payload) > 5:
            tls_ver = payload[1:3]
            rec_len = struct.unpack("!H", payload[3:5])[0]
            hs_body = payload[5 : 5 + rec_len]
            remainder = payload[5 + rec_len :]
            records: List[bytes] = []
            delays: List[float] = []
            offset = 0
            while offset < len(hs_body):
                in_sni = (
                    sni_info.sni_start_offset != -1
                    and (offset + 5) >= (sni_info.sni_start_offset - 8)
                    and (offset + 5) <= sni_info.sni_end_offset
                )
                step = random.randint(2, 5) if in_sni else random.randint(self.min_len, self.max_len)
                piece = hs_body[offset : offset + step]
                offset += len(piece)
                rec = b"\x16" + tls_ver + struct.pack("!H", len(piece)) + piece
                records.append(rec)
                delays.append(self._rand_delay())
            if remainder:
                records.append(remainder)
                delays.append(0.0)
            if delays:
                delays[-1] = 0.0
            return FragmentPlan(
                chunks=records,
                delays_ms=delays,
                sni_detected=sni_info.sni_hostname,
                strategy="tls-record-split",
            )

        if self.strategy == "sni-split" and sni_info.sni_start_offset > 0:
            chunks: List[bytes] = []
            delays = []
            pre = payload[: sni_info.sni_start_offset]
            mid_pre = max(1, min(5, len(pre) // 2))
            chunks.append(pre[:mid_pre])
            delays.append(self._rand_delay())
            chunks.append(pre[mid_pre:])
            delays.append(self._rand_delay())

            sni_bytes = payload[sni_info.sni_start_offset : sni_info.sni_end_offset]
            idx = 0
            while idx < len(sni_bytes):
                step = random.randint(2, 3)
                chunks.append(sni_bytes[idx : idx + step])
                delays.append(self._rand_delay())
                idx += step

            post = payload[sni_info.sni_end_offset :]
            if post:
                chunks.append(post)
                delays.append(0.0)
            elif delays:
                delays[-1] = 0.0

            filtered = [c for c in chunks if c]
            return FragmentPlan(
                chunks=filtered,
                delays_ms=delays[: len(filtered)],
                sni_detected=sni_info.sni_hostname,
                strategy="sni-split",
            )

        chunks = []
        delays = []
        offset = 0
        while offset < len(payload):
            step = random.randint(self.min_len, self.max_len)
            chunks.append(payload[offset : offset + step])
            delays.append(self._rand_delay())
            offset += step
        if delays:
            delays[-1] = 0.0
        return FragmentPlan(
            chunks=chunks,
            delays_ms=delays,
            sni_detected=sni_info.sni_hostname,
            strategy="random-chunks",
        )

    async def write_fragmented(self, writer: asyncio.StreamWriter, payload: bytes) -> FragmentPlan:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
        plan = self.plan_fragments(payload)
        for chunk, delay_ms in zip(plan.chunks, plan.delays_ms):
            writer.write(chunk)
            await writer.drain()
            if delay_ms > 0:
                await asyncio.sleep(delay_ms / 1000.0)
        return plan


class NoiseInjector:
    @staticmethod
    def craft_noise_payload(profile: str = "quic-initial", size: int = 64) -> bytes:
        size = max(16, size)
        if profile == "quic-initial":
            return b"\xc3\x00\x00\x00\x01\x08" + os.urandom(8) + b"\x00" + os.urandom(size - 15)
        if profile == "wireguard-mac":
            return b"\x01\x00\x00\x00" + os.urandom(size - 4)
        if profile == "stun-binding":
            tx_id = os.urandom(12)
            return struct.pack("!HHI", 0x0001, 0, 0x2112A442) + tx_id
        return os.urandom(size)

    @classmethod
    def send_udp_noise(cls, target_host: str, target_port: int, count: int = 3, profile: str = "quic-initial") -> int:
        sent = 0
        try:
            infos = socket.getaddrinfo(target_host, target_port, type=socket.SOCK_DGRAM)
            if not infos:
                return 0
            af, socktype, proto, _, sockaddr = infos[0]
            with socket.socket(af, socktype, proto) as s:
                s.setblocking(False)
                for _ in range(count):
                    pkt = cls.craft_noise_payload(profile=profile, size=random.randint(48, 128))
                    try:
                        s.sendto(pkt, sockaddr)
                        sent += 1
                    except Exception:
                        break
        except Exception:
            pass
        return sent


class DecoyResponder:
    @classmethod
    def build_decoy_http_response(
        cls,
        status_code: int = 200,
        server_banner: str = "ArvanCloud",
        host_header: str = "cdn.aparat.com",
    ) -> bytes:
        now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT")
        body = (
            '<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8">'
            f"<title>{host_header} - سرویس توزیع محتوا</title>"
            "<style>body{font-family:Tahoma,sans-serif;background:#f8fafc;color:#1e293b;"
            "display:flex;align-items:center;justify-content:center;height:90vh;margin:0}"
            ".box{background:#fff;padding:2rem 3rem;border-radius:12px;box-shadow:0 4px 20px rgba(0,0,0,.06);text-align:center}"
            "</style></head><body><div class='box'><h2>گره لبه شبکه توزیع محتوا فعال است</h2>"
            f"<p>Edge Node Status: Operational | Host: {host_header}</p></div></body></html>"
        ).encode("utf-8")
        reason = "OK" if status_code == 200 else "Bad Request"
        headers = [
            f"HTTP/1.1 {status_code} {reason}",
            f"Date: {now_str}",
            f"Server: {server_banner}",
            "Content-Type: text/html; charset=utf-8",
            f"Content-Length: {len(body)}",
            "Connection: close",
            "Cache-Control: public, max-age=300",
            "X-Edge-Location: thr-ixp-02",
            "",
            "",
        ]
        return "\r\n".join(headers).encode("ascii") + body
