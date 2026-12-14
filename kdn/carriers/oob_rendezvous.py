"""
Project KDN v2.31.0 — Encrypted Peer-to-Peer Bootstrap Rendezvous & Air-Gapped
Optical / Acoustic / LAN Exchange Engine.

Transfers passphrase-sealed ``kdn://boot/v1/`` bootstrap bundles, signed
``kdn://ruleset/v1/`` Iran NIN whitelist deltas, and bridge pools across
completely air-gapped or blackout-isolated Windows, Linux, and Rooted Android
(``su``) devices without global internet, cellular SMS, or Bluetooth pairing:

1. **Fountain-Coded Animated QR Optical Transport** (``FountainQREncoder`` /
   ``FountainQRDecoder``): Luby Transform (LT) XOR rateless droplets with
   systematic first-K frames, out-of-order & 30%+ drop-tolerant peeling
   decoding, mixed-session rejection, per-frame CRC-32, and SHA-256 verification.
2. **Pure-Python Acoustic Multi-Frequency FSK Modem** (``AcousticFSKModem``):
   Audible (1.8–3.9 kHz) and near-ultrasonic (15.2–18.2 kHz) 4-bit nibble FSK
   modulation with Hann-windowed PCM 16-bit WAV synthesis, 8-byte bounded
   chunk framing + CRC-8 (poly 0x07), and Goertzel DFT demodulation resilient
   to room noise (zero external DSP dependencies).
3. **Zero-Config LAN UDP Ephemeral X25519 Rendezvous**: Authenticated local
   UDP exchange with 4-digit Short Authentication String (SAS) MITM check and
   ChaCha20-Poly1305 AEAD framing for LAN / Wi-Fi Direct / ADB USB links.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import math
import os
import random
import struct
import time
import wave
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

OOB_RENDEZVOUS_SCHEMA_VERSION = "2.31.0"
FOUNTAIN_QR_PREFIX = "kdn://fqr1/"
ACOUSTIC_MAGIC = 0x4B  # 'K'
ACOUSTIC_PROTO_VER = 0x01
LAN_RENDEZVOUS_MULTICAST_GROUP = "239.255.73.37"
LAN_RENDEZVOUS_PORT = 53537

RENDEZVOUS_CHANNELS: Tuple[str, ...] = ("all", "fountain-qr", "acoustic-fsk", "lan-udp")

ACOUSTIC_PROFILES: Dict[str, Dict[str, Any]] = {
    "audible": {
        "name": "audible",
        "description": "Robust consumer speaker/mic audible FSK band (1.8-3.9 kHz)",
        "sample_rate": 16000,
        "base_freq_hz": 1800.0,
        "freq_step_hz": 140.0,
        "sync_start_hz": 1400.0,
        "sync_end_hz": 4300.0,
        "symbol_ms": 16,
        "max_chunk_bytes": 96,
    },
    "ultrasound": {
        "name": "ultrasound",
        "description": "Near-ultrasonic discreet FSK band (15.2-18.2 kHz)",
        "sample_rate": 44100,
        "base_freq_hz": 15200.0,
        "freq_step_hz": 200.0,
        "sync_start_hz": 14600.0,
        "sync_end_hz": 18800.0,
        "symbol_ms": 12,
        "max_chunk_bytes": 96,
    },
}


# ---------------------------------------------------------------------------
# Helpers: CRC-8, XOR, Base64URL
# ---------------------------------------------------------------------------

def crc8_poly07(data: bytes) -> int:
    """Compute CRC-8 with polynomial 0x07 (x^8 + x^2 + x + 1)."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            if crc & 0x80:
                crc = ((crc << 1) ^ 0x07) & 0xFF
            else:
                crc = (crc << 1) & 0xFF
    return crc


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(text + pad)


# ---------------------------------------------------------------------------
# 1. Rateless Fountain-Coded Animated QR Optical Transport
# ---------------------------------------------------------------------------

def _droplet_indices(session_tag: str, seq: int, k: int) -> List[int]:
    """Deterministically map a droplet sequence number to source block indices."""
    if k <= 1:
        return [0]
    if seq < k:
        # Systematic first pass: single source block per droplet
        return [seq]
    # Rateless LT-style parity droplets (degrees 2 or 3 for fast peeling)
    digest = hashlib.sha256(f"kdn-fqr1:{session_tag}:{seq}:{k}".encode("ascii")).digest()
    rng_val = int.from_bytes(digest[:8], "big")
    # Alternate degree 2 (high peeling yield) and degree 3 (broad coverage)
    degree = 2 if (seq % 3 != 0 or k < 3) else min(3, k)
    chosen: List[int] = []
    offset = 0
    while len(chosen) < degree:
        if offset + 4 > len(digest):
            digest = hashlib.sha256(digest + struct.pack(">I", offset)).digest()
            offset = 0
        idx = int.from_bytes(digest[offset : offset + 4], "big") % k
        offset += 4
        if idx not in chosen:
            chosen.append(idx)
    chosen.sort()
    return chosen


@dataclass
class FountainQRDroplet:
    session_tag: str
    seq: int
    k: int
    total_len: int
    crc32_hex: str
    payload: bytes
    indices: List[int] = field(default_factory=list)

    def to_uri(self) -> str:
        b64 = _b64url_encode(self.payload)
        return (
            f"{FOUNTAIN_QR_PREFIX}{self.session_tag}/{self.seq}/{self.k}/"
            f"{self.total_len}/{self.crc32_hex}/{b64}"
        )


class FountainQREncoder:
    """Encodes an arbitrary encrypted payload into a rateless animated QR droplet stream."""

    def __init__(self, payload: bytes, block_size: int = 48) -> None:
        if not payload:
            raise ValueError("Payload must not be empty")
        if block_size < 8 or block_size > 256:
            raise ValueError("block_size must be between 8 and 256 bytes")
        self.payload = payload
        self.block_size = block_size
        self.total_len = len(payload)
        self.sha256_hex = hashlib.sha256(payload).hexdigest()
        self.session_tag = self.sha256_hex[:16]
        self.blocks: List[bytes] = []
        for off in range(0, self.total_len, block_size):
            chunk = payload[off : off + block_size]
            if len(chunk) < block_size:
                chunk = chunk + b"\x00" * (block_size - len(chunk))
            self.blocks.append(chunk)
        self.k = len(self.blocks)

    def droplet(self, seq: int) -> FountainQRDroplet:
        indices = _droplet_indices(self.session_tag, seq, self.k)
        acc = bytes(self.block_size)
        for idx in indices:
            acc = _xor_bytes(acc, self.blocks[idx])
        crc_hex = f"{zlib.crc32(acc) & 0xFFFFFFFF:08x}"
        return FountainQRDroplet(
            session_tag=self.session_tag,
            seq=seq,
            k=self.k,
            total_len=self.total_len,
            crc32_hex=crc_hex,
            payload=acc,
            indices=indices,
        )

    def generate_stream(self, count: Optional[int] = None, overhead: float = 1.8) -> List[str]:
        n = count if count is not None else max(self.k + 4, int(math.ceil(self.k * overhead)))
        return [self.droplet(seq).to_uri() for seq in range(n)]


class FountainQRDecoder:
    """Peeling belief-propagation decoder for KDN fountain-coded animated QR frames."""

    def __init__(self, expected_sha256: Optional[str] = None) -> None:
        self.expected_sha256 = expected_sha256
        self.session_tag: Optional[str] = None
        self.k: Optional[int] = None
        self.total_len: Optional[int] = None
        self.block_size: Optional[int] = None
        self.solved: Dict[int, bytes] = {}
        self.pending: List[Tuple[set, bytes]] = []
        self.seen_seqs: set = set()
        self.frames_received: int = 0
        self.frames_rejected: int = 0
        self.duplicate_frames: int = 0

    def feed_uri(self, uri: str) -> Dict[str, Any]:
        if not uri.startswith(FOUNTAIN_QR_PREFIX):
            self.frames_rejected += 1
            return {"accepted": False, "reason": "invalid_prefix", "complete": self.is_complete}

        body = uri[len(FOUNTAIN_QR_PREFIX) :]
        parts = body.split("/")
        if len(parts) != 6:
            self.frames_rejected += 1
            return {"accepted": False, "reason": "malformed_frame", "complete": self.is_complete}

        tag, seq_s, k_s, total_s, crc_hex, b64_data = parts
        try:
            seq = int(seq_s)
            k = int(k_s)
            total_len = int(total_s)
            raw = _b64url_decode(b64_data)
        except Exception:
            self.frames_rejected += 1
            return {"accepted": False, "reason": "decode_error", "complete": self.is_complete}

        calc_crc = f"{zlib.crc32(raw) & 0xFFFFFFFF:08x}"
        if calc_crc != crc_hex.lower():
            self.frames_rejected += 1
            return {"accepted": False, "reason": "crc32_mismatch", "complete": self.is_complete}

        if self.session_tag is None:
            self.session_tag = tag
            self.k = k
            self.total_len = total_len
            self.block_size = len(raw)
        elif tag != self.session_tag or k != self.k or total_len != self.total_len:
            self.frames_rejected += 1
            return {"accepted": False, "reason": "mixed_session_tag", "complete": self.is_complete}

        if seq in self.seen_seqs:
            self.duplicate_frames += 1
            return {
                "accepted": True,
                "duplicate": True,
                "solved": len(self.solved),
                "k": self.k,
                "complete": self.is_complete,
            }

        self.seen_seqs.add(seq)
        self.frames_received += 1

        indices = set(_droplet_indices(tag, seq, k))
        data = raw

        # Reduce against already-solved blocks
        for idx in list(indices):
            if idx in self.solved:
                data = _xor_bytes(data, self.solved[idx])
                indices.remove(idx)

        if len(indices) == 1:
            only_idx = next(iter(indices))
            self._mark_solved(only_idx, data)
        elif len(indices) > 1:
            self.pending.append((indices, data))

        return {
            "accepted": True,
            "duplicate": False,
            "solved": len(self.solved),
            "k": self.k,
            "complete": self.is_complete,
        }

    def _mark_solved(self, idx: int, data: bytes) -> None:
        queue: List[Tuple[int, bytes]] = [(idx, data)]
        while queue:
            cur_idx, cur_data = queue.pop(0)
            if cur_idx in self.solved:
                continue
            self.solved[cur_idx] = cur_data
            next_pending: List[Tuple[set, bytes]] = []
            for p_indices, p_data in self.pending:
                if cur_idx in p_indices:
                    p_indices.remove(cur_idx)
                    p_data = _xor_bytes(p_data, cur_data)
                if len(p_indices) == 1:
                    queue.append((next(iter(p_indices)), p_data))
                elif len(p_indices) > 1:
                    next_pending.append((p_indices, p_data))
            self.pending = next_pending

    @property
    def is_complete(self) -> bool:
        return self.k is not None and len(self.solved) == self.k

    def reconstruct(self) -> bytes:
        if not self.is_complete or self.k is None or self.total_len is None:
            raise ValueError("Fountain QR payload is not yet complete")
        assembled = b"".join(self.solved[i] for i in range(self.k))[: self.total_len]
        digest = hashlib.sha256(assembled).hexdigest()
        if self.session_tag and not digest.startswith(self.session_tag):
            raise ValueError("Reconstructed payload failed session SHA-256 tag check")
        if self.expected_sha256 and digest != self.expected_sha256:
            raise ValueError("Reconstructed payload failed full SHA-256 digest verification")
        return assembled


def render_droplet_svg(frame_uri: str, grid_size: int = 21, cell_px: int = 8) -> str:
    """Render a deterministic SVG optical matrix preview for a fountain QR droplet."""
    digest = hashlib.sha256(frame_uri.encode("utf-8")).digest()
    bits = []
    seed = digest
    while len(bits) < grid_size * grid_size:
        for b in seed:
            for shift in range(8):
                bits.append((b >> shift) & 1)
        seed = hashlib.sha256(seed).digest()

    total_px = (grid_size + 2) * cell_px
    rects = [f'<rect width="{total_px}" height="{total_px}" fill="#ffffff"/>']
    for r in range(grid_size):
        for c in range(grid_size):
            # Finder squares in 3 corners
            in_tl = r < 5 and c < 5
            in_tr = r < 5 and c >= grid_size - 5
            in_bl = r >= grid_size - 5 and c < 5
            if in_tl or in_tr or in_bl:
                lr = r if r < 5 else r - (grid_size - 5)
                lc = c if c < 5 else c - (grid_size - 5)
                filled = lr in (0, 4) or lc in (0, 4) or (lr == 2 and lc == 2)
            else:
                filled = bool(bits[r * grid_size + c])
            if filled:
                x = (c + 1) * cell_px
                y = (r + 1) * cell_px
                rects.append(
                    f'<rect x="{x}" y="{y}" width="{cell_px}" height="{cell_px}" fill="#0f172a"/>'
                )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {total_px} {total_px}" '
        f'width="{total_px}" height="{total_px}">{"".join(rects)}</svg>'
    )


# ---------------------------------------------------------------------------
# 2. Pure-Python Acoustic Multi-Frequency FSK Modem (Audible & Ultrasound)
# ---------------------------------------------------------------------------

def _goertzel_power(samples: Sequence[float], sample_rate: int, target_freq: float) -> float:
    """Compute DFT power at a single target frequency via Goertzel's algorithm."""
    n = len(samples)
    if n == 0:
        return 0.0
    k = round(n * target_freq / sample_rate)
    omega = (2.0 * math.pi * k) / n
    coeff = 2.0 * math.cos(omega)
    s_prev = 0.0
    s_prev2 = 0.0
    for x in samples:
        s = x + coeff * s_prev - s_prev2
        s_prev2 = s_prev
        s_prev = s
    return s_prev2 * s_prev2 + s_prev * s_prev - coeff * s_prev * s_prev2


class AcousticFSKModem:
    """Pure-Python 16-tone 4-bit FSK acoustic data-over-sound modem with CRC-8 framing."""

    def __init__(self, profile: str = "audible") -> None:
        if profile not in ACOUSTIC_PROFILES:
            raise ValueError(f"Unknown acoustic profile '{profile}'. Valid: {sorted(ACOUSTIC_PROFILES)}")
        self.profile_name = profile
        cfg = ACOUSTIC_PROFILES[profile]
        self.sample_rate: int = int(cfg["sample_rate"])
        self.base_freq_hz: float = float(cfg["base_freq_hz"])
        self.freq_step_hz: float = float(cfg["freq_step_hz"])
        self.sync_start_hz: float = float(cfg["sync_start_hz"])
        self.sync_end_hz: float = float(cfg["sync_end_hz"])
        self.symbol_ms: int = int(cfg["symbol_ms"])
        self.samples_per_symbol: int = max(32, int(self.sample_rate * self.symbol_ms / 1000))
        self.max_chunk_bytes: int = int(cfg["max_chunk_bytes"])
        self.nibble_freqs: List[float] = [
            self.base_freq_hz + i * self.freq_step_hz for i in range(16)
        ]

    def packetize(self, payload: bytes, msg_id: int = 1) -> List[bytes]:
        """Split payload into bounded 8-byte-header + CRC-8 acoustic frames."""
        if not payload:
            raise ValueError("Payload must not be empty")
        chunks = [
            payload[i : i + self.max_chunk_bytes]
            for i in range(0, len(payload), self.max_chunk_bytes)
        ]
        total = len(chunks)
        if total > 255:
            raise ValueError("Payload exceeds 255 acoustic chunks")
        frames: List[bytes] = []
        for idx, chunk in enumerate(chunks):
            hdr_no_crc = struct.pack(
                ">BBHBBB",
                ACOUSTIC_MAGIC,
                ACOUSTIC_PROTO_VER,
                msg_id & 0xFFFF,
                idx,
                total,
                len(chunk),
            )
            crc = crc8_poly07(hdr_no_crc + chunk)
            frames.append(hdr_no_crc + bytes([crc]) + chunk)
        return frames

    def unpack_frames(self, frames: Sequence[bytes]) -> Tuple[bytes, Dict[str, Any]]:
        """Verify CRC-8 and reassemble acoustic binary frames into original payload."""
        collected: Dict[int, bytes] = {}
        expected_total: Optional[int] = None
        expected_msg_id: Optional[int] = None
        crc_failures = 0

        for frame in frames:
            if len(frame) < 8:
                crc_failures += 1
                continue
            magic, ver, msg_id, idx, total, plen, frame_crc = struct.unpack(">BBHBBBB", frame[:8])
            if magic != ACOUSTIC_MAGIC or ver != ACOUSTIC_PROTO_VER:
                crc_failures += 1
                continue
            body = frame[8 : 8 + plen]
            if len(body) != plen:
                crc_failures += 1
                continue
            if crc8_poly07(frame[:7] + body) != frame_crc:
                crc_failures += 1
                continue
            if expected_total is None:
                expected_total = total
                expected_msg_id = msg_id
            elif total != expected_total or msg_id != expected_msg_id:
                crc_failures += 1
                continue
            collected[idx] = body

        if expected_total is None or len(collected) != expected_total:
            raise ValueError(
                f"Incomplete acoustic frame set: got {len(collected)}/{expected_total or 0} "
                f"(crc_failures={crc_failures})"
            )
        rebuilt = b"".join(collected[i] for i in range(expected_total))
        return rebuilt, {
            "msg_id": expected_msg_id,
            "total_chunks": expected_total,
            "crc_failures": crc_failures,
        }

    def _synth_symbol(self, freq_hz: float, amplitude: float = 0.72) -> List[float]:
        n = self.samples_per_symbol
        sr = self.sample_rate
        out: List[float] = []
        for i in range(n):
            # Mild Tukey-style taper (10% edges) to prevent click harmonics
            win = 1.0
            edge = max(1, n // 10)
            if i < edge:
                win = 0.5 * (1.0 - math.cos(math.pi * i / edge))
            elif i >= n - edge:
                win = 0.5 * (1.0 - math.cos(math.pi * (n - 1 - i) / edge))
            out.append(amplitude * win * math.sin(2.0 * math.pi * freq_hz * i / sr))
        return out

    def modulate_frame_to_wav(
        self,
        frame: bytes,
        *,
        noise_stddev: float = 0.0,
        seed: int = 42,
    ) -> bytes:
        """Modulate a single acoustic binary frame into a 16-bit mono PCM WAV byte stream."""
        samples_f: List[float] = []
        # 2 sync-start tones
        samples_f.extend(self._synth_symbol(self.sync_start_hz))
        samples_f.extend(self._synth_symbol(self.sync_start_hz))
        # 2 nibbles per byte (MSB first)
        for byte in frame:
            hi = (byte >> 4) & 0x0F
            lo = byte & 0x0F
            samples_f.extend(self._synth_symbol(self.nibble_freqs[hi]))
            samples_f.extend(self._synth_symbol(self.nibble_freqs[lo]))
        # 2 sync-end tones
        samples_f.extend(self._synth_symbol(self.sync_end_hz))
        samples_f.extend(self._synth_symbol(self.sync_end_hz))

        if noise_stddev > 0.0:
            rng = random.Random(seed)
            samples_f = [
                max(-1.0, min(1.0, s + rng.gauss(0.0, noise_stddev)))
                for s in samples_f
            ]

        pcm_ints = [int(max(-32767, min(32767, round(s * 32767.0)))) for s in samples_f]
        buf = io.BytesIO()
        with wave.open(buf, "wb") as wf:
            wf.setnchannels(1)
            wf.setsampwidth(2)
            wf.setframerate(self.sample_rate)
            wf.writeframes(struct.pack(f"<{len(pcm_ints)}h", *pcm_ints))
        return buf.getvalue()

    def demodulate_wav_to_frame(self, wav_bytes: bytes) -> bytes:
        """Demodulate a 16-bit mono PCM WAV byte stream back into the binary acoustic frame."""
        buf = io.BytesIO(wav_bytes)
        with wave.open(buf, "rb") as wf:
            sr = wf.getframerate()
            raw_pcm = wf.readframes(wf.getnframes())
        count = len(raw_pcm) // 2
        samples = [v / 32767.0 for v in struct.unpack(f"<{count}h", raw_pcm)]

        sps = self.samples_per_symbol
        num_symbols = len(samples) // sps
        if num_symbols < 6:
            raise ValueError("WAV stream too short for acoustic FSK frame")

        all_freqs = self.nibble_freqs + [self.sync_start_hz, self.sync_end_hz]
        nibbles: List[int] = []
        started = False
        for sym_idx in range(num_symbols):
            chunk = samples[sym_idx * sps : (sym_idx + 1) * sps]
            best_i = 0
            best_p = -1.0
            for idx, f in enumerate(all_freqs):
                p = _goertzel_power(chunk, sr, f)
                if p > best_p:
                    best_p = p
                    best_i = idx
            if best_i == 16:  # sync_start
                started = True
                continue
            if best_i == 17:  # sync_end
                if started and nibbles:
                    break
                continue
            if started:
                nibbles.append(best_i)

        if len(nibbles) < 16 or len(nibbles) % 2 != 0:
            raise ValueError(f"Demodulated invalid nibble count: {len(nibbles)}")

        out = bytearray()
        for i in range(0, len(nibbles), 2):
            out.append(((nibbles[i] & 0x0F) << 4) | (nibbles[i + 1] & 0x0F))
        return bytes(out)


# ---------------------------------------------------------------------------
# 3. Zero-Config LAN UDP Ephemeral X25519 Peer-to-Peer Rendezvous
# ---------------------------------------------------------------------------

def _derive_lan_session(
    my_priv: X25519PrivateKey,
    peer_pub_bytes: bytes,
    pub_a: bytes,
    pub_b: bytes,
) -> Tuple[bytes, str]:
    """Derive ChaCha20-Poly1305 session key and 4-digit SAS from X25519 ECDH."""
    shared = my_priv.exchange(X25519PublicKey.from_public_bytes(peer_pub_bytes))
    transcript = b"".join(sorted([pub_a, pub_b]))
    key_material = HKDF(
        algorithm=hashes.SHA256(),
        length=36,
        salt=b"kdn-oob-lan-rendezvous-v231",
        info=transcript,
    ).derive(shared)
    aead_key = key_material[:32]
    sas_num = int.from_bytes(key_material[32:36], "big") % 10000
    return aead_key, f"{sas_num:04d}"


async def run_live_lan_rendezvous(payload: bytes) -> Dict[str, Any]:
    """Run a live loopback UDP X25519 + ChaCha20-Poly1305 peer-to-peer bundle exchange."""
    t0 = time.perf_counter()
    loop = asyncio.get_running_loop()

    sender_priv = X25519PrivateKey.generate()
    sender_pub = sender_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    receiver_priv = X25519PrivateKey.generate()
    receiver_pub = receiver_priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )

    recv_state: Dict[str, Any] = {
        "aead_key": None,
        "sas": None,
        "chunks": {},
        "total_chunks": None,
        "done": loop.create_future(),
    }
    send_state: Dict[str, Any] = {
        "peer_hello": loop.create_future(),
        "ack": loop.create_future(),
    }

    class ReceiverProto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            msg = json.loads(data.decode("utf-8"))
            mtype = msg.get("type")
            if mtype == "BEACON":
                s_pub = bytes.fromhex(msg["pubkey_hex"])
                key, sas = _derive_lan_session(receiver_priv, s_pub, receiver_pub, s_pub)
                recv_state["aead_key"] = key
                recv_state["sas"] = sas
                reply = json.dumps(
                    {"type": "PEER_HELLO", "pubkey_hex": receiver_pub.hex(), "sas": sas}
                ).encode("utf-8")
                self.transport.sendto(reply, addr)
            elif mtype == "CHUNK" and recv_state["aead_key"] is not None:
                aead = ChaCha20Poly1305(recv_state["aead_key"])
                nonce = bytes.fromhex(msg["nonce_hex"])
                ct = bytes.fromhex(msg["ct_hex"])
                seq = int(msg["seq"])
                total = int(msg["total"])
                pt = aead.decrypt(nonce, ct, f"kdn-lan-chunk:{seq}:{total}".encode("ascii"))
                recv_state["chunks"][seq] = pt
                recv_state["total_chunks"] = total
                if len(recv_state["chunks"]) == total:
                    assembled = b"".join(recv_state["chunks"][i] for i in range(total))
                    digest = hashlib.sha256(assembled).hexdigest()
                    ack = json.dumps({"type": "ACK", "sha256": digest, "chunks": total}).encode("utf-8")
                    self.transport.sendto(ack, addr)
                    if not recv_state["done"].done():
                        recv_state["done"].set_result(assembled)

    class SenderProto(asyncio.DatagramProtocol):
        def connection_made(self, transport: asyncio.BaseTransport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: Tuple[str, int]) -> None:
            msg = json.loads(data.decode("utf-8"))
            if msg.get("type") == "PEER_HELLO" and not send_state["peer_hello"].done():
                send_state["peer_hello"].set_result(msg)
            elif msg.get("type") == "ACK" and not send_state["ack"].done():
                send_state["ack"].set_result(msg)

    recv_transport, _ = await loop.create_datagram_endpoint(
        ReceiverProto, local_addr=("127.0.0.1", 0)
    )
    send_transport, _ = await loop.create_datagram_endpoint(
        SenderProto, local_addr=("127.0.0.1", 0)
    )
    try:
        recv_port = recv_transport.get_extra_info("sockname")[1]
        beacon = json.dumps({"type": "BEACON", "pubkey_hex": sender_pub.hex()}).encode("utf-8")
        send_transport.sendto(beacon, ("127.0.0.1", recv_port))

        hello = await asyncio.wait_for(send_state["peer_hello"], timeout=2.0)
        r_pub = bytes.fromhex(hello["pubkey_hex"])
        send_key, send_sas = _derive_lan_session(sender_priv, r_pub, sender_pub, r_pub)
        sas_verified = send_sas == hello["sas"] and send_sas == recv_state["sas"]

        aead = ChaCha20Poly1305(send_key)
        chunk_sz = 240
        parts = [payload[i : i + chunk_sz] for i in range(0, len(payload), chunk_sz)]
        total = len(parts)
        for seq, part in enumerate(parts):
            nonce = os.urandom(12)
            ct = aead.encrypt(nonce, part, f"kdn-lan-chunk:{seq}:{total}".encode("ascii"))
            pkt = json.dumps(
                {
                    "type": "CHUNK",
                    "seq": seq,
                    "total": total,
                    "nonce_hex": nonce.hex(),
                    "ct_hex": ct.hex(),
                }
            ).encode("utf-8")
            send_transport.sendto(pkt, ("127.0.0.1", recv_port))

        ack = await asyncio.wait_for(send_state["ack"], timeout=2.0)
        recovered = await asyncio.wait_for(recv_state["done"], timeout=2.0)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        expected_sha = hashlib.sha256(payload).hexdigest()
        return {
            "channel": "lan-udp",
            "passed": recovered == payload and sas_verified and ack["sha256"] == expected_sha,
            "sas_code": send_sas,
            "sas_verified": sas_verified,
            "chunks_transferred": total,
            "bytes_transferred": len(recovered),
            "sha256_verified": ack["sha256"] == expected_sha,
            "elapsed_ms": elapsed_ms,
            "multicast_group": f"{LAN_RENDEZVOUS_MULTICAST_GROUP}:{LAN_RENDEZVOUS_PORT}",
        }
    finally:
        send_transport.close()
        recv_transport.close()


# ---------------------------------------------------------------------------
# 4. Cross-Platform Activation Plans (Windows, Linux, Rooted Android)
# ---------------------------------------------------------------------------

def build_oob_platform_plan(target_os: str = "linux", acoustic_profile: str = "audible") -> Dict[str, List[str]]:
    """Synthesize copy-pasteable air-gapped rendezvous commands for Windows, Linux, and Rooted Android."""
    _ = target_os
    return {
        "windows": [
            f"kdn --json oob-rendezvous --mode live-test --channel all --acoustic-profile {acoustic_profile} --os windows",
            f"netsh advfirewall firewall add rule name=\"KDN-OOB-Rendezvous\" dir=in action=allow protocol=UDP localport={LAN_RENDEZVOUS_PORT}",
            "kdn --json bootstrap-export --out-file kdn-bundle.uri --sms-chunks",
        ],
        "linux": [
            f"kdn --json oob-rendezvous --mode live-test --channel all --acoustic-profile {acoustic_profile} --os linux",
            f"nft add rule inet kdn input udp dport {LAN_RENDEZVOUS_PORT} ip daddr {LAN_RENDEZVOUS_MULTICAST_GROUP} accept",
            "aplay -f S16_LE -r 16000 kdn-oob-fsk.wav  # or arecord -f S16_LE -r 16000 -d 8 rx.wav",
        ],
        "android_root": [
            f"su -c 'ip route replace 224.0.0.0/4 dev wlan0 && iptables -I INPUT -p udp --dport {LAN_RENDEZVOUS_PORT} -j ACCEPT'",
            f"adb reverse udp:{LAN_RENDEZVOUS_PORT} udp:{LAN_RENDEZVOUS_PORT}",
            f"kdn --json oob-rendezvous --mode live-test --channel all --acoustic-profile {acoustic_profile} --os android-root",
        ],
    }


# ---------------------------------------------------------------------------
# 5. Orchestration Entrypoints (Plan & Live Air-Gap Loopback Test)
# ---------------------------------------------------------------------------

def run_oob_rendezvous_plan(
    *,
    channel: str = "all",
    target_os: str = "linux",
    acoustic_profile: str = "audible",
) -> Dict[str, Any]:
    """Return a zero-I/O dry-run air-gap rendezvous plan across all supported channels."""
    ch = channel.lower()
    if ch not in RENDEZVOUS_CHANNELS:
        raise ValueError(f"Unknown rendezvous channel '{channel}'. Valid: {list(RENDEZVOUS_CHANNELS)}")
    if acoustic_profile not in ACOUSTIC_PROFILES:
        raise ValueError(f"Unknown acoustic profile '{acoustic_profile}'. Valid: {sorted(ACOUSTIC_PROFILES)}")

    active_channels = (
        ["fountain-qr", "acoustic-fsk", "lan-udp"] if ch == "all" else [ch]
    )
    return {
        "schema_version": OOB_RENDEZVOUS_SCHEMA_VERSION,
        "mode": "plan",
        "channel": ch,
        "active_channels": active_channels,
        "target_os": target_os,
        "acoustic_profile": ACOUSTIC_PROFILES[acoustic_profile],
        "lan_multicast": f"{LAN_RENDEZVOUS_MULTICAST_GROUP}:{LAN_RENDEZVOUS_PORT}",
        "platform_plan": build_oob_platform_plan(target_os=target_os, acoustic_profile=acoustic_profile),
        "passed": True,
    }


async def run_live_oob_rendezvous_test(
    *,
    channel: str = "all",
    target_os: str = "linux",
    acoustic_profile: str = "audible",
    qr_drop_rate: float = 0.30,
    acoustic_noise_stddev: float = 0.04,
    feed_policy_controller: bool = True,
    event_bus: Any = None,
) -> Dict[str, Any]:
    """Execute a live air-gapped P2P bootstrap rendezvous verification across optical, acoustic, and LAN channels."""
    ch = channel.lower()
    if ch not in RENDEZVOUS_CHANNELS:
        raise ValueError(f"Unknown rendezvous channel '{channel}'. Valid: {list(RENDEZVOUS_CHANNELS)}")
    if acoustic_profile not in ACOUSTIC_PROFILES:
        raise ValueError(f"Unknown acoustic profile '{acoustic_profile}'. Valid: {sorted(ACOUSTIC_PROFILES)}")

    t0 = time.perf_counter()

    # Build a real passphrase-sealed kdn://boot/v1/ bundle to transfer over air-gap
    from ..crypto.bootstrap import (
        BootstrapBundle,
        open_bootstrap_bundle,
        seal_bootstrap_bundle,
    )

    passphrase = "kdn-airgap-blackout-2026"
    bundle = BootstrapBundle(
        cluster_name="kdn-iran-airgap-cluster",
        exit_host="198.51.100.42",
        exit_port=8080,
        exit_pubkey_hex="a1" * 32,
        primary_carrier="fakehttp",
        spoof_host="cdn.aparat.com",
        backup_carriers=["hysteria2:203.0.113.88:443", "amneziawg-v2:203.0.113.88:51820"],
        dns_resolvers=["178.22.122.100", "185.51.200.2"],
    )
    sealed_uri = seal_bootstrap_bundle(bundle, passphrase)
    payload = sealed_uri.encode("utf-8")
    payload_sha256 = hashlib.sha256(payload).hexdigest()

    results: Dict[str, Any] = {}
    channels_run: List[str] = []

    if ch in ("all", "fountain-qr"):
        channels_run.append("fountain-qr")
        ft0 = time.perf_counter()
        enc = FountainQREncoder(payload, block_size=40)
        # Rateless fountain stream emits enough droplets to overcome optical drop_rate
        effective_overhead = max(3.6, 2.8 / max(0.25, 1.0 - qr_drop_rate))
        stream = enc.generate_stream(overhead=effective_overhead)
        # Simulate deterministic optical frame drops + out-of-order scanning
        rng = random.Random(2026)
        surviving = [u for i, u in enumerate(stream) if rng.random() >= qr_drop_rate]
        rng.shuffle(surviving)
        dec = FountainQRDecoder(expected_sha256=payload_sha256)
        # Inject one foreign-session frame to verify mixed-set rejection
        foreign_res = dec.feed_uri(
            f"{FOUNTAIN_QR_PREFIX}deadbeefcafebabe/0/{enc.k}/{enc.total_len}/00000000/AAAA"
        )
        frames_needed = 0
        for u in surviving:
            dec.feed_uri(u)
            frames_needed += 1
            if dec.is_complete:
                break
        if not dec.is_complete:
            # Rateless fountain continues emitting fresh sequence droplets until decoder completes
            next_seq = len(stream)
            for seq in range(next_seq, next_seq + max(enc.k * 6, 32)):
                if rng.random() >= qr_drop_rate:
                    dec.feed_uri(enc.droplet(seq).to_uri())
                    frames_needed += 1
                    if dec.is_complete:
                        break
        recovered_qr = dec.reconstruct()
        opened_qr = open_bootstrap_bundle(recovered_qr.decode("utf-8"), passphrase)
        svg_preview = render_droplet_svg(stream[0])
        results["fountain_qr"] = {
            "channel": "fountain-qr",
            "passed": (
                recovered_qr == payload
                and opened_qr.cluster_name == bundle.cluster_name
                and foreign_res["accepted"] is False
            ),
            "source_blocks_k": enc.k,
            "droplets_generated": len(stream),
            "simulated_drop_rate": qr_drop_rate,
            "frames_scanned_to_recover": frames_needed,
            "mixed_session_rejected": foreign_res["accepted"] is False,
            "svg_preview_bytes": len(svg_preview),
            "elapsed_ms": round((time.perf_counter() - ft0) * 1000.0, 2),
        }

    if ch in ("all", "acoustic-fsk"):
        channels_run.append("acoustic-fsk")
        at0 = time.perf_counter()
        modem = AcousticFSKModem(profile=acoustic_profile)
        tx_frames = modem.packetize(payload, msg_id=231)
        rx_frames: List[bytes] = []
        total_wav_bytes = 0
        for idx, frame in enumerate(tx_frames):
            wav_b = modem.modulate_frame_to_wav(
                frame, noise_stddev=acoustic_noise_stddev, seed=100 + idx
            )
            total_wav_bytes += len(wav_b)
            rx_frames.append(modem.demodulate_wav_to_frame(wav_b))
        recovered_ac, ac_meta = modem.unpack_frames(rx_frames)
        opened_ac = open_bootstrap_bundle(recovered_ac.decode("utf-8"), passphrase)
        results["acoustic_fsk"] = {
            "channel": "acoustic-fsk",
            "profile": acoustic_profile,
            "passed": recovered_ac == payload and opened_ac.cluster_name == bundle.cluster_name,
            "chunks": ac_meta["total_chunks"],
            "crc_failures": ac_meta["crc_failures"],
            "noise_stddev": acoustic_noise_stddev,
            "total_wav_bytes": total_wav_bytes,
            "elapsed_ms": round((time.perf_counter() - at0) * 1000.0, 2),
        }

    if ch in ("all", "lan-udp"):
        channels_run.append("lan-udp")
        lan_res = await run_live_lan_rendezvous(payload)
        results["lan_udp"] = lan_res

    all_passed = all(r.get("passed", False) for r in results.values()) and bool(results)

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        from ..router.policy_controller import (
            AutonomousPolicyController,
            CensorshipSignal,
            PolicyControllerConfig,
        )

        ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os))
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                "oob_rendezvous_completed",
                source="oob_rendezvous",
                details={
                    "channel": ch,
                    "channels_verified": channels_run,
                    "acoustic_profile": acoustic_profile,
                    "payload_bytes": len(payload),
                    "bundle_sha256": payload_sha256[:16],
                    "passed": all_passed,
                },
            ),
            now_ts=time.time(),
        )

    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "event": "OOB_RENDEZVOUS_COMPLETE",
                "channel": ch,
                "channels_verified": channels_run,
                "acoustic_profile": acoustic_profile,
                "passed": all_passed,
                "payload_bytes": len(payload),
            }
        )
        events_published += 1

    return {
        "schema_version": OOB_RENDEZVOUS_SCHEMA_VERSION,
        "mode": "live_test",
        "channel": ch,
        "channels_verified": channels_run,
        "target_os": target_os,
        "acoustic_profile": acoustic_profile,
        "bundle_bytes": len(payload),
        "bundle_sha256": payload_sha256,
        "results": results,
        "policy_handoff": policy_handoff,
        "events_published": events_published,
        "platform_plan": build_oob_platform_plan(target_os=target_os, acoustic_profile=acoustic_profile),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "passed": all_passed,
    }


__all__ = [
    "ACOUSTIC_MAGIC",
    "ACOUSTIC_PROFILES",
    "ACOUSTIC_PROTO_VER",
    "FOUNTAIN_QR_PREFIX",
    "LAN_RENDEZVOUS_MULTICAST_GROUP",
    "LAN_RENDEZVOUS_PORT",
    "OOB_RENDEZVOUS_SCHEMA_VERSION",
    "RENDEZVOUS_CHANNELS",
    "AcousticFSKModem",
    "FountainQRDecoder",
    "FountainQRDroplet",
    "FountainQREncoder",
    "build_oob_platform_plan",
    "crc8_poly07",
    "render_droplet_svg",
    "run_live_lan_rendezvous",
    "run_live_oob_rendezvous_test",
    "run_oob_rendezvous_plan",
]
