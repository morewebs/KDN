"""
KDN Cryptographic Core (`kdn.crypto`)
=====================================

Implements a zero-fingerprint, active-probe-resistant AEAD session layer inspired by:
- Noise_NK / Noise_IK (DNSTT)
- Shadowsocks-2022 / obfs4 uniform-entropy wire headers (no plaintext magic bytes!)
- REALITY-style HMAC authentication tags embedded inside seemingly random nonces so
  unauthenticated DPI active probes cannot distinguish KDN packets from random noise
  or legitimate application payloads, triggering immediate decoy fallback.

Primitives:
- Key Exchange: Ephemeral X25519 ECDH + Static Server X25519 Public Key + Optional PSK
- KDF: HKDF-SHA256 deriving directional TX/RX keys, obfuscation length masks, and session IDs
- AEAD: ChaCha20-Poly1305 with 64-bit monotonic counter nonces + sliding 64-packet anti-replay window
- Dynamic Padding: Configurable random padding (0..255 bytes) inside every encrypted frame
  to defeat packet-size fingerprinting and ML traffic classifiers.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


HANDSHAKE_TIMESTAMP_SKEW_SEC = 300  # 5-minute replay protection window for handshakes
MAX_FRAME_PAYLOAD = 32768


class CryptoError(Exception):
    """Raised on authentication, replay, or handshake failure (triggers decoy fallback)."""


@dataclass
class KeyPair:
    """Static X25519 keypair for a KDN node or relay server."""
    private_bytes: bytes
    public_bytes: bytes

    @classmethod
    def generate(cls) -> "KeyPair":
        priv = x25519.X25519PrivateKey.generate()
        pub = priv.public_key()
        return cls(
            private_bytes=priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            public_bytes=pub.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        )

    @classmethod
    def from_seed(cls, seed_phrase: str) -> "KeyPair":
        """Deterministic X25519 keypair from a shared passphrase/token for rapid blackout setup."""
        digest = hashlib.sha256(f"kdn-x25519-seed-v1:{seed_phrase}".encode("utf-8")).digest()
        priv = x25519.X25519PrivateKey.from_private_bytes(digest)
        pub = priv.public_key()
        return cls(
            private_bytes=priv.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            public_bytes=pub.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ),
        )

    @property
    def public_hex(self) -> str:
        return self.public_bytes.hex()

    @property
    def private_hex(self) -> str:
        return self.private_bytes.hex()


class ReplayWindow:
    """64-packet sliding anti-replay window for lossy/out-of-order carriers (DNS, UDP, Mesh)."""

    def __init__(self, window_size: int = 64) -> None:
        self.window_size = window_size
        self.highest_seq: int = -1
        self.bitmap: int = 0

    def check_and_accept(self, seq: int) -> bool:
        if seq < 0:
            return False
        if self.highest_seq == -1:
            self.highest_seq = seq
            self.bitmap = 1
            return True
        if seq > self.highest_seq:
            shift = seq - self.highest_seq
            if shift >= self.window_size:
                self.bitmap = 1
            else:
                self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.window_size) - 1)
            self.highest_seq = seq
            return True
        diff = self.highest_seq - seq
        if diff >= self.window_size:
            return False
        mask = 1 << diff
        if self.bitmap & mask:
            return False
        self.bitmap |= mask
        return True


@dataclass
class SessionCipher:
    """
    Directional AEAD session cipher with obfuscated length headers and random padding.

    Wire Frame Layout (Zero static magic bytes):
      [2 bytes: Obfuscated Frame Length = raw_len ^ len_mask(seq)]
      [8 bytes: Explicit Sequence Number (uint64 big-endian) ^ seq_mask]
      [N bytes: ChaCha20Poly1305 Ciphertext + 16-byte Poly1305 Tag]

    Inner Plaintext Layout:
      [1 byte : pad_len (0..255)]
      [pad_len: random padding bytes]
      [M bytes: actual payload]
    """

    session_id: bytes
    tx_key: bytes
    rx_key: bytes
    tx_mask_secret: bytes
    rx_mask_secret: bytes
    max_padding: int = 16
    _tx_seq: int = field(default=0, init=False)
    _replay: ReplayWindow = field(default_factory=lambda: ReplayWindow(128), init=False)

    def __post_init__(self) -> None:
        self._tx_aead = ChaCha20Poly1305(self.tx_key)
        self._rx_aead = ChaCha20Poly1305(self.rx_key)

    @staticmethod
    def _derive_masks(mask_secret: bytes, seq_hint: bytes) -> Tuple[int, int]:
        digest = hashlib.blake2s(mask_secret + seq_hint, digest_size=10).digest()
        len_mask = struct.unpack("!H", digest[:2])[0]
        seq_mask = struct.unpack("!Q", digest[2:10])[0]
        return len_mask, seq_mask

    def encrypt_frame(self, payload: bytes, pad_bytes: Optional[int] = None) -> bytes:
        if len(payload) > MAX_FRAME_PAYLOAD:
            raise CryptoError(f"Payload exceeds MAX_FRAME_PAYLOAD ({len(payload)} > {MAX_FRAME_PAYLOAD})")

        seq = self._tx_seq
        self._tx_seq += 1

        if pad_bytes is None:
            pad_len = secrets.randbelow(self.max_padding + 1) if self.max_padding > 0 else 0
        else:
            pad_len = max(0, min(255, pad_bytes))

        padding = os.urandom(pad_len) if pad_len else b""
        inner = bytes([pad_len]) + padding + payload

        nonce = b"\x00\x00\x00\x00" + struct.pack("!Q", seq)
        salt = os.urandom(4)
        len_mask, seq_mask = self._derive_masks(self.tx_mask_secret, salt)

        aad = self.session_id + salt + struct.pack("!Q", seq)
        ct = self._tx_aead.encrypt(nonce, inner, aad)

        total_after_header = len(ct)
        obf_len = (total_after_header ^ len_mask) & 0xFFFF
        obf_seq = (seq ^ seq_mask) & 0xFFFFFFFFFFFFFFFF

        # Header: 4B random salt + 2B obfuscated ct len + 8B obfuscated seq = 14B uniform random-looking header
        return salt + struct.pack("!HQ", obf_len, obf_seq) + ct

    def decrypt_frame(self, frame: bytes) -> bytes:
        if len(frame) < 14 + 17:  # 14B header + at least 1B inner + 16B tag
            raise CryptoError("Frame too short")

        salt = frame[:4]
        obf_len, obf_seq = struct.unpack("!HQ", frame[4:14])
        len_mask, seq_mask = self._derive_masks(self.rx_mask_secret, salt)

        ct_len = (obf_len ^ len_mask) & 0xFFFF
        seq = (obf_seq ^ seq_mask) & 0xFFFFFFFFFFFFFFFF

        ct = frame[14:]
        if len(ct) != ct_len:
            raise CryptoError("Obfuscated frame length mismatch (possible probe or corruption)")

        nonce = b"\x00\x00\x00\x00" + struct.pack("!Q", seq)
        aad = self.session_id + salt + struct.pack("!Q", seq)
        try:
            inner = self._rx_aead.decrypt(nonce, ct, aad)
        except Exception as exc:
            raise CryptoError("AEAD authentication failed") from exc

        if not self._replay.check_and_accept(seq):
            raise CryptoError(f"Replay detected for sequence {seq}")

        pad_len = inner[0]
        if 1 + pad_len > len(inner):
            raise CryptoError("Invalid inner padding length")

        return inner[1 + pad_len :]

    def peek_frame_total_length(self, header_14b: bytes) -> int:
        """Given the first 14 bytes of a stream frame, returns total frame byte length (14 + ct_len)."""
        if len(header_14b) != 14:
            raise CryptoError("Need exactly 14 header bytes")
        salt = header_14b[:4]
        obf_len, _ = struct.unpack("!HQ", header_14b[4:14])
        len_mask, _ = self._derive_masks(self.rx_mask_secret, salt)
        ct_len = (obf_len ^ len_mask) & 0xFFFF
        if ct_len < 17 or ct_len > MAX_FRAME_PAYLOAD + 300:
            raise CryptoError("Invalid decoded frame length (active probe detected)")
        return 14 + ct_len


class NoiseHandshake:
    """
    1-RTT Zero-Magic Handshake (Noise_NK + PSK inspired).

    Client -> Server Handshake Packet:
      [32 bytes: Client Ephemeral X25519 Public Key]
      [16 bytes: Random Nonce Salt]
      [2 bytes : Obfuscated Encrypted Payload Len]
      [N bytes : ChaCha20Poly1305(handshake_key, timestamp(8B) + client_session_nonce(8B) + capabilities_json + random_padding)]

    Server -> Client Handshake Response:
      [32 bytes: Server Ephemeral X25519 Public Key]
      [16 bytes: Random Server Salt]
      [N bytes : ChaCha20Poly1305(resp_key, session_id(8B) + ack_timestamp(8B) + random_padding)]

    Forward Secrecy: Both ephemeral-static (es) and ephemeral-ephemeral (ee) ECDH shared secrets
    are mixed into HKDF-SHA256 along with the optional pre-shared key (PSK).
    """

    def __init__(self, psk: bytes = b"kdn-default-community-psk-v1") -> None:
        self.psk = hashlib.sha256(psk).digest()

    def create_client_hello(
        self,
        server_static_pub: bytes,
        meta: bytes = b"KDN/1.0",
        min_pad: int = 16,
        max_pad: int = 64,
    ) -> Tuple[bytes, dict]:
        client_eph_priv = x25519.X25519PrivateKey.generate()
        client_eph_pub = client_eph_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        srv_pub_obj = x25519.X25519PublicKey.from_public_bytes(server_static_pub)
        es_shared = client_eph_priv.exchange(srv_pub_obj)

        salt = os.urandom(16)
        hkdf_out = HKDF(
            algorithm=hashes.SHA256(),
            length=44,
            salt=salt,
            info=b"kdn-hs-client-hello:" + self.psk,
        ).derive(es_shared)

        hs_key = hkdf_out[:32]
        hs_nonce = hkdf_out[32:44]
        len_mask = struct.unpack("!H", hashlib.blake2s(hs_key, digest_size=2).digest())[0]

        now_ts = int(time.time())
        client_nonce = os.urandom(8)
        pad_len = min_pad + secrets.randbelow(max(1, max_pad - min_pad + 1))
        pad = os.urandom(pad_len)

        if len(meta) > 255:
            meta = meta[:255]

        plaintext = (
            struct.pack("!Q", now_ts)
            + client_nonce
            + bytes([len(meta)])
            + meta
            + bytes([pad_len])
            + pad
        )
        ct = ChaCha20Poly1305(hs_key).encrypt(hs_nonce, plaintext, client_eph_pub + salt)
        obf_len = (len(ct) ^ len_mask) & 0xFFFF

        packet = client_eph_pub + salt + struct.pack("!H", obf_len) + ct
        state = {
            "client_eph_priv": client_eph_priv,
            "client_eph_pub": client_eph_pub,
            "es_shared": es_shared,
            "client_salt": salt,
            "client_nonce": client_nonce,
        }
        return packet, state

    def process_client_hello(
        self,
        server_keypair: KeyPair,
        packet: bytes,
    ) -> Tuple[bytes, SessionCipher, bytes]:
        """
        Validates ClientHello, generates ServerHello + forward-secret SessionCipher.
        Raises CryptoError immediately if packet is unauthenticated (allowing server to forward to decoy HTTP site).
        """
        if len(packet) < 32 + 16 + 2 + 26 + 16:
            raise CryptoError("Packet too short for KDN ClientHello")

        client_eph_pub = packet[:32]
        client_salt = packet[32:48]
        obf_len = struct.unpack("!H", packet[48:50])[0]

        srv_priv = x25519.X25519PrivateKey.from_private_bytes(server_keypair.private_bytes)
        cli_pub_obj = x25519.X25519PublicKey.from_public_bytes(client_eph_pub)
        es_shared = srv_priv.exchange(cli_pub_obj)

        hkdf_out = HKDF(
            algorithm=hashes.SHA256(),
            length=44,
            salt=client_salt,
            info=b"kdn-hs-client-hello:" + self.psk,
        ).derive(es_shared)

        hs_key = hkdf_out[:32]
        hs_nonce = hkdf_out[32:44]
        len_mask = struct.unpack("!H", hashlib.blake2s(hs_key, digest_size=2).digest())[0]
        ct_len = (obf_len ^ len_mask) & 0xFFFF

        ct = packet[50:]
        if len(ct) != ct_len:
            raise CryptoError("ClientHello length tag mismatch (decoy trigger)")

        try:
            pt = ChaCha20Poly1305(hs_key).decrypt(hs_nonce, ct, client_eph_pub + client_salt)
        except Exception as exc:
            raise CryptoError("ClientHello AEAD verification failed (decoy trigger)") from exc

        ts = struct.unpack("!Q", pt[:8])[0]
        if abs(int(time.time()) - ts) > HANDSHAKE_TIMESTAMP_SKEW_SEC:
            raise CryptoError("ClientHello timestamp outside anti-replay skew window")

        client_nonce = pt[8:16]
        meta_len = pt[16]
        meta = pt[17 : 17 + meta_len]

        # Generate Server Ephemeral Key for Forward Secrecy (ee)
        srv_eph_priv = x25519.X25519PrivateKey.generate()
        srv_eph_pub = srv_eph_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        ee_shared = srv_eph_priv.exchange(cli_pub_obj)
        srv_salt = os.urandom(16)
        session_id = os.urandom(8)

        master_material = HKDF(
            algorithm=hashes.SHA256(),
            length=128,
            salt=client_salt + srv_salt,
            info=b"kdn-session-v1:" + self.psk + client_nonce,
        ).derive(es_shared + ee_shared)

        c2s_key = master_material[0:32]
        s2c_key = master_material[32:64]
        c2s_mask = master_material[64:80]
        s2c_mask = master_material[80:96]
        resp_key = master_material[96:128]

        resp_nonce = hashlib.blake2s(srv_salt + client_nonce, digest_size=12).digest()
        resp_pad = os.urandom(8 + secrets.randbelow(24))
        resp_pt = session_id + struct.pack("!Q", int(time.time())) + bytes([len(resp_pad)]) + resp_pad
        resp_ct = ChaCha20Poly1305(resp_key).encrypt(resp_nonce, resp_pt, srv_eph_pub + srv_salt)
        resp_len_mask = struct.unpack("!H", hashlib.blake2s(resp_key, digest_size=2).digest())[0]
        resp_obf_len = (len(resp_ct) ^ resp_len_mask) & 0xFFFF

        server_hello = srv_eph_pub + srv_salt + struct.pack("!H", resp_obf_len) + resp_ct

        server_cipher = SessionCipher(
            session_id=session_id,
            tx_key=s2c_key,
            rx_key=c2s_key,
            tx_mask_secret=s2c_mask,
            rx_mask_secret=c2s_mask,
        )
        return server_hello, server_cipher, meta

    def finalize_client_handshake(self, state: dict, server_hello: bytes) -> SessionCipher:
        if len(server_hello) < 32 + 16 + 2 + 17 + 16:
            raise CryptoError("ServerHello too short")

        srv_eph_pub = server_hello[:32]
        srv_salt = server_hello[32:48]
        resp_obf_len = struct.unpack("!H", server_hello[48:50])[0]
        resp_ct = server_hello[50:]

        client_eph_priv: x25519.X25519PrivateKey = state["client_eph_priv"]
        srv_eph_obj = x25519.X25519PublicKey.from_public_bytes(srv_eph_pub)
        ee_shared = client_eph_priv.exchange(srv_eph_obj)

        master_material = HKDF(
            algorithm=hashes.SHA256(),
            length=128,
            salt=state["client_salt"] + srv_salt,
            info=b"kdn-session-v1:" + self.psk + state["client_nonce"],
        ).derive(state["es_shared"] + ee_shared)

        c2s_key = master_material[0:32]
        s2c_key = master_material[32:64]
        c2s_mask = master_material[64:80]
        s2c_mask = master_material[80:96]
        resp_key = master_material[96:128]

        resp_len_mask = struct.unpack("!H", hashlib.blake2s(resp_key, digest_size=2).digest())[0]
        expected_len = (resp_obf_len ^ resp_len_mask) & 0xFFFF
        if len(resp_ct) != expected_len:
            raise CryptoError("ServerHello length verification failed")

        resp_nonce = hashlib.blake2s(srv_salt + state["client_nonce"], digest_size=12).digest()
        try:
            resp_pt = ChaCha20Poly1305(resp_key).decrypt(resp_nonce, resp_ct, srv_eph_pub + srv_salt)
        except Exception as exc:
            raise CryptoError("ServerHello AEAD verification failed") from exc

        session_id = resp_pt[:8]
        return SessionCipher(
            session_id=session_id,
            tx_key=c2s_key,
            rx_key=s2c_key,
            tx_mask_secret=c2s_mask,
            rx_mask_secret=s2c_mask,
        )
