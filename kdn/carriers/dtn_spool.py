"""
Encrypted Offline DTN Store-and-Forward Spool (`kdn.carriers.dtn_spool`)
========================================================================

Completes Project KDN's **TOTAL_RF_BLACKOUT** survival layer with Reticulum / B.A.T.M.A.N.-inspired
Delay-Tolerant Networking (DTN):

1. **Zero-Trust End-to-End Sealed Bundles**: Origin nodes encrypt payloads directly to the final
   recipient's X25519 static public key (`ephemeral X25519 ECDH + HKDF-SHA256 + ChaCha20-Poly1305`)
   with metadata bound into AEAD Additional Authenticated Data (AAD). Intermediate mule phones
   or laptops (Wi-Fi Direct / LAN / ADB USB) carry opaque ciphertext and cannot decrypt or tamper
   with headers or payloads.
2. **Atomic Disk-Backed Spool (`DTNSpoolStore`)**: Persists active bundles and `delivered_ids`
   tombstones atomically (`tmp + os.replace`) so sudden power loss during a blackout never corrupts
   queued emergency messages.
3. **Anti-Entropy Gossip & Tombstone Propagation**: Peers exchange compact summary vectors
   (`have_ids` + `delivered_ids`), transfer only missing bundles sorted by priority
   (`urgent` > `normal` > `bulk`), enforce `ttl_sec`, `max_hops`, and `custody_chain` loop guards,
   and propagate delivery tombstones to stop delivered bundles from re-circulating.
4. **Opportunistic Egress Drain**: As soon as any mesh mule regains an egress carrier
   (`KDN-FakeHTTP`, `KDN-DNS`, `AmneziaUDP`, or `QUIC/MASQUE`), it drains spooled bundles to the
   Exit Node, verifies delivery, and marks tombstones for downstream peers.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import secrets
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from kdn.crypto import CryptoError, KeyPair


DTN_HKDF_INFO = b"kdn-dtn-sealed-bundle-v1"
DTN_PRIORITY_RANK: Dict[str, int] = {
    "urgent": 0,
    "normal": 1,
    "bulk": 2,
}


def _derive_bundle_key(shared_secret: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=DTN_HKDF_INFO,
    ).derive(shared_secret)


def seal_dtn_payload(
    recipient_pubkey: bytes,
    plaintext: bytes,
    aad: bytes,
) -> Tuple[str, str, str]:
    """
    Encrypt `plaintext` to `recipient_pubkey` (32-byte raw X25519 public key) using an
    ephemeral X25519 keypair + HKDF-SHA256 + ChaCha20-Poly1305 AEAD.

    Returns `(ephemeral_pub_hex, nonce_hex, ciphertext_hex)`.
    """
    if len(recipient_pubkey) != 32:
        raise CryptoError("Recipient X25519 public key must be 32 bytes")
    eph_priv = X25519PrivateKey.generate()
    eph_pub_bytes = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    peer_pub = X25519PublicKey.from_public_bytes(recipient_pubkey)
    shared = eph_priv.exchange(peer_pub)
    salt = hashlib.sha256(eph_pub_bytes + recipient_pubkey).digest()
    aead_key = _derive_bundle_key(shared, salt)
    nonce = secrets.token_bytes(12)
    ciphertext = ChaCha20Poly1305(aead_key).encrypt(nonce, plaintext, aad)
    return eph_pub_bytes.hex(), nonce.hex(), ciphertext.hex()


def open_dtn_payload(
    recipient_keypair: KeyPair,
    ephemeral_pub_hex: str,
    nonce_hex: str,
    ciphertext_hex: str,
    aad: bytes,
) -> bytes:
    """Decrypt a sealed DTN bundle using `recipient_keypair`; raises `CryptoError` on tamper/wrong key."""
    try:
        eph_pub_bytes = bytes.fromhex(ephemeral_pub_hex)
        nonce = bytes.fromhex(nonce_hex)
        ciphertext = bytes.fromhex(ciphertext_hex)
        if len(eph_pub_bytes) != 32 or len(nonce) != 12:
            raise CryptoError("Malformed DTN cryptographic envelope")
        eph_pub = X25519PublicKey.from_public_bytes(eph_pub_bytes)
        shared = X25519PrivateKey.from_private_bytes(recipient_keypair.private_bytes).exchange(eph_pub)
        salt = hashlib.sha256(eph_pub_bytes + recipient_keypair.public_bytes).digest()
        aead_key = _derive_bundle_key(shared, salt)
        return ChaCha20Poly1305(aead_key).decrypt(nonce, ciphertext, aad)
    except CryptoError:
        raise
    except Exception as exc:
        raise CryptoError(f"DTN bundle decryption failed: {exc}") from exc


@dataclass
class EncryptedDTNBundle:
    """Zero-trust end-to-end encrypted Delay-Tolerant Networking bundle."""

    bundle_id: str
    src_mesh_id: str
    dst_mesh_id: str
    created_at: float
    ttl_sec: int
    priority: str
    hop_count: int
    max_hops: int
    custody_chain: List[str] = field(default_factory=list)
    ephemeral_pub_hex: str = ""
    nonce_hex: str = ""
    ciphertext_hex: str = ""

    def aad_bytes(self) -> bytes:
        """Canonical Additional Authenticated Data binding immutable header fields to ciphertext."""
        return (
            f"{self.bundle_id}|{self.src_mesh_id}|{self.dst_mesh_id}|"
            f"{int(self.created_at)}|{self.ttl_sec}|{self.priority}"
        ).encode("utf-8")

    def is_expired(self, now: Optional[float] = None) -> bool:
        ts = time.time() if now is None else now
        return ts > (self.created_at + self.ttl_sec)

    @property
    def priority_rank(self) -> int:
        return DTN_PRIORITY_RANK.get(self.priority, 1)

    @property
    def ciphertext_bytes_len(self) -> int:
        return len(self.ciphertext_hex) // 2

    def decrypt(self, recipient_keypair: KeyPair) -> bytes:
        return open_dtn_payload(
            recipient_keypair=recipient_keypair,
            ephemeral_pub_hex=self.ephemeral_pub_hex,
            nonce_hex=self.nonce_hex,
            ciphertext_hex=self.ciphertext_hex,
            aad=self.aad_bytes(),
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "src_mesh_id": self.src_mesh_id,
            "dst_mesh_id": self.dst_mesh_id,
            "created_at": self.created_at,
            "ttl_sec": self.ttl_sec,
            "priority": self.priority,
            "hop_count": self.hop_count,
            "max_hops": self.max_hops,
            "custody_chain": list(self.custody_chain),
            "ephemeral_pub_hex": self.ephemeral_pub_hex,
            "nonce_hex": self.nonce_hex,
            "ciphertext_hex": self.ciphertext_hex,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "EncryptedDTNBundle":
        return cls(
            bundle_id=str(data["bundle_id"]),
            src_mesh_id=str(data["src_mesh_id"]),
            dst_mesh_id=str(data["dst_mesh_id"]),
            created_at=float(data["created_at"]),
            ttl_sec=int(data.get("ttl_sec", 86400)),
            priority=str(data.get("priority", "normal")),
            hop_count=int(data.get("hop_count", 0)),
            max_hops=int(data.get("max_hops", 8)),
            custody_chain=list(data.get("custody_chain") or []),
            ephemeral_pub_hex=str(data.get("ephemeral_pub_hex", "")),
            nonce_hex=str(data.get("nonce_hex", "")),
            ciphertext_hex=str(data.get("ciphertext_hex", "")),
        )


class DTNSpoolStore:
    """
    Persistent, deduplicated, priority-ordered DTN store-and-forward spool with
    delivery tombstones and atomic disk persistence (`spool.json`).
    """

    def __init__(
        self,
        spool_dir: Optional[str | Path] = None,
        max_bundles: int = 500,
        max_tombstones: int = 2000,
    ) -> None:
        self.spool_dir: Optional[Path] = Path(spool_dir) if spool_dir is not None else None
        self.max_bundles = max_bundles
        self.max_tombstones = max_tombstones
        self.bundles: Dict[str, EncryptedDTNBundle] = {}
        self.delivered_ids: Set[str] = set()
        self._delivered_order: List[str] = []
        self.total_ingested: int = 0
        self.total_delivered: int = 0
        self.total_pruned: int = 0

        if self.spool_dir is not None:
            self.spool_dir.mkdir(parents=True, exist_ok=True)
            self.load()

    @property
    def spool_file(self) -> Optional[Path]:
        if self.spool_dir is None:
            return None
        return self.spool_dir / "spool.json"

    def persist(self) -> None:
        """Atomically persist active bundles and delivery tombstones to disk."""
        target = self.spool_file
        if target is None:
            return
        self.spool_dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": 1,
            "updated_at": round(time.time(), 3),
            "delivered_ids": list(self._delivered_order[-self.max_tombstones :]),
            "bundles": [b.to_dict() for b in self.bundles.values()],
        }
        tmp_path = target.with_suffix(".json.tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp_path, target)

    def load(self) -> int:
        """Load persisted bundles and delivery tombstones from disk if present."""
        target = self.spool_file
        if target is None or not target.exists():
            return 0
        raw = json.loads(target.read_text(encoding="utf-8"))
        self.bundles.clear()
        self.delivered_ids.clear()
        self._delivered_order.clear()
        for bid in raw.get("delivered_ids") or []:
            self._record_tombstone(str(bid))
        loaded = 0
        for item in raw.get("bundles") or []:
            b = EncryptedDTNBundle.from_dict(item)
            if not b.is_expired() and b.bundle_id not in self.delivered_ids:
                self.bundles[b.bundle_id] = b
                loaded += 1
        return loaded

    def _record_tombstone(self, bundle_id: str) -> None:
        if bundle_id not in self.delivered_ids:
            self.delivered_ids.add(bundle_id)
            self._delivered_order.append(bundle_id)
            while len(self._delivered_order) > self.max_tombstones:
                oldest = self._delivered_order.pop(0)
                self.delivered_ids.discard(oldest)

    def enqueue_sealed(
        self,
        src_mesh_id: str,
        dst_mesh_id: str,
        recipient_pubkey: bytes,
        payload: bytes,
        priority: str = "normal",
        ttl_sec: int = 86400,
        max_hops: int = 8,
    ) -> EncryptedDTNBundle:
        """Seal plaintext to `recipient_pubkey` and enqueue into the local DTN spool."""
        prio = priority if priority in DTN_PRIORITY_RANK else "normal"
        created_at = float(int(time.time()))
        bundle_id = hashlib.sha256(
            f"{src_mesh_id}:{dst_mesh_id}:{created_at}:{secrets.token_hex(8)}".encode("utf-8")
        ).hexdigest()[:16]

        bundle = EncryptedDTNBundle(
            bundle_id=bundle_id,
            src_mesh_id=src_mesh_id,
            dst_mesh_id=dst_mesh_id,
            created_at=created_at,
            ttl_sec=ttl_sec,
            priority=prio,
            hop_count=0,
            max_hops=max_hops,
            custody_chain=[src_mesh_id],
        )
        eph_hex, nonce_hex, ct_hex = seal_dtn_payload(
            recipient_pubkey=recipient_pubkey,
            plaintext=payload,
            aad=bundle.aad_bytes(),
        )
        bundle.ephemeral_pub_hex = eph_hex
        bundle.nonce_hex = nonce_hex
        bundle.ciphertext_hex = ct_hex

        self.bundles[bundle.bundle_id] = bundle
        self.total_ingested += 1
        self._enforce_capacity()
        self.persist()
        return bundle

    def ingest_bundle(
        self,
        bundle: EncryptedDTNBundle,
        local_mesh_id: str,
        now: Optional[float] = None,
    ) -> str:
        """
        Validate and store an incoming bundle received from a mesh peer.
        Returns status: `stored`, `duplicate`, `delivered_tombstone`, `expired`,
        `hop_limit_exceeded`, or `loop_detected`.
        """
        if bundle.bundle_id in self.delivered_ids:
            return "delivered_tombstone"
        if bundle.bundle_id in self.bundles:
            return "duplicate"
        if bundle.is_expired(now=now):
            return "expired"
        if bundle.hop_count >= bundle.max_hops:
            return "hop_limit_exceeded"
        if local_mesh_id in bundle.custody_chain:
            return "loop_detected"

        accepted = EncryptedDTNBundle.from_dict(bundle.to_dict())
        accepted.hop_count += 1
        accepted.custody_chain.append(local_mesh_id)
        self.bundles[accepted.bundle_id] = accepted
        self.total_ingested += 1
        self._enforce_capacity()
        self.persist()
        return "stored"

    def mark_delivered(self, bundle_id: str) -> bool:
        """Mark a bundle delivered, remove from active spool, and record a tombstone."""
        existed = bundle_id in self.bundles
        self.bundles.pop(bundle_id, None)
        if bundle_id not in self.delivered_ids:
            self.total_delivered += 1
        self._record_tombstone(bundle_id)
        self.persist()
        return existed

    def merge_tombstones(self, peer_delivered_ids: Iterable[str]) -> int:
        """Propagate delivery tombstones from a peer and purge matching active bundles."""
        purged = 0
        changed = False
        for bid in peer_delivered_ids:
            bid_s = str(bid)
            if bid_s in self.bundles:
                self.bundles.pop(bid_s, None)
                purged += 1
                changed = True
            if bid_s not in self.delivered_ids:
                self._record_tombstone(bid_s)
                changed = True
        if changed:
            self.persist()
        return purged

    def prune_expired(self, now: Optional[float] = None) -> int:
        expired_ids = [bid for bid, b in self.bundles.items() if b.is_expired(now=now)]
        for bid in expired_ids:
            self.bundles.pop(bid, None)
        if expired_ids:
            self.total_pruned += len(expired_ids)
            self.persist()
        return len(expired_ids)

    def _enforce_capacity(self) -> None:
        if len(self.bundles) <= self.max_bundles:
            return
        # Evict lowest-priority (highest rank), oldest bundles first
        ordered = sorted(
            self.bundles.values(),
            key=lambda b: (-b.priority_rank, b.created_at),
        )
        excess = len(self.bundles) - self.max_bundles
        for b in ordered[:excess]:
            self.bundles.pop(b.bundle_id, None)

    def ordered_bundles(self) -> List[EncryptedDTNBundle]:
        self.prune_expired()
        return sorted(
            self.bundles.values(),
            key=lambda b: (b.priority_rank, b.created_at, b.bundle_id),
        )

    def missing_for_peer(
        self,
        peer_have_ids: Set[str],
        peer_delivered_ids: Set[str],
    ) -> List[EncryptedDTNBundle]:
        self.prune_expired()
        return [
            b
            for b in self.ordered_bundles()
            if b.bundle_id not in peer_have_ids and b.bundle_id not in peer_delivered_ids
        ]

    def summary_vector(self) -> Dict[str, Any]:
        self.prune_expired()
        return {
            "active_count": len(self.bundles),
            "delivered_count": len(self.delivered_ids),
            "bytes_stored": sum(b.ciphertext_bytes_len for b in self.bundles.values()),
            "bundle_ids": list(self.bundles.keys()),
            "delivered_ids": list(self._delivered_order[-self.max_tombstones :]),
        }

    def stats(self) -> Dict[str, Any]:
        return {
            "spool_dir": str(self.spool_dir) if self.spool_dir else None,
            "active_bundles": len(self.bundles),
            "delivered_tombstones": len(self.delivered_ids),
            "bytes_stored": sum(b.ciphertext_bytes_len for b in self.bundles.values()),
            "total_ingested": self.total_ingested,
            "total_delivered": self.total_delivered,
            "total_pruned": self.total_pruned,
        }


async def run_live_dtn_mesh_sync_test(
    bundle_count: int = 2,
    payload_bytes: int = 192,
    spool_dir: Optional[str] = None,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Live 3-node encrypted blackout mule & opportunistic FakeHTTP egress drain test:

      [Node A: Isolated Phone (Disk Spool)]
            |  (Live TCP Anti-Entropy Gossip: Wi-Fi Direct / LAN)
            v
      [Node B: Passing Zero-Trust Mule (Cannot Decrypt!)]
            |  (Live TCP Anti-Entropy Gossip)
            v
      [Node C: Gateway Node w/ FakeHTTP Egress]
            |  (Live X25519 + ChaCha20 FakeHTTP Carrier)
            v
      [Exit Server: Decrypts Sealed Bundles & Verifies Plaintext]
            +
      [Tombstone Anti-Entropy Back-Sync: Node B purges delivered bundles]
    """
    from kdn.apps import KDNExitDispatcher
    from kdn.carriers.fakehttp import FakeHTTPCarrierClient, FakeHTTPCarrierServer, FakeHTTPConfig
    from kdn.carriers.mesh import MeshNode

    t0 = time.monotonic()
    count = max(1, min(int(bundle_count), 10))
    pbytes = max(32, min(int(payload_bytes), 4096))

    exit_kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_tcp_egress=True)
    fake_srv = FakeHTTPCarrierServer(
        FakeHTTPConfig(host="127.0.0.1", port=0),
        exit_kp,
        dispatcher.handle_stream,
    )
    await fake_srv.start()

    temp_ctx = tempfile.TemporaryDirectory(prefix="kdn_dtn_") if spool_dir is None else None
    base_dir = Path(temp_ctx.name) if temp_ctx is not None else Path(spool_dir)
    dir_a = base_dir / "node_a"
    dir_b = base_dir / "node_b"
    dir_c = base_dir / "node_c"

    node_a = MeshNode(capabilities=["CLIENT", "DTN_SPOOL"], dtn_spool_dir=dir_a)
    node_b = MeshNode(capabilities=["RELAY", "DTN_SPOOL"], dtn_spool_dir=dir_b)
    node_c = MeshNode(capabilities=["EXIT_DOMESTIC_BRIDGE", "DTN_SPOOL"], dtn_spool_dir=dir_c)

    await node_a.start()
    await node_b.start()
    await node_c.start()

    events_published = 0
    try:
        # 1. Node A (isolated) seals & persists `count` encrypted bundles to disk
        original_plaintexts: Dict[str, bytes] = {}
        priorities = ["urgent", "normal", "bulk"]
        for i in range(count):
            pt = f"KDN-BLACKOUT-MSG-{i}:".encode("utf-8") + secrets.token_hex(pbytes // 2).encode("ascii")
            pt = pt[:pbytes]
            prio = priorities[i % len(priorities)]
            b = node_a.enqueue_sealed_dtn(
                dst_mesh_id="exit-gateway",
                recipient_pubkey=exit_kp.public_bytes,
                payload=pt,
                priority=prio,
            )
            original_plaintexts[b.bundle_id] = pt

        # Verify real disk reload on Node A
        reloaded_count = node_a.spool_store.load()
        disk_persistence_verified = reloaded_count == count

        # 2. Live Gossip Sync: Node A -> Node B (Zero-Trust Mule)
        sync_ab = await node_a.sync_dtn_with_peer("127.0.0.1", node_b.bound_port)
        if event_bus is not None:
            event_bus.publish(
                {
                    "event_type": "DTN_BUNDLE_SYNCED",
                    "from_node": node_a.mesh_id,
                    "to_node": node_b.mesh_id,
                    "transferred": len(sync_ab.get("pushed_accepted") or []),
                }
            )
            events_published += 1

        # Verify Zero-Trust property: Node B cannot decrypt bundles sealed to Exit!
        mule_decryption_blocked = True
        for b in node_b.spool_store.ordered_bundles():
            try:
                b.decrypt(node_b.keypair)
                mule_decryption_blocked = False
            except CryptoError:
                pass

        # 3. Live Gossip Sync: Node B -> Node C (Gateway Node)
        sync_bc = await node_b.sync_dtn_with_peer("127.0.0.1", node_c.bound_port)
        if event_bus is not None:
            event_bus.publish(
                {
                    "event_type": "DTN_BUNDLE_SYNCED",
                    "from_node": node_b.mesh_id,
                    "to_node": node_c.mesh_id,
                    "transferred": len(sync_bc.get("pushed_accepted") or []),
                }
            )
            events_published += 1

        # 4. Opportunistic Egress Drain: Node C dials live encrypted FakeHTTP to Exit & drains bundles
        fake_cli = FakeHTTPCarrierClient(
            FakeHTTPConfig(host="127.0.0.1", port=fake_srv.bound_port),
            exit_kp.public_bytes,
        )
        sess = await fake_cli.connect()
        try:
            drain_res = await node_c.drain_dtn_to_exit(sess, recipient_keypair=exit_kp)
        finally:
            await sess.close()

        if event_bus is not None:
            event_bus.publish(
                {
                    "event_type": "DTN_EGRESS_DRAINED",
                    "gateway_node": node_c.mesh_id,
                    "carrier": "fakehttp",
                    "drained_count": drain_res["drained_count"],
                }
            )
            events_published += 1

        # Verify every decrypted payload matches original plaintext byte-for-byte
        decrypted_map: Dict[str, bytes] = drain_res.pop("decrypted_payloads", {})
        plaintext_verified = (
            len(decrypted_map) == count
            and all(decrypted_map.get(bid) == pt for bid, pt in original_plaintexts.items())
        )

        # 5. Tombstone Anti-Entropy Back-Sync: Node B syncs with Node C and purges delivered bundles
        sync_bc_tombstone = await node_b.sync_dtn_with_peer("127.0.0.1", node_c.bound_port)
        tombstone_purged_on_mule = len(node_b.spool_store.bundles) == 0

        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        passed = bool(
            disk_persistence_verified
            and mule_decryption_blocked
            and drain_res["drained_count"] == count
            and plaintext_verified
            and tombstone_purged_on_mule
        )

        return {
            "passed": passed,
            "elapsed_ms": elapsed_ms,
            "bundle_count": count,
            "payload_bytes": pbytes,
            "disk_persistence_verified": disk_persistence_verified,
            "mule_decryption_blocked": mule_decryption_blocked,
            "plaintext_verified": plaintext_verified,
            "tombstone_purged_on_mule": tombstone_purged_on_mule,
            "sync_a_to_b": sync_ab,
            "sync_b_to_c": sync_bc,
            "drain_result": drain_res,
            "tombstone_sync_b_c": sync_bc_tombstone,
            "events_published": events_published,
            "nodes": {
                "origin_a": node_a.mesh_id,
                "mule_b": node_b.mesh_id,
                "gateway_c": node_c.mesh_id,
            },
            "cli_hint": "kdn --json dtn-sync-test --bundles 2 --payload-bytes 192",
        }
    finally:
        await node_a.stop()
        await node_b.stop()
        await node_c.stop()
        await fake_srv.stop()
        if temp_ctx is not None:
            temp_ctx.cleanup()
