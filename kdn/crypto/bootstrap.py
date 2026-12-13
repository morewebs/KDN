"""
Offline Encrypted Bootstrap Bundle & `kdn://` URI Exporter (`kdn.crypto.bootstrap`)
===================================================================================

Enables air-gapped onboarding of Windows, Linux, and Rooted Android devices during
national internet blackouts (e.g., Iran NIN / Filternet shutdowns):

1. **Compact Authenticated Bundle (`BootstrapBundle`)**:
   - Packages Exit server host/port/X25519 pubkey, primary & backup carriers, domestic
     FakeHTTP spoof host, VayDNS tunnel domain & recursive resolver pool, Chinvat stealth
     DNS NAT relays, community Mesh PSK (for `SignedMeshBeacon` & DTN gossip), and
     optional Xray-core REALITY `vless://` + Tor Pluggable Transport fallback lines.
   - Synthesizes an immediate ready-to-run `kdn up --auto-failover ...` CLI command.
2. **Passphrase-Protected `kdn://boot/v1/` URI (`seal_bootstrap_bundle` / `open_bootstrap_bundle`)**:
   - Compresses canonical JSON with `zlib` (level 9) for QR-code / SMS compactness.
   - Derives a 256-bit key via memory-hard `scrypt` (16B random salt) and encrypts with
     `ChaCha20-Poly1305` AEAD (12B random nonce + domain-separated AAD).
   - Enforces optional `expires_at` timestamps so leaked old onboarding URIs expire cleanly.
3. **SMS / Mesh Multi-Part Chunking (`split_uri_into_sms_chunks` / `reassemble_sms_chunks`)**:
   - Splits long `kdn://boot/v1/...` URIs into numbered `KDN[i/n]:<chunk>:<crc4>` segments
     for plain SMS, local Wi-Fi Direct, or Bluetooth chat transfer with per-chunk checksums.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import time
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .engine import CryptoError, KeyPair

BOOTSTRAP_URI_PREFIX = "kdn://boot/v1/"
BOOTSTRAP_MAGIC = b"KDN1"
BOOTSTRAP_AAD = b"KDNBOOT1:v1"
SCRYPT_N = 16384  # 2**14 — memory-hard (~16 MB) yet fast on mobile/CLI
SCRYPT_R = 8
SCRYPT_P = 1


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase or not passphrase.strip():
        raise CryptoError("Bootstrap passphrase must not be empty")
    return hashlib.scrypt(
        passphrase.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=32,
    )


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", (name or "kdn-cluster").strip()).strip("-")
    return slug[:32] or "kdn-cluster"


@dataclass
class BootstrapBundle:
    """Complete offline blackout-survival onboarding configuration for a KDN client."""

    cluster_name: str
    exit_host: str
    exit_port: int
    exit_pubkey_hex: str
    primary_carrier: str = "fakehttp"
    spoof_host: str = "cdn.aparat.com"
    backup_carriers: List[str] = field(default_factory=list)
    dns_tunnel_domain: str = "t.kdn.local"
    dns_resolvers: List[str] = field(default_factory=list)
    chinvat_relays: List[str] = field(default_factory=list)
    mesh_psk_hex: str = field(default_factory=lambda: secrets.token_hex(16))
    xray_vless_uri: Optional[str] = None
    tor_bridge_line: Optional[str] = None
    notes: Optional[str] = None
    bundle_id: str = field(default_factory=lambda: secrets.token_hex(6))
    created_at: int = field(default_factory=lambda: int(time.time()))
    expires_at: Optional[int] = None

    def validate(self) -> None:
        if not self.exit_host or not self.exit_host.strip():
            raise ValueError("exit_host must not be empty")
        if not (1 <= int(self.exit_port) <= 65535):
            raise ValueError("exit_port must be between 1 and 65535")
        try:
            pub = bytes.fromhex(self.exit_pubkey_hex)
        except ValueError as exc:
            raise ValueError("exit_pubkey_hex must be valid hex") from exc
        if len(pub) != 32:
            raise ValueError("exit_pubkey_hex must be a 32-byte X25519 public key (64 hex chars)")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "cluster_name": self.cluster_name,
            "created_at": int(self.created_at),
            "expires_at": int(self.expires_at) if self.expires_at is not None else None,
            "primary_carrier": self.primary_carrier,
            "exit_host": self.exit_host,
            "exit_port": int(self.exit_port),
            "exit_pubkey_hex": self.exit_pubkey_hex,
            "spoof_host": self.spoof_host,
            "backup_carriers": list(self.backup_carriers),
            "dns_tunnel_domain": self.dns_tunnel_domain,
            "dns_resolvers": list(self.dns_resolvers),
            "chinvat_relays": list(self.chinvat_relays),
            "mesh_psk_hex": self.mesh_psk_hex,
            "xray_vless_uri": self.xray_vless_uri,
            "tor_bridge_line": self.tor_bridge_line,
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "BootstrapBundle":
        bundle = cls(
            bundle_id=str(data.get("bundle_id") or secrets.token_hex(6)),
            cluster_name=str(data["cluster_name"]),
            created_at=int(data.get("created_at", int(time.time()))),
            expires_at=int(data["expires_at"]) if data.get("expires_at") is not None else None,
            primary_carrier=str(data.get("primary_carrier", "fakehttp")),
            exit_host=str(data["exit_host"]),
            exit_port=int(data["exit_port"]),
            exit_pubkey_hex=str(data["exit_pubkey_hex"]),
            spoof_host=str(data.get("spoof_host", "cdn.aparat.com")),
            backup_carriers=list(data.get("backup_carriers") or []),
            dns_tunnel_domain=str(data.get("dns_tunnel_domain", "t.kdn.local")),
            dns_resolvers=list(data.get("dns_resolvers") or []),
            chinvat_relays=list(data.get("chinvat_relays") or []),
            mesh_psk_hex=str(data.get("mesh_psk_hex") or ""),
            xray_vless_uri=data.get("xray_vless_uri"),
            tor_bridge_line=data.get("tor_bridge_line"),
            notes=data.get("notes"),
        )
        bundle.validate()
        return bundle

    def build_cli_up_command(self) -> str:
        """Synthesize a ready-to-run `kdn up` command from this bootstrap bundle."""
        parts = [
            "kdn up",
            f"--carrier {self.primary_carrier}",
            f"--remote-host {self.exit_host}",
            f"--remote-port {self.exit_port}",
            f"--server-pubkey {self.exit_pubkey_hex}",
            f"--spoof-host {self.spoof_host}",
            f"--tunnel-domain {self.dns_tunnel_domain}",
        ]
        if self.backup_carriers:
            parts.append("--auto-failover")
            for bc in self.backup_carriers:
                parts.append(f"--backup-carrier {bc}")
        for r in self.dns_resolvers:
            parts.append(f"--dns-resolver {r}")
        for cr in self.chinvat_relays:
            parts.append(f"--chinvat-relay {cr}")
        return " ".join(parts)


def seal_bootstrap_bundle(bundle: BootstrapBundle, passphrase: str) -> str:
    """
    Compress and encrypt a `BootstrapBundle` into a compact `kdn://boot/v1/<b64url>#<slug>` URI
    using `zlib` + `scrypt` + `ChaCha20-Poly1305`.
    """
    bundle.validate()
    canonical = json.dumps(bundle.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(canonical, level=9)

    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = _derive_key(passphrase, salt)
    ciphertext = ChaCha20Poly1305(key).encrypt(nonce, compressed, BOOTSTRAP_AAD)

    wire = BOOTSTRAP_MAGIC + salt + nonce + ciphertext
    slug = _slugify(bundle.cluster_name)
    return f"{BOOTSTRAP_URI_PREFIX}{_b64u_encode(wire)}#{slug}"


def open_bootstrap_bundle(
    uri: str,
    passphrase: str,
    check_expiry: bool = True,
    now: Optional[int] = None,
) -> BootstrapBundle:
    """Decrypt and validate a `kdn://boot/v1/...` URI using `passphrase`."""
    cleaned = "".join(uri.strip().split())
    if not cleaned.startswith(BOOTSTRAP_URI_PREFIX):
        raise CryptoError("Invalid KDN bootstrap URI prefix (expected kdn://boot/v1/)")

    body = cleaned[len(BOOTSTRAP_URI_PREFIX) :]
    if "#" in body:
        body = body.split("#", 1)[0]

    try:
        wire = _b64u_decode(body)
    except Exception as exc:
        raise CryptoError("Malformed Base64URL bootstrap payload") from exc

    if len(wire) < 4 + 16 + 12 + 16 or not wire.startswith(BOOTSTRAP_MAGIC):
        raise CryptoError("Invalid KDN bootstrap header or truncated payload")

    salt = wire[4:20]
    nonce = wire[20:32]
    ciphertext = wire[32:]
    key = _derive_key(passphrase, salt)

    try:
        compressed = ChaCha20Poly1305(key).decrypt(nonce, ciphertext, BOOTSTRAP_AAD)
    except Exception as exc:
        raise CryptoError("Bootstrap decryption failed (wrong passphrase or tampered URI)") from exc

    try:
        raw_json = zlib.decompress(compressed).decode("utf-8")
        data = json.loads(raw_json)
        bundle = BootstrapBundle.from_dict(data)
    except Exception as exc:
        raise CryptoError(f"Corrupted bootstrap bundle JSON: {exc}") from exc

    if check_expiry and bundle.expires_at is not None:
        current_ts = int(time.time()) if now is None else int(now)
        if current_ts > bundle.expires_at:
            raise CryptoError(f"Bootstrap bundle expired at {bundle.expires_at}")

    return bundle


def _chunk_checksum(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:4]


def split_uri_into_sms_chunks(uri: str, max_chars: int = 140) -> List[str]:
    """
    Split a `kdn://boot/v1/...` URI into numbered SMS/Bluetooth-safe chunks with
    4-hex-char per-chunk integrity tags: `KDN[1/3]:<slice>:<crc4>`.
    """
    cleaned = "".join(uri.strip().split())
    usable = max(32, int(max_chars) - 20)
    slices = [cleaned[i : i + usable] for i in range(0, len(cleaned), usable)] or [cleaned]
    total = len(slices)
    out: List[str] = []
    for idx, sl in enumerate(slices, start=1):
        prefix = f"KDN[{idx}/{total}]:"
        crc = _chunk_checksum(f"{idx}/{total}:{sl}")
        out.append(f"{prefix}{sl}:{crc}")
    return out


_CHUNK_RE = re.compile(r"^KDN\[(\d+)/(\d+)\]:(.+):([0-9a-f]{4})$")


def reassemble_sms_chunks(chunks: List[str]) -> str:
    """Reassemble and integrity-check numbered `KDN[i/n]:<slice>:<crc4>` chunks (order-independent)."""
    if not chunks:
        raise CryptoError("No SMS chunks provided")
    parsed: Dict[int, str] = {}
    expected_total: Optional[int] = None

    for raw in chunks:
        m = _CHUNK_RE.match(raw.strip())
        if not m:
            raise CryptoError(f"Malformed KDN SMS chunk: {raw[:24]!r}")
        idx = int(m.group(1))
        total = int(m.group(2))
        sl = m.group(3)
        crc = m.group(4)

        if expected_total is None:
            expected_total = total
        elif total != expected_total:
            raise CryptoError("Inconsistent total chunk count across SMS segments")

        if _chunk_checksum(f"{idx}/{total}:{sl}") != crc:
            raise CryptoError(f"Checksum mismatch on SMS chunk {idx}/{total}")
        parsed[idx] = sl

    assert expected_total is not None
    missing = [i for i in range(1, expected_total + 1) if i not in parsed]
    if missing:
        raise CryptoError(f"Missing SMS chunk(s): {missing}")

    return "".join(parsed[i] for i in range(1, expected_total + 1))


def inspect_bootstrap_uri(uri: str) -> Dict[str, Any]:
    """Inspect a `kdn://boot/v1/...` URI's structure, QR capacity tier, and SMS chunk count without decrypting."""
    cleaned = "".join(uri.strip().split())
    valid_prefix = cleaned.startswith(BOOTSTRAP_URI_PREFIX)
    slug = None
    body = cleaned[len(BOOTSTRAP_URI_PREFIX) :] if valid_prefix else ""
    if "#" in body:
        body, slug = body.split("#", 1)

    wire_bytes = 0
    valid_magic = False
    if valid_prefix and body:
        try:
            wire = _b64u_decode(body)
            wire_bytes = len(wire)
            valid_magic = wire.startswith(BOOTSTRAP_MAGIC) and wire_bytes >= 48
        except Exception:
            valid_magic = False

    char_len = len(cleaned)
    if char_len <= 395:
        qr_tier = "QR-V10 (Low-Density / Easy Phone Scan)"
    elif char_len <= 858:
        qr_tier = "QR-V20 (Medium-Density / Standard Screen Scan)"
    elif char_len <= 1852:
        qr_tier = "QR-V30 (High-Density / Desktop Display)"
    else:
        qr_tier = "MULTI-QR / SMS-CHUNKED"

    sms_chunks = split_uri_into_sms_chunks(cleaned) if valid_magic else []
    return {
        "valid_prefix": valid_prefix,
        "valid_magic": valid_magic,
        "cluster_slug": slug,
        "uri_chars": char_len,
        "wire_bytes": wire_bytes,
        "qr_capacity_tier": qr_tier,
        "sms_chunk_count": len(sms_chunks),
    }


def run_bootstrap_roundtrip_test(
    cluster_name: str = "tehran-nin-survival",
    passphrase: str = "kdn-airgap-passphrase-v26",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    End-to-end self-test for KDN v2.6.0 Offline Encrypted Bootstrap Bundles:
    - Seals a multi-carrier Iran NIN survival bundle (FakeHTTP + AmneziaUDP + VayDNS + Chinvat + Mesh PSK)
    - Verifies SMS chunk splitting & out-of-order reassembly
    - Confirms cryptographic rejection of wrong passphrase, tampered URI, and expired bundles
    - Verifies 100% lossless decryption and ready-to-run `kdn up` CLI synthesis
    """
    t0 = time.monotonic()
    kp = KeyPair.generate()
    now_ts = int(time.time())
    bundle = BootstrapBundle(
        cluster_name=cluster_name,
        exit_host="203.0.113.42",
        exit_port=8080,
        exit_pubkey_hex=kp.public_hex,
        primary_carrier="fakehttp",
        spoof_host="cdn.aparat.com",
        backup_carriers=["amnezia-udp:203.0.113.42:8443", "dns:185.143.232.10:2053"],
        dns_tunnel_domain="t.kdn-survival.org",
        dns_resolvers=["178.22.122.100:53", "185.51.200.2:53"],
        chinvat_relays=["185.143.232.10:2053"],
        expires_at=now_ts + 86400,
        notes="Air-gap onboarding bundle for Windows, Linux, and Rooted Android.",
    )

    uri = seal_bootstrap_bundle(bundle, passphrase)
    meta = inspect_bootstrap_uri(uri)

    # SMS chunking & out-of-order reassembly
    sms_chunks = split_uri_into_sms_chunks(uri, max_chars=140)
    reassembled = reassemble_sms_chunks(list(reversed(sms_chunks)))
    sms_roundtrip_ok = reassembled == uri

    # Decrypt & verify exact match
    unlocked = open_bootstrap_bundle(reassembled, passphrase, now=now_ts)
    roundtrip_exact = unlocked.to_dict() == bundle.to_dict()

    # Negative security checks
    wrong_pass_rejected = False
    try:
        open_bootstrap_bundle(uri, "wrong-passphrase")
    except CryptoError:
        wrong_pass_rejected = True

    tampered_rejected = False
    try:
        mid = len(BOOTSTRAP_URI_PREFIX) + 12
        flipped = "A" if uri[mid] != "A" else "B"
        tampered_uri = uri[:mid] + flipped + uri[mid + 1 :]
        open_bootstrap_bundle(tampered_uri, passphrase)
    except CryptoError:
        tampered_rejected = True

    expiry_rejected = False
    try:
        open_bootstrap_bundle(uri, passphrase, check_expiry=True, now=now_ts + 90000)
    except CryptoError:
        expiry_rejected = True

    passed = bool(
        meta["valid_magic"]
        and sms_roundtrip_ok
        and roundtrip_exact
        and wrong_pass_rejected
        and tampered_rejected
        and expiry_rejected
    )

    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "event_type": "BOOTSTRAP_BUNDLE_VERIFIED",
                "cluster_name": cluster_name,
                "uri_chars": meta["uri_chars"],
                "sms_chunks": len(sms_chunks),
                "qr_tier": meta["qr_capacity_tier"],
                "passed": passed,
            }
        )
        events_published = 1

    return {
        "passed": passed,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        "uri": uri,
        "inspection": meta,
        "sms_chunks_count": len(sms_chunks),
        "sms_roundtrip_ok": sms_roundtrip_ok,
        "roundtrip_exact": roundtrip_exact,
        "wrong_passphrase_rejected": wrong_pass_rejected,
        "tampered_uri_rejected": tampered_rejected,
        "expired_bundle_rejected": expiry_rejected,
        "generated_cli_up": unlocked.build_cli_up_command(),
        "events_published": events_published,
        "cli_hint": f"kdn --json bootstrap-export --cluster {cluster_name} --exit-host 203.0.113.42 --passphrase <SECRET>",
    }
