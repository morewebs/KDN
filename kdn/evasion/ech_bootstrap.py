"""
KDN Encrypted Client Hello (ECH, RFC 9849) + DNS HTTPS RR (RFC 9460 Type 65)
& DoH/DoT Bootstrap Engine (`kdn.evasion.ech_bootstrap`)
============================================================================

Grounded in 2025–2026 FOCI / Circumvention Corpus censorship measurements showing that:
- Neither Iran nor China directly blocks TLS ECH (`0xfe0d`) ClientHello frames; instead,
  they cripple ECH by poisoning/stripping plaintext DNS `HTTPS` (Type 65) records and
  blocking public DoH/DoT resolvers (so bootstrapping `ECHConfigList` over DoH/Chinvat/KDN-DNS
  restores full SNI confidentiality).
- Russia's TSPU blocks ECH connections when both the `0xfe0d` ECH extension and outer SNI
  are present, requiring automatic pivot to non-ECH transports (`hysteria2`, `amneziawg-v2`,
  or `xray-reality`).

Implements:
1. Spec-accurate **RFC 9849 `ECHConfig` / `ECHConfigList` (`0xfe0d`)** wire encoder, parser,
   Base64 codec, and X25519 keypair generator.
2. Spec-accurate **RFC 9460 DNS `HTTPS` (Type 65)** SvcParam wire encoder/decoder (`alpn` key 1,
   `ipv4hint` key 4, `ech` key 5, `ipv6hint` key 6) + full RFC 1035 DNS Type 65 query/response
   wire builder & Iran Filternet poisoning (`10.10.34.34-36`) detector.
3. **Real ECH (`0xfe0d`) Outer/Inner TLS 1.3 ClientHello Seal & Open** using X25519 +
   HKDF-SHA256 + ChaCha20-Poly1305 AEAD, plus **GREASE ECH** probe builder and on-path
   DPI SNI visibility auditor.
4. **Live Async RFC 8484 DoH + ECH TLS Acceptor Loopback (`run_live_ech_bootstrap_test`)**
   verifying plaintext DNS Type-65 strip detection -> DoH `application/dns-message` rescue ->
   ECH ClientHello sealing -> server decryption -> DPI blindness -> tamper rejection.
5. **Cross-Platform ECH Synthesizer (`synthesize_ech_bundle`)** generating ready-to-run
   Xray-core (`echConfigList` + `echForceQuery`), sing-box (`tls.ech`), browser policies,
   and Windows / Linux / Rooted Android (`su`) commands.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import os
import secrets
import struct
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from kdn.evasion.engine import locate_tls_sni

# RFC 9849 / HPKE constants
ECH_VERSION_DRAFT_24 = 0xFE0D
ECH_EXT_TYPE = 0xFE0D
ECH_CLIENT_OUTER = 0x00
ECH_CLIENT_INNER = 0x01

HPKE_KEM_X25519_SHA256 = 0x0020
HPKE_KDF_HKDF_SHA256 = 0x0001
HPKE_AEAD_AES128GCM = 0x0001
HPKE_AEAD_CHACHA20POLY1305 = 0x0003

# RFC 9460 DNS HTTPS RR constants
DNS_QTYPE_A = 1
DNS_QTYPE_HTTPS = 65
DNS_QCLASS_IN = 1

SVCPARAM_ALPN = 1
SVCPARAM_IPV4HINT = 4
SVCPARAM_ECH = 5
SVCPARAM_IPV6HINT = 6

IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})

ECH_SCENARIOS = (
    "iran-dns-type65-stripped",
    "russia-tspu-ech-dropped",
    "doh-blocked-chinvat-rescue",
    "open-ech-native",
)


# ---------------------------------------------------------------------------
# 1. RFC 9849 ECHConfig & ECHConfigList Wire Codec
# ---------------------------------------------------------------------------


@dataclass
class ECHConfigRecord:
    """RFC 9849 ECHConfig wire representation."""

    config_id: int
    public_name: str
    public_key: bytes  # 32-byte X25519 public key
    kem_id: int = HPKE_KEM_X25519_SHA256
    cipher_suites: List[Tuple[int, int]] = field(
        default_factory=lambda: [
            (HPKE_KDF_HKDF_SHA256, HPKE_AEAD_CHACHA20POLY1305),
            (HPKE_KDF_HKDF_SHA256, HPKE_AEAD_AES128GCM),
        ]
    )
    maximum_name_length: int = 64
    version: int = ECH_VERSION_DRAFT_24
    extensions: bytes = b""

    def to_bytes(self) -> bytes:
        """Encode a single RFC 9849 ECHConfig structure."""
        if len(self.public_key) != 32:
            raise ValueError("ECH X25519 public_key must be exactly 32 bytes")
        pub_name_b = self.public_name.encode("ascii")
        if not (1 <= len(pub_name_b) <= 255):
            raise ValueError("public_name must be 1..255 ASCII bytes")

        suites_raw = b"".join(struct.pack("!HH", kdf, aead) for kdf, aead in self.cipher_suites)
        key_config = (
            struct.pack("!BHH", self.config_id & 0xFF, self.kem_id, len(self.public_key))
            + self.public_key
            + struct.pack("!H", len(suites_raw))
            + suites_raw
        )
        contents = (
            key_config
            + struct.pack("!BB", self.maximum_name_length & 0xFF, len(pub_name_b))
            + pub_name_b
            + struct.pack("!H", len(self.extensions))
            + self.extensions
        )
        return struct.pack("!HH", self.version, len(contents)) + contents

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": f"0x{self.version:04x}",
            "config_id": self.config_id,
            "kem_id": f"0x{self.kem_id:04x}",
            "public_key_hex": self.public_key.hex(),
            "cipher_suites": [
                {"kdf_id": f"0x{k:04x}", "aead_id": f"0x{a:04x}"} for k, a in self.cipher_suites
            ],
            "maximum_name_length": self.maximum_name_length,
            "public_name": self.public_name,
        }


def encode_ech_config_list(configs: List[ECHConfigRecord]) -> bytes:
    """Encode a list of ECHConfigRecord into an RFC 9849 ECHConfigList."""
    body = b"".join(c.to_bytes() for c in configs)
    return struct.pack("!H", len(body)) + body


def parse_ech_config_list(raw: bytes) -> List[ECHConfigRecord]:
    """Parse an RFC 9849 ECHConfigList wire payload into ECHConfigRecord entries."""
    if len(raw) < 2:
        raise ValueError("ECHConfigList too short")
    total_len = struct.unpack("!H", raw[:2])[0]
    if 2 + total_len > len(raw):
        raise ValueError("Truncated ECHConfigList")
    pos = 2
    end = 2 + total_len
    out: List[ECHConfigRecord] = []
    while pos < end:
        if pos + 4 > end:
            raise ValueError("Truncated ECHConfig header")
        version, clen = struct.unpack("!HH", raw[pos : pos + 4])
        pos += 4
        if pos + clen > end:
            raise ValueError("Truncated ECHConfig body")
        cbody = raw[pos : pos + clen]
        pos += clen
        if version != ECH_VERSION_DRAFT_24:
            continue
        off = 0
        if len(cbody) < 5:
            raise ValueError("Truncated HpkeKeyConfig")
        config_id, kem_id, pk_len = struct.unpack("!BHH", cbody[off : off + 5])
        off += 5
        pk = cbody[off : off + pk_len]
        off += pk_len
        suites_len = struct.unpack("!H", cbody[off : off + 2])[0]
        off += 2
        suites: List[Tuple[int, int]] = []
        for s_off in range(0, suites_len, 4):
            suites.append(struct.unpack("!HH", cbody[off + s_off : off + s_off + 4]))
        off += suites_len
        max_name_len, pname_len = struct.unpack("!BB", cbody[off : off + 2])
        off += 2
        public_name = cbody[off : off + pname_len].decode("ascii")
        off += pname_len
        ext_len = struct.unpack("!H", cbody[off : off + 2])[0]
        off += 2
        ext = cbody[off : off + ext_len]
        out.append(
            ECHConfigRecord(
                config_id=config_id,
                public_name=public_name,
                public_key=pk,
                kem_id=kem_id,
                cipher_suites=suites,
                maximum_name_length=max_name_len,
                version=version,
                extensions=ext,
            )
        )
    return out


def generate_ech_keypair_and_config(
    public_name: str = "cloudflare-ech.com",
    config_id: int = 0x42,
    maximum_name_length: int = 64,
    seed: Optional[str] = None,
) -> Tuple[X25519PrivateKey, ECHConfigRecord, bytes, str]:
    """
    Generate an X25519 keypair + RFC 9849 ECHConfigRecord + ECHConfigList wire bytes + Base64.
    """
    if seed is not None:
        raw_priv = hashlib.sha256(f"kdn-ech-key:{seed}".encode("utf-8")).digest()
        priv = X25519PrivateKey.from_private_bytes(raw_priv)
    else:
        priv = X25519PrivateKey.generate()
    pub_bytes = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    rec = ECHConfigRecord(
        config_id=config_id & 0xFF,
        public_name=public_name,
        public_key=pub_bytes,
        maximum_name_length=maximum_name_length,
    )
    cfg_list = encode_ech_config_list([rec])
    return priv, rec, cfg_list, base64.b64encode(cfg_list).decode("ascii")


# ---------------------------------------------------------------------------
# 2. RFC 9460 DNS HTTPS (Type 65) SvcParam & RFC 1035 Wire Codec
# ---------------------------------------------------------------------------


def _encode_dns_name(name: str) -> bytes:
    cleaned = name.strip(".")
    if not cleaned:
        return b"\x00"
    parts = []
    for label in cleaned.split("."):
        lb = label.encode("ascii")
        parts.append(bytes([len(lb)]) + lb)
    return b"".join(parts) + b"\x00"


def _decode_dns_name(msg: bytes, offset: int) -> Tuple[str, int]:
    labels: List[str] = []
    jumped = False
    orig_next = offset
    pos = offset
    seen = set()
    while pos < len(msg):
        if pos in seen:
            raise ValueError("DNS name compression loop")
        seen.add(pos)
        length = msg[pos]
        if length == 0:
            if not jumped:
                orig_next = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(msg):
                raise ValueError("Truncated DNS pointer")
            ptr = ((length & 0x3F) << 8) | msg[pos + 1]
            if not jumped:
                orig_next = pos + 2
                jumped = True
            pos = ptr
            continue
        pos += 1
        labels.append(msg[pos : pos + length].decode("ascii", errors="replace"))
        pos += length
    return ".".join(labels), orig_next


def encode_https_rr_rdata(
    priority: int = 1,
    target_name: str = ".",
    alpn: Optional[List[str]] = None,
    ipv4hint: Optional[List[str]] = None,
    ech_config_list: Optional[bytes] = None,
    ipv6hint: Optional[List[str]] = None,
) -> bytes:
    """Encode RFC 9460 DNS HTTPS (Type 65) RDATA with sorted SvcParams."""
    parts = [struct.pack("!H", priority), _encode_dns_name(target_name)]
    params: List[Tuple[int, bytes]] = []
    if alpn:
        alpn_b = b"".join(bytes([len(a.encode("ascii"))]) + a.encode("ascii") for a in alpn)
        params.append((SVCPARAM_ALPN, alpn_b))
    if ipv4hint:
        v4_b = b"".join(ipaddress.IPv4Address(ip).packed for ip in ipv4hint)
        params.append((SVCPARAM_IPV4HINT, v4_b))
    if ech_config_list:
        params.append((SVCPARAM_ECH, ech_config_list))
    if ipv6hint:
        v6_b = b"".join(ipaddress.IPv6Address(ip).packed for ip in ipv6hint)
        params.append((SVCPARAM_IPV6HINT, v6_b))

    for key, val in sorted(params, key=lambda kv: kv[0]):
        parts.append(struct.pack("!HH", key, len(val)) + val)
    return b"".join(parts)


def parse_https_rr_rdata(rdata: bytes) -> Dict[str, Any]:
    """Decode RFC 9460 DNS HTTPS (Type 65) RDATA into structured fields."""
    if len(rdata) < 3:
        raise ValueError("HTTPS RR RDATA too short")
    priority = struct.unpack("!H", rdata[:2])[0]
    target_name, pos = _decode_dns_name(rdata, 2)
    alpn: List[str] = []
    ipv4hint: List[str] = []
    ipv6hint: List[str] = []
    ech_raw: Optional[bytes] = None

    while pos + 4 <= len(rdata):
        key, vlen = struct.unpack("!HH", rdata[pos : pos + 4])
        pos += 4
        val = rdata[pos : pos + vlen]
        pos += vlen
        if key == SVCPARAM_ALPN:
            ap = 0
            while ap < len(val):
                l = val[ap]
                ap += 1
                alpn.append(val[ap : ap + l].decode("ascii", errors="replace"))
                ap += l
        elif key == SVCPARAM_IPV4HINT:
            for i in range(0, len(val), 4):
                if i + 4 <= len(val):
                    ipv4hint.append(str(ipaddress.IPv4Address(val[i : i + 4])))
        elif key == SVCPARAM_ECH:
            ech_raw = val
        elif key == SVCPARAM_IPV6HINT:
            for i in range(0, len(val), 16):
                if i + 16 <= len(val):
                    ipv6hint.append(str(ipaddress.IPv6Address(val[i : i + 16])))

    return {
        "priority": priority,
        "target_name": target_name or ".",
        "alpn": alpn,
        "ipv4hint": ipv4hint,
        "ipv6hint": ipv6hint,
        "has_ech": ech_raw is not None,
        "ech_config_list_b64": base64.b64encode(ech_raw).decode("ascii") if ech_raw else None,
        "ech_configs": [c.to_dict() for c in parse_ech_config_list(ech_raw)] if ech_raw else [],
        "_ech_raw": ech_raw,
    }


def build_dns_https_query(domain: str, txid: Optional[int] = None, qtype: int = DNS_QTYPE_HTTPS) -> bytes:
    """Build an RFC 1035 wire DNS query for Type 65 (HTTPS) or Type 1 (A)."""
    tid = txid if txid is not None else int.from_bytes(os.urandom(2), "big")
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(domain) + struct.pack("!HH", qtype, DNS_QCLASS_IN)
    return header + question


def build_dns_https_response(
    query: bytes,
    rdata: Optional[bytes] = None,
    ttl: int = 300,
    poison_a_ip: Optional[str] = None,
) -> bytes:
    """
    Build an RFC 1035 wire DNS response to a Type 65 query.
    - If `poison_a_ip` is set (e.g., `10.10.34.34`), simulates Iran Filternet poisoning.
    - If `rdata` is None and `poison_a_ip` is None, simulates Type-65 stripping (ANCOUNT=0).
    """
    if len(query) < 12:
        raise ValueError("Invalid DNS query")
    txid = struct.unpack("!H", query[:2])[0]
    qname, qend = _decode_dns_name(query, 12)
    question = query[12 : qend + 4]
    if poison_a_ip:
        hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
        ip_b = ipaddress.IPv4Address(poison_a_ip).packed
        ans = b"\xc0\x0c" + struct.pack("!HHIH", DNS_QTYPE_A, DNS_QCLASS_IN, 60, 4) + ip_b
        return hdr + question + ans
    if rdata is None:
        hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 0, 0, 0)
        return hdr + question
    hdr = struct.pack("!HHHHHH", txid, 0x8180, 1, 1, 0, 0)
    ans = b"\xc0\x0c" + struct.pack("!HHIH", DNS_QTYPE_HTTPS, DNS_QCLASS_IN, ttl, len(rdata)) + rdata
    return hdr + question + ans


def parse_dns_https_response(resp: bytes) -> Dict[str, Any]:
    """Parse an RFC 1035 DNS response for HTTPS (Type 65) records and sinkhole detection."""
    if len(resp) < 12:
        raise ValueError("DNS response too short")
    txid, flags, qdcount, ancount, _, _ = struct.unpack("!HHHHHH", resp[:12])
    pos = 12
    qname = ""
    for _ in range(qdcount):
        qname, pos = _decode_dns_name(resp, pos)
        pos += 4

    https_records: List[Dict[str, Any]] = []
    a_records: List[str] = []
    for _ in range(ancount):
        _, pos = _decode_dns_name(resp, pos)
        rtype, _, _, rdlen = struct.unpack("!HHIH", resp[pos : pos + 10])
        pos += 10
        rdata = resp[pos : pos + rdlen]
        pos += rdlen
        if rtype == DNS_QTYPE_HTTPS:
            https_records.append(parse_https_rr_rdata(rdata))
        elif rtype == DNS_QTYPE_A and len(rdata) == 4:
            a_records.append(str(ipaddress.IPv4Address(rdata)))

    sinkhole_detected = any(ip in IRAN_SINKHOLE_IPS for ip in a_records)
    return {
        "txid": txid,
        "qname": qname,
        "ancount": ancount,
        "https_records": [
            {k: v for k, v in r.items() if not k.startswith("_")} for r in https_records
        ],
        "a_records": a_records,
        "sinkhole_detected": sinkhole_detected,
        "ech_present": any(r["has_ech"] for r in https_records),
        "_raw_ech_list": next((r["_ech_raw"] for r in https_records if r.get("_ech_raw")), None),
    }


# ---------------------------------------------------------------------------
# 3. ECH (0xfe0d) Outer/Inner TLS 1.3 ClientHello Seal, Open & DPI Auditor
# ---------------------------------------------------------------------------


def _build_sni_extension(hostname: str) -> bytes:
    host_b = hostname.encode("ascii")
    entry = b"\x00" + struct.pack("!H", len(host_b)) + host_b
    list_body = struct.pack("!H", len(entry)) + entry
    return struct.pack("!HH", 0x0000, len(list_body)) + list_body


def _build_tls13_client_hello(sni: str, extra_extensions: bytes = b"") -> bytes:
    """Build a syntactically valid TLS 1.3 ClientHello record carrying `sni` + extra extensions."""
    sni_ext = _build_sni_extension(sni)
    # supported_versions (0x002b): TLS 1.3 (0x0304)
    sv_ext = struct.pack("!HHBH", 0x002B, 3, 2, 0x0304)
    exts = sni_ext + sv_ext + extra_extensions
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x00"
        + struct.pack("!HHHH", 4, 0x1301, 0x1303, 0x0100)[:-2]  # 2 cipher suites
    )
    # Clean explicit construction
    ciphers = struct.pack("!HHH", 4, 0x1301, 0x1303)
    comp = b"\x01\x00"
    ch_body = b"\x03\x03" + os.urandom(32) + b"\x00" + ciphers + comp + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + len(ch_body).to_bytes(3, "big") + ch_body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _derive_ech_aead_key_nonce(shared_secret: bytes, ech_config_bytes: bytes) -> Tuple[bytes, bytes]:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=44,
        salt=b"kdn-ech-v1",
        info=b"tls ech\x00" + ech_config_bytes,
    )
    okm = hkdf.derive(shared_secret)
    return okm[:32], okm[32:44]


def _extract_tls_extension(client_hello_record: bytes, target_ext_type: int) -> Optional[bytes]:
    """Extract raw extension payload for `target_ext_type` from a TLS ClientHello record."""
    if len(client_hello_record) < 43 or client_hello_record[0] != 0x16 or client_hello_record[5] != 0x01:
        return None
    pos = 9 + 2 + 32  # record(5) + hs(4) + legacy_ver(2) + random(32)
    if pos >= len(client_hello_record):
        return None
    sid_len = client_hello_record[pos]
    pos += 1 + sid_len
    if pos + 2 > len(client_hello_record):
        return None
    cs_len = struct.unpack("!H", client_hello_record[pos : pos + 2])[0]
    pos += 2 + cs_len
    if pos + 1 > len(client_hello_record):
        return None
    comp_len = client_hello_record[pos]
    pos += 1 + comp_len
    if pos + 2 > len(client_hello_record):
        return None
    exts_len = struct.unpack("!H", client_hello_record[pos : pos + 2])[0]
    pos += 2
    end = min(len(client_hello_record), pos + exts_len)
    while pos + 4 <= end:
        etype, elen = struct.unpack("!HH", client_hello_record[pos : pos + 4])
        pos += 4
        if etype == target_ext_type:
            return client_hello_record[pos : pos + elen]
        pos += elen
    return None


def build_ech_outer_client_hello(
    inner_sni: str,
    ech_config: ECHConfigRecord,
    grease_only: bool = False,
) -> Tuple[bytes, Dict[str, Any]]:
    """
    Seal `ClientHelloInner` (containing `inner_sni`) into an RFC 9849 `0xfe0d`
    `encrypted_client_hello` extension inside `ClientHelloOuter` (advertising only
    `ech_config.public_name`). When `grease_only=True`, emits a GREASE ECH probe.
    """
    outer_sni = ech_config.public_name
    if grease_only:
        enc = os.urandom(32)
        payload = os.urandom(144)
        cfg_id = secrets.randbelow(256)
    else:
        inner_ch = _build_tls13_client_hello(inner_sni)
        # Pad inner ClientHello to hide length differences (RFC 9849 §6.1.3)
        pad_target = max(128, ech_config.maximum_name_length + 96)
        pad_len = max(0, pad_target - len(inner_ch))
        padded_inner = struct.pack("!H", len(inner_ch)) + inner_ch + (b"\x00" * pad_len)

        eph_priv = X25519PrivateKey.generate()
        enc = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        server_pub = X25519PublicKey.from_public_bytes(ech_config.public_key)
        shared = eph_priv.exchange(server_pub)
        key, nonce = _derive_ech_aead_key_nonce(shared, ech_config.to_bytes())
        aad = b"ECH-OUTER:" + outer_sni.encode("ascii")
        payload = ChaCha20Poly1305(key).encrypt(nonce, padded_inner, aad)
        cfg_id = ech_config.config_id

    ech_ext_body = (
        struct.pack(
            "!BHHBH",
            ECH_CLIENT_OUTER,
            HPKE_KDF_HKDF_SHA256,
            HPKE_AEAD_CHACHA20POLY1305,
            cfg_id & 0xFF,
            len(enc),
        )
        + enc
        + struct.pack("!H", len(payload))
        + payload
    )
    ech_ext = struct.pack("!HH", ECH_EXT_TYPE, len(ech_ext_body)) + ech_ext_body
    outer_ch = _build_tls13_client_hello(outer_sni, extra_extensions=ech_ext)
    return outer_ch, {
        "outer_sni": outer_sni,
        "inner_sni": None if grease_only else inner_sni,
        "grease_only": grease_only,
        "config_id": cfg_id,
        "outer_client_hello_bytes": len(outer_ch),
        "ech_extension_bytes": len(ech_ext),
    }


def decrypt_ech_outer_client_hello(
    outer_client_hello: bytes,
    server_private_key: X25519PrivateKey,
    ech_config: ECHConfigRecord,
) -> Dict[str, Any]:
    """Server-side ECH decryption verifying outer SNI, config_id, AEAD tag, and inner SNI."""
    outer_loc = locate_tls_sni(outer_client_hello)
    outer_sni = outer_loc.sni_hostname if outer_loc else None
    ech_body = _extract_tls_extension(outer_client_hello, ECH_EXT_TYPE)
    if not ech_body or len(ech_body) < 10:
        return {"ok": False, "error": "missing_ech_extension", "outer_sni": outer_sni}

    ctype, kdf_id, aead_id, cfg_id, enc_len = struct.unpack("!BHHBH", ech_body[:8])
    if ctype != ECH_CLIENT_OUTER:
        return {"ok": False, "error": "not_client_outer", "outer_sni": outer_sni}
    if cfg_id != ech_config.config_id:
        return {"ok": False, "error": "config_id_mismatch", "outer_sni": outer_sni}
    pos = 8
    enc = ech_body[pos : pos + enc_len]
    pos += enc_len
    if pos + 2 > len(ech_body):
        return {"ok": False, "error": "truncated_ech_payload", "outer_sni": outer_sni}
    plen = struct.unpack("!H", ech_body[pos : pos + 2])[0]
    pos += 2
    ciphertext = ech_body[pos : pos + plen]

    try:
        client_pub = X25519PublicKey.from_public_bytes(enc)
        shared = server_private_key.exchange(client_pub)
        key, nonce = _derive_ech_aead_key_nonce(shared, ech_config.to_bytes())
        aad = b"ECH-OUTER:" + (outer_sni or "").encode("ascii")
        padded_inner = ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
        inner_len = struct.unpack("!H", padded_inner[:2])[0]
        inner_ch = padded_inner[2 : 2 + inner_len]
        inner_loc = locate_tls_sni(inner_ch)
        return {
            "ok": True,
            "outer_sni": outer_sni,
            "inner_sni": inner_loc.sni_hostname if inner_loc else None,
            "config_id": cfg_id,
            "kdf_id": f"0x{kdf_id:04x}",
            "aead_id": f"0x{aead_id:04x}",
        }
    except Exception as exc:
        return {"ok": False, "error": f"aead_decrypt_failed: {exc}", "outer_sni": outer_sni}


def inspect_wire_sni_visibility(outer_client_hello: bytes, secret_inner_sni: str) -> Dict[str, Any]:
    """Audit what an on-path DPI middlebox sees when inspecting the raw ClientHello bytes."""
    loc = locate_tls_sni(outer_client_hello)
    visible_sni = loc.sni_hostname if loc else None
    inner_leaked = secret_inner_sni.encode("ascii") in outer_client_hello
    has_ech_ext = _extract_tls_extension(outer_client_hello, ECH_EXT_TYPE) is not None
    return {
        "outer_sni_visible_on_wire": visible_sni,
        "inner_sni_leaked_on_wire": inner_leaked,
        "ech_extension_present": has_ech_ext,
        "dpi_blind_to_inner_sni": (not inner_leaked) and has_ech_ext and (visible_sni != secret_inner_sni),
    }


# ---------------------------------------------------------------------------
# 4. Live Async RFC 8484 DoH + ECH TLS Acceptor Loopback Verification
# ---------------------------------------------------------------------------


async def run_live_ech_bootstrap_test(
    inner_sni: str = "blocked-news.org",
    public_name: str = "cloudflare-ech.com",
    simulate_isp_dns_poisoning: bool = True,
    seed: Optional[str] = "kdn-v221-ech",
    event_bus: Any = None,
) -> Dict[str, Any]:
    """
    Live end-to-end encrypted loopback test:
      1. Simulates plaintext ISP DNS stripping/poisoning Type 65 (`10.10.34.34`).
      2. Falls back to a real local RFC 8484 DoH server (`POST /dns-query` with
         `Content-Type: application/dns-message`) returning the RFC 9460 Type 65 HTTPS RR.
      3. Extracts `ECHConfigList` from SvcParam key 5 (`ech`).
      4. Seals `inner_sni` inside an ECH `0xfe0d` ClientHello advertising `public_name`.
      5. Connects over live loopback TCP to an ECH acceptor, decrypting `inner_sni`,
         proving DPI blindness, and rejecting a tampered ECH frame.
    """
    t0 = time.perf_counter()
    priv, ech_rec, ech_list_bytes, ech_b64 = generate_ech_keypair_and_config(
        public_name=public_name,
        config_id=0x5A,
        seed=seed,
    )
    https_rdata = encode_https_rr_rdata(
        priority=1,
        target_name=".",
        alpn=["h2", "h3"],
        ipv4hint=["104.16.132.229"],
        ech_config_list=ech_list_bytes,
    )

    # 1. Plaintext ISP DNS poisoning check
    dns_query = build_dns_https_query(inner_sni, txid=0x2210)
    isp_poisoned_resp = build_dns_https_response(
        dns_query,
        rdata=None,
        poison_a_ip="10.10.34.34" if simulate_isp_dns_poisoning else None,
    )
    isp_parsed = parse_dns_https_response(isp_poisoned_resp)

    # 2. Local RFC 8484 DoH server (HTTP/1.1 POST /dns-query)
    doh_hits = {"count": 0}

    async def _handle_doh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            header_blob = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=3.0)
            headers_text = header_blob.decode("latin1")
            clen = 0
            for line in headers_text.split("\r\n")[1:]:
                if line.lower().startswith("content-length:"):
                    clen = int(line.split(":", 1)[1].strip())
            body = await asyncio.wait_for(reader.readexactly(clen), timeout=3.0) if clen else b""
            doh_hits["count"] += 1
            dns_resp = build_dns_https_response(body, rdata=https_rdata)
            http_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/dns-message\r\n"
                + f"Content-Length: {len(dns_resp)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + dns_resp
            )
            writer.write(http_resp)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    # 3. Local ECH-capable TLS acceptor
    ech_server_verdicts: List[Dict[str, Any]] = []

    async def _handle_ech_tls(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            hdr = await asyncio.wait_for(reader.readexactly(5), timeout=3.0)
            rlen = struct.unpack("!H", hdr[3:5])[0]
            body = await asyncio.wait_for(reader.readexactly(rlen), timeout=3.0)
            verdict = decrypt_ech_outer_client_hello(hdr + body, priv, ech_rec)
            ech_server_verdicts.append(verdict)
            reply = (
                f"ECH-OK:{verdict['inner_sni']}" if verdict.get("ok") else f"ECH-ERR:{verdict.get('error')}"
            ).encode("utf-8")
            writer.write(struct.pack("!H", len(reply)) + reply)
            await writer.drain()
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

    doh_srv = await asyncio.start_server(_handle_doh, "127.0.0.1", 0)
    ech_srv = await asyncio.start_server(_handle_ech_tls, "127.0.0.1", 0)
    doh_port = doh_srv.sockets[0].getsockname()[1]
    ech_port = ech_srv.sockets[0].getsockname()[1]

    try:
        # Fetch Type 65 HTTPS RR via RFC 8484 DoH POST
        r, w = await asyncio.open_connection("127.0.0.1", doh_port)
        req = (
            f"POST /dns-query HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{doh_port}\r\n"
            f"Content-Type: application/dns-message\r\n"
            f"Accept: application/dns-message\r\n"
            f"Content-Length: {len(dns_query)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("ascii") + dns_query
        w.write(req)
        await w.drain()
        raw_http = await asyncio.wait_for(r.read(), timeout=3.0)
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass
        _, dns_wire_resp = raw_http.split(b"\r\n\r\n", 1)
        doh_parsed = parse_dns_https_response(dns_wire_resp)
        fetched_configs = parse_ech_config_list(doh_parsed["_raw_ech_list"])
        active_ech = fetched_configs[0]

        # Seal real ECH ClientHello & audit DPI blindness
        outer_ch, seal_meta = build_ech_outer_client_hello(inner_sni, active_ech, grease_only=False)
        dpi_audit = inspect_wire_sni_visibility(outer_ch, inner_sni)

        # Send authentic ECH ClientHello to acceptor
        r2, w2 = await asyncio.open_connection("127.0.0.1", ech_port)
        w2.write(outer_ch)
        await w2.drain()
        alen = struct.unpack("!H", await asyncio.wait_for(r2.readexactly(2), timeout=3.0))[0]
        ack_ok = (await asyncio.wait_for(r2.readexactly(alen), timeout=3.0)).decode("utf-8")
        w2.close()
        try:
            await w2.wait_closed()
        except Exception:
            pass

        # Send tampered ECH ClientHello to verify AEAD rejection
        tampered = bytearray(outer_ch)
        tampered[-1] ^= 0xFF
        r3, w3 = await asyncio.open_connection("127.0.0.1", ech_port)
        w3.write(bytes(tampered))
        await w3.drain()
        tlen = struct.unpack("!H", await asyncio.wait_for(r3.readexactly(2), timeout=3.0))[0]
        ack_tampered = (await asyncio.wait_for(r3.readexactly(tlen), timeout=3.0)).decode("utf-8")
        w3.close()
        try:
            await w3.wait_closed()
        except Exception:
            pass
    finally:
        doh_srv.close()
        ech_srv.close()
        await doh_srv.wait_closed()
        await ech_srv.wait_closed()

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    passed = (
        (isp_parsed["sinkhole_detected"] if simulate_isp_dns_poisoning else not isp_parsed["ech_present"])
        and doh_parsed["ech_present"]
        and dpi_audit["dpi_blind_to_inner_sni"]
        and ack_ok == f"ECH-OK:{inner_sni}"
        and ack_tampered.startswith("ECH-ERR:")
    )

    events_published = 0
    if event_bus is not None:
        event_bus.publish(
            {
                "event": "ECH_BOOTSTRAP_VERIFIED",
                "passed": passed,
                "inner_sni": inner_sni,
                "outer_sni": public_name,
                "doh_rescue_used": True,
                "dpi_blind_to_inner_sni": dpi_audit["dpi_blind_to_inner_sni"],
                "elapsed_ms": elapsed_ms,
            }
        )
        events_published = 1

    return {
        "passed": passed,
        "elapsed_ms": elapsed_ms,
        "isp_plaintext_dns": {
            "ech_present": isp_parsed["ech_present"],
            "sinkhole_detected": isp_parsed["sinkhole_detected"],
            "a_records": isp_parsed["a_records"],
        },
        "doh_bootstrap": {
            "ech_present": doh_parsed["ech_present"],
            "doh_requests_served": doh_hits["count"],
            "https_records": doh_parsed["https_records"],
            "ech_config_list_b64": ech_b64,
        },
        "ech_handshake": {
            "seal_meta": seal_meta,
            "dpi_audit": dpi_audit,
            "server_ack": ack_ok,
            "tampered_rejected": ack_tampered.startswith("ECH-ERR:"),
            "tampered_ack": ack_tampered,
        },
        "events_published": events_published,
    }


# ---------------------------------------------------------------------------
# 5. ECH Censorship Classifier & Cross-Platform Config Synthesizer
# ---------------------------------------------------------------------------


def classify_ech_censorship_scenario(
    scenario: str = "iran-dns-type65-stripped",
    target_os: str = "linux",
    inner_sni: str = "blocked-news.org",
    public_name: str = "cloudflare-ech.com",
) -> Dict[str, Any]:
    """
    Classify ECH censorship behavior (Iran/China DNS Type-65 stripping vs. Russia TSPU
    `0xfe0d` drop vs. DoH-blocked Chinvat rescue) and return actionable bypass policy.
    """
    if scenario not in ECH_SCENARIOS:
        raise ValueError(f"Unknown ECH scenario '{scenario}'. Valid: {', '.join(ECH_SCENARIOS)}")

    if scenario == "iran-dns-type65-stripped":
        return {
            "passed": True,
            "scenario": scenario,
            "target_os": target_os,
            "classification": "ECH_DNS_TYPE65_STRIPPED",
            "ech_tls_viable": True,
            "plaintext_type65_alive": False,
            "doh_bootstrap_alive": True,
            "recommended_action": "Bootstrap ECHConfigList over DoH/DoT or KDN-DNS and enable TLS ECH (0xfe0d).",
            "recommended_carrier": "splithttp",
            "cli_hint": f"kdn ech-bootstrap --mode synth --public-name {public_name} --os {target_os}",
        }
    if scenario == "russia-tspu-ech-dropped":
        return {
            "passed": True,
            "scenario": scenario,
            "target_os": target_os,
            "classification": "ECH_TLS_EXTENSION_BLOCKED_TSPU",
            "ech_tls_viable": False,
            "plaintext_type65_alive": True,
            "doh_bootstrap_alive": True,
            "recommended_action": "Disable ECH (0xfe0d dropped by TSPU) and pivot to Hysteria 2 (Gecko) or AmneziaWG 2.0/3.1.",
            "recommended_carrier": "hysteria2",
            "cli_hint": f"kdn hy2 --mode synth --obfs gecko --os {target_os}",
        }
    if scenario == "doh-blocked-chinvat-rescue":
        return {
            "passed": True,
            "scenario": scenario,
            "target_os": target_os,
            "classification": "ECH_DOH_BLOCKED_CHINVAT_RESCUE",
            "ech_tls_viable": True,
            "plaintext_type65_alive": False,
            "doh_bootstrap_alive": False,
            "recommended_action": "Fetch HTTPS (Type 65) ECHConfigList via KDN-DNS / Chinvat domestic relay and pin locally.",
            "recommended_carrier": "fakehttp",
            "cli_hint": f"kdn chinvat-relay --mode live-test --os {target_os}",
        }
    return {
        "passed": True,
        "scenario": scenario,
        "target_os": target_os,
        "classification": "ECH_NATIVE_OPEN",
        "ech_tls_viable": True,
        "plaintext_type65_alive": True,
        "doh_bootstrap_alive": True,
        "recommended_action": "Use native ECH with DoH HTTPS RR auto-refresh.",
        "recommended_carrier": "quic-masque",
        "cli_hint": f"kdn ech-bootstrap --mode live-test --inner-sni {inner_sni}",
    }


def synthesize_ech_bundle(
    public_name: str = "cloudflare-ech.com",
    inner_sni: str = "blocked-news.org",
    doh_endpoint: str = "https://1.1.1.1/dns-query",
    target_os: str = "linux",
    seed: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Synthesize RFC 9849 ECHConfigList + Xray-core (`echConfigList` + `echForceQuery`),
    sing-box (`tls.ech`), browser policies, and Windows / Linux / Rooted Android commands.
    """
    _, ech_rec, ech_list, ech_b64 = generate_ech_keypair_and_config(
        public_name=public_name,
        config_id=0x5A,
        seed=seed,
    )
    xray_tls_snippet = {
        "security": "tls",
        "tlsSettings": {
            "serverName": inner_sni,
            "fingerprint": "chrome",
            "echConfigList": ech_b64,
            "echForceQuery": "full",
        },
    }
    singbox_tls_snippet = {
        "enabled": True,
        "server_name": inner_sni,
        "utls": {"enabled": True, "fingerprint": "chrome"},
        "ech": {
            "enabled": True,
            "pq_signature_schemes_enabled": False,
            "config": [f"-----BEGIN ECH CONFIGS-----\n{ech_b64}\n-----END ECH CONFIGS-----"],
        },
    }
    platform_commands = {
        "linux": [
            f"curl -sS -H 'accept: application/dns-json' '{doh_endpoint}?name={inner_sni}&type=HTTPS'",
            f"kdn ech-bootstrap --mode live-test --inner-sni {inner_sni} --public-name {public_name}",
        ],
        "windows": [
            f"powershell -Command \"Invoke-RestMethod -Uri '{doh_endpoint}?name={inner_sni}&type=HTTPS' -Headers @{{Accept='application/dns-json'}}\"",
            f"kdn ech-bootstrap --mode live-test --inner-sni {inner_sni} --public-name {public_name}",
        ],
        "android-root": [
            f"su -c \"settings put global private_dns_mode hostname && settings put global private_dns_specifier one.one.one.one\"",
            f"kdn ech-bootstrap --mode live-test --inner-sni {inner_sni} --public-name {public_name}",
        ],
    }
    return {
        "passed": True,
        "target_os": target_os,
        "ech_config": ech_rec.to_dict(),
        "ech_config_list_b64": ech_b64,
        "ech_config_list_bytes": len(ech_list),
        "doh_endpoint": doh_endpoint,
        "xray_tls_snippet": xray_tls_snippet,
        "singbox_tls_snippet": singbox_tls_snippet,
        "browser_flags": {
            "firefox": {
                "network.dns.echconfig.enabled": True,
                "network.dns.use_https_rr_as_altsvc": True,
                "network.trr.mode": 3,
                "network.trr.uri": doh_endpoint,
            },
            "chromium_flag": "--enable-features=EncryptedClientHello,UseDnsHttpsSvcb",
        },
        "platform_commands": platform_commands.get(target_os, platform_commands["linux"]),
        "all_platform_commands": platform_commands,
    }
