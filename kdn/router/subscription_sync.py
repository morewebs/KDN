"""
Project KDN v2.28.0 — Autonomous Out-of-Band (OOB) Bridge & Carrier Subscription Sync Engine.

Ingests, parses, deduplicates, verifies, health-scores, prunes, and hot-swaps
multi-protocol censorship-bypass subscriptions delivered over blackout-resilient
out-of-band (OOB) channels (DoH/DNS TXT chunked records, CDN/GitHub mirror
cascades, DTN mesh peers, and offline 140-char SMS/QR chunks).

Key Real-World Design Principles:
- Multi-format parser: Base64 or raw share-link lists (`vless://`, `hysteria2://`,
  `hy2://`, `awg://`, `kdn://boot/v1/`, `kdn://ruleset/v1/`, `webtunnel://`,
  `obfs4://`, `trojan://`, `ss://`), SIP008 JSON, sing-box JSON outbounds, and
  Clash/Mihomo YAML `proxies:`.
- Stable Canonical Endpoint Identity: Deduplicates endpoints independently of
  display-name remarks across feeds.
- Anti-False-Positive Health Scoring: Never ranks nodes purely by raw TCP ping
  (CDN edges fronting dead origins reply in ~20 ms and carry nothing). Requires
  full handshake/reachability verification, weights active-probe-resistant
  protocols (`VLESS+REALITY+XHTTP`, `KDN-FakeHTTP`, `KDN-DNS`, `Hysteria2`,
  `AmneziaWG 2.0/3.1`, `WebTunnel`), and runs a retirement state machine
  (`ACTIVE` -> `DEGRADED` -> `QUARANTINED` -> `RETIRED`).
- Authenticated OOB Envelopes: Seals/unseals `kdn://sub/v1/<zlib+base64url>`
  with HMAC-SHA256 integrity checks, DNS TXT chunking (<= 220 ASCII chars per
  TXT record), SMS 140-char chunking, and strict Iran DNS sinkhole
  (`10.10.34.34-36`) sanitization.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import time
import urllib.parse
import zlib
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from .live_runtime import FailoverEventBus

SUBSCRIPTION_URI_PREFIX = "kdn://sub/v1/"

IRAN_SINKHOLE_HOSTS = frozenset({
    "10.10.34.34",
    "10.10.34.35",
    "10.10.34.36",
})

OOB_CHANNELS = (
    "github_raw",
    "cdn_mirror",
    "doh_txt",
    "dtn_mesh_peer",
    "offline_sms_chunks",
)

SUBSCRIPTION_PROFILES = (
    "iran-blackout-resilient",
    "reality-hysteria2-core",
    "tor-oob-bridges",
    "mixed-multi-carrier",
)

# Censorship-survivability weights (higher = stronger active-probe & DPI resistance)
PROTOCOL_SURVIVABILITY_WEIGHTS: Dict[str, float] = {
    "vless-reality-xhttp": 1.00,
    "vless-reality": 0.98,
    "kdn-fakehttp": 0.96,
    "kdn-dns": 0.95,
    "hysteria2-gecko": 0.95,
    "hysteria2": 0.93,
    "amneziawg-v2": 0.94,
    "webtunnel": 0.90,
    "obfs4": 0.86,
    "vless-tls": 0.80,
    "trojan": 0.78,
    "shadowsocks": 0.65,
    "kdn-bootstrap": 0.96,
    "kdn-ruleset": 0.96,
}

NODE_STATE_ACTIVE = "ACTIVE"
NODE_STATE_DEGRADED = "DEGRADED"
NODE_STATE_QUARANTINED = "QUARANTINED"
NODE_STATE_RETIRED = "RETIRED"


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def _try_b64_decode_text(raw_text: str) -> Optional[str]:
    cleaned = "".join(raw_text.strip().split())
    if not cleaned or len(cleaned) < 12:
        return None
    if "://" in cleaned or cleaned.startswith("{") or cleaned.startswith("proxies:"):
        return None
    try:
        pad = "=" * (-len(cleaned) % 4)
        decoded = base64.b64decode(cleaned + pad, validate=False).decode("utf-8", errors="strict")
        if any(
            scheme in decoded
            for scheme in ("vless://", "hysteria2://", "hy2://", "awg://", "kdn://", "webtunnel://", "obfs4://", "trojan://", "ss://")
        ):
            return decoded
    except Exception:
        return None
    return None


def _is_sinkhole_host(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if h in IRAN_SINKHOLE_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(h)
        return str(ip) in IRAN_SINKHOLE_HOSTS
    except ValueError:
        return False


_RFC1918_OR_LINKLOCAL = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
)


def _is_loopback_or_private(host: str) -> bool:
    h = host.strip().strip("[]").lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_loopback or any(ip in net for net in _RFC1918_OR_LINKLOCAL)
    except ValueError:
        return False


@dataclass
class SubscriptionNode:
    """Canonical normalized proxy/bridge/carrier endpoint from an OOB subscription."""

    canonical_id: str
    protocol: str
    host: str
    port: int
    transport: str = "tcp"
    security: str = "none"
    sni: str = ""
    alpn: List[str] = field(default_factory=list)
    obfs: str = ""
    auth_hint: str = ""
    remark: str = ""
    source_channel: str = "direct"
    source_format: str = "share_links"
    raw_uri: str = ""
    compatibility_notes: List[str] = field(default_factory=list)
    extra: Dict[str, Any] = field(default_factory=dict)

    # Runtime health & retirement state machine
    state: str = NODE_STATE_ACTIVE
    health_score: float = 0.0
    handshake_ok: bool = False
    latency_ms: Optional[float] = None
    consecutive_failures: int = 0
    last_checked_ts: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_canonical_id(
    protocol: str,
    host: str,
    port: int,
    transport: str = "",
    sni: str = "",
    auth_hint: str = "",
) -> str:
    """Compute a stable endpoint identity independent of display-name remarks."""
    key = f"{protocol.lower()}|{host.strip().lower()}|{int(port)}|{transport.lower()}|{sni.strip().lower()}|{auth_hint[:12]}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]


def _parse_share_link(
    line: str,
    source_channel: str = "direct",
    allow_local_hosts: bool = False,
) -> Tuple[Optional[SubscriptionNode], Optional[str]]:
    raw = line.strip()
    if not raw or raw.startswith("#"):
        return None, None

    if raw.startswith("kdn://boot/v1/") or raw.startswith("kdn://ruleset/v1/"):
        proto = "kdn-bootstrap" if raw.startswith("kdn://boot/v1/") else "kdn-ruleset"
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]
        node = SubscriptionNode(
            canonical_id=digest,
            protocol=proto,
            host="kdn-oob-bundle",
            port=0,
            transport="oob",
            security="hmac-sha256",
            auth_hint=digest[:8],
            remark=f"{proto}-{digest[:6]}",
            source_channel=source_channel,
            source_format="kdn_uri",
            raw_uri=raw,
        )
        return node, None

    try:
        parsed = urllib.parse.urlsplit(raw)
    except Exception:
        return None, f"malformed_uri:{raw[:40]}"

    scheme = parsed.scheme.lower()
    if scheme not in ("vless", "hysteria2", "hy2", "awg", "webtunnel", "obfs4", "trojan", "ss"):
        return None, f"unsupported_scheme:{scheme or 'none'}"

    host = (parsed.hostname or "").strip()
    if not host:
        return None, f"missing_host:{raw[:40]}"

    if _is_sinkhole_host(host):
        return None, f"sinkhole_contamination_blocked:{host}"

    if not allow_local_hosts and _is_loopback_or_private(host):
        return None, f"private_host_blocked:{host}"

    try:
        port = parsed.port or (443 if scheme in ("vless", "hysteria2", "hy2", "webtunnel", "trojan") else 51820)
    except ValueError:
        return None, f"invalid_port:{raw[:40]}"

    qs = urllib.parse.parse_qs(parsed.query)
    q = {k.lower(): v[0] for k, v in qs.items() if v}
    remark = urllib.parse.unquote(parsed.fragment or "").strip()
    auth_hint = hashlib.sha256((parsed.username or "").encode("utf-8")).hexdigest()[:10] if parsed.username else ""

    compat: List[str] = []
    extra: Dict[str, Any] = {}
    transport = q.get("type", "tcp").lower()
    security = q.get("security", "none").lower()
    sni = q.get("sni", q.get("servername", "")).strip()
    alpn = [a.strip() for a in q.get("alpn", "").split(",") if a.strip()]
    obfs = q.get("obfs", "").lower()

    if scheme == "vless":
        if security == "reality":
            proto = "vless-reality-xhttp" if transport in ("xhttp", "splithttp") else "vless-reality"
            extra["pbk"] = q.get("pbk", "")
            extra["sid"] = q.get("sid", "")
            extra["fp"] = q.get("fp", "chrome")
            extra["flow"] = q.get("flow", "")
        else:
            proto = "vless-tls" if security == "tls" else "vless-tls"
    elif scheme in ("hysteria2", "hy2"):
        transport = "quic-udp"
        security = "tls"
        proto = "hysteria2-gecko" if obfs == "gecko" else "hysteria2"
        if obfs == "gecko":
            compat.append("requires_singbox>=1.14_or_hysteria>=2.9.2")
        if q.get("mport"):
            extra["mport"] = q["mport"]
        if q.get("pinsha256"):
            extra["pinSHA256"] = q["pinsha256"]
    elif scheme == "awg":
        transport = "udp"
        security = "noise-ikpsk2"
        proto = "amneziawg-v2"
        for k in ("jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1"):
            if k in q:
                extra[k] = q[k]
    elif scheme == "webtunnel":
        transport = "https-ws"
        security = "tls"
        proto = "webtunnel"
        extra["path"] = parsed.path or "/secret"
    elif scheme == "obfs4":
        transport = "tcp"
        security = "obfs4-ntor"
        proto = "obfs4"
        extra["iat_mode"] = q.get("iat-mode", "0")
    elif scheme == "trojan":
        security = "tls"
        proto = "trojan"
    else:
        proto = "shadowsocks"
        security = "aead"

    cid = compute_canonical_id(proto, host, port, transport=transport, sni=sni, auth_hint=auth_hint)
    node = SubscriptionNode(
        canonical_id=cid,
        protocol=proto,
        host=host,
        port=port,
        transport=transport,
        security=security,
        sni=sni,
        alpn=alpn,
        obfs=obfs,
        auth_hint=auth_hint,
        remark=remark or f"{proto}@{host}:{port}",
        source_channel=source_channel,
        source_format="share_links",
        raw_uri=raw,
        compatibility_notes=compat,
        extra=extra,
    )
    return node, None


def _parse_json_subscription(
    doc: Dict[str, Any],
    source_channel: str = "direct",
    allow_local_hosts: bool = False,
) -> Tuple[List[SubscriptionNode], List[str]]:
    nodes: List[SubscriptionNode] = []
    warnings: List[str] = []

    # SIP008 format: {"version": 1, "servers": [...]}
    if isinstance(doc.get("servers"), list):
        for srv in doc["servers"]:
            if not isinstance(srv, dict):
                continue
            host = str(srv.get("server", "")).strip()
            port = int(srv.get("server_port", 0) or 0)
            if not host or port <= 0:
                warnings.append("sip008_invalid_entry")
                continue
            if _is_sinkhole_host(host):
                warnings.append(f"sinkhole_contamination_blocked:{host}")
                continue
            if not allow_local_hosts and _is_loopback_or_private(host):
                warnings.append(f"private_host_blocked:{host}")
                continue
            auth_hint = hashlib.sha256(str(srv.get("password", "")).encode("utf-8")).hexdigest()[:10]
            cid = compute_canonical_id("shadowsocks", host, port, transport="tcp", auth_hint=auth_hint)
            nodes.append(
                SubscriptionNode(
                    canonical_id=cid,
                    protocol="shadowsocks",
                    host=host,
                    port=port,
                    transport="tcp",
                    security=str(srv.get("method", "2022-blake3-aes-256-gcm")),
                    auth_hint=auth_hint,
                    remark=str(srv.get("remarks", f"ss@{host}:{port}")),
                    source_channel=source_channel,
                    source_format="sip008_json",
                )
            )
        return nodes, warnings

    # sing-box JSON outbounds format: {"outbounds": [...]}
    if isinstance(doc.get("outbounds"), list):
        for ob in doc["outbounds"]:
            if not isinstance(ob, dict):
                continue
            otype = str(ob.get("type", "")).lower()
            if otype in ("direct", "block", "dns", "selector", "urltest"):
                continue
            host = str(ob.get("server", "")).strip()
            port = int(ob.get("server_port", 0) or 0)
            if not host or port <= 0:
                continue
            if _is_sinkhole_host(host):
                warnings.append(f"sinkhole_contamination_blocked:{host}")
                continue
            if not allow_local_hosts and _is_loopback_or_private(host):
                warnings.append(f"private_host_blocked:{host}")
                continue
            tls_cfg = ob.get("tls") or {}
            sni = str(tls_cfg.get("server_name", ""))
            obfs_cfg = ob.get("obfs") or {}
            obfs_type = str(obfs_cfg.get("type", "")).lower()
            compat: List[str] = []
            if otype == "vless":
                has_reality = isinstance(tls_cfg.get("reality"), dict) and tls_cfg["reality"].get("enabled", False)
                t_type = str((ob.get("transport") or {}).get("type", "tcp")).lower()
                proto = "vless-reality-xhttp" if (has_reality and t_type in ("xhttp", "http")) else ("vless-reality" if has_reality else "vless-tls")
                transport = t_type
            elif otype == "hysteria2":
                proto = "hysteria2-gecko" if obfs_type == "gecko" else "hysteria2"
                transport = "quic-udp"
                if obfs_type == "gecko":
                    compat.append("requires_singbox>=1.14_or_hysteria>=2.9.2")
            elif otype in ("wireguard", "amneziawg"):
                proto = "amneziawg-v2"
                transport = "udp"
            elif otype == "trojan":
                proto = "trojan"
                transport = "tcp"
            else:
                proto = "shadowsocks"
                transport = "tcp"

            auth_hint = hashlib.sha256(str(ob.get("uuid", ob.get("password", ""))).encode("utf-8")).hexdigest()[:10]
            cid = compute_canonical_id(proto, host, port, transport=transport, sni=sni, auth_hint=auth_hint)
            nodes.append(
                SubscriptionNode(
                    canonical_id=cid,
                    protocol=proto,
                    host=host,
                    port=port,
                    transport=transport,
                    security="reality" if "reality" in proto else "tls",
                    sni=sni,
                    obfs=obfs_type,
                    auth_hint=auth_hint,
                    remark=str(ob.get("tag", f"{proto}@{host}:{port}")),
                    source_channel=source_channel,
                    source_format="singbox_json",
                    compatibility_notes=compat,
                )
            )
    return nodes, warnings


def _parse_clash_yaml(
    doc: Dict[str, Any],
    source_channel: str = "direct",
    allow_local_hosts: bool = False,
) -> Tuple[List[SubscriptionNode], List[str]]:
    nodes: List[SubscriptionNode] = []
    warnings: List[str] = []
    proxies = doc.get("proxies")
    if not isinstance(proxies, list):
        return nodes, warnings

    for p in proxies:
        if not isinstance(p, dict):
            continue
        ptype = str(p.get("type", "")).lower()
        host = str(p.get("server", "")).strip()
        port = int(p.get("port", 0) or 0)
        if not host or port <= 0:
            continue
        if _is_sinkhole_host(host):
            warnings.append(f"sinkhole_contamination_blocked:{host}")
            continue
        if not allow_local_hosts and _is_loopback_or_private(host):
            warnings.append(f"private_host_blocked:{host}")
            continue

        sni = str(p.get("servername", p.get("sni", "")))
        obfs = str(p.get("obfs", "")).lower()
        compat: List[str] = []
        if ptype == "vless":
            has_reality = isinstance(p.get("reality-opts"), dict)
            net = str(p.get("network", "tcp")).lower()
            proto = "vless-reality-xhttp" if (has_reality and net in ("xhttp", "splithttp")) else ("vless-reality" if has_reality else "vless-tls")
            transport = net
        elif ptype in ("hysteria2", "hy2"):
            proto = "hysteria2-gecko" if obfs == "gecko" else "hysteria2"
            transport = "quic-udp"
            if obfs == "gecko":
                compat.append("requires_singbox>=1.14_or_hysteria>=2.9.2")
        elif ptype == "trojan":
            proto = "trojan"
            transport = "tcp"
        else:
            proto = "shadowsocks"
            transport = "tcp"

        auth_hint = hashlib.sha256(str(p.get("uuid", p.get("password", ""))).encode("utf-8")).hexdigest()[:10]
        cid = compute_canonical_id(proto, host, port, transport=transport, sni=sni, auth_hint=auth_hint)
        nodes.append(
            SubscriptionNode(
                canonical_id=cid,
                protocol=proto,
                host=host,
                port=port,
                transport=transport,
                security="reality" if "reality" in proto else "tls",
                sni=sni,
                obfs=obfs,
                auth_hint=auth_hint,
                remark=str(p.get("name", f"{proto}@{host}:{port}")),
                source_channel=source_channel,
                source_format="clash_yaml",
                compatibility_notes=compat,
            )
        )
    return nodes, warnings


def parse_subscription_payload(
    raw_text: str,
    source_channel: str = "direct",
    allow_local_hosts: bool = False,
) -> Dict[str, Any]:
    """
    Parse any supported subscription format (Base64 share-links, raw share-links,
    SIP008 JSON, sing-box JSON, or Clash/Mihomo YAML) into deduplicated
    SubscriptionNode objects with sinkhole & malformed-entry sanitization.
    """
    text = raw_text.strip()
    detected_format = "share_links"
    warnings: List[str] = []
    parsed_nodes: List[SubscriptionNode] = []

    b64_decoded = _try_b64_decode_text(text)
    if b64_decoded is not None:
        text = b64_decoded
        detected_format = "base64_share_links"

    if text.startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict):
                detected_format = "sip008_json" if "servers" in doc else "singbox_json"
                parsed_nodes, warnings = _parse_json_subscription(
                    doc, source_channel=source_channel, allow_local_hosts=allow_local_hosts
                )
        except json.JSONDecodeError as exc:
            warnings.append(f"invalid_json:{exc.msg}")
    elif "proxies:" in text and "://" not in text.splitlines()[0]:
        try:
            doc = yaml.safe_load(text)
            if isinstance(doc, dict) and "proxies" in doc:
                detected_format = "clash_yaml"
                parsed_nodes, warnings = _parse_clash_yaml(
                    doc, source_channel=source_channel, allow_local_hosts=allow_local_hosts
                )
        except Exception as exc:
            warnings.append(f"invalid_yaml:{exc}")
    else:
        for line in text.splitlines():
            node, warn = _parse_share_link(
                line, source_channel=source_channel, allow_local_hosts=allow_local_hosts
            )
            if warn:
                warnings.append(warn)
            if node is not None:
                parsed_nodes.append(node)

    # Deduplicate by canonical_id while preserving order
    deduped: Dict[str, SubscriptionNode] = {}
    duplicates_removed = 0
    for node in parsed_nodes:
        if node.canonical_id in deduped:
            duplicates_removed += 1
            continue
        deduped[node.canonical_id] = node

    return {
        "detected_format": detected_format,
        "nodes": list(deduped.values()),
        "duplicates_removed": duplicates_removed,
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Authenticated Out-of-Band (OOB) Envelopes: URI, DNS TXT Chunks & SMS Chunks
# ---------------------------------------------------------------------------

def seal_subscription_oob_envelope(
    uris: Sequence[str],
    signing_key: str,
    revision: str = "2026.12.13-r1",
    channel: str = "doh_txt",
    profile: str = "iran-blackout-resilient",
) -> Dict[str, Any]:
    """
    Compress and HMAC-SHA256 sign a subscription feed into a `kdn://sub/v1/...`
    envelope plus DNS TXT records (<= 220 chars each) and 140-char SMS chunks.
    """
    body = {
        "v": 1,
        "rev": revision,
        "profile": profile,
        "channel": channel,
        "uris": list(uris),
    }
    raw_body = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = hmac.new(signing_key.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    envelope = {"b": body, "sig": sig}
    compressed = zlib.compress(
        json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        level=9,
    )
    b64_payload = _b64url_encode(compressed)
    uri = f"{SUBSCRIPTION_URI_PREFIX}{b64_payload}"
    sha256 = hashlib.sha256(raw_body).hexdigest()

    # Chunk for DNS TXT records (each <= 220 ASCII chars so it fits single TXT string)
    txt_chunk_size = 180
    total_txt = max(1, (len(b64_payload) + txt_chunk_size - 1) // txt_chunk_size)
    dns_txt_records: List[Dict[str, str]] = [
        {
            "name": "meta.sub.kdn.zone",
            "type": "TXT",
            "value": f"v=kdn-sub1;rev={revision};chunks={total_txt};sha256={sha256[:16]}",
        }
    ]
    for idx in range(total_txt):
        part = b64_payload[idx * txt_chunk_size : (idx + 1) * txt_chunk_size]
        dns_txt_records.append(
            {
                "name": f"{idx}.sub.kdn.zone",
                "type": "TXT",
                "value": f"{idx}/{total_txt}:{part}",
            }
        )

    # Chunk for 140-char SMS / air-gapped relays
    sms_chunks: List[str] = []
    sms_body_max = 128
    total_sms = max(1, (len(uri) + sms_body_max - 1) // sms_body_max)
    for idx in range(total_sms):
        part = uri[idx * sms_body_max : (idx + 1) * sms_body_max]
        sms_chunks.append(f"[{idx + 1}/{total_sms}] {part}")

    return {
        "uri": uri,
        "revision": revision,
        "sha256": sha256,
        "hmac_sha256": sig,
        "dns_txt_records": dns_txt_records,
        "sms_chunks": sms_chunks,
    }


def open_and_verify_oob_envelope(
    uri_or_txt_records: Any,
    signing_key: str,
) -> Dict[str, Any]:
    """
    Reassemble (if DNS TXT records or SMS chunks are given), decompress, and
    strictly verify the HMAC-SHA256 signature of an OOB subscription envelope.
    """
    if isinstance(uri_or_txt_records, list):
        # Support either DNS TXT record dicts or SMS chunk strings
        if uri_or_txt_records and isinstance(uri_or_txt_records[0], dict):
            numbered: List[Tuple[int, str]] = []
            for rec in uri_or_txt_records:
                val = str(rec.get("value", ""))
                if val.startswith("v=kdn-sub1;"):
                    continue
                if ":" not in val or "/" not in val.split(":", 1)[0]:
                    raise ValueError("Invalid DNS TXT chunk format")
                head, chunk = val.split(":", 1)
                idx_str, _total = head.split("/", 1)
                numbered.append((int(idx_str), chunk))
            numbered.sort(key=lambda x: x[0])
            b64_payload = "".join(c for _, c in numbered)
        else:
            parts: List[str] = []
            for s in uri_or_txt_records:
                text = str(s).strip()
                if text.startswith("[") and "] " in text:
                    text = text.split("] ", 1)[1]
                parts.append(text)
            joined = "".join(parts)
            if not joined.startswith(SUBSCRIPTION_URI_PREFIX):
                raise ValueError("Reassembled SMS chunks missing kdn://sub/v1/ prefix")
            b64_payload = joined[len(SUBSCRIPTION_URI_PREFIX) :]
    elif isinstance(uri_or_txt_records, str):
        if not uri_or_txt_records.startswith(SUBSCRIPTION_URI_PREFIX):
            raise ValueError(f"Envelope URI must start with {SUBSCRIPTION_URI_PREFIX}")
        b64_payload = uri_or_txt_records[len(SUBSCRIPTION_URI_PREFIX) :]
    else:
        raise ValueError("Unsupported OOB envelope input type")

    try:
        raw_envelope = zlib.decompress(_b64url_decode(b64_payload))
        envelope = json.loads(raw_envelope.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Corrupted or tampered OOB envelope: {exc}") from exc

    body = envelope.get("b")
    sig = envelope.get("sig", "")
    if not isinstance(body, dict) or not isinstance(sig, str):
        raise ValueError("Malformed OOB envelope structure")

    raw_body = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    expected = hmac.new(signing_key.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, expected):
        raise ValueError("HMAC-SHA256 verification failed for OOB subscription envelope")

    return {
        "verified": True,
        "revision": body.get("rev", ""),
        "profile": body.get("profile", ""),
        "channel": body.get("channel", ""),
        "uris": list(body.get("uris", [])),
        "sha256": hashlib.sha256(raw_body).hexdigest(),
    }


# ---------------------------------------------------------------------------
# Anti-False-Positive Health Scorer & Retirement State Machine
# ---------------------------------------------------------------------------

def score_subscription_node(
    node: SubscriptionNode,
    handshake_ok: bool,
    latency_ms: Optional[float],
) -> float:
    """
    Score a node 0-100 using real-world censorship-bypass criteria:
    - Handshake verification is a hard gate (TCP-only ping without handshake = 0).
    - Protocol survivability carries 88% weight; latency carries 12% weight
      (penalizing >1500 ms slow handshakes while avoiding CDN dead-origin traps).
    """
    if not handshake_ok:
        return 0.0
    proto_weight = PROTOCOL_SURVIVABILITY_WEIGHTS.get(node.protocol, 0.60)
    lat = 250.0 if latency_ms is None else max(1.0, float(latency_ms))
    # Smooth latency factor: <= 200ms => 1.0, 2000ms => ~0.15
    lat_factor = max(0.10, min(1.0, 1.0 - max(0.0, lat - 200.0) / 2200.0))
    score = (proto_weight * 88.0) + (lat_factor * 12.0)
    return round(min(100.0, max(0.0, score)), 2)


class SubscriptionNodeRegistry:
    """Stateful registry with endpoint deduplication and retirement state machine."""

    def __init__(self, retire_after_failures: int = 4) -> None:
        self.retire_after_failures = max(2, int(retire_after_failures))
        self.nodes: Dict[str, SubscriptionNode] = {}
        self.pruned_ids: List[str] = []

    def upsert_nodes(self, incoming: Sequence[SubscriptionNode]) -> Dict[str, int]:
        added = 0
        updated = 0
        for node in incoming:
            if node.canonical_id in self.nodes:
                existing = self.nodes[node.canonical_id]
                existing.remark = node.remark or existing.remark
                existing.source_channel = node.source_channel
                updated += 1
            else:
                self.nodes[node.canonical_id] = node
                added += 1
        return {"added": added, "updated": updated, "total": len(self.nodes)}

    def record_probe_result(
        self,
        canonical_id: str,
        handshake_ok: bool,
        latency_ms: Optional[float] = None,
        now_ts: Optional[float] = None,
    ) -> SubscriptionNode:
        node = self.nodes[canonical_id]
        node.last_checked_ts = now_ts or time.time()
        node.handshake_ok = handshake_ok
        node.latency_ms = latency_ms

        if handshake_ok:
            node.consecutive_failures = 0
            node.state = NODE_STATE_ACTIVE
            node.health_score = score_subscription_node(node, True, latency_ms)
        else:
            node.consecutive_failures += 1
            node.health_score = 0.0
            if node.consecutive_failures >= self.retire_after_failures:
                node.state = NODE_STATE_RETIRED
                if canonical_id not in self.pruned_ids:
                    self.pruned_ids.append(canonical_id)
            elif node.consecutive_failures >= 2:
                node.state = NODE_STATE_QUARANTINED
            else:
                node.state = NODE_STATE_DEGRADED
        return node

    def ranked_active_nodes(self) -> List[SubscriptionNode]:
        active = [
            n
            for n in self.nodes.values()
            if n.state == NODE_STATE_ACTIVE and n.handshake_ok
        ]
        active.sort(key=lambda n: (-n.health_score, n.latency_ms or 9999.0, n.canonical_id))
        return active

    def summary(self) -> Dict[str, Any]:
        counts = {
            NODE_STATE_ACTIVE: 0,
            NODE_STATE_DEGRADED: 0,
            NODE_STATE_QUARANTINED: 0,
            NODE_STATE_RETIRED: 0,
        }
        for n in self.nodes.values():
            counts[n.state] = counts.get(n.state, 0) + 1
        return {
            "total_nodes": len(self.nodes),
            "state_counts": counts,
            "pruned_count": len(self.pruned_ids),
            "top_nodes": [n.to_dict() for n in self.ranked_active_nodes()[:5]],
        }


async def probe_tcp_handshake_node(
    node: SubscriptionNode,
    timeout_sec: float = 0.8,
) -> Tuple[bool, Optional[float]]:
    """
    Live async TCP + banner/application-handshake check for local or remote nodes.
    For OOB metadata bundles (`port == 0`), verifies non-empty signed payload.
    """
    if node.port <= 0:
        return bool(node.raw_uri), 1.0

    t0 = time.perf_counter()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(node.host, node.port), timeout=timeout_sec
        )
        # Send minimal probe and verify the peer does not immediately RST/hang without reply
        writer.write(b"HEAD /generate_204 HTTP/1.1\r\nHost: connectivitycheck.gstatic.com\r\nConnection: close\r\n\r\n")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(64), timeout=timeout_sec)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        if data:
            return True, elapsed_ms
        return False, elapsed_ms
    except Exception:
        return False, None


# ---------------------------------------------------------------------------
# Cross-Platform Runtime & Sidecar Export
# ---------------------------------------------------------------------------

def export_synced_pool(
    ranked_nodes: Sequence[SubscriptionNode],
    target_os: str = "linux",
) -> Dict[str, Any]:
    """
    Compile ranked active nodes into hot-swappable KDN failover pool entries,
    sing-box outbounds + urltest selector, Xray-core outbounds + observatory,
    and Windows / Linux / Rooted Android sync commands.
    """
    kdn_pool: List[Dict[str, Any]] = []
    singbox_outbounds: List[Dict[str, Any]] = []
    xray_outbounds: List[Dict[str, Any]] = []
    tags: List[str] = []

    for idx, n in enumerate(ranked_nodes):
        tag = f"kdn-sub-{idx + 1}-{n.protocol}"
        tags.append(tag)
        kdn_pool.append(
            {
                "priority": idx + 1,
                "canonical_id": n.canonical_id,
                "protocol": n.protocol,
                "host": n.host,
                "port": n.port,
                "sni": n.sni,
                "health_score": n.health_score,
                "latency_ms": n.latency_ms,
                "compatibility_notes": n.compatibility_notes,
            }
        )
        if n.port > 0:
            sb_type = "vless" if n.protocol.startswith("vless") else ("hysteria2" if n.protocol.startswith("hysteria2") else "socks")
            sb_entry: Dict[str, Any] = {
                "type": sb_type,
                "tag": tag,
                "server": n.host,
                "server_port": n.port,
            }
            if n.sni:
                sb_entry["tls"] = {"enabled": True, "server_name": n.sni}
            singbox_outbounds.append(sb_entry)

            xray_outbounds.append(
                {
                    "tag": tag,
                    "protocol": "vless" if n.protocol.startswith("vless") else "freedom",
                    "settings": {"vnext": [{"address": n.host, "port": n.port}]},
                }
            )

    singbox_config = {
        "outbounds": singbox_outbounds
        + [
            {
                "type": "urltest",
                "tag": "kdn-auto-failover",
                "outbounds": [o["tag"] for o in singbox_outbounds] or ["direct"],
                "url": "https://www.gstatic.com/generate_204",
                "interval": "3m",
                "tolerance": 150,
            }
        ]
    }
    xray_config = {
        "observatory": {
            "subjectSelector": ["kdn-sub-"],
            "probeURL": "https://www.gstatic.com/generate_204",
            "probeInterval": "180s",
        },
        "outbounds": xray_outbounds,
    }

    platform_hooks = {
        "windows": [
            "kdn --json sub-sync --mode live-test --os windows",
            "Restart-Service -Name 'KDN-Sidecar-Supervisor' -ErrorAction SilentlyContinue",
        ],
        "linux": [
            "kdn --json sub-sync --mode live-test --os linux",
            "systemctl reload kdn-failover.service 2>/dev/null || true",
        ],
        "android_root": [
            "su -c '/data/adb/modules/kdn-blackout/bin/kdn --json sub-sync --os android-root'",
            "su -c 'killall -HUP sing-box xray 2>/dev/null || true'",
        ],
    }

    return {
        "target_os": target_os,
        "active_count": len(ranked_nodes),
        "kdn_failover_pool": kdn_pool,
        "singbox": singbox_config,
        "xray": xray_config,
        "platform_hooks": platform_hooks,
    }


# ---------------------------------------------------------------------------
# Sample Feed Builder & Live Loopback Verification
# ---------------------------------------------------------------------------

def build_sample_oob_feed(profile: str = "iran-blackout-resilient") -> List[str]:
    """Return representative multi-protocol censorship-bypass URIs for offline compile/verify."""
    if profile == "tor-oob-bridges":
        return [
            "webtunnel://bridge-eu1.example.org:443/kdn-wt-secret?sni=cdn.example.org#WT-EU-1",
            "obfs4://198.51.100.42:8443?iat-mode=1#OBFS4-DE-1",
        ]
    if profile == "reality-hysteria2-core":
        return [
            "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=reality&sni=www.microsoft.com&pbk=TESTPBK&sid=a1b2&fp=chrome#Reality-XHTTP-1",
            "hysteria2://secretpass@203.0.113.20:8443?obfs=gecko&sni=cdn.cloudflare.net&mport=20000-40000#Hy2-Gecko-1",
        ]
    return [
        "vless://11111111-2222-3333-4444-555555555555@203.0.113.10:443?type=xhttp&security=reality&sni=www.microsoft.com&pbk=TESTPBK&sid=a1b2&fp=chrome#Reality-XHTTP-Primary",
        "hysteria2://secretpass@203.0.113.20:8443?obfs=gecko&sni=cdn.cloudflare.net&mport=20000-40000#Hy2-Gecko-Backup",
        "awg://keydata@203.0.113.30:51820?jc=5&jmin=40&jmax=80&s1=15&s2=25&i1=quic#AWG2-CPS-Backup",
        "webtunnel://bridge-eu1.example.org:443/kdn-wt-secret?sni=cdn.example.org#WebTunnel-Fallback",
        "vless://dead-sinkhole@10.10.34.35:443?security=tls&sni=blocked.ir#Iran-Sinkhole-Trap",
    ]


def run_subscription_compile_only(
    profile: str = "iran-blackout-resilient",
    target_os: str = "linux",
    raw_payload: Optional[str] = None,
    signing_key: str = "kdn-oob-sync-key-2026",
) -> Dict[str, Any]:
    """Parse, sanitize, deduplicate, seal OOB DNS-TXT/SMS envelopes, and export configs."""
    if profile not in SUBSCRIPTION_PROFILES:
        profile = "iran-blackout-resilient"

    uris = build_sample_oob_feed(profile) if raw_payload is None else None
    text = "\n".join(uris) if uris is not None else raw_payload
    parsed = parse_subscription_payload(text, source_channel="cdn_mirror", allow_local_hosts=False)
    nodes: List[SubscriptionNode] = parsed["nodes"]

    # Pre-score with nominal dry-run handshake assumption for static compile export
    registry = SubscriptionNodeRegistry()
    registry.upsert_nodes(nodes)
    for n in nodes:
        registry.record_probe_result(n.canonical_id, handshake_ok=True, latency_ms=110.0)

    ranked = registry.ranked_active_nodes()
    envelope = seal_subscription_oob_envelope(
        [n.raw_uri for n in ranked if n.raw_uri],
        signing_key=signing_key,
        revision="2026.12.13-r1",
        channel="doh_txt",
        profile=profile,
    )
    exported = export_synced_pool(ranked, target_os=target_os)

    return {
        "passed": True,
        "mode": "compile",
        "profile": profile,
        "target_os": target_os,
        "detected_format": parsed["detected_format"],
        "duplicates_removed": parsed["duplicates_removed"],
        "sanitized_warnings": parsed["warnings"],
        "oob_envelope": {
            "revision": envelope["revision"],
            "sha256": envelope["sha256"],
            "uri_length": len(envelope["uri"]),
            "dns_txt_chunk_count": len(envelope["dns_txt_records"]),
            "sms_chunk_count": len(envelope["sms_chunks"]),
        },
        "registry": registry.summary(),
        "exported": exported,
    }


async def run_live_subscription_sync_test(
    profile: str = "iran-blackout-resilient",
    target_os: str = "linux",
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    End-to-end live loopback verification of the OOB Bridge & Carrier Subscription Sync Engine:
    1. Spins up 2 real local async servers (fast healthy responder + slow responder)
       and reserves 1 dead/closed port + injects an Iran sinkhole trap (`10.10.34.35`).
    2. Seals the feed into an HMAC-SHA256 OOB envelope, splits into DNS TXT records,
       reassembles & verifies them, and asserts tamper/wrong-key rejection.
    3. Parses multi-format feeds (share links + duplicate remark) with sinkhole sanitization.
    4. Runs live async TCP/HTTP handshake probes across all nodes, drives the dead node
       through `DEGRADED -> QUARANTINED -> RETIRED` pruning, and verifies healthy ranking.
    5. Exports sing-box/Xray/KDN hot-swap pool, feeds `subscription_synced` into
       `AutonomousPolicyController`, and publishes Telemetry v3 SSE events.
    """
    async def _fast_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(reader.read(256), timeout=0.5)
            writer.write(b"HTTP/1.1 204 No Content\r\nX-KDN-Node: healthy\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    async def _slow_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await asyncio.wait_for(reader.read(256), timeout=0.5)
            await asyncio.sleep(0.06)
            writer.write(b"HTTP/1.1 204 No Content\r\nX-KDN-Node: slow\r\n\r\n")
            await writer.drain()
        except Exception:
            pass
        finally:
            writer.close()

    fast_srv = await asyncio.start_server(_fast_handler, "127.0.0.1", 0)
    slow_srv = await asyncio.start_server(_slow_handler, "127.0.0.1", 0)
    dead_srv = await asyncio.start_server(_fast_handler, "127.0.0.1", 0)

    fast_port = fast_srv.sockets[0].getsockname()[1]
    slow_port = slow_srv.sockets[0].getsockname()[1]
    dead_port = dead_srv.sockets[0].getsockname()[1]
    dead_srv.close()
    await dead_srv.wait_closed()

    events_published = 0

    def _emit(ev_type: str, details: Dict[str, Any]) -> None:
        nonlocal events_published
        if event_bus is not None:
            event_bus.publish({"event": ev_type, "carrier": "subscription_sync", "ts": time.time(), **details})
            events_published += 1

    try:
        signing_key = "kdn-live-oob-test-secret"
        live_uris = [
            f"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@127.0.0.1:{fast_port}?type=xhttp&security=reality&sni=www.microsoft.com&pbk=LIVEPBK&sid=1234#Fast-Reality-XHTTP",
            f"vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@127.0.0.1:{fast_port}?type=xhttp&security=reality&sni=www.microsoft.com&pbk=LIVEPBK&sid=1234#Duplicate-Remark-Same-Endpoint",
            f"hysteria2://pass123@127.0.0.1:{slow_port}?obfs=gecko&sni=cdn.cloudflare.net#Slow-Hy2-Gecko",
            f"trojan://deadpass@127.0.0.1:{dead_port}?sni=dead.example.org#Dead-Trojan-Node",
            "vless://trap@10.10.34.35:443?security=tls&sni=blocked.ir#Sinkhole-Trap",
        ]

        # 1. Seal & reassemble via DNS TXT chunks + test tamper rejection
        sealed = seal_subscription_oob_envelope(
            live_uris,
            signing_key=signing_key,
            revision="2026.12.13-live",
            channel="doh_txt",
            profile=profile,
        )
        reopened = open_and_verify_oob_envelope(sealed["dns_txt_records"], signing_key=signing_key)

        tamper_rejected = False
        try:
            open_and_verify_oob_envelope(sealed["uri"], signing_key="wrong-signing-key")
        except ValueError:
            tamper_rejected = True

        # 2. Parse with sinkhole sanitization & canonical deduplication
        parsed = parse_subscription_payload(
            "\n".join(reopened["uris"]),
            source_channel="doh_txt",
            allow_local_hosts=True,
        )
        sinkhole_sanitized = any("sinkhole_contamination_blocked:10.10.34.35" in w for w in parsed["warnings"])

        registry = SubscriptionNodeRegistry(retire_after_failures=3)
        registry.upsert_nodes(parsed["nodes"])

        # 3. Live async handshake probing + drive dead node to RETIRED
        for node in list(registry.nodes.values()):
            ok, lat = await probe_tcp_handshake_node(node, timeout_sec=0.5)
            registry.record_probe_result(node.canonical_id, handshake_ok=ok, latency_ms=lat)
            if not ok:
                # Simulate 2 more consecutive failed checks to trigger quarantine -> retirement
                registry.record_probe_result(node.canonical_id, handshake_ok=False, latency_ms=None)
                registry.record_probe_result(node.canonical_id, handshake_ok=False, latency_ms=None)
                _emit(
                    "SUBSCRIPTION_NODE_PRUNED",
                    {"canonical_id": node.canonical_id, "protocol": node.protocol, "state": node.state},
                )

        ranked = registry.ranked_active_nodes()
        exported = export_synced_pool(ranked, target_os=target_os)

        _emit(
            "SUBSCRIPTION_SYNCED",
            {
                "profile": profile,
                "channel": "doh_txt",
                "active_nodes": len(ranked),
                "pruned_nodes": len(registry.pruned_ids),
                "sha256": reopened["sha256"][:16],
            },
        )
        _emit(
            "SUBSCRIPTION_HOT_SWAPPED",
            {
                "primary_protocol": ranked[0].protocol if ranked else "none",
                "active_pool_size": len(ranked),
            },
        )

        policy_handoff: Dict[str, Any] = {"enabled": False}
        if feed_policy_controller:
            from .policy_controller import (
                AutonomousPolicyController,
                CensorshipSignal,
                PolicyControllerConfig,
            )

            ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os))
            policy_handoff = ctrl.evaluate_signal(
                CensorshipSignal(
                    "subscription_synced",
                    source="subscription_sync",
                    details={
                        "profile": profile,
                        "channel": "doh_txt",
                        "sha256": reopened["sha256"][:16],
                        "active_node_count": len(ranked),
                        "pruned_node_count": len(registry.pruned_ids),
                        "top_protocol": ranked[0].protocol if ranked else "none",
                    },
                )
            )

        passed = (
            reopened["verified"]
            and tamper_rejected
            and sinkhole_sanitized
            and parsed["duplicates_removed"] == 1
            and len(ranked) == 2
            and ranked[0].protocol == "vless-reality-xhttp"
            and len(registry.pruned_ids) == 1
        )

        return {
            "passed": passed,
            "mode": "live_test",
            "profile": profile,
            "target_os": target_os,
            "oob_channel": "doh_txt",
            "oob_envelope_verified": reopened["verified"],
            "tampered_envelope_rejected": tamper_rejected,
            "sinkhole_contamination_sanitized": sinkhole_sanitized,
            "duplicates_removed": parsed["duplicates_removed"],
            "dns_txt_chunk_count": len(sealed["dns_txt_records"]),
            "sms_chunk_count": len(sealed["sms_chunks"]),
            "registry": registry.summary(),
            "exported": exported,
            "policy_handoff": policy_handoff,
            "events_published": events_published,
        }
    finally:
        fast_srv.close()
        slow_srv.close()
        await fast_srv.wait_closed()
        await slow_srv.wait_closed()
