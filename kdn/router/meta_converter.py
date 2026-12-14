"""
Project KDN v2.47.0 — Unified Share-Link & Multi-Core Config Meta-Converter
(`kdn.router.meta_converter`)
===========================================================================

Unifies multi-protocol URI parsing, deduplication, Iran NIN sinkhole filtering,
and cross-core config synthesis inspired by WhiteVPN, Freedom-Guard, MahsaNG,
BegzarApp, xray-knife, FlClash, v2rayN, and Karing.

Supported Input Formats (10 URI Schemes + 3 Structured Core Formats):
  1. `vless://` (TLS, REALITY pbk/sid/spx, WS/XHTTP/gRPC, fragment params)
  2. `vmess://` (standard Base64 JSON v2rayN format)
  3. `trojan://` (TLS/REALITY, WS/gRPC, SNI)
  4. `ss://` (SIP002 Base64 userinfo + legacy Base64 + plugin options)
  5. `hy2://` & `hysteria2://` (Salamander obfs, SNI, mport port hopping)
  6. `awg://` (AmneziaWG 2.0/3.1 Jc/Jmin/Jmax/S1/S2/H1-H4/I1)
  7. `slipnet://` (SlipNet/SlipGate multi-tunnel DNS URI)
  8. `kdn-p2p://` (NATProxy P2P WebRTC/UPnP share code)
  9. `nipovpn://` (NipoVPN Base64 JSON share envelope)
 10. Base64-encoded subscription blobs + Xray-core JSON, sing-box JSON, Clash/Mihomo YAML.

Supported Output Targets:
  - Xray-core JSON (with optional SIMORGH/BPB `fragment` sockopt dialer + `iran.dat` routing)
  - sing-box 1.12+ JSON (with `urltest` auto-selector + `tls.fragment` / `utls`)
  - Clash / Mihomo YAML (with `proxies:` + `url-test` group)
  - Sanitized canonical URI list
"""

from __future__ import annotations

import base64
import json
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Tuple

import yaml


IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})


def _b64_decode_lenient(data: str) -> bytes:
    cleaned = data.strip().replace("-", "+").replace("_", "/")
    pad = (-len(cleaned)) % 4
    return base64.b64decode(cleaned + ("=" * pad))


def _b64_encode_urlsafe(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


@dataclass
class CanonicalProxyNode:
    scheme: str
    tag: str
    host: str
    port: int
    credential: str = ""
    security: str = "tls"
    sni: str = ""
    transport: str = "tcp"
    path: str = "/"
    alpn: List[str] = field(default_factory=list)
    fingerprint: str = "chrome"
    fragment: Optional[Dict[str, str]] = None
    extra: Dict[str, Any] = field(default_factory=dict)

    def dedup_key(self) -> Tuple[str, str, int, str, str]:
        return (
            self.scheme.lower(),
            self.host.lower(),
            int(self.port),
            self.transport.lower(),
            self.credential[:16],
        )

    def to_uri(self) -> str:
        tag_q = urllib.parse.quote(self.tag or f"{self.scheme}-{self.host}")
        s = self.scheme.lower()
        if s == "vless":
            params = {
                "encryption": "none",
                "security": self.security or "tls",
                "type": self.transport or "tcp",
            }
            if self.sni:
                params["sni"] = self.sni
            if self.fingerprint:
                params["fp"] = self.fingerprint
            if self.path and self.transport in ("ws", "xhttp", "httpupgrade", "grpc"):
                params["path" if self.transport != "grpc" else "serviceName"] = self.path
            if self.alpn:
                params["alpn"] = ",".join(self.alpn)
            for k in ("pbk", "sid", "spx", "flow", "host"):
                if k in self.extra and self.extra[k]:
                    params[k] = str(self.extra[k])
            qs = urllib.parse.urlencode(params)
            return f"vless://{self.credential}@{self.host}:{self.port}?{qs}#{tag_q}"

        if s == "vmess":
            payload = {
                "v": "2",
                "ps": self.tag,
                "add": self.host,
                "port": str(self.port),
                "id": self.credential,
                "aid": "0",
                "net": self.transport or "ws",
                "type": "none",
                "host": self.extra.get("host", self.sni),
                "path": self.path or "/",
                "tls": "tls" if self.security == "tls" else "",
                "sni": self.sni,
            }
            encoded = base64.b64encode(json.dumps(payload, separators=(",", ":")).encode("utf-8")).decode("ascii")
            return f"vmess://{encoded}"

        if s == "trojan":
            params = {"security": self.security or "tls", "type": self.transport or "tcp"}
            if self.sni:
                params["sni"] = self.sni
            if self.path and self.transport != "tcp":
                params["path"] = self.path
            qs = urllib.parse.urlencode(params)
            return f"trojan://{urllib.parse.quote(self.credential)}@{self.host}:{self.port}?{qs}#{tag_q}"

        if s == "ss":
            method = self.extra.get("method", "chacha20-ietf-poly1305")
            userinfo = _b64_encode_urlsafe(f"{method}:{self.credential}".encode("utf-8"))
            return f"ss://{userinfo}@{self.host}:{self.port}#{tag_q}"

        if s in ("hy2", "hysteria2"):
            params = {}
            if self.sni:
                params["sni"] = self.sni
            if self.extra.get("obfs"):
                params["obfs"] = str(self.extra["obfs"])
                params["obfs-password"] = str(self.extra.get("obfs_password", ""))
            if self.extra.get("mport"):
                params["mport"] = str(self.extra["mport"])
            qs = urllib.parse.urlencode(params)
            return f"hy2://{urllib.parse.quote(self.credential)}@{self.host}:{self.port}" + (f"?{qs}" if qs else "") + f"#{tag_q}"

        if s == "awg":
            params = {k: str(v) for k, v in self.extra.items() if v is not None}
            qs = urllib.parse.urlencode(params)
            return f"awg://{urllib.parse.quote(self.credential)}@{self.host}:{self.port}?{qs}#{tag_q}"

        if s == "slipnet":
            payload = {
                "domain": self.host,
                "port": self.port,
                "tunnel": self.transport or "vaydns",
                "tag": self.tag,
                **self.extra,
            }
            return "slipnet://" + _b64_encode_urlsafe(json.dumps(payload, separators=(",", ":")).encode("utf-8"))

        if s == "kdn-p2p":
            payload = {
                "peer_id": self.credential,
                "host": self.host,
                "port": self.port,
                "tag": self.tag,
                **self.extra,
            }
            return "kdn-p2p://" + _b64_encode_urlsafe(json.dumps(payload, separators=(",", ":")).encode("utf-8"))

        if s == "nipovpn":
            payload = {
                "host": self.host,
                "port": self.port,
                "uuid": self.credential,
                "sni": self.sni,
                "transport": self.transport,
                "tag": self.tag,
                **self.extra,
            }
            return "nipovpn://" + _b64_encode_urlsafe(json.dumps(payload, separators=(",", ":")).encode("utf-8"))

        return f"{s}://{self.host}:{self.port}#{tag_q}"


def parse_proxy_uri(uri: str) -> Optional[CanonicalProxyNode]:
    line = uri.strip()
    if not line or "://" not in line:
        return None
    scheme = line.split("://", 1)[0].lower()

    if scheme == "vmess":
        raw = line[len("vmess://"):].strip()
        try:
            obj = json.loads(_b64_decode_lenient(raw).decode("utf-8"))
        except Exception:
            return None
        return CanonicalProxyNode(
            scheme="vmess",
            tag=str(obj.get("ps") or f"vmess-{obj.get('add', 'unknown')}"),
            host=str(obj.get("add", "")),
            port=int(obj.get("port", 443)),
            credential=str(obj.get("id", "")),
            security="tls" if str(obj.get("tls", "")).lower() == "tls" else "none",
            sni=str(obj.get("sni") or obj.get("host") or ""),
            transport=str(obj.get("net") or "ws"),
            path=str(obj.get("path") or "/"),
            extra={"host": str(obj.get("host") or ""), "aid": int(obj.get("aid", 0))},
        )

    if scheme in ("slipnet", "kdn-p2p", "nipovpn"):
        raw = line.split("://", 1)[1].split("#", 1)[0].strip()
        try:
            obj = json.loads(_b64_decode_lenient(raw).decode("utf-8"))
        except Exception:
            return None
        if scheme == "slipnet":
            return CanonicalProxyNode(
                scheme="slipnet",
                tag=str(obj.get("tag") or obj.get("domain") or "slipnet-dns"),
                host=str(obj.get("domain") or obj.get("host") or "v.kdn.local"),
                port=int(obj.get("port", 53)),
                credential=str(obj.get("pubkey", "")),
                security="noise",
                transport=str(obj.get("tunnel") or "vaydns"),
                extra={k: v for k, v in obj.items() if k not in ("domain", "host", "port", "tunnel", "tag")},
            )
        if scheme == "kdn-p2p":
            return CanonicalProxyNode(
                scheme="kdn-p2p",
                tag=str(obj.get("tag") or obj.get("peer_id") or "kdn-p2p-peer"),
                host=str(obj.get("host") or obj.get("public_endpoint", "127.0.0.1:443").split(":")[0]),
                port=int(obj.get("port") or (obj.get("public_endpoint", ":443").split(":")[-1])),
                credential=str(obj.get("peer_id") or ""),
                security="dtls",
                transport=str(obj.get("nat_method") or "webrtc-holepunch"),
                extra={k: v for k, v in obj.items() if k not in ("host", "port", "peer_id", "tag")},
            )
        return CanonicalProxyNode(
            scheme="nipovpn",
            tag=str(obj.get("tag") or f"nipo-{obj.get('host', 'edge')}"),
            host=str(obj.get("host") or obj.get("add") or ""),
            port=int(obj.get("port", 443)),
            credential=str(obj.get("uuid") or obj.get("id") or ""),
            security=str(obj.get("security") or "tls"),
            sni=str(obj.get("sni") or ""),
            transport=str(obj.get("transport") or "ws"),
            path=str(obj.get("path") or "/"),
            extra={k: v for k, v in obj.items() if k not in ("host", "port", "uuid", "sni", "transport", "path", "tag")},
        )

    parsed = urllib.parse.urlparse(line)
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(parsed.query).items() if v}
    tag = urllib.parse.unquote(parsed.fragment) if parsed.fragment else f"{scheme}-{parsed.hostname or 'node'}"

    if scheme == "ss":
        host = parsed.hostname or ""
        port = parsed.port or 8388
        method = "chacha20-ietf-poly1305"
        password = ""
        if parsed.username and not parsed.password:
            try:
                decoded = _b64_decode_lenient(parsed.username).decode("utf-8")
                if ":" in decoded:
                    method, password = decoded.split(":", 1)
            except Exception:
                password = parsed.username
        elif parsed.username and parsed.password:
            method = urllib.parse.unquote(parsed.username)
            password = urllib.parse.unquote(parsed.password)
        else:
            # Legacy ss://<base64(method:pass@host:port)>
            raw = line[len("ss://"):].split("#", 1)[0]
            try:
                decoded = _b64_decode_lenient(raw).decode("utf-8")
                creds, hp = decoded.rsplit("@", 1)
                method, password = creds.split(":", 1)
                host, port_s = hp.rsplit(":", 1)
                port = int(port_s)
            except Exception:
                return None
        return CanonicalProxyNode(
            scheme="ss",
            tag=tag,
            host=host,
            port=port,
            credential=password,
            security="aead",
            transport="tcp",
            extra={"method": method},
        )

    if scheme in ("vless", "trojan", "hy2", "hysteria2", "awg"):
        host = parsed.hostname or ""
        if not host:
            return None
        port = parsed.port or (443 if scheme in ("vless", "trojan", "hy2", "hysteria2") else 51820)
        cred = urllib.parse.unquote(parsed.username or "")
        alpn = [a.strip() for a in qs.get("alpn", "").split(",") if a.strip()]
        norm_scheme = "hy2" if scheme in ("hy2", "hysteria2") else scheme
        extra: Dict[str, Any] = {}
        for k in ("pbk", "sid", "spx", "flow", "host", "obfs", "obfs-password", "mport", "jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4", "i1"):
            if k in qs:
                extra[k.replace("-", "_")] = qs[k]
        return CanonicalProxyNode(
            scheme=norm_scheme,
            tag=tag,
            host=host,
            port=port,
            credential=cred,
            security=qs.get("security", "tls" if norm_scheme != "awg" else "noise-awg"),
            sni=qs.get("sni", qs.get("peer", "")),
            transport=qs.get("type", "udp" if norm_scheme in ("hy2", "awg") else "tcp"),
            path=qs.get("path", qs.get("serviceName", "/")),
            alpn=alpn,
            fingerprint=qs.get("fp", "chrome"),
            extra=extra,
        )

    return None


def parse_structured_or_text_bundle(source_text: str) -> Tuple[List[CanonicalProxyNode], Dict[str, Any]]:
    """
    Auto-detect and parse raw share links, Base64 subscription blobs,
    Xray-core JSON, sing-box JSON, or Clash/Mihomo YAML.
    Automatically strips Iran `10.10.34.34-36` sinkhole endpoints and deduplicates.
    """
    text = source_text.strip()
    nodes: List[CanonicalProxyNode] = []
    detected_format = "uri_list"
    sinkhole_dropped = 0

    # Try JSON first (Xray-core or sing-box)
    if text.startswith("{"):
        try:
            doc = json.loads(text)
            if isinstance(doc, dict) and "outbounds" in doc:
                detected_format = "sing-box_json" if any("type" in ob for ob in doc["outbounds"]) else "xray_json"
                for ob in doc.get("outbounds", []):
                    ob_type = str(ob.get("type") or ob.get("protocol") or "").lower()
                    if ob_type in ("direct", "block", "blackhole", "dns", "selector", "urltest", "freedom"):
                        continue
                    if "server" in ob:  # sing-box format
                        tls = ob.get("tls") or {}
                        transport = ob.get("transport") or {}
                        nodes.append(
                            CanonicalProxyNode(
                                scheme="hy2" if ob_type == "hysteria2" else ("ss" if ob_type == "shadowsocks" else ob_type),
                                tag=str(ob.get("tag") or f"{ob_type}-{ob.get('server')}"),
                                host=str(ob.get("server", "")),
                                port=int(ob.get("server_port", 443)),
                                credential=str(ob.get("uuid") or ob.get("password") or ""),
                                security="reality" if (tls.get("reality") or {}).get("enabled") else ("tls" if tls.get("enabled") else "none"),
                                sni=str(tls.get("server_name") or ""),
                                transport=str(transport.get("type") or "tcp"),
                                path=str(transport.get("path") or "/"),
                                extra={"method": ob.get("method", "chacha20-ietf-poly1305")},
                            )
                        )
                    elif "settings" in ob:  # Xray-core format
                        vnext = (ob.get("settings") or {}).get("vnext") or []
                        servers = (ob.get("settings") or {}).get("servers") or []
                        sset = ob.get("streamSettings") or {}
                        tls_s = sset.get("tlsSettings") or sset.get("realitySettings") or {}
                        for v in vnext:
                            u = (v.get("users") or [{}])[0]
                            nodes.append(
                                CanonicalProxyNode(
                                    scheme=ob_type,
                                    tag=str(ob.get("tag") or f"{ob_type}-{v.get('address')}"),
                                    host=str(v.get("address", "")),
                                    port=int(v.get("port", 443)),
                                    credential=str(u.get("id", "")),
                                    security=str(sset.get("security") or "tls"),
                                    sni=str(tls_s.get("serverName") or ""),
                                    transport=str(sset.get("network") or "tcp"),
                                    path=str((sset.get("wsSettings") or sset.get("xhttpSettings") or {}).get("path") or "/"),
                                )
                            )
                        for sv in servers:
                            nodes.append(
                                CanonicalProxyNode(
                                    scheme="ss" if ob_type == "shadowsocks" else ob_type,
                                    tag=str(ob.get("tag") or f"{ob_type}-{sv.get('address')}"),
                                    host=str(sv.get("address", "")),
                                    port=int(sv.get("port", 443)),
                                    credential=str(sv.get("password") or ""),
                                    security=str(sset.get("security") or "tls"),
                                    sni=str(tls_s.get("serverName") or ""),
                                    transport=str(sset.get("network") or "tcp"),
                                    extra={"method": sv.get("method", "chacha20-ietf-poly1305")},
                                )
                            )
        except Exception:
            pass

    # Try Clash/Mihomo YAML
    if not nodes and ("proxies:" in text):
        try:
            doc = yaml.safe_load(text)
            if isinstance(doc, dict) and isinstance(doc.get("proxies"), list):
                detected_format = "clash_mihomo_yaml"
                for p in doc["proxies"]:
                    ptype = str(p.get("type", "")).lower()
                    if not ptype or not p.get("server"):
                        continue
                    nodes.append(
                        CanonicalProxyNode(
                            scheme="hy2" if ptype == "hysteria2" else ptype,
                            tag=str(p.get("name") or f"{ptype}-{p.get('server')}"),
                            host=str(p.get("server", "")),
                            port=int(p.get("port", 443)),
                            credential=str(p.get("uuid") or p.get("password") or ""),
                            security="tls" if p.get("tls", True) else "none",
                            sni=str(p.get("servername") or p.get("sni") or ""),
                            transport=str(p.get("network") or "tcp"),
                            path=str((p.get("ws-opts") or {}).get("path") or "/"),
                            extra={"method": p.get("cipher", "chacha20-ietf-poly1305")},
                        )
                    )
        except Exception:
            pass

    # Try Base64 subscription blob or raw line-delimited URIs
    if not nodes:
        candidate_text = text
        if "://" not in text and "\n" not in text and len(text) > 16:
            try:
                decoded = _b64_decode_lenient(text).decode("utf-8", errors="ignore")
                if "://" in decoded:
                    candidate_text = decoded
                    detected_format = "base64_subscription"
            except Exception:
                pass
        for raw_line in candidate_text.splitlines():
            node = parse_proxy_uri(raw_line)
            if node is not None:
                nodes.append(node)

    # Filter Iran sinkholes & deduplicate
    seen = set()
    clean_nodes: List[CanonicalProxyNode] = []
    for n in nodes:
        if n.host.strip() in IRAN_SINKHOLE_IPS:
            sinkhole_dropped += 1
            continue
        dk = n.dedup_key()
        if dk in seen:
            continue
        seen.add(dk)
        clean_nodes.append(n)

    stats = {
        "detected_format": detected_format,
        "parsed_total": len(nodes),
        "sinkhole_dropped": sinkhole_dropped,
        "deduplicated_count": len(clean_nodes),
        "schemes": sorted({n.scheme for n in clean_nodes}),
    }
    return clean_nodes, stats


def export_to_xray_json(
    nodes: List[CanonicalProxyNode],
    inject_fragment: bool = True,
    fragment_length: str = "10-20",
    fragment_interval: str = "10-20",
) -> Dict[str, Any]:
    outbounds: List[Dict[str, Any]] = []
    for idx, n in enumerate(nodes):
        if n.scheme not in ("vless", "vmess", "trojan", "ss"):
            continue
        tag = f"proxy-{idx}-{n.scheme}"
        stream: Dict[str, Any] = {
            "network": n.transport if n.transport in ("tcp", "ws", "xhttp", "grpc", "httpupgrade") else "tcp",
            "security": n.security if n.security in ("tls", "reality", "none") else "tls",
        }
        if stream["security"] == "tls":
            stream["tlsSettings"] = {
                "serverName": n.sni or n.host,
                "fingerprint": n.fingerprint or "chrome",
                "alpn": n.alpn or ["h2", "http/1.1"],
            }
        elif stream["security"] == "reality":
            stream["realitySettings"] = {
                "serverName": n.sni or n.host,
                "fingerprint": n.fingerprint or "chrome",
                "publicKey": n.extra.get("pbk", ""),
                "shortId": n.extra.get("sid", ""),
            }
        if stream["network"] == "ws":
            stream["wsSettings"] = {"path": n.path or "/", "headers": {"Host": n.extra.get("host") or n.sni or n.host}}
        elif stream["network"] == "xhttp":
            stream["xhttpSettings"] = {"path": n.path or "/", "host": n.extra.get("host") or n.sni or n.host}
        if inject_fragment:
            stream["sockopt"] = {"dialerProxy": "kdn-fragment", "tcpKeepAliveIdle": 100}

        if n.scheme in ("vless", "vmess"):
            user: Dict[str, Any] = {"id": n.credential}
            if n.scheme == "vless":
                user["encryption"] = "none"
            outbounds.append({
                "tag": tag,
                "protocol": n.scheme,
                "settings": {"vnext": [{"address": n.host, "port": n.port, "users": [user]}]},
                "streamSettings": stream,
            })
        elif n.scheme == "trojan":
            outbounds.append({
                "tag": tag,
                "protocol": "trojan",
                "settings": {"servers": [{"address": n.host, "port": n.port, "password": n.credential}]},
                "streamSettings": stream,
            })
        elif n.scheme == "ss":
            outbounds.append({
                "tag": tag,
                "protocol": "shadowsocks",
                "settings": {"servers": [{"address": n.host, "port": n.port, "method": n.extra.get("method", "chacha20-ietf-poly1305"), "password": n.credential}]},
                "streamSettings": stream,
            })

    if inject_fragment:
        outbounds.append({
            "tag": "kdn-fragment",
            "protocol": "freedom",
            "settings": {
                "domainStrategy": "UseIP",
                "fragment": {"packets": "tlshello", "length": fragment_length, "interval": fragment_interval},
            },
            "streamSettings": {"sockopt": {"tcpNoDelay": True}},
        })
    outbounds.append({"tag": "direct", "protocol": "freedom"})
    outbounds.append({"tag": "block", "protocol": "blackhole"})
    return {
        "inbounds": [{"tag": "socks-in", "port": 10808, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": True}}],
        "outbounds": outbounds,
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [{"type": "field", "domain": ["geosite:category-ir"], "outboundTag": "direct"}],
        },
    }


def export_to_singbox_json(nodes: List[CanonicalProxyNode], inject_fragment: bool = True) -> Dict[str, Any]:
    outbounds: List[Dict[str, Any]] = []
    proxy_tags: List[str] = []
    for idx, n in enumerate(nodes):
        if n.scheme not in ("vless", "vmess", "trojan", "ss", "hy2"):
            continue
        tag = f"sb-{idx}-{n.scheme}"
        proxy_tags.append(tag)
        sb_type = {"hy2": "hysteria2", "ss": "shadowsocks"}.get(n.scheme, n.scheme)
        entry: Dict[str, Any] = {"type": sb_type, "tag": tag, "server": n.host, "server_port": n.port}
        if sb_type in ("vless", "vmess"):
            entry["uuid"] = n.credential
        else:
            entry["password"] = n.credential
        if sb_type == "shadowsocks":
            entry["method"] = n.extra.get("method", "chacha20-ietf-poly1305")
        if sb_type != "shadowsocks" and n.security != "none":
            tls_obj: Dict[str, Any] = {
                "enabled": True,
                "server_name": n.sni or n.host,
                "utls": {"enabled": True, "fingerprint": n.fingerprint or "chrome"},
            }
            if inject_fragment and sb_type != "hysteria2":
                tls_obj["fragment"] = True
            entry["tls"] = tls_obj
        if n.transport == "ws" and sb_type in ("vless", "vmess", "trojan"):
            entry["transport"] = {"type": "ws", "path": n.path or "/", "headers": {"Host": n.extra.get("host") or n.sni or n.host}}
        outbounds.append(entry)

    header_outbounds: List[Dict[str, Any]] = []
    if proxy_tags:
        header_outbounds.append({
            "type": "urltest",
            "tag": "kdn-auto",
            "outbounds": proxy_tags,
            "url": "https://www.gstatic.com/generate_204",
            "interval": "3m",
            "tolerance": 50,
        })
    return {
        "inbounds": [{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 10808}],
        "outbounds": header_outbounds + outbounds + [{"type": "direct", "tag": "direct"}, {"type": "block", "tag": "block"}],
    }


def export_to_clash_mihomo_yaml(nodes: List[CanonicalProxyNode]) -> str:
    proxies: List[Dict[str, Any]] = []
    names: List[str] = []
    for idx, n in enumerate(nodes):
        if n.scheme not in ("vless", "vmess", "trojan", "ss", "hy2"):
            continue
        name = f"kdn-{idx}-{n.scheme}"
        names.append(name)
        entry: Dict[str, Any] = {
            "name": name,
            "type": "hysteria2" if n.scheme == "hy2" else n.scheme,
            "server": n.host,
            "port": n.port,
            "udp": True,
        }
        if n.scheme in ("vless", "vmess"):
            entry["uuid"] = n.credential
            if n.scheme == "vmess":
                entry["alterId"] = 0
                entry["cipher"] = "auto"
        elif n.scheme == "ss":
            entry["cipher"] = n.extra.get("method", "chacha20-ietf-poly1305")
            entry["password"] = n.credential
        else:
            entry["password"] = n.credential
        if n.sni:
            entry["servername" if n.scheme != "trojan" else "sni"] = n.sni
        if n.security == "tls" and n.scheme in ("vless", "vmess"):
            entry["tls"] = True
        if n.transport == "ws":
            entry["network"] = "ws"
            entry["ws-opts"] = {"path": n.path or "/", "headers": {"Host": n.extra.get("host") or n.sni or n.host}}
        proxies.append(entry)

    doc = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "proxies": proxies,
        "proxy-groups": [
            {
                "name": "KDN-AUTO",
                "type": "url-test",
                "proxies": names or ["DIRECT"],
                "url": "https://www.gstatic.com/generate_204",
                "interval": 180,
            }
        ],
        "rules": ["GEOSITE,category-ir,DIRECT", "MATCH,KDN-AUTO"],
    }
    return yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def convert_proxy_bundle(
    source_text: str,
    target_format: str = "all",
    inject_fragment: bool = True,
    target_os: str = "linux",
) -> Dict[str, Any]:
    nodes, stats = parse_structured_or_text_bundle(source_text)
    result: Dict[str, Any] = {
        "ok": True,
        "target_os": target_os,
        "stats": stats,
        "nodes": [asdict(n) for n in nodes],
        "canonical_uris": [n.to_uri() for n in nodes],
    }
    if target_format in ("all", "xray"):
        result["xray_json"] = export_to_xray_json(nodes, inject_fragment=inject_fragment)
    if target_format in ("all", "sing-box"):
        result["singbox_json"] = export_to_singbox_json(nodes, inject_fragment=inject_fragment)
    if target_format in ("all", "clash"):
        result["clash_mihomo_yaml"] = export_to_clash_mihomo_yaml(nodes)
    return result


def run_live_meta_converter_test(target_os: str = "linux") -> Dict[str, Any]:
    """Self-test covering all 9 URI schemes + Iran sinkhole stripping + 3 core exports."""
    vmess_payload = base64.b64encode(
        json.dumps({"v": "2", "ps": "cf-vmess", "add": "162.159.192.1", "port": "443", "id": "11111111-2222-3333-4444-555555555555", "net": "ws", "tls": "tls", "sni": "edge.example.com", "path": "/ws"}).encode("utf-8")
    ).decode("ascii")
    slipnet_b64 = _b64_encode_urlsafe(json.dumps({"domain": "v.kdn.local", "tunnel": "vaydns", "resolvers": ["8.8.8.8"]}).encode("utf-8"))
    p2p_b64 = _b64_encode_urlsafe(json.dumps({"peer_id": "peer-abc", "host": "198.51.100.7", "port": 443, "nat_method": "webrtc-holepunch"}).encode("utf-8"))
    nipo_b64 = _b64_encode_urlsafe(json.dumps({"host": "104.18.2.3", "port": 443, "uuid": "aaaa-bbbb", "sni": "nipo.example.com", "transport": "ws"}).encode("utf-8"))
    ss_userinfo = _b64_encode_urlsafe(b"chacha20-ietf-poly1305:kdn-secret-pass")

    sample_bundle = "\n".join([
        "vless://11111111-1111-1111-1111-111111111111@104.16.10.5:443?security=reality&type=xhttp&sni=www.cloudflare.com&pbk=PUBKEY123&sid=a1b2#kdn-vless",
        f"vmess://{vmess_payload}",
        "trojan://secretpass@198.51.100.20:443?security=tls&type=ws&sni=cdn.example.com&path=/tr#kdn-trojan",
        f"ss://{ss_userinfo}@203.0.113.10:8388#kdn-ss",
        "hy2://hy2pass@203.0.113.15:443?sni=hy2.example.com&obfs=salamander&obfs-password=sal123&mport=20000-50000#kdn-hy2",
        "awg://privkey@198.51.100.30:51820?jc=5&jmin=40&jmax=80&s1=18&s2=24#kdn-awg",
        f"slipnet://{slipnet_b64}",
        f"kdn-p2p://{p2p_b64}",
        f"nipovpn://{nipo_b64}",
        # Poisoned Iran sinkhole node that MUST be stripped:
        "vless://deadbeef-0000-0000-0000-000000000000@10.10.34.35:443?security=tls#iran-sinkhole",
    ])

    converted = convert_proxy_bundle(sample_bundle, target_format="all", inject_fragment=True, target_os=target_os)
    # Round-trip test on sing-box JSON back to canonical nodes
    sb_roundtrip_nodes, sb_stats = parse_structured_or_text_bundle(json.dumps(converted["singbox_json"]))
    # Round-trip test on Clash YAML back to canonical nodes
    clash_roundtrip_nodes, clash_stats = parse_structured_or_text_bundle(converted["clash_mihomo_yaml"])

    return {
        "ok": (
            converted["stats"]["deduplicated_count"] == 9
            and converted["stats"]["sinkhole_dropped"] == 1
            and len(sb_roundtrip_nodes) == 5
            and len(clash_roundtrip_nodes) == 5
        ),
        "target_os": target_os,
        "stats": converted["stats"],
        "singbox_roundtrip_count": len(sb_roundtrip_nodes),
        "clash_roundtrip_count": len(clash_roundtrip_nodes),
        "singbox_roundtrip_format": sb_stats["detected_format"],
        "clash_roundtrip_format": clash_stats["detected_format"],
        "xray_fragment_injected": any(ob.get("tag") == "kdn-fragment" for ob in converted["xray_json"]["outbounds"]),
        "canonical_uris_count": len(converted["canonical_uris"]),
        "sample_canonical_uris": converted["canonical_uris"][:3],
    }


__all__ = [
    "IRAN_SINKHOLE_IPS",
    "CanonicalProxyNode",
    "parse_proxy_uri",
    "parse_structured_or_text_bundle",
    "export_to_xray_json",
    "export_to_singbox_json",
    "export_to_clash_mihomo_yaml",
    "convert_proxy_bundle",
    "run_live_meta_converter_test",
]
