"""
Project KDN — Xray-core (REALITY + XHTTP) & sing-box Sidecar Config Synthesizer (v1.8.0)
========================================================================================
Bridges KDN's live reconnaissance (Zero-Root SNI Scanner, Blackout Autopsy Probe,
DPI Evasion Matrix, Adaptive Domestic DNS Benchmarker) directly into ready-to-run:

1. **Xray-core v25+ Client & Server JSON**
   - `reality-xhttp`: VLESS + REALITY + XHTTP (`packet-up` / `stream-up` / `stream-one` /
     `auto`) with `xmux`, customizable `xPaddingBytes` (avoiding detectable default
     100-1000 padding), empty `flow` per official XHTTP specification, and optional
     `freedom` TLS ClientHello fragment `dialerProxy` (`tlshello` 10-20B).
   - `reality-vision`: VLESS + REALITY + TCP (`raw`) + `xtls-rprx-vision` flow with
     uTLS fingerprint emulation (`chrome` / `firefox` / `randomized`).
2. **sing-box v1.11+ Client JSON**
   - VLESS + REALITY + uTLS (`mixed` SOCKS5/HTTP inbound + optional `tun` inbound for
     Windows / Linux / Rooted Android system-wide routing, Iran `.ir` direct bypass,
     and optional UDP/443 QUIC rejection so browsers stay on VLESS+REALITY).
3. **Standard Shareable `vless://` URI**
   - Importable directly into v2rayNG (Android), v2rayN (Windows), Hiddify, and Nekoray.
4. **Authentic RFC 7748 X25519 REALITY Keypair Generator**
   - Raw unpadded URL-safe Base64 (43 chars) matching `xray x25519` byte-for-byte.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import x25519


VALID_MODES = ("reality-xhttp", "reality-vision", "singbox-reality")
VALID_XHTTP_MODES = ("auto", "packet-up", "stream-up", "stream-one")
VALID_FINGERPRINTS = ("chrome", "firefox", "safari", "edge", "randomized")


def _b64url_nopad(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


@dataclass
class RealityIdentity:
    """Cryptographic credentials for a VLESS + REALITY + XHTTP deployment."""

    client_uuid: str
    private_key: str
    public_key: str
    short_id: str
    xhttp_path: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def generate_reality_identity(seed: Optional[str] = None) -> RealityIdentity:
    """
    Generate an authentic RFC 7748 X25519 REALITY keypair (43-char raw base64url,
    identical to `xray x25519`), UUID, 8-byte hex short_id, and randomized XHTTP path.
    If `seed` is provided, derivation is deterministic for reproducible lab/CI testing.
    """
    if seed is not None:
        seed_bytes = seed.encode("utf-8")
        priv_bytes = hashlib.sha256(b"kdn-reality-priv:" + seed_bytes).digest()
        priv = x25519.X25519PrivateKey.from_private_bytes(priv_bytes)
        client_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"kdn-vless:{seed}"))
        short_id = hashlib.sha256(b"kdn-reality-sid:" + seed_bytes).hexdigest()[:16]
        path_tok = hashlib.sha256(b"kdn-xhttp-path:" + seed_bytes).hexdigest()[:16]
    else:
        priv = x25519.X25519PrivateKey.generate()
        client_uuid = str(uuid.uuid4())
        short_id = secrets.token_hex(8)
        path_tok = secrets.token_hex(8)

    raw_priv = priv.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return RealityIdentity(
        client_uuid=client_uuid,
        private_key=_b64url_nopad(raw_priv),
        public_key=_b64url_nopad(raw_pub),
        short_id=short_id,
        xhttp_path=f"/{path_tok}/",
    )


@dataclass
class SidecarProfile:
    """Target parameters driving Xray-core & sing-box config synthesis."""

    server_host: str = "203.0.113.10"
    server_port: int = 443
    sni: str = "www.microsoft.com"
    mode: str = "reality-xhttp"
    fingerprint: str = "chrome"
    xhttp_mode: str = "packet-up"
    padding_range: str = "128-512"
    enable_tls_fragment: bool = True
    fragment_length: str = "10-20"
    fragment_interval: str = "10-20"
    enable_tun: bool = False
    iran_direct_bypass: bool = True
    block_quic_udp443: bool = True
    socks_port: int = 10808
    http_port: int = 10809
    domestic_dns: str = "178.22.122.100"
    remote_dns: str = "1.1.1.1"
    remark: str = "KDN-v1.8.0"

    def validate(self) -> List[str]:
        issues: List[str] = []
        if self.mode not in VALID_MODES:
            issues.append(f"Unsupported mode '{self.mode}'; expected one of {VALID_MODES}")
        if self.xhttp_mode not in VALID_XHTTP_MODES:
            issues.append(f"Unsupported xhttp_mode '{self.xhttp_mode}'; expected one of {VALID_XHTTP_MODES}")
        if self.fingerprint not in VALID_FINGERPRINTS:
            issues.append(f"Unsupported fingerprint '{self.fingerprint}'; expected one of {VALID_FINGERPRINTS}")
        if not (1 <= self.server_port <= 65535):
            issues.append(f"Invalid server_port: {self.server_port}")
        if not (1 <= self.socks_port <= 65535):
            issues.append(f"Invalid socks_port: {self.socks_port}")
        if not (1 <= self.http_port <= 65535):
            issues.append(f"Invalid http_port: {self.http_port}")
        if not self.sni or " " in self.sni:
            issues.append(f"Invalid SNI domain: '{self.sni}'")
        return issues


@dataclass
class SidecarBundle:
    """Complete synthesized sidecar deployment bundle."""

    mode: str
    profile: Dict[str, Any]
    identity: Dict[str, str]
    vless_uri: str
    xray_client_config: Dict[str, Any]
    xray_server_config: Optional[Dict[str, Any]]
    singbox_client_config: Dict[str, Any]
    launch_commands: Dict[str, str]
    validation: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class XraySingboxBridge:
    """Synthesizes validated Xray-core (REALITY/XHTTP) & sing-box configs from KDN profiles."""

    @staticmethod
    def synthesize_xray_client(
        profile: SidecarProfile,
        identity: RealityIdentity,
    ) -> Dict[str, Any]:
        use_xhttp = profile.mode == "reality-xhttp"

        # Per official XHTTP spec: flow MUST be empty for XHTTP; use xtls-rprx-vision for raw TCP.
        user_entry: Dict[str, Any] = {
            "id": identity.client_uuid,
            "encryption": "none",
        }
        if not use_xhttp:
            user_entry["flow"] = "xtls-rprx-vision"

        stream_settings: Dict[str, Any] = {
            "network": "xhttp" if use_xhttp else "raw",
            "security": "reality",
            "realitySettings": {
                "serverName": profile.sni,
                "fingerprint": profile.fingerprint,
                "show": False,
                "publicKey": identity.public_key,
                "shortId": identity.short_id,
                "spiderX": "/",
            },
        }

        if use_xhttp:
            stream_settings["xhttpSettings"] = {
                "path": identity.xhttp_path,
                "mode": profile.xhttp_mode,
                "extra": {
                    "xPaddingBytes": profile.padding_range,
                    "noGRPCHeader": False,
                    "xmux": {
                        "maxConcurrency": "16-32",
                        "maxConnections": 0,
                        "cMaxReuseTimes": "64-128",
                        "hMaxRequestTimes": "600-900",
                        "hKeepAlivePeriod": 0,
                    },
                },
            }

        if profile.enable_tls_fragment:
            stream_settings["sockopt"] = {
                "dialerProxy": "fragment",
                "tcpFastOpen": True,
                "tcpKeepAliveIdle": 100,
            }

        outbounds: List[Dict[str, Any]] = [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [
                        {
                            "address": profile.server_host,
                            "port": profile.server_port,
                            "users": [user_entry],
                        }
                    ]
                },
                "streamSettings": stream_settings,
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ]

        if profile.enable_tls_fragment:
            outbounds.insert(
                1,
                {
                    "tag": "fragment",
                    "protocol": "freedom",
                    "settings": {
                        "domainStrategy": "UseIPv4",
                        "fragment": {
                            "packets": "tlshello",
                            "length": profile.fragment_length,
                            "interval": profile.fragment_interval,
                        },
                    },
                    "streamSettings": {
                        "sockopt": {
                            "tcpNoDelay": True,
                        }
                    },
                },
            )

        rules: List[Dict[str, Any]] = []
        if profile.block_quic_udp443:
            rules.append(
                {
                    "type": "field",
                    "network": "udp",
                    "port": "443",
                    "outboundTag": "block",
                }
            )
        if profile.iran_direct_bypass:
            rules.append(
                {
                    "type": "field",
                    "domain": ["regexp:\\.ir$", "domain:shaparak.ir", "domain:aparat.com", "domain:digikala.com"],
                    "outboundTag": "direct",
                }
            )
        rules.append(
            {
                "type": "field",
                "ip": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
                "outboundTag": "direct",
            }
        )

        return {
            "log": {"loglevel": "warning"},
            "dns": {
                "servers": [
                    profile.remote_dns,
                    {
                        "address": profile.domestic_dns,
                        "port": 53,
                        "domains": ["regexp:\\.ir$"],
                    },
                ],
                "queryStrategy": "UseIPv4",
            },
            "inbounds": [
                {
                    "tag": "socks-in",
                    "listen": "127.0.0.1",
                    "port": profile.socks_port,
                    "protocol": "socks",
                    "settings": {"auth": "noauth", "udp": True},
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
                },
                {
                    "tag": "http-in",
                    "listen": "127.0.0.1",
                    "port": profile.http_port,
                    "protocol": "http",
                    "sniffing": {"enabled": True, "destOverride": ["http", "tls"]},
                },
            ],
            "outbounds": outbounds,
            "routing": {
                "domainStrategy": "IPIfNonMatch",
                "rules": rules,
            },
        }

    @staticmethod
    def synthesize_xray_server(
        profile: SidecarProfile,
        identity: RealityIdentity,
    ) -> Dict[str, Any]:
        use_xhttp = profile.mode == "reality-xhttp"
        client_obj: Dict[str, Any] = {
            "id": identity.client_uuid,
            "email": "kdn-operator@local",
        }
        if not use_xhttp:
            client_obj["flow"] = "xtls-rprx-vision"

        stream_settings: Dict[str, Any] = {
            "network": "xhttp" if use_xhttp else "raw",
            "security": "reality",
            "realitySettings": {
                "show": False,
                "dest": f"{profile.sni}:443",
                "xver": 0,
                "serverNames": [profile.sni],
                "privateKey": identity.private_key,
                "shortIds": [identity.short_id, ""],
            },
            "sockopt": {
                "tcpFastOpen": True,
                "tcpCongestion": "bbr",
            },
        }

        if use_xhttp:
            stream_settings["xhttpSettings"] = {
                "path": identity.xhttp_path,
                "mode": "auto",
            }

        return {
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": "vless-reality-in",
                    "listen": "0.0.0.0",
                    "port": profile.server_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [client_obj],
                        "decryption": "none",
                    },
                    "streamSettings": stream_settings,
                    "sniffing": {
                        "enabled": True,
                        "destOverride": ["http", "tls", "quic"],
                        "routeOnly": True,
                    },
                }
            ],
            "outbounds": [
                {"tag": "direct", "protocol": "freedom", "settings": {}},
                {"tag": "block", "protocol": "blackhole", "settings": {}},
            ],
        }

    @staticmethod
    def synthesize_singbox_client(
        profile: SidecarProfile,
        identity: RealityIdentity,
    ) -> Dict[str, Any]:
        inbounds: List[Dict[str, Any]] = [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": profile.socks_port,
                "set_system_proxy": False,
            }
        ]
        if profile.enable_tun:
            inbounds.append(
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "interface_name": "kdn-tun0",
                    "address": ["172.19.0.1/30"],
                    "auto_route": True,
                    "strict_route": True,
                    "stack": "system",
                }
            )

        tls_block: Dict[str, Any] = {
            "enabled": True,
            "server_name": profile.sni,
            "utls": {
                "enabled": True,
                "fingerprint": profile.fingerprint,
            },
            "reality": {
                "enabled": True,
                "public_key": identity.public_key,
                "short_id": identity.short_id,
            },
        }
        if profile.enable_tls_fragment:
            tls_block["fragment"] = True
            tls_block["fragment_fallback_delay"] = "500ms"

        route_rules: List[Dict[str, Any]] = [
            {"protocol": "dns", "action": "hijack-dns"},
            {"ip_is_private": True, "outbound": "direct"},
        ]
        if profile.block_quic_udp443:
            route_rules.append({"network": "udp", "port": 443, "action": "reject"})
        if profile.iran_direct_bypass:
            route_rules.append({"domain_suffix": [".ir"], "outbound": "direct"})

        return {
            "log": {"level": "warn", "timestamp": True},
            "dns": {
                "servers": [
                    {
                        "tag": "remote-dns",
                        "type": "tcp",
                        "server": profile.remote_dns,
                        "detour": "proxy",
                    },
                    {
                        "tag": "domestic-dns",
                        "type": "udp",
                        "server": profile.domestic_dns,
                    },
                ],
                "rules": [
                    {"domain_suffix": [".ir"], "server": "domestic-dns"},
                ]
                if profile.iran_direct_bypass
                else [],
                "final": "remote-dns",
                "strategy": "ipv4_only",
            },
            "inbounds": inbounds,
            "outbounds": [
                {
                    "type": "vless",
                    "tag": "proxy",
                    "server": profile.server_host,
                    "server_port": profile.server_port,
                    "uuid": identity.client_uuid,
                    "flow": "xtls-rprx-vision",
                    "network": "tcp",
                    "tls": tls_block,
                },
                {
                    "type": "direct",
                    "tag": "direct",
                },
            ],
            "route": {
                "rules": route_rules,
                "final": "proxy",
                "auto_detect_interface": True,
            },
        }

    @staticmethod
    def build_vless_uri(
        profile: SidecarProfile,
        identity: RealityIdentity,
    ) -> str:
        use_xhttp = profile.mode == "reality-xhttp"
        params: Dict[str, str] = {
            "encryption": "none",
            "security": "reality",
            "type": "xhttp" if use_xhttp else "tcp",
            "sni": profile.sni,
            "fp": profile.fingerprint,
            "pbk": identity.public_key,
            "sid": identity.short_id,
            "spx": "/",
        }
        if use_xhttp:
            params["path"] = identity.xhttp_path
            params["mode"] = profile.xhttp_mode
        else:
            params["flow"] = "xtls-rprx-vision"

        query = urlencode(params)
        return f"vless://{identity.client_uuid}@{profile.server_host}:{profile.server_port}?{query}#{profile.remark}"

    @classmethod
    def synthesize_bundle(
        cls,
        profile: SidecarProfile,
        identity: Optional[RealityIdentity] = None,
        include_server: bool = True,
    ) -> SidecarBundle:
        issues = profile.validate()
        if issues:
            raise ValueError("; ".join(issues))

        ident = identity or generate_reality_identity()
        xray_client = cls.synthesize_xray_client(profile, ident)
        xray_server = cls.synthesize_xray_server(profile, ident) if include_server else None
        singbox_client = cls.synthesize_singbox_client(profile, ident)
        uri = cls.build_vless_uri(profile, ident)

        launch_commands = {
            "linux_xray": "xray run -c xray-client.json",
            "linux_singbox": "sing-box check -c singbox-client.json && sing-box run -c singbox-client.json",
            "windows_xray": ".\\xray.exe run -c xray-client.json",
            "windows_singbox": ".\\sing-box.exe run -c singbox-client.json",
            "android_root_singbox": "su -c '/data/adb/kdn/sing-box run -c /data/adb/kdn/singbox-client.json'",
            "server_xray": "xray run -c /usr/local/etc/xray/xray-server.json",
        }

        validation = {
            "valid": True,
            "public_key_len": len(ident.public_key),
            "private_key_len": len(ident.private_key),
            "short_id_hex_len": len(ident.short_id),
            "xhttp_flow_empty": (
                "flow" not in xray_client["outbounds"][0]["settings"]["vnext"][0]["users"][0]
                if profile.mode == "reality-xhttp"
                else True
            ),
            "tls_fragment_wired": profile.enable_tls_fragment,
            "tun_enabled": profile.enable_tun,
        }

        return SidecarBundle(
            mode=profile.mode,
            profile=asdict(profile),
            identity=ident.to_dict(),
            vless_uri=uri,
            xray_client_config=xray_client,
            xray_server_config=xray_server,
            singbox_client_config=singbox_client,
            launch_commands=launch_commands,
            validation=validation,
        )

    @staticmethod
    def export_bundle_to_dir(bundle: SidecarBundle, out_dir: str | Path) -> Dict[str, str]:
        target = Path(out_dir)
        target.mkdir(parents=True, exist_ok=True)
        written: Dict[str, str] = {}

        files = {
            "xray-client.json": json.dumps(bundle.xray_client_config, indent=2),
            "singbox-client.json": json.dumps(bundle.singbox_client_config, indent=2),
            "share-uri.txt": bundle.vless_uri + "\n",
            "manifest.json": json.dumps(
                {
                    "mode": bundle.mode,
                    "identity": {
                        "client_uuid": bundle.identity["client_uuid"],
                        "public_key": bundle.identity["public_key"],
                        "short_id": bundle.identity["short_id"],
                        "xhttp_path": bundle.identity["xhttp_path"],
                    },
                    "launch_commands": bundle.launch_commands,
                    "validation": bundle.validation,
                },
                indent=2,
            ),
        }
        if bundle.xray_server_config is not None:
            files["xray-server.json"] = json.dumps(bundle.xray_server_config, indent=2)

        for name, text in files.items():
            p = target / name
            p.write_text(text, encoding="utf-8")
            written[name] = str(p)
        return written
