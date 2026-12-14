"""
Project KDN v2.27.0 — Live GeoIP / GeoSite Rule-Set Compiler & Iran NIN Whitelist Auto-Updater.

Compiles canonical, CIDR-collapsed domestic-NIN & censorship rule-sets into:
- sing-box Source Format (`version: 3` headless rule-sets + `sing-box rule-set compile` `.srs` commands)
- Xray-core routing packs (`domainStrategy: "IPIfNonMatch"`, `geosite:category-bank-ir`, `ext:iran.dat:all`, offline fallback)
- Clash / Mihomo `payload:` rule-provider YAML
- Windows (NRPT + Firewall), Linux (`nftables` named sets), and Rooted Android (`su` `iptables`) scripts

Supports tamper-evident SHA-256 / HMAC-SHA256 snapshots, compact offline delta bundles
(`kdn://ruleset/v1/...` + SMS-sized chunks), Iran DNS sinkhole contamination guards, and live
hot-reload into `SplitTunnelFlowInspector` and `KDNCensorshipResistantDNSProxy`.
"""

from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple
import zlib

from kdn.apps.dns_proxy import DNSProxyConfig, FakeIPPool, KDNCensorshipResistantDNSProxy
from kdn.router.live_runtime import FailoverEventBus
from kdn.router.policy_controller import (
    AutonomousPolicyController,
    CensorshipSignal,
    PolicyControllerConfig,
)
from kdn.router.split_tunnel import (
    DEFAULT_IRAN_BANKING_DOMAINS,
    DEFAULT_IRAN_NIN_CIDRS,
    DEFAULT_PRIVATE_CIDRS,
    IRAN_SINKHOLE_IPS,
    SplitTunnelFlowInspector,
    build_default_policy,
)

RULESET_URI_PREFIX = "kdn://ruleset/v1/"

RULESET_PROFILES: Tuple[str, ...] = (
    "iran-nin-full",
    "iran-banking-minimal",
    "iran-nin-blackout-strict",
    "dual-stack-custom",
)

# Representative Iranian NIN ASN catalog with domestic infrastructure prefixes
IRAN_NIN_ASN_CATALOG: Dict[str, Dict[str, Any]] = {
    "AS44244": {
        "name": "Irancell (MTN Iran)",
        "category": "mobile_isp",
        "cidrs": ["5.112.0.0/13", "37.254.0.0/16"],
    },
    "AS197207": {
        "name": "MCI (Hamrah-e Aval)",
        "category": "mobile_isp",
        "cidrs": ["5.208.0.0/14", "151.232.0.0/14"],
    },
    "AS58224": {
        "name": "TCI (Telecommunication Company of Iran)",
        "category": "fixed_isp",
        "cidrs": ["2.180.0.0/14", "5.160.0.0/16"],
    },
    "AS205585": {
        "name": "ArvanCloud (Abr Arvan)",
        "category": "domestic_cdn",
        "cidrs": ["185.143.232.0/22", "185.147.176.0/22"],
    },
    "AS49100": {
        "name": "Pishgaman Toseeh Ertebatat",
        "category": "fixed_isp",
        "cidrs": ["185.105.236.0/22"],
    },
}

IRAN_BANKING_ONLY_DOMAINS: Tuple[str, ...] = (
    "shaparak.ir",
    "bmi.ir",
    "bankmellat.ir",
    "sb24.ir",
    "bpi.ir",
    "blubank.com",
    "bsi.ir",
    "tejaratbank.ir",
    "banksepah.ir",
)

IRAN_EXTENDED_NIN_DOMAINS: Tuple[str, ...] = tuple(
    sorted(
        set(DEFAULT_IRAN_BANKING_DOMAINS)
        | set(IRAN_BANKING_ONLY_DOMAINS)
        | {
            "gov.ir",
            "my.gov.ir",
            "sana.adliran.ir",
            "tamin.ir",
            "varzesh3.com",
            "filimo.com",
            "namava.ir",
            "torob.com",
            "bazaar.ir",
            "cafebazaar.ir",
            "neshan.org",
            "balad.ir",
        }
    )
)

DEFAULT_BLOCKED_SINKHOLE_CIDRS: Tuple[str, ...] = tuple(
    f"{ip}/32" for ip in sorted(IRAN_SINKHOLE_IPS)
)


def _normalize_domain(d: str) -> str:
    return d.strip().lower().lstrip(".")


def _collapse_cidrs(
    cidrs: Sequence[str],
    reject_sinkholes: bool = True,
) -> Tuple[List[str], List[str]]:
    """Validate, deduplicate, and collapse IPv4/IPv6 CIDRs while stripping Iran sinkholes."""
    v4_nets: List[ipaddress.IPv4Network] = []
    v6_nets: List[ipaddress.IPv6Network] = []
    warnings: List[str] = []
    sinkhole_ips = [ipaddress.ip_address(ip) for ip in IRAN_SINKHOLE_IPS]

    for raw in cidrs:
        item = raw.strip()
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=False)
        except ValueError:
            warnings.append(f"invalid_cidr_ignored:{item}")
            continue

        if reject_sinkholes and isinstance(net, ipaddress.IPv4Network):
            # Reject explicit /32 or narrow subnets targeting Iran DNS sinkholes
            if net.prefixlen >= 24 and any(sip in net for sip in sinkhole_ips):
                warnings.append(f"sinkhole_contamination_blocked:{str(net)}")
                continue

        if isinstance(net, ipaddress.IPv4Network):
            v4_nets.append(net)
        else:
            v6_nets.append(net)

    collapsed_v4 = [str(n) for n in ipaddress.collapse_addresses(v4_nets)]
    collapsed_v6 = [str(n) for n in ipaddress.collapse_addresses(v6_nets)]
    return collapsed_v4 + collapsed_v6, warnings


@dataclass
class RuleSetSnapshot:
    """Canonical, hash-verified GeoIP / GeoSite rule-set snapshot."""

    profile: str
    revision: str
    created_at: float
    direct_domain_suffixes: List[str] = field(default_factory=list)
    direct_domains: List[str] = field(default_factory=list)
    direct_cidrs: List[str] = field(default_factory=list)
    blocked_sinkhole_cidrs: List[str] = field(
        default_factory=lambda: list(DEFAULT_BLOCKED_SINKHOLE_CIDRS)
    )
    tunnel_domain_suffixes: List[str] = field(default_factory=list)
    asns: List[str] = field(default_factory=list)
    sanitized_warnings: List[str] = field(default_factory=list)
    sha256: str = ""
    hmac_sha256: Optional[str] = None

    def canonical_payload(self) -> Dict[str, Any]:
        return {
            "profile": self.profile,
            "revision": self.revision,
            "direct_domain_suffixes": sorted(set(self.direct_domain_suffixes)),
            "direct_domains": sorted(set(self.direct_domains)),
            "direct_cidrs": list(self.direct_cidrs),
            "blocked_sinkhole_cidrs": sorted(set(self.blocked_sinkhole_cidrs)),
            "tunnel_domain_suffixes": sorted(set(self.tunnel_domain_suffixes)),
            "asns": sorted(set(self.asns)),
        }

    def compute_hash(self) -> str:
        raw = json.dumps(self.canonical_payload(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(raw).hexdigest()

    def sign(self, signing_key: Optional[str] = None) -> "RuleSetSnapshot":
        self.sha256 = self.compute_hash()
        if signing_key:
            self.hmac_sha256 = hmac.new(
                signing_key.encode("utf-8"),
                self.sha256.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
        return self

    def to_dict(self) -> Dict[str, Any]:
        return {
            **self.canonical_payload(),
            "created_at": round(self.created_at, 3),
            "sanitized_warnings": list(self.sanitized_warnings),
            "counts": {
                "direct_domain_suffixes": len(self.direct_domain_suffixes),
                "direct_domains": len(self.direct_domains),
                "direct_cidrs": len(self.direct_cidrs),
                "blocked_sinkhole_cidrs": len(self.blocked_sinkhole_cidrs),
                "tunnel_domain_suffixes": len(self.tunnel_domain_suffixes),
                "asns": len(self.asns),
            },
            "sha256": self.sha256,
            "hmac_sha256": self.hmac_sha256,
        }


@dataclass
class RuleSetDelta:
    """Compact signed diff between two RuleSetSnapshot revisions."""

    profile: str
    base_revision: str
    target_revision: str
    base_sha256: str
    target_sha256: str
    added_domain_suffixes: List[str] = field(default_factory=list)
    removed_domain_suffixes: List[str] = field(default_factory=list)
    added_domains: List[str] = field(default_factory=list)
    removed_domains: List[str] = field(default_factory=list)
    added_cidrs: List[str] = field(default_factory=list)
    removed_cidrs: List[str] = field(default_factory=list)
    added_sinkholes: List[str] = field(default_factory=list)
    hmac_sha256: Optional[str] = None

    def body_dict(self) -> Dict[str, Any]:
        return {
            "profile": self.profile,
            "base_revision": self.base_revision,
            "target_revision": self.target_revision,
            "base_sha256": self.base_sha256,
            "target_sha256": self.target_sha256,
            "added_domain_suffixes": sorted(self.added_domain_suffixes),
            "removed_domain_suffixes": sorted(self.removed_domain_suffixes),
            "added_domains": sorted(self.added_domains),
            "removed_domains": sorted(self.removed_domains),
            "added_cidrs": sorted(self.added_cidrs),
            "removed_cidrs": sorted(self.removed_cidrs),
            "added_sinkholes": sorted(self.added_sinkholes),
        }

    def compute_hmac(self, signing_key: str) -> str:
        raw = json.dumps(self.body_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(signing_key.encode("utf-8"), raw, hashlib.sha256).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        out = self.body_dict()
        out["hmac_sha256"] = self.hmac_sha256
        out["change_count"] = (
            len(self.added_domain_suffixes)
            + len(self.removed_domain_suffixes)
            + len(self.added_domains)
            + len(self.removed_domains)
            + len(self.added_cidrs)
            + len(self.removed_cidrs)
            + len(self.added_sinkholes)
        )
        return out


def build_ruleset_snapshot(
    profile: str = "iran-nin-full",
    *,
    revision: str = "2026.12.13-r1",
    extra_direct_suffixes: Optional[Sequence[str]] = None,
    extra_direct_domains: Optional[Sequence[str]] = None,
    extra_direct_cidrs: Optional[Sequence[str]] = None,
    extra_tunnel_suffixes: Optional[Sequence[str]] = None,
    signing_key: Optional[str] = None,
) -> RuleSetSnapshot:
    """Build a canonical, CIDR-collapsed, sinkhole-sanitized GeoIP/GeoSite snapshot."""
    prof = profile.lower().strip()
    if prof not in RULESET_PROFILES:
        prof = "iran-nin-full"

    asns: List[str] = []
    cidrs: List[str] = list(DEFAULT_PRIVATE_CIDRS)
    suffixes: List[str] = []
    domains: List[str] = []
    tunnel_suffixes: List[str] = [
        "github.com",
        "telegram.org",
        "signal.org",
        "bbc.com",
        "wikipedia.org",
        "openai.com",
        "google.com",
        "cloudflare.com",
    ]

    if prof == "iran-nin-full":
        suffixes = ["ir"] + list(IRAN_EXTENDED_NIN_DOMAINS)
        cidrs.extend(DEFAULT_IRAN_NIN_CIDRS)
        for asn, meta in IRAN_NIN_ASN_CATALOG.items():
            asns.append(asn)
            cidrs.extend(meta["cidrs"])
    elif prof == "iran-banking-minimal":
        suffixes = list(IRAN_BANKING_ONLY_DOMAINS)
        asns = ["AS205585"]
        cidrs.extend(["185.143.232.0/22"])
    elif prof == "iran-nin-blackout-strict":
        suffixes = ["ir"] + list(IRAN_BANKING_ONLY_DOMAINS)
        asns = ["AS58224", "AS205585"]
        cidrs.extend(["2.180.0.0/14", "185.143.232.0/22"])
    else:  # dual-stack-custom
        suffixes = ["ir"] + list(IRAN_EXTENDED_NIN_DOMAINS)
        asns = list(IRAN_NIN_ASN_CATALOG.keys())
        cidrs.extend(DEFAULT_IRAN_NIN_CIDRS)
        cidrs.extend(["2a01:5ec0::/32", "2a03:9640::/32"])
        for meta in IRAN_NIN_ASN_CATALOG.values():
            cidrs.extend(meta["cidrs"])

    if extra_direct_suffixes:
        suffixes.extend(extra_direct_suffixes)
    if extra_direct_domains:
        domains.extend(extra_direct_domains)
    if extra_direct_cidrs:
        cidrs.extend(extra_direct_cidrs)
    if extra_tunnel_suffixes:
        tunnel_suffixes.extend(extra_tunnel_suffixes)

    norm_suffixes = sorted({_normalize_domain(s) for s in suffixes if _normalize_domain(s)})
    norm_domains = sorted({_normalize_domain(d) for d in domains if _normalize_domain(d)})
    norm_tunnel = sorted({_normalize_domain(t) for t in tunnel_suffixes if _normalize_domain(t)})
    collapsed_cidrs, warnings = _collapse_cidrs(cidrs, reject_sinkholes=True)

    snap = RuleSetSnapshot(
        profile=prof,
        revision=revision,
        created_at=time.time(),
        direct_domain_suffixes=norm_suffixes,
        direct_domains=norm_domains,
        direct_cidrs=collapsed_cidrs,
        blocked_sinkhole_cidrs=list(DEFAULT_BLOCKED_SINKHOLE_CIDRS),
        tunnel_domain_suffixes=norm_tunnel,
        asns=sorted(set(asns)),
        sanitized_warnings=warnings,
    )
    return snap.sign(signing_key=signing_key)


def compile_ruleset_bundle(
    snapshot: RuleSetSnapshot,
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Compile a RuleSetSnapshot into sing-box v3, Xray-core, Clash, and OS-native rule packs."""
    # 1. sing-box Source Format (version: 3 headless rules, ready for `sing-box rule-set compile`)
    geosite_rule: Dict[str, Any] = {"domain_suffix": list(snapshot.direct_domain_suffixes)}
    if snapshot.direct_domains:
        geosite_rule["domain"] = list(snapshot.direct_domains)

    singbox_geosite_ir = {
        "version": 3,
        "rules": [geosite_rule],
    }
    singbox_geoip_ir = {
        "version": 3,
        "rules": [{"ip_cidr": list(snapshot.direct_cidrs)}],
    }
    singbox_block_sinkholes = {
        "version": 3,
        "rules": [{"ip_cidr": list(snapshot.blocked_sinkhole_cidrs)}],
    }
    singbox_route_snippet = {
        "route": {
            "auto_detect_interface": True,
            "final": "kdn-proxy",
            "rule_set": [
                {
                    "tag": "kdn-geosite-ir",
                    "type": "local",
                    "format": "binary",
                    "path": "rulesets/kdn-geosite-ir.srs",
                },
                {
                    "tag": "kdn-geoip-ir",
                    "type": "local",
                    "format": "binary",
                    "path": "rulesets/kdn-geoip-ir.srs",
                },
                {
                    "tag": "kdn-iran-sinkholes",
                    "type": "local",
                    "format": "binary",
                    "path": "rulesets/kdn-iran-sinkholes.srs",
                },
            ],
            "rules": [
                {"rule_set": ["kdn-iran-sinkholes"], "action": "reject"},
                {"rule_set": ["kdn-geosite-ir", "kdn-geoip-ir"], "outbound": "direct"},
            ],
        },
        "compile_commands": [
            "sing-box rule-set compile --output rulesets/kdn-geosite-ir.srs rulesets/kdn-geosite-ir.json",
            "sing-box rule-set compile --output rulesets/kdn-geoip-ir.srs rulesets/kdn-geoip-ir.json",
            "sing-box rule-set compile --output rulesets/kdn-iran-sinkholes.srs rulesets/kdn-iran-sinkholes.json",
        ],
        "upstream_mirrors": {
            "geoip_ir_srs": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geoip-ir.srs",
            "geosite_ir_srs": "https://raw.githubusercontent.com/Chocolate4U/Iran-sing-box-rules/rule-set/geosite-ir.srs",
        },
    }

    # 2. Xray-core routing pack (domainStrategy: IPIfNonMatch + iran.dat + offline fallback)
    xray_routing_pack = {
        "routing": {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "ip": list(snapshot.blocked_sinkhole_cidrs),
                    "outboundTag": "block",
                },
                {
                    "type": "field",
                    "domain": [
                        "geosite:category-bank-ir",
                        "geosite:category-payment-ir",
                        "geosite:category-gov-ir",
                        "geosite:ir",
                        "ext:iran.dat:all",
                    ]
                    + [f"domain:{d}" for d in snapshot.direct_domain_suffixes[:25]],
                    "outboundTag": "direct",
                },
                {
                    "type": "field",
                    "ip": ["geoip:private", "geoip:ir"] + list(snapshot.direct_cidrs[:25]),
                    "outboundTag": "direct",
                },
            ],
        },
        "upstream_assets": {
            "iran_dat": "https://github.com/bootmortis/iran-hosted-domains/releases/latest/download/iran.dat",
            "geoip_lite_dat": "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geoip-lite.dat",
            "geosite_lite_dat": "https://raw.githubusercontent.com/Chocolate4U/Iran-v2ray-rules/release/geosite-lite.dat",
        },
    }

    # 3. Clash / Mihomo Rule-Provider YAML
    clash_lines = ["payload:"]
    for s in snapshot.direct_domain_suffixes:
        clash_lines.append(f"  - 'DOMAIN-SUFFIX,{s}'")
    for d in snapshot.direct_domains:
        clash_lines.append(f"  - 'DOMAIN,{d}'")
    for c in snapshot.direct_cidrs:
        tag = "IP-CIDR6" if ":" in c else "IP-CIDR"
        clash_lines.append(f"  - '{tag},{c},no-resolve'")
    clash_provider_yaml = "\n".join(clash_lines) + "\n"

    # 4. Cross-platform OS-native rules (Windows, Linux, Rooted Android `su`)
    v4_cidrs = [c for c in snapshot.direct_cidrs if ":" not in c]
    v6_cidrs = [c for c in snapshot.direct_cidrs if ":" in c]

    windows_cmds = [
        'powershell -Command "Add-DnsClientNrptRule -Namespace \'.ir\' -NameServers \'127.0.0.1\' -Comment \'KDN-GeoSite-IR\'"',
        *(
            f'powershell -Command "New-NetFirewallRule -DisplayName \'KDN-Block-Sinkhole-{i}\' '
            f'-Direction Outbound -RemoteAddress {cidr} -Action Block"'
            for i, cidr in enumerate(snapshot.blocked_sinkhole_cidrs, start=1)
        ),
    ]

    linux_cmds = [
        "nft add table inet kdn_geo_nin",
        "nft 'add set inet kdn_geo_nin iran_nin_v4 { type ipv4_addr; flags interval; }'",
        "nft 'add set inet kdn_geo_nin iran_sinkholes { type ipv4_addr; }'",
        f"nft 'add element inet kdn_geo_nin iran_nin_v4 {{ {', '.join(v4_cidrs[:16])} }}'",
        f"nft 'add element inet kdn_geo_nin iran_sinkholes {{ {', '.join(sorted(IRAN_SINKHOLE_IPS))} }}'",
        "nft 'add chain inet kdn_geo_nin output { type route hook output priority mangle; policy accept; }'",
        "nft 'add rule inet kdn_geo_nin output ip daddr @iran_sinkholes drop'",
        "nft 'add rule inet kdn_geo_nin output ip daddr @iran_nin_v4 return'",
    ]
    if v6_cidrs:
        linux_cmds.insert(2, "nft 'add set inet kdn_geo_nin iran_nin_v6 { type ipv6_addr; flags interval; }'")
        linux_cmds.append(f"nft 'add element inet kdn_geo_nin iran_nin_v6 {{ {', '.join(v6_cidrs[:8])} }}'")

    android_root_cmds = [
        'su -c "iptables -t mangle -N KDN_GEO_NIN 2>/dev/null || iptables -t mangle -F KDN_GEO_NIN"',
        *(
            f'su -c "iptables -I OUTPUT 1 -d {cidr} -j DROP"'
            for cidr in snapshot.blocked_sinkhole_cidrs
        ),
        *(
            f'su -c "iptables -t mangle -A KDN_GEO_NIN -d {cidr} -j RETURN"'
            for cidr in v4_cidrs[:12]
        ),
    ]

    return {
        "profile": snapshot.profile,
        "revision": snapshot.revision,
        "target_os": target_os,
        "sha256": snapshot.sha256,
        "hmac_sha256": snapshot.hmac_sha256,
        "singbox": {
            "geosite_ir_json": singbox_geosite_ir,
            "geoip_ir_json": singbox_geoip_ir,
            "block_sinkholes_json": singbox_block_sinkholes,
            "route_config": singbox_route_snippet,
        },
        "xray": xray_routing_pack,
        "clash_provider_yaml": clash_provider_yaml,
        "platform_rules": {
            "windows": windows_cmds,
            "linux": linux_cmds,
            "android_root": android_root_cmds,
        },
    }


def compute_ruleset_delta(
    base: RuleSetSnapshot,
    target: RuleSetSnapshot,
    signing_key: Optional[str] = None,
) -> RuleSetDelta:
    """Compute a minimal deterministic diff between two RuleSetSnapshot revisions."""
    base_suf, targ_suf = set(base.direct_domain_suffixes), set(target.direct_domain_suffixes)
    base_dom, targ_dom = set(base.direct_domains), set(target.direct_domains)
    base_cidr, targ_cidr = set(base.direct_cidrs), set(target.direct_cidrs)
    base_sink, targ_sink = set(base.blocked_sinkhole_cidrs), set(target.blocked_sinkhole_cidrs)

    delta = RuleSetDelta(
        profile=target.profile,
        base_revision=base.revision,
        target_revision=target.revision,
        base_sha256=base.sha256 or base.compute_hash(),
        target_sha256=target.sha256 or target.compute_hash(),
        added_domain_suffixes=sorted(targ_suf - base_suf),
        removed_domain_suffixes=sorted(base_suf - targ_suf),
        added_domains=sorted(targ_dom - base_dom),
        removed_domains=sorted(base_dom - targ_dom),
        added_cidrs=sorted(targ_cidr - base_cidr),
        removed_cidrs=sorted(base_cidr - targ_cidr),
        added_sinkholes=sorted(targ_sink - base_sink),
    )
    if signing_key:
        delta.hmac_sha256 = delta.compute_hmac(signing_key)
    return delta


def seal_delta_uri(delta: RuleSetDelta, signing_key: Optional[str] = None) -> str:
    """Compress & encode a signed RuleSetDelta into an offline `kdn://ruleset/v1/...` URI."""
    if signing_key and not delta.hmac_sha256:
        delta.hmac_sha256 = delta.compute_hmac(signing_key)
    raw = json.dumps(delta.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(raw, level=9)
    b64 = base64.urlsafe_b64encode(compressed).decode("ascii").rstrip("=")
    return f"{RULESET_URI_PREFIX}{b64}"


def split_delta_sms_chunks(uri: str, max_chars: int = 140) -> List[str]:
    """Split a `kdn://ruleset/v1/...` delta URI into numbered SMS-friendly chunks."""
    header_reserve = 12
    body_width = max(24, max_chars - header_reserve)
    pieces = [uri[i : i + body_width] for i in range(0, len(uri), body_width)]
    total = len(pieces)
    return [f"[KDN {idx}/{total}] {part}" for idx, part in enumerate(pieces, start=1)]


def open_and_verify_delta_uri(uri: str, signing_key: Optional[str] = None) -> RuleSetDelta:
    """Decode & verify a `kdn://ruleset/v1/...` delta URI; raises ValueError on tamper/bad HMAC."""
    s = uri.strip()
    if not s.startswith(RULESET_URI_PREFIX):
        raise ValueError("Invalid ruleset delta URI prefix")
    b64 = s[len(RULESET_URI_PREFIX) :]
    pad = "=" * ((4 - len(b64) % 4) % 4)
    try:
        raw = zlib.decompress(base64.urlsafe_b64decode(b64 + pad))
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Corrupted ruleset delta payload: {exc}") from exc

    delta = RuleSetDelta(
        profile=str(data["profile"]),
        base_revision=str(data["base_revision"]),
        target_revision=str(data["target_revision"]),
        base_sha256=str(data["base_sha256"]),
        target_sha256=str(data["target_sha256"]),
        added_domain_suffixes=list(data.get("added_domain_suffixes", [])),
        removed_domain_suffixes=list(data.get("removed_domain_suffixes", [])),
        added_domains=list(data.get("added_domains", [])),
        removed_domains=list(data.get("removed_domains", [])),
        added_cidrs=list(data.get("added_cidrs", [])),
        removed_cidrs=list(data.get("removed_cidrs", [])),
        added_sinkholes=list(data.get("added_sinkholes", [])),
        hmac_sha256=data.get("hmac_sha256"),
    )

    if signing_key:
        expected = delta.compute_hmac(signing_key)
        if not delta.hmac_sha256 or not hmac.compare_digest(expected, delta.hmac_sha256):
            raise ValueError("HMAC-SHA256 verification failed: ruleset delta was tampered or unsigned")
    return delta


def apply_ruleset_delta(
    base: RuleSetSnapshot,
    delta: RuleSetDelta,
    signing_key: Optional[str] = None,
) -> RuleSetSnapshot:
    """Verify & apply a RuleSetDelta to a base snapshot, returning a newly signed snapshot."""
    base_hash = base.sha256 or base.compute_hash()
    if delta.base_sha256 != base_hash:
        raise ValueError(
            f"Base snapshot hash mismatch: expected {delta.base_sha256[:12]}, got {base_hash[:12]}"
        )
    if signing_key:
        expected = delta.compute_hmac(signing_key)
        if not delta.hmac_sha256 or not hmac.compare_digest(expected, delta.hmac_sha256):
            raise ValueError("HMAC-SHA256 verification failed before applying delta")

    new_suffixes = sorted(
        (set(base.direct_domain_suffixes) - set(delta.removed_domain_suffixes))
        | {_normalize_domain(x) for x in delta.added_domain_suffixes if _normalize_domain(x)}
    )
    new_domains = sorted(
        (set(base.direct_domains) - set(delta.removed_domains))
        | {_normalize_domain(x) for x in delta.added_domains if _normalize_domain(x)}
    )
    raw_cidrs = list((set(base.direct_cidrs) - set(delta.removed_cidrs)) | set(delta.added_cidrs))
    collapsed_cidrs, warnings = _collapse_cidrs(raw_cidrs, reject_sinkholes=True)
    new_sinkholes = sorted(set(base.blocked_sinkhole_cidrs) | set(delta.added_sinkholes))

    updated = RuleSetSnapshot(
        profile=delta.profile,
        revision=delta.target_revision,
        created_at=time.time(),
        direct_domain_suffixes=new_suffixes,
        direct_domains=new_domains,
        direct_cidrs=collapsed_cidrs,
        blocked_sinkhole_cidrs=new_sinkholes,
        tunnel_domain_suffixes=list(base.tunnel_domain_suffixes),
        asns=list(base.asns),
        sanitized_warnings=warnings,
    ).sign(signing_key=signing_key)

    if delta.target_sha256 and updated.sha256 != delta.target_sha256:
        raise ValueError(
            f"Post-apply hash mismatch: expected {delta.target_sha256[:12]}, got {updated.sha256[:12]}"
        )
    return updated


def hot_reload_runtime_components(
    snapshot: RuleSetSnapshot,
    *,
    flow_inspector: Optional[SplitTunnelFlowInspector] = None,
    dns_proxy: Optional[KDNCensorshipResistantDNSProxy] = None,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """Hot-reload a verified RuleSetSnapshot into SplitTunnelFlowInspector & Stub DNS Proxy."""
    reloaded: Dict[str, Any] = {
        "revision": snapshot.revision,
        "sha256": snapshot.sha256,
        "flow_inspector_updated": False,
        "dns_proxy_updated": False,
    }

    if flow_inspector is not None:
        flow_inspector.policy.direct_domain_suffixes = [
            f".{s}" if s == "ir" else s for s in snapshot.direct_domain_suffixes
        ]
        flow_inspector.policy.direct_cidrs = list(snapshot.direct_cidrs)
        flow_inspector.policy.tunnel_domain_suffixes = list(snapshot.tunnel_domain_suffixes)
        # Re-parse internal CIDR networks on the live inspector
        flow_inspector._direct_nets = []
        for cidr in flow_inspector.policy.direct_cidrs:
            try:
                flow_inspector._direct_nets.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:
                pass
        reloaded["flow_inspector_updated"] = True

    if dns_proxy is not None:
        dns_proxy.config.domestic_suffixes = tuple(
            f".{s}" if not s.startswith(".") else s for s in snapshot.direct_domain_suffixes
        )
        reloaded["dns_proxy_updated"] = True

    if event_bus is not None:
        event_bus.publish(
            {
                "event": "RULESET_HOT_RELOADED",
                "profile": snapshot.profile,
                "revision": snapshot.revision,
                "sha256": snapshot.sha256[:16],
                "direct_suffix_count": len(snapshot.direct_domain_suffixes),
                "direct_cidr_count": len(snapshot.direct_cidrs),
            }
        )
    return reloaded


def run_ruleset_compile_only(
    profile: str = "iran-nin-full",
    target_os: str = "linux",
    revision: str = "2026.12.13-r1",
    signing_key: Optional[str] = "kdn-ruleset-verify-key",
) -> Dict[str, Any]:
    """Compile GeoIP/GeoSite rule-sets without spinning up async loopback sockets."""
    t0 = time.perf_counter()
    snap = build_ruleset_snapshot(profile=profile, revision=revision, signing_key=signing_key)
    compiled = compile_ruleset_bundle(snap, target_os=target_os)
    return {
        "passed": True,
        "mode": "compile",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "snapshot": snap.to_dict(),
        "compiled": compiled,
    }


async def run_live_ruleset_update_test(
    profile: str = "iran-nin-full",
    target_os: str = "linux",
    signing_key: str = "kdn-v227-nin-signing-key",
    feed_policy_controller: bool = True,
    event_bus: Optional[FailoverEventBus] = None,
) -> Dict[str, Any]:
    """
    End-to-end live verification:
    1. Compile base Iran NIN GeoIP/GeoSite snapshot & hot-reload into Flow Inspector + Stub DNS Proxy.
    2. Confirm `shaparak.ir` -> DIRECT, `api.github.com` (FakeIP) -> TUNNEL, `newbank-nin.example` -> TUNNEL.
    3. Verify sinkhole contamination (`10.10.34.34/32`) is stripped/blocked by sanitizer.
    4. Generate signed offline delta (`kdn://ruleset/v1/...` + SMS chunks) adding `newbank-nin.example`
       & `185.143.235.0/24`, verify tampered delta URI is rejected, apply valid delta & hot-reload.
    5. Confirm `newbank-nin.example` now routes DIRECT while `api.github.com` stays TUNNEL and `10.10.34.34` stays BLOCK.
    """
    t0 = time.perf_counter()
    bus = event_bus or FailoverEventBus()

    base_snap = build_ruleset_snapshot(
        profile=profile,
        revision="2026.12.13-r1",
        extra_direct_cidrs=["10.10.34.34/32"],  # Deliberate sinkhole contamination test
        signing_key=signing_key,
    )
    sinkhole_sanitized = any(
        "sinkhole_contamination_blocked:10.10.34.34/32" in w for w in base_snap.sanitized_warnings
    )

    bus.publish(
        {
            "event": "RULESET_COMPILED",
            "profile": base_snap.profile,
            "revision": base_snap.revision,
            "sha256": base_snap.sha256[:16],
            "direct_cidrs": len(base_snap.direct_cidrs),
            "direct_suffixes": len(base_snap.direct_domain_suffixes),
        }
    )

    compiled_base = compile_ruleset_bundle(base_snap, target_os=target_os)

    # Wire live FakeIP pool + Stub DNS Proxy + Flow Inspector
    dns_proxy = KDNCensorshipResistantDNSProxy(
        config=DNSProxyConfig(host="127.0.0.1", port=0, target_os=target_os),
        event_bus=bus,
    )
    pool = dns_proxy.fakeip_pool
    fake_github_v4 = pool.allocate_v4("api.github.com")
    policy = build_default_policy("iran-nin-banking-direct", target_os=target_os)
    inspector = SplitTunnelFlowInspector(policy=policy, fakeip_pool=pool, event_bus=bus)

    hot_reload_runtime_components(
        base_snap,
        flow_inspector=inspector,
        dns_proxy=dns_proxy,
        event_bus=bus,
    )

    # Pre-delta flow checks
    pre_shaparak = inspector.inspect_flow(
        protocol="tcp", dst_ip="185.143.234.5", dst_port=443, domain="shaparak.ir"
    )
    pre_github = inspector.inspect_flow(
        protocol="tcp", dst_ip=fake_github_v4, dst_port=443, process_name="chrome"
    )
    pre_newbank = inspector.inspect_flow(
        protocol="tcp", dst_ip="198.51.100.77", dst_port=443, domain="pay.newbank-nin.example"
    )

    # Build target revision r2 adding a newly launched domestic bank domain & CIDR
    target_snap = build_ruleset_snapshot(
        profile=profile,
        revision="2026.12.13-r2",
        extra_direct_suffixes=["newbank-nin.example"],
        extra_direct_cidrs=["185.143.235.0/24"],
        signing_key=signing_key,
    )
    delta = compute_ruleset_delta(base_snap, target_snap, signing_key=signing_key)
    delta_uri = seal_delta_uri(delta, signing_key=signing_key)
    sms_chunks = split_delta_sms_chunks(delta_uri, max_chars=140)

    # Tamper-rejection verification
    tampered_rejected = False
    tampered_uri = delta_uri[:-4] + ("AAAA" if not delta_uri.endswith("AAAA") else "BBBB")
    try:
        open_and_verify_delta_uri(tampered_uri, signing_key=signing_key)
    except ValueError:
        tampered_rejected = True

    # Decode, verify & apply valid delta
    verified_delta = open_and_verify_delta_uri(delta_uri, signing_key=signing_key)
    applied_snap = apply_ruleset_delta(base_snap, verified_delta, signing_key=signing_key)

    bus.publish(
        {
            "event": "RULESET_DELTA_APPLIED",
            "profile": applied_snap.profile,
            "from_revision": base_snap.revision,
            "to_revision": applied_snap.revision,
            "delta_changes": verified_delta.to_dict()["change_count"],
            "sms_chunks": len(sms_chunks),
        }
    )

    reload_report = hot_reload_runtime_components(
        applied_snap,
        flow_inspector=inspector,
        dns_proxy=dns_proxy,
        event_bus=bus,
    )

    # Post-delta flow checks
    post_newbank = inspector.inspect_flow(
        protocol="tcp", dst_ip="198.51.100.77", dst_port=443, domain="pay.newbank-nin.example"
    )
    post_github = inspector.inspect_flow(
        protocol="tcp", dst_ip=fake_github_v4, dst_port=443, process_name="chrome"
    )
    post_sinkhole = inspector.inspect_flow(
        protocol="tcp", dst_ip="10.10.34.34", dst_port=443
    )

    policy_handoff: Optional[Dict[str, Any]] = None
    if feed_policy_controller:
        ctrl = AutonomousPolicyController(config=PolicyControllerConfig(target_os=target_os))
        policy_handoff = ctrl.evaluate_signal(
            CensorshipSignal(
                "ruleset_updated",
                source="ruleset_compiler",
                details={
                    "profile": applied_snap.profile,
                    "revision": applied_snap.revision,
                    "sha256": applied_snap.sha256[:16],
                    "direct_domain_count": len(applied_snap.direct_domain_suffixes),
                    "direct_cidr_count": len(applied_snap.direct_cidrs),
                    "delta_changes": verified_delta.to_dict()["change_count"],
                },
            )
        )

    passed = all(
        [
            sinkhole_sanitized,
            tampered_rejected,
            applied_snap.sha256 == target_snap.sha256,
            pre_shaparak.action == "DIRECT",
            pre_github.action == "TUNNEL",
            pre_newbank.action == "TUNNEL",
            post_newbank.action == "DIRECT",
            post_github.action == "TUNNEL",
            post_sinkhole.action == "BLOCK",
            reload_report["flow_inspector_updated"],
            reload_report["dns_proxy_updated"],
        ]
    )

    return {
        "passed": passed,
        "mode": "live_test",
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "profile": applied_snap.profile,
        "target_os": target_os,
        "base_revision": base_snap.revision,
        "applied_revision": applied_snap.revision,
        "sinkhole_contamination_sanitized": sinkhole_sanitized,
        "tampered_delta_rejected": tampered_rejected,
        "delta": verified_delta.to_dict(),
        "delta_uri": delta_uri,
        "delta_uri_chars": len(delta_uri),
        "sms_chunks_count": len(sms_chunks),
        "sms_chunks_preview": sms_chunks[:3],
        "flow_transitions": {
            "pre_shaparak": pre_shaparak.action,
            "pre_github_fakeip": pre_github.action,
            "pre_newbank": pre_newbank.action,
            "post_newbank": post_newbank.action,
            "post_github_fakeip": post_github.action,
            "post_sinkhole": post_sinkhole.action,
        },
        "hot_reload": reload_report,
        "compiled_summary": {
            "singbox_version": compiled_base["singbox"]["geosite_ir_json"]["version"],
            "singbox_geosite_count": len(applied_snap.direct_domain_suffixes),
            "singbox_geoip_cidr_count": len(applied_snap.direct_cidrs),
            "xray_domain_strategy": compiled_base["xray"]["routing"]["domainStrategy"],
            "windows_rules": len(compiled_base["platform_rules"]["windows"]),
            "linux_rules": len(compiled_base["platform_rules"]["linux"]),
            "android_root_rules": len(compiled_base["platform_rules"]["android_root"]),
        },
        "policy_handoff": policy_handoff,
        "events_published": len(bus.recent(50)),
    }
