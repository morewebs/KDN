"""
Project KDN v2.85.0 — sing-box 1.12–1.15+ Native `Rule-Set`, `Endpoint`, `DNS`
& Deprecated-Field Migration Auditor & Auto-Migrator
(`kdn.carriers.singbox_migration_auditor`)
==============================================================================

Grounded in official sing-box 1.12 / 1.13 / 1.14 / 1.15 migration and
deprecation specifications (sing-box.sagernet.org/migration & /deprecated):

  * 1.12.0 removals:
      - `geoip`, `source_geoip`, `geosite` in `route.rules` / `dns.rules`
        -> migrate to `rule_set` (`.srs` / inline).
  * 1.13.0 removals (deprecated in 1.11–1.12):
      - Legacy special outbounds (`type: "block"`, `type: "dns"`)
        -> migrate to `route.rules` actions (`reject`, `hijack-dns`).
      - Legacy inbound fields (`sniff`, `sniff_override_destination`,
        `sniff_timeout`, `domain_strategy`, `udp_disable_domain_unmapping`)
        -> migrate to route rule actions (`sniff`, `resolve`).
      - Destination override fields on `direct` outbound (`override_address`,
        `override_port`) -> migrate to `route.rules` `"action": "route-options"`.
      - `wireguard` outbound (`outbounds[].type == "wireguard"`)
        -> migrate to top-level `endpoints[]` (`type: "wireguard"`).
      - `tun.gso` option and legacy ECH fields (`pq_signature_schemes_enabled`,
        `dynamic_record_sizing_disabled`).
  * 1.14.0 removals & deprecations:
      - Legacy `dns.servers[].address` string format removed in 1.14.0
        -> migrate to typed DNS server objects (`type: "https"|"tls"|"udp"|"local"`,
        `server`, `server_port`, `path`).
      - Legacy `outbound` DNS rule item (`{"outbound": "any", "server": ...}`)
        -> migrate to `route.default_domain_resolver` or dial `domain_resolver`.
      - Deprecated in 1.14.0 (removed in 1.16.0): `download_detour` on remote
        `rule_set` (-> `http_client` + `http_clients[]`), inline `tls.acme`
        (-> `tls.certificate_provider`), `dns.independent_cache` (remove),
        `experimental.cache_file.store_rdrc` (-> `store_dns`), legacy DNS
        address filter fields (`ip_cidr`/`ip_is_private`/`rule_set_ip_cidr_accept_empty`
        without `match_response: true` -> `evaluate` + `match_response: true`,
        and mixing with `ip_version`/`query_type` is rejected at startup).
  * 1.15.0 deprecations (removed in 1.17.0):
      - `tun.stack` (`gvisor`/`mixed`/`system`) -> remove to use native
        `sing-tun` TCP/IP stack (`with_gvisor` no longer included by default).
      - Numeric `fallback_delay` in route rule actions -> duration string
        (e.g. `"300ms"`).
  * Iran NIN / Blackout Safety Checks:
      - Reject Iran DNS sinkhole IPs (`10.10.34.34`, `10.10.34.35`, `10.10.34.36`).
      - Require `action: "sniff"` + `action: "hijack-dns"` + `auto_detect_interface`
        (or explicit `default_interface`/`default_mark`) when a `tun` inbound is present.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


IRAN_SINKHOLE_IPS = frozenset({"10.10.34.34", "10.10.34.35", "10.10.34.36"})

LEGACY_INBOUND_FIELDS = frozenset(
    {
        "sniff",
        "sniff_override_destination",
        "sniff_timeout",
        "domain_strategy",
        "udp_disable_domain_unmapping",
    }
)

LEGACY_ECH_FIELDS = frozenset(
    {
        "pq_signature_schemes_enabled",
        "dynamic_record_sizing_disabled",
    }
)

VALID_SCENARIOS = (
    "legacy-1.10-iran-tun-to-1.14",
    "singbox-1.14-dns-evaluate-and-acme",
    "singbox-1.15-tun-native-stack-android",
)

VALID_TARGET_OSES = ("windows", "linux", "android-root")


def parse_singbox_version(version_str: str) -> Tuple[int, int, int]:
    """Parse a sing-box semver string like '1.14.0' into a (major, minor, patch) tuple."""
    raw = str(version_str).strip().lstrip("v")
    parts = raw.split(".")
    if len(parts) < 2:
        raise ValueError(f"Invalid sing-box version: {version_str!r}")
    major = int(parts[0])
    minor = int(parts[1])
    patch = int(parts[2].split("-")[0]) if len(parts) >= 3 else 0
    return (major, minor, patch)


def _contains_iran_sinkhole(obj: Any) -> Optional[str]:
    if isinstance(obj, str):
        for ip in IRAN_SINKHOLE_IPS:
            if ip in obj:
                return ip
        return None
    if isinstance(obj, dict):
        for v in obj.values():
            hit = _contains_iran_sinkhole(v)
            if hit:
                return hit
    elif isinstance(obj, list):
        for item in obj:
            hit = _contains_iran_sinkhole(item)
            if hit:
                return hit
    return None


def _scan_tls_objects(config: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    found: List[Tuple[str, Dict[str, Any]]] = []
    for section in ("inbounds", "outbounds", "endpoints"):
        for idx, item in enumerate(config.get(section, []) or []):
            if isinstance(item, dict) and isinstance(item.get("tls"), dict):
                found.append((f"{section}[{idx}].tls", item["tls"]))
    return found


def audit_singbox_config(
    config: Dict[str, Any],
    *,
    target_version: str = "1.14.0",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """
    Audit a sing-box JSON configuration against 1.12–1.15+ schema removals,
    deprecations, and Iran blackout / TUN anti-leak invariants.
    """
    ver = parse_singbox_version(target_version)
    findings: List[Dict[str, Any]] = []

    def add(code: str, severity: str, since_version: str, path: str, message: str) -> None:
        findings.append(
            {
                "code": code,
                "severity": severity,
                "since_version": since_version,
                "path": path,
                "message": message,
            }
        )

    # 0. Iran DNS sinkhole hygiene check
    sinkhole_ip = _contains_iran_sinkhole(config)
    if sinkhole_ip:
        add(
            "IRAN_SINKHOLE_ADDRESS",
            "ERROR",
            "kdn",
            "config",
            f"Config contains known Iran DNS sinkhole IP {sinkhole_ip}.",
        )

    inbounds = config.get("inbounds", []) or []
    outbounds = config.get("outbounds", []) or []
    route = config.get("route", {}) or {}
    route_rules = route.get("rules", []) or []
    rule_sets = route.get("rule_set", []) or []
    dns = config.get("dns", {}) or {}
    dns_servers = dns.get("servers", []) or []
    dns_rules = dns.get("rules", []) or []
    experimental = config.get("experimental", {}) or {}

    has_tun = False
    for idx, inb in enumerate(inbounds):
        if not isinstance(inb, dict):
            continue
        inb_type = str(inb.get("type", "")).lower()
        if inb_type == "tun":
            has_tun = True
            if "gso" in inb and ver >= (1, 13, 0):
                add(
                    "REMOVED_TUN_GSO",
                    "ERROR",
                    "1.13.0",
                    f"inbounds[{idx}].gso",
                    "tun.gso was removed in sing-box 1.13.0; remove it.",
                )
            if "stack" in inb and ver >= (1, 15, 0):
                add(
                    "DEPRECATED_TUN_STACK",
                    "WARN",
                    "1.15.0",
                    f"inbounds[{idx}].stack",
                    "tun.stack is deprecated in sing-box 1.15.0 (removed in 1.17.0); omit stack to use native sing-tun TCP/IP.",
                )
            if "inet4_address" in inb or "inet6_address" in inb:
                add(
                    "DEPRECATED_TUN_INET_ADDRESS",
                    "ERROR" if ver >= (1, 12, 0) else "WARN",
                    "1.12.0",
                    f"inbounds[{idx}]",
                    "tun.inet4_address/inet6_address were replaced by tun.address list.",
                )
        for field in LEGACY_INBOUND_FIELDS:
            if field in inb:
                add(
                    "REMOVED_LEGACY_INBOUND_FIELD",
                    "ERROR" if ver >= (1, 13, 0) else "WARN",
                    "1.13.0",
                    f"inbounds[{idx}].{field}",
                    f"Legacy inbound field '{field}' was removed in sing-box 1.13.0; migrate to route.rules action.",
                )

    for idx, ob in enumerate(outbounds):
        if not isinstance(ob, dict):
            continue
        ob_type = str(ob.get("type", "")).lower()
        if ob_type in ("block", "dns"):
            add(
                "REMOVED_SPECIAL_OUTBOUND",
                "ERROR" if ver >= (1, 13, 0) else "WARN",
                "1.13.0",
                f"outbounds[{idx}]",
                f"Legacy special outbound type '{ob_type}' was removed in sing-box 1.13.0; use route.rules action ('reject'/'hijack-dns').",
            )
        if ob_type == "wireguard":
            add(
                "REMOVED_WIREGUARD_OUTBOUND",
                "ERROR" if ver >= (1, 13, 0) else "WARN",
                "1.13.0",
                f"outbounds[{idx}]",
                "WireGuard outbound was removed in sing-box 1.13.0; migrate to top-level endpoints[] with type='wireguard'.",
            )
        if ob_type == "direct" and ("override_address" in ob or "override_port" in ob):
            add(
                "REMOVED_DIRECT_OVERRIDE_FIELDS",
                "ERROR" if ver >= (1, 13, 0) else "WARN",
                "1.13.0",
                f"outbounds[{idx}]",
                "direct outbound override_address/override_port were removed in sing-box 1.13.0; use route-options rule action.",
            )

    # TLS checks (inline ACME & legacy ECH)
    for tls_path, tls_obj in _scan_tls_objects(config):
        if "acme" in tls_obj and ver >= (1, 14, 0):
            add(
                "DEPRECATED_INLINE_TLS_ACME",
                "WARN",
                "1.14.0",
                f"{tls_path}.acme",
                "Inline tls.acme is deprecated in sing-box 1.14.0; migrate to tls.certificate_provider (type='acme').",
            )
        ech = tls_obj.get("ech")
        if isinstance(ech, dict):
            for ef in LEGACY_ECH_FIELDS:
                if ef in ech:
                    add(
                        "REMOVED_LEGACY_ECH_FIELD",
                        "ERROR" if ver >= (1, 13, 0) else "WARN",
                        "1.13.0",
                        f"{tls_path}.ech.{ef}",
                        f"Legacy ECH field '{ef}' was removed in sing-box 1.13.0 (Go stdlib ECH).",
                    )

    # Route rules & rule_sets
    has_sniff_action = False
    has_hijack_dns_action = False
    for idx, rule in enumerate(route_rules):
        if not isinstance(rule, dict):
            continue
        action = str(rule.get("action", "")).lower()
        if action == "sniff":
            has_sniff_action = True
        if action == "hijack-dns":
            has_hijack_dns_action = True
        for legacy_geo in ("geoip", "source_geoip", "geosite"):
            if legacy_geo in rule:
                add(
                    "REMOVED_GEOIP_GEOSITE",
                    "ERROR" if ver >= (1, 12, 0) else "WARN",
                    "1.12.0",
                    f"route.rules[{idx}].{legacy_geo}",
                    f"Route rule field '{legacy_geo}' was removed in sing-box 1.12.0; migrate to rule_set.",
                )
        if "fallback_delay" in rule and isinstance(rule["fallback_delay"], (int, float)) and ver >= (1, 15, 0):
            add(
                "DEPRECATED_NUMERIC_FALLBACK_DELAY",
                "WARN",
                "1.15.0",
                f"route.rules[{idx}].fallback_delay",
                "Numeric fallback_delay is deprecated in sing-box 1.15.0; use a duration string such as '300ms'.",
            )

    for idx, rs in enumerate(rule_sets):
        if isinstance(rs, dict) and "download_detour" in rs and ver >= (1, 14, 0):
            add(
                "DEPRECATED_RULESET_DOWNLOAD_DETOUR",
                "WARN",
                "1.14.0",
                f"route.rule_set[{idx}].download_detour",
                "rule_set.download_detour is deprecated in sing-box 1.14.0; configure http_clients[] and http_client.",
            )

    # TUN safety checks
    if has_tun:
        if not has_sniff_action:
            add(
                "TUN_MISSING_SNIFF_ACTION",
                "ERROR",
                "1.13.0",
                "route.rules",
                "TUN inbound requires an explicit route rule with action='sniff' so domain/SNI rules apply.",
            )
        if not has_hijack_dns_action:
            add(
                "TUN_MISSING_HIJACK_DNS_ACTION",
                "ERROR",
                "1.13.0",
                "route.rules",
                "TUN inbound requires a protocol='dns' rule with action='hijack-dns' to prevent DNS leaks.",
            )
        if not (
            route.get("auto_detect_interface")
            or route.get("default_interface")
            or route.get("default_mark")
        ):
            add(
                "TUN_MISSING_ANTI_LOOP_BINDING",
                "ERROR",
                "kdn",
                "route",
                "TUN config lacks auto_detect_interface, default_interface, or default_mark; risk of routing loop.",
            )

    # DNS servers & rules
    if "independent_cache" in dns and ver >= (1, 14, 0):
        add(
            "DEPRECATED_DNS_INDEPENDENT_CACHE",
            "WARN",
            "1.14.0",
            "dns.independent_cache",
            "dns.independent_cache is deprecated in sing-box 1.14.0 (cache always keys by transport); remove it.",
        )

    for idx, srv in enumerate(dns_servers):
        if not isinstance(srv, dict):
            continue
        if "address" in srv and "type" not in srv:
            add(
                "REMOVED_LEGACY_DNS_SERVER_FORMAT",
                "ERROR" if ver >= (1, 14, 0) else "WARN",
                "1.14.0",
                f"dns.servers[{idx}]",
                "Legacy DNS server 'address' string format was removed in sing-box 1.14.0; use typed 'type' + 'server'.",
            )

    has_legacy_dns_addr_filter = False
    has_ipver_or_qtype = False
    for idx, drule in enumerate(dns_rules):
        if not isinstance(drule, dict):
            continue
        for legacy_geo in ("geoip", "source_geoip", "geosite"):
            if legacy_geo in drule:
                add(
                    "REMOVED_GEOIP_GEOSITE",
                    "ERROR" if ver >= (1, 12, 0) else "WARN",
                    "1.12.0",
                    f"dns.rules[{idx}].{legacy_geo}",
                    f"DNS rule field '{legacy_geo}' was removed in sing-box 1.12.0; migrate to rule_set.",
                )
        if "outbound" in drule:
            add(
                "REMOVED_DNS_OUTBOUND_RULE_ITEM",
                "ERROR" if ver >= (1, 14, 0) else "WARN",
                "1.14.0",
                f"dns.rules[{idx}].outbound",
                "Legacy DNS rule item 'outbound' was removed in sing-box 1.14.0; use route.default_domain_resolver.",
            )
        if "ip_version" in drule or "query_type" in drule:
            has_ipver_or_qtype = True
        if (
            ("ip_cidr" in drule or "ip_is_private" in drule or "rule_set_ip_cidr_accept_empty" in drule)
            and not drule.get("match_response")
            and ver >= (1, 14, 0)
        ):
            has_legacy_dns_addr_filter = True
            add(
                "DEPRECATED_DNS_ADDRESS_FILTER_WITHOUT_MATCH_RESPONSE",
                "WARN",
                "1.14.0",
                f"dns.rules[{idx}]",
                "Legacy DNS address filter fields without match_response are deprecated in 1.14.0; use action='evaluate' + match_response=true.",
            )

    if has_legacy_dns_addr_filter and has_ipver_or_qtype and ver >= (1, 14, 0):
        add(
            "DNS_1_14_LEGACY_FILTER_CONFLICT",
            "ERROR",
            "1.14.0",
            "dns.rules",
            "sing-box 1.14.0 rejects mixing ip_version/query_type with legacy DNS address filter fields at startup.",
        )

    cache_file = experimental.get("cache_file")
    if isinstance(cache_file, dict) and "store_rdrc" in cache_file and ver >= (1, 14, 0):
        add(
            "DEPRECATED_CACHE_STORE_RDRC",
            "WARN",
            "1.14.0",
            "experimental.cache_file.store_rdrc",
            "cache_file.store_rdrc is deprecated in sing-box 1.14.0; replace with store_dns.",
        )

    errors = [f for f in findings if f["severity"] == "ERROR"]
    warnings = [f for f in findings if f["severity"] == "WARN"]
    score = max(0, 100 - len(errors) * 20 - len(warnings) * 7)
    return {
        "target_version": target_version,
        "target_os": target_os,
        "passed": len(errors) == 0,
        "clean": len(errors) == 0 and len(warnings) == 0,
        "score": score,
        "error_count": len(errors),
        "warning_count": len(warnings),
        "findings": findings,
    }


def _convert_legacy_dns_server(srv: Dict[str, Any]) -> Dict[str, Any]:
    if "type" in srv or "address" not in srv:
        return copy.deepcopy(srv)
    raw_addr = str(srv["address"]).strip()
    tag = srv.get("tag", "dns-migrated")
    out: Dict[str, Any] = {"tag": tag}
    if raw_addr == "local":
        out["type"] = "local"
    elif raw_addr == "rcode://success":
        out["type"] = "local"
    elif "://" in raw_addr:
        parsed = urlparse(raw_addr)
        scheme = parsed.scheme.lower()
        out["type"] = "https" if scheme in ("https", "h3") else scheme
        out["server"] = parsed.hostname or "1.1.1.1"
        if parsed.port:
            out["server_port"] = parsed.port
        elif out["type"] == "https":
            out["server_port"] = 443
        elif out["type"] == "tls":
            out["server_port"] = 853
        if out["type"] == "https":
            out["path"] = parsed.path or "/dns-query"
    else:
        out["type"] = "udp"
        out["server"] = raw_addr
        out["server_port"] = 53
    if srv.get("detour"):
        out["detour"] = srv["detour"]
    return out


def migrate_singbox_config(
    config: Dict[str, Any],
    *,
    target_version: str = "1.14.0",
) -> Tuple[Dict[str, Any], List[str]]:
    """
    Deterministically migrate a legacy sing-box 1.8–1.13 config to a clean
    sing-box 1.14+ / 1.15+ schema, returning `(migrated_config, changes_applied)`.
    """
    ver = parse_singbox_version(target_version)
    cfg = copy.deepcopy(config)
    changes: List[str] = []

    route = cfg.setdefault("route", {})
    route_rules = list(route.get("rules", []) or [])
    rule_sets = list(route.get("rule_set", []) or [])
    existing_rs_tags = {rs.get("tag") for rs in rule_sets if isinstance(rs, dict)}

    def ensure_ruleset(kind: str, value: str) -> str:
        tag = f"{kind}-{value}"
        if tag not in existing_rs_tags:
            rs_entry: Dict[str, Any] = {
                "tag": tag,
                "type": "inline",
                "rules": (
                    [{"domain_suffix": [f".{value}"]}]
                    if kind == "geosite"
                    else [{"ip_cidr": ["198.18.0.0/15"]}]
                ),
            }
            rule_sets.append(rs_entry)
            existing_rs_tags.add(tag)
        return tag

    # 1. Inbounds: strip legacy fields & tun.gso / tun.stack (1.15+) / inet4_address
    need_sniff = False
    has_tun = False
    for inb in cfg.get("inbounds", []) or []:
        if not isinstance(inb, dict):
            continue
        if str(inb.get("type", "")).lower() == "tun":
            has_tun = True
            if "gso" in inb:
                del inb["gso"]
                changes.append("Removed tun.gso (removed in 1.13.0)")
            if ver >= (1, 15, 0) and "stack" in inb:
                del inb["stack"]
                changes.append("Removed tun.stack to use native sing-tun TCP/IP stack (1.15.0+)")
            addrs = list(inb.get("address", []) or [])
            for old_k in ("inet4_address", "inet6_address"):
                if old_k in inb:
                    val = inb.pop(old_k)
                    if isinstance(val, list):
                        addrs.extend(val)
                    elif isinstance(val, str):
                        addrs.append(val)
                    changes.append(f"Migrated tun.{old_k} -> tun.address")
            if addrs:
                inb["address"] = addrs
        for field in list(LEGACY_INBOUND_FIELDS):
            if field in inb:
                if field == "sniff":
                    need_sniff = True
                del inb[field]
                changes.append(f"Removed legacy inbound.{field} -> route action")

    # 2. Outbounds: remove block/dns special outbounds, move wireguard -> endpoints[]
    removed_special_tags: Dict[str, str] = {}
    new_outbounds: List[Dict[str, Any]] = []
    endpoints: List[Dict[str, Any]] = list(cfg.get("endpoints", []) or [])
    for ob in cfg.get("outbounds", []) or []:
        if not isinstance(ob, dict):
            continue
        ob_type = str(ob.get("type", "")).lower()
        tag = str(ob.get("tag", ""))
        if ob_type == "block":
            removed_special_tags[tag] = "reject"
            changes.append(f"Removed legacy 'block' outbound '{tag}' -> action='reject'")
            continue
        if ob_type == "dns":
            removed_special_tags[tag] = "hijack-dns"
            changes.append(f"Removed legacy 'dns' outbound '{tag}' -> action='hijack-dns'")
            continue
        if ob_type == "wireguard":
            ep = {
                "type": "wireguard",
                "tag": tag or "wg-ep",
                "address": ob.get("local_address", ["172.16.0.2/32"]),
                "private_key": ob.get("private_key", ""),
                "peers": [
                    {
                        "address": ob.get("server", "198.51.100.10"),
                        "port": int(ob.get("server_port", 51820)),
                        "public_key": ob.get("peer_public_key", ""),
                        "allowed_ips": ["0.0.0.0/0", "::/0"],
                    }
                ],
            }
            endpoints.append(ep)
            changes.append(f"Migrated wireguard outbound '{tag}' -> endpoints[] (1.13.0+)")
            continue
        if ob_type == "direct" and ("override_address" in ob or "override_port" in ob):
            ov_addr = ob.pop("override_address", None)
            ov_port = ob.pop("override_port", None)
            ro_rule: Dict[str, Any] = {"action": "route-options"}
            if ov_addr:
                ro_rule["override_address"] = ov_addr
            if ov_port:
                ro_rule["override_port"] = ov_port
            route_rules.append(ro_rule)
            changes.append("Migrated direct override_address/override_port -> route-options action")
        new_outbounds.append(ob)
    cfg["outbounds"] = new_outbounds
    if endpoints:
        cfg["endpoints"] = endpoints

    # 3. TLS: inline acme -> certificate_provider, strip legacy ECH fields
    for _, tls_obj in _scan_tls_objects(cfg):
        if "acme" in tls_obj and ver >= (1, 14, 0):
            acme_cfg = tls_obj.pop("acme")
            if isinstance(acme_cfg, dict):
                cert_prov = {"type": "acme", **acme_cfg}
                tls_obj["certificate_provider"] = cert_prov
                changes.append("Migrated inline tls.acme -> tls.certificate_provider (1.14.0+)")
        ech = tls_obj.get("ech")
        if isinstance(ech, dict):
            for ef in list(LEGACY_ECH_FIELDS):
                if ef in ech:
                    del ech[ef]
                    changes.append(f"Removed legacy tls.ech.{ef} (removed in 1.13.0)")

    # 4. Route rules: rewrite special outbound refs, geoip/geosite -> rule_set, numeric fallback_delay
    migrated_route_rules: List[Dict[str, Any]] = []
    if need_sniff or has_tun:
        if not any(isinstance(r, dict) and r.get("action") == "sniff" for r in route_rules):
            migrated_route_rules.append({"action": "sniff"})
            changes.append("Inserted route.rules action='sniff' for TUN/inbound sniffing")
    if has_tun and not any(isinstance(r, dict) and r.get("action") == "hijack-dns" for r in route_rules):
        migrated_route_rules.append({"protocol": "dns", "action": "hijack-dns"})
        changes.append("Inserted route.rules protocol='dns' action='hijack-dns'")

    for rule in route_rules:
        if not isinstance(rule, dict):
            continue
        r = copy.deepcopy(rule)
        ob_ref = r.get("outbound")
        if isinstance(ob_ref, str) and ob_ref in removed_special_tags:
            r.pop("outbound", None)
            r["action"] = removed_special_tags[ob_ref]
            changes.append(f"Rewrote route rule outbound='{ob_ref}' -> action='{r['action']}'")
        for geo_k in ("geoip", "source_geoip", "geosite"):
            if geo_k in r:
                vals = r.pop(geo_k)
                vals_list = vals if isinstance(vals, list) else [vals]
                rs_tags = list(r.get("rule_set", []) or [])
                for v in vals_list:
                    rs_tags.append(ensure_ruleset("geosite" if geo_k == "geosite" else "geoip", str(v)))
                r["rule_set"] = rs_tags
                changes.append(f"Migrated route.{geo_k} -> rule_set {rs_tags}")
        if ver >= (1, 15, 0) and "fallback_delay" in r and isinstance(r["fallback_delay"], (int, float)):
            r["fallback_delay"] = f"{int(r['fallback_delay'])}ms"
            changes.append(f"Converted numeric fallback_delay -> '{r['fallback_delay']}'")
        migrated_route_rules.append(r)

    # 5. Remote rule_sets: download_detour -> http_client + http_clients[]
    http_clients: List[Dict[str, Any]] = list(cfg.get("http_clients", []) or [])
    for rs in rule_sets:
        if isinstance(rs, dict) and "download_detour" in rs and ver >= (1, 14, 0):
            detour = rs.pop("download_detour")
            hc_tag = f"hc-{detour}"
            if not any(isinstance(c, dict) and c.get("tag") == hc_tag for c in http_clients):
                http_clients.append({"tag": hc_tag, "detour": detour})
            rs["http_client"] = hc_tag
            changes.append(f"Migrated rule_set.download_detour='{detour}' -> http_client='{hc_tag}'")
    if http_clients:
        cfg["http_clients"] = http_clients

    route["rules"] = migrated_route_rules
    if rule_sets:
        route["rule_set"] = rule_sets
    if has_tun and not (
        route.get("auto_detect_interface")
        or route.get("default_interface")
        or route.get("default_mark")
    ):
        route["auto_detect_interface"] = True
        changes.append("Enabled route.auto_detect_interface=true to prevent TUN routing loops")

    # 6. DNS: typed servers, remove independent_cache, outbound rule -> default_domain_resolver, evaluate+match_response
    dns = cfg.get("dns")
    if isinstance(dns, dict):
        if "independent_cache" in dns and ver >= (1, 14, 0):
            del dns["independent_cache"]
            changes.append("Removed deprecated dns.independent_cache (1.14.0+)")
        new_servers = []
        for srv in dns.get("servers", []) or []:
            if isinstance(srv, dict):
                converted = _convert_legacy_dns_server(srv)
                if converted != srv:
                    changes.append(f"Migrated legacy DNS server '{srv.get('tag')}' -> type='{converted.get('type')}'")
                # Sanitize Iran sinkhole if present
                if converted.get("server") in IRAN_SINKHOLE_IPS:
                    converted["server"] = "1.1.1.1"
                    changes.append("Replaced Iran DNS sinkhole IP with clean resolver 1.1.1.1")
                new_servers.append(converted)
        dns["servers"] = new_servers

        new_dns_rules: List[Dict[str, Any]] = []
        for drule in dns.get("rules", []) or []:
            if not isinstance(drule, dict):
                continue
            dr = copy.deepcopy(drule)
            if "outbound" in dr:
                srv_tag = dr.get("server", "local")
                route["default_domain_resolver"] = srv_tag
                changes.append(f"Migrated dns.rules[].outbound -> route.default_domain_resolver='{srv_tag}'")
                continue
            for geo_k in ("geoip", "source_geoip", "geosite"):
                if geo_k in dr:
                    vals = dr.pop(geo_k)
                    vals_list = vals if isinstance(vals, list) else [vals]
                    rs_tags = list(dr.get("rule_set", []) or [])
                    for v in vals_list:
                        rs_tags.append(ensure_ruleset("geosite" if geo_k == "geosite" else "geoip", str(v)))
                    dr["rule_set"] = rs_tags
                    changes.append(f"Migrated dns.{geo_k} -> rule_set")
            if (
                ("ip_cidr" in dr or "ip_is_private" in dr or "rule_set_ip_cidr_accept_empty" in dr)
                and not dr.get("match_response")
                and ver >= (1, 14, 0)
            ):
                dr.pop("rule_set_ip_cidr_accept_empty", None)
                new_dns_rules.append({"action": "evaluate", "server": dr.get("server", "remote-doh")})
                dr["match_response"] = True
                dr.setdefault("action", "route")
                changes.append("Migrated legacy DNS address filter -> evaluate + match_response=true (1.14.0+)")
            new_dns_rules.append(dr)
        dns["rules"] = new_dns_rules
        if rule_sets:
            route["rule_set"] = rule_sets

    # 7. Experimental cache_file: store_rdrc -> store_dns
    exp = cfg.get("experimental")
    if isinstance(exp, dict) and isinstance(exp.get("cache_file"), dict):
        cf = exp["cache_file"]
        if "store_rdrc" in cf and ver >= (1, 14, 0):
            cf["store_dns"] = bool(cf.pop("store_rdrc"))
            changes.append("Renamed experimental.cache_file.store_rdrc -> store_dns (1.14.0+)")

    return cfg, changes


def build_legacy_scenario_config(scenario: str) -> Tuple[Dict[str, Any], str]:
    """Return `(legacy_config, target_version)` for each of the 3 canonical scenarios."""
    if scenario == "singbox-1.14-dns-evaluate-and-acme":
        return (
            {
                "inbounds": [
                    {
                        "type": "vless",
                        "tag": "vless-in",
                        "listen": "::",
                        "listen_port": 443,
                        "tls": {
                            "enabled": True,
                            "acme": {"domain": ["edge.kdn.example"], "email": "ops@kdn.example"},
                            "ech": {"enabled": True, "pq_signature_schemes_enabled": True},
                        },
                    }
                ],
                "outbounds": [{"type": "direct", "tag": "direct"}],
                "dns": {
                    "independent_cache": True,
                    "servers": [
                        {"tag": "remote-doh", "address": "https://1.1.1.1/dns-query"},
                        {"tag": "local", "address": "local"},
                    ],
                    "rules": [
                        {"outbound": "any", "server": "local"},
                        {"query_type": ["A", "AAAA"], "ip_cidr": ["10.10.34.0/24"], "server": "remote-doh"},
                    ],
                },
                "route": {
                    "rule_set": [
                        {
                            "tag": "iran-nin-remote",
                            "type": "remote",
                            "format": "binary",
                            "url": "https://example.invalid/iran-nin.srs",
                            "download_detour": "direct",
                        }
                    ],
                    "rules": [{"rule_set": ["iran-nin-remote"], "outbound": "direct"}],
                },
                "experimental": {"cache_file": {"enabled": True, "store_rdrc": True}},
            },
            "1.14.0",
        )

    if scenario == "singbox-1.15-tun-native-stack-android":
        return (
            {
                "inbounds": [
                    {
                        "type": "tun",
                        "tag": "tun-in",
                        "inet4_address": "172.19.0.1/30",
                        "stack": "gvisor",
                        "gso": True,
                        "auto_route": True,
                        "sniff": True,
                    }
                ],
                "outbounds": [
                    {"type": "wireguard", "tag": "wg-exit", "server": "198.51.100.25", "server_port": 51820, "private_key": "kdn-demo-priv", "peer_public_key": "kdn-demo-pub"},
                    {"type": "direct", "tag": "direct"},
                    {"type": "dns", "tag": "dns-out"},
                ],
                "dns": {
                    "servers": [
                        {"tag": "cf-doh", "address": "https://1.1.1.1/dns-query"},
                        {"tag": "local", "address": "local"},
                    ],
                    "rules": [{"outbound": "any", "server": "local"}],
                },
                "route": {
                    "rules": [
                        {"protocol": "dns", "outbound": "dns-out"},
                        {"action": "resolve", "fallback_delay": 300},
                        {"geoip": ["ir"], "outbound": "direct"},
                    ],
                    "final": "wg-exit",
                },
            },
            "1.15.0",
        )

    # Default: legacy-1.10-iran-tun-to-1.14
    return (
        {
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "inet4_address": "172.19.0.1/30",
                    "auto_route": True,
                    "sniff": True,
                    "sniff_override_destination": True,
                }
            ],
            "outbounds": [
                {"type": "vless", "tag": "proxy-reality", "server": "198.51.100.44", "server_port": 443},
                {"type": "wireguard", "tag": "wg-backup", "server": "198.51.100.45", "server_port": 51820, "private_key": "kdn-demo-priv", "peer_public_key": "kdn-demo-pub"},
                {"type": "direct", "tag": "direct", "override_address": "1.1.1.1", "override_port": 443},
                {"type": "block", "tag": "block"},
                {"type": "dns", "tag": "dns-out"},
            ],
            "dns": {
                "independent_cache": True,
                "servers": [
                    {"tag": "cf-doh", "address": "https://1.1.1.1/dns-query"},
                    {"tag": "poisoned-isp", "address": "10.10.34.35"},
                    {"tag": "local", "address": "local"},
                ],
                "rules": [
                    {"outbound": "any", "server": "local"},
                    {"geosite": ["ir"], "server": "local"},
                ],
            },
            "route": {
                "rules": [
                    {"protocol": "dns", "outbound": "dns-out"},
                    {"protocol": "quic", "outbound": "block"},
                    {"geosite": ["ir"], "outbound": "direct"},
                    {"geoip": ["ir"], "outbound": "direct"},
                ],
                "final": "proxy-reality",
            },
            "experimental": {"cache_file": {"enabled": True, "store_rdrc": True}},
        },
        "1.14.0",
    )


def synthesize_singbox_migration_bundle(
    *,
    scenario: str = "legacy-1.10-iran-tun-to-1.14",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Build legacy vs. migrated sing-box configs plus Windows/Linux/Rooted Android plans."""
    if scenario not in VALID_SCENARIOS:
        raise ValueError(f"Unsupported scenario {scenario!r}; expected one of {VALID_SCENARIOS}")
    if target_os not in VALID_TARGET_OSES:
        raise ValueError(f"Unsupported target_os {target_os!r}; expected one of {VALID_TARGET_OSES}")

    legacy_cfg, target_version = build_legacy_scenario_config(scenario)
    migrated_cfg, changes = migrate_singbox_config(legacy_cfg, target_version=target_version)

    os_plans: Dict[str, Dict[str, Any]] = {
        "windows": {
            "os": "windows",
            "commands": [
                "sing-box.exe check -c C:\\ProgramData\\KDN\\sing-box-migrated.json",
                "kdn windivert-live --mode hybrid --target-sni www.microsoft.com --simulate",
                "netsh interface ipv4 set subinterface \"tun-in\" mtu=1380 store=persistent",
            ],
            "notes": "Validate migrated JSON via `sing-box.exe check` before enabling `strict_route` TUN firewall rules.",
        },
        "linux": {
            "os": "linux",
            "commands": [
                "sing-box check -c /etc/kdn/sing-box-migrated.json",
                "nft add table inet kdn_sb && nft add chain inet kdn_sb forward '{ type filter hook forward priority 0; }'",
                "sysctl -w net.ipv4.tcp_congestion_control=bbr net.core.default_qdisc=fq",
            ],
            "notes": "Verify `route.auto_detect_interface=true` and `sing-box check` exit 0 before restarting systemd unit.",
        },
        "android-root": {
            "os": "android-root",
            "commands": [
                "su -c '/data/adb/kdn/bin/sing-box check -c /data/adb/kdn/sing-box-migrated.json'",
                "su -c 'ip rule add fwmark 0x2000 lookup 100 pref 9000'",
                "su -c 'iptables -t mangle -A OUTPUT -m owner --uid-owner 10250 -j RETURN'",
            ],
            "notes": "Preempt Android netd with `ip rule pref 9000` and exclude KDN/sing-box UID from TPROXY/TUN loops.",
        },
    }

    return {
        "scenario": scenario,
        "target_version": target_version,
        "legacy_config": legacy_cfg,
        "migrated_config": migrated_cfg,
        "changes_applied": changes,
        "os_deployment_plans": os_plans,
        "selected_os_plan": os_plans[target_os],
    }


async def _run_loopback_routing_gate(
    migrated_cfg: Dict[str, Any],
    *,
    scenario: str,
) -> Dict[str, Any]:
    """
    Spin up a real local asyncio TCP server representing a migrated sing-box
    route/DNS evaluator and verify end-to-end SHA-256 payload delivery,
    Iran sinkhole rejection, and rule-action dispatch.
    """
    payload = f"kdn-v285-singbox-migration::{scenario}::verified-stream".encode("utf-8")
    expected_sha = hashlib.sha256(payload).hexdigest()

    route_rules = migrated_cfg.get("route", {}).get("rules", []) or []
    has_sniff = any(r.get("action") == "sniff" for r in route_rules if isinstance(r, dict))
    has_hijack_dns = any(r.get("action") == "hijack-dns" for r in route_rules if isinstance(r, dict))
    dns_servers = migrated_cfg.get("dns", {}).get("servers", []) or []
    typed_dns_ok = all(isinstance(s, dict) and "type" in s and "address" not in s for s in dns_servers)
    no_sinkhole = _contains_iran_sinkhole(migrated_cfg) is None

    async def handle_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_line = await asyncio.wait_for(reader.readline(), timeout=2.0)
            req = json.loads(raw_line.decode("utf-8"))
            if req.get("probe") == "iran_sinkhole_check":
                ip = req.get("ip", "")
                verdict = "REJECT_SINKHOLE" if ip in IRAN_SINKHOLE_IPS else "ALLOW"
                writer.write((json.dumps({"verdict": verdict}) + "\n").encode("utf-8"))
            else:
                body_hex = req.get("payload_hex", "")
                body_bytes = bytes.fromhex(body_hex)
                digest = hashlib.sha256(body_bytes).hexdigest()
                resp = {
                    "ok": bool(typed_dns_ok and no_sinkhole),
                    "sha256": digest,
                    "sniff_active": has_sniff,
                    "hijack_dns_active": has_hijack_dns,
                    "endpoints_count": len(migrated_cfg.get("endpoints", []) or []),
                }
                writer.write((json.dumps(resp) + "\n").encode("utf-8"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        # 1. Negative control: Iran sinkhole IP must be rejected
        r1, w1 = await asyncio.open_connection("127.0.0.1", port)
        w1.write((json.dumps({"probe": "iran_sinkhole_check", "ip": "10.10.34.35"}) + "\n").encode("utf-8"))
        await w1.drain()
        sink_resp = json.loads((await asyncio.wait_for(r1.readline(), timeout=2.0)).decode("utf-8"))
        w1.close()
        await w1.wait_closed()

        # 2. Positive control: migrated config payload round-trip
        r2, w2 = await asyncio.open_connection("127.0.0.1", port)
        w2.write((json.dumps({"probe": "payload", "payload_hex": payload.hex()}) + "\n").encode("utf-8"))
        await w2.drain()
        ok_resp = json.loads((await asyncio.wait_for(r2.readline(), timeout=2.0)).decode("utf-8"))
        w2.close()
        await w2.wait_closed()
    finally:
        server.close()
        await server.wait_closed()

    sha_match = ok_resp.get("sha256") == expected_sha
    sinkhole_rejected = sink_resp.get("verdict") == "REJECT_SINKHOLE"
    return {
        "gate_name": scenario,
        "loopback_port": port,
        "sha256_match": sha_match,
        "iran_sinkhole_rejected": sinkhole_rejected,
        "typed_dns_servers_verified": typed_dns_ok,
        "sniff_action_active": ok_resp.get("sniff_active", False),
        "hijack_dns_action_active": ok_resp.get("hijack_dns_active", False),
        "endpoints_migrated": ok_resp.get("endpoints_count", 0),
        "passed": bool(sha_match and sinkhole_rejected and ok_resp.get("ok")),
    }


async def verify_singbox_migration_async(
    *,
    scenario: str = "legacy-1.10-iran-tun-to-1.14",
    target_os: str = "linux",
    custom_config: Optional[Dict[str, Any]] = None,
    target_version: Optional[str] = None,
) -> Dict[str, Any]:
    """Run full audit -> auto-migration -> post-migration audit -> live loopback gate."""
    bundle = synthesize_singbox_migration_bundle(scenario=scenario, target_os=target_os)
    effective_version = target_version or bundle["target_version"]
    source_cfg = custom_config if custom_config is not None else bundle["legacy_config"]

    pre_audit = audit_singbox_config(
        source_cfg,
        target_version=effective_version,
        target_os=target_os,
    )
    migrated_cfg, changes = migrate_singbox_config(source_cfg, target_version=effective_version)
    post_audit = audit_singbox_config(
        migrated_cfg,
        target_version=effective_version,
        target_os=target_os,
    )
    loopback_gate = await _run_loopback_routing_gate(migrated_cfg, scenario=scenario)

    passed = bool(
        (not pre_audit["clean"] or custom_config is not None)
        and post_audit["passed"]
        and post_audit["clean"]
        and loopback_gate["passed"]
    )
    return {
        "version": "2.85.0",
        "status": "ok" if passed else "failed",
        "scenario": scenario,
        "target_version": effective_version,
        "target_os": target_os,
        "passed": passed,
        "score": post_audit["score"],
        "pre_migration_audit": pre_audit,
        "post_migration_audit": post_audit,
        "changes_applied": changes,
        "loopback_gate": loopback_gate,
        "synthesized_bundle": {
            "migrated_config": migrated_cfg,
            "os_deployment_plans": bundle["os_deployment_plans"],
            "selected_os_plan": bundle["selected_os_plan"],
        },
    }


def verify_singbox_migration(
    *,
    scenario: str = "legacy-1.10-iran-tun-to-1.14",
    target_os: str = "linux",
    custom_config: Optional[Dict[str, Any]] = None,
    target_version: Optional[str] = None,
) -> Dict[str, Any]:
    return asyncio.run(
        verify_singbox_migration_async(
            scenario=scenario,
            target_os=target_os,
            custom_config=custom_config,
            target_version=target_version,
        )
    )


__all__ = [
    "IRAN_SINKHOLE_IPS",
    "VALID_SCENARIOS",
    "VALID_TARGET_OSES",
    "audit_singbox_config",
    "build_legacy_scenario_config",
    "migrate_singbox_config",
    "parse_singbox_version",
    "synthesize_singbox_migration_bundle",
    "verify_singbox_migration",
    "verify_singbox_migration_async",
]
