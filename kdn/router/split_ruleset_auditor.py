"""
Project KDN v2.69.0 — Offline Per-App Split-Tunnel & GeoIP/GeoSite Rule-Set
Parity Auditor (`kdn.router.split_ruleset_auditor`)
============================================================================

Verifies cross-platform split-tunnel compilation parity, live flow decision
accuracy, GeoIP/GeoSite rule-set compilation, Iran Filternet sinkhole
sanitization, and HMAC-SHA256 OOB delta integrity completely offline across
**Windows**, **Linux**, and **Rooted Android (`su`)**, plus **sing-box**,
**Xray-core**, and **Clash/Mihomo** exports.

Honest provenance:
  - Emits `evidence_type: "local_split_ruleset_audit"` (never `"live_isp_measurement"`).
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Dict, List, Optional, Tuple

from .ruleset_compiler import (
    apply_ruleset_delta,
    build_ruleset_snapshot,
    compile_ruleset_bundle,
    compute_ruleset_delta,
    open_and_verify_delta_uri,
    seal_delta_uri,
    split_delta_sms_chunks,
)
from .split_tunnel import (
    IRAN_SINKHOLE_IPS,
    SPLIT_TUNNEL_SCENARIOS,
    SplitTunnelFlowInspector,
    SplitTunnelPolicy,
    build_default_policy,
    compile_split_tunnel_rules,
)

SPLIT_RULESET_AUDIT_SCHEMA_VERSION = "kdn.split_ruleset_audit.v1"
SUPPORTED_TARGET_OSES: Tuple[str, ...] = ("windows", "linux", "android-root")


def _grade_from_score(score: int) -> str:
    if score >= 95:
        return "A_PARITY_VERIFIED"
    if score >= 80:
        return "B_MINOR_DRIFT"
    if score >= 60:
        return "C_PARTIAL_PARITY"
    return "F_PARITY_BROKEN"


def build_split_ruleset_audit_os_commands(
    target_os: str = "linux",
    scenario: str = "iran-nin-banking-direct",
    profile: str = "iran-nin-full",
) -> Dict[str, Any]:
    os_norm = target_os.strip().lower()
    if os_norm not in SUPPORTED_TARGET_OSES:
        raise ValueError(
            f"Unsupported target_os '{target_os}'. Supported: {', '.join(SUPPORTED_TARGET_OSES)}"
        )

    if os_norm == "windows":
        commands = [
            f"kdn --json split-ruleset-audit --target-os windows --scenario {scenario} --profile {profile}",
            "powershell -Command \"Get-DnsClientNrptRule | Where-Object {$_.Comment -like 'KDN-*'}\"",
            "powershell -Command \"Get-NetFirewallRule -DisplayName 'KDN*' | Select-Object DisplayName,Enabled,Action\"",
        ]
        notes = "Audits Windows NRPT split-DNS (.ir direct vs . stub) and per-process Firewall parity."
    elif os_norm == "linux":
        commands = [
            f"kdn --json split-ruleset-audit --target-os linux --scenario {scenario} --profile {profile}",
            "ip rule show | grep -E 'pref 9000|0x2000'",
            "nft list table inet kdn_split_tunnel",
        ]
        notes = "Audits Linux nftables cgroupv2/skuid split-tunnel chains and fwmark policy routing."
    else:
        commands = [
            f"kdn --json split-ruleset-audit --target-os android-root --scenario {scenario} --profile {profile}",
            "su -c \"settings get global private_dns_mode && ip rule show | grep 9000\"",
            "su -c \"iptables -t mangle -S KDN_SPLIT\"",
        ]
        notes = "Audits Rooted Android (su) per-UID iptables mangle rules, netd pref 9000 bypass, and applist.conf."

    return {
        "target_os": os_norm,
        "scenario": scenario,
        "profile": profile,
        "commands": commands,
        "notes": notes,
    }


def audit_split_tunnel_compilation(
    scenario: str = "iran-nin-banking-direct",
    policy: Optional[SplitTunnelPolicy] = None,
) -> Dict[str, Any]:
    """Audit compiled split-tunnel rules across Windows, Linux, Rooted Android, sing-box, and Xray-core."""
    if policy is None:
        if scenario not in SPLIT_TUNNEL_SCENARIOS:
            raise ValueError(
                f"Unsupported scenario '{scenario}'. Supported: {', '.join(SPLIT_TUNNEL_SCENARIOS)}"
            )
        policy = build_default_policy(scenario=scenario)

    compiled = compile_split_tunnel_rules(policy)
    findings: List[str] = []

    win_text = "\n".join(compiled.get("windows", []))
    linux_text = "\n".join(compiled.get("linux", []))
    android_text = "\n".join(compiled.get("android_root", []))
    applist_text = str(compiled.get("android_applist_conf", ""))
    singbox_rules = compiled.get("singbox_route", {}).get("route", {}).get("rules", [])
    xray_routing = compiled.get("xray_routing", {}).get("routing", {})
    xray_rules = xray_routing.get("rules", [])

    windows_nrpt_ok = (
        "Add-DnsClientNrptRule" in win_text
        and "127.0.0.1" in win_text
        and ".ir" in win_text
    )
    if not windows_nrpt_ok:
        findings.append("Windows split-tunnel missing NRPT split-DNS (.ir direct / 127.0.0.1 stub) rules.")

    linux_nft_ok = (
        "ip rule add pref 9000" in linux_text
        and "nft add table inet kdn_split_tunnel" in linux_text
    )
    if not linux_nft_ok:
        findings.append("Linux split-tunnel missing pref 9000 fwmark rule or inet kdn_split_tunnel nftables table.")

    android_su_ok = (
        "private_dns_mode off" in android_text
        and "ip rule add pref 9000" in android_text
        and "iptables -t mangle" in android_text
        and "ROUTING_MARK=" in applist_text
        and "BYPASS_PACKAGES=" in applist_text
    )
    if not android_su_ok:
        findings.append("Rooted Android split-tunnel missing Private DNS off, pref 9000, mangle chain, or applist.conf.")

    singbox_ok = isinstance(singbox_rules, list) and len(singbox_rules) >= 3
    if not singbox_ok:
        findings.append("sing-box route.rules has fewer than 3 split-tunnel rules.")

    xray_ok = (
        isinstance(xray_rules, list)
        and len(xray_rules) >= 3
        and bool(xray_routing.get("domainStrategy"))
    )
    if not xray_ok:
        findings.append("Xray-core routing.rules missing domainStrategy or sufficient rules.")

    # Verify compiled OS commands do not accidentally whitelist Iran sinkholes in DIRECT rules
    no_sinkhole_in_direct = not any(
        sip in win_text for sip in IRAN_SINKHOLE_IPS
    )
    if not no_sinkhole_in_direct:
        findings.append("Iran Filternet sinkhole IP leaked into Windows NRPT/direct rules.")

    checks = {
        "windows_nrpt_split_ok": windows_nrpt_ok,
        "linux_nftables_fwmark_ok": linux_nft_ok,
        "android_root_tproxy_applist_ok": android_su_ok,
        "singbox_route_rules_ok": singbox_ok,
        "xray_routing_rules_ok": xray_ok,
        "no_sinkhole_in_direct_rules": no_sinkhole_in_direct,
    }
    passed = sum(1 for ok in checks.values() if ok)
    score = round(100 * passed / len(checks))

    return {
        "valid": all(checks.values()),
        "score": score,
        "scenario": policy.profile_name,
        "targets_verified": 5,
        "rule_counts": {
            "windows": len(compiled.get("windows", [])),
            "linux": len(compiled.get("linux", [])),
            "android_root": len(compiled.get("android_root", [])),
            "singbox_route_rules": len(singbox_rules),
            "xray_routing_rules": len(xray_rules),
        },
        "checks": checks,
        "findings": findings,
    }


def audit_split_flow_matrix(
    scenario: str = "iran-nin-banking-direct",
    policy: Optional[SplitTunnelPolicy] = None,
) -> Dict[str, Any]:
    """Audit live SplitTunnelFlowInspector verdicts across 6 canonical blackout flows."""
    if policy is None:
        policy = build_default_policy(scenario=scenario)

    inspector = SplitTunnelFlowInspector(policy)
    probes: List[Tuple[str, str, Dict[str, Any], str]] = [
        (
            "iran_banking_shaparak",
            "Iran Domestic Banking (shaparak.ir)",
            {"protocol": "tcp", "dst_ip": "185.143.232.10", "dst_port": 443, "domain": "shaparak.ir"},
            "DIRECT",
        ),
        (
            "iran_cdn_aparat",
            "Iran Domestic CDN (aparat.com)",
            {"protocol": "tcp", "dst_ip": "185.143.232.20", "dst_port": 443, "domain": "aparat.com"},
            "DIRECT",
        ),
        (
            "intl_blocked_github",
            "International Blocked (api.github.com)",
            {"protocol": "tcp", "dst_ip": "140.82.113.4", "dst_port": 443, "domain": "api.github.com"},
            "TUNNEL",
        ),
        (
            "iran_dns_sinkhole",
            "Iran DPI Sinkhole (10.10.34.35)",
            {"protocol": "tcp", "dst_ip": "10.10.34.35", "dst_port": 443, "domain": "blocked.org"},
            "BLOCK",
        ),
        (
            "android_dot_853",
            "Android Private DNS DoT (:853)",
            {"protocol": "tcp", "dst_ip": "1.1.1.1", "dst_port": 853, "domain": "one.one.one.one"},
            "BLOCK",
        ),
        (
            "quic_udp443_bypass",
            "QUIC UDP/443 Bypass (youtube.com)",
            {"protocol": "udp", "dst_ip": "142.250.72.46", "dst_port": 443, "domain": "youtube.com"},
            "BLOCK",
        ),
    ]

    results: List[Dict[str, Any]] = []
    findings: List[str] = []
    passed = 0

    for probe_id, title, kwargs, expected_action in probes:
        dec = inspector.inspect_flow(publish_event=False, **kwargs)
        matched = dec.action == expected_action
        if matched:
            passed += 1
        else:
            findings.append(
                f"Flow '{probe_id}' returned '{dec.action}' instead of expected '{expected_action}' ({dec.reason})."
            )
        results.append(
            {
                "flow_id": probe_id,
                "title": title,
                "expected_action": expected_action,
                "actual_action": dec.action,
                "matched_rule": dec.matched_rule,
                "reason": dec.reason,
                "passed": matched,
            }
        )

    score = round(100 * passed / len(probes))
    return {
        "valid": passed == len(probes),
        "score": score,
        "passed_flows": passed,
        "total_flows": len(probes),
        "flows": results,
        "findings": findings,
    }


def audit_ruleset_bundle_and_delta(
    profile: str = "iran-nin-full",
    target_os: str = "linux",
    signing_key: str = "kdn-v269-audit-key",
) -> Dict[str, Any]:
    """Audit GeoIP/GeoSite bundle compilation, sinkhole sanitization, and HMAC OOB delta round-trip."""
    base_snap = build_ruleset_snapshot(
        profile=profile,
        revision="2026.12.15-r1",
        signing_key=signing_key,
    )
    updated_snap = build_ruleset_snapshot(
        profile=profile,
        revision="2026.12.15-r2",
        extra_direct_domains=["newbank.ir"],
        extra_direct_cidrs=["185.147.180.0/22", "10.10.34.34/32"],
        signing_key=signing_key,
    )

    bundle = compile_ruleset_bundle(updated_snap, target_os=target_os)
    findings: List[str] = []

    # 1. Verify Iran sinkhole CIDR was stripped during snapshot build
    sinkhole_sanitized = not any(
        any(sip in cidr for sip in IRAN_SINKHOLE_IPS) for cidr in updated_snap.direct_cidrs
    )
    if not sinkhole_sanitized:
        findings.append("Poisoned Iran sinkhole CIDR was not stripped from direct_cidrs.")

    # 2. Verify sing-box v3 source format + Xray + Clash + cross-OS platform rules
    sb = bundle.get("singbox", {})
    singbox_v3_ok = (
        sb.get("geosite_ir_json", {}).get("version") == 3
        and sb.get("geoip_ir_json", {}).get("version") == 3
        and sb.get("block_sinkholes_json", {}).get("version") == 3
    )
    if not singbox_v3_ok:
        findings.append("sing-box GeoSite/GeoIP/sinkhole source bundles are not version 3.")

    xray_ok = bool(bundle.get("xray", {}).get("routing", {}).get("rules"))
    if not xray_ok:
        findings.append("Compiled Xray-core ruleset bundle has empty routing rules.")

    clash_yaml = str(bundle.get("clash_provider_yaml", ""))
    clash_ok = (
        "DOMAIN-SUFFIX," in clash_yaml
        and not any(sip in clash_yaml for sip in IRAN_SINKHOLE_IPS)
    )
    if not clash_ok:
        findings.append("Clash/Mihomo provider YAML missing DOMAIN-SUFFIX entries or leaked sinkhole IP.")

    platform_rules = bundle.get("platform_rules", {})
    platform_parity_ok = all(
        bool(platform_rules.get(k)) for k in ("windows", "linux", "android_root")
    )
    if not platform_parity_ok:
        findings.append("Compiled ruleset platform_rules missing one of windows/linux/android_root.")

    # 3. Verify signed OOB delta URI, 140-char SMS chunking, apply hash parity, and tamper rejection
    delta = compute_ruleset_delta(base_snap, updated_snap, signing_key=signing_key)
    uri = seal_delta_uri(delta, signing_key=signing_key)
    sms_chunks = split_delta_sms_chunks(uri)
    sms_chunks_ok = bool(sms_chunks) and all(len(c) <= 140 for c in sms_chunks)
    if not sms_chunks_ok:
        findings.append("OOB delta SMS chunks exceeded 140-character limit or were empty.")

    opened = open_and_verify_delta_uri(uri, signing_key=signing_key)
    applied = apply_ruleset_delta(base_snap, opened, signing_key=signing_key)
    delta_roundtrip_ok = applied.compute_hash() == updated_snap.compute_hash()
    if not delta_roundtrip_ok:
        findings.append("Applied OOB ruleset delta hash did not match target snapshot hash.")

    tamper_rejected = False
    try:
        open_and_verify_delta_uri(uri[:-4] + "XXXX", signing_key=signing_key)
    except Exception:
        tamper_rejected = True
    if not tamper_rejected:
        findings.append("Corrupted OOB ruleset delta URI was not rejected.")

    checks = {
        "sinkhole_cidr_sanitized": sinkhole_sanitized,
        "singbox_source_v3_ok": singbox_v3_ok,
        "xray_bundle_ok": xray_ok,
        "clash_provider_clean": clash_ok,
        "platform_rules_3os_ok": platform_parity_ok,
        "oob_sms_chunks_140_ok": sms_chunks_ok,
        "oob_delta_roundtrip_hash_ok": delta_roundtrip_ok,
        "oob_delta_tamper_rejected": tamper_rejected,
    }
    passed = sum(1 for ok in checks.values() if ok)
    score = round(100 * passed / len(checks))

    return {
        "valid": all(checks.values()),
        "score": score,
        "profile": profile,
        "base_revision": base_snap.revision,
        "target_revision": updated_snap.revision,
        "sms_chunk_count": len(sms_chunks),
        "max_sms_chunk_len": max((len(c) for c in sms_chunks), default=0),
        "bundle_sha256": bundle.get("sha256", ""),
        "checks": checks,
        "findings": findings,
    }


def audit_split_ruleset_suite(
    *,
    target_os: str = "linux",
    scenario: str = "iran-nin-banking-direct",
    profile: str = "iran-nin-full",
) -> Dict[str, Any]:
    """Run the full offline Per-App Split-Tunnel & GeoIP/GeoSite Rule-Set Parity Audit."""
    os_plan = build_split_ruleset_audit_os_commands(
        target_os=target_os,
        scenario=scenario,
        profile=profile,
    )
    compilation_audit = audit_split_tunnel_compilation(scenario=scenario)
    flow_matrix_audit = audit_split_flow_matrix(scenario=scenario)
    ruleset_audit = audit_ruleset_bundle_and_delta(
        profile=profile,
        target_os=os_plan["target_os"],
    )

    # Weighted parity score: 35% compilation parity + 35% flow decision matrix + 30% ruleset/OOB delta
    overall_score = round(
        0.35 * compilation_audit["score"]
        + 0.35 * flow_matrix_audit["score"]
        + 0.30 * ruleset_audit["score"]
    )
    overall_valid = (
        compilation_audit["valid"]
        and flow_matrix_audit["valid"]
        and ruleset_audit["valid"]
    )
    grade = _grade_from_score(overall_score)

    all_findings = (
        compilation_audit["findings"]
        + flow_matrix_audit["findings"]
        + ruleset_audit["findings"]
    )

    payload: Dict[str, Any] = {
        "ok": True,
        "schema_version": SPLIT_RULESET_AUDIT_SCHEMA_VERSION,
        "evidence_type": "local_split_ruleset_audit",
        "overall_valid": overall_valid,
        "parity_score": overall_score,
        "grade": grade,
        "compilation_audit": compilation_audit,
        "flow_matrix_audit": flow_matrix_audit,
        "ruleset_audit": ruleset_audit,
        "findings": all_findings,
        "os_plan": os_plan,
    }
    digest_input = json.dumps(
        {
            "schema_version": payload["schema_version"],
            "parity_score": overall_score,
            "grade": grade,
            "compilation_checks": compilation_audit["checks"],
            "flow_passed": flow_matrix_audit["passed_flows"],
            "ruleset_checks": ruleset_audit["checks"],
        },
        sort_keys=True,
    ).encode("utf-8")
    payload["audit_sha256"] = hashlib.sha256(digest_input).hexdigest()
    return payload


__all__ = [
    "SPLIT_RULESET_AUDIT_SCHEMA_VERSION",
    "SUPPORTED_TARGET_OSES",
    "audit_ruleset_bundle_and_delta",
    "audit_split_flow_matrix",
    "audit_split_ruleset_suite",
    "audit_split_tunnel_compilation",
    "build_split_ruleset_audit_os_commands",
]
