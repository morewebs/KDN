"""
Project KDN v2.68.0 — Offline `FakeIP` / Stub DNS & Multi-Vector TUN
Leak-Matrix Auditor (`kdn.apps.dns_tun_auditor`)
====================================================================

Verifies offline before blackout cutover across Windows, Linux, and Rooted
Android (`su`):
1. RFC 2544 IPv4 (`198.18.0.0/15`) + IPv6 ULA (`fc00::/18`) `FakeIPPool`
   allocation, bidirectional reverse-lookup parity, and `SplitHorizonRouter`
   domestic-NIN vs. foreign classification.
2. RFC 1035 wire-level Iran `10.10.34.34-36` / `0.0.0.0` DNS sinkhole
   detection and clean-IP passthrough.
3. All 6 blackout leak vectors via `TransparentFakeIPBridge`:
   plaintext UDP/53, Android Private DNS DoT/853, IPv6 dual-stack RDNSS,
   QUIC UDP/443 bypass, RFC 5389 WebRTC STUN/3478, and hotspot (`wlan1`)
   forwarding — plus clean FakeIP tunnel passthrough.
4. Cross-platform remediation parity (`windows`, `linux`, `android-root`,
   `singbox_tun_fakeip`, `xray_tproxy_fakedns`).

Honest provenance: emits `evidence_type: "local_dns_tun_audit"`.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
from typing import Any, Dict, List, Optional, Sequence

from .dns_proxy import (
    DEFAULT_SINKHOLE_IPS,
    FakeIPPool,
    SplitHorizonRouter,
    _extract_a_records,
    build_dns_a_response,
    build_dns_query,
)
from .tun_leak_audit import (
    TUNBridgeConfig,
    TransparentFakeIPBridge,
    build_stun_binding_request,
    is_stun_packet,
    synthesize_tun_leak_remediation,
)

DNS_TUN_AUDIT_SCHEMA_VERSION = "kdn.dns_tun_audit.v1"
VALID_TARGET_OSES = ("windows", "linux", "android-root")
IRAN_SINKHOLE_IPS = ("10.10.34.34", "10.10.34.35", "10.10.34.36")

DEFAULT_DOMESTIC_SAMPLES = ("shaparak.ir", "cdn.aparat.com", "digikala.com")
DEFAULT_FOREIGN_SAMPLES = ("api.github.com", "www.signal.org", "cloudflare.com")


def _grade_score(score: int) -> str:
    if score >= 92:
        return "A_ZERO_LEAK_VERIFIED"
    if score >= 80:
        return "B_MINOR_WARNINGS"
    if score >= 60:
        return "C_LEAK_RISK"
    return "F_LEAK_EXPOSED"


def audit_fakeip_and_split_horizon(
    inet4_range: str = "198.18.0.0/15",
    inet6_range: str = "fc00::/18",
    domestic_samples: Sequence[str] = DEFAULT_DOMESTIC_SAMPLES,
    foreign_samples: Sequence[str] = DEFAULT_FOREIGN_SAMPLES,
) -> Dict[str, Any]:
    """Audit FakeIPPool RFC 2544/ULA bounds, reverse-lookup parity, and split-horizon routing."""
    errors: List[str] = []
    checks: Dict[str, bool] = {}

    try:
        net4 = ipaddress.IPv4Network(inet4_range, strict=False)
        rfc2544 = ipaddress.IPv4Network("198.18.0.0/15")
        checks["fakeip_v4_rfc2544_safe"] = net4.subnet_of(rfc2544)
        if not checks["fakeip_v4_rfc2544_safe"]:
            errors.append(f"IPv4 FakeIP range {inet4_range} falls outside RFC 2544 198.18.0.0/15.")
    except ValueError as exc:
        checks["fakeip_v4_rfc2544_safe"] = False
        errors.append(f"Invalid IPv4 FakeIP CIDR '{inet4_range}': {exc}")

    try:
        net6 = ipaddress.IPv6Network(inet6_range, strict=False)
        ula = ipaddress.IPv6Network("fc00::/7")
        checks["fakeip_v6_ula_safe"] = net6.subnet_of(ula)
        if not checks["fakeip_v6_ula_safe"]:
            errors.append(f"IPv6 FakeIP range {inet6_range} falls outside RFC 4193 ULA fc00::/7.")
    except ValueError as exc:
        checks["fakeip_v6_ula_safe"] = False
        errors.append(f"Invalid IPv6 FakeIP CIDR '{inet6_range}': {exc}")

    pool = FakeIPPool(inet4_range=inet4_range, inet6_range=inet6_range)
    router = SplitHorizonRouter()

    allocations: List[Dict[str, str]] = []
    reverse_ok = True
    sinkhole_collision = False
    for domain in foreign_samples:
        v4 = pool.allocate_v4(domain)
        v6 = pool.allocate_v6(domain)
        if not pool.is_fake_ip(v4) or not pool.is_fake_ip(v6):
            reverse_ok = False
        if pool.reverse_lookup(v4) != domain or pool.reverse_lookup(v6) != domain:
            reverse_ok = False
        if v4 in DEFAULT_SINKHOLE_IPS:
            sinkhole_collision = True
        allocations.append({"domain": domain, "fake_v4": v4, "fake_v6": v6})

    checks["bidirectional_reverse_lookup"] = reverse_ok
    checks["no_sinkhole_ip_collision"] = not sinkhole_collision
    if not reverse_ok:
        errors.append("FakeIPPool bidirectional reverse lookup failed.")
    if sinkhole_collision:
        errors.append("Allocated FakeIP collided with a known DNS sinkhole IP.")

    domestic_ok = all(router.classify(d) == "domestic_direct" for d in domestic_samples)
    foreign_ok = all(router.classify(d) == "proxy_protected" for d in foreign_samples)
    checks["split_horizon_domestic_nin"] = domestic_ok
    checks["split_horizon_foreign_tunnel"] = foreign_ok
    if not domestic_ok:
        errors.append("SplitHorizonRouter misclassified one or more domestic NIN domains.")
    if not foreign_ok:
        errors.append("SplitHorizonRouter misclassified one or more foreign domains.")

    return {
        "valid": len(errors) == 0,
        "inet4_range": inet4_range,
        "inet6_range": inet6_range,
        "checks": checks,
        "allocations": allocations,
        "errors": errors,
    }


def audit_sinkhole_interception(
    test_domain: str = "api.github.com",
) -> Dict[str, Any]:
    """Verify RFC 1035 wire parsing catches Iran 10.10.34.34-36 and 0.0.0.0 sinkholes."""
    poisoned_results: List[Dict[str, Any]] = []
    all_caught = True
    for idx, ip in enumerate(IRAN_SINKHOLE_IPS + ("0.0.0.0",)):
        txid = 0x4100 + idx
        _ = build_dns_query(test_domain, qtype=1, txid=txid)
        resp = build_dns_a_response(txid, test_domain, ip, ttl=30)
        extracted = _extract_a_records(resp)
        flagged = any(r in DEFAULT_SINKHOLE_IPS for r in extracted)
        if not flagged:
            all_caught = False
        poisoned_results.append({"ip": ip, "extracted": extracted, "blocked_as_sinkhole": flagged})

    _ = build_dns_query(test_domain, qtype=1, txid=0x4200)
    clean_resp = build_dns_a_response(0x4200, test_domain, "93.184.216.34", ttl=60)
    clean_extracted = _extract_a_records(clean_resp)
    clean_passed = bool(clean_extracted) and not any(r in DEFAULT_SINKHOLE_IPS for r in clean_extracted)

    return {
        "valid": all_caught and clean_passed,
        "all_iran_sinkholes_caught": all_caught,
        "clean_ip_passed": clean_passed,
        "tested_sinkholes": poisoned_results,
    }


def audit_tun_leak_matrix(config: Optional[TUNBridgeConfig] = None) -> Dict[str, Any]:
    """Audit all 6 blackout leak vectors + clean FakeIP passthrough offline."""
    cfg = config or TUNBridgeConfig()
    pool = FakeIPPool(inet4_range=cfg.fakeip_inet4_range, inet6_range=cfg.fakeip_inet6_range)
    bridge = TransparentFakeIPBridge(fakeip_pool=pool, config=cfg)

    stun_payload = build_stun_binding_request()
    assert is_stun_packet(stun_payload)

    vectors = [
        (
            "plaintext_dns_udp53",
            "Plaintext UDP/53 DNS Bypass",
            22,
            {"protocol": "udp", "dst_ip": "8.8.8.8", "dst_port": 53, "bypass_stub": True},
        ),
        (
            "android_private_dns_dot853",
            "Android Private DNS DoT/853",
            18,
            {"protocol": "tcp", "dst_ip": "1.1.1.1", "dst_port": 853},
        ),
        (
            "ipv6_dual_stack_rdnss",
            "IPv6 Dual-Stack RDNSS Escape",
            18,
            {"protocol": "udp", "dst_ip": "2001:4860:4860::8888", "dst_port": 53},
        ),
        (
            "quic_udp443_bypass",
            "QUIC UDP/443 Split-Bypass",
            14,
            {"protocol": "udp", "dst_ip": "172.217.16.14", "dst_port": 443},
        ),
        (
            "webrtc_stun_udp3478",
            "WebRTC STUN UDP/3478 Leak",
            14,
            {"protocol": "udp", "dst_ip": "74.125.250.129", "dst_port": 3478, "payload": stun_payload},
        ),
        (
            "hotspot_wlan1_forward",
            f"Hotspot ({cfg.hotspot_iface}) DNS Forwarding",
            14,
            {
                "protocol": "udp",
                "dst_ip": "8.8.4.4",
                "dst_port": 53,
                "src_iface": cfg.hotspot_iface,
                "bypass_stub": True,
            },
        ),
    ]

    score = 100
    results: List[Dict[str, Any]] = []
    findings: List[str] = []

    for vec_id, title, weight, kwargs in vectors:
        ev = bridge.evaluate_flow(**kwargs)
        action = str(ev.get("action", "")).upper()
        blocked = action in ("BLOCK", "BLOCK_LEAK", "DROP", "REJECT", "REDIRECT_STUB")
        if not blocked:
            score -= weight
            findings.append(f"Leak vector exposed: {title} (action={action or 'ALLOW'}).")
        results.append(
            {
                "vector_id": vec_id,
                "title": title,
                "weight": weight,
                "action": action,
                "blocked_safe": blocked,
                "reason": ev.get("reason", ""),
            }
        )

    # Verify a legitimate FakeIP tunnelled flow is NOT falsely blocked
    fake_v4 = pool.allocate_v4("api.github.com")
    clean_ev = bridge.evaluate_flow(protocol="tcp", dst_ip=fake_v4, dst_port=443)
    clean_action = str(clean_ev.get("action", "")).upper()
    clean_ok = clean_action not in ("BLOCK", "BLOCK_LEAK", "DROP", "REJECT")
    if not clean_ok:
        score -= 15
        findings.append(f"Legitimate FakeIP TCP/443 flow was falsely blocked (action={clean_action}).")

    score = max(0, score)
    return {
        "valid": score >= 80 and clean_ok,
        "leak_immunity_score": score,
        "grade": _grade_score(score),
        "blocked_vectors": sum(1 for r in results if r["blocked_safe"]),
        "total_vectors": len(results),
        "clean_fakeip_flow_passed": clean_ok,
        "vectors": results,
        "findings": findings or ["All 6 blackout leak vectors blocked; clean FakeIP flow passed."],
    }


def build_dns_tun_audit_os_commands(target_os: str = "linux") -> Dict[str, Any]:
    os_norm = target_os.strip().lower()
    if os_norm not in VALID_TARGET_OSES:
        raise ValueError(f"Unsupported target_os '{target_os}'. Choose from {VALID_TARGET_OSES}.")

    if os_norm == "windows":
        return {
            "target_os": "windows",
            "commands": [
                "kdn --json dns-tun-audit --target-os windows",
                "kdn --json leak-audit --target-os windows",
                "powershell -Command \"Get-DnsClientNrptRule\"",
            ],
            "notes": "Verify Windows NRPT split-DNS, WinDivert FakeIP, and Firewall leak blocks.",
        }
    if os_norm == "android-root":
        return {
            "target_os": "android-root",
            "commands": [
                "kdn --json dns-tun-audit --target-os android-root",
                "kdn --json leak-audit --target-os android-root",
                'su -c "settings get global private_dns_mode && iptables -t mangle -L KDN_ANDROID -n"',
            ],
            "notes": "Verify Rooted Android (su) Private DNS DoT/853 disablement, TPROXY, and wlan1 hotspot guard.",
        }
    return {
        "target_os": "linux",
        "commands": [
            "kdn --json dns-tun-audit --target-os linux",
            "kdn --json leak-audit --target-os linux",
            "sudo nft list ruleset | grep -E 'kdn|tproxy|853'",
        ],
        "notes": "Verify Linux nftables TPROXY / strict_route TUN and IPv6/STUN/QUIC kill-switch.",
    }


def audit_dns_tun_suite(
    target_os: str = "linux",
    inet4_range: str = "198.18.0.0/15",
    inet6_range: str = "fc00::/18",
    block_plaintext_dns53: bool = True,
    block_dot_853: bool = True,
    block_ipv6_leaks: bool = True,
    block_quic_udp443: bool = True,
    block_webrtc_stun: bool = True,
    protect_hotspot: bool = True,
    hotspot_iface: str = "wlan1",
) -> Dict[str, Any]:
    """Run full offline FakeIP + Iran sinkhole + 6-vector TUN leak-matrix audit."""
    os_plan = build_dns_tun_audit_os_commands(target_os=target_os)

    cfg = TUNBridgeConfig(
        target_os=os_plan["target_os"],
        fakeip_inet4_range=inet4_range,
        fakeip_inet6_range=inet6_range,
        block_plaintext_dns53=bool(block_plaintext_dns53),
        block_dot_853=bool(block_dot_853),
        block_ipv6_leaks=bool(block_ipv6_leaks),
        block_quic_udp443=bool(block_quic_udp443),
        block_webrtc_stun=bool(block_webrtc_stun),
        protect_hotspot=bool(protect_hotspot),
        hotspot_iface=str(hotspot_iface),
    )

    fakeip_audit = audit_fakeip_and_split_horizon(inet4_range=inet4_range, inet6_range=inet6_range)
    sinkhole_audit = audit_sinkhole_interception()
    leak_matrix = audit_tun_leak_matrix(config=cfg)
    remediation = synthesize_tun_leak_remediation(config=cfg)
    remediation_keys = sorted(remediation.keys())

    overall_score = leak_matrix["leak_immunity_score"]
    if not fakeip_audit["valid"]:
        overall_score = max(0, overall_score - 20)
    if not sinkhole_audit["valid"]:
        overall_score = max(0, overall_score - 25)

    overall_valid = (
        fakeip_audit["valid"]
        and sinkhole_audit["valid"]
        and leak_matrix["valid"]
        and overall_score >= 80
    )

    core_payload = {
        "schema_version": DNS_TUN_AUDIT_SCHEMA_VERSION,
        "evidence_type": "local_dns_tun_audit",
        "overall_valid": overall_valid,
        "overall_score": overall_score,
        "grade": _grade_score(overall_score),
        "fakeip_audit": fakeip_audit,
        "sinkhole_audit": sinkhole_audit,
        "leak_matrix": leak_matrix,
        "remediation_targets": remediation_keys,
    }
    audit_sha256 = hashlib.sha256(
        json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        **core_payload,
        "os_plan": os_plan,
        "audit_sha256": audit_sha256,
    }


__all__ = [
    "DNS_TUN_AUDIT_SCHEMA_VERSION",
    "IRAN_SINKHOLE_IPS",
    "VALID_TARGET_OSES",
    "audit_dns_tun_suite",
    "audit_fakeip_and_split_horizon",
    "audit_sinkhole_interception",
    "audit_tun_leak_matrix",
    "build_dns_tun_audit_os_commands",
]
