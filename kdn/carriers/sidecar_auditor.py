"""
Project KDN v2.66.0 — Offline Multi-Core Sidecar Config Validator & Cross-Core
Parity Auditor (`kdn.carriers.sidecar_auditor`)
==============================================================================

Validates synthesized Xray-core (`REALITY` + `XHTTP`), sing-box (`VLESS` +
`REALITY` + `uTLS`), and AmneziaWG 2.0/3.1 (`awg0.conf`) sidecar profiles
offline for structural schema correctness, Iran `10.10.34.34-36` DNS sinkhole
hygiene, TLS/padding/header anti-fingerprint invariants, and cross-core parity
across Windows, Linux, and Rooted Android (`su`).

Honest provenance: emits `evidence_type: "local_sidecar_config_audit"`.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Optional, Tuple

SIDECAR_AUDIT_SCHEMA_VERSION = "kdn.sidecar_audit.v1"
VALID_TARGET_OSES = ("windows", "linux", "android-root")
IRAN_SINKHOLE_IPS = ("10.10.34.34", "10.10.34.35", "10.10.34.36")

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _find_sinkhole_hits(raw_text: str) -> List[str]:
    return [ip for ip in IRAN_SINKHOLE_IPS if ip in raw_text]


def _grade_score(score: int) -> str:
    if score >= 92:
        return "A_PARITY_VERIFIED"
    if score >= 80:
        return "B_MINOR_WARNINGS"
    if score >= 60:
        return "C_DRIFT_DETECTED"
    return "F_CONFIG_FAULT"


def audit_xray_config(cfg: Dict[str, Any], role: str = "client") -> Dict[str, Any]:
    """Validate an Xray-core JSON config (client or server) offline."""
    score = 100
    findings: List[str] = []
    checks: Dict[str, bool] = {}

    raw_json = json.dumps(cfg, sort_keys=True)
    sinkholes = _find_sinkhole_hits(raw_json)
    checks["no_iran_sinkhole_ips"] = not sinkholes
    if sinkholes:
        score -= 35
        findings.append(f"Poisoned Iran DNS sinkhole IP(s) detected: {', '.join(sinkholes)}")

    inbounds = cfg.get("inbounds")
    outbounds = cfg.get("outbounds")
    checks["has_inbounds_and_outbounds"] = isinstance(inbounds, list) and len(inbounds) >= 1 and isinstance(outbounds, list) and len(outbounds) >= 1
    if not checks["has_inbounds_and_outbounds"]:
        score -= 30
        findings.append("Missing non-empty 'inbounds' or 'outbounds' arrays.")

    if role == "client":
        primary = outbounds[0] if isinstance(outbounds, list) and outbounds else {}
        stream = primary.get("streamSettings", {}) if isinstance(primary, dict) else {}
        security = str(stream.get("security", "")).lower()
        network = str(stream.get("network", "")).lower()
        reality = stream.get("realitySettings", {}) if isinstance(stream, dict) else {}

        checks["reality_security_enabled"] = security == "reality"
        if not checks["reality_security_enabled"]:
            score -= 20
            findings.append(f"Expected streamSettings.security='reality', got '{security}'.")

        pub = str(reality.get("publicKey", ""))
        checks["reality_pubkey_43_chars"] = len(pub) == 43
        if not checks["reality_pubkey_43_chars"]:
            score -= 20
            findings.append(f"Invalid REALITY publicKey length ({len(pub)}, expected 43).")

        sni = str(reality.get("serverName", "")).strip()
        checks["sni_non_empty"] = bool(sni)
        if not checks["sni_non_empty"]:
            score -= 15
            findings.append("Missing REALITY serverName (SNI).")

        sid = str(reality.get("shortId", ""))
        checks["short_id_hex"] = bool(sid) and bool(_HEX_RE.match(sid)) and len(sid) <= 16
        if not checks["short_id_hex"]:
            score -= 10
            findings.append("Invalid or missing REALITY hex shortId.")

        fp = str(reality.get("fingerprint", "")).strip()
        checks["utls_fingerprint_set"] = bool(fp)
        if not checks["utls_fingerprint_set"]:
            score -= 10
            findings.append("Missing uTLS fingerprint.")

        if network == "xhttp":
            users = primary.get("settings", {}).get("vnext", [{}])[0].get("users", [{}])
            flow = users[0].get("flow", "") if users else ""
            checks["xhttp_flow_empty"] = flow == ""
            if not checks["xhttp_flow_empty"]:
                score -= 15
                findings.append(f"XHTTP outbound must have empty flow, got '{flow}'.")

            xhttp_settings = stream.get("xhttpSettings", {})
            extra = xhttp_settings.get("extra", {}) if isinstance(xhttp_settings, dict) else {}
            pad = str(extra.get("xPaddingBytes", ""))
            checks["custom_xpadding_set"] = bool(pad) and pad != "100-1000"
            if not checks["custom_xpadding_set"]:
                score -= 8
                findings.append("XHTTP xPaddingBytes missing or set to detectable default '100-1000'.")
    else:
        primary_in = inbounds[0] if isinstance(inbounds, list) and inbounds else {}
        stream = primary_in.get("streamSettings", {}) if isinstance(primary_in, dict) else {}
        reality = stream.get("realitySettings", {}) if isinstance(stream, dict) else {}
        priv = str(reality.get("privateKey", ""))
        checks["reality_privkey_43_chars"] = len(priv) == 43
        if not checks["reality_privkey_43_chars"]:
            score -= 25
            findings.append(f"Invalid REALITY server privateKey length ({len(priv)}, expected 43).")
        server_names = reality.get("serverNames", [])
        checks["server_names_non_empty"] = isinstance(server_names, list) and len(server_names) >= 1
        if not checks["server_names_non_empty"]:
            score -= 15
            findings.append("REALITY server missing serverNames whitelist.")

    score = max(0, score)
    return {
        "core": f"xray_{role}",
        "valid": score >= 80 and checks.get("no_iran_sinkhole_ips", False),
        "score": score,
        "grade": _grade_score(score),
        "checks": checks,
        "findings": findings or ["All Xray-core structural, REALITY, and sinkhole hygiene checks passed."],
    }


def audit_singbox_config(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a sing-box 1.11+ client JSON config offline."""
    score = 100
    findings: List[str] = []
    checks: Dict[str, bool] = {}

    raw_json = json.dumps(cfg, sort_keys=True)
    sinkholes = _find_sinkhole_hits(raw_json)
    checks["no_iran_sinkhole_ips"] = not sinkholes
    if sinkholes:
        score -= 35
        findings.append(f"Poisoned Iran DNS sinkhole IP(s) detected: {', '.join(sinkholes)}")

    inbounds = cfg.get("inbounds")
    outbounds = cfg.get("outbounds")
    route = cfg.get("route")
    checks["has_core_sections"] = (
        isinstance(inbounds, list)
        and len(inbounds) >= 1
        and isinstance(outbounds, list)
        and len(outbounds) >= 1
        and isinstance(route, dict)
    )
    if not checks["has_core_sections"]:
        score -= 30
        findings.append("Missing required sing-box 'inbounds', 'outbounds', or 'route' sections.")

    proxy_out = next(
        (o for o in (outbounds or []) if isinstance(o, dict) and o.get("type") not in ("direct", "block", "dns")),
        {},
    )
    tls = proxy_out.get("tls", {}) if isinstance(proxy_out, dict) else {}
    reality = tls.get("reality", {}) if isinstance(tls, dict) else {}
    utls = tls.get("utls", {}) if isinstance(tls, dict) else {}

    checks["tls_and_reality_enabled"] = bool(tls.get("enabled")) and bool(reality.get("enabled"))
    if not checks["tls_and_reality_enabled"]:
        score -= 20
        findings.append("sing-box primary outbound does not enable TLS + REALITY.")

    pub = str(reality.get("public_key", ""))
    checks["reality_pubkey_43_chars"] = len(pub) == 43
    if not checks["reality_pubkey_43_chars"]:
        score -= 20
        findings.append(f"Invalid sing-box REALITY public_key length ({len(pub)}, expected 43).")

    checks["utls_enabled"] = bool(utls.get("enabled")) and bool(utls.get("fingerprint"))
    if not checks["utls_enabled"]:
        score -= 10
        findings.append("sing-box uTLS fingerprint is not enabled.")

    checks["sni_non_empty"] = bool(str(tls.get("server_name", "")).strip())
    if not checks["sni_non_empty"]:
        score -= 15
        findings.append("sing-box tls.server_name is empty.")

    score = max(0, score)
    return {
        "core": "singbox_client",
        "valid": score >= 80 and checks.get("no_iran_sinkhole_ips", False),
        "score": score,
        "grade": _grade_score(score),
        "checks": checks,
        "findings": findings or ["All sing-box structural, REALITY+uTLS, and sinkhole hygiene checks passed."],
    }


def _parse_range_pair(val: str) -> Optional[Tuple[int, int]]:
    s = val.strip()
    if "-" in s:
        parts = s.split("-", 1)
        try:
            return int(parts[0].strip()), int(parts[1].strip())
        except ValueError:
            return None
    try:
        n = int(s)
        return n, n
    except ValueError:
        return None


def audit_awg_conf_text(conf_text: str, role: str = "client") -> Dict[str, Any]:
    """Validate an AmneziaWG 2.0/3.1 INI config (`awg0.conf`) offline."""
    score = 100
    findings: List[str] = []
    checks: Dict[str, bool] = {}

    sinkholes = _find_sinkhole_hits(conf_text)
    checks["no_iran_sinkhole_ips"] = not sinkholes
    if sinkholes:
        score -= 35
        findings.append(f"Poisoned Iran DNS sinkhole IP(s) detected in awg0.conf: {', '.join(sinkholes)}")

    kv: Dict[str, str] = {}
    has_interface = False
    has_peer = False
    for raw_line in conf_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line == "[Interface]":
            has_interface = True
            continue
        if line == "[Peer]":
            has_peer = True
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip()

    checks["has_interface_and_peer"] = has_interface and has_peer
    if not checks["has_interface_and_peer"]:
        score -= 25
        findings.append("Missing [Interface] or [Peer] section in awg0.conf.")

    checks["keys_present"] = bool(kv.get("PrivateKey")) and bool(kv.get("PublicKey"))
    if not checks["keys_present"]:
        score -= 20
        findings.append("Missing WireGuard PrivateKey or PublicKey.")

    # Validate S1-S4 invariants
    try:
        s1 = int(kv.get("S1", "-1"))
        s2 = int(kv.get("S2", "-1"))
        s3 = int(kv.get("S3", "-1"))
        s4 = int(kv.get("S4", "-1"))
        s_ok = (s1 >= 15 and s2 >= 15 and s3 >= 8 and s4 >= 4 and (s1 + 56 != s2) and (s3 != s2 + 28) and (s4 != 16))
    except ValueError:
        s_ok = False
    checks["s1_s4_invariants_valid"] = s_ok
    if not s_ok:
        score -= 18
        findings.append("AmneziaWG S1-S4 padding invariants violated or missing (risk of mod-16 WireGuard leak).")

    # Validate H1-H4 non-overlapping ranges
    ranges: List[Tuple[int, int]] = []
    h_ok = True
    for hk in ("H1", "H2", "H3", "H4"):
        parsed = _parse_range_pair(kv.get(hk, ""))
        if parsed is None or parsed[0] > parsed[1]:
            h_ok = False
            break
        ranges.append(parsed)
    if h_ok and len(ranges) == 4:
        for i in range(4):
            for j in range(i + 1, 4):
                if ranges[i][0] <= ranges[j][1] and ranges[j][0] <= ranges[i][1]:
                    h_ok = False
    checks["h1_h4_disjoint"] = h_ok
    if not h_ok:
        score -= 15
        findings.append("AmneziaWG H1-H4 header ranges missing or overlapping.")

    checks["cps_i1_present"] = bool(kv.get("I1"))
    if not checks["cps_i1_present"]:
        score -= 10
        findings.append("Missing CPS concealment tag I1.")

    checks["awg31_header_protection"] = bool(kv.get("HeaderProtectionKey"))
    if not checks["awg31_header_protection"]:
        findings.append("AWG 2.0 mode active (no AWG 3.1 HeaderProtectionKey).")

    score = max(0, score)
    return {
        "core": f"amneziawg_{role}",
        "valid": score >= 80 and checks.get("no_iran_sinkhole_ips", False),
        "score": score,
        "grade": _grade_score(score),
        "checks": checks,
        "findings": findings or ["All AmneziaWG 2.0/3.1 S1-S4, H1-H4, CPS, and sinkhole hygiene checks passed."],
    }


def build_sidecar_audit_os_commands(target_os: str = "linux") -> Dict[str, Any]:
    os_norm = target_os.strip().lower()
    if os_norm not in VALID_TARGET_OSES:
        raise ValueError(f"Unsupported target_os '{target_os}'. Choose from {VALID_TARGET_OSES}.")

    if os_norm == "windows":
        return {
            "target_os": "windows",
            "commands": [
                "kdn sidecar-audit --target-os windows --awg-version awg-3.1",
                "kdn xray-synth --mode reality-xhttp --out-dir .\\sidecar-bundle",
                ".\\xray.exe run -test -c .\\sidecar-bundle\\xray-client.json",
            ],
            "notes": "Offline sidecar parity audit & Xray/sing-box/AmneziaWG validation plan for Windows.",
        }
    if os_norm == "android-root":
        return {
            "target_os": "android-root",
            "commands": [
                "kdn sidecar-audit --target-os android-root --awg-version awg-3.1",
                "kdn magisk-zip --out-zip kdn-magisk.zip",
            ],
            "notes": "Offline sidecar parity audit & Magisk/KernelSU deployment plan for Rooted Android (su).",
        }
    return {
        "target_os": "linux",
        "commands": [
            "kdn sidecar-audit --target-os linux --awg-version awg-3.1",
            "kdn xray-synth --mode reality-xhttp --out-dir ./sidecar-bundle",
            "sing-box check -c ./sidecar-bundle/singbox-client.json",
        ],
        "notes": "Offline sidecar parity audit & Xray/sing-box/AmneziaWG validation plan for Linux.",
    }


def audit_sidecar_parity_suite(
    sni: str = "www.microsoft.com",
    server_host: str = "203.0.113.10",
    server_port: int = 443,
    awg_version: str = "awg-3.1",
    cps_preset: str = "quic_initial",
    target_os: str = "linux",
    seed: str = "kdn-v266-audit",
) -> Dict[str, Any]:
    """
    Synthesize and audit Xray-core (`reality-xhttp` client & server), sing-box
    (`VLESS+REALITY+uTLS`), and AmneziaWG 2.0/3.1 (`awg0.conf`) offline,
    verifying structural validity, anti-fingerprint invariants, Iran DNS
    sinkhole hygiene, and cross-core endpoint parity.
    """
    from .amneziawg_v2 import generate_awg_profile, synthesize_awg_v2_bundle
    from .xray_bridge import SidecarProfile, XraySingboxBridge, generate_reality_identity

    os_plan = build_sidecar_audit_os_commands(target_os=target_os)

    ident = generate_reality_identity(seed=seed)
    profile = SidecarProfile(
        server_host=server_host,
        server_port=int(server_port),
        sni=sni,
        mode="reality-xhttp",
    )
    bundle = XraySingboxBridge.synthesize_bundle(profile, identity=ident, include_server=True)

    awg_prof = generate_awg_profile(version=awg_version, cps_preset=cps_preset, seed=seed)
    awg_bundle = synthesize_awg_v2_bundle(profile=awg_prof, server_host=server_host, server_port=int(server_port), target_os=target_os, seed=seed)

    reports = [
        audit_xray_config(bundle.xray_client_config, role="client"),
        audit_xray_config(bundle.xray_server_config or {}, role="server"),
        audit_singbox_config(bundle.singbox_client_config),
        audit_awg_conf_text(awg_bundle["client_awg0_conf"], role="client"),
    ]

    # Cross-core parity checks
    xray_vnext = bundle.xray_client_config["outbounds"][0]["settings"]["vnext"][0]
    sb_proxy = next(
        (o for o in bundle.singbox_client_config["outbounds"] if o.get("type") == "vless"),
        {},
    )
    endpoint_parity = (
        xray_vnext.get("address") == sb_proxy.get("server") == server_host
        and int(xray_vnext.get("port", 0)) == int(sb_proxy.get("server_port", 0)) == int(server_port)
    )
    sni_parity = (
        bundle.xray_client_config["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"]
        == sb_proxy.get("tls", {}).get("server_name")
        == sni
    )
    all_sinkhole_clean = all(r["checks"].get("no_iran_sinkhole_ips", False) for r in reports)
    all_valid = all(r["valid"] for r in reports)

    mean_score = round(sum(r["score"] for r in reports) / len(reports), 2)
    if not endpoint_parity or not sni_parity:
        mean_score = max(0.0, round(mean_score - 15.0, 2))
    overall_int = int(round(mean_score))
    grade = _grade_score(overall_int)

    core_payload = {
        "schema_version": SIDECAR_AUDIT_SCHEMA_VERSION,
        "evidence_type": "local_sidecar_config_audit",
        "sni": sni,
        "server_host": server_host,
        "server_port": int(server_port),
        "awg_version": awg_version,
        "cps_preset": cps_preset,
        "overall_score": mean_score,
        "grade": grade,
        "cross_core_parity": {
            "endpoint_parity": endpoint_parity,
            "sni_parity": sni_parity,
            "all_sinkhole_clean": all_sinkhole_clean,
            "all_cores_valid": all_valid,
        },
        "core_reports": reports,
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
    "IRAN_SINKHOLE_IPS",
    "SIDECAR_AUDIT_SCHEMA_VERSION",
    "VALID_TARGET_OSES",
    "audit_awg_conf_text",
    "audit_sidecar_parity_suite",
    "audit_singbox_config",
    "audit_xray_config",
    "build_sidecar_audit_os_commands",
]
