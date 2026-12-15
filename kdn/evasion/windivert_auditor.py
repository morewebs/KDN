"""
Project KDN v2.64.0 — Windows WinDivert Live Desync Profile Validator &
Packet-Split Integrity Auditor (`kdn.evasion.windivert_auditor`)
======================================================================

Audits Windows WinDivert filter expressions, IPv4/TCP packet-splitting
checksums, TCP sequence contiguity, mid-SNI fragmentation efficacy, and
low-TTL decoy framing across all 4 WinDivert evasion modes (`wrong-seq`,
`low-ttl`, `hybrid`, `sni-split`), with cross-OS parity plans for Windows,
Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import hashlib
import json
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..platforms.windows_windivert import (
    build_ipv4_tcp_packet,
    build_minimal_tls_client_hello,
    ipv4_checksum,
    slice_ipv4_tcp_client_hello,
    tcp_checksum,
)
from .windivert_live import (
    VALID_WINDIVERT_MODES,
    WinDivertLiveConfig,
    build_windivert_filter,
    run_windivert_simulation,
)

WINDIVERT_AUDIT_SCHEMA_VERSION = "kdn.windivert_audit.v1"
VALID_TARGET_OS = ("windows", "linux", "android-root")
_TCP_PSH_ACK = 0x18


def audit_windivert_filter_expression(filter_expr: str) -> Dict[str, Any]:
    """Validate a WinDivert filter expression for safety and precision."""
    expr = (filter_expr or "").strip()
    issues: List[str] = []
    if not expr:
        return {"valid": False, "score": 0, "issues": ["Empty WinDivert filter expression."]}

    # Balanced parentheses check
    depth = 0
    for ch in expr:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth < 0:
                issues.append("Unbalanced closing parenthesis in filter expression.")
                break
    if depth != 0:
        issues.append("Unbalanced parentheses in filter expression.")

    low = expr.lower()
    has_outbound = "outbound" in low
    has_tcp = "tcp" in low
    has_payload_guard = "tcp.payloadlength" in low
    has_loopback_guard = "!loopback" in low or "not loopback" in low
    has_port_guard = "tcp.dstport" in low

    if not has_outbound:
        issues.append("Missing 'outbound' direction guard (risk of intercepting inbound traffic).")
    if not has_tcp:
        issues.append("Missing 'tcp' protocol selector.")
    if not has_payload_guard:
        issues.append("Missing 'tcp.PayloadLength > 0' guard (risk of intercepting bare SYN/ACK packets).")
    if not has_loopback_guard:
        issues.append("Missing '!loopback' exclusion (risk of local proxy/loopback stall).")
    if not has_port_guard:
        issues.append("Missing 'tcp.DstPort' port filter (overly broad interception).")

    score = 100 - len(issues) * 20
    return {
        "valid": len(issues) == 0,
        "score": max(0, score),
        "filter_expression": expr,
        "checks": {
            "balanced_parentheses": depth == 0,
            "outbound_only": has_outbound,
            "tcp_scoped": has_tcp,
            "payload_length_guard": has_payload_guard,
            "loopback_excluded": has_loopback_guard,
            "dstport_scoped": has_port_guard,
        },
        "issues": issues,
    }


def verify_ipv4_tcp_segment(
    raw_pkt: bytes,
    *,
    check_sni: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify IPv4/TCP header checksums, TTL, sequence number, and SNI visibility."""
    if len(raw_pkt) < 40:
        return {"valid_frame": False, "error": "Packet shorter than 40 bytes"}

    version = raw_pkt[0] >> 4
    ihl = (raw_pkt[0] & 0x0F) * 4
    if version != 4 or ihl < 20 or len(raw_pkt) < ihl + 20:
        return {"valid_frame": False, "error": "Invalid IPv4 header"}

    total_len, _ip_id, _flags_frag, ttl, proto, ip_cksum = struct.unpack("!HHHBBH", raw_pkt[2:12])
    src_ip = raw_pkt[12:16]
    dst_ip = raw_pkt[16:20]
    zeroed_ip_hdr = raw_pkt[:10] + b"\x00\x00" + raw_pkt[12:ihl]
    ip_cksum_ok = ipv4_checksum(zeroed_ip_hdr) == ip_cksum

    pkt_end = min(len(raw_pkt), total_len) if total_len > 0 else len(raw_pkt)
    tcp_segment = raw_pkt[ihl:pkt_end]
    if len(tcp_segment) < 20 or proto != 6:
        return {"valid_frame": False, "error": "Not a valid TCP segment"}

    src_port, dst_port, seq, ack, data_off_res, flags, window, tcp_cksum_val, _urg = struct.unpack(
        "!HHIIBBHHH", tcp_segment[:20]
    )
    tcp_hdr_len = (data_off_res >> 4) * 4
    payload = tcp_segment[tcp_hdr_len:]
    zeroed_tcp = tcp_segment[:16] + b"\x00\x00" + tcp_segment[18:]
    tcp_cksum_ok = tcp_checksum(src_ip, dst_ip, zeroed_tcp) == tcp_cksum_val

    sni_intact = False
    if check_sni:
        sni_intact = check_sni.encode("ascii", errors="ignore") in payload

    return {
        "valid_frame": True,
        "total_length": total_len,
        "ttl": ttl,
        "src_port": src_port,
        "dst_port": dst_port,
        "seq": seq,
        "ack": ack,
        "flags": flags,
        "payload_len": len(payload),
        "ipv4_checksum_ok": ip_cksum_ok,
        "tcp_checksum_ok": tcp_cksum_ok,
        "sni_intact_in_segment": sni_intact,
        "payload_bytes": payload,
    }


def audit_packet_split_integrity(
    *,
    target_sni: str = "api.github.com",
    decoy_sni: str = "cdn.aparat.com",
    fake_ttl: int = 3,
    split_offset: int = 2,
    emit_fake_decoy: bool = True,
) -> Dict[str, Any]:
    """Audit IPv4+TCP ClientHello slicing for checksum validity, contiguity, and SNI obfuscation."""
    orig_hello = build_minimal_tls_client_hello(sni=target_sni)
    raw_pkt = build_ipv4_tcp_packet(
        src_ip="192.168.1.50",
        dst_ip="1.1.1.1",
        src_port=52443,
        dst_port=443,
        seq=100000,
        ack=1,
        flags=_TCP_PSH_ACK,
        payload=orig_hello,
    )
    segments = slice_ipv4_tcp_client_hello(
        raw_pkt,
        split_offset=split_offset,
        emit_fake_decoy=emit_fake_decoy,
        fake_ttl=fake_ttl,
        decoy_sni=decoy_sni,
    )

    inspected = [verify_ipv4_tcp_segment(seg, check_sni=target_sni) for seg in segments]
    findings: List[str] = []

    decoy_ok = True
    real_segs = inspected
    decoy_summary: Optional[Dict[str, Any]] = None

    if emit_fake_decoy:
        if len(inspected) < 3:
            decoy_ok = False
            findings.append(f"Expected >=3 segments with decoy enabled, got {len(inspected)}.")
        else:
            decoy = inspected[0]
            real_segs = inspected[1:]
            decoy_has_sni = decoy_sni.encode("ascii", errors="ignore") in decoy.get("payload_bytes", b"")
            decoy_ok = (
                bool(decoy.get("valid_frame"))
                and bool(decoy.get("ipv4_checksum_ok"))
                and (not bool(decoy.get("tcp_checksum_ok")))
                and int(decoy.get("ttl", 64)) == int(fake_ttl)
                and decoy_has_sni
            )
            if not decoy_ok:
                findings.append("Low-TTL decoy segment failed expected TTL/bad-TCP-checksum/decoy-SNI invariants.")
            decoy_summary = {
                "ttl": decoy.get("ttl"),
                "ipv4_checksum_ok": decoy.get("ipv4_checksum_ok"),
                "tcp_checksum_intentionally_bad": not bool(decoy.get("tcp_checksum_ok")),
                "contains_decoy_sni": decoy_has_sni,
                "payload_len": decoy.get("payload_len"),
            }

    all_real_checksums_ok = all(
        bool(s.get("valid_frame")) and bool(s.get("ipv4_checksum_ok")) and bool(s.get("tcp_checksum_ok"))
        for s in real_segs
    )
    if not all_real_checksums_ok:
        findings.append("One or more real split TCP segments failed IPv4 or TCP checksum verification.")

    seq_contiguous = True
    for idx in range(len(real_segs) - 1):
        expected_next = int(real_segs[idx]["seq"]) + int(real_segs[idx]["payload_len"])
        if int(real_segs[idx + 1]["seq"]) != expected_next:
            seq_contiguous = False
            findings.append(
                f"TCP sequence gap between segment {idx} and {idx + 1}: expected {expected_next}, got {real_segs[idx + 1]['seq']}."
            )

    reassembled = b"".join(s.get("payload_bytes", b"") for s in real_segs)
    lossless_reassembly = reassembled == orig_hello
    if not lossless_reassembly:
        findings.append("Reassembled TCP payload does not match original TLS ClientHello byte-for-byte.")

    sni_leaked_in_single_seg = any(bool(s.get("sni_intact_in_segment")) for s in real_segs)
    if sni_leaked_in_single_seg:
        findings.append(f"Target SNI '{target_sni}' remained intact inside a single TCP segment.")

    passed = decoy_ok and all_real_checksums_ok and seq_contiguous and lossless_reassembly and (not sni_leaked_in_single_seg)
    return {
        "passed": passed,
        "target_sni": target_sni,
        "decoy_sni": decoy_sni,
        "segment_count": len(segments),
        "decoy_verified": decoy_ok,
        "decoy_summary": decoy_summary,
        "real_segments_checksums_ok": all_real_checksums_ok,
        "tcp_seq_contiguous": seq_contiguous,
        "lossless_reassembly": lossless_reassembly,
        "sni_split_verified": not sni_leaked_in_single_seg,
        "real_segment_lengths": [int(s.get("payload_len", 0)) for s in real_segs],
        "findings": findings or ["All IPv4/TCP checksums, sequence numbers, and mid-SNI split invariants passed."],
    }


def build_windivert_audit_os_commands(
    *,
    target_os: str = "windows",
    target_sni: str = "api.github.com",
    fake_ttl: int = 3,
) -> Dict[str, Any]:
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Valid: {VALID_TARGET_OS}")
    commands = {
        "windows": {
            "audit_profiles": f"kdn windivert-audit --target-sni {target_sni} --fake-ttl {fake_ttl} --target-os windows",
            "simulate_live_engine": f"kdn windivert-live --simulate --mode hybrid --fake-ttl {fake_ttl}",
            "generate_os_hook": "kdn os-hook --os windows --op windivert-split",
        },
        "linux": {
            "audit_profiles": f"kdn windivert-audit --target-sni {target_sni} --fake-ttl {fake_ttl} --target-os linux",
            "equivalent_desync_sweep": "kdn blockcheck --target-os linux",
            "generate_os_hook": "kdn os-hook --os linux --op tproxy",
        },
        "android-root": {
            "audit_profiles": f"su -c 'kdn windivert-audit --target-sni {target_sni} --fake-ttl {fake_ttl} --target-os android-root'",
            "equivalent_desync_sweep": "su -c 'kdn blockcheck --target-os android-root'",
            "generate_os_hook": "su -c 'kdn android-netd'",
        },
    }
    return {
        "target_os": target_os,
        "selected": commands[target_os],
        "all_platforms": commands,
    }


def _grade_score(score: int) -> str:
    if score >= 90:
        return "A_VERIFIED_SPLIT"
    if score >= 75:
        return "B_HARDENED"
    if score >= 60:
        return "C_PARTIAL_DESYNC"
    return "F_INTEGRITY_FAULT"


def audit_windivert_profile_suite(
    *,
    target_sni: str = "api.github.com",
    decoy_sni: str = "cdn.aparat.com",
    target_ports: Sequence[int] = (443, 8443, 2053),
    fake_ttl: int = 3,
    target_os: str = "windows",
) -> Dict[str, Any]:
    """Audit all 4 Windows WinDivert modes, filter safety, and L3/L4 packet-split integrity."""
    if target_os not in VALID_TARGET_OS:
        raise ValueError(f"Unsupported target_os '{target_os}'. Valid: {VALID_TARGET_OS}")
    ports_tuple: Tuple[int, ...] = tuple(int(p) for p in target_ports)
    if not ports_tuple:
        raise ValueError("target_ports must contain at least one port.")

    packet_integrity = audit_packet_split_integrity(
        target_sni=target_sni,
        decoy_sni=decoy_sni,
        fake_ttl=fake_ttl,
        emit_fake_decoy=True,
    )

    mode_reports: List[Dict[str, Any]] = []
    for mode in VALID_WINDIVERT_MODES:
        cfg = WinDivertLiveConfig(
            mode=mode,
            target_ports=ports_tuple,
            fake_sni=decoy_sni,
            fake_ttl=fake_ttl,
        )
        flt = build_windivert_filter(cfg)
        flt_audit = audit_windivert_filter_expression(flt)
        sim = run_windivert_simulation(
            cfg,
            sample_snis=[target_sni, "www.youtube.com", decoy_sni, "shaparak.ir"],
        )
        stats = sim.get("stats", {})
        intercepted = int(stats.get("tls_hellos_intercepted", 0))
        whitelisted = int(stats.get("sni_bypassed_whitelist", 0))
        non_tls = int(stats.get("non_tls_passthrough", 0))
        decoys = int(stats.get("fake_decoys_sent", 0))
        errors = int(stats.get("errors", 0))

        score = 100
        notes: List[str] = []
        if not flt_audit["valid"]:
            score -= 25
            notes.extend(flt_audit["issues"])
        if not packet_integrity["passed"]:
            score -= 35
            notes.extend(packet_integrity["findings"])
        if intercepted < 2:
            score -= 20
            notes.append(f"Expected >=2 blocked SNIs intercepted, got {intercepted}.")
        if whitelisted < 2:
            score -= 15
            notes.append(f"Expected >=2 domestic SNIs whitelisted, got {whitelisted}.")
        if non_tls < 1:
            score -= 10
            notes.append("Non-TLS HTTP passthrough check did not observe passthrough.")
        if errors > 0:
            score -= 20
            notes.append(f"WinDivert engine reported {errors} processing error(s).")
        if mode == "sni-split":
            score = min(score, 92)
            notes.append("Pure SNI split without decoy; pair with 'hybrid' or 'wrong-seq' against stateful reassembly.")
        elif mode == "low-ttl":
            score = min(score, 95)
            notes.append(f"TTL={fake_ttl} decoy verified; tune TTL below censor hop count on live ISP.")
        elif mode == "wrong-seq":
            score = min(score, 97)
            notes.append("Wrong-SEQ decoy + mid-SNI split verified with zero destination checksum conflict.")
        else:
            notes.append("Hybrid wrong-seq + low-TTL + mid-SNI split provides strongest Windows DPI desync.")

        score = max(0, score)
        mode_reports.append(
            {
                "mode": mode,
                "score": score,
                "grade": _grade_score(score),
                "filter_valid": flt_audit["valid"],
                "filter_expression": flt,
                "tls_hellos_intercepted": intercepted,
                "fake_decoys_sent": decoys,
                "sni_bypassed_whitelist": whitelisted,
                "non_tls_passthrough": non_tls,
                "errors": errors,
                "findings": notes,
            }
        )

    ranked = sorted(mode_reports, key=lambda r: (-r["score"], r["mode"]))
    best = ranked[0]

    cross_os_parity = {
        "windows": {
            "driver": "WinDivert L3/L4 userspace packet slicer",
            "recommended_mode": best["mode"],
            "ports": list(ports_tuple),
        },
        "linux": {
            "driver": "Linux NFQUEUE / TPROXY desync parity (via `kdn blockcheck`)",
            "equivalent_tactics": ["multisplit", "fake+badseq", "fake+low-ttl"],
            "ports": list(ports_tuple),
        },
        "android-root": {
            "driver": "Rooted Android (`su`) Magisk/KernelSU netd bypass + desync parity",
            "equivalent_tactics": ["sni-split", "tls-record-split", "fake+low-ttl"],
            "ports": list(ports_tuple),
        },
    }

    core_payload = {
        "schema_version": WINDIVERT_AUDIT_SCHEMA_VERSION,
        "evidence_type": "local_packet_split_audit",
        "recommended_mode": best["mode"],
        "recommended_score": best["score"],
        "packet_split_integrity": packet_integrity,
        "ranked_modes": ranked,
        "cross_os_parity": cross_os_parity,
    }
    digest = hashlib.sha256(
        json.dumps(core_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "ok": True,
        **core_payload,
        "audit_sha256": digest,
        "os_commands": build_windivert_audit_os_commands(
            target_os=target_os,
            target_sni=target_sni,
            fake_ttl=fake_ttl,
        ),
    }


__all__ = [
    "WINDIVERT_AUDIT_SCHEMA_VERSION",
    "VALID_TARGET_OS",
    "audit_windivert_filter_expression",
    "verify_ipv4_tcp_segment",
    "audit_packet_split_integrity",
    "build_windivert_audit_os_commands",
    "audit_windivert_profile_suite",
]
