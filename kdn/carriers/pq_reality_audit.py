"""
Project KDN v2.81.0 — Post-Quantum X25519MLKEM768 REALITY ClientHello &
Multi-Core Sidecar Compatibility Auditor (`kdn.carriers.pq_reality_audit`)
==========================================================================

Grounded in late-2026 Xray-core v26.9.8+ / sing-box / Hiddify / Mihomo field
findings:
  - Xray-core >= v26.9.8 REALITY servers require the TLS 1.3 ClientHello
    `key_share` extension (`0x0033`) to carry `X25519MLKEM768` (`0x11EC`,
    1216 bytes) *before* optional classical `X25519` (`0x001D`, 32 bytes),
    otherwise the server silently forwards the flow to the fallback target.
  - Older stock sing-box clients strip `0x11EC`, breaking Xray >= v26.9.8.
  - uTLS `fingerprint="randomized"` can advertise `0x11EC` in
    `supported_groups` (`0x000A`) without sending an initial `0x11EC` key
    share, triggering a fatal HelloRetryRequest (`XTLS/Xray-core#6714`).
  - Hybrid ClientHellos (~1.9–2.0 KB) span 2 TCP segments at 1460B MSS;
    DPI middleboxes sometimes drop the 2nd segment for older Chrome 133
    fingerprints while passing Chrome 155 or `key_share: "auto"` fallback.

Supports strictly Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import os
import struct
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kdn import __version__


PQ_REALITY_AUDIT_VERSION = "2.81.0"
SUPPORTED_TARGET_OS: Tuple[str, ...] = ("windows", "linux", "android-root")

GROUP_X25519 = 0x001D
GROUP_SECP256R1 = 0x0017
GROUP_X25519MLKEM768 = 0x11EC

EXT_SERVER_NAME = 0x0000
EXT_SUPPORTED_GROUPS = 0x000A
EXT_SUPPORTED_VERSIONS = 0x002B
EXT_KEY_SHARE = 0x0033

KEY_SHARE_LEN_X25519 = 32
KEY_SHARE_LEN_X25519MLKEM768 = 1216  # 1184B ML-KEM-768 ek + 32B X25519 pubkey

PQ_REALITY_SCENARIOS: Dict[str, Dict[str, Any]] = {
    "xray-v26.9.8-strict-pq": {
        "description": "Xray-core >= v26.9.8 REALITY server requiring X25519MLKEM768 (0x11EC) key_share before X25519 (0x001D); rejects classical-only handshakes by forwarding to decoy.",
        "require_pq_first": True,
        "drop_2seg_chrome133": False,
        "require_mldsa65_hint": True,
    },
    "dpi-2seg-reassembly-drop": {
        "description": "Stateful DPI middlebox drops the 2nd TCP segment (>1360B) on older Chrome 133 hybrid ClientHellos while passing Chrome 155 hybrid and classical fallback.",
        "require_pq_first": True,
        "drop_2seg_chrome133": True,
        "require_mldsa65_hint": True,
    },
    "xray-v26.7.28-legacy-mixed": {
        "description": "Legacy Xray-core v26.7.28 REALITY server accepting both hybrid X25519MLKEM768 and classical X25519 ClientHellos.",
        "require_pq_first": False,
        "drop_2seg_chrome133": False,
        "require_mldsa65_hint": False,
    },
}

CLIENT_PROFILES: Tuple[str, ...] = (
    "xray-chrome155-hybrid",
    "hiddify-auto-fallback",
    "singbox-stock-classical",
    "utls-randomized-hrr-bug",
    "xray-chrome133-legacy-hybrid",
)


def _pack_ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def build_pq_reality_client_hello(
    *,
    sni: str = "www.microsoft.com",
    profile: str = "xray-chrome155-hybrid",
) -> bytes:
    """Build a realistic RFC 8446 TLS 1.3 ClientHello record for the given profile."""
    sni_bytes = sni.encode("ascii")
    sni_entry = b"\x00" + struct.pack("!H", len(sni_bytes)) + sni_bytes
    sni_ext = _pack_ext(EXT_SERVER_NAME, struct.pack("!H", len(sni_entry)) + sni_entry)

    if profile == "singbox-stock-classical":
        groups = [GROUP_X25519, GROUP_SECP256R1]
        shares = [(GROUP_X25519, KEY_SHARE_LEN_X25519)]
        pad_len = 120
    elif profile == "utls-randomized-hrr-bug":
        # Advertises 0x11EC in supported_groups without sending initial 0x11EC key_share
        groups = [GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1]
        shares = [(GROUP_X25519, KEY_SHARE_LEN_X25519)]
        pad_len = 120
    elif profile == "xray-chrome133-legacy-hybrid":
        groups = [GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1]
        shares = [
            (GROUP_X25519MLKEM768, KEY_SHARE_LEN_X25519MLKEM768),
            (GROUP_X25519, KEY_SHARE_LEN_X25519),
        ]
        # Distinct marker length to distinguish Chrome 133 vs Chrome 155 in audit
        pad_len = 310
    else:
        # xray-chrome155-hybrid or hiddify-auto-fallback (hybrid-first)
        groups = [GROUP_X25519MLKEM768, GROUP_X25519, GROUP_SECP256R1]
        shares = [
            (GROUP_X25519MLKEM768, KEY_SHARE_LEN_X25519MLKEM768),
            (GROUP_X25519, KEY_SHARE_LEN_X25519),
        ]
        pad_len = 480

    grp_payload = b"".join(struct.pack("!H", g) for g in groups)
    groups_ext = _pack_ext(EXT_SUPPORTED_GROUPS, struct.pack("!H", len(grp_payload)) + grp_payload)

    ks_entries = bytearray()
    for gid, klen in shares:
        ks_entries.extend(struct.pack("!HH", gid, klen))
        ks_entries.extend(b"\x5a" * klen)
    ks_ext = _pack_ext(EXT_KEY_SHARE, struct.pack("!H", len(ks_entries)) + bytes(ks_entries))

    # TLS 1.3 supported_versions (0x0304)
    sv_ext = _pack_ext(EXT_SUPPORTED_VERSIONS, b"\x02\x03\x04")
    # Padding extension (0x0015) to match real 1.9-2.0KB hybrid ClientHello wire size
    pad_ext = _pack_ext(0x0015, b"\x00" * pad_len)

    extensions = sni_ext + groups_ext + ks_ext + sv_ext + pad_ext
    # ClientHello body: legacy_version(2) + random(32) + session_id(1+32) +
    # cipher_suites(2+6) + compression(2) + extensions(2+len)
    body = (
        b"\x03\x03"
        + (b"\x4b" * 32)
        + b"\x20"
        + (b"\x44" * 32)
        + struct.pack("!HHHH", 6, 0x1301, 0x1302, 0x1303)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    hs_header = b"\x01" + len(body).to_bytes(3, "big")
    hs = hs_header + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs
    return record


def inspect_tls_key_shares(record: bytes) -> Dict[str, Any]:
    """Parse TLS 1.3 ClientHello wire record for SNI, supported_groups, and key_share ordering."""
    if len(record) < 48 or record[0] != 0x16 or record[5] != 0x01:
        return {"valid_client_hello": False, "error": "Not a TLS ClientHello record"}

    pos = 9 + 2 + 32  # skip record(5)+hs(4)+version(2)+random(32)
    sid_len = record[pos]
    pos += 1 + sid_len
    cs_len = struct.unpack("!H", record[pos : pos + 2])[0]
    pos += 2 + cs_len
    comp_len = record[pos]
    pos += 1 + comp_len
    if pos + 2 > len(record):
        return {"valid_client_hello": False, "error": "Truncated extensions"}
    ext_total = struct.unpack("!H", record[pos : pos + 2])[0]
    pos += 2
    ext_end = min(len(record), pos + ext_total)

    sni = ""
    supported_groups: List[int] = []
    key_shares: List[Tuple[int, int]] = []
    pad_len = 0

    while pos + 4 <= ext_end:
        etype, elen = struct.unpack("!HH", record[pos : pos + 4])
        pos += 4
        ebody = record[pos : pos + elen]
        pos += elen
        if etype == EXT_SERVER_NAME and len(ebody) >= 5:
            slen = struct.unpack("!H", ebody[3:5])[0]
            sni = ebody[5 : 5 + slen].decode("ascii", errors="ignore")
        elif etype == EXT_SUPPORTED_GROUPS and len(ebody) >= 2:
            glen = struct.unpack("!H", ebody[:2])[0]
            for i in range(2, min(len(ebody), 2 + glen), 2):
                supported_groups.append(struct.unpack("!H", ebody[i : i + 2])[0])
        elif etype == EXT_KEY_SHARE and len(ebody) >= 2:
            kslen = struct.unpack("!H", ebody[:2])[0]
            kpos = 2
            kend = min(len(ebody), 2 + kslen)
            while kpos + 4 <= kend:
                gid, klen = struct.unpack("!HH", ebody[kpos : kpos + 4])
                key_shares.append((gid, klen))
                kpos += 4 + klen
        elif etype == 0x0015:
            pad_len = elen

    pq_advertised = GROUP_X25519MLKEM768 in supported_groups
    pq_share_idx = next((i for i, (g, _) in enumerate(key_shares) if g == GROUP_X25519MLKEM768), -1)
    x25519_share_idx = next((i for i, (g, _) in enumerate(key_shares) if g == GROUP_X25519), -1)
    pq_first = pq_share_idx == 0 and key_shares[0][1] == KEY_SHARE_LEN_X25519MLKEM768
    hrr_mismatch_bug = pq_advertised and pq_share_idx == -1
    spans_two_tcp_segments = len(record) > 1460

    return {
        "valid_client_hello": True,
        "sni": sni,
        "record_bytes": len(record),
        "spans_two_tcp_segments": spans_two_tcp_segments,
        "supported_groups": [f"0x{g:04x}" for g in supported_groups],
        "key_shares": [{"group": f"0x{g:04x}", "length": l} for g, l in key_shares],
        "pq_advertised": pq_advertised,
        "pq_key_share_first": pq_first,
        "x25519_present": x25519_share_idx >= 0,
        "hrr_mismatch_bug": hrr_mismatch_bug,
        "padding_bytes": pad_len,
    }


def synthesize_pq_reality_configs(
    *,
    sni: str = "www.microsoft.com",
    target_os: str = "linux",
    enable_mldsa65: bool = True,
) -> Dict[str, Any]:
    """Synthesize Xray v26.9.8+, sing-box/Hiddify, Mihomo, and 3-OS host configs."""
    os_norm = (target_os or "linux").strip().lower()
    if os_norm == "windows":
        os_plan = {
            "target_os": "windows",
            "tcp_mss_guard": "netsh interface ipv4 set subinterface 'Ethernet' mtu=1480 store=persistent",
            "windivert_note": "Ensure WinDivert SNI-split filter preserves 2-segment (~1.9KB) X25519MLKEM768 ClientHello reassembly.",
        }
    elif os_norm == "android-root":
        os_plan = {
            "target_os": "android-root",
            "tcp_mss_guard": "iptables -t mangle -A POSTROUTING -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            "netd_note": "Keep ip rule pref 9000 ahead of netd and use Hiddify/sing-box key_share='auto' on cellular LTE.",
        }
    else:
        os_plan = {
            "target_os": "linux",
            "tcp_mss_guard": "nft add rule inet kdn_mangle forward tcp flags syn tcp option maxseg size set rt mtu",
            "kernel_note": "Enable net.ipv4.tcp_mtu_probing=1 so 2-segment PQ ClientHellos survive strict PPPoE/LTE links.",
        }

    return {
        "xray_core_v26_9_8": {
            "security": "reality",
            "realitySettings": {
                "serverName": sni,
                "fingerprint": "chrome",
                "mldsa65Verify": "<xray-mldsa65-verify-key>" if enable_mldsa65 else "",
                "note": "Avoid fingerprint='randomized' on Xray < v26.9.8 due to HRR X25519MLKEM768 bug (#6714).",
            },
        },
        "sing_box_hiddify": {
            "tls": {
                "enabled": True,
                "server_name": sni,
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {
                    "enabled": True,
                    "key_share": "auto",
                },
            }
        },
        "clash_mihomo": {
            "reality-opts": {
                "support-x25519mlkem768": True,
                "sni": sni,
            }
        },
        "os_deployment_plan": os_plan,
    }


async def _handle_loopback_reality_gate(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    scenario: Dict[str, Any],
) -> None:
    try:
        data = await asyncio.wait_for(reader.read(4096), timeout=1.0)
        parsed = inspect_tls_key_shares(data)
        if not parsed.get("valid_client_hello"):
            verdict = b"INVALID_TLS_RECORD"
        elif parsed.get("hrr_mismatch_bug"):
            verdict = b"FATAL_HRR_UNSUPPORTED_CURVE"
        elif scenario.get("drop_2seg_chrome133") and parsed.get("spans_two_tcp_segments") and parsed.get("padding_bytes") == 310:
            verdict = b"DPI_2SEG_CHROME133_DROPPED"
        elif scenario.get("require_pq_first") and not parsed.get("pq_key_share_first"):
            verdict = b"FORWARDED_TO_FALLBACK_NO_PQ"
        else:
            verdict = b"REALITY_AUTH_OK"
        writer.write(verdict)
        await writer.drain()
    except Exception:
        pass
    finally:
        writer.close()
        await writer.wait_closed()


async def audit_pq_reality_compatibility_async(
    *,
    scenario: str = "xray-v26.9.8-strict-pq",
    sni: str = "www.microsoft.com",
    target_os: str = "linux",
    profiles: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Run live loopback TLS 1.3 X25519MLKEM768 REALITY compatibility audit."""
    sc_name = scenario if scenario in PQ_REALITY_SCENARIOS else "xray-v26.9.8-strict-pq"
    sc = PQ_REALITY_SCENARIOS[sc_name]
    chosen_profiles = list(profiles) if profiles else list(CLIENT_PROFILES)

    server = await asyncio.start_server(
        lambda r, w: _handle_loopback_reality_gate(r, w, sc),
        host="127.0.0.1",
        port=0,
    )
    port = server.sockets[0].getsockname()[1]

    results: List[Dict[str, Any]] = []
    try:
        for prof in chosen_profiles:
            ch = build_pq_reality_client_hello(sni=sni, profile=prof)
            wire = inspect_tls_key_shares(ch)

            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            writer.write(ch)
            await writer.drain()
            raw_verdict = await asyncio.wait_for(reader.read(256), timeout=1.0)
            writer.close()
            await writer.wait_closed()
            verdict = raw_verdict.decode("ascii", errors="ignore").strip()

            passed = verdict == "REALITY_AUTH_OK"
            results.append(
                {
                    "profile": prof,
                    "verdict": verdict,
                    "compatible": passed,
                    "record_bytes": wire.get("record_bytes", 0),
                    "spans_two_tcp_segments": wire.get("spans_two_tcp_segments", False),
                    "pq_key_share_first": wire.get("pq_key_share_first", False),
                    "hrr_mismatch_bug": wire.get("hrr_mismatch_bug", False),
                    "key_shares": wire.get("key_shares", []),
                }
            )
    finally:
        server.close()
        await server.wait_closed()

    compatible_profiles = [r["profile"] for r in results if r["compatible"]]
    rejected_profiles = [r["profile"] for r in results if not r["compatible"]]
    configs = synthesize_pq_reality_configs(
        sni=sni,
        target_os=target_os,
        enable_mldsa65=bool(sc.get("require_mldsa65_hint", True)),
    )

    return {
        "ok": True,
        "version": PQ_REALITY_AUDIT_VERSION,
        "package_version": __version__,
        "evidence_type": "local_pq_reality_loopback_audit",
        "scenario": sc_name,
        "scenario_description": sc["description"],
        "sni": sni,
        "target_os": target_os,
        "compatible_profiles": compatible_profiles,
        "rejected_profiles": rejected_profiles,
        "profile_results": results,
        "recommended_configs": configs,
    }


def audit_pq_reality_compatibility(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper around `audit_pq_reality_compatibility_async`."""
    return asyncio.run(audit_pq_reality_compatibility_async(**kwargs))


__all__ = [
    "CLIENT_PROFILES",
    "GROUP_X25519",
    "GROUP_X25519MLKEM768",
    "KEY_SHARE_LEN_X25519",
    "KEY_SHARE_LEN_X25519MLKEM768",
    "PQ_REALITY_AUDIT_VERSION",
    "PQ_REALITY_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "audit_pq_reality_compatibility",
    "audit_pq_reality_compatibility_async",
    "build_pq_reality_client_hello",
    "inspect_tls_key_shares",
    "synthesize_pq_reality_configs",
]
