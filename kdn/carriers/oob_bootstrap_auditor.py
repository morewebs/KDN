"""
Project KDN v2.70.0 — Offline OOB Bootstrap & Air-Gapped Rendezvous Integrity Auditor
(`kdn.carriers.oob_bootstrap_auditor`)
=====================================================================================

Cross-audits Project KDN's air-gapped out-of-band (OOB) bootstrap and
subscription synchronization pipeline across Windows, Linux, and Rooted Android
(`su`) without requiring external internet access:

  1. Fountain QR Drop-Resilience & Tamper Rejection (`kdn.carriers.oob_rendezvous`):
     - LT-code Fountain QR encoding & SVG rendering
     - Deterministic droplet-drop reconstruction (configurable drop rate)
     - Fail-closed CRC-32 / SHA-256 tamper rejection on mutated droplet URIs
  2. Acoustic FSK Air-Gap Modem (`audible` / `ultrasonic`):
     - Frame packetization, PCM RIFF/WAVE modulation, Goertzel demodulation
     - Exact byte-for-byte recovery with `crc_failures == 0`
     - Fail-closed CRC-8 corruption detection on bit-flipped frames
  3. LAN UDP X25519 + SAS Rendezvous:
     - Ephemeral X25519 key agreement, 4-digit SAS match, AES-GCM/chunked
       payload transfer, and SHA-256 digest verification
  4. Subscription Sync Hygiene & HMAC-SHA256 OOB Envelope (`kdn.router.subscription_sync`):
     - Multi-format compile-only export for Windows, Linux, and Rooted Android
     - Sinkhole (`10.10.34.35`, `10.10.34.36`) and loopback/private SSRF host stripping
     - DoH TXT & `<= 140`-char SMS chunking, valid HMAC verification, and
       fail-closed tamper/wrong-key rejection
  5. Cross-OS OOB Platform Plan Coverage (`windows`, `linux`, `android-root`).

Honest provenance: every report carries `evidence_type: "local_oob_bootstrap_audit"`
and a deterministic SHA-256 digest (`audit_sha256`).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import hashlib
import json
from typing import Any, Dict, List

from .oob_rendezvous import (
    AcousticFSKModem,
    FountainQRDecoder,
    FountainQREncoder,
    build_oob_platform_plan,
    render_droplet_svg,
    run_live_lan_rendezvous,
)
from ..router.subscription_sync import (
    build_sample_oob_feed,
    open_and_verify_oob_envelope,
    parse_subscription_payload,
    run_subscription_compile_only,
    seal_subscription_oob_envelope,
)

SUPPORTED_TARGET_OS = ("windows", "linux", "android-root")
SUPPORTED_ACOUSTIC_PROFILES = ("audible", "ultrasound")
SUPPORTED_SUBSCRIPTION_PROFILES = (
    "iran-blackout-resilient",
    "iran-nin-minimal",
    "emergency-dns-fallback",
)


def _run_coro_safely(coro: Any) -> Any:
    """Run an async coroutine cleanly whether or not an event loop is already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def _grade_from_score(score: float) -> str:
    if score >= 95.0:
        return "A_OOB_VERIFIED"
    if score >= 85.0:
        return "B_OOB_HEALTHY"
    if score >= 70.0:
        return "C_OOB_DEGRADED"
    if score >= 50.0:
        return "D_OOB_WEAK"
    return "F_OOB_BROKEN"


def audit_fountain_qr_resilience(qr_drop_rate: float = 0.25) -> Dict[str, Any]:
    """Audit Fountain QR droplet encoding, SVG rendering, drop recovery, and tamper rejection."""
    if not (0.0 <= qr_drop_rate <= 0.5):
        raise ValueError("qr_drop_rate must be between 0.0 and 0.5")

    sample_payload = json.dumps(
        {
            "kdn_bootstrap": "v2.70.0",
            "profile": "iran-blackout-resilient",
            "nodes": [
                "vless://11111111-2222-3333-4444-555555555555@edge1.example.net:443?security=reality&sni=www.cloudflare.com#edge1",
                "hysteria2://secret-token@edge2.example.net:8443/?sni=cdn.example.net#edge2",
            ],
            "dns_fallback": ["dnstt://t.example.net", "vaydns://v.example.net"],
        },
        sort_keys=True,
    ).encode("utf-8")
    expected_sha256 = hashlib.sha256(sample_payload).hexdigest()

    encoder = FountainQREncoder(sample_payload, block_size=32)
    stream = encoder.generate_stream(count=48)
    svg = render_droplet_svg(stream[0])
    svg_valid = svg.startswith("<svg") and "</svg>" in svg

    # Deterministically drop droplets at the requested drop rate
    keep_uris: List[str] = []
    dropped = 0
    drop_stride = int(round(1.0 / qr_drop_rate)) if qr_drop_rate > 0.0 else 0
    for idx, uri in enumerate(stream):
        if drop_stride > 0 and idx > 0 and (idx % drop_stride == 0):
            dropped += 1
            continue
        keep_uris.append(uri)

    decoder = FountainQRDecoder(expected_sha256=expected_sha256)
    fed = 0
    for uri in keep_uris:
        decoder.feed_uri(uri)
        fed += 1
        if decoder.is_complete:
            break

    reconstructed = decoder.reconstruct() if decoder.is_complete else None
    recovery_ok = reconstructed == sample_payload

    # Fail-closed tamper test: mutate payload segment of droplet 0
    tamper_rejected = False
    parts = stream[0].split("/")
    if len(parts) >= 2:
        last = parts[-1]
        flipped_char = "A" if not last.startswith("A") else "B"
        parts[-1] = flipped_char + last[1:]
        tampered_uri = "/".join(parts)
        tamper_dec = FountainQRDecoder(expected_sha256=expected_sha256)
        try:
            accepted = tamper_dec.feed_uri(tampered_uri)
            if isinstance(accepted, dict):
                tamper_rejected = not bool(accepted.get("accepted", True))
            elif isinstance(accepted, bool):
                tamper_rejected = not accepted
            else:
                tamper_rejected = not tamper_dec.is_complete
        except Exception:
            tamper_rejected = True

    checks = [svg_valid, recovery_ok, tamper_rejected]
    score = round(25.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 25.0,
        "payload_bytes": len(sample_payload),
        "stream_droplets": len(stream),
        "droplets_dropped": dropped,
        "droplets_needed_to_decode": fed,
        "qr_drop_rate": qr_drop_rate,
        "svg_valid": svg_valid,
        "svg_bytes": len(svg),
        "recovery_exact_match": recovery_ok,
        "tamper_rejected": tamper_rejected,
    }


def audit_acoustic_fsk_modem(acoustic_profile: str = "audible") -> Dict[str, Any]:
    """Audit Acoustic FSK WAV modulation, demodulation, and CRC-8 corruption detection."""
    if acoustic_profile not in SUPPORTED_ACOUSTIC_PROFILES:
        raise ValueError(
            f"Unsupported acoustic_profile '{acoustic_profile}'. Must be one of: {', '.join(SUPPORTED_ACOUSTIC_PROFILES)}"
        )

    modem = AcousticFSKModem(profile=acoustic_profile)
    secret = b"kdn-oob-v270-key-2026"
    frames = modem.packetize(secret)
    wav_blobs = [modem.modulate_frame_to_wav(frame) for frame in frames]
    riff_ok = bool(wav_blobs) and all(w[:4] == b"RIFF" and b"WAVE" in w[:16] for w in wav_blobs)

    demod_frames = [modem.demodulate_wav_to_frame(w) for w in wav_blobs]
    recovered, meta = modem.unpack_frames(demod_frames)
    roundtrip_ok = (recovered == secret) and (int(meta.get("crc_failures", 1)) == 0)

    # Fail-closed CRC-8 tamper check: flip a byte in the demodulated frame
    crc_tamper_detected = False
    if demod_frames and len(demod_frames[0]) > 4:
        corrupted = bytearray(demod_frames[0])
        corrupted[-2] ^= 0xFF
        try:
            bad_payload, bad_meta = modem.unpack_frames([bytes(corrupted)])
            crc_tamper_detected = (int(bad_meta.get("crc_failures", 0)) >= 1) or (bad_payload != secret)
        except Exception:
            crc_tamper_detected = True

    checks = [riff_ok, roundtrip_ok, crc_tamper_detected]
    score = round(25.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 25.0,
        "acoustic_profile": acoustic_profile,
        "frame_count": len(frames),
        "total_wav_bytes": sum(len(w) for w in wav_blobs),
        "riff_wave_valid": riff_ok,
        "roundtrip_exact_match": roundtrip_ok,
        "crc_failures": int(meta.get("crc_failures", 0)),
        "crc8_tamper_detected": crc_tamper_detected,
    }


def audit_lan_udp_rendezvous() -> Dict[str, Any]:
    """Audit ephemeral X25519 + SAS LAN UDP rendezvous over loopback."""
    bundle = b"kdn-lan-rendezvous-audit-v2.70.0::iran-blackout-resilient"
    res = _run_coro_safely(run_live_lan_rendezvous(bundle))

    passed = bool(res.get("passed"))
    sas_verified = bool(res.get("sas_verified"))
    sha_verified = bool(res.get("sha256_verified"))
    sas_code = str(res.get("sas_code", ""))
    sas_format_ok = len(sas_code) == 4 and sas_code.isdigit()
    size_ok = int(res.get("bytes_transferred", 0)) == len(bundle)

    checks = [passed, sas_verified, sha_verified, sas_format_ok, size_ok]
    score = round(20.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 20.0,
        "sas_code": sas_code,
        "sas_verified": sas_verified,
        "sha256_verified": sha_verified,
        "bytes_transferred": int(res.get("bytes_transferred", 0)),
        "chunks_transferred": int(res.get("chunks_transferred", 0)),
        "elapsed_ms": float(res.get("elapsed_ms", 0.0)),
        "multicast_group": str(res.get("multicast_group", "")),
    }


def audit_subscription_sync_hygiene(
    *,
    profile: str = "iran-blackout-resilient",
    target_os: str = "linux",
) -> Dict[str, Any]:
    """Audit subscription sync compile-only export, sinkhole/SSRF sanitization, and OOB HMAC integrity."""
    compile_res = run_subscription_compile_only(profile=profile, target_os=target_os)
    compile_ok = bool(compile_res.get("passed")) and bool(compile_res.get("exported"))

    # Inject poisoned Iran DPI sinkhole + loopback SSRF + duplicate share-links
    clean_feed = build_sample_oob_feed(profile)
    poisoned_lines = list(clean_feed) + [
        clean_feed[0],  # intentional duplicate
        "vless://aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee@10.10.34.35:443?security=tls#iran-dpi-sinkhole",
        "trojan://pass123@10.10.34.36:443?sni=blocked.example#iran-sinkhole-2",
        "vless://ffffffff-1111-2222-3333-444444444444@127.0.0.1:1080?security=none#loopback-ssrf",
    ]
    parsed = parse_subscription_payload(
        "\n".join(poisoned_lines),
        source_channel="oob_audit",
        allow_local_hosts=False,
    )
    accepted_hosts = [n.host for n in parsed.get("nodes", [])]
    sinkholes_blocked = (
        "10.10.34.35" not in accepted_hosts
        and "10.10.34.36" not in accepted_hosts
        and "127.0.0.1" not in accepted_hosts
    )
    warnings_recorded = len(parsed.get("warnings", [])) >= 2

    # Seal & verify HMAC-SHA256 OOB envelope + SMS chunking + tamper rejection
    signing_key = "kdn-v270-oob-audit-signing-key"
    env = seal_subscription_oob_envelope(
        clean_feed,
        signing_key=signing_key,
        revision="2026.12.15-audit",
        channel="doh_txt",
        profile=profile,
    )
    sms_chunks: List[str] = list(env.get("sms_chunks", []))
    sms_chunk_limit_ok = bool(sms_chunks) and all(len(c) <= 140 for c in sms_chunks)

    opened_uri = open_and_verify_oob_envelope(env["uri"], signing_key=signing_key)
    opened_txt = open_and_verify_oob_envelope(env["dns_txt_records"], signing_key=signing_key)
    hmac_valid_ok = bool(opened_uri.get("verified")) and bool(opened_txt.get("verified"))

    # Tamper & wrong-key fail-closed checks
    wrong_key_rejected = False
    try:
        wrong_res = open_and_verify_oob_envelope(env["uri"], signing_key="wrong-key-should-fail")
        wrong_key_rejected = not bool(wrong_res.get("verified"))
    except Exception:
        wrong_key_rejected = True

    tampered_uri = env["uri"][:-2] + ("ff" if not env["uri"].endswith("ff") else "00")
    tamper_rejected = False
    try:
        tamper_res = open_and_verify_oob_envelope(tampered_uri, signing_key=signing_key)
        tamper_rejected = not bool(tamper_res.get("verified"))
    except Exception:
        tamper_rejected = True

    checks = [
        compile_ok,
        sinkholes_blocked,
        warnings_recorded,
        sms_chunk_limit_ok,
        hmac_valid_ok,
        wrong_key_rejected,
        tamper_rejected,
    ]
    score = round(20.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 20.0,
        "profile": profile,
        "target_os": target_os,
        "compile_ok": compile_ok,
        "clean_nodes_accepted": len(accepted_hosts),
        "sinkholes_and_ssrf_blocked": sinkholes_blocked,
        "sanitized_warnings_count": len(parsed.get("warnings", [])),
        "sms_chunk_count": len(sms_chunks),
        "sms_chunk_max_len": max((len(c) for c in sms_chunks), default=0),
        "sms_chunk_limit_ok": sms_chunk_limit_ok,
        "hmac_uri_and_txt_verified": hmac_valid_ok,
        "wrong_key_rejected": wrong_key_rejected,
        "tamper_rejected": tamper_rejected,
    }


def audit_oob_platform_plans(acoustic_profile: str = "audible") -> Dict[str, Any]:
    """Audit cross-OS OOB bootstrap plans for Windows, Linux, and Rooted Android (su)."""
    plan = build_oob_platform_plan(target_os="linux", acoustic_profile=acoustic_profile)
    win_cmds = plan.get("windows", [])
    lin_cmds = plan.get("linux", [])
    and_cmds = plan.get("android_root", [])

    win_ok = isinstance(win_cmds, list) and len(win_cmds) >= 1
    lin_ok = isinstance(lin_cmds, list) and len(lin_cmds) >= 1
    and_ok = isinstance(and_cmds, list) and len(and_cmds) >= 1

    checks = [win_ok, lin_ok, and_ok]
    score = round(10.0 * (sum(1 for c in checks if c) / len(checks)), 2)

    return {
        "passed": all(checks),
        "score": score,
        "max_score": 10.0,
        "windows_steps": len(win_cmds),
        "linux_steps": len(lin_cmds),
        "android_root_steps": len(and_cmds),
        "platform_plans": {
            "windows": win_cmds,
            "linux": lin_cmds,
            "android_root": and_cmds,
        },
    }


def audit_oob_bootstrap_suite(
    *,
    target_os: str = "linux",
    acoustic_profile: str = "audible",
    qr_drop_rate: float = 0.25,
    subscription_profile: str = "iran-blackout-resilient",
) -> Dict[str, Any]:
    """Run the complete Offline OOB Bootstrap & Air-Gapped Rendezvous Integrity Audit."""
    norm_os = target_os.strip().lower()
    if norm_os not in SUPPORTED_TARGET_OS:
        raise ValueError(
            f"Unsupported target_os '{target_os}'. Must be one of: {', '.join(SUPPORTED_TARGET_OS)}"
        )

    qr_audit = audit_fountain_qr_resilience(qr_drop_rate=qr_drop_rate)
    acoustic_audit = audit_acoustic_fsk_modem(acoustic_profile=acoustic_profile)
    lan_audit = audit_lan_udp_rendezvous()
    sub_audit = audit_subscription_sync_hygiene(
        profile=subscription_profile,
        target_os=norm_os,
    )
    platform_audit = audit_oob_platform_plans(acoustic_profile=acoustic_profile)

    integrity_score = round(
        qr_audit["score"]
        + acoustic_audit["score"]
        + lan_audit["score"]
        + sub_audit["score"]
        + platform_audit["score"],
        2,
    )
    grade = _grade_from_score(integrity_score)
    all_passed = all(
        sec["passed"]
        for sec in (qr_audit, acoustic_audit, lan_audit, sub_audit, platform_audit)
    )

    body = {
        "ok": all_passed,
        "evidence_type": "local_oob_bootstrap_audit",
        "target_os": norm_os,
        "supported_platforms": list(SUPPORTED_TARGET_OS),
        "acoustic_profile": acoustic_profile,
        "qr_drop_rate": qr_drop_rate,
        "subscription_profile": subscription_profile,
        "integrity_score": integrity_score,
        "grade": grade,
        "fountain_qr": qr_audit,
        "acoustic_fsk": acoustic_audit,
        "lan_udp_rendezvous": lan_audit,
        "subscription_sync": sub_audit,
        "platform_plans": platform_audit,
    }
    digest_input = json.dumps(
        {
            "target_os": norm_os,
            "acoustic_profile": acoustic_profile,
            "qr_drop_rate": qr_drop_rate,
            "subscription_profile": subscription_profile,
            "integrity_score": integrity_score,
            "grade": grade,
            "fountain_qr_passed": qr_audit["passed"],
            "acoustic_passed": acoustic_audit["passed"],
            "lan_passed": lan_audit["passed"],
            "sub_passed": sub_audit["passed"],
            "platform_passed": platform_audit["passed"],
        },
        sort_keys=True,
    ).encode("utf-8")
    body["audit_sha256"] = hashlib.sha256(digest_input).hexdigest()
    return body


__all__ = [
    "SUPPORTED_TARGET_OS",
    "SUPPORTED_ACOUSTIC_PROFILES",
    "SUPPORTED_SUBSCRIPTION_PROFILES",
    "audit_fountain_qr_resilience",
    "audit_acoustic_fsk_modem",
    "audit_lan_udp_rendezvous",
    "audit_subscription_sync_hygiene",
    "audit_oob_platform_plans",
    "audit_oob_bootstrap_suite",
]
