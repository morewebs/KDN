"""
Project KDN v2.73.0 — Offline ECH / DoH Type-65 & Encrypted DNS Racer
Anti-Blocking Auditor (`kdn.evasion.ech_dns_auditor`)
=====================================================================

Cross-audits `kdn/evasion/ech_bootstrap.py`, `kdn/probe/encrypted_dns_racer.py`,
and `kdn/carriers/splithttp_tls.py` completely offline (zero external internet
calls) across 5 weighted anti-blocking dimensions (0–100 `ech_dns_audit_score`):

  1. RFC 9849 `0xfe0d` ECH Bootstrap, Wire SNI Blindness & AEAD Tamper Gate (25 pts)
     - Runs `run_live_ech_bootstrap_test` verifying plaintext ISP DNS Type-65
       stripping/sinkhole detection and DoH Type-65 HTTPS RR bootstrap rescue.
     - Performs direct RFC 9849 X25519/HPKE-style outer ClientHello sealing,
       wire SNI blindness check (`dpi_blind_to_inner_sni=True`, inner SNI absent
       on wire, outer SNI equals `public_name`), inner SNI recovery, and
       fail-closed AEAD rejection on wrong keypair and mutated ciphertext.

  2. Multi-Protocol Encrypted DNS Trap Race (DoH/DoT/DoQ/Chinvat) (25 pts)
     - Runs `run_live_encrypted_dns_race_test` against local loopback DPI traps
       (DoT RST injection, DoH silent drop, Iran sinkhole) alongside surviving
       DoQ (RFC 9250) and Chinvat DoH responders.
     - Verifies trap classification, ECH rescue, winning provider selection,
       SplitHTTP-ECH handoff, and PolicyController adaptation signal.

  3. Live SplitHTTP-ECH End-to-End Payload & Inner-SNI Recovery (20 pts)
     - Runs `run_live_ech_splithttp_test` over local loopback and verifies
       ISP sinkhole bypass, DoH Type-65 bootstrap, DPI blindness to inner SNI,
       server inner-SNI recovery, and bidirectional echo integrity.

  4. Adversarial Censorship Scenario Classification & Failover Matrix (15 pts)
     - Audits the requested ECH censorship scenario (`iran-dns-type65-stripped`,
       `russia-tspu-ech-dropped`, `doh-blocked-chinvat-rescue`) and validates
       distinct non-empty classifications across all 3 scenarios.
     - Audits the requested Encrypted DNS Racer scenario
       (`russia-aug2026-doh-dot-block`, `iran-filternet-isp-selective`) and
       verifies ECH rescue, surviving protocol list, and policy handoff.

  5. Cross-OS & Core Config Parity (Windows / Linux / Rooted Android / Xray / sing-box) (15 pts)
     - Verifies `synthesize_ech_bundle` produces RFC 9849 `0xfe0d` config,
       Xray `echConfigList`, sing-box `ech.enabled=True`, and non-empty commands
       for `windows`, `linux`, and `android-root`.
     - Verifies Encrypted DNS Racer `platform_configs` covers `windows`,
       `linux`, `android_root`, `xray_dns`, and `singbox_dns`.

Strictly Windows, Linux, and Rooted Android (`su`) platform scope.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from typing import Any, Dict, List


SUPPORTED_ECH_SCENARIOS = (
    "iran-dns-type65-stripped",
    "russia-tspu-ech-dropped",
    "doh-blocked-chinvat-rescue",
)

SUPPORTED_DNS_SCENARIOS = (
    "russia-aug2026-doh-dot-block",
    "iran-filternet-isp-selective",
)

SUPPORTED_TARGET_OS = ("windows", "linux", "android-root")


def _grade_score(score: float) -> str:
    if score >= 95.0:
        return "A_ECH_DNS_VERIFIED"
    if score >= 85.0:
        return "B_ECH_DNS_STRONG"
    if score >= 70.0:
        return "C_ECH_DNS_PARTIAL"
    if score >= 50.0:
        return "D_ECH_DNS_DEGRADED"
    return "F_ECH_DNS_BROKEN"


def _compute_audit_sha256(payload: Dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def audit_ech_dns_pipeline_async(
    inner_sni: str = "blocked-news.org",
    public_name: str = "cloudflare-ech.com",
    ech_scenario: str = "iran-dns-type65-stripped",
    dns_scenario: str = "russia-aug2026-doh-dot-block",
    target_os: str = "linux",
    payload_bytes: int = 512,
) -> Dict[str, Any]:
    """Run the 5-dimension offline ECH / DoH Type-65 & Encrypted DNS Racer audit."""
    t0 = time.perf_counter()

    inner_sni = str(inner_sni or "blocked-news.org").strip()
    public_name = str(public_name or "cloudflare-ech.com").strip()
    ech_scenario = str(ech_scenario or "iran-dns-type65-stripped").strip()
    dns_scenario = str(dns_scenario or "russia-aug2026-doh-dot-block").strip()
    target_os = str(target_os or "linux").strip().lower()
    if target_os not in SUPPORTED_TARGET_OS:
        target_os = "linux"
    payload_bytes = max(64, min(int(payload_bytes or 512), 4096))

    from .ech_bootstrap import (
        build_ech_outer_client_hello,
        classify_ech_censorship_scenario,
        decrypt_ech_outer_client_hello,
        generate_ech_keypair_and_config,
        inspect_wire_sni_visibility,
        run_live_ech_bootstrap_test,
        synthesize_ech_bundle,
    )
    from ..probe.encrypted_dns_racer import (
        run_encrypted_dns_race_scenario,
        run_live_encrypted_dns_race_test,
    )
    from ..carriers.splithttp_tls import run_live_ech_splithttp_test

    findings: List[str] = []
    dimensions: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------------
    # Dimension 1: RFC 9849 0xfe0d ECH Bootstrap, Wire Blindness & AEAD Gate (25 pts)
    # ------------------------------------------------------------------
    d1_pts = 0.0
    live_boot = await run_live_ech_bootstrap_test(
        inner_sni=inner_sni,
        public_name=public_name,
        simulate_isp_dns_poisoning=True,
        seed="kdn-v273-ech-boot",
    )
    isp_dns = live_boot.get("isp_plaintext_dns", {})
    doh_boot = live_boot.get("doh_bootstrap", {})

    boot_ok = (
        bool(live_boot.get("passed"))
        and bool(isp_dns.get("sinkhole_detected"))
        and not bool(isp_dns.get("ech_present"))
        and bool(doh_boot.get("ech_present"))
        and int(doh_boot.get("doh_requests_served", 0)) >= 1
    )
    if boot_ok:
        d1_pts += 10.0
    else:
        findings.append("ECH live DoH Type-65 bootstrap failed to rescue poisoned ISP DNS.")

    priv_key, ech_cfg, _, _ = generate_ech_keypair_and_config(
        public_name=public_name,
        seed="kdn-v273-aead-ok",
    )
    wrong_priv, _, _, _ = generate_ech_keypair_and_config(
        public_name=public_name,
        seed="kdn-v273-aead-wrong",
    )
    outer_hello, seal_meta = build_ech_outer_client_hello(inner_sni=inner_sni, ech_config=ech_cfg)
    wire_vis = inspect_wire_sni_visibility(outer_hello, inner_sni)
    dec_ok = decrypt_ech_outer_client_hello(outer_hello, priv_key, ech_cfg)
    dec_wrong_key = decrypt_ech_outer_client_hello(outer_hello, wrong_priv, ech_cfg)

    tampered_hello = bytearray(outer_hello)
    if len(tampered_hello) > 8:
        tampered_hello[-4] ^= 0xFF
    dec_tampered = decrypt_ech_outer_client_hello(bytes(tampered_hello), priv_key, ech_cfg)

    wire_blind_ok = (
        bool(wire_vis.get("dpi_blind_to_inner_sni"))
        and not bool(wire_vis.get("inner_sni_leaked_on_wire"))
        and bool(wire_vis.get("ech_extension_present"))
        and wire_vis.get("outer_sni_visible_on_wire") == public_name
    )
    if wire_blind_ok:
        d1_pts += 7.0
    else:
        findings.append("Wire SNI visibility check leaked inner SNI or mismatched outer public_name.")

    decrypt_roundtrip_ok = (
        bool(dec_ok.get("ok"))
        and dec_ok.get("inner_sni") == inner_sni
        and dec_ok.get("outer_sni") == public_name
    )
    tamper_rejected_ok = (not bool(dec_wrong_key.get("ok"))) and (not bool(dec_tampered.get("ok")))
    if decrypt_roundtrip_ok and tamper_rejected_ok:
        d1_pts += 8.0
    else:
        findings.append("ECH AEAD decryption roundtrip or fail-closed tamper/wrong-key rejection failed.")

    dimensions["ech_bootstrap_and_wire_blindness"] = {
        "score": round(d1_pts, 2),
        "max_score": 25.0,
        "passed": d1_pts == 25.0,
        "live_bootstrap_ok": boot_ok,
        "isp_sinkhole_detected": bool(isp_dns.get("sinkhole_detected")),
        "doh_type65_rescued": bool(doh_boot.get("ech_present")),
        "wire_sni_blind": wire_blind_ok,
        "outer_sni_visible": wire_vis.get("outer_sni_visible_on_wire"),
        "inner_sni_leaked": bool(wire_vis.get("inner_sni_leaked_on_wire")),
        "aead_roundtrip_ok": decrypt_roundtrip_ok,
        "wrong_key_rejected": not bool(dec_wrong_key.get("ok")),
        "ciphertext_tamper_rejected": not bool(dec_tampered.get("ok")),
        "ech_version": "0xfe0d",
        "outer_client_hello_bytes": int(seal_meta.get("outer_client_hello_bytes", len(outer_hello))),
    }

    # ------------------------------------------------------------------
    # Dimension 2: Multi-Protocol Encrypted DNS Trap Race (25 pts)
    # ------------------------------------------------------------------
    d2_pts = 0.0
    live_race = await run_live_encrypted_dns_race_test(
        domain=inner_sni,
        public_name=public_name,
        verify_splithttp=True,
        payload_bytes=payload_bytes,
        target_os=target_os,
        feed_policy_controller=True,
    )
    trap_tel = live_race.get("trap_telemetry", {})
    race_report = live_race.get("report", {})
    race_winner = race_report.get("winner") or {}
    race_splithttp = live_race.get("splithttp_ech_handoff") or {}
    race_policy = live_race.get("policy_handoff") or {}

    traps_ok = (
        bool(live_race.get("passed"))
        and bool(live_race.get("traps_classified_ok"))
        and int(trap_tel.get("dot_rst_injected", 0)) >= 1
        and int(trap_tel.get("doh_silent_dropped", 0)) >= 1
        and int(trap_tel.get("iran_sinkhole_served", 0)) >= 1
    )
    if traps_ok:
        d2_pts += 10.0
    else:
        findings.append("Live encrypted DNS trap race did not classify all 3 DPI traps cleanly.")

    survivor_ok = (
        int(trap_tel.get("doq_served", 0)) >= 1
        and int(trap_tel.get("chinvat_doh_served", 0)) >= 1
        and bool(race_report.get("ech_rescued"))
        and bool(race_winner.get("ech_present"))
        and bool(race_winner.get("provider_id"))
    )
    if survivor_ok:
        d2_pts += 8.0
    else:
        findings.append("Surviving DoQ/Chinvat encrypted DNS providers failed to rescue ECH.")

    race_handoff_ok = (
        bool(race_splithttp.get("echo_ok"))
        and bool(race_splithttp.get("dpi_blind_to_inner_sni"))
        and race_splithttp.get("server_recovered_inner_sni") == inner_sni
        and bool(race_policy.get("changed"))
    )
    if race_handoff_ok:
        d2_pts += 7.0
    else:
        findings.append("Encrypted DNS race failed SplitHTTP-ECH or PolicyController handoff.")

    dimensions["encrypted_dns_trap_race"] = {
        "score": round(d2_pts, 2),
        "max_score": 25.0,
        "passed": d2_pts == 25.0,
        "traps_classified_ok": traps_ok,
        "trap_telemetry": trap_tel,
        "winner_provider": race_winner.get("provider_id"),
        "winner_protocol": race_winner.get("protocol"),
        "ech_rescued": bool(race_report.get("ech_rescued")),
        "splithttp_handoff_ok": bool(race_splithttp.get("echo_ok")),
        "policy_handoff_changed": bool(race_policy.get("changed")),
    }

    # ------------------------------------------------------------------
    # Dimension 3: Live SplitHTTP-ECH End-to-End Payload & Inner-SNI (20 pts)
    # ------------------------------------------------------------------
    d3_pts = 0.0
    live_split = await run_live_ech_splithttp_test(
        inner_sni=inner_sni,
        public_name=public_name,
        payload_bytes=payload_bytes,
    )
    split_sess = live_split.get("splithttp_session", {})
    split_isp = live_split.get("isp_plaintext_dns", {})
    split_doh = live_split.get("doh_bootstrap", {})

    split_boot_ok = bool(split_isp.get("sinkhole_detected")) and bool(split_doh.get("ech_present"))
    split_session_ok = (
        bool(live_split.get("passed"))
        and bool(split_sess.get("ech_enabled"))
        and bool(split_sess.get("dpi_blind_to_inner_sni"))
        and bool(split_sess.get("echo_ok"))
        and split_sess.get("server_recovered_inner_sni") == inner_sni
    )
    if split_boot_ok:
        d3_pts += 8.0
    else:
        findings.append("SplitHTTP-ECH loopback test failed ISP sinkhole bypass / DoH Type-65 fetch.")
    if split_session_ok:
        d3_pts += 12.0
    else:
        findings.append("SplitHTTP-ECH loopback session failed inner-SNI recovery or echo integrity.")

    dimensions["splithttp_ech_e2e_transport"] = {
        "score": round(d3_pts, 2),
        "max_score": 20.0,
        "passed": d3_pts == 20.0,
        "mode": split_sess.get("mode"),
        "ech_enabled": bool(split_sess.get("ech_enabled")),
        "dpi_blind_to_inner_sni": bool(split_sess.get("dpi_blind_to_inner_sni")),
        "server_recovered_inner_sni": split_sess.get("server_recovered_inner_sni"),
        "echo_ok": bool(split_sess.get("echo_ok")),
        "elapsed_ms": live_split.get("elapsed_ms"),
    }

    # ------------------------------------------------------------------
    # Dimension 4: Adversarial Scenario Classification & Failover Matrix (15 pts)
    # ------------------------------------------------------------------
    d4_pts = 0.0
    ech_matrix: Dict[str, Dict[str, Any]] = {}
    ech_classes = set()
    for sc in SUPPORTED_ECH_SCENARIOS:
        res_sc = classify_ech_censorship_scenario(
            scenario=sc,
            target_os=target_os,
            inner_sni=inner_sni,
            public_name=public_name,
        )
        cls_name = str(res_sc.get("classification", ""))
        ech_matrix[sc] = {
            "passed": bool(res_sc.get("passed")),
            "classification": cls_name,
            "recommended_carrier": res_sc.get("recommended_carrier"),
            "ech_tls_viable": bool(res_sc.get("ech_tls_viable")),
        }
        if res_sc.get("passed") and cls_name and res_sc.get("recommended_carrier"):
            ech_classes.add(cls_name)

    selected_ech_cls = classify_ech_censorship_scenario(
        scenario=ech_scenario,
        target_os=target_os,
        inner_sni=inner_sni,
        public_name=public_name,
    )
    if len(ech_classes) == len(SUPPORTED_ECH_SCENARIOS) and bool(selected_ech_cls.get("passed")):
        d4_pts += 8.0
    else:
        findings.append("ECH censorship scenario matrix did not produce distinct valid classifications.")

    dns_sc_res = run_encrypted_dns_race_scenario(
        scenario=dns_scenario,
        domain=inner_sni,
        target_os=target_os,
        feed_policy_controller=True,
    )
    dns_sc_rep = dns_sc_res.get("report", {})
    dns_sc_ok = (
        bool(dns_sc_res.get("passed"))
        and bool(dns_sc_rep.get("ech_rescued"))
        and len(dns_sc_rep.get("surviving_protocols", [])) >= 1
        and bool(dns_sc_res.get("policy_handoff"))
    )
    if dns_sc_ok:
        d4_pts += 7.0
    else:
        findings.append(f"Encrypted DNS race scenario '{dns_scenario}' failed ECH rescue or policy handoff.")

    dimensions["adversarial_scenario_matrix"] = {
        "score": round(d4_pts, 2),
        "max_score": 15.0,
        "passed": d4_pts == 15.0,
        "selected_ech_scenario": ech_scenario,
        "selected_ech_classification": selected_ech_cls.get("classification"),
        "ech_scenarios_verified": len(ech_classes),
        "ech_matrix": ech_matrix,
        "selected_dns_scenario": dns_scenario,
        "dns_scenario_winner": (dns_sc_rep.get("winner") or {}).get("provider_id"),
        "dns_surviving_protocols": dns_sc_rep.get("surviving_protocols", []),
    }

    # ------------------------------------------------------------------
    # Dimension 5: Cross-OS & Core Config Parity (15 pts)
    # ------------------------------------------------------------------
    d5_pts = 0.0
    ech_bundle = synthesize_ech_bundle(
        public_name=public_name,
        inner_sni=inner_sni,
        target_os=target_os,
        seed="kdn-v273-bundle",
    )
    all_os_cmds = ech_bundle.get("all_platform_commands", {})
    ech_os_ok = all(
        isinstance(all_os_cmds.get(os_key), list) and len(all_os_cmds.get(os_key, [])) >= 1
        for os_key in ("windows", "linux", "android-root")
    )
    ech_core_ok = (
        (ech_bundle.get("ech_config") or {}).get("version") == "0xfe0d"
        and bool(ech_bundle.get("ech_config_list_b64"))
        and bool(((ech_bundle.get("xray_tls_snippet") or {}).get("tlsSettings") or {}).get("echConfigList"))
        and bool(((ech_bundle.get("singbox_tls_snippet") or {}).get("ech") or {}).get("enabled"))
    )
    if ech_os_ok and ech_core_ok:
        d5_pts += 8.0
    else:
        findings.append("ECH synthesis bundle missing RFC 9849 0xfe0d, Xray/sing-box snippets, or OS commands.")

    dns_platform_cfgs = dns_sc_rep.get("platform_configs", {})
    dns_parity_keys = ("windows", "linux", "android_root", "xray_dns", "singbox_dns")
    dns_parity_ok = all(bool(dns_platform_cfgs.get(k)) for k in dns_parity_keys)
    if dns_parity_ok:
        d5_pts += 7.0
    else:
        findings.append("Encrypted DNS Racer platform_configs missing one or more Windows/Linux/Android/Xray/sing-box entries.")

    dimensions["cross_os_and_core_parity"] = {
        "score": round(d5_pts, 2),
        "max_score": 15.0,
        "passed": d5_pts == 15.0,
        "ech_os_commands_present": {k: len(all_os_cmds.get(k, [])) for k in ("windows", "linux", "android-root")},
        "ech_xray_and_singbox_ok": ech_core_ok,
        "dns_platform_configs_present": {k: bool(dns_platform_cfgs.get(k)) for k in dns_parity_keys},
    }

    total_score = round(sum(float(d["score"]) for d in dimensions.values()), 2)
    grade = _grade_score(total_score)
    passed = total_score >= 90.0 and len(findings) == 0

    result_core: Dict[str, Any] = {
        "passed": passed,
        "evidence_type": "local_ech_dns_audit",
        "ech_dns_audit_score": total_score,
        "grade": grade,
        "inner_sni": inner_sni,
        "public_name": public_name,
        "ech_scenario": ech_scenario,
        "dns_scenario": dns_scenario,
        "target_os": target_os,
        "payload_bytes": payload_bytes,
        "dimensions": dimensions,
        "findings": findings,
    }
    audit_sha256 = _compute_audit_sha256(result_core)
    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    return {
        **result_core,
        "audit_sha256": audit_sha256,
        "elapsed_ms": elapsed_ms,
    }


def audit_ech_dns_pipeline(
    inner_sni: str = "blocked-news.org",
    public_name: str = "cloudflare-ech.com",
    ech_scenario: str = "iran-dns-type65-stripped",
    dns_scenario: str = "russia-aug2026-doh-dot-block",
    target_os: str = "linux",
    payload_bytes: int = 512,
) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and synchronous callers."""
    return asyncio.run(
        audit_ech_dns_pipeline_async(
            inner_sni=inner_sni,
            public_name=public_name,
            ech_scenario=ech_scenario,
            dns_scenario=dns_scenario,
            target_os=target_os,
            payload_bytes=payload_bytes,
        )
    )


__all__ = [
    "SUPPORTED_ECH_SCENARIOS",
    "SUPPORTED_DNS_SCENARIOS",
    "SUPPORTED_TARGET_OS",
    "audit_ech_dns_pipeline_async",
    "audit_ech_dns_pipeline",
]
