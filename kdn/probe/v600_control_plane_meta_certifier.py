"""
Project KDN v6.0.0 — Autonomous Blackout Control-Plane Meta-Certifier &
SLSA/in-toto Release Attestation Gate (`kdn.probe.v600_control_plane_meta_certifier`)
=====================================================================================

Unifies the four core autonomous blackout control-plane stages across Windows,
Linux, and Rooted Android (`su`) into a single zero-external-network Go/No-Go
release certifier:

  1. Stage 1 (`v560_quorum_cutover`): Hardware-attested 2-of-3 quorum emergency
     cutover & optical/acoustic air-gap sync.
  2. Stage 2 (`v570_revocation_gossip`): Compromised-signer revocation gossip
     propagation & partitioned-node catch-up.
  3. Stage 3 (`v580_fleet_convergence`): Signed fleet edge-receipt convergence,
     air-gap receipt capsule failover, targeted bandit remediation, and WAL
     SQLite hash-chain verification.
  4. Stage 4 (`v590_os_packager`): Deterministic Ed25519-signed watchdog bundle
     packaging for Rooted Android (Magisk/KernelSU/APatch), Linux (hardened
     systemd + nftables), and Windows (Task Scheduler 1.2 + WinDivert 2.2).

Produces an Ed25519-signed SLSA Provenance v1.0 / in-toto v1 DSSE attestation
envelope, evaluates Iran NIN cascade-blackout carrier resilience (FOCI 2026 &
arXiv:2507.14183v1), enforces 5 fail-closed meta-certification security gates,
and exports Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

import asyncio
import base64
import copy
import hashlib
import json
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from ..platforms.v590_edge_convergence_packager import (
    run_v590_edge_convergence_packager_async,
)
from ..router.v560_quorum_emergency_cutover import (
    run_v560_quorum_emergency_cutover_async,
)
from ..router.v570_quorum_revocation_gossip import (
    run_v570_quorum_revocation_gossip_async,
)
from ..router.v580_fleet_receipt_convergence import (
    run_v580_fleet_receipt_convergence_async,
)

REQUIRED_STAGES: Tuple[str, ...] = (
    "v560_quorum_cutover",
    "v570_revocation_gossip",
    "v580_fleet_convergence",
    "v590_os_packager",
)
REQUIRED_OS_TARGETS: Tuple[str, ...] = ("android-root", "linux", "windows")
DNS_FALLBACK_TOKENS: Tuple[str, ...] = ("vaydns", "dnstt", "chinvat", "dns")
BORDER_WHITELIST_HTTP_TLS_TOKENS: Tuple[str, ...] = (
    "xhttp",
    "reality",
    "splithttp",
    "shadowtls",
    "https",
)
IRAN_SINKHOLE_IPS: Tuple[str, ...] = ("10.10.34.34", "10.10.34.35", "10.10.34.36")

_LAST_V600_PROMETHEUS: str = (
    "# HELP kdn_v600_release_go 1 if the latest v6.0.0 control-plane meta-certification returned GO\n"
    "# TYPE kdn_v600_release_go gauge\n"
    "kdn_v600_release_go 0\n"
)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _generate_certifier_keypair() -> Tuple[Ed25519PrivateKey, str]:
    priv = Ed25519PrivateKey.generate()
    pub_hex = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()
    return priv, pub_hex


def _evaluate_carrier_plan_resilience(carrier_plan: str) -> Dict[str, Any]:
    plan_lower = carrier_plan.lower()
    has_dns = any(tok in plan_lower for tok in DNS_FALLBACK_TOKENS)
    has_http_tls = any(tok in plan_lower for tok in BORDER_WHITELIST_HTTP_TLS_TOKENS)
    return {
        "carrier_plan": carrier_plan,
        "has_dns_covert_fallback": has_dns,
        "has_border_whitelisted_http_tls": has_http_tls,
        "cascade_resilient": bool(has_dns and has_http_tls),
    }


def _sign_slsa_in_toto_envelope(
    statement: Dict[str, Any],
    priv_key: Ed25519PrivateKey,
    pub_hex: str,
) -> Dict[str, Any]:
    payload_bytes = _canonical_json_bytes(statement)
    payload_b64 = base64.b64encode(payload_bytes).decode("ascii")
    payload_type = "application/vnd.in-toto+json"
    # DSSE PAE (Pre-Authentication Encoding)
    pae = (
        f"DSSEv1 {len(payload_type)} {payload_type} "
        f"{len(payload_bytes)} ".encode("ascii")
        + payload_bytes
    )
    sig_hex = priv_key.sign(pae).hex()
    return {
        "payloadType": payload_type,
        "payload_b64": payload_b64,
        "payload_sha256": _sha256_hex(payload_bytes),
        "signatures": [
            {
                "keyid": f"ed25519:{pub_hex[:16]}",
                "pubkey_hex": pub_hex,
                "sig_hex": sig_hex,
            }
        ],
    }


def verify_v600_release_attestation(
    envelope: Dict[str, Any],
    expected_pubkey_hex: Optional[str] = None,
) -> Dict[str, Any]:
    """Offline fail-closed verifier for v6.0.0 SLSA/in-toto DSSE release attestations."""
    reasons: List[str] = []
    payload_type = str(envelope.get("payloadType", ""))
    payload_b64 = str(envelope.get("payload_b64", ""))
    sigs = envelope.get("signatures") or []

    if payload_type != "application/vnd.in-toto+json":
        reasons.append("UNSUPPORTED_PAYLOAD_TYPE")

    try:
        payload_bytes = base64.b64decode(payload_b64.encode("ascii"), validate=True)
    except Exception:
        return {"verified": False, "verdict": "NO_GO", "reasons": ["INVALID_BASE64_PAYLOAD"]}

    # Verify Ed25519 DSSE signature
    sig_ok = False
    if sigs and isinstance(sigs, list):
        sig_entry = sigs[0]
        pub_hex = expected_pubkey_hex or str(sig_entry.get("pubkey_hex", ""))
        sig_hex = str(sig_entry.get("sig_hex", ""))
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
            pae = (
                f"DSSEv1 {len(payload_type)} {payload_type} "
                f"{len(payload_bytes)} ".encode("ascii")
                + payload_bytes
            )
            pub.verify(bytes.fromhex(sig_hex), pae)
            sig_ok = True
        except (InvalidSignature, ValueError):
            sig_ok = False
    if not sig_ok:
        reasons.append("TAMPERED_SLSA_ENVELOPE_REJECTED")

    try:
        statement = json.loads(payload_bytes.decode("utf-8"))
    except Exception:
        reasons.append("INVALID_STATEMENT_JSON")
        return {"verified": False, "verdict": "NO_GO", "reasons": reasons}

    # Check in-toto v1 + SLSA Provenance v1.0 headers
    if statement.get("_type") != "https://in-toto.io/Statement/v1":
        reasons.append("INVALID_INTOTO_STATEMENT_TYPE")
    if statement.get("predicateType") != "https://slsa.dev/provenance/v1":
        reasons.append("INVALID_SLSA_PREDICATE_TYPE")

    # Sinkhole contamination check on serialized statement
    stmt_text = payload_bytes.decode("utf-8", errors="ignore")
    if any(ip in stmt_text for ip in IRAN_SINKHOLE_IPS):
        reasons.append("IRAN_SINKHOLE_CONTAMINATION_DETECTED")

    predicate = statement.get("predicate") or {}
    ext_params = (predicate.get("buildDefinition") or {}).get("externalParameters") or {}
    internal_params = (predicate.get("buildDefinition") or {}).get("internalParameters") or {}

    # Gate: Required 4 stages all present & ok (monotonic DENY cannot become ALLOW)
    stage_results = internal_params.get("stage_results") or {}
    for stage_name in REQUIRED_STAGES:
        st = stage_results.get(stage_name)
        if not isinstance(st, dict) or not st.get("ok"):
            if "MISSING_STAGE_QUORUM_GATE_BLOCKED" not in reasons:
                reasons.append("MISSING_STAGE_QUORUM_GATE_BLOCKED")

    # Gate: Epoch monotonicity & non-zero bounds
    cutover_epoch = int(ext_params.get("cutover_epoch", 0))
    revocation_epoch = int(ext_params.get("revocation_epoch", 0))
    stage_epochs = internal_params.get("stage_cutover_epochs") or []
    if (
        cutover_epoch < 1
        or revocation_epoch < 1
        or len(stage_epochs) != 4
        or any(stage_epochs[i] > stage_epochs[i + 1] for i in range(len(stage_epochs) - 1))
    ):
        reasons.append("EPOCH_ROLLBACK_REPLAY_BLOCKED")

    # Gate: Blackout cascade carrier resilience (DNS covert + border-whitelisted HTTP/TLS)
    carrier_plan = str(ext_params.get("carrier_plan", ""))
    carrier_eval = _evaluate_carrier_plan_resilience(carrier_plan)
    if not carrier_eval["cascade_resilient"]:
        reasons.append("BLACKOUT_CASCADE_CARRIER_GAP_BLOCKED")

    # Gate: Cross-OS parity across Windows, Linux, and Rooted Android
    certified_os = set(internal_params.get("certified_os_targets") or [])
    if not set(REQUIRED_OS_TARGETS).issubset(certified_os):
        reasons.append("CROSS_OS_PARITY_GAP_BLOCKED")

    verified = len(reasons) == 0
    return {
        "verified": verified,
        "verdict": "GO" if verified else "NO_GO",
        "reasons": reasons,
        "subject_count": len(statement.get("subject") or []),
        "certified_os_targets": sorted(certified_os),
    }


def _run_meta_security_gates(
    envelope: Dict[str, Any],
    statement: Dict[str, Any],
    priv_key: Ed25519PrivateKey,
    pub_hex: str,
) -> Dict[str, Any]:
    gates: Dict[str, Dict[str, Any]] = {}

    # 1. Tampered SLSA envelope signature
    tampered_env = copy.deepcopy(envelope)
    raw_sig = bytearray(bytes.fromhex(tampered_env["signatures"][0]["sig_hex"]))
    raw_sig[0] ^= 0xFF
    tampered_env["signatures"][0]["sig_hex"] = raw_sig.hex()
    r1 = verify_v600_release_attestation(tampered_env, pub_hex)
    gates["TAMPERED_SLSA_ENVELOPE_REJECTED"] = {
        "blocked": (not r1["verified"]) and ("TAMPERED_SLSA_ENVELOPE_REJECTED" in r1["reasons"]),
        "reasons": r1["reasons"],
    }

    # 2. Missing / failed stage quorum gate
    s2 = copy.deepcopy(statement)
    s2["predicate"]["buildDefinition"]["internalParameters"]["stage_results"][
        "v580_fleet_convergence"
    ]["ok"] = False
    e2 = _sign_slsa_in_toto_envelope(s2, priv_key, pub_hex)
    r2 = verify_v600_release_attestation(e2, pub_hex)
    gates["MISSING_STAGE_QUORUM_GATE_BLOCKED"] = {
        "blocked": (not r2["verified"]) and ("MISSING_STAGE_QUORUM_GATE_BLOCKED" in r2["reasons"]),
        "reasons": r2["reasons"],
    }

    # 3. Epoch rollback / replay gate
    s3 = copy.deepcopy(statement)
    s3["predicate"]["buildDefinition"]["internalParameters"]["stage_cutover_epochs"] = [
        10,
        9,
        8,
        7,
    ]
    e3 = _sign_slsa_in_toto_envelope(s3, priv_key, pub_hex)
    r3 = verify_v600_release_attestation(e3, pub_hex)
    gates["EPOCH_ROLLBACK_REPLAY_BLOCKED"] = {
        "blocked": (not r3["verified"]) and ("EPOCH_ROLLBACK_REPLAY_BLOCKED" in r3["reasons"]),
        "reasons": r3["reasons"],
    }

    # 4. Blackout cascade carrier gap (no DNS fallback / no whitelisted HTTP/TLS)
    s4 = copy.deepcopy(statement)
    s4["predicate"]["buildDefinition"]["externalParameters"]["carrier_plan"] = "plain-wireguard-udp51820"
    e4 = _sign_slsa_in_toto_envelope(s4, priv_key, pub_hex)
    r4 = verify_v600_release_attestation(e4, pub_hex)
    gates["BLACKOUT_CASCADE_CARRIER_GAP_BLOCKED"] = {
        "blocked": (not r4["verified"]) and ("BLACKOUT_CASCADE_CARRIER_GAP_BLOCKED" in r4["reasons"]),
        "reasons": r4["reasons"],
    }

    # 5. Cross-OS parity gap (dropping android-root)
    s5 = copy.deepcopy(statement)
    s5["predicate"]["buildDefinition"]["internalParameters"]["certified_os_targets"] = [
        "linux",
        "windows",
    ]
    e5 = _sign_slsa_in_toto_envelope(s5, priv_key, pub_hex)
    r5 = verify_v600_release_attestation(e5, pub_hex)
    gates["CROSS_OS_PARITY_GAP_BLOCKED"] = {
        "blocked": (not r5["verified"]) and ("CROSS_OS_PARITY_GAP_BLOCKED" in r5["reasons"]),
        "reasons": r5["reasons"],
    }

    all_blocked = all(g["blocked"] for g in gates.values())
    return {
        "all_blocked": all_blocked,
        "blocked_count": sum(1 for g in gates.values() if g["blocked"]),
        "total_gates": len(gates),
        "gates": gates,
    }


def _render_prometheus_metrics(report: Dict[str, Any]) -> str:
    release_go = 1 if report.get("release_verdict") == "GO" else 0
    stages_passed = sum(
        1 for st in (report.get("stages") or {}).values() if st.get("ok")
    )
    gates_blocked = int((report.get("security_gates") or {}).get("blocked_count", 0))
    os_count = len(report.get("certified_os_targets") or [])
    subjects_count = int((report.get("attestation_verification") or {}).get("subject_count", 0))
    duration_ms = float(report.get("duration_ms", 0.0))

    lines = [
        "# HELP kdn_v600_release_go 1 if the v6.0.0 autonomous blackout control-plane meta-certification returned GO",
        "# TYPE kdn_v600_release_go gauge",
        f"kdn_v600_release_go {release_go}",
        "# HELP kdn_v600_stages_passed_total Number of chained control-plane stages (v5.6-v5.9) passing certification",
        "# TYPE kdn_v600_stages_passed_total gauge",
        f"kdn_v600_stages_passed_total {stages_passed}",
        "# HELP kdn_v600_meta_gates_blocked_total Number of fail-closed v6.0.0 adversarial release gates blocked",
        "# TYPE kdn_v600_meta_gates_blocked_total gauge",
        f"kdn_v600_meta_gates_blocked_total {gates_blocked}",
        "# HELP kdn_v600_certified_os_targets Number of target OS platforms certified (Windows, Linux, Rooted Android)",
        "# TYPE kdn_v600_certified_os_targets gauge",
        f"kdn_v600_certified_os_targets {os_count}",
        "# HELP kdn_v600_slsa_subjects_total Number of SHA-256 subjects bound into the SLSA v1.0 / in-toto attestation",
        "# TYPE kdn_v600_slsa_subjects_total gauge",
        f"kdn_v600_slsa_subjects_total {subjects_count}",
        "# HELP kdn_v600_certifier_duration_ms End-to-end meta-certification execution time in milliseconds",
        "# TYPE kdn_v600_certifier_duration_ms gauge",
        f"kdn_v600_certifier_duration_ms {duration_ms:.2f}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v600_prometheus_metrics() -> str:
    return _LAST_V600_PROMETHEUS


async def run_v600_control_plane_meta_certifier_async(
    *,
    cutover_epoch: int = 9,
    revocation_epoch: int = 5,
    target_asn: str = "AS197207-MCI",
    carrier_plan: str = "vaydns-tcp53-fallback+xhttp-dual",
    simulate_optical_jam: bool = False,
    threshold: int = 2,
) -> Dict[str, Any]:
    """Run all 4 control-plane stages (v5.6-v5.9), emit SLSA/in-toto attestation, and enforce 5 release gates."""
    global _LAST_V600_PROMETHEUS
    t0 = time.perf_counter()

    # Stage 1: v5.6.0 Hardware-Attested Quorum Emergency Cutover
    s1 = await run_v560_quorum_emergency_cutover_async(
        cutover_epoch=cutover_epoch,
        target_asn=target_asn,
        carrier_plan=carrier_plan,
        simulate_optical_jam=simulate_optical_jam,
        threshold=threshold,
    )

    # Stage 2: v5.7.0 Quorum Revocation Gossip & Partition Catch-Up
    s2 = await run_v570_quorum_revocation_gossip_async(
        cutover_epoch=cutover_epoch + 1,
        revocation_epoch=revocation_epoch,
        target_asn=target_asn,
        carrier_plan=carrier_plan,
        threshold=threshold,
    )

    # Stage 3: v5.8.0 Fleet Receipt Convergence & Air-Gap Capsule Failover
    s3 = await run_v580_fleet_receipt_convergence_async(
        cutover_epoch=cutover_epoch + 2,
        revocation_epoch=revocation_epoch + 1,
        target_asn=target_asn,
        carrier_plan=carrier_plan,
    )

    # Stage 4: v5.9.0 Multi-OS Signed Watchdog Packager (Windows, Linux, Rooted Android)
    s4 = await run_v590_edge_convergence_packager_async(
        target_os="all",
        cutover_epoch=cutover_epoch + 3,
        revocation_epoch=revocation_epoch + 2,
        target_asn=target_asn,
        run_live_convergence_drill=False,
    )

    stages_summary: Dict[str, Dict[str, Any]] = {
        "v560_quorum_cutover": {
            "ok": bool(s1.get("ok")),
            "cutover_epoch": cutover_epoch,
            "digest_sha256": _sha256_hex(_canonical_json_bytes(s1)),
        },
        "v570_revocation_gossip": {
            "ok": bool(s2.get("ok")),
            "cutover_epoch": cutover_epoch + 1,
            "revocation_epoch": revocation_epoch,
            "digest_sha256": _sha256_hex(_canonical_json_bytes(s2)),
        },
        "v580_fleet_convergence": {
            "ok": bool(s3.get("ok")),
            "cutover_epoch": cutover_epoch + 2,
            "revocation_epoch": revocation_epoch + 1,
            "digest_sha256": _sha256_hex(_canonical_json_bytes(s3)),
        },
        "v590_os_packager": {
            "ok": bool(s4.get("ok")),
            "cutover_epoch": cutover_epoch + 3,
            "revocation_epoch": revocation_epoch + 2,
            "bundles_verified": len(s4.get("bundles") or {}),
            "digest_sha256": _sha256_hex(_canonical_json_bytes(s4)),
        },
    }

    # Collect SLSA subject digests for stages + OS watchdog bundles
    subjects: List[Dict[str, Any]] = [
        {"name": f"stage:{name}", "digest": {"sha256": info["digest_sha256"]}}
        for name, info in stages_summary.items()
    ]
    certified_os_targets: List[str] = []
    for os_name, binfo in sorted((s4.get("bundles") or {}).items()):
        if isinstance(binfo, dict) and (binfo.get("offline_verified") or binfo.get("verified")):
            certified_os_targets.append(os_name)
            subjects.append(
                {
                    "name": f"bundle:{os_name}:kdn_v590_{os_name}.zip",
                    "digest": {"sha256": str(binfo.get("zip_sha256", ""))},
                }
            )

    carrier_resilience = _evaluate_carrier_plan_resilience(carrier_plan)
    now_iso = datetime.now(timezone.utc).isoformat()

    statement: Dict[str, Any] = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://kdn.morewebs.dev/control-plane-meta-certifier/v6.0.0",
                "externalParameters": {
                    "cutover_epoch": cutover_epoch,
                    "revocation_epoch": revocation_epoch,
                    "target_asn": target_asn,
                    "carrier_plan": carrier_plan,
                    "simulate_optical_jam": simulate_optical_jam,
                    "threshold": threshold,
                },
                "internalParameters": {
                    "stage_results": stages_summary,
                    "stage_cutover_epochs": [
                        cutover_epoch,
                        cutover_epoch + 1,
                        cutover_epoch + 2,
                        cutover_epoch + 3,
                    ],
                    "certified_os_targets": certified_os_targets,
                    "carrier_resilience": carrier_resilience,
                },
            },
            "runDetails": {
                "builder": {"id": "https://kdn.morewebs.dev/builders/autonomous-meta-certifier/v6.0.0"},
                "metadata": {
                    "invocationId": f"kdn-v600-{target_asn}-ep{cutover_epoch}-rev{revocation_epoch}",
                    "finishedOn": now_iso,
                },
            },
        },
    }

    priv_key, pub_hex = _generate_certifier_keypair()
    envelope = _sign_slsa_in_toto_envelope(statement, priv_key, pub_hex)
    verification = verify_v600_release_attestation(envelope, expected_pubkey_hex=pub_hex)
    security_gates = _run_meta_security_gates(envelope, statement, priv_key, pub_hex)

    duration_ms = (time.perf_counter() - t0) * 1000.0
    release_go = bool(verification["verified"] and security_gates["all_blocked"])

    report: Dict[str, Any] = {
        "ok": release_go,
        "version": "6.0.0",
        "release_verdict": "GO" if release_go else "NO_GO",
        "target_asn": target_asn,
        "cutover_epoch": cutover_epoch,
        "revocation_epoch": revocation_epoch,
        "carrier_resilience": carrier_resilience,
        "certified_os_targets": certified_os_targets,
        "stages": stages_summary,
        "slsa_in_toto_envelope": {
            "payloadType": envelope["payloadType"],
            "payload_sha256": envelope["payload_sha256"],
            "keyid": envelope["signatures"][0]["keyid"],
            "pubkey_hex": pub_hex,
            "subject_count": len(subjects),
            "envelope": envelope,
        },
        "attestation_verification": verification,
        "security_gates": security_gates,
        "duration_ms": round(duration_ms, 2),
    }

    _LAST_V600_PROMETHEUS = _render_prometheus_metrics(report)
    report["prometheus_metrics"] = _LAST_V600_PROMETHEUS
    return report


def run_v600_control_plane_meta_certifier(
    *,
    cutover_epoch: int = 9,
    revocation_epoch: int = 5,
    target_asn: str = "AS197207-MCI",
    carrier_plan: str = "vaydns-tcp53-fallback+xhttp-dual",
    simulate_optical_jam: bool = False,
    threshold: int = 2,
) -> Dict[str, Any]:
    return asyncio.run(
        run_v600_control_plane_meta_certifier_async(
            cutover_epoch=cutover_epoch,
            revocation_epoch=revocation_epoch,
            target_asn=target_asn,
            carrier_plan=carrier_plan,
            simulate_optical_jam=simulate_optical_jam,
            threshold=threshold,
        )
    )


__all__ = [
    "REQUIRED_STAGES",
    "REQUIRED_OS_TARGETS",
    "verify_v600_release_attestation",
    "get_last_v600_prometheus_metrics",
    "run_v600_control_plane_meta_certifier_async",
    "run_v600_control_plane_meta_certifier",
]
