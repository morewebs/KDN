"""
Project KDN v4.4.0 — Multi-Host Ed25519-Signed Drill-Ledger Fleet Aggregator,
Air-Gapped Fountain-QR / Acoustic-FSK Ledger Sync & Autonomous Node Remediation
(`kdn.mcp.v440_fleet_ledger_airgap_remediator`)
===============================================================================

Extends v4.3.0 (`kdn.mcp.v430_multiturn_ledger_bundle`) and v3.2.0
(`kdn.probe.v320_airgap_attestation_bridge`) with:
1. Air-Gapped Ledger Snapshot Sync (`sync_snapshot_over_airgap`):
   - Transports v4.3.0 Ed25519-signed drill-ledger `.zip` snapshots over
     drop-tolerant Fountain-QR optical droplets (FOCI 2026 Cawthon & Fifield)
     and compact Ed25519-signed ledger head-hash receipts over noisy
     Acoustic-FSK WAV audio (`audible` / `ultrasound`), verifying pinned
     operator keys and rejecting mixed-session droplets and byte tampering.
2. N-Host Ed25519 Fleet Ledger Aggregator & Quorum Evaluator
   (`aggregate_signed_ledger_fleet`):
   - Ingests N signed snapshots from Windows, Linux, and Rooted Android (`su`)
     nodes, verifies every snapshot fail-closed offline against a pinned
     operator Ed25519 public key, quarantines tampered or foreign-key nodes,
     evaluates asymmetric-trust quorum (`q = ceil((N + f + 1) / 2)`), builds a
     cross-OS / cross-ASN fleet health & regression matrix, and exports
     Prometheus 0.0.4 fleet metrics.
3. Autonomous Degraded-Node Remediation (`remediate_degraded_fleet_nodes_async`):
   - Dispatches bounded `MultiTurnBlackoutAgentLoop` recovery sessions for any
     verified host whose pass rate or verdict has regressed, emitting per-node
     MCP 2026-07-28 progress SSE frames and OS-scoped rollback plans.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import math
import random
import zlib
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from kdn.carriers.oob_rendezvous import (
    ACOUSTIC_PROFILES,
    AcousticFSKModem,
    FountainQRDecoder,
    FountainQREncoder,
    render_droplet_svg,
)
from .v420_live_llm_sse_ledger import SUPPORTED_BACKENDS, SUPPORTED_OS, SignedDrillLedger
from .v430_multiturn_ledger_bundle import (
    MultiTurnBlackoutAgentLoop,
    MultiTurnLoopConfig,
    ToolDispatcher,
    TurnTransport,
    build_os_rollback_plan,
    export_signed_ledger_snapshot,
    generate_ed25519_keypair,
    verify_signed_ledger_snapshot,
)

AIRGAP_LEDGER_RECEIPT_SCHEMA = "kdn.airgap-ledger-receipt.v1"
SUPPORTED_SYNC_CHANNELS: Tuple[str, ...] = ("both", "fountain-qr", "acoustic-fsk")
PASSING_VERDICTS = {"PASS", "DRILL_PASSED"}

V440_REFERENCES: List[Dict[str, str]] = [
    {
        "title": "FOCI 2026: Fountain codes in censorship circumvention rendezvous (Cawthon & Fifield, Jul 2026)",
        "url": "https://www.petsymposium.org/foci/2026/foci-2026-0011.php",
    },
    {
        "title": "arXiv 2607.04634: An Asymmetric-Trust Protocol with Audited Operator Countersignature (Jul 2026)",
        "url": "https://arxiv.org/pdf/2607.04634",
    },
    {
        "title": "Lantern Corpus 2026: Iran January 2026 Shutdown & ISP Resolver Heterogeneity",
        "url": "https://corpus.lantern.io/findings/2026-free-the-internet-iran-internet-shutdown__iran-shutdown-isp-resolver-heterogeneity/",
    },
    {
        "title": "IETF draft-sahu-agent-action-receipts-00: Signed, Hash-Chained Action Receipts for AI Agents (Aug 2026)",
        "url": "https://www.ietf.org/archive/id/draft-sahu-agent-action-receipts-00.html",
    },
]

_LAST_FLEET_PROMETHEUS_TEXT: str = (
    "# HELP kdn_v440_fleet_nodes_total Total fleet drill-ledger snapshots evaluated\n"
    "# TYPE kdn_v440_fleet_nodes_total gauge\n"
    "kdn_v440_fleet_nodes_total 0\n"
)


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _load_ed25519_priv(pem: str) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("Expected Ed25519 private key PEM")
    return key


def _load_ed25519_pub(pem: str) -> Ed25519PublicKey:
    key = serialization.load_pem_public_key(pem.encode("utf-8"))
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Expected Ed25519 public key PEM")
    return key


def _pub_hex(pub: Ed25519PublicKey) -> str:
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


# ---------------------------------------------------------------------------
# 1. Air-Gapped Fountain-QR & Acoustic-FSK Ledger Snapshot Sync
# ---------------------------------------------------------------------------


def build_airgap_ledger_receipt_capsule(
    snapshot_meta: Dict[str, Any],
    *,
    private_key_pem: str,
    latest_verdict: str,
    latest_pass_rate: float,
) -> bytes:
    """Build a compact zlib-compressed Ed25519-signed receipt for Acoustic-FSK."""
    priv = _load_ed25519_priv(private_key_pem)
    pub_hex = _pub_hex(priv.public_key())
    manifest = snapshot_meta["manifest"]
    payload = {
        "s": AIRGAP_LEDGER_RECEIPT_SCHEMA,
        "h": manifest["host_id"],
        "os": manifest["target_os"],
        "n": int(manifest["row_count"]),
        "hd": manifest["head_chain_hash"][:32],
        "zs": snapshot_meta["zip_sha256"][:32],
        "vd": latest_verdict,
        "pr": round(float(latest_pass_rate), 4),
    }
    sig_hex = priv.sign(_canonical_json_bytes(payload)).hex()
    env = {"alg": "Ed25519", "pub": pub_hex, "sig": sig_hex, "pay": payload}
    return zlib.compress(_canonical_json_bytes(env), level=9)


def verify_airgap_ledger_receipt_capsule(
    capsule_bytes: bytes,
    *,
    pinned_pubkey_pem: str,
    expected_zip_sha256: Optional[str] = None,
) -> Dict[str, Any]:
    """Decompress and offline-verify an Acoustic-FSK ledger receipt capsule."""
    errors: List[str] = []
    try:
        raw = zlib.decompress(capsule_bytes)
        env = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        return {"ok": False, "signature_valid": False, "errors": [f"Capsule decode failed: {exc}"]}

    expected_pub_hex = _pub_hex(_load_ed25519_pub(pinned_pubkey_pem))
    pub_hex = str(env.get("pub", ""))
    sig_hex = str(env.get("sig", ""))
    payload = env.get("pay")
    if not isinstance(payload, dict):
        return {"ok": False, "signature_valid": False, "errors": ["Missing receipt payload"]}

    if pub_hex != expected_pub_hex:
        errors.append("Pinned operator Ed25519 public key mismatch")

    sig_valid = False
    try:
        pub = _load_ed25519_pub(pinned_pubkey_pem)
        pub.verify(bytes.fromhex(sig_hex), _canonical_json_bytes(payload))
        sig_valid = True
    except (ValueError, InvalidSignature):
        errors.append("Ed25519 signature verification failed on acoustic ledger receipt")

    if expected_zip_sha256 and payload.get("zs") != expected_zip_sha256[:32]:
        errors.append("Acoustic receipt zip_sha256 prefix does not match Fountain-QR snapshot")

    return {
        "ok": len(errors) == 0 and sig_valid,
        "signature_valid": sig_valid,
        "payload": payload,
        "errors": errors,
    }


def sync_snapshot_over_airgap(
    zip_bytes: bytes,
    snapshot_meta: Dict[str, Any],
    *,
    private_key_pem: str,
    pinned_pubkey_pem: str,
    latest_verdict: str = "DRILL_PASSED",
    latest_pass_rate: float = 1.0,
    channel: str = "both",
    acoustic_profile: str = "audible",
    drop_rate: float = 0.25,
    noise_stddev: float = 0.04,
) -> Dict[str, Any]:
    """Transport & offline-verify a signed drill-ledger snapshot over Fountain-QR & Acoustic-FSK."""
    norm_channel = channel.strip().lower()
    if norm_channel not in SUPPORTED_SYNC_CHANNELS:
        norm_channel = "both"
    norm_acoustic = acoustic_profile.strip().lower()
    if norm_acoustic not in ACOUSTIC_PROFILES:
        norm_acoustic = "audible"
    clamped_drop = max(0.0, min(0.40, float(drop_rate)))
    clamped_noise = max(0.0, min(0.12, float(noise_stddev)))
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()

    fountain_res: Optional[Dict[str, Any]] = None
    acoustic_res: Optional[Dict[str, Any]] = None
    reconstructed_zip = zip_bytes

    if norm_channel in ("both", "fountain-qr"):
        encoder = FountainQREncoder(zip_bytes, block_size=240)
        max_droplets = max(encoder.k * 8, 120)
        rng = random.Random(4402026)

        rogue_enc = FountainQREncoder(b"rogue-mixed-session-ledger-injection", block_size=32)
        rogue_uri = rogue_enc.droplet(0).to_uri()

        decoder = FountainQRDecoder(expected_sha256=zip_sha256)
        d0 = encoder.droplet(0).to_uri()
        stream = [d0]
        first_res = decoder.feed_uri(d0)
        rogue_res = decoder.feed_uri(rogue_uri)

        seq = 1
        while not decoder.is_complete and seq < max_droplets:
            batch_end = min(max_droplets, seq + max(8, encoder.k))
            batch = [encoder.droplet(i).to_uri() for i in range(seq, batch_end)]
            stream.extend(batch)
            seq = batch_end
            surviving = [u for u in batch if rng.random() >= clamped_drop]
            rng.shuffle(surviving)
            for uri in surviving:
                if decoder.is_complete:
                    break
                decoder.feed_uri(uri)

        reconstructed_zip = decoder.reconstruct()
        verify_rebuilt = verify_signed_ledger_snapshot(
            reconstructed_zip, pinned_pubkey_pem=pinned_pubkey_pem
        )
        svg_preview = render_droplet_svg(stream[0], grid_size=21, cell_px=6)
        rogue_rejected = (not rogue_res.get("accepted")) and rogue_res.get("reason") == "mixed_session_tag"
        fountain_res = {
            "ok": bool(
                first_res.get("accepted")
                and rogue_rejected
                and reconstructed_zip == zip_bytes
                and verify_rebuilt["ok"]
            ),
            "source_blocks_k": encoder.k,
            "droplets_generated": len(stream),
            "frames_received": decoder.frames_received,
            "simulated_drop_rate": clamped_drop,
            "rogue_droplet_rejected": rogue_rejected,
            "reconstructed_sha256": hashlib.sha256(reconstructed_zip).hexdigest(),
            "ed25519_snapshot_verified": verify_rebuilt["ok"],
            "sample_droplet_svg_bytes": len(svg_preview.encode("utf-8")),
        }

    if norm_channel in ("both", "acoustic-fsk"):
        capsule = build_airgap_ledger_receipt_capsule(
            snapshot_meta,
            private_key_pem=private_key_pem,
            latest_verdict=latest_verdict,
            latest_pass_rate=latest_pass_rate,
        )
        modem = AcousticFSKModem(profile=norm_acoustic)
        tx_frames = modem.packetize(capsule, msg_id=440)
        rx_frames: List[bytes] = []
        total_wav_bytes = 0
        for idx, frame in enumerate(tx_frames):
            wav = modem.modulate_frame_to_wav(frame, noise_stddev=clamped_noise, seed=4400 + idx)
            total_wav_bytes += len(wav)
            rx_frames.append(modem.demodulate_wav_to_frame(wav))

        rebuilt_capsule, unpack_meta = modem.unpack_frames(rx_frames)
        cap_verify = verify_airgap_ledger_receipt_capsule(
            rebuilt_capsule,
            pinned_pubkey_pem=pinned_pubkey_pem,
            expected_zip_sha256=zip_sha256,
        )
        tampered = bytearray(rebuilt_capsule)
        tampered[-1] ^= 0xFF
        tamper_check = verify_airgap_ledger_receipt_capsule(
            bytes(tampered),
            pinned_pubkey_pem=pinned_pubkey_pem,
            expected_zip_sha256=zip_sha256,
        )
        acoustic_res = {
            "ok": bool(cap_verify["ok"] and not tamper_check["ok"]),
            "profile": norm_acoustic,
            "capsule_bytes": len(capsule),
            "frames_transmitted": len(tx_frames),
            "total_wav_bytes": total_wav_bytes,
            "simulated_noise_stddev": clamped_noise,
            "crc_frames_ok": bool(unpack_meta.get("ok", True)) if isinstance(unpack_meta, dict) else True,
            "ed25519_receipt_verified": cap_verify["ok"],
            "tamper_rejected": not tamper_check["ok"],
        }

    overall_ok = (fountain_res["ok"] if fountain_res is not None else True) and (
        acoustic_res["ok"] if acoustic_res is not None else True
    )
    return {
        "ok": overall_ok,
        "channel": norm_channel,
        "fountain_qr": fountain_res,
        "acoustic_fsk": acoustic_res,
        "reconstructed_zip_bytes": reconstructed_zip,
    }


# ---------------------------------------------------------------------------
# 2. N-Host Ed25519 Fleet Ledger Aggregator & Quorum Evaluator
# ---------------------------------------------------------------------------


def render_fleet_ledger_prometheus(agg: Dict[str, Any]) -> str:
    """Render Prometheus 0.0.4 exposition text for the aggregated fleet ledger."""
    lines = [
        "# HELP kdn_v440_fleet_nodes_total Total fleet drill-ledger snapshots evaluated",
        "# TYPE kdn_v440_fleet_nodes_total gauge",
        f"kdn_v440_fleet_nodes_total {agg.get('nodes_total', 0)}",
        "# HELP kdn_v440_fleet_nodes_verified Verified snapshots matching pinned operator key",
        "# TYPE kdn_v440_fleet_nodes_verified gauge",
        f"kdn_v440_fleet_nodes_verified {agg.get('nodes_verified', 0)}",
        "# HELP kdn_v440_fleet_nodes_quarantined Quarantined snapshots (tampered or foreign key)",
        "# TYPE kdn_v440_fleet_nodes_quarantined gauge",
        f"kdn_v440_fleet_nodes_quarantined {agg.get('nodes_quarantined', 0)}",
        "# HELP kdn_v440_fleet_nodes_degraded Verified hosts with pass rate regression or failed verdict",
        "# TYPE kdn_v440_fleet_nodes_degraded gauge",
        f"kdn_v440_fleet_nodes_degraded {agg.get('nodes_degraded', 0)}",
        "# HELP kdn_v440_fleet_quorum_met Whether asymmetric-trust quorum threshold was met (1=yes, 0=no)",
        "# TYPE kdn_v440_fleet_quorum_met gauge",
        f"kdn_v440_fleet_quorum_met {1 if agg.get('quorum_met') else 0}",
        "# HELP kdn_v440_host_pass_rate Latest drill pass rate per verified fleet host",
        "# TYPE kdn_v440_host_pass_rate gauge",
    ]
    for node in agg.get("verified_nodes") or []:
        host = str(node.get("host_id", "unknown")).replace('"', "")
        os_name = str(node.get("target_os", "linux")).replace('"', "")
        asn = str(node.get("asn", "AS0")).replace('"', "")
        rate = float(node.get("latest_pass_rate", 0.0))
        lines.append(
            f'kdn_v440_host_pass_rate{{host="{host}",os="{os_name}",asn="{asn}"}} {rate:.4f}'
        )
    return "\n".join(lines) + "\n"


def aggregate_signed_ledger_fleet(
    snapshots: List[Dict[str, Any]],
    *,
    pinned_pubkey_pem: str,
    pass_rate_threshold: float = 0.85,
    verify_hmac: bool = True,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify N signed drill-ledger snapshots offline and compute fleet quorum & health matrix."""
    global _LAST_FLEET_PROMETHEUS_TEXT

    verified_nodes: List[Dict[str, Any]] = []
    quarantined_nodes: List[Dict[str, Any]] = []
    degraded_nodes: List[Dict[str, Any]] = []
    by_os: Dict[str, Dict[str, Any]] = {}
    by_asn: Dict[str, Dict[str, Any]] = {}

    for idx, item in enumerate(snapshots, start=1):
        label_host = str(item.get("host_id") or f"node-{idx}")
        asn = str(item.get("asn") or "AS0")
        transport = str(item.get("transport_channel") or "direct-zip")
        zip_src = item.get("zip_bytes")
        if zip_src is None and item.get("zip_bytes_b64"):
            zip_src = base64.b64decode(item["zip_bytes_b64"])

        if not zip_src:
            quarantined_nodes.append(
                {
                    "host_id": label_host,
                    "asn": asn,
                    "transport_channel": transport,
                    "reasons": ["Missing snapshot zip_bytes"],
                }
            )
            continue

        ver = verify_signed_ledger_snapshot(
            zip_src,
            pinned_pubkey_pem=pinned_pubkey_pem,
            verify_hmac=verify_hmac,
            signing_key=signing_key,
        )
        if not ver["ok"]:
            quarantined_nodes.append(
                {
                    "host_id": label_host,
                    "asn": asn,
                    "transport_channel": transport,
                    "pinned_key_matched": ver.get("pinned_key_matched"),
                    "signature_valid": ver.get("signature_valid"),
                    "rows_digest_valid": ver.get("rows_digest_valid"),
                    "chain_valid": ver.get("chain_valid"),
                    "reasons": ver.get("errors") or ["Verification failed"],
                }
            )
            continue

        manifest = ver["manifest"]
        host_id = str(manifest.get("host_id") or label_host)
        target_os = str(manifest.get("target_os") or "linux")
        rows = ver.get("rows") or []
        latest_row = rows[-1] if rows else {}
        latest_verdict = str(latest_row.get("verdict") or "UNKNOWN")
        latest_scenario = str(latest_row.get("scenario") or "iran-phased-nin-blackout-drill")
        latest_pass_rate = round(float(latest_row.get("pass_rate", 0.0)), 4)
        is_degraded = (latest_pass_rate < pass_rate_threshold) or (latest_verdict not in PASSING_VERDICTS)

        node_entry = {
            "host_id": host_id,
            "target_os": target_os,
            "asn": asn,
            "transport_channel": transport,
            "row_count": len(rows),
            "head_chain_hash": ver["head_chain_hash"],
            "latest_scenario": latest_scenario,
            "latest_verdict": latest_verdict,
            "latest_pass_rate": latest_pass_rate,
            "degraded": is_degraded,
            "status": "DEGRADED" if is_degraded else "HEALTHY",
        }
        verified_nodes.append(node_entry)
        if is_degraded:
            degraded_nodes.append(node_entry)

        os_bucket = by_os.setdefault(
            target_os, {"nodes": 0, "healthy": 0, "degraded": 0, "avg_pass_rate": 0.0, "_rates": []}
        )
        os_bucket["nodes"] += 1
        os_bucket["degraded" if is_degraded else "healthy"] += 1
        os_bucket["_rates"].append(latest_pass_rate)

        asn_bucket = by_asn.setdefault(
            asn, {"nodes": 0, "healthy": 0, "degraded": 0, "avg_pass_rate": 0.0, "_rates": []}
        )
        asn_bucket["nodes"] += 1
        asn_bucket["degraded" if is_degraded else "healthy"] += 1
        asn_bucket["_rates"].append(latest_pass_rate)

    for bucket_map in (by_os, by_asn):
        for b in bucket_map.values():
            rates = b.pop("_rates")
            b["avg_pass_rate"] = round(sum(rates) / len(rates), 4) if rates else 0.0

    n_total = len(snapshots)
    n_verified = len(verified_nodes)
    n_quarantined = len(quarantined_nodes)
    n_degraded = len(degraded_nodes)
    # Asymmetric-trust quorum threshold: q = ceil((N + f + 1) / 2)
    quorum_required = math.ceil((n_total + n_quarantined + 1) / 2) if n_total > 0 else 1
    quorum_met = n_verified >= quorum_required and n_total > 0

    if not quorum_met:
        fleet_verdict = "QUORUM_FAILED_BYZANTINE_ALERT"
    elif n_degraded > 0:
        fleet_verdict = "DEGRADED_NODES_REMEDIATION_REQUIRED"
    elif n_quarantined > 0:
        fleet_verdict = "HEALTHY_WITH_QUARANTINED_PEERS"
    else:
        fleet_verdict = "FLEET_HEALTHY"

    result = {
        "ok": quorum_met,
        "fleet_verdict": fleet_verdict,
        "evaluated_at": datetime.now(timezone.utc).isoformat(),
        "nodes_total": n_total,
        "nodes_verified": n_verified,
        "nodes_quarantined": n_quarantined,
        "nodes_degraded": n_degraded,
        "quorum_required": quorum_required,
        "quorum_met": quorum_met,
        "pass_rate_threshold": pass_rate_threshold,
        "verified_nodes": verified_nodes,
        "quarantined_nodes": quarantined_nodes,
        "degraded_nodes": degraded_nodes,
        "os_matrix": by_os,
        "asn_matrix": by_asn,
    }
    prom_text = render_fleet_ledger_prometheus(result)
    _LAST_FLEET_PROMETHEUS_TEXT = prom_text
    result["prometheus_metrics"] = prom_text
    return result


def get_last_fleet_prometheus_metrics() -> str:
    return _LAST_FLEET_PROMETHEUS_TEXT


# ---------------------------------------------------------------------------
# 3. Autonomous Degraded-Node Remediation & Top-Level v4.4.0 Orchestrator
# ---------------------------------------------------------------------------


async def remediate_degraded_fleet_nodes_async(
    degraded_nodes: List[Dict[str, Any]],
    *,
    backend: str = "ollama",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    max_turns: int = 4,
    live_probe: bool = False,
    allow_lan: bool = False,
    turn_transport: Optional[TurnTransport] = None,
    tool_dispatcher: Optional[ToolDispatcher] = None,
) -> List[Dict[str, Any]]:
    """Run bounded MultiTurnBlackoutAgentLoop remediation for each degraded fleet host."""
    remediations: List[Dict[str, Any]] = []
    for node in degraded_nodes:
        host_id = str(node.get("host_id", "unknown"))
        target_os = str(node.get("target_os", "linux"))
        scenario = str(node.get("latest_scenario", "iran-phased-nin-blackout-drill"))
        cfg = MultiTurnLoopConfig(
            backend=backend,
            model=model,
            endpoint=endpoint,
            scenario=scenario,
            target_os=target_os,
            max_turns=max_turns,
            live_probe=live_probe,
            allow_lan=allow_lan,
            progress_token=f"kdn-v440-remediate-{host_id}",
        )
        loop = MultiTurnBlackoutAgentLoop(
            cfg,
            turn_transport=turn_transport,
            tool_dispatcher=tool_dispatcher,
        )
        loop_res = await loop.run_async()
        remediations.append(
            {
                "host_id": host_id,
                "target_os": target_os,
                "scenario": scenario,
                "prior_verdict": node.get("latest_verdict"),
                "prior_pass_rate": node.get("latest_pass_rate"),
                "remediation_ok": loop_res["ok"],
                "stop_reason": loop_res["stop_reason"],
                "turns_executed": loop_res["turns_executed"],
                "tool_calls_executed": loop_res["tool_calls_executed"],
                "final_summary": loop_res.get("final_summary", ""),
                "rollback_plan": loop_res.get("rollback_plan")
                or build_os_rollback_plan(target_os, reason="FLEET_NODE_REMEDIATION"),
                "sse_frames_count": len(loop_res.get("sse_frames") or []),
            }
        )
    return remediations


async def run_v440_fleet_ledger_airgap_async(
    *,
    backend: str = "ollama",
    model: Optional[str] = None,
    endpoint: Optional[str] = None,
    scenario: str = "iran-phased-nin-blackout-drill",
    airgap_channel: str = "both",
    acoustic_profile: str = "audible",
    drop_rate: float = 0.25,
    noise_stddev: float = 0.04,
    include_rogue_node: bool = True,
    include_degraded_node: bool = True,
    auto_remediate: bool = True,
    max_turns: int = 4,
    live_probe: bool = False,
    allow_lan: bool = False,
    turn_transport: Optional[TurnTransport] = None,
    tool_dispatcher: Optional[ToolDispatcher] = None,
) -> Dict[str, Any]:
    """Run end-to-end v4.4.0 3-OS fleet aggregation, air-gap sync & autonomous remediation."""
    import kdn
    from .v400_blackout_drill_runner import run_v400_blackout_drill_async

    norm_backend = backend.strip().lower()
    if norm_backend not in SUPPORTED_BACKENDS:
        norm_backend = "ollama"

    kp_operator = generate_ed25519_keypair()
    kp_rogue = generate_ed25519_keypair()

    # Seed one real HMAC-SHA256-sealed v4.0.0 drill transcript once for fast deterministic fleet assembly
    base_drill = await run_v400_blackout_drill_async(scenario=scenario, target_os="linux")
    transcript = base_drill["audit_transcript"]
    t_jsonl = str(transcript["jsonl"])
    t_hmac = str(transcript["hmac_sha256"])
    stages_passed = int(base_drill["stages_passed"])
    total_stages = int(base_drill["total_stages"])
    base_verdict = str(base_drill["verdict"])

    fleet_specs: List[Tuple[str, str, str, str, int, str, bool]] = [
        # (host_id, target_os, asn, verdict, steps_passed, channel_label, is_rogue)
        ("kdn-linux-tehran-01", "linux", "AS58224-TCI", base_verdict, stages_passed, "fountain-qr+acoustic", False),
        ("kdn-win11-isfahan-02", "windows", "AS31549-Shatel", base_verdict, stages_passed, "lan-mesh-zip", False),
        (
            "kdn-android-mci-03",
            "android-root",
            "AS197207-MCI",
            "DRILL_FAILED" if include_degraded_node else base_verdict,
            1 if include_degraded_node else stages_passed,
            "dtn-mule-zip",
            False,
        ),
    ]
    if include_rogue_node:
        fleet_specs.append(
            ("kdn-rogue-impostor-99", "linux", "AS44244-Irancell", base_verdict, stages_passed, "untrusted-relay", True)
        )

    fleet_inputs: List[Dict[str, Any]] = []
    airgap_sync_report: Optional[Dict[str, Any]] = None

    for host_id, os_name, asn, verdict, passed_cnt, chan_label, is_rogue in fleet_specs:
        ledger = SignedDrillLedger(":memory:")
        try:
            ledger.record_drill(
                run_id=f"{host_id}-run-1",
                scenario=scenario,
                target_os=os_name,
                backend=norm_backend,
                model=model or "qwen3:8b",
                verdict=verdict,
                steps_passed=passed_cnt,
                steps_total=total_stages,
                transcript_jsonl=t_jsonl,
                transcript_hmac=t_hmac,
            )
            snap = export_signed_ledger_snapshot(
                ledger,
                host_id=host_id,
                target_os=os_name,
                private_key_pem=kp_rogue["private_key_pem"] if is_rogue else kp_operator["private_key_pem"],
            )
        finally:
            ledger.close()

        raw_zip = base64.b64decode(snap["zip_bytes_b64"])

        # Transport the primary Linux node's snapshot over Fountain-QR & Acoustic-FSK air-gap
        if host_id == "kdn-linux-tehran-01":
            sync = sync_snapshot_over_airgap(
                raw_zip,
                snap,
                private_key_pem=kp_operator["private_key_pem"],
                pinned_pubkey_pem=kp_operator["public_key_pem"],
                latest_verdict=verdict,
                latest_pass_rate=(passed_cnt / total_stages) if total_stages else 1.0,
                channel=airgap_channel,
                acoustic_profile=acoustic_profile,
                drop_rate=drop_rate,
                noise_stddev=noise_stddev,
            )
            raw_zip = sync["reconstructed_zip_bytes"]
            airgap_sync_report = {k: v for k, v in sync.items() if k != "reconstructed_zip_bytes"}

        fleet_inputs.append(
            {
                "host_id": host_id,
                "asn": asn,
                "transport_channel": chan_label,
                "zip_bytes": raw_zip,
            }
        )

    fleet_agg = aggregate_signed_ledger_fleet(
        fleet_inputs,
        pinned_pubkey_pem=kp_operator["public_key_pem"],
    )

    remediations: List[Dict[str, Any]] = []
    if auto_remediate and fleet_agg["degraded_nodes"]:
        remediations = await remediate_degraded_fleet_nodes_async(
            fleet_agg["degraded_nodes"],
            backend=norm_backend,
            model=model,
            endpoint=endpoint,
            max_turns=max_turns,
            live_probe=live_probe,
            allow_lan=allow_lan,
            turn_transport=turn_transport,
            tool_dispatcher=tool_dispatcher,
        )

    all_remediations_ok = all(r["remediation_ok"] for r in remediations) if remediations else True
    airgap_ok = bool(airgap_sync_report["ok"]) if airgap_sync_report is not None else True

    return {
        "ok": bool(fleet_agg["ok"] and airgap_ok and all_remediations_ok),
        "version": kdn.__version__,
        "milestone": "v4.4.0-fleet-ledger-airgap-remediator",
        "supported_os": list(SUPPORTED_OS),
        "scenario": scenario,
        "operator_key_id": kp_operator["key_id"],
        "airgap_sync": airgap_sync_report,
        "fleet_aggregation": {k: v for k, v in fleet_agg.items() if k != "prometheus_metrics"},
        "remediations": remediations,
        "prometheus_metrics": fleet_agg["prometheus_metrics"],
        "references": V440_REFERENCES,
    }


def run_v440_fleet_ledger_airgap(**kwargs: Any) -> Dict[str, Any]:
    """Synchronous wrapper for CLI and tests."""
    return asyncio.run(run_v440_fleet_ledger_airgap_async(**kwargs))


__all__ = [
    "AIRGAP_LEDGER_RECEIPT_SCHEMA",
    "SUPPORTED_SYNC_CHANNELS",
    "V440_REFERENCES",
    "build_airgap_ledger_receipt_capsule",
    "verify_airgap_ledger_receipt_capsule",
    "sync_snapshot_over_airgap",
    "render_fleet_ledger_prometheus",
    "aggregate_signed_ledger_fleet",
    "get_last_fleet_prometheus_metrics",
    "remediate_degraded_fleet_nodes_async",
    "run_v440_fleet_ledger_airgap_async",
    "run_v440_fleet_ledger_airgap",
]
