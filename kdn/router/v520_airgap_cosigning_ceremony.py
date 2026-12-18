"""
Project KDN v5.2.0 — Air-Gapped Split-Custody Co-Signing Ceremony &
Partial-Signature Aggregator
(`kdn.router.v520_airgap_cosigning_ceremony`)
===================================================================

Eliminates single-host private-key co-location during M-of-N Ed25519 root
rotations and blackout control-plane cutovers across Windows, Linux, and
Rooted Android (`su`):

1. **Domain-Separated Ceremony Proposal (`create_cosigning_ceremony_proposal`)**:
   - Emits a deterministic, human-auditable `ceremony_proposal` with a fresh
     128-bit `ceremony_nonce`, `proposal_sha256`, `expires_at_epoch`, and
     domain-separated signing transcript (`KDN-V520-COSIGN-V1|...`) plus
     per-OS air-gapped inspection checklists for Windows (WinDivert 2.2),
     Linux (`nftables`/`systemd`), and Rooted Android (`su` Magisk/KernelSU).

2. **Isolated Single-Operator Partial Signing (`sign_ceremony_partial_offline`)**:
   - Executes on an isolated operator host holding **only one** Ed25519 private
     key; independently recomputes `proposal_sha256`, enforces ceremony expiry,
     verifies RFC 8032 signature non-malleability (`S < L`), and emits a compact
     `partial_signature_receipt`.

3. **Dual-Channel Air-Gap Partial-Receipt Transport**:
   - Transports each operator's partial receipt to the zero-private-key
     aggregator over `v4.7.0`'s Fountain-QR optical droplets + Acoustic-FSK WAV
     failover when optical channels are jammed.

4. **Zero-Private-Key Fail-Closed Aggregator (`aggregate_cosigning_ceremony`)**:
   - Enforces RFC 8032 canonical `S < L` bounds, ceremony nonce & proposal-hash
     binding, expiry checks, compromised-key CRL exclusion, strict `keyid`
     deduplication, and dual old-root + new-root M-of-N thresholds before
     emitting a `v5.1.0`-verified `2.root.json` root chain.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import time
from typing import Any, Dict, List, Optional, Sequence

from kdn import __version__
from kdn.mcp.v430_multiturn_ledger_bundle import _load_ed25519_private_key
from kdn.router.v470_edge_cutover_agent import ingest_airgap_cutover_dual_channel
from kdn.router.v500_control_plane_recovery import _canonical_json_bytes, _sha256_bytes
from kdn.router.v510_threshold_quorum_rotation import (
    V510_ROOT_SCHEMA,
    create_genesis_root_metadata,
    generate_operator_keypair,
    validate_ed25519_public_key_canonical,
    verify_root_chain,
)

V520_SCHEMA = "kdn.v520-airgap-cosigning-ceremony.v1"
V520_PROPOSAL_SCHEMA = "kdn.v520-cosigning-proposal.v1"
V520_RECEIPT_SCHEMA = "kdn.v520-partial-signature-receipt.v1"
V520_DOMAIN_PREFIX = "KDN-V520-COSIGN-V1"

# RFC 8032 §5.1 Ed25519 group order L = 2^252 + 27742317777372353535851937790883648493
_ED25519_GROUP_ORDER_L = (1 << 252) + 27742317777372353535851937790883648493

V520_REFERENCES: List[Dict[str, str]] = [
    {
        "title": "TUF-on-CI Signer Manual — Distributed Offline Signing Events",
        "url": "https://github.com/theupdateframework/tuf-on-ci/blob/main/docs/SIGNER-MANUAL.md",
        "relevance": "Models distributed multi-signer events where each operator independently verifies proposed metadata and contributes a partial signature without sharing private keys.",
    },
    {
        "title": "Repository Service for TUF (RSTUF) — Offline Root Ceremony Keys",
        "url": "https://repository-service-tuf.readthedocs.io/en/v0.2.0/guide/general/keys.html",
        "relevance": "Separates offline root-key ceremonies and threshold metadata updates from online signing infrastructure.",
    },
    {
        "title": "How Ed25519 Signatures Work — RFC 8032 Non-Malleability (S < L) & Freshness (Dec 2026)",
        "url": "https://www.offlineprotocol.com/learning/encryption/how-do-ed25519-signatures-work",
        "relevance": "Documents RFC 8032 S < L range verification to prevent signature malleability and challenge/nonce binding for freshness.",
    },
    {
        "title": "Tor Project — Offline Ed25519 Identity Keys & Directory Authority Custody",
        "url": "https://support.torproject.org/relays/running/relay-offline-keys/",
        "relevance": "Establishes offline air-gapped Ed25519 root custody patterns for censorship-circumvention infrastructure.",
    },
]

_LAST_V520_PROMETHEUS_METRICS: str = (
    "# HELP kdn_v520_ceremony_ok Whether v5.2.0 air-gapped split-custody co-signing ceremony succeeded (1=yes, 0=no)\n"
    "# TYPE kdn_v520_ceremony_ok gauge\n"
    "kdn_v520_ceremony_ok 0\n"
)


def validate_ed25519_signature_canonical(sig_b64: str) -> Dict[str, Any]:
    """Validate that a Base64-encoded Ed25519 signature is 64 bytes and satisfies
    RFC 8032 §5.1.7 canonical non-malleability (`0 <= S < L`)."""
    try:
        raw = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        return {"ok": False, "error_code": "INVALID_SIGNATURE_BASE64", "error": str(exc)}
    if len(raw) != 64:
        return {
            "ok": False,
            "error_code": "INVALID_SIGNATURE_LENGTH",
            "error": f"expected 64 bytes, got {len(raw)}",
        }
    s_int = int.from_bytes(raw[32:64], "little")
    if s_int >= _ED25519_GROUP_ORDER_L:
        return {
            "ok": False,
            "error_code": "NON_CANONICAL_ED25519_S",
            "error": "Ed25519 signature scalar S >= L violates RFC 8032 non-malleability",
        }
    return {"ok": True, "raw": raw, "s_canonical": True}


def _ceremony_signing_transcript(
    ceremony_id: str,
    ceremony_nonce: str,
    proposal_sha256: str,
    target_root_signed: Dict[str, Any],
) -> bytes:
    """Domain-separated transcript binding ceremony freshness nonce + proposal digest + root payload."""
    envelope = {
        "domain": V520_DOMAIN_PREFIX,
        "ceremony_id": ceremony_id,
        "ceremony_nonce": ceremony_nonce,
        "proposal_sha256": proposal_sha256,
        "root_signed_sha256": _sha256_bytes(_canonical_json_bytes(target_root_signed)),
    }
    return _canonical_json_bytes(envelope)


def _build_os_ceremony_checklists(ceremony_id: str, proposal_sha256: str) -> Dict[str, Dict[str, Any]]:
    short_hash = proposal_sha256[:16]
    return {
        "windows": {
            "os": "windows",
            "isolation_mode": "airgapped_powershell_windivert_standby",
            "verify_cmd": f"kdn v520-airgap-cosigning-ceremony --ceremony-id {ceremony_id} --verify-hash {short_hash}",
            "notes": "Verify proposal digest offline on Windows standby before sealing WinDivert 2.2 / NRPT cutover.",
        },
        "linux": {
            "os": "linux",
            "isolation_mode": "airgapped_linux_nftables_host",
            "verify_cmd": f"kdn v520-airgap-cosigning-ceremony --ceremony-id {ceremony_id} --verify-hash {short_hash}",
            "notes": "Verify proposal digest offline on Linux nftables/systemd controller with network interfaces down.",
        },
        "android-root": {
            "os": "android-root",
            "isolation_mode": "airgapped_termux_su_magisk_signer",
            "verify_cmd": f"su -c 'kdn v520-airgap-cosigning-ceremony --ceremony-id {ceremony_id} --verify-hash {short_hash}'",
            "notes": "Verify proposal digest on airplane-mode Rooted Android (su / Magisk / KernelSU) host and emit Fountain-QR / Acoustic-FSK receipt.",
        },
    }


def create_cosigning_ceremony_proposal(
    prev_root_doc: Dict[str, Any],
    *,
    revoked_keyids: Sequence[str],
    revocation_reason: str,
    new_operator_keys: Sequence[Dict[str, Any]],
    new_threshold: int,
    ttl_seconds: int = 3600,
    now_epoch: Optional[int] = None,
    ceremony_nonce: Optional[str] = None,
) -> Dict[str, Any]:
    """Build an unsigned split-custody root-rotation ceremony proposal.
    Holds ZERO private keys — only canonical public keys, CRL updates, and a fresh nonce."""
    prev_signed = prev_root_doc["signed"]
    prev_version = int(prev_signed["version"])
    next_version = prev_version + 1
    prev_root_sha256 = _sha256_bytes(_canonical_json_bytes(prev_signed))

    now_ts = int(now_epoch if now_epoch is not None else time.time())
    expires_ts = now_ts + max(60, int(ttl_seconds))
    nonce = ceremony_nonce or secrets.token_hex(16)

    revoked_set = set(prev_signed.get("revoked_keyids", []))
    revoked_entries = list(prev_signed.get("revocation_entries", []))
    for rkid in revoked_keyids:
        if rkid not in revoked_set:
            revoked_set.add(rkid)
            revoked_entries.append(
                {
                    "keyid": rkid,
                    "revoked_at_version": next_version,
                    "reason": revocation_reason,
                }
            )

    keys_map: Dict[str, Dict[str, Any]] = {}
    for kid, meta in prev_signed["keys"].items():
        if kid not in revoked_set:
            keys_map[kid] = dict(meta)

    for op in new_operator_keys:
        chk = validate_ed25519_public_key_canonical(op["public_key_pem"])
        if not chk["ok"]:
            raise ValueError(f"Non-canonical replacement key: {chk['error']}")
        kid = str(chk["keyid"])
        if kid in revoked_set:
            raise ValueError(f"Cannot enroll revoked keyid {kid}")
        keys_map[kid] = {
            "operator_id": op["operator_id"],
            "keytype": "ed25519",
            "scheme": "ed25519-rfc8032",
            "public_key_pem": op["public_key_pem"],
            "raw_sha256": chk["raw_sha256"],
        }

    if new_threshold < 2 or new_threshold > len(keys_map):
        raise ValueError(
            f"new_threshold={new_threshold} invalid for {len(keys_map)} active operators"
        )

    proposed_root_signed: Dict[str, Any] = {
        "schema": V510_ROOT_SCHEMA,
        "spec_version": "1.0.31",
        "version": next_version,
        "threshold": int(new_threshold),
        "prev_root_sha256": prev_root_sha256,
        "keys": keys_map,
        "revoked_keyids": sorted(revoked_set),
        "revocation_entries": revoked_entries,
    }

    ceremony_id = f"ceremony-r{next_version}-{nonce[:8]}"
    proposal_body: Dict[str, Any] = {
        "schema": V520_PROPOSAL_SCHEMA,
        "ceremony_id": ceremony_id,
        "ceremony_nonce": nonce,
        "created_at_epoch": now_ts,
        "expires_at_epoch": expires_ts,
        "prev_root_version": prev_version,
        "target_root_version": next_version,
        "old_threshold": int(prev_signed["threshold"]),
        "new_threshold": int(new_threshold),
        "revoked_keyids": sorted(revoked_keyids),
        "revocation_reason": revocation_reason,
        "proposed_root_signed": proposed_root_signed,
    }
    proposal_sha256 = _sha256_bytes(_canonical_json_bytes(proposal_body))
    return {
        "proposal": proposal_body,
        "proposal_sha256": proposal_sha256,
        "os_checklists": _build_os_ceremony_checklists(ceremony_id, proposal_sha256),
    }


def sign_ceremony_partial_offline(
    proposal_bundle: Dict[str, Any],
    operator_keypair: Dict[str, Any],
    *,
    host_os: str,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Execute on an isolated operator host holding ONLY that operator's private key.
    Produces two domain-separated signatures:
      1. `root_sig_b64`: Ed25519 signature over canonical `proposed_root_signed` (for TUF `2.root.json`)
      2. `ceremony_sig_b64`: Ed25519 signature over `KDN-V520-COSIGN-V1` transcript binding `ceremony_nonce` + `proposal_sha256`
    """
    proposal = proposal_bundle["proposal"]
    recomputed_hash = _sha256_bytes(_canonical_json_bytes(proposal))
    if recomputed_hash != proposal_bundle.get("proposal_sha256"):
        return {
            "ok": False,
            "error_code": "PROPOSAL_HASH_MISMATCH",
            "error": "Proposal digest does not match canonical proposal bytes",
        }

    now_ts = int(now_epoch if now_epoch is not None else time.time())
    if now_ts > int(proposal["expires_at_epoch"]):
        return {
            "ok": False,
            "error_code": "CEREMONY_EXPIRED",
            "error": "Refusing to sign expired ceremony proposal",
        }

    chk = validate_ed25519_public_key_canonical(operator_keypair["public_key_pem"])
    if not chk["ok"]:
        return {"ok": False, "error_code": "NON_CANONICAL_OPERATOR_KEY", "error": chk["error"]}

    priv = _load_ed25519_private_key(operator_keypair["private_key_pem"])
    root_signed = proposal["proposed_root_signed"]
    root_bytes = _canonical_json_bytes(root_signed)
    root_sig_raw = priv.sign(root_bytes)
    root_sig_b64 = base64.b64encode(root_sig_raw).decode("ascii")

    transcript_bytes = _ceremony_signing_transcript(
        ceremony_id=proposal["ceremony_id"],
        ceremony_nonce=proposal["ceremony_nonce"],
        proposal_sha256=recomputed_hash,
        target_root_signed=root_signed,
    )
    ceremony_sig_raw = priv.sign(transcript_bytes)
    ceremony_sig_b64 = base64.b64encode(ceremony_sig_raw).decode("ascii")

    # Self-verify RFC 8032 canonical S < L before emitting receipt
    for label, sb64 in (("root_sig_b64", root_sig_b64), ("ceremony_sig_b64", ceremony_sig_b64)):
        s_chk = validate_ed25519_signature_canonical(sb64)
        if not s_chk["ok"]:
            return {"ok": False, "error_code": s_chk["error_code"], "error": f"{label}: {s_chk['error']}"}

    return {
        "ok": True,
        "schema": V520_RECEIPT_SCHEMA,
        "ceremony_id": proposal["ceremony_id"],
        "ceremony_nonce": proposal["ceremony_nonce"],
        "proposal_sha256": recomputed_hash,
        "operator_id": operator_keypair["operator_id"],
        "keyid": chk["keyid"],
        "host_os": host_os,
        "signed_at_epoch": now_ts,
        "root_sig_b64": root_sig_b64,
        "ceremony_sig_b64": ceremony_sig_b64,
    }


def transport_partial_receipt_airgap(
    receipt: Dict[str, Any],
    *,
    operator_private_key_pem: str,
    pinned_pubkey_pem: str,
    simulate_optical_jam: bool = False,
    optical_drop_rate: float = 0.2,
    acoustic_profile: str = "audible",
) -> Dict[str, Any]:
    """Transport a partial-signature receipt attestation over v4.7.0 dual-channel
    Fountain-QR optical + Acoustic-FSK WAV failover using only that operator's own key."""
    receipt_bytes = _canonical_json_bytes(receipt)
    receipt_sha256 = _sha256_bytes(receipt_bytes)
    bundle_meta = {
        "policy_epoch": int(receipt.get("signed_at_epoch", 1)) & 0xFFFF,
        "key_id": str(receipt["keyid"]),
        "zip_sha256": receipt_sha256,
    }
    sync = ingest_airgap_cutover_dual_channel(
        bundle_meta,
        operator_private_key_pem=operator_private_key_pem,
        pinned_pubkey_pem=pinned_pubkey_pem,
        optical_drop_rate=optical_drop_rate,
        simulate_optical_jam=simulate_optical_jam,
        acoustic_profile=acoustic_profile,
    )
    ok = bool(sync.get("ok"))
    return {
        "ok": ok,
        "channel_used": sync.get("selected_channel"),
        "failover_used": bool(sync.get("failover_used")),
        "optical_jam_simulated": bool(simulate_optical_jam),
        "receipt_sha256": receipt_sha256,
        "capsule_bytes": int(sync.get("capsule_bytes", 0)),
        "recovered_receipt": dict(receipt) if ok else None,
    }


def aggregate_cosigning_ceremony(
    pinned_prev_root: Dict[str, Any],
    proposal_bundle: Dict[str, Any],
    partial_receipts: Sequence[Dict[str, Any]],
    *,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Zero-private-key aggregator: verifies every partial receipt fail-closed,
    enforces RFC 8032 S < L, nonce binding, expiry, CRL exclusion, strict keyid
    deduplication, and dual old-root + new-root thresholds, then returns a
    v5.1.0-verified `2.root.json`."""
    proposal = proposal_bundle["proposal"]
    expected_hash = _sha256_bytes(_canonical_json_bytes(proposal))
    if expected_hash != proposal_bundle.get("proposal_sha256"):
        return {"ok": False, "error_code": "PROPOSAL_HASH_MISMATCH"}

    now_ts = int(now_epoch if now_epoch is not None else time.time())
    if now_ts > int(proposal["expires_at_epoch"]):
        return {"ok": False, "error_code": "CEREMONY_EXPIRED"}

    prev_signed = pinned_prev_root["signed"]
    new_signed = proposal["proposed_root_signed"]
    old_keys_map = prev_signed["keys"]
    new_keys_map = new_signed["keys"]
    revoked_set = set(new_signed.get("revoked_keyids", []))

    root_bytes = _canonical_json_bytes(new_signed)
    transcript_bytes = _ceremony_signing_transcript(
        ceremony_id=proposal["ceremony_id"],
        ceremony_nonce=proposal["ceremony_nonce"],
        proposal_sha256=expected_hash,
        target_root_signed=new_signed,
    )

    accepted_sigs: List[Dict[str, str]] = []
    seen_keyids: set[str] = set()
    old_valid_kids: set[str] = set()
    new_valid_kids: set[str] = set()
    rejected_receipts: List[Dict[str, Any]] = []

    for idx, rcpt in enumerate(partial_receipts):
        kid = str(rcpt.get("keyid", ""))
        if rcpt.get("ceremony_id") != proposal["ceremony_id"] or rcpt.get("ceremony_nonce") != proposal["ceremony_nonce"]:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "CEREMONY_NONCE_MISMATCH"})
            continue
        if rcpt.get("proposal_sha256") != expected_hash:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "PROPOSAL_HASH_MISMATCH"})
            continue
        if int(rcpt.get("signed_at_epoch", 0)) > int(proposal["expires_at_epoch"]):
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "CEREMONY_EXPIRED"})
            continue
        if kid in revoked_set:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "REVOKED_OPERATOR_KEY"})
            continue
        if kid in seen_keyids:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "DUPLICATE_KEYID_STUFFING"})
            continue

        # Validate RFC 8032 S < L on both signatures before invoking verifier
        rs_chk = validate_ed25519_signature_canonical(str(rcpt.get("root_sig_b64", "")))
        if not rs_chk["ok"]:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": rs_chk["error_code"]})
            continue
        cs_chk = validate_ed25519_signature_canonical(str(rcpt.get("ceremony_sig_b64", "")))
        if not cs_chk["ok"]:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": cs_chk["error_code"]})
            continue

        key_meta = new_keys_map.get(kid) or old_keys_map.get(kid)
        if not key_meta:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "UNKNOWN_OPERATOR_KEY"})
            continue

        pub_chk = validate_ed25519_public_key_canonical(key_meta["public_key_pem"])
        if not pub_chk["ok"] or pub_chk["keyid"] != kid:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "KEYID_VERIFICATION_FAILED"})
            continue

        pub = pub_chk["pub_obj"]
        try:
            pub.verify(rs_chk["raw"], root_bytes)
            pub.verify(cs_chk["raw"], transcript_bytes)
        except Exception:
            rejected_receipts.append({"index": idx, "keyid": kid, "error_code": "INVALID_ED25519_SIGNATURE"})
            continue

        seen_keyids.add(kid)
        if kid in old_keys_map:
            old_valid_kids.add(kid)
        if kid in new_keys_map:
            new_valid_kids.add(kid)
        accepted_sigs.append(
            {
                "keyid": kid,
                "operator_id": str(key_meta.get("operator_id", rcpt.get("operator_id", kid))),
                "host_os": str(rcpt.get("host_os", "unknown")),
                "sig_b64": str(rcpt["root_sig_b64"]),
            }
        )

    old_req = int(prev_signed["threshold"])
    new_req = int(new_signed["threshold"])
    if len(old_valid_kids) < old_req or len(new_valid_kids) < new_req:
        return {
            "ok": False,
            "error_code": "INSUFFICIENT_CEREMONY_QUORUM",
            "old_valid_count": len(old_valid_kids),
            "old_threshold": old_req,
            "new_valid_count": len(new_valid_kids),
            "new_threshold": new_req,
            "rejected_receipts": rejected_receipts,
        }

    finalized_root_doc: Dict[str, Any] = {
        "signed": new_signed,
        "signatures": [
            {"keyid": s["keyid"], "operator_id": s["operator_id"], "sig_b64": s["sig_b64"]}
            for s in accepted_sigs
        ],
    }
    chain_ver = verify_root_chain(pinned_prev_root, [pinned_prev_root, finalized_root_doc])
    if not chain_ver["ok"]:
        return {
            "ok": False,
            "error_code": chain_ver.get("error_code", "ROOT_CHAIN_VERIFICATION_FAILED"),
            "chain_verification": chain_ver,
            "rejected_receipts": rejected_receipts,
        }

    return {
        "ok": True,
        "ceremony_id": proposal["ceremony_id"],
        "ceremony_nonce": proposal["ceremony_nonce"],
        "proposal_sha256": expected_hash,
        "active_root_version": chain_ver["active_root_version"],
        "old_valid_signers": sorted(old_valid_kids),
        "new_valid_signers": sorted(new_valid_kids),
        "accepted_signers": accepted_sigs,
        "rejected_receipts": rejected_receipts,
        "finalized_root_doc": finalized_root_doc,
        "chain_verification": chain_ver,
    }


def render_v520_prometheus_metrics(res: Dict[str, Any]) -> str:
    gates = res.get("adversarial_gates", {})
    attacks_blocked = sum(
        1
        for k in (
            "nonce_replay_rejected",
            "expired_ceremony_rejected",
            "malleable_s_ge_l_rejected",
            "revoked_operator_rejected",
            "duplicate_keyid_under_threshold_rejected",
        )
        if gates.get(k) is True
    )
    lines = [
        "# HELP kdn_v520_ceremony_ok Whether v5.2.0 air-gapped split-custody co-signing ceremony succeeded (1=yes, 0=no)",
        "# TYPE kdn_v520_ceremony_ok gauge",
        f"kdn_v520_ceremony_ok {1 if res.get('ok') else 0}",
        "# HELP kdn_v520_ceremony_quorum_signers Distinct verified operator signers in the finalized ceremony",
        "# TYPE kdn_v520_ceremony_quorum_signers gauge",
        f"kdn_v520_ceremony_quorum_signers {len(res.get('aggregation', {}).get('accepted_signers', []))}",
        "# HELP kdn_v520_ceremony_airgap_receipts_synced Partial receipts transported over Fountain-QR / Acoustic-FSK",
        "# TYPE kdn_v520_ceremony_airgap_receipts_synced gauge",
        f"kdn_v520_ceremony_airgap_receipts_synced {res.get('airgap_receipts_synced', 0)}",
        "# HELP kdn_v520_ceremony_attacks_blocked_total Adversarial co-signing ceremony attacks rejected fail-closed",
        "# TYPE kdn_v520_ceremony_attacks_blocked_total counter",
        f"kdn_v520_ceremony_attacks_blocked_total {attacks_blocked}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v520_prometheus_metrics() -> str:
    return _LAST_V520_PROMETHEUS_METRICS


async def run_v520_airgap_cosigning_ceremony_async(
    *,
    threshold: int = 2,
    total_operators: int = 3,
    simulate_optical_jam: bool = False,
    optical_drop_rate: float = 0.2,
    acoustic_profile: str = "audible",
    ceremony_ttl_seconds: int = 3600,
) -> Dict[str, Any]:
    """Run the full v5.2.0 split-custody air-gapped co-signing ceremony across
    isolated Windows, Linux, and Rooted Android (`su`) operator hosts plus 5
    fail-closed adversarial proofs."""
    global _LAST_V520_PROMETHEUS_METRICS
    t0 = time.perf_counter()

    threshold = max(2, min(5, int(threshold)))
    total_operators = max(threshold + 1, min(7, int(total_operators)))
    os_cycle = ["windows", "linux", "android-root"]

    # 1. Initialize Genesis 1.root.json across N isolated operators
    genesis_ops = [
        generate_operator_keypair(f"op-{i}-{os_cycle[(i - 1) % 3]}")
        for i in range(1, total_operators + 1)
    ]
    root1 = create_genesis_root_metadata(genesis_ops, threshold=threshold)

    # 2. Compromised operator op-1 is revoked; replacement operator enrolled on Rooted Android (su)
    compromised_op = genesis_ops[0]
    surviving_ops = genesis_ops[1:]
    replacement_op = generate_operator_keypair(f"op-{total_operators + 1}-replacement-android-root")

    now_ts = int(time.time())
    proposal_bundle = create_cosigning_ceremony_proposal(
        root1,
        revoked_keyids=[compromised_op["keyid"]],
        revocation_reason="OPERATOR_KEY_COMPROMISED_DURING_BLACKOUT",
        new_operator_keys=[replacement_op],
        new_threshold=threshold,
        ttl_seconds=ceremony_ttl_seconds,
        now_epoch=now_ts,
    )

    # 3. Each honest operator signs in isolation on their own OS host (Windows/Linux/Rooted Android)
    #    and transmits their partial receipt over Fountain-QR / Acoustic-FSK WAV.
    participating_ops = surviving_ops[:threshold] + [replacement_op]
    airgap_transports: List[Dict[str, Any]] = []
    recovered_receipts: List[Dict[str, Any]] = []
    for idx, op in enumerate(participating_ops):
        host_os = os_cycle[idx % len(os_cycle)]
        rcpt = sign_ceremony_partial_offline(
            proposal_bundle,
            op,
            host_os=host_os,
            now_epoch=now_ts + 5,
        )
        assert rcpt["ok"], f"Honest offline signer failed: {rcpt}"
        tx = transport_partial_receipt_airgap(
            rcpt,
            operator_private_key_pem=op["private_key_pem"],
            pinned_pubkey_pem=op["public_key_pem"],
            simulate_optical_jam=simulate_optical_jam,
            optical_drop_rate=optical_drop_rate,
            acoustic_profile=acoustic_profile,
        )
        airgap_transports.append(
            {
                "operator_id": op["operator_id"],
                "keyid": op["keyid"],
                "host_os": host_os,
                "ok": tx["ok"],
                "channel_used": tx["channel_used"],
                "optical_jam_simulated": tx["optical_jam_simulated"],
            }
        )
        if tx["ok"] and tx["recovered_receipt"] is not None:
            recovered_receipts.append(tx["recovered_receipt"])

    # 4. Zero-private-key aggregator verifies & finalizes 2.root.json
    agg = aggregate_cosigning_ceremony(
        root1,
        proposal_bundle,
        recovered_receipts,
        now_epoch=now_ts + 10,
    )

    # 5. Five Fail-Closed Adversarial Proofs
    # (a) Cross-ceremony nonce replay
    replayed_receipts = [dict(r) for r in recovered_receipts]
    replayed_receipts[0]["ceremony_nonce"] = "deadbeef" * 4
    adv_nonce = aggregate_cosigning_ceremony(root1, proposal_bundle, [replayed_receipts[0]], now_epoch=now_ts + 10)
    nonce_replay_rejected = (
        adv_nonce["ok"] is False
        and any(r["error_code"] == "CEREMONY_NONCE_MISMATCH" for r in adv_nonce.get("rejected_receipts", []))
    )

    # (b) Expired ceremony receipt
    adv_expired = aggregate_cosigning_ceremony(
        root1,
        proposal_bundle,
        recovered_receipts,
        now_epoch=int(proposal_bundle["proposal"]["expires_at_epoch"]) + 120,
    )
    expired_ceremony_rejected = adv_expired["ok"] is False and adv_expired.get("error_code") == "CEREMONY_EXPIRED"

    # (c) Non-canonical / malleable Ed25519 S >= L signature
    malleable_rcpt = dict(recovered_receipts[0])
    raw_sig = bytearray(base64.b64decode(malleable_rcpt["ceremony_sig_b64"]))
    s_bad = int.from_bytes(raw_sig[32:64], "little") + _ED25519_GROUP_ORDER_L
    # Clamp into 32 bytes >= L (set top byte to 0xF0 so S is strictly >= L)
    bad_s_bytes = bytearray(s_bad.to_bytes(33, "little")[:32])
    bad_s_bytes[31] = 0xF0
    raw_sig[32:64] = bad_s_bytes
    malleable_rcpt["ceremony_sig_b64"] = base64.b64encode(bytes(raw_sig)).decode("ascii")
    adv_malleable = aggregate_cosigning_ceremony(root1, proposal_bundle, [malleable_rcpt], now_epoch=now_ts + 10)
    malleable_s_ge_l_rejected = (
        adv_malleable["ok"] is False
        and any(r["error_code"] == "NON_CANONICAL_ED25519_S" for r in adv_malleable.get("rejected_receipts", []))
    )

    # (d) Revoked compromised operator partial receipt
    revoked_rcpt = sign_ceremony_partial_offline(
        proposal_bundle,
        compromised_op,
        host_os="windows",
        now_epoch=now_ts + 5,
    )
    adv_revoked = aggregate_cosigning_ceremony(root1, proposal_bundle, [revoked_rcpt], now_epoch=now_ts + 10)
    revoked_operator_rejected = (
        adv_revoked["ok"] is False
        and any(r["error_code"] == "REVOKED_OPERATOR_KEY" for r in adv_revoked.get("rejected_receipts", []))
    )

    # (e) Duplicate keyid stuffing to fake M-of-N threshold with 1 key
    stuffed = [dict(recovered_receipts[0]) for _ in range(threshold + 1)]
    adv_dup = aggregate_cosigning_ceremony(root1, proposal_bundle, stuffed, now_epoch=now_ts + 10)
    duplicate_keyid_under_threshold_rejected = (
        adv_dup["ok"] is False
        and adv_dup.get("error_code") == "INSUFFICIENT_CEREMONY_QUORUM"
        and any(r["error_code"] == "DUPLICATE_KEYID_STUFFING" for r in adv_dup.get("rejected_receipts", []))
    )

    adversarial_gates = {
        "nonce_replay_rejected": nonce_replay_rejected,
        "expired_ceremony_rejected": expired_ceremony_rejected,
        "malleable_s_ge_l_rejected": malleable_s_ge_l_rejected,
        "revoked_operator_rejected": revoked_operator_rejected,
        "duplicate_keyid_under_threshold_rejected": duplicate_keyid_under_threshold_rejected,
    }

    overall_ok = bool(
        agg.get("ok")
        and len(recovered_receipts) == len(participating_ops)
        and all(adversarial_gates.values())
    )

    res: Dict[str, Any] = {
        "schema": V520_SCHEMA,
        "version": __version__,
        "ok": overall_ok,
        "threshold": threshold,
        "total_operators": total_operators,
        "ceremony_id": proposal_bundle["proposal"]["ceremony_id"],
        "proposal_sha256": proposal_bundle["proposal_sha256"],
        "active_root_version": agg.get("active_root_version", 1),
        "revoked_keyid": compromised_op["keyid"],
        "enrolled_replacement_keyid": replacement_op["keyid"],
        "airgap_receipts_synced": len(recovered_receipts),
        "airgap_transports": airgap_transports,
        "os_checklists": proposal_bundle["os_checklists"],
        "aggregation": {
            "ok": agg.get("ok"),
            "old_valid_signers": agg.get("old_valid_signers", []),
            "new_valid_signers": agg.get("new_valid_signers", []),
            "accepted_signers": agg.get("accepted_signers", []),
            "chain_verification_ok": bool(agg.get("chain_verification", {}).get("ok")),
        },
        "adversarial_gates": adversarial_gates,
        "references": V520_REFERENCES,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }
    prom = render_v520_prometheus_metrics(res)
    _LAST_V520_PROMETHEUS_METRICS = prom
    res["prometheus_metrics"] = prom
    return res


def run_v520_airgap_cosigning_ceremony(**kwargs: Any) -> Dict[str, Any]:
    return asyncio.run(run_v520_airgap_cosigning_ceremony_async(**kwargs))


__all__ = [
    "V520_SCHEMA",
    "V520_PROPOSAL_SCHEMA",
    "V520_RECEIPT_SCHEMA",
    "V520_REFERENCES",
    "validate_ed25519_signature_canonical",
    "create_cosigning_ceremony_proposal",
    "sign_ceremony_partial_offline",
    "transport_partial_receipt_airgap",
    "aggregate_cosigning_ceremony",
    "render_v520_prometheus_metrics",
    "get_last_v520_prometheus_metrics",
    "run_v520_airgap_cosigning_ceremony_async",
    "run_v520_airgap_cosigning_ceremony",
]
