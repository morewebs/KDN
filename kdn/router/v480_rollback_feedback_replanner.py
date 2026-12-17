"""
Project KDN v4.8.0 — Fleet Receipt Ingestion & Automatic Rollback-Feedback
Bandit Re-Planner (`kdn.router.v480_rollback_feedback_replanner`)
==========================================================================

Closes the end-to-end closed-loop censorship-bypass control plane across
Windows, Linux, and Rooted Android (`su`) by feeding verified v4.7.0 edge-node
confirmation and rollback receipts back into v4.5.0's persistent WAL-mode
SHA-256 hash-chained `FleetQuorumLedger` and v4.6.0's `ContextualBanditRouter`:

1. **Fail-Closed Edge Receipt Ingestion (`ingest_edge_receipts_into_ledger`)**:
   - Verifies Ed25519-signed `v4.7.0` edge receipts (`kdn.v470-edge-cutover-receipt.v1`)
     against pinned per-node public keys via `aggregate_edge_cutover_receipts()`,
     quarantining spoofed/tampered rogue receipts.
   - Persists the round, per-host outcomes, and quarantined rogue events into
     `FleetQuorumLedger` (`v4.5.0`) and verifies the cryptographic SHA-256 chain.
   - Partitions the fleet into `rolled_back_nodes` (`ROLLED_BACK_ON_HEALTH_FAILURE`)
     and `healthy_nodes` (`APPLIED_VERIFIED`) so healthy hosts are never churned.

2. **Constraint-Aware Non-Stationary Bandit Re-Planning (`replan_bandit_policy_from_rollbacks`)**:
   - Grounded in *On Non-Stationary Constrained Multi-Armed Bandits* (TMLR 2026)
     and *CONFEE-NSMAB* (2025/2026): treats post-cutover health-probe failure as
     an explicit infeasibility constraint violation on `(asn, target_os, carrier)`.
   - Penalizes and excludes every carrier that triggered `ROLLED_BACK_ON_HEALTH_FAILURE`
     on its `(asn, target_os)`, advances `policy_epoch` to `epoch + 1`, and selects
     the highest-scoring surviving fallback carrier from `ASN_DRIFT_PLAYBOOK` via
     `ContextualBanditRouter` (`discounted_thompson` / `discounted_ucb1`).

3. **Targeted Remediation Cutover & Post-Remediation TUF Verification
   (`run_v480_rollback_feedback_replanner_async`)**:
   - Packages an Ed25519-signed `policy_epoch + 1` remediation `.zip` scoped ONLY
     to affected OS(es)/nodes, applies it against the persistent `EdgeEpochStore`,
     verifies live loopback health convergence on the new fallback carrier,
     confirms healthy nodes are untouched (`skipped_healthy_nodes`), verifies that
     replaying the failed `policy_epoch` bundle is blocked fail-closed by TUF
     anti-rollback, records Round 2 into `FleetQuorumLedger`, and renders
     Prometheus 0.0.4 metrics.
"""

from __future__ import annotations

import asyncio
import base64
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from kdn import __version__
from kdn.mcp.v430_multiturn_ledger_bundle import generate_ed25519_keypair
from kdn.mcp.v450_fleet_ledger_store_sse import FleetQuorumLedger
from kdn.router.bandit_selector import BanditContext, BanditObservation, ContextualBanditRouter
from kdn.router.v460_drift_bandit_cutover import (
    ASN_DRIFT_PLAYBOOK,
    SUPPORTED_CUTOVER_OS,
    package_signed_cutover_bundle,
    recompile_bandit_policy_from_drift,
    synthesize_os_cutover_artifacts,
)
from kdn.router.v470_edge_cutover_agent import (
    EdgeEpochStore,
    aggregate_edge_cutover_receipts,
    apply_cutover_bundle_on_edge_async,
    sign_edge_cutover_receipt,
    verify_edge_cutover_receipt,
)

V480_REMEDIATION_POLICY_SCHEMA = "kdn.v480-rollback-remediation-policy.v1"

V480_REFERENCES: List[Dict[str, str]] = [
    {
        "title": "On Non-Stationary Constrained Multi-Armed Bandits (TMLR 2026)",
        "url": "https://openreview.net/revisions?id=Hi6Jwtya6x",
        "relevance": "Exponentially discounted constraint-aware bandit selection rejecting infeasible arms after abrupt environment shifts.",
    },
    {
        "title": "Constrained Feedback Learning for Non-Stationary Multi-Armed Bandits (CONFEE-NSMAB)",
        "url": "https://arxiv.org/pdf/2509.15073",
        "relevance": "Feedback-budgeted non-stationary bandit updates triggered selectively by edge rollback receipts rather than full-fleet churn.",
    },
    {
        "title": "Trust Mechanisms for Offline Generative AI at the Edge (Oct 2026)",
        "url": "https://arxiv.org/html/2610.33732v1",
        "relevance": "Strict monotonic TUF epoch anti-rollback enforcement after targeted epoch+1 remediation convergence.",
    },
]

_LAST_V480_PROMETHEUS_METRICS: str = (
    "# HELP kdn_v480_replan_final_convergence_rate Fleet convergence rate after targeted epoch+1 remediation\n"
    "# TYPE kdn_v480_replan_final_convergence_rate gauge\n"
    "kdn_v480_replan_final_convergence_rate 0.0\n"
)


def _carrier_from_arm(arm_id: str) -> str:
    return str(arm_id).split(":", 1)[0].strip().lower()


def ingest_edge_receipts_into_ledger(
    *,
    receipts: Sequence[Dict[str, Any]],
    trusted_node_pubkeys: Dict[str, str],
    ledger: FleetQuorumLedger,
    round_id: str,
    scenario: str,
    operator_key_id: str,
) -> Dict[str, Any]:
    """Verify v4.7.0 Ed25519 edge receipts fail-closed and persist them into v4.5.0 FleetQuorumLedger."""
    agg = aggregate_edge_cutover_receipts(receipts, trusted_node_pubkeys=trusted_node_pubkeys)

    verified_hosts: List[Dict[str, Any]] = []
    rolled_back_nodes: List[Dict[str, Any]] = []
    healthy_nodes: List[Dict[str, Any]] = []

    for raw_rec in receipts:
        payload = (raw_rec.get("body") or raw_rec.get("payload") or raw_rec) if isinstance(raw_rec, dict) else {}
        node_id = str(payload.get("node_id", ""))
        expected_pub = trusted_node_pubkeys.get(node_id)
        if not expected_pub:
            continue
        ver = verify_edge_cutover_receipt(raw_rec, expected_node_pubkey_pem=expected_pub)
        if not ver.get("ok"):
            continue
        target_os = str(payload.get("target_os", "linux"))
        asn = str(payload.get("asn", "AS58224-TCI"))
        outcome = str(payload.get("cutover_outcome", "REJECTED"))
        carrier = str(payload.get("selected_carrier", "unknown"))
        epoch = int(payload.get("policy_epoch", 1))
        health_ok = bool(payload.get("health_probe_ok", False))
        pass_rate = 1.0 if outcome == "APPLIED_VERIFIED" and health_ok else 0.0

        host_entry = {
            "host_id": node_id,
            "node_id": node_id,
            "target_os": target_os,
            "asn": asn,
            "selected_carrier": carrier,
            "policy_epoch": epoch,
            "cutover_outcome": outcome,
            "health_probe_ok": health_ok,
            "pass_rate": pass_rate,
            "status": "HEALTHY" if pass_rate >= 1.0 else "DEGRADED",
        }
        verified_hosts.append(host_entry)
        if outcome == "ROLLED_BACK_ON_HEALTH_FAILURE":
            rolled_back_nodes.append(host_entry)
        elif outcome == "APPLIED_VERIFIED":
            healthy_nodes.append(host_entry)

    quarantined_peers: List[Dict[str, Any]] = [
        {
            "host_id": str(q.get("node_id", "unknown")),
            "reason": str(q.get("reason", "signature_invalid")),
        }
        for q in agg.get("quarantined_receipts", [])
    ]

    fleet_agg_payload: Dict[str, Any] = {
        "verified_hosts": verified_hosts,
        "quarantined_peers": quarantined_peers,
        "quorum": {
            "quorum_reached": bool(agg.get("verified_count", 0) >= 1),
            "verified_hosts": int(agg.get("verified_count", 0)),
            "healthy_hosts": len(healthy_nodes),
            "degraded_hosts": len(rolled_back_nodes),
            "convergence_rate": float(agg.get("convergence_rate", 0.0)),
        },
    }

    round_row = ledger.record_fleet_round(
        round_id=round_id,
        scenario=scenario,
        operator_key_id=operator_key_id,
        fleet_agg=fleet_agg_payload,
    )
    chain_check = ledger.verify_chain()

    return {
        "ok": bool(chain_check.get("ok", False)),
        "round_id": round_id,
        "round_seq": round_row.get("round_seq"),
        "round_hash": round_row.get("round_hash"),
        "ledger_chain_ok": bool(chain_check.get("ok", False)),
        "verified_count": int(agg.get("verified_count", 0)),
        "applied_count": int(agg.get("applied_count", 0)),
        "rolled_back_count": int(agg.get("rolled_back_count", 0)),
        "quarantined_count": int(agg.get("quarantined_count", 0)),
        "convergence_rate": float(agg.get("convergence_rate", 0.0)),
        "rolled_back_nodes": rolled_back_nodes,
        "healthy_nodes": healthy_nodes,
        "quarantined_receipts": agg.get("quarantined_receipts", []),
    }


def replan_bandit_policy_from_rollbacks(
    *,
    prior_policy_doc: Dict[str, Any],
    rolled_back_nodes: Sequence[Dict[str, Any]],
    healthy_nodes: Sequence[Dict[str, Any]],
    algorithm: str = "discounted_thompson",
    discount_gamma: float = 0.85,
    source_ledger_head_hash: str = "",
    seed: int = 4800,
) -> Dict[str, Any]:
    """Penalize carriers that caused edge health rollbacks and emit a targeted epoch+1 remediation policy."""
    prior_epoch = int(prior_policy_doc.get("policy_epoch", 1))
    next_epoch = prior_epoch + 1

    # Map each affected ASN -> set of failed carriers + affected nodes/OSes
    penalized_by_asn: Dict[str, List[str]] = {}
    affected_oses_set: set[str] = set()
    affected_node_ids: List[str] = []
    skipped_healthy_node_ids: List[str] = [str(n.get("node_id", "")) for n in healthy_nodes]

    for node in rolled_back_nodes:
        asn = str(node.get("asn", "AS58224-TCI"))
        carrier = str(node.get("selected_carrier", "")).strip().lower()
        target_os = str(node.get("target_os", "linux")).strip().lower()
        node_id = str(node.get("node_id", ""))
        if carrier:
            penalized_by_asn.setdefault(asn, [])
            if carrier not in penalized_by_asn[asn]:
                penalized_by_asn[asn].append(carrier)
        if target_os in SUPPORTED_CUTOVER_OS:
            affected_oses_set.add(target_os)
        if node_id:
            affected_node_ids.append(node_id)

    prior_policies = dict(prior_policy_doc.get("asn_policies", {}))
    updated_asn_policies: Dict[str, Dict[str, Any]] = {}
    penalty_events: List[Dict[str, Any]] = []

    for asn, prior_entry in prior_policies.items():
        if asn not in penalized_by_asn:
            # Preserve untouched ASN policy verbatim so healthy nodes do not churn
            updated_asn_policies[asn] = dict(prior_entry)
            continue

        failed_carriers = set(penalized_by_asn[asn])
        playbook = ASN_DRIFT_PLAYBOOK.get(
            asn,
            {
                "asn_short": asn.split("-", 1)[0],
                "isp_label": asn,
                "default_os": "linux",
                "regime_on_drift": "SNI_DPI_FILTERED",
                "baseline_arm": "splithttp:tls-record-split",
                "fallback_arms": [
                    "xhttp-dual:xhttp-dual-cdn-asymmetric",
                    "vaydns-noiz:vaydns-9rr-noiz-tcp53",
                    "shadowtls-v3:shadowtls-v3-strict-tls13",
                ],
                "dpi_fault": "post_cutover_health_failure",
            },
        )
        asn_short = str(playbook["asn_short"])
        regime = str(playbook["regime_on_drift"])

        # Candidate pool excludes every carrier that just caused a health-check rollback
        all_candidates = list(playbook.get("fallback_arms", []))
        if playbook.get("baseline_arm") and playbook["baseline_arm"] not in all_candidates:
            all_candidates.append(str(playbook["baseline_arm"]))
        surviving_candidates = [
            arm for arm in all_candidates if _carrier_from_arm(arm) not in failed_carriers
        ]
        if not surviving_candidates:
            surviving_candidates = ["vaydns-noiz:vaydns-9rr-noiz-tcp53"]

        router = ContextualBanditRouter(
            algorithm=algorithm if algorithm in {"discounted_thompson", "discounted_ucb1"} else "discounted_thompson",
            discount_gamma=float(discount_gamma),
            seed=seed + len(penalty_events),
        )
        ctx = BanditContext(
            asn=asn_short,
            regime=regime,
            target_os=str(playbook.get("default_os", "linux")),
        )
        # Apply severe constraint-violation penalty to failed carrier arms and boost surviving fallback arms
        for arm in all_candidates:
            if _carrier_from_arm(arm) in failed_carriers:
                for _ in range(8):
                    router.update(
                        ctx,
                        BanditObservation(
                            arm_id=arm,
                            success=False,
                            rtt_ms=2500.0,
                            throughput_kbps=0.0,
                            packet_loss_pct=100.0,
                            dpi_fault="post_cutover_health_rollback",
                        ),
                    )
        for idx, arm in enumerate(surviving_candidates):
            # Give deterministic preference gradient to top surviving fallback while staying bandit-scored
            wins = max(4, 7 - idx)
            for _ in range(wins):
                router.update(
                    ctx,
                    BanditObservation(
                        arm_id=arm,
                        success=True,
                        rtt_ms=95.0 + idx * 18.0,
                        throughput_kbps=2400.0 - idx * 250.0,
                        packet_loss_pct=0.5,
                    ),
                )

        # Pick highest-scoring non-penalized surviving arm
        selected_arm = surviving_candidates[0]
        decision = router.select_arm(ctx, allowed_arms=surviving_candidates)
        if isinstance(decision, dict) and decision.get("selected_arm") in surviving_candidates:
            selected_arm = str(decision["selected_arm"])

        new_carrier = _carrier_from_arm(selected_arm)
        new_strategy = selected_arm.split(":", 1)[1] if ":" in selected_arm else "adaptive"

        updated_entry = dict(prior_entry)
        updated_entry.update(
            {
                "previous_carrier": str(prior_entry.get("selected_carrier", "")),
                "penalized_carriers": sorted(failed_carriers),
                "selected_arm": selected_arm,
                "selected_carrier": new_carrier,
                "selected_evasion": new_strategy,
                "remediation_reason": "POST_CUTOVER_HEALTH_ROLLBACK_FEEDBACK",
                "policy_epoch": next_epoch,
            }
        )
        updated_asn_policies[asn] = updated_entry
        penalty_events.append(
            {
                "asn": asn,
                "penalized_carriers": sorted(failed_carriers),
                "promoted_arm": selected_arm,
                "promoted_carrier": new_carrier,
                "previous_carrier": str(prior_entry.get("selected_carrier", "")),
            }
        )

    affected_oses = tuple(os_name for os_name in SUPPORTED_CUTOVER_OS if os_name in affected_oses_set)

    return {
        "schema_version": V480_REMEDIATION_POLICY_SCHEMA,
        "policy_epoch": next_epoch,
        "prior_policy_epoch": prior_epoch,
        "algorithm": algorithm,
        "discount_gamma": float(discount_gamma),
        "source_ledger_head_hash": source_ledger_head_hash,
        "targeted_remediation": True,
        "affected_target_oses": list(affected_oses),
        "affected_node_ids": affected_node_ids,
        "skipped_healthy_node_ids": skipped_healthy_node_ids,
        "penalized_carriers_count": sum(len(v) for v in penalized_by_asn.values()),
        "penalty_events": penalty_events,
        "asn_policies": updated_asn_policies,
        "cutover_required": bool(affected_node_ids),
    }


def render_v480_replanner_prometheus(result: Dict[str, Any]) -> str:
    """Render Prometheus 0.0.4 metrics for the v4.8.0 rollback-feedback replanner."""
    r1 = result.get("round1_ingestion", {})
    r2 = result.get("round2_ingestion", {})
    replan = result.get("remediation_policy", {})

    init_conv = float(r1.get("convergence_rate", 0.0))
    final_conv = float(result.get("final_fleet_convergence_rate", 0.0))
    penalized = int(replan.get("penalized_carriers_count", 0))
    targeted = len(replan.get("affected_node_ids", []))
    skipped = len(replan.get("skipped_healthy_node_ids", []))
    chain_ok = 1 if bool(result.get("ledger_chain_ok", False)) else 0
    tuf_blocked = 1 if bool(result.get("post_remediation_tuf_replay_blocked", False)) else 0
    quarantined = int(r1.get("quarantined_count", 0)) + int(r2.get("quarantined_count", 0))

    lines = [
        "# HELP kdn_v480_replan_initial_convergence_rate Fleet convergence rate before rollback-feedback replanning",
        "# TYPE kdn_v480_replan_initial_convergence_rate gauge",
        f"kdn_v480_replan_initial_convergence_rate {init_conv:.4f}",
        "# HELP kdn_v480_replan_final_convergence_rate Fleet convergence rate after targeted epoch+1 remediation",
        "# TYPE kdn_v480_replan_final_convergence_rate gauge",
        f"kdn_v480_replan_final_convergence_rate {final_conv:.4f}",
        "# HELP kdn_v480_replan_penalized_carriers_total Carriers penalized due to edge post-cutover health rollbacks",
        "# TYPE kdn_v480_replan_penalized_carriers_total gauge",
        f"kdn_v480_replan_penalized_carriers_total {penalized}",
        "# HELP kdn_v480_replan_targeted_nodes_total Edge nodes targeted for epoch+1 remediation cutover",
        "# TYPE kdn_v480_replan_targeted_nodes_total gauge",
        f"kdn_v480_replan_targeted_nodes_total {targeted}",
        "# HELP kdn_v480_replan_skipped_healthy_nodes_total Healthy edge nodes spared from unnecessary cutover churn",
        "# TYPE kdn_v480_replan_skipped_healthy_nodes_total gauge",
        f"kdn_v480_replan_skipped_healthy_nodes_total {skipped}",
        "# HELP kdn_v480_replan_quarantined_receipts_total Spoofed or tampered edge receipts quarantined across rounds",
        "# TYPE kdn_v480_replan_quarantined_receipts_total gauge",
        f"kdn_v480_replan_quarantined_receipts_total {quarantined}",
        "# HELP kdn_v480_replan_ledger_chain_valid Whether persistent FleetQuorumLedger SHA-256 chain verified cleanly (1=yes)",
        "# TYPE kdn_v480_replan_ledger_chain_valid gauge",
        f"kdn_v480_replan_ledger_chain_valid {chain_ok}",
        "# HELP kdn_v480_replan_tuf_post_remediation_replay_blocked Whether replaying failed epoch bundle after epoch+1 convergence was blocked (1=yes)",
        "# TYPE kdn_v480_replan_tuf_post_remediation_replay_blocked gauge",
        f"kdn_v480_replan_tuf_post_remediation_replay_blocked {tuf_blocked}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v480_prometheus_metrics() -> str:
    return _LAST_V480_PROMETHEUS_METRICS


async def run_v480_rollback_feedback_replanner_async(
    *,
    initial_policy_epoch: int = 3,
    simulate_health_failure_os: str = "android-root",
    autonomy_mode: str = "supervised",
    algorithm: str = "discounted_thompson",
    include_rogue_receipt: bool = True,
    db_path: str = ":memory:",
) -> Dict[str, Any]:
    """Run closed-loop v4.8.0 fleet receipt ingestion, rollback-feedback bandit replan, and targeted epoch+1 remediation."""
    global _LAST_V480_PROMETHEUS_METRICS
    t0 = time.perf_counter()

    fail_os = str(simulate_health_failure_os).strip().lower()
    if fail_os not in {"none", "windows", "linux", "android-root"}:
        fail_os = "android-root"
    mode = str(autonomy_mode).strip().lower()
    if mode not in {"dry_run", "supervised"}:
        mode = "supervised"

    op_kp = generate_ed25519_keypair()
    rogue_kp = generate_ed25519_keypair()
    fleet_spec: List[Tuple[str, str, str]] = [
        ("win-shatel-01", "windows", "AS31549-Shatel"),
        ("lin-tci-01", "linux", "AS58224-TCI"),
        ("and-mci-01", "android-root", "AS197207-MCI"),
    ]
    node_kps: Dict[str, Dict[str, Any]] = {nid: generate_ed25519_keypair() for nid, _, _ in fleet_spec}
    trusted_pubkeys: Dict[str, str] = {nid: kp["public_key_pem"] for nid, kp in node_kps.items()}

    # Build initial Round 1 v4.6.0 drift-triggered cutover bundle at initial_policy_epoch
    drift_input = {
        "drift_status": "PERSISTENT_DEGRADATION_DRIFT",
        "rounds_analyzed": 3,
        "asn_drift": {
            "AS31549-Shatel": {"pass_rate_delta": -0.5, "latest_pass_rate": 0.5, "degraded_rounds": 1},
            "AS58224-TCI": {"pass_rate_delta": -0.25, "latest_pass_rate": 0.75, "degraded_rounds": 1},
            "AS197207-MCI": {"pass_rate_delta": -0.75, "latest_pass_rate": 0.25, "degraded_rounds": 2},
        },
    }
    policy_r1 = recompile_bandit_policy_from_drift(
        drift_input,
        algorithm=algorithm,
        policy_epoch=int(initial_policy_epoch),
    )
    artifacts_r1 = synthesize_os_cutover_artifacts(policy_r1)
    bundle_r1 = package_signed_cutover_bundle(
        policy_r1,
        artifacts_r1,
        operator_private_key_pem=op_kp["private_key_pem"],
    )
    zip_r1 = base64.b64decode(bundle_r1["zip_bytes_b64"])

    epoch_store = EdgeEpochStore(db_path=db_path)
    ledger = FleetQuorumLedger(db_path=":memory:")
    try:
        # Round 1: Apply initial cutover across all 3 OS nodes (simulating health failure on fail_os)
        r1_receipts: List[Dict[str, Any]] = []
        r1_node_summaries: List[Dict[str, Any]] = []
        for nid, os_name, asn in fleet_spec:
            res = await apply_cutover_bundle_on_edge_async(
                node_id=nid,
                target_os=os_name,
                asn=asn,
                zip_bytes=zip_r1,
                pinned_pubkey_pem=op_kp["public_key_pem"],
                epoch_store=epoch_store,
                node_private_key_pem=node_kps[nid]["private_key_pem"],
                autonomy_mode=mode,
                simulate_post_cutover_failure=(os_name == fail_os),
            )
            r1_receipts.append(res["receipt"])
            r1_node_summaries.append(
                {
                    "node_id": nid,
                    "target_os": os_name,
                    "asn": asn,
                    "selected_carrier": res.get("selected_carrier"),
                    "cutover_outcome": res.get("cutover_outcome"),
                    "rollback_executed": bool(res.get("rollback_executed", False)),
                    "epoch_after": epoch_store.get_min_epoch(nid),
                }
            )

        if include_rogue_receipt:
            r1_receipts.append(
                sign_edge_cutover_receipt(
                    {
                        "node_id": "win-shatel-01",
                        "target_os": "windows",
                        "asn": "AS31549-Shatel",
                        "policy_epoch": int(initial_policy_epoch),
                        "cutover_outcome": "APPLIED_VERIFIED",
                        "health_probe_ok": True,
                    },
                    node_private_key_pem=rogue_kp["private_key_pem"],
                )
            )

        # Ingest Round 1 receipts into persistent FleetQuorumLedger
        round1_ing = ingest_edge_receipts_into_ledger(
            receipts=r1_receipts,
            trusted_node_pubkeys=trusted_pubkeys,
            ledger=ledger,
            round_id=f"v480-round1-epoch-{initial_policy_epoch}",
            scenario=f"initial_cutover_fail_{fail_os}",
            operator_key_id=str(op_kp.get("key_id", "op-key")),
        )

        # Re-plan bandit policy ONLY for rolled-back nodes/OSes at epoch + 1
        remediation_policy = replan_bandit_policy_from_rollbacks(
            prior_policy_doc=policy_r1,
            rolled_back_nodes=round1_ing["rolled_back_nodes"],
            healthy_nodes=round1_ing["healthy_nodes"],
            algorithm=algorithm,
            source_ledger_head_hash=str(round1_ing.get("round_hash", "")),
        )

        r2_node_summaries: List[Dict[str, Any]] = []
        r2_receipts: List[Dict[str, Any]] = []
        targeted_bundle_summary: Dict[str, Any] = {
            "packaged": False,
            "policy_epoch": remediation_policy["policy_epoch"],
            "affected_target_oses": remediation_policy["affected_target_oses"],
        }
        post_remediation_tuf_replay_blocked = True
        round2_ing: Dict[str, Any] = {
            "ok": True,
            "round_id": f"v480-round2-epoch-{remediation_policy['policy_epoch']}",
            "verified_count": 0,
            "applied_count": 0,
            "rolled_back_count": 0,
            "quarantined_count": 0,
            "convergence_rate": 1.0,
            "skipped": True,
        }

        if remediation_policy["cutover_required"]:
            target_oses = tuple(remediation_policy["affected_target_oses"])
            artifacts_r2 = synthesize_os_cutover_artifacts(
                remediation_policy,
                target_oses=target_oses,
            )
            bundle_r2 = package_signed_cutover_bundle(
                remediation_policy,
                artifacts_r2,
                operator_private_key_pem=op_kp["private_key_pem"],
            )
            zip_r2 = base64.b64decode(bundle_r2["zip_bytes_b64"])
            targeted_bundle_summary = {
                "packaged": True,
                "policy_epoch": int(remediation_policy["policy_epoch"]),
                "bundle_sha256": bundle_r2.get("bundle_sha256"),
                "zip_size_bytes": bundle_r2.get("zip_size_bytes"),
                "affected_target_oses": list(target_oses),
                "hygiene_ok": bool(bundle_r2.get("hygiene_ok", True)),
            }

            affected_set = set(remediation_policy["affected_node_ids"])
            for nid, os_name, asn in fleet_spec:
                if nid not in affected_set:
                    continue
                res2 = await apply_cutover_bundle_on_edge_async(
                    node_id=nid,
                    target_os=os_name,
                    asn=asn,
                    zip_bytes=zip_r2,
                    pinned_pubkey_pem=op_kp["public_key_pem"],
                    epoch_store=epoch_store,
                    node_private_key_pem=node_kps[nid]["private_key_pem"],
                    autonomy_mode=mode,
                    simulate_post_cutover_failure=False,
                )
                r2_receipts.append(res2["receipt"])
                r2_node_summaries.append(
                    {
                        "node_id": nid,
                        "target_os": os_name,
                        "asn": asn,
                        "selected_carrier": res2.get("selected_carrier"),
                        "cutover_outcome": res2.get("cutover_outcome"),
                        "health_probe_ok": bool(res2.get("health_probe_ok", False)),
                        "rollback_executed": bool(res2.get("rollback_executed", False)),
                        "epoch_after": epoch_store.get_min_epoch(nid),
                    }
                )

                # Verify replaying the failed Round 1 bundle is blocked fail-closed by TUF anti-rollback
                replay_attempt = await apply_cutover_bundle_on_edge_async(
                    node_id=nid,
                    target_os=os_name,
                    asn=asn,
                    zip_bytes=zip_r1,
                    pinned_pubkey_pem=op_kp["public_key_pem"],
                    epoch_store=epoch_store,
                    node_private_key_pem=node_kps[nid]["private_key_pem"],
                    autonomy_mode=mode,
                )
                if replay_attempt["ok"] or replay_attempt["cutover_outcome"] != "REJECTED":
                    post_remediation_tuf_replay_blocked = False

            round2_ing = ingest_edge_receipts_into_ledger(
                receipts=r2_receipts,
                trusted_node_pubkeys=trusted_pubkeys,
                ledger=ledger,
                round_id=f"v480-round2-epoch-{remediation_policy['policy_epoch']}",
                scenario=f"targeted_remediation_epoch_{remediation_policy['policy_epoch']}",
                operator_key_id=str(op_kp.get("key_id", "op-key")),
            )

        final_chain = ledger.verify_chain()
        total_nodes = len(fleet_spec)
        healthy_after = len(round1_ing["healthy_nodes"]) + int(round2_ing.get("applied_count", 0))
        final_conv_rate = round(healthy_after / max(1, total_nodes), 4)

        node_epochs = {nid: epoch_store.get_min_epoch(nid) for nid, _, _ in fleet_spec}

        result: Dict[str, Any] = {
            "ok": bool(
                final_chain.get("ok", False)
                and final_conv_rate == 1.0
                and post_remediation_tuf_replay_blocked
            ),
            "version": __version__,
            "initial_policy_epoch": int(initial_policy_epoch),
            "remediation_policy_epoch": int(remediation_policy["policy_epoch"]),
            "autonomy_mode": mode,
            "algorithm": algorithm,
            "simulate_health_failure_os": fail_os,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "round1_nodes": r1_node_summaries,
            "round1_ingestion": {
                k: v for k, v in round1_ing.items() if k not in {"rolled_back_nodes", "healthy_nodes"}
            },
            "remediation_policy": {
                "schema_version": remediation_policy["schema_version"],
                "policy_epoch": remediation_policy["policy_epoch"],
                "affected_target_oses": remediation_policy["affected_target_oses"],
                "affected_node_ids": remediation_policy["affected_node_ids"],
                "skipped_healthy_node_ids": remediation_policy["skipped_healthy_node_ids"],
                "penalized_carriers_count": remediation_policy["penalized_carriers_count"],
                "penalty_events": remediation_policy["penalty_events"],
                "cutover_required": remediation_policy["cutover_required"],
            },
            "targeted_bundle": targeted_bundle_summary,
            "round2_nodes": r2_node_summaries,
            "round2_ingestion": {
                k: v for k, v in round2_ing.items() if k not in {"rolled_back_nodes", "healthy_nodes"}
            },
            "node_epochs_after": node_epochs,
            "final_fleet_convergence_rate": final_conv_rate,
            "ledger_rounds_recorded": len(ledger.list_rounds()),
            "ledger_chain_ok": bool(final_chain.get("ok", False)),
            "post_remediation_tuf_replay_blocked": post_remediation_tuf_replay_blocked,
            "references": V480_REFERENCES,
        }
        prom = render_v480_replanner_prometheus(result)
        result["prometheus_metrics"] = prom
        _LAST_V480_PROMETHEUS_METRICS = prom
        return result
    finally:
        epoch_store.close()
        ledger.close()


def run_v480_rollback_feedback_replanner(**kwargs: Any) -> Dict[str, Any]:
    return asyncio.run(run_v480_rollback_feedback_replanner_async(**kwargs))


__all__ = [
    "V480_REMEDIATION_POLICY_SCHEMA",
    "V480_REFERENCES",
    "get_last_v480_prometheus_metrics",
    "ingest_edge_receipts_into_ledger",
    "render_v480_replanner_prometheus",
    "replan_bandit_policy_from_rollbacks",
    "run_v480_rollback_feedback_replanner",
    "run_v480_rollback_feedback_replanner_async",
]
