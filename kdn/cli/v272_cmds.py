"""
Project KDN v2.72.0 — Modular CLI Commands (`kdn.cli.v272_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 96):
  96. `kdn chaos-sla-audit` — Offline Censorship Chaos & Multi-Fault Resilience
      SLA Auditor covering chaos MTTR/SLA, fail-closed fault injection, alert-storm
      triage correlation, HMAC-SHA256 playbook tamper rejection, graduated autonomy
      guardrails, and Windows/Linux/Rooted Android rollback parity.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v272_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v272_registered", False):
        return

    @cli_group.command("chaos-sla-audit")
    @click.option(
        "--suite",
        type=click.Choice([
            "iran-2026-stealth-blackout",
            "total-dpi-protocol-sabotage",
            "mobile-android-root-blackout",
            "full-stack-ci-regression",
            "asymmetric-cdn-and-tls-in-tls-dpi",
            "active-probe-and-tls-downgrade-shadowtls",
            "dns-only-rr-block-and-udp53-blackout",
        ]),
        default="iran-2026-stealth-blackout",
        help="Chaos harness suite to audit",
    )
    @click.option(
        "--triage-preset",
        type=click.Choice([
            "iran-nin-2026-escalation",
            "cellular-udp-throttle-storm",
            "multi-vector-dpi-middlebox",
            "regional-isp-sni-whitelist-lockdown",
            "asymmetric-cdn-upload-throttle-and-tls-dpi",
            "active-probe-tls-downgrade-mitm",
            "dns-only-rr-block-and-udp53-blackout",
        ]),
        default="iran-nin-2026-escalation",
        help="Incident triage preset to correlate and audit",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--sla-min-score",
        type=float,
        default=90.0,
        help="Minimum chaos resilience SLA score (10-100)",
    )
    @click.option(
        "--max-mttr-ms",
        type=float,
        default=15000.0,
        help="Maximum allowed chaos MTTR in milliseconds",
    )
    def chaos_sla_audit_cmd(
        suite: str,
        triage_preset: str,
        target_os: str,
        sla_min_score: float,
        max_mttr_ms: float,
    ) -> None:
        """Audit Censorship Chaos SLA, Fault-Injection Gate & Triage Playbook Security offline."""
        from ..probe.chaos_sla_auditor import audit_chaos_sla_suite

        res = audit_chaos_sla_suite(
            suite=suite,
            triage_preset=triage_preset,
            target_os=target_os,
            sla_min_score=sla_min_score,
            max_mttr_ms=max_mttr_ms,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v272_registered = True


__all__ = ["register_v272_commands"]
