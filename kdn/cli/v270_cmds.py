"""
Project KDN v2.70.0 — Modular CLI Commands (`kdn.cli.v270_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 94):
  94. `kdn oob-bootstrap-audit` — Audit Fountain QR drop resilience, Acoustic
      FSK WAV CRC-8 round-trip, LAN UDP X25519 + SAS rendezvous, and
      subscription-sync sinkhole/HMAC-SHA256 OOB envelope integrity offline.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v270_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v270_registered", False):
        return

    @cli_group.command("oob-bootstrap-audit")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
        help="Acoustic FSK modem band profile",
    )
    @click.option(
        "--qr-drop-rate",
        type=float,
        default=0.25,
        help="Simulated Fountain QR droplet loss rate (0.0–0.5)",
    )
    @click.option(
        "--subscription-profile",
        type=str,
        default="iran-blackout-resilient",
        help="Subscription sync profile to audit",
    )
    def oob_bootstrap_audit_cmd(
        target_os: str,
        acoustic_profile: str,
        qr_drop_rate: float,
        subscription_profile: str,
    ) -> None:
        """Audit OOB Bootstrap & Air-Gapped Rendezvous Integrity offline."""
        from ..carriers.oob_bootstrap_auditor import audit_oob_bootstrap_suite

        res = audit_oob_bootstrap_suite(
            target_os=target_os,
            acoustic_profile=acoustic_profile,
            qr_drop_rate=qr_drop_rate,
            subscription_profile=subscription_profile,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v270_registered = True


__all__ = ["register_v270_commands"]
