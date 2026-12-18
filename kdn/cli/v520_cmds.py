"""
Project KDN v5.2.0 — Modular CLI Commands (`kdn.cli.v520_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 146):
  146. `kdn v520-airgap-cosigning-ceremony` — Run an air-gapped split-custody
       M-of-N Ed25519 co-signing ceremony across isolated Windows, Linux, and
       Rooted Android (`su`) hosts with Fountain-QR / Acoustic-FSK partial-receipt
       transport and 5 fail-closed adversarial proofs.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v520_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v520_registered", False):
        return

    @cli_group.command("v520-airgap-cosigning-ceremony")
    @click.option("--threshold", type=int, default=2)
    @click.option("--total-operators", type=int, default=3)
    @click.option("--simulate-optical-jam/--no-optical-jam", default=False)
    @click.option("--optical-drop-rate", type=float, default=0.2)
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option("--ceremony-ttl-seconds", type=int, default=3600)
    def v520_airgap_cosigning_ceremony_cmd(
        threshold: int,
        total_operators: int,
        simulate_optical_jam: bool,
        optical_drop_rate: float,
        acoustic_profile: str,
        ceremony_ttl_seconds: int,
    ) -> None:
        """Run v5.2.0 air-gapped split-custody M-of-N Ed25519 co-signing ceremony."""
        from ..router.v520_airgap_cosigning_ceremony import run_v520_airgap_cosigning_ceremony

        res = run_v520_airgap_cosigning_ceremony(
            threshold=threshold,
            total_operators=total_operators,
            simulate_optical_jam=simulate_optical_jam,
            optical_drop_rate=optical_drop_rate,
            acoustic_profile=acoustic_profile,
            ceremony_ttl_seconds=ceremony_ttl_seconds,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v520_registered = True


__all__ = ["register_v520_commands"]
