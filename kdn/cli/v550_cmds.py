"""
Project KDN v5.5.0 — Modular CLI Commands (`kdn.cli.v550_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 149):
  149. `kdn v550-operator-kit-importer` — Air-gap import an epoch-stamped
       Ed25519 Operator Kit, bind 3-OS hardware-attested operators into a
       hash-chained SQLite WAL quorum roster, and verify 5 fail-closed gates.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v550_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v550_registered", False):
        return

    @cli_group.command("v550-operator-kit-importer")
    @click.option("--kit-epoch", type=int, default=2)
    @click.option("--simulate-optical-jam/--no-optical-jam", default=False)
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option("--threshold", type=int, default=2)
    def v550_operator_kit_importer_cmd(
        kit_epoch: int,
        simulate_optical_jam: bool,
        acoustic_profile: str,
        threshold: int,
    ) -> None:
        """Run v5.5.0 air-gap operator kit importer & hardware enrollment synchronizer."""
        from ..router.v550_operator_kit_importer import run_v550_operator_kit_importer

        res = run_v550_operator_kit_importer(
            kit_epoch=kit_epoch,
            simulate_optical_jam=simulate_optical_jam,
            acoustic_profile=acoustic_profile,
            threshold=threshold,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v550_registered = True


__all__ = ["register_v550_commands"]
