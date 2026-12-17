"""
Project KDN v4.4.0 — Modular CLI Commands (`kdn.cli.v440_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 138):
  138. `kdn v440-fleet-ledger-airgap` — Run multi-host Ed25519 drill-ledger
       fleet aggregation, air-gap Fountain-QR / Acoustic-FSK sync, and
       autonomous degraded-node remediation.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v440_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v440_registered", False):
        return

    @cli_group.command("v440-fleet-ledger-airgap")
    @click.option(
        "--backend",
        type=click.Choice(["ollama", "vllm", "llamacpp"]),
        default="ollama",
    )
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-phased-nin-blackout-drill",
                "russia-tspu-pq-dpi-drill",
                "cellular-udp-throttle-sni-lockdown-drill",
                "total-rf-airgap-mesh-drill",
            ]
        ),
        default="iran-phased-nin-blackout-drill",
    )
    @click.option(
        "--airgap-channel",
        type=click.Choice(["both", "fountain-qr", "acoustic-fsk"]),
        default="both",
    )
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option("--drop-rate", type=float, default=0.25)
    @click.option("--noise-stddev", type=float, default=0.04)
    @click.option("--include-rogue-node/--no-rogue-node", default=True)
    @click.option("--include-degraded-node/--no-degraded-node", default=True)
    @click.option("--auto-remediate/--no-auto-remediate", default=True)
    def v440_fleet_ledger_airgap_cmd(
        backend: str,
        scenario: str,
        airgap_channel: str,
        acoustic_profile: str,
        drop_rate: float,
        noise_stddev: float,
        include_rogue_node: bool,
        include_degraded_node: bool,
        auto_remediate: bool,
    ) -> None:
        """Run v4.4.0 multi-host Ed25519 fleet ledger aggregator, air-gap sync & remediation."""
        from ..mcp.v440_fleet_ledger_airgap_remediator import run_v440_fleet_ledger_airgap

        res = run_v440_fleet_ledger_airgap(
            backend=backend,
            scenario=scenario,
            airgap_channel=airgap_channel,
            acoustic_profile=acoustic_profile,
            drop_rate=drop_rate,
            noise_stddev=noise_stddev,
            include_rogue_node=include_rogue_node,
            include_degraded_node=include_degraded_node,
            auto_remediate=auto_remediate,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v440_registered = True


__all__ = ["register_v440_commands"]
