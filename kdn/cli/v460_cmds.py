"""
Project KDN v4.6.0 — Modular CLI Commands (`kdn.cli.v460_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 140):
  140. `kdn v460-drift-bandit-cutover` — Run drift-triggered bandit policy
       re-compilation, Windows/Linux/Rooted-Android cutover packaging,
       TUF anti-rollback Ed25519 verification, and Fountain-QR propagation.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v460_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v460_registered", False):
        return

    @cli_group.command("v460-drift-bandit-cutover")
    @click.option(
        "--algorithm",
        type=click.Choice(["discounted_thompson", "discounted_ucb1"]),
        default="discounted_thompson",
    )
    @click.option("--discount-gamma", type=float, default=0.90)
    @click.option("--rounds", type=int, default=3)
    @click.option("--policy-epoch", type=int, default=2)
    @click.option("--simulate-asn-drift/--no-asn-drift", default=True)
    @click.option("--airgap-drop-rate", type=float, default=0.20)
    def v460_drift_bandit_cutover_cmd(
        algorithm: str,
        discount_gamma: float,
        rounds: int,
        policy_epoch: int,
        simulate_asn_drift: bool,
        airgap_drop_rate: float,
    ) -> None:
        """Run v4.6.0 drift-triggered bandit policy re-compiler & air-gapped cutover packager."""
        from ..router.v460_drift_bandit_cutover import run_v460_drift_bandit_cutover

        res = run_v460_drift_bandit_cutover(
            algorithm=algorithm,
            discount_gamma=discount_gamma,
            rounds=rounds,
            policy_epoch=policy_epoch,
            simulate_asn_drift=simulate_asn_drift,
            airgap_drop_rate=airgap_drop_rate,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v460_registered = True


__all__ = ["register_v460_commands"]
