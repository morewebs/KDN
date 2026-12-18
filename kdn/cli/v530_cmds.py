"""
Project KDN v5.3.0 — Modular CLI Commands (`kdn.cli.v530_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 147):
  147. `kdn v530-hardware-signer-attestation` — Run a hardware-backed
       split-custody M-of-N Ed25519 co-signing ceremony across Windows TPM 2.0,
       Linux YubiKey PIV, and Rooted Android (`su`) StrongBox with 5 fail-closed
       hardware-attestation proofs.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v530_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v530_registered", False):
        return

    @cli_group.command("v530-hardware-signer-attestation")
    @click.option("--threshold", type=int, default=2)
    @click.option("--total-operators", type=int, default=3)
    @click.option("--simulate-optical-jam/--no-optical-jam", default=False)
    @click.option("--optical-drop-rate", type=float, default=0.2)
    @click.option(
        "--acoustic-profile",
        type=click.Choice(["audible", "ultrasound"]),
        default="audible",
    )
    @click.option("--require-yubikey-touch/--no-yubikey-touch", default=True)
    @click.option("--allow-rooted-unlocked-bootloader/--strict-locked-bootloader", default=True)
    def v530_hardware_signer_attestation_cmd(
        threshold: int,
        total_operators: int,
        simulate_optical_jam: bool,
        optical_drop_rate: float,
        acoustic_profile: str,
        require_yubikey_touch: bool,
        allow_rooted_unlocked_bootloader: bool,
    ) -> None:
        """Run v5.3.0 hardware-backed split-custody co-signing ceremony & attestation verifier."""
        from ..router.v530_hardware_signer_attestation import run_v530_hardware_signer_attestation

        res = run_v530_hardware_signer_attestation(
            threshold=threshold,
            total_operators=total_operators,
            simulate_optical_jam=simulate_optical_jam,
            optical_drop_rate=optical_drop_rate,
            acoustic_profile=acoustic_profile,
            require_yubikey_touch=require_yubikey_touch,
            allow_rooted_unlocked_bootloader=allow_rooted_unlocked_bootloader,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v530_registered = True


__all__ = ["register_v530_commands"]
