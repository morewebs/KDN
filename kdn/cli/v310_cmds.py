"""
Project KDN v3.1.0 — Modular CLI Commands (`kdn.cli.v310_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 125):
  125. `kdn v310-attestation-pack` — Build and offline-verify an Ed25519-signed
       Grand Blackout Readiness Attestation & Supply-Chain Anti-Trojan bundle.
"""

from __future__ import annotations

import json
from typing import Any, Optional

import click


def register_v310_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v310_registered", False):
        return

    @cli_group.command("v310-attestation-pack")
    @click.option(
        "--profile",
        type=click.Choice(
            [
                "iran-nin-tiered-failover",
                "total-blackout-survival-stack",
                "enterprise-multi-carrier-go-nogo",
            ]
        ),
        default="iran-nin-tiered-failover",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--out-zip", type=str, default=None, help="Optional output path for the signed .zip bundle.")
    @click.option(
        "--operator-seed",
        type=str,
        default="kdn-v310-ed25519-operator-attestation-seed",
        help="Deterministic seed for Ed25519 operator keypair derivation.",
    )
    def v310_attestation_pack_cmd(
        profile: str,
        target_os: str,
        out_zip: Optional[str],
        operator_seed: str,
    ) -> None:
        """Build & offline-verify an Ed25519-signed v3.1.0 blackout attestation bundle."""
        from ..probe.v310_attestation_packager import build_and_verify_v310_attestation_bundle

        res = build_and_verify_v310_attestation_bundle(
            profile=profile,
            target_os=target_os,
            operator_seed=operator_seed,
            out_zip_path=out_zip,
            run_tamper_selftest=True,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v310_registered = True


__all__ = ["register_v310_commands"]
