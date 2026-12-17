"""
Project KDN v3.3.0 — Modular CLI Commands (`kdn.cli.v330_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 127):
  127. `kdn v330-ab-port-prefix` — Run a BeePass-style live loopback A/B
       port and obfuscation-prefix censorship experiment with Outline <=16B
       safety checks and OS deployment synthesis.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v330_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v330_registered", False):
        return

    @cli_group.command("v330-ab-port-prefix")
    @click.option(
        "--regime",
        type=click.Choice(
            [
                "iran-protocol-whitelist-2026",
                "iran-border-node-port-throttle",
                "russia-tspu-entropy-prefix-filter",
            ]
        ),
        default="iran-protocol-whitelist-2026",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--trials", type=int, default=4)
    def v330_ab_port_prefix_cmd(
        regime: str,
        target_os: str,
        trials: int,
    ) -> None:
        """Run BeePass-style live A/B Port & Obfuscation-Prefix censorship prober."""
        from ..probe.v330_ab_port_prefix_prober import (
            run_v330_ab_port_prefix_prober,
        )

        res = run_v330_ab_port_prefix_prober(
            regime=regime,
            target_os=target_os,
            trials_per_arm=trials,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v330_registered = True


__all__ = ["register_v330_commands"]
