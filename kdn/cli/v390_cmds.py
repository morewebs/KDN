"""
Project KDN v3.9.0 — Modular CLI Commands (`kdn.cli.v390_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 133):
  133. `kdn v390-windivert-desync-pack` — Audit Windows 11 HVCI/ARM64/signing
       readiness, simulate stateless+stateful DPI desync, and package a verified
       cross-platform WinDivert 2.2 / nftables / Rooted Android bundle.
"""

from __future__ import annotations

import json
from typing import Any, Optional

import click


def register_v390_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v390_registered", False):
        return

    @cli_group.command("v390-windivert-desync-pack")
    @click.option(
        "--profile",
        type=click.Choice(
            [
                "pq-clienthello-multisplit",
                "stateful-dpi-fake-autottl",
                "wrong-seq-disorder",
                "tls-record-frag-padding",
                "quic-udp443-fake-initial",
                "iran-nin-whitelisted-hybrid",
            ]
        ),
        default="pq-clienthello-multisplit",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="windows",
    )
    @click.option("--decoy-sni", type=str, default="www.microsoft.com")
    @click.option("--blocked-sni", type=str, default="discord.com")
    @click.option("--arch", type=click.Choice(["x64", "x86", "arm64"]), default="x64")
    @click.option("--out-zip", type=str, default=None)
    @click.option("--dpi-sim/--no-dpi-sim", default=True)
    def v390_windivert_desync_pack_cmd(
        profile: str,
        target_os: str,
        decoy_sni: str,
        blocked_sni: str,
        arch: str,
        out_zip: Optional[str],
        dpi_sim: bool,
    ) -> None:
        """Package & verify Windows WinDivert 2.2 + Linux/Android DPI desync bundle."""
        from ..platforms.v390_windivert_desync_packager import (
            run_v390_windivert_desync_pack,
        )

        res = run_v390_windivert_desync_pack(
            profile=profile,
            target_os=target_os,
            decoy_sni=decoy_sni,
            blocked_sni=blocked_sni,
            host={"arch": arch},
            out_zip_path=out_zip,
            run_dpi_simulation=dpi_sim,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v390_registered = True


__all__ = ["register_v390_commands"]
