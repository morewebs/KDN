"""
Project KDN v3.8.0 — Modular CLI Commands (`kdn.cli.v380_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 132):
  132. `kdn v380-crosscore-reality-interop` — Synthesize and bidirectionally
       verify Xray-core 26.10+ & sing-box 1.14+ VLESS REALITY + Hysteria2
       server/client configs with X25519 keypair and schema drift auditing.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v380_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v380_registered", False):
        return

    @cli_group.command("v380-crosscore-reality-interop")
    @click.option(
        "--mode",
        type=click.Choice(
            [
                "xray-server-to-singbox-client",
                "singbox-server-to-xray-client",
                "dual-core-fleet-bundle",
            ]
        ),
        default="xray-server-to-singbox-client",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--sni", type=str, default="www.microsoft.com")
    @click.option("--server-host", type=str, default="203.0.113.10")
    @click.option("--loopback-gate/--no-loopback-gate", default=True)
    def v380_crosscore_reality_interop_cmd(
        mode: str,
        target_os: str,
        sni: str,
        server_host: str,
        loopback_gate: bool,
    ) -> None:
        """Verify Xray-core 26.10+ <-> sing-box 1.14+ VLESS REALITY + Hysteria2 interop."""
        from ..carriers.v380_crosscore_reality_interop import (
            run_v380_crosscore_reality_interop,
        )

        res = run_v380_crosscore_reality_interop(
            mode=mode,
            target_os=target_os,
            sni=sni,
            server_host=server_host,
            run_loopback_gate=loopback_gate,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v380_registered = True


__all__ = ["register_v380_commands"]
