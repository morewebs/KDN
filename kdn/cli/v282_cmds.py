"""
Project KDN v2.82.0 — Modular CLI Commands (`kdn.cli.v282_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 106):
  106. `kdn vless-pq-verify` — Verify VLESS Native Post-Quantum Encryption
       (`mlkem768x25519plus`), ML-DSA-65 server handshake auth, loopback
       downgrade/tamper rejection, and Xray/sing-box/Mihomo & 3-OS bundles.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v282_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v282_registered", False):
        return

    @cli_group.command("vless-pq-verify")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "cdn-xhttp-e2e-pq",
                "reality-mldsa65-strict",
                "relay-chain-2hop-pq",
            ]
        ),
        default="cdn-xhttp-e2e-pq",
    )
    @click.option("--sni", type=str, default="www.microsoft.com")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def vless_pq_verify_cmd(scenario: str, sni: str, target_os: str) -> None:
        """Verify VLESS mlkem768x25519plus & ML-DSA-65 handshake and downgrade protection."""
        from ..carriers.vless_pq_encryption import verify_vless_pq_handshake

        res = verify_vless_pq_handshake(
            scenario=scenario,
            sni=sni,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v282_registered = True


__all__ = ["register_v282_commands"]
