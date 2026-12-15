"""
Project KDN v2.64.0 — Modular CLI Commands (`kdn.cli.v264_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 88):
  88. `kdn windivert-audit` — Audit Windows WinDivert filter safety,
      IPv4/TCP packet-splitting checksums, sequence contiguity, and
      mid-SNI fragmentation across all 4 WinDivert modes.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v264_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v264_registered", False):
        return

    @cli_group.command("windivert-audit")
    @click.option("--target-sni", type=str, default="api.github.com", help="Censored SNI hostname to test mid-SNI splitting")
    @click.option("--decoy-sni", type=str, default="cdn.aparat.com", help="Domestic whitelisted decoy SNI hostname")
    @click.option("--ports", type=str, default="443,8443,2053", help="Comma-separated TCP destination ports")
    @click.option("--fake-ttl", type=int, default=3, help="Low-TTL decoy hop limit")
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="windows")
    def windivert_audit_cmd(
        target_sni: str,
        decoy_sni: str,
        ports: str,
        fake_ttl: int,
        target_os: str,
    ) -> None:
        """Audit Windows WinDivert desync filters & IPv4/TCP packet-split integrity."""
        from ..evasion.windivert_auditor import audit_windivert_profile_suite

        port_tuple = tuple(int(p.strip()) for p in ports.split(",") if p.strip())
        res = audit_windivert_profile_suite(
            target_sni=target_sni,
            decoy_sni=decoy_sni,
            target_ports=port_tuple,
            fake_ttl=fake_ttl,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v264_registered = True


__all__ = ["register_v264_commands"]
