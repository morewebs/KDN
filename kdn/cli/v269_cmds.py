"""
Project KDN v2.69.0 — Modular CLI Commands (`kdn.cli.v269_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 93):
  93. `kdn split-ruleset-audit` — Audit per-app split-tunnel compilation parity,
      6-flow domestic/tunnel/sinkhole verdicts, GeoIP/GeoSite bundle hygiene,
      and HMAC-SHA256 OOB SMS delta integrity offline.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v269_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v269_registered", False):
        return

    @cli_group.command("split-ruleset-audit")
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
    @click.option(
        "--scenario",
        type=click.Choice([
            "iran-nin-banking-direct",
            "android-root-per-uid-tproxy",
            "linux-cgroupv2-split",
            "windows-process-strict-tunnel",
        ]),
        default="iran-nin-banking-direct",
        help="Split-tunnel scenario to audit",
    )
    @click.option("--profile", type=str, default="iran-nin-full", help="GeoIP/GeoSite ruleset profile")
    def split_ruleset_audit_cmd(
        target_os: str,
        scenario: str,
        profile: str,
    ) -> None:
        """Audit Per-App Split-Tunnel & GeoIP/GeoSite Rule-Set Parity offline."""
        from ..router.split_ruleset_auditor import audit_split_ruleset_suite

        res = audit_split_ruleset_suite(
            target_os=target_os,
            scenario=scenario,
            profile=profile,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v269_registered = True


__all__ = ["register_v269_commands"]
