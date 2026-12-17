"""
Project KDN v2.99.0 — Modular CLI Commands (`kdn.cli.v299_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 123):
  123. `kdn cdn-fronting-worker-audit` — Audit & harden Cloudflare Workers,
       Azure Front Door, and Fastly domain-fronting WS tunnels.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v299_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v299_registered", False):
        return

    @cli_group.command("cdn-fronting-worker-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "cloudflare-worker-ws-custom-domain-hardening",
                "azure-front-door-sni-parity-hardening",
                "fastly-domain-fronting-ws-stealth",
            ]
        ),
        default="cloudflare-worker-ws-custom-domain-hardening",
    )
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def cdn_fronting_worker_audit_cmd(scenario: str, target_os: str) -> None:
        """Audit & harden Cloudflare Workers, Azure Front Door, and Fastly WS tunnels."""
        from ..carriers.cdn_fronting_worker_auditor import verify_cdn_fronting_audit

        res = verify_cdn_fronting_audit(scenario=scenario, target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v299_registered = True


__all__ = ["register_v299_commands"]
