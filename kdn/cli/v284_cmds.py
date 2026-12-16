"""
Project KDN v2.84.0 — Modular CLI Commands (`kdn.cli.v284_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 108):
  108. `kdn xhttp-xmux-audit` — Audit Xray-core v26.10+ XHTTP v2
       `downloadSettings`, `xmux` pool bounds, and `xPaddingObfsMode` /
       `uplinkDataPlacement` 431 safety with live loopback stall-recovery gates.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v284_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v284_registered", False):
        return

    @cli_group.command("xhttp-xmux-audit")
    @click.option(
        "--scenario",
        type=click.Choice(
            [
                "iran-cdn-asymmetric-split",
                "iran-dpi-xmux-stall-recovery",
                "cdn-header-limit-431-gate",
            ]
        ),
        default="iran-cdn-asymmetric-split",
    )
    @click.option("--uplink-host", type=str, default="up.cdn-edge.example")
    @click.option("--downlink-host", type=str, default="dl.cdn-edge.example")
    @click.option("--path", type=str, default="/api/v2/assets")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    def xhttp_xmux_audit_cmd(
        scenario: str,
        uplink_host: str,
        downlink_host: str,
        path: str,
        target_os: str,
    ) -> None:
        """Audit XHTTP v2 downloadSettings, XMUX pool bounds & live stall-recovery gates."""
        from ..carriers.xhttp_xmux_auditor import verify_xhttp_xmux

        res = verify_xhttp_xmux(
            scenario=scenario,
            uplink_host=uplink_host,
            downlink_host=downlink_host,
            path=path,
            target_os=target_os,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v284_registered = True


__all__ = ["register_v284_commands"]
