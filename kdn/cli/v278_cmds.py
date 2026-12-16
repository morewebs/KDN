"""
Project KDN v2.78.0 — Modular CLI Commands (`kdn.cli.v278_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 102):
  102. `kdn master-readiness-audit` — Offline Unified Blackout Readiness &
       Master Compliance Rollup Auditor aggregating 6 offline security &
       transport pillars into a single deterministic 0–100 Go/No-Go verdict
       and Markdown pre-deployment checklist.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v278_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v278_registered", False):
        return

    @cli_group.command("master-readiness-audit")
    @click.option(
        "--target-os",
        type=click.Choice(["windows", "linux", "android-root"]),
        default="linux",
    )
    @click.option("--traffic-profile", type=str, default="aparat_hls_video")
    @click.option("--dpi-scenario", type=str, default="mci-rst-injection")
    @click.option("--cdn-scenario", type=str, default="iran-nov2026-cf-throttle")
    @click.option("--block-dot-853/--allow-dot-853", default=True)
    @click.option("--block-webrtc-stun/--allow-webrtc-stun", default=True)
    @click.option("--min-go-score", type=float, default=90.0)
    @click.option("--markdown", is_flag=True, default=False, help="Output Markdown checklist instead of JSON.")
    def master_readiness_audit_cmd(
        target_os: str,
        traffic_profile: str,
        dpi_scenario: str,
        cdn_scenario: str,
        block_dot_853: bool,
        block_webrtc_stun: bool,
        min_go_score: float,
        markdown: bool,
    ) -> None:
        """Run the 6-pillar Offline Unified Blackout Readiness & Master Compliance Rollup."""
        from ..probe.master_readiness_auditor import audit_master_readiness

        res = audit_master_readiness(
            target_os=target_os,
            traffic_profile=traffic_profile,
            dpi_scenario=dpi_scenario,
            cdn_scenario=cdn_scenario,
            block_dot_853=block_dot_853,
            block_webrtc_stun=block_webrtc_stun,
            min_go_score=min_go_score,
        )
        if markdown:
            click.echo(res["markdown_report"])
        else:
            click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v278_registered = True


__all__ = ["register_v278_commands"]
