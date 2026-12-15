"""
Project KDN v2.61.0 — Modular CLI Commands (`kdn.cli.v261_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 85):
  85. `kdn dns-profile` — Score, quarantine poisoned sinkholes, and compile a
      weighted Chinvat / VayDNS blackout resolver multiplex pool.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import click


def register_v261_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v261_registered", False):
        return

    @cli_group.command("dns-profile")
    @click.option("--sample-demo", is_flag=True, default=False, help="Run deterministic 5-resolver blackout demo")
    @click.option(
        "--samples-json",
        type=click.Path(exists=True, dir_okay=False),
        default=None,
        help="Path to JSON array of resolver probe samples",
    )
    @click.option("--max-primary-pool", type=int, default=3, help="Maximum resolvers in weighted multiplex pool")
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
    def dns_profile_cmd(
        sample_demo: bool,
        samples_json: Optional[str],
        max_primary_pool: int,
        target_os: str,
    ) -> None:
        """Profile & rank Chinvat / VayDNS blackout DNS resolvers and quarantine poisoned endpoints."""
        from ..probe.dns_resolver_profiler import (
            build_sample_blackout_resolver_fleet,
            parse_resolver_samples_payload,
            profile_dns_resolver_fleet,
        )

        if sample_demo or not samples_json:
            samples = build_sample_blackout_resolver_fleet()
            evidence_type = "loopback_resolver_simulation"
        else:
            raw = json.loads(Path(samples_json).read_text(encoding="utf-8"))
            samples = parse_resolver_samples_payload(raw)
            evidence_type = "live_isp_measurement"

        res = profile_dns_resolver_fleet(
            samples,
            evidence_type=evidence_type,
            target_os=target_os,
            max_primary_pool=max_primary_pool,
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v261_registered = True


__all__ = ["register_v261_commands"]
