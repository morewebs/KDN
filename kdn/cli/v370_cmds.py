"""
Project KDN v3.7.0 — Modular CLI Commands (`kdn.cli.v370_cmds`)
===============================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 131):
  131. `kdn v370-canary-fleet-telemetry` — Aggregate privacy-sanitized
       cross-platform watchdog canary telemetry, compute cross-ASN blackout
       quorum severity, and export Prometheus 0.0.4 / OTLP JSON metrics.
"""

from __future__ import annotations

import json
from typing import Any

import click


def register_v370_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v370_registered", False):
        return

    @cli_group.command("v370-canary-fleet-telemetry")
    @click.option(
        "--profile",
        type=click.Choice(
            [
                "iran-multi-asn-cascade",
                "localized-mobile-evening-throttle",
                "nominal-baseline",
            ]
        ),
        default="iran-multi-asn-cascade",
    )
    @click.option("--quorum-threshold", type=float, default=0.5)
    @click.option("--battery-alert-pct", type=int, default=20)
    @click.option("--live-probe/--no-live-probe", default=True)
    @click.option("--prometheus-only", is_flag=True, default=False)
    def v370_canary_fleet_telemetry_cmd(
        profile: str,
        quorum_threshold: float,
        battery_alert_pct: int,
        live_probe: bool,
        prometheus_only: bool,
    ) -> None:
        """Aggregate cross-platform canary fleet telemetry & export Prometheus/OTLP alerts."""
        from ..gui.v370_canary_fleet_telemetry import (
            run_v370_canary_fleet_telemetry,
        )

        res = run_v370_canary_fleet_telemetry(
            profile=profile,
            quorum_threshold=quorum_threshold,
            battery_alert_pct=battery_alert_pct,
            run_live_canary_probe=live_probe,
        )
        if prometheus_only:
            click.echo(res["prometheus_metrics_text"], nl=False)
        else:
            click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v370_registered = True


__all__ = ["register_v370_commands"]
