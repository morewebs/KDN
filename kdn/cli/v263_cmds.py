"""
Project KDN v2.63.0 — Modular CLI Commands (`kdn.cli.v263_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 87):
  87. `kdn telemetry-diff` — Diff pre- vs. post-outage Prometheus /metrics
      or incident snapshots and correlate alerts to degraded carriers.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import click


def register_v263_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v263_registered", False):
        return

    @cli_group.command("telemetry-diff")
    @click.option(
        "--preset",
        type=click.Choice([
            "iran-nin-2026-escalation",
            "cellular-udp-throttle-storm",
            "multi-vector-dpi-middlebox",
        ]),
        default="iran-nin-2026-escalation",
        help="Built-in incident preset when --baseline-file / --incident-file are omitted",
    )
    @click.option("--baseline-file", type=click.Path(exists=True, dir_okay=False), default=None, help="Path to pre-outage Prometheus .prom or JSON snapshot")
    @click.option("--incident-file", type=click.Path(exists=True, dir_okay=False), default=None, help="Path to post-outage Prometheus .prom or JSON snapshot")
    @click.option("--rtt-regression-pct", type=float, default=25.0, help="Moderate RTT regression threshold (%)")
    @click.option("--rtt-severe-pct", type=float, default=75.0, help="Severe RTT regression threshold (%)")
    @click.option("--target-os", type=click.Choice(["windows", "linux", "android-root"]), default="linux")
    def telemetry_diff_cmd(
        preset: str,
        baseline_file: Optional[str],
        incident_file: Optional[str],
        rtt_regression_pct: float,
        rtt_severe_pct: float,
        target_os: str,
    ) -> None:
        """Diff baseline vs. incident Prometheus telemetry & correlate alerts to carriers."""
        from ..gui.telemetry_diff import diff_telemetry_snapshots, run_preset_telemetry_diff

        if baseline_file and incident_file:
            b_raw = Path(baseline_file).read_text(encoding="utf-8")
            i_raw = Path(incident_file).read_text(encoding="utf-8")
            b_obj: Any = json.loads(b_raw) if b_raw.lstrip().startswith("{") else b_raw
            i_obj: Any = json.loads(i_raw) if i_raw.lstrip().startswith("{") else i_raw
            res = diff_telemetry_snapshots(
                b_obj,
                i_obj,
                rtt_regression_pct=rtt_regression_pct,
                rtt_severe_pct=rtt_severe_pct,
                evidence_type="live_telemetry_diff",
                target_os=target_os,
            )
        else:
            res = run_preset_telemetry_diff(
                preset=preset,
                rtt_regression_pct=rtt_regression_pct,
                rtt_severe_pct=rtt_severe_pct,
                target_os=target_os,
            )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v263_registered = True


__all__ = ["register_v263_commands"]
