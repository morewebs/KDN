"""
Project KDN v2.60.0 — Modular CLI Commands (`kdn.cli.v260_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 84):
  84. `kdn study-fleet-merge` — Verify, deduplicate, and correlate multi-OS
      study ZIP bundles across Windows, Linux, and Rooted Android hosts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, List, Optional, Tuple

import click


def register_v260_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v260_registered", False):
        return

    @cli_group.command("study-fleet-merge")
    @click.option("--zip-path", "zip_paths", multiple=True, type=click.Path(exists=True), help="Input study .zip path (repeatable)")
    @click.option("--zip-dir", type=click.Path(exists=True, file_okay=False), default=None, help="Directory of study .zip bundles")
    @click.option("--sample-demo", is_flag=True, default=False, help="Run offline 3-OS loopback_demo fleet merge")
    @click.option("--allow-demo-evidence", is_flag=True, default=False, help="Allow loopback_demo reports alongside live data")
    @click.option("--window-minutes", type=int, default=60, help="Concurrent ISP correlation bucket size in minutes")
    @click.option("--anomaly-spread-pct", type=float, default=35.0, help="TLS survival spread (%) flagging local host anomalies")
    @click.option("--out-zip", type=click.Path(exists=False), default=None, help="Output path for unified fleet .zip")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    def study_fleet_merge_cmd(
        zip_paths: Tuple[str, ...],
        zip_dir: Optional[str],
        sample_demo: bool,
        allow_demo_evidence: bool,
        window_minutes: int,
        anomaly_spread_pct: float,
        out_zip: Optional[str],
        target_os: str,
    ) -> None:
        """Merge & correlate Windows, Linux, and Rooted Android study ZIP bundles."""
        from ..probe.study_fleet_merger import (
            build_fleet_merger_os_plan,
            build_sample_fleet_demo_zips,
            merge_study_fleet_zips,
        )

        zip_items: List[Tuple[str, bytes]] = []
        if sample_demo:
            zip_items = build_sample_fleet_demo_zips()
            require_live = False
        else:
            require_live = not allow_demo_evidence
            for zp in zip_paths:
                p = Path(zp)
                zip_items.append((p.name, p.read_bytes()))
            if zip_dir:
                for p in sorted(Path(zip_dir).glob("*.zip")):
                    zip_items.append((p.name, p.read_bytes()))

        res = merge_study_fleet_zips(
            zip_items,
            require_live_evidence=require_live,
            window_minutes=window_minutes,
            anomaly_spread_pct=anomaly_spread_pct,
            out_zip_path=Path(out_zip) if out_zip else None,
        )
        res.pop("_merged_zip_bytes", None)
        res["os_plan"] = build_fleet_merger_os_plan(target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v260_registered = True


__all__ = ["register_v260_commands"]
