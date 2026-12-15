"""
Project KDN v2.59.0 — Modular CLI Commands (`kdn.cli.v259_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 83):
  83. `kdn host-study-service` — Build & verify an unattended Linux (`systemd`)
      or Windows (Task Scheduler) zero-PII ISP field-study collector `.zip`.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import click


def register_v259_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v259_registered", False):
        return

    @cli_group.command("host-study-service")
    @click.option("--target-os", type=click.Choice(["linux", "windows"]), default="linux", help="Target host OS")
    @click.option("--isp-label", default="isp-field", help="Generic ISP tag for output study bundles")
    @click.option("--interval-sec", type=int, default=3600, help="Seconds between unattended snapshots")
    @click.option("--randomized-delay-sec", type=int, default=180, help="Random jitter seconds to avoid periodic DPI patterns")
    @click.option("--max-bundles", type=int, default=48, help="Max rolling ZIP bundles retained on disk")
    @click.option("--output-dir", default="", help="Override bundle output directory")
    @click.option("--python-bin", default="", help="Override Python executable path")
    @click.option("--service-name", default="kdn-field-study", help="systemd unit or Scheduled Task name")
    @click.option("--require-default-route/--no-require-default-route", default=True, help="Skip run when offline")
    @click.option("--disallow-on-battery", is_flag=True, default=False, help="Skip collection on battery power")
    @click.option("--dry-run-demo", is_flag=True, default=False, help="Configure collector for loopback selftest mode")
    @click.option("--out-zip", type=click.Path(exists=False), default=None, help="Output path for collector .zip")
    def host_study_service_cmd(
        target_os: str,
        isp_label: str,
        interval_sec: int,
        randomized_delay_sec: int,
        max_bundles: int,
        output_dir: str,
        python_bin: str,
        service_name: str,
        require_default_route: bool,
        disallow_on_battery: bool,
        dry_run_demo: bool,
        out_zip: Optional[str],
    ) -> None:
        """Build & verify a Linux systemd or Windows Task Scheduler unattended ISP study collector."""
        from ..platforms.host_study_service import (
            HostStudyServiceConfig,
            build_host_study_service_bundle,
            build_host_study_service_os_plan,
        )

        cfg = HostStudyServiceConfig(
            target_os=target_os,
            isp_label=isp_label,
            interval_sec=interval_sec,
            randomized_delay_sec=randomized_delay_sec,
            max_bundles_retained=max_bundles,
            output_dir=output_dir,
            kdn_python_bin=python_bin,
            service_name=service_name,
            require_default_route=require_default_route,
            disallow_on_battery=disallow_on_battery,
            dry_run_demo=dry_run_demo,
        )
        res = build_host_study_service_bundle(cfg, out_zip_path=Path(out_zip) if out_zip else None)
        res.pop("_bundle_zip_bytes", None)
        res["os_plan"] = build_host_study_service_os_plan(
            target_os=res["target_os"],
            service_name=res["service_name"],
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v259_registered = True


__all__ = ["register_v259_commands"]
