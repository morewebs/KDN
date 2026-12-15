"""
Project KDN v2.58.0 — Modular CLI Commands (`kdn.cli.v258_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 82):
  82. `kdn android-study-module` — Build & verify a flashable Magisk/KernelSU
      unattended multi-day ISP field-study collector `.zip` module.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

import click


def register_v258_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v258_registered", False):
        return

    @cli_group.command("android-study-module")
    @click.option("--isp-label", default="auto", help="ISP label or 'auto' (MCC/MNC mapping)")
    @click.option("--interval-sec", type=int, default=3600, help="Seconds between unattended snapshots")
    @click.option("--min-battery-pct", type=int, default=25, help="Skip collection below this battery percentage")
    @click.option("--max-bundles", type=int, default=48, help="Max rolling ZIP bundles retained on /sdcard")
    @click.option("--only-on-cellular", is_flag=True, default=False, help="Only collect when default route is cellular")
    @click.option("--dry-run-demo", is_flag=True, default=False, help="Configure module to run loopback selftest mode")
    @click.option("--out-zip", type=click.Path(exists=False), default=None, help="Output path for flashable .zip")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="android-root")
    def android_study_module_cmd(
        isp_label: str,
        interval_sec: int,
        min_battery_pct: int,
        max_bundles: int,
        only_on_cellular: bool,
        dry_run_demo: bool,
        out_zip: Optional[str],
        target_os: str,
    ) -> None:
        """Build & verify a flashable Magisk/KernelSU unattended ISP field-study collector module."""
        from ..platforms.android_study_module import (
            AndroidStudyModuleConfig,
            build_android_study_module_os_plan,
            build_android_study_module_zip,
        )

        cfg = AndroidStudyModuleConfig(
            isp_label=isp_label,
            interval_sec=interval_sec,
            min_battery_pct=min_battery_pct,
            max_bundles_retained=max_bundles,
            only_on_cellular=only_on_cellular,
            dry_run_demo=dry_run_demo,
        )
        res = build_android_study_module_zip(cfg, out_zip_path=Path(out_zip) if out_zip else None)
        res.pop("_module_zip_bytes", None)
        res["os_plan"] = build_android_study_module_os_plan(target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v258_registered = True


__all__ = ["register_v258_commands"]
