"""
Project KDN v2.54.0 — Modular CLI Commands (`kdn.cli.v254_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 78):
  78. `kdn compare-isp-reports` — Offline Multi-ISP Field Report Comparator & Paper Table Synthesizer
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Optional

import click


def register_v254_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v254_registered", False):
        return

    @cli_group.command("compare-isp-reports")
    @click.option(
        "--mode",
        type=click.Choice(["sample_demo", "compare_dir", "bg_bandit_selftest"]),
        default="sample_demo",
    )
    @click.option("--reports-dir", type=click.Path(exists=False), default=None)
    @click.option("--allow-non-live", is_flag=True, default=False)
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.option("--algorithm", type=click.Choice(["discounted_ucb", "discounted_thompson"]), default="discounted_ucb")
    def compare_isp_reports_cmd(
        mode: str,
        reports_dir: Optional[str],
        allow_non_live: bool,
        target_os: str,
        algorithm: str,
    ) -> None:
        """Compare SHA-256 verified multi-ISP field reports or run background-bandit selftest."""
        if mode == "bg_bandit_selftest":
            from ..router.supervised_launcher import run_supervised_bandit_background_selftest

            res: Any = asyncio.run(
                run_supervised_bandit_background_selftest(
                    target_os=target_os,
                    bandit_algorithm=algorithm,
                )
            )
            click.echo(json.dumps(res, indent=2))
            return

        from ..probe.isp_report_comparator import (
            build_isp_comparator_os_plan,
            build_sample_multi_isp_bundle,
            compare_isp_reports,
            compare_isp_reports_dir,
        )

        if reports_dir or mode == "compare_dir":
            res = compare_isp_reports_dir(
                Path(str(reports_dir or "kdn_field_reports")),
                require_live_evidence=not allow_non_live,
            )
        else:
            res = compare_isp_reports(build_sample_multi_isp_bundle(), require_live_evidence=False)
            res["demo_notice"] = "Sample bundle tagged evidence_type=loopback_demo (not live_isp_measurement)."
        res["os_plan"] = build_isp_comparator_os_plan(target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v254_registered = True


__all__ = ["register_v254_commands"]
