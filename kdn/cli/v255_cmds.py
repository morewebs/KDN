"""
Project KDN v2.55.0 — Modular CLI Commands (`kdn.cli.v255_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 79):
  79. `kdn field-study` — Unified Multi-ISP Field-Study Runner, PII Leak Auditor
      & Sanitized ZIP Bundle Exporter (Windows, Linux, Rooted Android `su`).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Optional

import click


def register_v255_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v255_registered", False):
        return

    @cli_group.command("field-study")
    @click.option(
        "--mode",
        type=click.Choice(["plan", "selftest", "run_live", "export_bundle"]),
        default="selftest",
    )
    @click.option("--isp", "isp_label", default="loopback-lab", help="Anonymous ISP label (e.g., MCI-AS197207)")
    @click.option("--tag", "run_tag", default="selftest", help="Experiment run tag")
    @click.option("--out-dir", type=click.Path(exists=False), default=None, help="Output directory for JSON/MD reports")
    @click.option("--reports-dir", type=click.Path(exists=False), default=None, help="Directory of kdn_isp_report_*.json files to bundle")
    @click.option("--out-zip", type=click.Path(exists=False), default=None, help="Destination path for sanitized ZIP bundle")
    @click.option("--endpoints-file", type=click.Path(exists=False), default=None, help="Optional SOCKS5 endpoints JSON for live run")
    @click.option("--rounds", type=int, default=3, help="Benchmark rounds per endpoint")
    @click.option("--allow-non-live", is_flag=True, default=False, help="Allow loopback_demo reports in ZIP export")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    def field_study_cmd(
        mode: str,
        isp_label: str,
        run_tag: str,
        out_dir: Optional[str],
        reports_dir: Optional[str],
        out_zip: Optional[str],
        endpoints_file: Optional[str],
        rounds: int,
        allow_non_live: bool,
        target_os: str,
    ) -> None:
        """Run multi-ISP field studies, verify SHA-256 + zero-PII, or export sanitized ZIP study bundles."""
        from ..probe.field_study_orchestrator import (
            build_field_study_os_plan,
            export_sanitized_study_zip,
            load_reports_from_dir,
            run_field_study_selftest,
            run_live_field_study_subprocess,
        )
        from ..probe.isp_report_comparator import build_sample_multi_isp_bundle

        if mode == "plan":
            res: Any = {
                "ok": True,
                "mode": "plan",
                "os_plan": build_field_study_os_plan(
                    target_os=target_os,
                    isp_label=isp_label,
                    run_tag=run_tag,
                    out_dir=out_dir or "kdn_field_reports",
                    rounds=rounds,
                ),
            }
            click.echo(json.dumps(res, indent=2))
            return

        if mode == "run_live":
            res = run_live_field_study_subprocess(
                isp_label=isp_label,
                run_tag=run_tag,
                out_dir=Path(out_dir or "kdn_field_reports"),
                endpoints_file=Path(endpoints_file) if endpoints_file else None,
                rounds=rounds,
                target_os=target_os,
            )
            click.echo(json.dumps(res, indent=2))
            return

        if mode == "export_bundle":
            require_live = not allow_non_live
            if reports_dir:
                reports, _ = load_reports_from_dir(Path(reports_dir))
            else:
                reports = build_sample_multi_isp_bundle()
                require_live = False
            _, summary = export_sanitized_study_zip(
                reports=reports,
                out_zip_path=Path(out_zip) if out_zip else None,
                require_live_evidence=require_live,
            )
            summary["os_plan"] = build_field_study_os_plan(target_os=target_os, isp_label=isp_label, run_tag=run_tag)
            click.echo(json.dumps(summary, indent=2))
            return

        res = asyncio.run(
            run_field_study_selftest(
                isp_label=isp_label,
                run_tag=run_tag,
                out_dir=Path(out_dir) if out_dir else None,
                target_os=target_os,
            )
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v255_registered = True


__all__ = ["register_v255_commands"]
