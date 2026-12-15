"""
Project KDN v2.56.0 — Modular CLI Commands (`kdn.cli.v256_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 80):
  80. `kdn study-import` — Import & cryptographically verify `.zip` multi-ISP
      study bundles, build longitudinal drift timelines, and export TikZ/PGFPlots.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional, Tuple

import click


def register_v256_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v256_registered", False):
        return

    @cli_group.command("study-import")
    @click.option(
        "--mode",
        type=click.Choice(["sample_demo", "import"]),
        default="sample_demo",
    )
    @click.option(
        "--zip-file",
        "zip_files",
        multiple=True,
        type=click.Path(exists=False),
        help="Path(s) to sanitized kdn_multi_isp_study_bundle.zip files to verify & merge",
    )
    @click.option("--allow-non-live", is_flag=True, default=False, help="Allow loopback_demo reports during import")
    @click.option("--out-tikz", type=click.Path(exists=False), default=None, help="Optional path to write TikZ/PGFPlots .tex figure")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    def study_import_cmd(
        mode: str,
        zip_files: Tuple[str, ...],
        allow_non_live: bool,
        out_tikz: Optional[str],
        target_os: str,
    ) -> None:
        """Import and verify multi-ISP ZIP study bundles into a longitudinal drift timeline & TikZ figure."""
        from ..probe.study_bundle_importer import (
            build_sample_longitudinal_zip_bytes,
            build_study_importer_os_plan,
            import_study_zip_paths,
            merge_study_zip_bundles,
        )

        if zip_files or mode == "import":
            res = import_study_zip_paths(
                [Path(p) for p in zip_files],
                require_live_evidence=not allow_non_live,
            )
        else:
            zbytes, _ = build_sample_longitudinal_zip_bytes()
            res = merge_study_zip_bundles(
                [("kdn_demo_longitudinal_bundle.zip", zbytes)],
                require_live_evidence=False,
            )
            res["demo_notice"] = "Sample longitudinal bundle tagged evidence_type=loopback_demo (not live_isp_measurement)."

        if out_tikz and res.get("tikz_pgfplots"):
            out_path = Path(out_tikz)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(str(res["tikz_pgfplots"]), encoding="utf-8")
            res["out_tikz_path"] = str(out_path)

        res["os_plan"] = build_study_importer_os_plan(target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v256_registered = True


__all__ = ["register_v256_commands"]
