"""
Project KDN v2.57.0 — Modular CLI Commands (`kdn.cli.v257_cmds`)
================================================================

Registers 1 new CLI subcommand (bringing total CLI subcommands to 81):
  81. `kdn paper-build` — Compile verified multi-ISP `.zip` study bundles and
      the 4-phase CRN bandit drift benchmark into provenance-sealed LaTeX &
      Markdown paper evaluation artifacts.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional, Tuple

import click


def register_v257_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v257_registered", False):
        return

    @cli_group.command("paper-build")
    @click.option(
        "--mode",
        type=click.Choice(["sample_demo", "compile"]),
        default="sample_demo",
    )
    @click.option(
        "--zip-file",
        "zip_files",
        multiple=True,
        type=click.Path(exists=False),
        help="Path(s) to sanitized kdn_multi_isp_study_bundle.zip archives",
    )
    @click.option("--allow-non-live", is_flag=True, default=False, help="Allow loopback_demo bundles during compilation")
    @click.option("--venue", type=click.Choice(["foci", "pets", "usenix"]), default="foci")
    @click.option("--steps-per-phase", type=int, default=50)
    @click.option("--seed", type=int, default=2026)
    @click.option("--gamma", type=float, default=0.92)
    @click.option("--out-dir", type=click.Path(exists=False), default=None, help="Directory to write .tex, .md, and PROVENANCE.json")
    @click.option("--out-zip", type=click.Path(exists=False), default=None, help="Path to write provenance-sealed paper artifacts .zip")
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    def paper_build_cmd(
        mode: str,
        zip_files: Tuple[str, ...],
        allow_non_live: bool,
        venue: str,
        steps_per_phase: int,
        seed: int,
        gamma: float,
        out_dir: Optional[str],
        out_zip: Optional[str],
        target_os: str,
    ) -> None:
        """Compile verified study ZIP bundles & CRN bandit drift eval into LaTeX/Markdown paper artifacts."""
        from ..probe.paper_artifact_compiler import (
            build_paper_compiler_os_plan,
            compile_paper_artifacts,
        )

        res = compile_paper_artifacts(
            mode="compile" if (zip_files or mode == "compile") else "sample_demo",
            zip_paths=[Path(p) for p in zip_files] if zip_files else None,
            require_live_evidence=not allow_non_live,
            steps_per_phase=steps_per_phase,
            seed=seed,
            gamma=gamma,
            paper_venue=venue,
            out_dir=Path(out_dir) if out_dir else None,
            out_zip=Path(out_zip) if out_zip else None,
        )
        res.pop("_paper_zip_bytes", None)
        res["os_plan"] = build_paper_compiler_os_plan(target_os=target_os)
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v257_registered = True


__all__ = ["register_v257_commands"]
