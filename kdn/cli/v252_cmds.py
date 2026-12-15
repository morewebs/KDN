"""
Project KDN v2.52.0 / v2.54.0 — Modular CLI Commands (`kdn.cli.v252_cmds`)
==========================================================================

Registers CLI subcommand:
  76. `kdn up-supervised` — Config-Driven Multi-Core Supervised Runtime Launcher
      (extended in v2.54.0 with `--enable-bandit`, `--bandit-algorithm`, `--bandit-interval`).
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any, Dict, Optional

import click


def register_v252_commands(cli_group: Any) -> None:
    if getattr(cli_group, "_kdn_v252_registered", False):
        return

    @cli_group.command("up-supervised")
    @click.option("--mode", type=click.Choice(["selftest", "plan", "audit", "run"]), default="selftest")
    @click.option("--profile", "profile_path", type=click.Path(exists=False), default=None)
    @click.option("--listen-port", type=int, default=1080)
    @click.option("--payload-bytes", type=int, default=8192)
    @click.option("--target-os", type=click.Choice(["linux", "windows", "android-root"]), default="linux")
    @click.option("--asn", type=str, default="AS197207")
    @click.option("--isp-label", type=str, default="loopback-lab")
    @click.option("--enable-bandit", is_flag=True, default=False, help="Enable periodic background DriftAwareBanditScheduler reordering.")
    @click.option("--bandit-algorithm", type=click.Choice(["discounted_ucb", "discounted_thompson"]), default="discounted_ucb")
    @click.option("--bandit-interval", type=float, default=15.0, help="Background bandit tick interval in seconds.")
    @click.option("--run-seconds", type=float, default=0.0, help="Auto-stop after N seconds in --mode run (0 = until Ctrl-C).")
    def up_supervised_cmd(
        mode: str,
        profile_path: Optional[str],
        listen_port: int,
        payload_bytes: int,
        target_os: str,
        asn: str,
        isp_label: str,
        enable_bandit: bool,
        bandit_algorithm: str,
        bandit_interval: float,
        run_seconds: float,
    ) -> None:
        """Launch, audit, or self-test the config-driven Multi-Core Supervised Proxy Daemon."""
        from ..router.supervised_launcher import (
            SupervisedRuntimeLauncher,
            SupervisedRuntimeProfile,
            audit_profile_readiness,
            build_supervised_launcher_os_plan,
            run_supervised_launch_selftest,
        )

        if mode in ("plan", "audit"):
            prof = (
                SupervisedRuntimeProfile.from_json_file(Path(profile_path))
                if profile_path
                else SupervisedRuntimeProfile.default_profile(target_os=target_os, listen_port=listen_port)
            )
            if enable_bandit:
                prof.enable_bandit = True
                prof.bandit_algorithm = bandit_algorithm
                prof.bandit_interval_sec = bandit_interval
            res: Any = {
                "ok": True,
                "profile": prof.to_dict(),
                "readiness": audit_profile_readiness(prof),
                "os_plan": build_supervised_launcher_os_plan(
                    target_os=target_os,
                    listen_port=listen_port,
                    profile_path=str(profile_path or "kdn_profile.json"),
                ),
            }
            click.echo(json.dumps(res, indent=2))
            return

        if mode == "run":
            prof = (
                SupervisedRuntimeProfile.from_json_file(Path(profile_path))
                if profile_path
                else SupervisedRuntimeProfile.default_profile(target_os=target_os, listen_port=listen_port)
            )
            prof.listen_port = listen_port
            if enable_bandit:
                prof.enable_bandit = True
                prof.bandit_algorithm = bandit_algorithm
                prof.bandit_interval_sec = bandit_interval

            async def _run_live() -> Dict[str, Any]:
                launcher = SupervisedRuntimeLauncher(prof)
                info = await launcher.start()
                try:
                    if run_seconds > 0:
                        await asyncio.sleep(run_seconds)
                    else:
                        await asyncio.Event().wait()
                except (KeyboardInterrupt, asyncio.CancelledError):
                    pass
                finally:
                    summary = launcher.export_field_eval_summary()
                    await launcher.stop()
                return {"start": info, "field_eval_summary": summary}

            click.echo(json.dumps(asyncio.run(_run_live()), indent=2))
            return

        res = asyncio.run(
            run_supervised_launch_selftest(
                payload_bytes=payload_bytes,
                target_os=target_os,
                asn=asn,
                isp_label=isp_label,
            )
        )
        click.echo(json.dumps(res, indent=2))

    cli_group._kdn_v252_registered = True


__all__ = ["register_v252_commands"]
