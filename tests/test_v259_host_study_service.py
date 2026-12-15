"""
Tests for Project KDN v2.59.0 — Windows Task Scheduler & Linux systemd
Unattended Multi-Day Field-Study Collector Packager.
"""

from __future__ import annotations

import base64
import io
import json
import zipfile
from pathlib import Path

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

import kdn
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms.host_study_service import (
    REQUIRED_LINUX_ENTRIES,
    REQUIRED_WINDOWS_ENTRIES,
    HostStudyServiceConfig,
    audit_host_study_scripts_pii,
    build_host_study_service_bundle,
    build_host_study_service_os_plan,
    verify_host_study_service_zip_bytes,
)


def _parse_semver(v: str) -> tuple[int, int, int]:
    parts = v.split(".")
    return (int(parts[0]), int(parts[1]), int(parts[2]))


def test_version_is_at_least_2_59_0() -> None:
    assert _parse_semver(kdn.__version__) >= (2, 59, 0)


def test_linux_systemd_bundle_build_and_verify(tmp_path: Path) -> None:
    out_zip = tmp_path / "kdn-linux-study.zip"
    cfg = HostStudyServiceConfig(
        target_os="linux",
        isp_label="ir-shatel-home",
        interval_sec=1800,
        randomized_delay_sec=120,
        max_bundles_retained=72,
        disallow_on_battery=True,
        dry_run_demo=True,
    )
    res = build_host_study_service_bundle(cfg, out_zip_path=out_zip)
    assert res["ok"] is True
    assert res["target_os"] == "linux"
    assert res["isp_label"] == "ir-shatel-home"
    assert res["provenance_mode"] == "dry_run_demo"
    assert res["pii_audit"]["passed"] is True
    assert res["verification"]["ok"] is True
    assert out_zip.exists()

    raw = out_zip.read_bytes()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
        names = set(zf.namelist())
        assert set(REQUIRED_LINUX_ENTRIES).issubset(names)
        service_txt = zf.read("kdn-study.service").decode("utf-8")
        timer_txt = zf.read("kdn-study.timer").decode("utf-8")
        assert "NoNewPrivileges=yes" in service_txt
        assert "ConditionACPower=true" in service_txt
        assert "OnUnitActiveSec=1800s" in timer_txt
        assert "RandomizedDelaySec=120s" in timer_txt

    # Determinism check
    res2 = build_host_study_service_bundle(cfg)
    assert res2["zip_sha256"] == res["zip_sha256"]


def test_windows_task_scheduler_bundle_build_and_verify(tmp_path: Path) -> None:
    out_zip = tmp_path / "kdn-win-study.zip"
    cfg = HostStudyServiceConfig(
        target_os="windows",
        isp_label="ir-tci-fiber",
        interval_sec=3600,
        randomized_delay_sec=300,
        max_bundles_retained=48,
        disallow_on_battery=True,
    )
    res = build_host_study_service_bundle(cfg, out_zip_path=out_zip)
    assert res["ok"] is True
    assert res["target_os"] == "windows"
    assert res["provenance_mode"] == "live_host_field_study"
    assert res["pii_audit"]["passed"] is True
    assert res["verification"]["ok"] is True
    assert out_zip.exists()

    with zipfile.ZipFile(io.BytesIO(out_zip.read_bytes()), "r") as zf:
        names = set(zf.namelist())
        assert set(REQUIRED_WINDOWS_ENTRIES).issubset(names)
        xml_txt = zf.read("kdn-study-task.xml").decode("utf-8")
        assert "<Interval>PT1H</Interval>" in xml_txt
        assert "<RandomDelay>PT5M</RandomDelay>" in xml_txt
        assert "<DisallowStartIfOnBatteries>true</DisallowStartIfOnBatteries>" in xml_txt


def test_pii_auditor_rejects_leaky_scripts() -> None:
    leaky = {
        "collect_snapshot.sh": "#!/bin/sh\nwhoami\ncat /etc/machine-id\ncurl https://api.ipify.org\n",
        "collect_snapshot.ps1": "$u = $env:USERNAME\nnetsh wlan show interfaces\n",
    }
    audit = audit_host_study_scripts_pii(leaky)
    assert audit["passed"] is False
    assert audit["violation_count"] >= 5


def test_verifier_detects_sha256_tampering() -> None:
    res = build_host_study_service_bundle(HostStudyServiceConfig(target_os="linux"))
    raw = res["_bundle_zip_bytes"]

    tampered = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(tampered, "w") as zout:
        for item in zin.infolist():
            data = zin.read(item.filename)
            if item.filename == "collect_snapshot.sh":
                data = data + b"\n# tampered\n"
            zout.writestr(item, data)

    ver = verify_host_study_service_zip_bytes(tampered.getvalue(), target_os="linux")
    assert ver["ok"] is False
    assert any("SHA-256 mismatch" in e for e in ver["errors"])


def test_os_plans_cover_windows_linux_and_android() -> None:
    for os_name in ("linux", "windows", "android-root"):
        plan = build_host_study_service_os_plan(target_os=os_name)
        assert plan["target_os"] == os_name
        assert len(plan["install_commands"]) >= 2


@pytest.mark.asyncio
async def test_mcp_tool_79_dispatch_and_schema() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_host_study_service" in names
    assert len(TOOLS_SCHEMA) >= 79

    srv = KDNMCPServer()
    res = await srv.dispatch_tool(
        "kdn_host_study_service",
        {"target_os": "windows", "isp_label": "ir-mokhaberat", "include_zip_base64": True},
    )
    assert res["ok"] is True
    assert res["target_os"] == "windows"
    assert len(base64.b64decode(res["bundle_zip_base64"])) > 200


def test_cli_83_host_study_service(tmp_path: Path) -> None:
    out_zip = tmp_path / "cli-linux.zip"
    runner = CliRunner()
    result = runner.invoke(
        cli,
        [
            "host-study-service",
            "--target-os",
            "linux",
            "--isp-label",
            "ir-asiatech",
            "--interval-sec",
            "2400",
            "--out-zip",
            str(out_zip),
        ],
    )
    assert result.exit_code == 0, result.output
    data = json.loads(result.output)
    assert data["ok"] is True
    assert data["isp_label"] == "ir-asiatech"
    assert out_zip.exists()


def test_fastapi_route_and_supervised_workbench_section_8() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/platforms/host-study-service",
        json={"target_os": "linux", "isp_label": "ir-parsonline", "include_zip_base64": True},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["target_os"] == "linux"
    assert "bundle_zip_base64" in data

    bad = client.post("/api/v2/platforms/host-study-service", json={"target_os": "solaris"})
    assert bad.status_code == 400

    wb = client.get("/supervised")
    assert wb.status_code == 200
    assert "/api/v2/platforms/host-study-service" in wb.text
    assert "Windows Task Scheduler &amp; Linux systemd" in wb.text or "Windows Task Scheduler & Linux systemd" in wb.text
