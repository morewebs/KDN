"""
Project KDN v1.9.0 Test Suite — Windows WinDivert Live Packet-Splitting & Wrong-SEQ
Injection Engine (`kdn.evasion.windivert_live`) + Rooted Android Magisk/KernelSU
Flashable `.zip` Packager & Auto-Verifier (`kdn.platforms.android_magisk`).
"""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import httpx
import pytest
from click.testing import CliRunner

from kdn import __version__
from kdn.cli.main import cli
from kdn.evasion import (
    WinDivertLiveConfig,
    build_windivert_filter,
    is_whitelisted_sni,
    run_windivert_simulation,
)
from kdn.gui.app import app as gui_app
from kdn.gui.telemetry import telemetry_recorder
from kdn.mcp.agent_sdk import AutonomousBlackoutAgent
from kdn.mcp.server import KDNMCPServer
from kdn.platforms import (
    REQUIRED_MAGISK_ZIP_ENTRIES,
    MagiskModuleConfig,
    package_magisk_zip,
    verify_magisk_zip,
)


def test_version_is_1_9_0() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (1, 9, 0)


def test_windivert_filter_and_whitelist_matching() -> None:
    cfg = WinDivertLiveConfig(mode="wrong-seq", target_ports=(443, 8443))
    flt = build_windivert_filter(cfg)
    assert "outbound and ip and !loopback and tcp" in flt
    assert "(tcp.DstPort == 443 or tcp.DstPort == 8443)" in flt
    assert "tcp.PayloadLength > 0" in flt

    assert is_whitelisted_sni("shaparak.ir", cfg.whitelist_suffixes) is True
    assert is_whitelisted_sni("cdn.aparat.com", cfg.whitelist_suffixes) is True
    assert is_whitelisted_sni("bank.meli.ir", cfg.whitelist_suffixes) is True
    assert is_whitelisted_sni("api.github.com", cfg.whitelist_suffixes) is False
    assert is_whitelisted_sni("www.youtube.com", cfg.whitelist_suffixes) is False


@pytest.mark.parametrize("mode", ["wrong-seq", "low-ttl", "hybrid", "sni-split"])
def test_windivert_live_engine_modes_and_passthrough(mode: str) -> None:
    cfg = WinDivertLiveConfig(
        mode=mode,
        target_ports=(443,),
        fake_sni="cdn.aparat.com",
        fake_ttl=3,
    )
    sim = run_windivert_simulation(
        cfg,
        sample_snis=["api.github.com", "www.youtube.com", "cdn.aparat.com", "shaparak.ir"],
    )
    stats = sim["stats"]
    # 4 TLS ClientHellos + 1 plain HTTP packet = 5 packets seen
    assert stats["packets_seen"] == 5
    # 2 international SNIs intercepted, 2 domestic SNIs whitelisted, 1 non-TLS HTTP passed through
    assert stats["tls_hellos_intercepted"] == 2
    assert stats["sni_bypassed_whitelist"] == 2
    assert stats["non_tls_passthrough"] == 1
    assert stats["fake_decoys_sent"] == 2
    assert stats["errors"] == 0
    assert stats["packets_injected"] >= 4
    assert sim["passthrough_packet_count"] == 3
    assert sim["injected_packet_count"] == stats["packets_injected"]
    assert "#Requires -RunAsAdministrator" in sim["powershell_launcher_preview"]


def test_magisk_zip_packager_and_auto_verifier(tmp_path: Path) -> None:
    out_zip = tmp_path / "kdn-magisk-v1.9.0.zip"
    cfg = MagiskModuleConfig(
        kdn_uid=10333,
        tproxy_port=12345,
        dns_port=5353,
        hotspot_iface="ap0",
        enable_hotspot_gateway=True,
    )
    report = package_magisk_zip(out_zip, cfg)
    assert out_zip.exists()
    assert report["size_bytes"] > 500
    assert len(report["sha256"]) == 64
    assert report["file_count"] == len(REQUIRED_MAGISK_ZIP_ENTRIES)
    assert report["verification"]["valid"] is True
    assert report["verification"]["errors"] == []
    assert report["verification"]["module_prop"]["id"] == "kdn_blackout_engine"
    assert report["verification"]["module_prop"]["version"] == "v1.9.0"

    # Re-packaging with identical config is deterministic (same SHA-256)
    out_zip2 = tmp_path / "kdn-magisk-v1.9.0-copy.zip"
    report2 = package_magisk_zip(out_zip2, cfg)
    assert report2["sha256"] == report["sha256"]

    # Inspect zip contents for Unix 0755 executable bits on scripts
    with zipfile.ZipFile(out_zip, "r") as zf:
        for req in REQUIRED_MAGISK_ZIP_ENTRIES:
            assert req in zf.namelist()
        svc_info = zf.getinfo("service.sh")
        assert ((svc_info.external_attr >> 16) & 0o777) == 0o755
        boot_conf = zf.read("kdn-boot.conf").decode("utf-8")
        assert "KDN_UID=10333" in boot_conf
        assert "KDN_HOTSPOT_IFACE=ap0" in boot_conf


def test_magisk_zip_verifier_rejects_crlf_and_missing_entries(tmp_path: Path) -> None:
    bad_zip = tmp_path / "broken-magisk.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("module.prop", "id=kdn_test\r\nname=Broken\r\n")
        zf.writestr("service.sh", "#!/system/bin/sh\r\necho broken\r\n")

    res = verify_magisk_zip(bad_zip)
    assert res["valid"] is False
    joined = " ".join(res["errors"])
    assert "Windows CRLF" in joined
    assert "Missing required Magisk entry" in joined
    assert "module.prop missing required key" in joined


@pytest.mark.asyncio
async def test_v19_cli_mcp_sdk_and_fastapi_endpoints(tmp_path: Path) -> None:
    # 1. CLI: windivert-live & magisk-zip
    runner = CliRunner()
    wd_cli = runner.invoke(cli, ["--json", "windivert-live", "--mode", "hybrid", "--simulate"])
    assert wd_cli.exit_code == 0, wd_cli.output
    wd_data = json.loads(wd_cli.output)
    assert wd_data["stats"]["tls_hellos_intercepted"] == 2
    assert wd_data["stats"]["sni_bypassed_whitelist"] == 2

    zip_path = tmp_path / "cli-magisk.zip"
    mz_cli = runner.invoke(cli, ["--json", "magisk-zip", "--out-zip", str(zip_path), "--uid", "10444"])
    assert mz_cli.exit_code == 0, mz_cli.output
    mz_data = json.loads(mz_cli.output)
    assert mz_data["verification"]["valid"] is True
    assert zip_path.exists()

    # Verify-only mode
    mv_cli = runner.invoke(cli, ["--json", "magisk-zip", "--out-zip", str(zip_path), "--verify-only"])
    assert mv_cli.exit_code == 0, mv_cli.output
    assert json.loads(mv_cli.output)["valid"] is True

    # 2. MCP Server tools/list + dispatch
    mcp = KDNMCPServer()
    listed = await mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    tool_names = {t["name"] for t in listed["result"]["tools"]}
    assert "kdn_windivert_live_plan" in tool_names
    assert "kdn_package_magisk_zip" in tool_names

    # 3. AutonomousBlackoutAgent SDK
    agent = AutonomousBlackoutAgent(mcp_server=mcp)
    sdk_wd = await agent.run_windivert_simulation(mode="sni-split")
    assert sdk_wd["stats"]["active_mode"] == "sni-split"
    assert sdk_wd["stats"]["tls_hellos_intercepted"] == 2

    sdk_mz = await agent.package_magisk_zip(kdn_uid=10555)
    assert sdk_mz["verification"]["valid"] is True
    assert sdk_mz["config"]["kdn_uid"] == 10555

    # 4. FastAPI GUI Telemetry v3 endpoints
    telemetry_recorder.clear()
    transport = httpx.ASGITransport(app=gui_app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.post(
            "/api/v2/windivert/simulate",
            json={"mode": "wrong-seq", "fake_sni": "cdn.aparat.com", "fake_ttl": 3},
        )
        assert r1.status_code == 200
        assert r1.json()["stats"]["tls_hellos_intercepted"] == 2

        r2 = await client.post(
            "/api/v2/magisk/package",
            json={"kdn_uid": 10250, "tproxy_port": 12345, "enable_hotspot_gateway": True},
        )
        assert r2.status_code == 200
        assert r2.json()["verification"]["valid"] is True

        hist = (await client.get("/api/v2/telemetry/history")).json()
        assert [e["kind"] for e in hist["events"]] == ["windivert_sim", "magisk_zip"]

        html = (await client.get("/")).text
        assert "runWinDivertSimBtn" in html
        assert "runMagiskZipBtn" in html
