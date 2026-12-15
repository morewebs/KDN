"""
Tests for Project KDN v2.67.0 — Rooted Android Magisk/KernelSU Module Integrity
& `netd`/TPROXY Policy Auditor (`kdn.platforms.android_module_auditor`).
"""

from __future__ import annotations

import asyncio
import io
import json
import zipfile

from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.platforms.android_module_auditor import (
    ANDROID_MODULE_AUDIT_SCHEMA_VERSION,
    audit_android_module_suite,
    audit_magisk_zip_bytes,
    audit_netd_tproxy_policy,
    build_android_module_audit_os_commands,
)


def test_v267_version_and_mcp_registration() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (2, 67, 0)
    names = {t["name"] for t in TOOLS_SCHEMA}
    assert "kdn_android_module_audit" in names
    assert len(TOOLS_SCHEMA) >= 87


def test_clean_android_module_audit_suite_passes() -> None:
    res = audit_android_module_suite(
        kdn_uid=10250,
        tproxy_port=12345,
        dns_port=5353,
        fwmark="0x2000",
        route_table=200,
        enable_hotspot_gateway=True,
        hotspot_iface="wlan1",
        normalize_ttl=64,
        target_os="android-root",
    )
    assert res["ok"] is True
    assert res["schema_version"] == ANDROID_MODULE_AUDIT_SCHEMA_VERSION
    assert res["evidence_type"] == "local_android_module_audit"
    assert res["zip_valid"] is True
    assert res["zip_errors"] == []
    assert res["policy_audit"]["valid"] is True
    assert res["policy_audit"]["score"] == 100
    assert res["policy_audit"]["grade"] == "A_MODULE_VERIFIED"
    assert res["policy_audit"]["fwmark_normalized"] == "0x2000"
    assert res["policy_audit"]["netd_rule_pref"] == 9000
    assert len(res["audit_sha256"]) == 64


def test_netd_tproxy_policy_catches_loop_and_sinkhole_and_bad_fwmark() -> None:
    bad_service = """#!/system/bin/sh
iptables -t mangle -A KDN_ANDROID -p tcp -j TPROXY --on-port 12345
"""
    bad_conf = """
KDN_UID=10250
KDN_FWMARK=0x0
KDN_HOTSPOT_ENABLE=1
DNS=10.10.34.36
"""
    res = audit_netd_tproxy_policy(bad_service, bad_conf, uninstall_sh_text="")
    assert res["checks"]["no_iran_sinkhole_ips"] is False
    assert res["checks"]["fwmark_32bit_valid"] is False
    assert res["checks"]["netd_pref_preempts_9000"] is False
    assert res["checks"]["uid_loop_exclusion_before_tproxy"] is False
    assert res["checks"]["hotspot_redirect_present"] is False
    assert res["valid"] is False
    assert res["grade"] == "F_MODULE_FAULT"


def test_corrupt_or_crlf_magisk_zip_rejected() -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("service.sh", "#!/system/bin/sh\r\necho hi\r\n")
        zf.writestr("module.prop", "id=test\n")
    res = audit_magisk_zip_bytes(buf.getvalue())
    assert res["zip_valid"] is False
    assert any("CRLF" in e for e in res["errors"])
    assert any("Missing required Magisk entry" in e for e in res["errors"])
    assert res["policy_audit"]["valid"] is False


def test_android_module_audit_os_plans_and_rejection() -> None:
    for os_name in ("windows", "linux", "android-root"):
        plan = build_android_module_audit_os_commands(target_os=os_name)
        assert plan["target_os"] == os_name
        assert len(plan["commands"]) >= 2

    try:
        build_android_module_audit_os_commands(target_os="ios")
        assert False, "Expected ValueError for unsupported OS"
    except ValueError:
        pass


def test_mcp_and_cli_android_module_audit() -> None:
    srv = KDNMCPServer()
    mcp_res = asyncio.run(
        srv.dispatch_tool(
            "kdn_android_module_audit",
            {"kdn_uid": 10333, "fwmark": "0x2000", "target_os": "linux"},
        )
    )
    assert mcp_res["ok"] is True
    assert mcp_res["os_plan"]["target_os"] == "linux"
    assert mcp_res["policy_audit"]["valid"] is True

    runner = CliRunner()
    cli_res = runner.invoke(cli, ["--json", "android-module-audit", "--target-os", "windows"])
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["ok"] is True
    assert parsed["os_plan"]["target_os"] == "windows"
    assert parsed["policy_audit"]["grade"] == "A_MODULE_VERIFIED"


def test_fastapi_android_module_audit_and_supervised_section_16() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/android-module-audit",
        json={"kdn_uid": 10250, "fwmark": "0x2000", "target_os": "android-root"},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["ok"] is True
    assert data["evidence_type"] == "local_android_module_audit"
    assert data["zip_valid"] is True

    bad_resp = client.post("/api/v2/eval/android-module-audit", json={"target_os": "macos"})
    assert bad_resp.status_code == 400

    html_resp = client.get("/supervised")
    assert html_resp.status_code == 200
    assert "sec-android-module-audit" in html_resp.text
    assert "/api/v2/eval/android-module-audit" in html_resp.text
