"""Tests for Project KDN v3.4.0 — Multi-Peer Ceno/LAN-Mesh Air-Gap Relay & Bundle Propagation Simulator."""

from __future__ import annotations

import asyncio
import json

import pytest
from click.testing import CliRunner
from fastapi.testclient import TestClient

from kdn import __version__
from kdn.cli import cli
from kdn.gui.app import app
from kdn.mcp import KDNMCPServer, TOOLS_SCHEMA
from kdn.probe.v340_mesh_propagation_sim import run_v340_mesh_propagation_sim


def test_v340_version_bumped() -> None:
    assert tuple(int(x) for x in __version__.split(".")) >= (3, 4, 0)


def test_v340_iran_nin_campus_lan_mesh_linux() -> None:
    res = run_v340_mesh_propagation_sim(
        topology="iran-nin-campus-lan-mesh",
        target_os="linux",
    )
    assert res["version"] == __version__
    assert res["overall_passed"] is True
    assert res["propagation_coverage_pct"] == 100.0
    assert res["reached_honest_peers"] == res["total_honest_peers"] == 8
    assert res["rogue_injection_blocked"] is True
    assert "rogue-mitm-99" in res["quarantined_peers"]
    assert any("nft add rule" in cmd for cmd in res["os_mesh_commands"])


def test_v340_dtn_mule_chain_android_root() -> None:
    res = run_v340_mesh_propagation_sim(
        topology="total-blackout-dtn-mule-chain",
        target_os="android-root",
        profile="total-blackout-survival-stack",
    )
    assert res["overall_passed"] is True
    assert res["max_hops"] >= 4
    assert res["rogue_injection_blocked"] is True
    assert "rogue-lure-99" in res["quarantined_peers"]
    assert any("su -c" in cmd for cmd in res["os_mesh_commands"])


def test_v340_ceno_cache_swarm_windows() -> None:
    res = run_v340_mesh_propagation_sim(
        topology="multi-asn-ceno-cache-swarm",
        target_os="windows",
        profile="enterprise-multi-carrier-go-nogo",
    )
    assert res["overall_passed"] is True
    assert res["reached_honest_peers"] == 10
    assert res["rogue_injection_blocked"] is True
    assert any("netsh advfirewall" in cmd for cmd in res["os_mesh_commands"])


def test_v340_invalid_inputs() -> None:
    with pytest.raises(ValueError, match="Unsupported topology"):
        run_v340_mesh_propagation_sim(topology="satellite-mesh")
    with pytest.raises(ValueError, match="Unsupported target_os"):
        run_v340_mesh_propagation_sim(target_os="macos")


def test_v340_fastapi_route_and_supervised_section_53() -> None:
    client = TestClient(app)
    resp = client.post(
        "/api/v2/eval/v340-mesh-propagation",
        json={
            "topology": "iran-nin-campus-lan-mesh",
            "target_os": "linux",
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["overall_passed"] is True
    assert data["rogue_injection_blocked"] is True

    html = client.get("/supervised").text
    assert 'id="sec-v340-mesh-propagation"' in html
    assert "runV340MeshPropagation()" in html
    assert "/api/v2/eval/v340-mesh-propagation" in html


def test_v340_mcp_tool_124_and_cli_128() -> None:
    names = [t["name"] for t in TOOLS_SCHEMA]
    assert "kdn_v340_mesh_propagation" in names
    assert len(names) >= 124

    server = KDNMCPServer()
    mcp_res = asyncio.run(
        server.dispatch_tool(
            "kdn_v340_mesh_propagation",
            {
                "topology": "total-blackout-dtn-mule-chain",
                "target_os": "android-root",
            },
        )
    )
    assert mcp_res["overall_passed"] is True
    assert mcp_res["target_os"] == "android-root"

    runner = CliRunner()
    cli_res = runner.invoke(
        cli,
        [
            "v340-mesh-propagation",
            "--topology",
            "multi-asn-ceno-cache-swarm",
            "--target-os",
            "windows",
        ],
    )
    assert cli_res.exit_code == 0, cli_res.output
    parsed = json.loads(cli_res.output)
    assert parsed["overall_passed"] is True
    assert parsed["target_os"] == "windows"
