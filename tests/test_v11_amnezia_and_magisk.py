"""
Project KDN v1.1.0 — KDN-AmneziaUDP & Magisk/KernelSU Module Verification Suite
"""

from __future__ import annotations

import asyncio
import socket
from pathlib import Path

import pytest

from kdn.apps import KDNExitDispatcher, KDNSSHClient
from kdn.carriers import AmneziaUDPCarrierClient, AmneziaUDPCarrierServer, AmneziaUDPConfig
from kdn.crypto import KeyPair
from kdn.platforms import MagiskModuleConfig, write_magisk_module
from kdn.router import MultiRouteBonder


@pytest.mark.asyncio
async def test_amnezia_udp_junk_burst_silent_probe_drop_and_tunnel() -> None:
    kp = KeyPair.generate()
    dispatcher = KDNExitDispatcher(allow_ssh_exec=True)
    srv_cfg = AmneziaUDPConfig(
        host="127.0.0.1",
        port=0,
        psk=b"amnezia-iran-blackout-psk",
        jc=5,
        s1=20,
        s2=28,
    )
    srv = AmneziaUDPCarrierServer(srv_cfg, kp, dispatcher.handle_stream)
    await srv.start()
    try:
        # 1. Active DPI probe sends raw UDP garbage -> MUST be silently dropped (no reply)
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe_sock.setblocking(False)
        try:
            probe_sock.sendto(b"GET / HTTP/1.1\r\n\r\n", ("127.0.0.1", srv.bound_port))
            await asyncio.sleep(0.05)
            with pytest.raises(BlockingIOError):
                probe_sock.recvfrom(1024)
        finally:
            probe_sock.close()
        assert srv.dropped_probes >= 1

        # 2. Authenticated KDN-AmneziaUDP client fires 5 junk packets + padded QUIC-like handshake
        cli_cfg = AmneziaUDPConfig(
            host="127.0.0.1",
            port=srv.bound_port,
            psk=b"amnezia-iran-blackout-psk",
            jc=5,
            s1=20,
            s2=28,
        )
        cli = AmneziaUDPCarrierClient(cli_cfg, kp.public_bytes)
        sess = await cli.connect(timeout=5.0)
        try:
            # Verify junk packets were seen & ignored by server without disrupting handshake
            assert srv.junk_packets_seen >= 5

            # Live encrypted stream echo over AmneziaUDP
            st = await sess.open_stream("subsys:echo", timeout=5.0)
            payload = b"AMNEZIA_UDP_OBFUSCATED_BLACKOUT_PAYLOAD_" * 40
            await st.write(payload)
            reply = await asyncio.wait_for(st.readexactly(len(payload)), timeout=5.0)
            assert reply == payload
            await st.close()

            # Live KDN-SSH exec over AmneziaUDP via MultiRouteBonder
            bonder = MultiRouteBonder(policy="fastest")
            bonder.add_route(sess)
            ssh = KDNSSHClient(bonder)
            res = await ssh.exec_command("echo AMNEZIA_SSH_OK")
            assert res["exit_code"] == 0
            assert "AMNEZIA_SSH_OK" in res["stdout"]
        finally:
            await sess.close()
    finally:
        await srv.stop()


def test_magisk_kernelsu_module_generator(tmp_path: Path) -> None:
    cfg = MagiskModuleConfig(
        kdn_uid=10333,
        tproxy_port=12444,
        dns_port=5354,
        enable_hotspot_gateway=True,
        hotspot_iface="ap0",
        normalize_ttl=64,
    )
    written = write_magisk_module(tmp_path / "kdn-magisk", cfg)
    assert set(written.keys()) == {
        "module.prop",
        "kdn-boot.conf",
        "post-fs-data.sh",
        "service.sh",
        "uninstall.sh",
    }

    service_txt = Path(written["service.sh"]).read_text(encoding="utf-8")
    post_fs_txt = Path(written["post-fs-data.sh"]).read_text(encoding="utf-8")
    conf_txt = Path(written["kdn-boot.conf"]).read_text(encoding="utf-8")

    assert "ip rule add pref 9000" in service_txt
    assert "KDN_ANDROID" in service_txt
    assert "KDN_HOTSPOT" in service_txt
    assert "TTL --ttl-set" in service_txt
    assert "supolicy --live" in post_fs_txt
    assert "KDN_UID=10333" in conf_txt
    assert "KDN_HOTSPOT_IFACE=ap0" in conf_txt
