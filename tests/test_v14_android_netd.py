"""Unit tests for kdn.platforms.android_netd."""

from __future__ import annotations

import pytest

from kdn.platforms import android_netd
from kdn.platforms.android_netd import (
    AndroidRouteTableInfo,
    build_exact_fwmark_bypass_commands,
    detect_active_egress_table,
    normalize_fwmark_32bit,
    parse_android_ip_rule_tables,
    resolve_termux_ca_bundle,
)

ANDROID_14_IP_RULE_OUTPUT = """
22000:  from all fwmark 0x0/0xffff iif lo lookup wlan0
0:      from all lookup local
10000:  from all fwmark 0xc0000/0xd0000 lookup legacy_system
10500:  from all iif lo oif dummy0 uidrange 0-0 lookup dummy0
13000:  from all fwmark 0x10063/0x1ffff iif lo lookup wlan0
13000:  from all fwmark 0x10064/0x1ffff lookup rmnet_data0
14000:  from all oif rmnet_data0 lookup rmnet_data0
15000:  from all fwmark 0x0/0x10000 lookup legacy_system
16000:  from all fwmark 0x0/0x10000 lookup legacy_network
17000:  from all fwmark 0x0/0x10000 lookup local_network
19000:  from all fwmark 0x64/0x1ffff iif lo lookup rmnet_data0
23000:  from all fwmark 0x0/0xffff uidrange 0-0 lookup main
32000:  from all unreachable
"""


class TestNormalizeFwmark32Bit:
    def test_parses_int_and_hex_and_decimal_strings(self) -> None:
        assert normalize_fwmark_32bit(0x10063) == (0x10063, "0x10063")
        assert normalize_fwmark_32bit("0x10063") == (0x10063, "0x10063")
        assert normalize_fwmark_32bit("  0XCAFEBABE ") == (0xCAFEBABE, "0xcafebabe")
        assert normalize_fwmark_32bit("4096") == (4096, "0x1000")
        assert normalize_fwmark_32bit(12345) == (12345, "0x3039")

    def test_clamps_overflow_above_32bit(self) -> None:
        assert normalize_fwmark_32bit(0x1_0000_1234) == (0x1234, "0x1234")
        assert normalize_fwmark_32bit("0x1deadbeef") == (0xDEADBEEF, "0xdeadbeef")
        assert normalize_fwmark_32bit(0xFFFFFFFF_00000042) == (0x42, "0x42")
        assert normalize_fwmark_32bit(-1) == (0xFFFFFFFF, "0xffffffff")

    @pytest.mark.parametrize("bad_mark", [0, "0", "0x0", 0x1_0000_0000, "0x200000000", "", "   ", "not-a-mark", True, False])
    def test_rejects_zero_and_invalid_values(self, bad_mark: object) -> None:
        with pytest.raises((ValueError, TypeError)):
            normalize_fwmark_32bit(bad_mark)  # type: ignore[arg-type]


class TestAndroidIpRuleParsingAndDetection:
    def test_parse_android_ip_rule_tables_sorted_and_structured(self) -> None:
        tables = parse_android_ip_rule_tables(ANDROID_14_IP_RULE_OUTPUT)
        priorities = [t.priority for t in tables]
        assert priorities == sorted(priorities)
        assert priorities[0] == 0
        assert priorities[-1] == 23000
        # 32000 unreachable has no lookup table and should be skipped
        assert all(t.priority != 32000 for t in tables)

        wlan_explicit = next(
            t for t in tables if t.priority == 13000 and t.table_name == "wlan0"
        )
        assert isinstance(wlan_explicit, AndroidRouteTableInfo)
        assert wlan_explicit.fwmark == "0x10063/0x1ffff"
        assert wlan_explicit.iif == "lo"
        assert "lookup wlan0" in wlan_explicit.raw_rule
        assert wlan_explicit.to_dict() == {
            "priority": 13000,
            "table_name": "wlan0",
            "fwmark": "0x10063/0x1ffff",
            "iif": "lo",
            "raw_rule": "13000:  from all fwmark 0x10063/0x1ffff iif lo lookup wlan0",
        }

        oif_rmnet = next(t for t in tables if t.priority == 14000)
        assert oif_rmnet.table_name == "rmnet_data0"
        assert oif_rmnet.fwmark is None
        assert oif_rmnet.iif is None

    def test_detect_active_egress_table_preferred_and_fallback(self) -> None:
        assert detect_active_egress_table(ANDROID_14_IP_RULE_OUTPUT) == "wlan0"
        assert (
            detect_active_egress_table(
                ANDROID_14_IP_RULE_OUTPUT,
                preferred_ifaces=("rmnet_data0", "wlan0"),
            )
            == "rmnet_data0"
        )

        cellular_only = """
        0:      from all lookup local
        13000:  from all fwmark 0x10064/0x1ffff iif lo lookup rmnet_data0
        14000:  from all oif rmnet_data0 lookup rmnet_data0
        22000:  from all fwmark 0x0/0xffff iif lo lookup rmnet_data0
        32000:  from all unreachable
        """
        assert detect_active_egress_table(cellular_only) == "rmnet_data0"

        custom_iface_default = """
        0:      from all lookup local
        13000:  from all fwmark 0x10065/0x1ffff iif lo lookup ccmni1
        22000:  from all fwmark 0x0/0xffff iif lo lookup ccmni0
        """
        assert detect_active_egress_table(custom_iface_default) == "ccmni0"

        system_only = """
        0:      from all lookup local
        15000:  from all fwmark 0x0/0x10000 lookup legacy_system
        32000:  from all unreachable
        """
        assert detect_active_egress_table(system_only) is None


class TestBuildExactFwmarkBypassCommands:
    def test_apply_and_teardown_commands_exact_mark_and_nfqueue(self) -> None:
        cmds = build_exact_fwmark_bypass_commands(
            fwmark=0x1_0000_2024,
            active_table="wlan0",
            pref=8900,
            nfqueue_num=200,
        )
        assert set(cmds.keys()) == {"apply", "teardown"}
        apply_cmds = cmds["apply"]
        teardown_cmds = cmds["teardown"]

        assert (
            "ip rule add pref 8900 fwmark 0x2024/0x2024 lookup wlan0"
            in apply_cmds
        )
        assert (
            "ip rule del pref 8900 fwmark 0x2024/0x2024 lookup wlan0"
            in teardown_cmds
        )
        assert any(
            "iptables -t mangle" in c
            and "OUTPUT" in c
            and "--mark 0x2024/0x2024" in c
            and "-j RETURN" in c
            for c in apply_cmds
        )
        assert any(
            "iptables -t mangle" in c
            and "OUTPUT" in c
            and "! --mark 0x2024/0x2024" in c
            and "-j NFQUEUE --queue-num 200" in c
            for c in apply_cmds
        )
        assert len(apply_cmds) == len(teardown_cmds) == 3
        assert all("-D OUTPUT" in c or "ip rule del" in c for c in teardown_cmds)

    def test_invalid_arguments_raise_value_error(self) -> None:
        with pytest.raises(ValueError):
            build_exact_fwmark_bypass_commands(0, "wlan0")
        with pytest.raises(ValueError):
            build_exact_fwmark_bypass_commands("0x123", "")
        with pytest.raises(ValueError):
            build_exact_fwmark_bypass_commands("0x123", "wlan0; rm -rf /")
        with pytest.raises(ValueError):
            build_exact_fwmark_bypass_commands("0x123", "wlan0", pref=-1)
        with pytest.raises(ValueError):
            build_exact_fwmark_bypass_commands("0x123", "wlan0", nfqueue_num=70000)


class TestResolveTermuxCaBundle:
    def test_prefers_ssl_cert_file_then_ssl_cert_dir(self, tmp_path) -> None:
        cert_file = tmp_path / "custom-ca.pem"
        cert_file.write_text("-----BEGIN CERTIFICATE-----\nFAKE\n-----END CERTIFICATE-----\n")
        cert_dir = tmp_path / "cacerts"
        cert_dir.mkdir()

        resolved = resolve_termux_ca_bundle(
            env={
                "SSL_CERT_FILE": str(cert_file),
                "SSL_CERT_DIR": str(cert_dir),
            }
        )
        assert resolved == str(cert_file)

        # If SSL_CERT_FILE does not exist, falls back to SSL_CERT_DIR
        resolved_dir = resolve_termux_ca_bundle(
            env={
                "SSL_CERT_FILE": str(tmp_path / "missing.pem"),
                "SSL_CERT_DIR": str(cert_dir),
            }
        )
        assert resolved_dir == str(cert_dir)

    def test_extra_paths_and_termux_android_linux_fallback_order(
        self, tmp_path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        termux_ca = tmp_path / "termux_cert.pem"
        android_dir = tmp_path / "android_cacerts"
        linux_ca = tmp_path / "linux_ca.crt"
        extra_ca = tmp_path / "extra_ca.pem"

        monkeypatch.setattr(android_netd, "TERMUX_CA_BUNDLE_PATH", str(termux_ca))
        monkeypatch.setattr(android_netd, "ANDROID_SYSTEM_CACERTS_DIR", str(android_dir))
        monkeypatch.setattr(android_netd, "STANDARD_LINUX_CA_PATHS", (str(linux_ca),))

        # Nothing exists -> None
        assert resolve_termux_ca_bundle(env={}) is None

        # Linux fallback
        linux_ca.write_text("linux-ca")
        assert resolve_termux_ca_bundle(env={}) == str(linux_ca)

        # Android system certs take precedence over Linux default
        android_dir.mkdir()
        assert resolve_termux_ca_bundle(env={}) == str(android_dir)

        # Termux CA bundle takes precedence over Android system certs
        termux_ca.write_text("termux-ca")
        assert resolve_termux_ca_bundle(env={}) == str(termux_ca)

        # Caller-supplied extra_paths take precedence over defaults when env is unset
        extra_ca.write_text("extra-ca")
        assert (
            resolve_termux_ca_bundle(
                env={},
                extra_paths=[str(tmp_path / "nonexistent.pem"), str(extra_ca)],
            )
            == str(extra_ca)
        )
