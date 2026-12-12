---
name: kdn-blackout-networking
description: Autonomous low-level censorship bypass, national internet blackout survival, multi-resolver DNS tunneling (DNSTT/VayDNS), FakeHTTP smuggling, TLS ClientHello fragmentation, zero-trust multi-hop mesh routing, and Linux/Windows/Rooted-Android kernel hooks using Project KDN CLI and MCP server. Use whenever diagnosing severe internet blackouts, bypassing DPI/SNI filtering, scanning domestic recursive DNS resolvers, configuring rooted Android TPROXY or hotspot gateways, or driving Project KDN tools.
---

# Project KDN Blackout Networking Skill

Use this skill to autonomously diagnose censorship regimes and synthesize working covert multi-route connectivity via Project KDN (`kdn` CLI or `kdn mcp` JSON-RPC tools).

## When to Use

- Diagnosing a national internet outage, NIN intranet-only isolation, or DPI/SNI throttling.
- Scanning surviving domestic recursive DNS resolvers for multi-resolver DNS tunneling (`KDN-DNS`).
- Tunneling HTTPS, SSH, SFTP, or SOCKS5 over fake unencrypted domestic HTTP/1.1 (`KDN-FakeHTTP`).
- Crafting TLS ClientHello SNI byte-boundary or TLS-record (`mirage`) fragmentation plans.
- Generating Linux (`nftables` TPROXY, Chinvat DNS NAT bridge), Windows (`WinDivert`, NRPT), or Rooted Android (`su` per-UID TPROXY, `netd` bypass, Wi-Fi Hotspot Gateway Repeater) kernel hooks.

## Autonomous Agent Workflow

1. **Inspect Host Environment**: Run `kdn --json env` (or MCP `kdn_env_inspect`) to detect OS (`linux`, `windows`, `android`), root/Magisk/KernelSU availability, and installed kernel binaries.
2. **Run Blackout Autopsy**: Execute `kdn --json probe` (or MCP `kdn_blackout_probe`). Read `regime` (`OPEN_INTERNET`, `SNI_DPI_FILTERED`, `NIN_INTRANET_ONLY`, `DNS_ONLY_SURVIVAL`, `TOTAL_RF_BLACKOUT`) and `recommended_plan`.
3. **Select & Validate Carrier**:
   - For `SNI_DPI_FILTERED`: Use `splithttp` or `fakehttp` with `kdn --json craft-tls --strategy tls-record-split`.
   - For `NIN_INTRANET_ONLY`: Pair `fakehttp` with a whitelisted domestic `Host` (`cdn.aparat.com`, `shaparak.ir`, `static.digikala.com`), or deploy a Chinvat stealth DNS NAT bridge (`kdn --json os-hook --os linux --op chinvat`) on a domestic VPS.
   - For `DNS_ONLY_SURVIVAL`: Run `kdn --json dns-scan --tunnel-domain <zone>` and launch `kdn up --carrier dns` (switching to `--record-type AAAA` if `TXT` is throttled).
   - For `TOTAL_RF_BLACKOUT`: Engage `KDN-Mesh` over LAN/Wi-Fi Direct/ADB USB and queue urgent encrypted messages in the DTN store-and-forward spool.
4. **Apply OS Hooks Safely**: Always generate hooks in dry-run mode first (`kdn --json os-hook --os <os> --op <op>`), review every command for privilege requirements, and only pass `--apply` after explicit verification.
5. **Verify End-to-End Integrity**: Run `kdn --json selftest` (or MCP `kdn_self_test_loopback`) to confirm FakeHTTP and 3-hop zero-trust Mesh encryption pass live loopback checks.

## Gotchas

- Never terminate unencrypted inner traffic on a domestic relay VPS; keep X25519 + ChaCha20-Poly1305 end-to-end to the outside Exit Server.
- On Rooted Android, always exclude KDN's own UID (`--uid-owner`) in `iptables` mangle chains and insert `ip rule pref 9000` ahead of Android `netd` rules to prevent routing loops.
- Keep DNS tunnel QNAMEs under 101 wire bytes when traversing strict ISP recursive resolvers.
