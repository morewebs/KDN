---
name: kdn-blackout-networking
description: Autonomous low-level censorship bypass, national internet blackout survival, multi-resolver DNS tunneling (DNSTT/VayDNS), FakeHTTP smuggling, QUIC v2/MASQUE, Xray-core REALITY/XHTTP & sing-box sidecar synthesis, Windows WinDivert live packet-splitting, Rooted Android Magisk/KernelSU .zip packaging, self-healing multi-route failover daemon, and Linux/Windows/Rooted-Android kernel hooks using Project KDN CLI and 55-tool MCP server. Use whenever diagnosing severe internet blackouts, bypassing DPI/SNI filtering, scanning domestic recursive DNS resolvers, configuring rooted Android TPROXY or hotspot gateways, or driving Project KDN tools.
---

# Project KDN Blackout Networking Skill (v2.35.0)

Use this skill to autonomously diagnose censorship regimes and synthesize self-healing covert multi-route connectivity via Project KDN (`kdn` CLI or `kdn mcp` JSON-RPC 2.0 tools).

## When to Use

- Diagnosing a national internet outage, NIN intranet-only isolation, or DPI/SNI throttling.
- Running a self-healing multi-route failover drill or live dual-carrier auto-failover (`kdn up --auto-failover --backup-carrier ...`, `kdn live-failover-test` / `kdn_live_failover_test`, `kdn dns-failover-test` / `kdn_live_dns_striping_failover`, `kdn daemon` / `kdn_failover_drill`).
- Scanning & benchmarking surviving domestic recursive DNS resolvers for VayDNS/DNSTT tunneling (`kdn dns-bench` / `kdn_dns_benchmark`).
- Orchestrating zero-trust Chinvat domestic VPS relays with live `10.10.34.34-36` sinkhole detection, stealth port-hopping, and multi-hop failover (`kdn chinvat-relay` / `kdn_chinvat_orchestrate`).
- Running **KDN-AnyTLS (11th Covert Carrier: TLS-in-TLS Anti-Fingerprinting)** (`kdn_anytls` / `kdn anytls` / `POST /api/v2/anytls/test`: configurable multi-stage `padding_scheme` (`default`, `aggressive-iran-dpi`, `low-overhead-mobile`), persistent idle-session pool, SHA-256 auth + active-probe HTTP decoy fallback, sing-box 1.12+/Mihomo synthesis, and Windows/Linux/Rooted-Android `su` runtime plans).
- Running **Multi-Armed Bandit Adaptive Carrier & Evasion Selector** (`kdn_bandit_select` / `kdn bandit` / `POST /api/v2/bandit/select`: non-stationary Discounted Thompson Sampling & Discounted UCB1 per `(ASN, regime, time_bucket)` with sliding-window concept-drift shock decay, HMAC-SHA256 signed state export, and Windows/Linux/Rooted-Android `su` runtime plans).
- Running **Local AI Incident Triage & Autonomous Recovery Playbook Compiler** (`kdn_triage_playbook` / `kdn triage` / `POST /api/v2/triage/compile`: collapses alert storms into a single root-cause diagnosis, compiles HMAC-SHA256-signed recovery playbooks with Windows/Linux/Rooted-Android `su` rollback plans, and executes under `read_only`, `dry_run`, or `supervised` autonomy guardrails).
- Running **PCAP-Free Censorship Incident Replay & Live Prometheus/OTLP Telemetry Export** (`kdn_observability_replay` / `kdn observability` / `GET /metrics` / `GET /api/v2/observability/otlp`: Prometheus 0.0.4 scraping, OTLP/JSON 2026 correlated log-events with secret redaction, blackout anomaly alerting, and signed JSONL incident replay through `AutonomousPolicyController`).
- Running **Encrypted Peer-to-Peer Bootstrap Rendezvous & Air-Gapped Exchange** (`kdn_oob_rendezvous` / `kdn oob-rendezvous`: rateless Fountain-Coded Animated QR droplets, pure-Python audible/near-ultrasound Acoustic FSK WAV + CRC-8, and LAN UDP X25519 + 4-digit SAS verification for transferring `kdn://boot/v1/` bundles without internet or SMS).
- Running **Automated End-to-End Censorship Chaos & Multi-Fault Resilience Suites** (`kdn_chaos_suite` / `kdn chaos-test`: simultaneous DNS sinkhole, carrier cut, QUIC stall migration, OOB subscription poisoning, DPI RST, TUN leak, and Android netd/split-tunnel/NAT-rebind validation with deterministic 0–100 Resilience Scorecard, MTTR, and CI SLA gating).
- Running **Live QUICstep / Stork Connection Migration & Mid-Stream Stall Session Resumption** (Long-Header proxy -> 1-RTT direct offload via RFC 9000 `PATH_CHALLENGE`/`PATH_RESPONSE` + DCID rotation, HMAC-SHA256 resumption tickets across IRGFW 10-packet stalls & Wi-Fi/5G NAT rebinds, and single-timeout refusal revert) via `kdn migrate-session` / `kdn_session_migration`.
- Syncing & verifying **Out-of-Band (OOB) Bridge & Carrier Subscriptions** (Base64/raw share links, SIP008, sing-box JSON, Clash YAML, HMAC-SHA256 DNS-TXT & SMS envelopes, live handshake scoring with dead-node retirement pruning, and hot-swappable KDN/sing-box/Xray pools) via `kdn sub-sync` / `kdn_subscription_sync`.
- Compiling & hot-reloading **Live GeoIP / GeoSite Rule-Sets & Iran NIN Whitelists** (sing-box `version: 3` `.json`/`.srs`, Xray-core `iran.dat`, Clash YAML, Windows/Linux/Rooted-Android rules, and signed offline `kdn://ruleset/v1/...` SMS delta bundles with sinkhole sanitization) via `kdn ruleset-compile` / `kdn_ruleset_compile`.
- Compiling & verifying **Live Per-App Split-Tunnel Rules & Real-Time Flow Inspection** (Iran NIN domestic banking direct bypass, Windows `process_name`, Linux `nftables` `socket cgroupv2` + `meta skuid`, Rooted Android `su` per-UID `iptables` + `applist.conf`, sing-box/Xray-core routing) via `kdn split-tunnel` / `kdn_split_tunnel`.
- Auditing & hardening **Live Transparent Proxy / TUN-to-FakeIP Bridge & Multi-Vector Leaks** (UDP:53, Android Private DNS DoT:853, IPv6 dual-stack, QUIC UDP:443 bypass, RFC 5389 WebRTC STUN, hotspot `wlan1`) and synthesizing Windows/Linux/Rooted-Android/sing-box/Xray kill-switch remediation via `kdn leak-audit` / `kdn_tun_leak_audit`.
- Running or verifying the **Live Censorship-Resistant Local Stub DNS Proxy** (`FakeIP` `198.18.0.0/15` + `fc00::/18` with `SOCKS5`/`HTTP CONNECT` reverse-resolution, Iran `10.10.34.34-36` sinkhole blocking + encrypted failover, and local RFC 9460 Type 65 ECH caching) via `kdn dns-proxy` / `kdn_dns_proxy`.
- Racing **Multi-Provider Encrypted DNS (`DoH` / `DoT` / `DoQ` / `Chinvat`)** to classify selective-ISP blocking (DoT TCP `RST`, DoH SNI silent drop, Iran `10.10.34.36` sinkhole), rescue Type 65 `ECHConfigList` into `SplitHTTPCarrierClient`, and synthesize Windows/Linux/Rooted-Android/Xray/sing-box DNS configs (`kdn dns-race` / `kdn_encrypted_dns_race`).
- Running **Encrypted Client Hello (ECH, RFC 9849) + DNS Type 65 `HTTPS` RR + RFC 8484 DoH Bootstrap** live loopback tests, classifying Iran Type-65 DNS stripping vs. Russia TSPU `0xfe0d` drops, and synthesizing Xray-core/sing-box/browser ECH configs (`kdn ech-bootstrap` / `kdn_ech_bootstrap`).
- Running **Live DoH-Bootstrapped ECH-Wrapped SplitHTTP** loopback tests (`SplitHTTPCarrierClient` / `SplitHTTPCarrierServer` with RFC 9849 outer-SNI wrapping & server decapsulation) and autonomous ECH policy upgrade / TSPU `0xfe0d` pivot drills (`kdn ech-splithttp-test` / `kdn_ech_splithttp_test`).
- Running **3-tier Next-Gen UDP/QUIC Obfuscated Failover** (`FakeHTTP` -> `Hysteria 2` Gecko/Brutal under 15–40% cellular loss -> `AmneziaWG 2.0/3.1` CPS) and cellular-loss policy drills (`kdn udp-failover-test` / `kdn_live_udp_obfs_failover`).
- Running **Hysteria 2** (`Salamander` BLAKE2b-256 XOR, `Gecko` handshake fragmentation, HTTP/3 `233 HyOK` masquerade auth, `Brutal` loss-compensated congestion control, and random-interval UDP port hopping) live loopback tests and cross-platform YAML + `hysteria2://` URI synthesis (`kdn hy2` / `kdn_hysteria2`).
- Running **AmneziaWG 2.0 / 3.1** obfuscated UDP live loopback tests (`S1–S4`, dynamic `H1–H4` ranges, `I1–I5` CPS QUIC/DNS/SIP/STUN/DTLS decoys, AWG 3.1 `HeaderProtectionKey`) and synthesizing cross-platform `awg0.conf` bundles (`kdn awg2` / `kdn_amneziawg_v2`).
- Scanning **Cloudflare, Fastly, Gcore, and ArvanCloud** anycast CIDRs with a 3-stage anti-stall pipeline (`/cdn-cgi/trace` + sustained payload stall detection) to filter out IRGFW mid-stream throttled and back-to-origin IPs and export clean edge pools for KDN `splithttp_tls`, `quic_masque`, Xray-core VLESS+XHTTP, and sing-box (`kdn cdn-scan` / `kdn_cdn_scan`).
- Auto-discovering the minimal, fastest working DPI desync strategy (`multisplit`, `tlsrec`, `fake+badseq`, `fake+low-ttl`, `hostfakesplit`, `fakeddisorder+seqovl`, HTTP `methodeol`/`hostdot`, QUIC v2 fake Initial) and compiling ready-to-run Windows (`WinDivert`), Linux (`nftables` NFQUEUE), and Rooted Android (`su` `iptables` + Magisk) rules (`kdn blockcheck` / `kdn_blockcheck`).
- Classifying active DPI block mechanisms (TCP RST injection, silent SNI blackhole, 6-10 packet graylist throttling, TLS fragmentation blocking, HTTP blockpage injection, DNS sinkholing) without PCAP or root and feeding signals directly into `AutonomousPolicyController` (`kdn dpi-classify` / `kdn_dpi_classifier`).
- Auditing, auto-healing, and deploying Rooted Android (`su`) Magisk/KernelSU TPROXY runtimes, DNS leak guards, and ADB USB reverse/forward tunnels (`kdn android-adb` / `kdn_android_adb_bridge`).
- Synthesizing Xray-core (VLESS + REALITY + XHTTP/Vision) & sing-box sidecar configs (`kdn xray-synth` / `kdn_synthesize_sidecar`) and supervising live sidecar processes with health probing, REALITY/XHTTP rotation & KDN failover (`kdn sidecar-supervise` / `kdn_sidecar_supervise`).
- Synthesizing & validating Tor Pluggable Transports (`webtunnel`, `obfs4`, `snowflake`, `kdn-chain`) via `kdn tor-synth` / `kdn_synthesize_tor_bridge`.
- Running Windows WinDivert live packet-splitting & wrong-SEQ DPI evasion (`kdn windivert-live` / `kdn_windivert_live_plan`).
- Packaging & auto-verifying flashable Rooted Android Magisk/KernelSU `.zip` modules (`kdn magisk-zip` / `kdn_package_magisk_zip`).
- Running the closed-loop Autonomous Live Evasion Auto-Tuner & Continuous Carrier Policy Controller (`kdn policy-tune` / `kdn_policy_autotune`) to adapt to dynamic DPI shifts (TLS fragmentation blocking, packet-count throttling, OONI ASN drift) with hysteresis anti-flapping.
- Ingesting OONI Probe JSONL, operator CSV logs, or KDN diagnostic bundles to correlate per-ASN censorship drift and synthesize per-ASN bypass profiles (`kdn ooni-ingest` / `kdn_ooni_ingest`).
- Exporting & HMAC-verifying secret-redacted censorship diagnostic bundles (`.tar.gz`/`.zip` + `INCIDENT_REPORT.md`) via `kdn bundle-export` / `kdn_diagnostic_bundle`.
- Auditing JA4 TLS fingerprints and shaping tunnel streams to mimic domestic CDN/browser packet-size & IAT distributions (`kdn mimicry-test` / `kdn_traffic_mimicry`).
- Striping encrypted traffic concurrently across multiple live carriers with Smooth Weighted Round-Robin & anti-DPI volume caps (`kdn bond-test` / `kdn_live_bonded_striping`).
- Exporting or importing passphrase-encrypted offline `kdn://boot/v1/` onboarding bundles & SMS chunks (`kdn bootstrap-export`, `kdn bootstrap-import`, `kdn_bootstrap_bundle`).
- Tunneling HTTPS, SSH, SFTP, or SOCKS5 over fake unencrypted domestic HTTP/1.1 (`KDN-FakeHTTP`), QUIC v2/MASQUE (`kdn masque-craft`), or off-grid DTN Mesh (`kdn dtn-sync-test` / `kdn_live_dtn_mesh_sync`, `kdn mesh-discover-test` / `kdn_live_mesh_discovery`).

## Autonomous Agent Workflow

1. **Inspect Host Environment**: Run `kdn --json env` (or MCP `kdn_env_inspect`) to detect OS (`linux`, `windows`, `android`), root/Magisk/KernelSU availability, and installed kernel binaries.
2. **Run Blackout Autopsy**: Execute `kdn --json probe` (or MCP `kdn_blackout_probe`). Read `regime` (`OPEN_INTERNET`, `SNI_DPI_FILTERED`, `NIN_INTRANET_ONLY`, `DNS_ONLY_SURVIVAL`, `TOTAL_RF_BLACKOUT`) and `recommended_plan`.
3. **Select, Benchmark & Validate Carrier + Evasion**:
   - For `SNI_DPI_FILTERED`: Run `kdn --json matrix` (`kdn_evasion_matrix`) and `kdn --json scan-snis --host <ip>` (`kdn_scan_snis`). Synthesize an Xray-core REALITY+XHTTP sidecar via `kdn --json xray-synth` or use `splithttp` / `quic-masque`.
   - For `NIN_INTRANET_ONLY`: Pair `fakehttp` with a whitelisted domestic `Host` (`cdn.aparat.com`, `shaparak.ir`, `static.digikala.com`), or deploy a Chinvat stealth DNS NAT bridge (`kdn --json os-hook --os linux --op chinvat`) on a domestic VPS.
   - For `DNS_ONLY_SURVIVAL`: Run `kdn --json dns-bench --tunnel-domain <zone>` (`kdn_dns_benchmark`) to get a tuned VayDNS/Chinvat MTU & resolver pool, then launch `kdn up --carrier dns` (switching to `--record-type AAAA` if `TXT` is blocked).
   - For `TOTAL_RF_BLACKOUT`: Engage `KDN-Mesh` over LAN/Wi-Fi Direct/ADB USB and queue urgent encrypted messages in the DTN store-and-forward spool.
4. **Verify Self-Healing Failover**: Run `kdn --json daemon --scenario iran-nin-escalation` (or MCP `kdn_failover_drill`) to confirm circuit-breaker transitions, DPI evasion escalation, and hysteresis anti-flapping across the 7-carrier survival ladder.
5. **Apply OS Hooks & Packaging Safely**:
   - Always generate kernel hooks in dry-run mode first (`kdn --json os-hook --os <os> --op <op>`).
   - On Windows, verify `kdn --json windivert-live --simulate` before running `--live` as Administrator.
   - On Rooted Android, build & auto-verify a flashable Magisk/KernelSU module with `kdn --json magisk-zip --out-zip kdn-magisk.zip`.
6. **Verify End-to-End Integrity**: Run `kdn --json selftest` (or MCP `kdn_self_test_loopback`) to confirm FakeHTTP and 3-hop zero-trust Mesh encryption pass live loopback checks.

## Gotchas

- Never terminate unencrypted inner traffic on a domestic relay VPS; keep X25519 + ChaCha20-Poly1305 end-to-end to the outside Exit Server.
- On Rooted Android, always exclude KDN's own UID (`--uid-owner`) in `iptables` mangle chains and insert `ip rule pref 8900/9000` ahead of Android `netd` rules to prevent routing loops.
- Keep DNS tunnel QNAMEs under 101 wire bytes when traversing strict ISP recursive resolvers.
