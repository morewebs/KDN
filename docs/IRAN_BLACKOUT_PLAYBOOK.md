# Iran National Outage (NIN / SHOMA / Filternet) Bypass Playbook

This operational playbook maps real-world Iranian censorship and blackout regimes directly to Project KDN's carriers, evasion primitives, and Local AI MCP workflows.

## 1. The 5 Blackout Regimes & Automated Bypass Chains

Run `kdn --json probe` (or MCP tool `kdn_blackout_probe`) first so your local AI agent classifies the exact censorship tier:

| Regime | What Survives | Primary KDN Carrier | Backup / Fallback |
| :--- | :--- | :--- | :--- |
| **`SNI_DPI_FILTERED`** | International L3/L4 TCP reachable; SNI blocked & UDP:53 poisoned (`10.10.34.34`) | `SplitHTTP` + `TLSFragmenter` (`tls-record-split` / `sni-split`) | `FakeHTTP` (chunked HLS mimicry) |
| **`NIN_INTRANET_ONLY`** | International IPs blackholed; domestic IXP/cloud VPS & recursive DNS alive | `FakeHTTP` -> Domestic VPS Bridge -> Outside Exit | `KDN-DNS` (multi-resolver striping + Chinvat NAT bridge) |
| **`DNS_ONLY_SURVIVAL`** | Only `UDP/53` recursive DNS forwarders retain upstream NS delegation | `KDN-DNS` (`--record-type AAAA` or `TXT`, 101B QNAME clamp) | `KDN-Mesh` (local Wi-Fi Direct neighbor relay) |
| **`TOTAL_RF_BLACKOUT`** | Zero cellular/ISP WAN or DNS | `KDN-Mesh` (LAN / Wi-Fi Direct / ADB USB to bridged neighbor) | `DTN Spool` (encrypted store-and-forward data mule) |

## 2. Chinvat Domestic VPS Stealth DNS NAT Bridge

When consumer ISPs poison port 53 (`8.8.8.8`/`1.1.1.1` hijacked to `10.10.34.34`) while Iranian datacenter backbones retain clean recursive DNS forwarding:

```bash
kdn os-hook --os linux --op chinvat
```

This generates an `iptables` NAT forwarder on your domestic VPS receiving UDP on stealth port `2053` (or `443`/`8443`) and DNATing to the datacenter's internal resolver (`2.188.21.20:53`) while raising `nf_conntrack_max=262144` and lowering `nf_conntrack_udp_timeout=15`.

**OpSec Rule:** Never terminate inner plaintext on a domestic VPS. KDN's X25519 + ChaCha20-Poly1305 session terminates exclusively on your outside Exit Server.

## 3. VayDNS + DNSTT Hardening Tips

- **101-Byte QNAME Clamp:** Many Iranian ISP recursive resolvers silently drop high-entropy QNAMEs exceeding ~101–120 wire bytes. Use `kdn craft-dns` to verify payload lengths stay within the 101B clamp.
- **Polymorphic `AAAA` Fallback:** When censors throttle or block `TXT` queries, switch `KDN-DNS` to `--record-type AAAA` — KDN packs 14 binary payload bytes + 2B sequence/length metadata inside every 16-byte IPv6 address returned in the DNS Answer section.
- **Multi-Resolver Striping:** Scan domestic resolvers with `kdn dns-scan --tunnel-domain t.yourdomain.com` and feed all surviving resolvers into `DNSResolverPool` so a single encrypted session stripes across 20+ resolvers in parallel.

## 4. Fake Unencrypted HTTP/1.1 Smuggling

When international TLS handshakes (`0x16 0x03`) are dropped or frozen after 15 KB, `KDN-FakeHTTP` sends zero TLS records on the wire. It frames ChaCha20-Poly1305 AEAD chunks inside standard `HTTP/1.1` `Transfer-Encoding: chunked` `video/mp2t` streams spoofing whitelisted domestic hosts (`cdn.aparat.com`, `shaparak.ir`, `static.digikala.com`). Unauthenticated active probes from Filternet receive a Persian ArvanCloud CDN HTML status page with `HTTP 200 OK`.
