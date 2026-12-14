"""KDN Blackout Autopsy Probe (`kdn.probe.autopsy`)."""

from __future__ import annotations

import asyncio
import platform
import time
from typing import List, Optional, Tuple

import dns.message
import dns.rdatatype

from kdn.carriers.dns_carrier import udp_dns_exchange


KNOWN_IRAN_SINKHOLE_IPS = {"10.10.34.34", "10.10.34.35", "10.10.34.36"}


async def _probe_tcp(host: str, port: int, timeout: float = 2.0) -> dict:
    t0 = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        rtt = round((time.monotonic() - t0) * 1000.0, 2)
        writer.close()
        return {"target": f"{host}:{port}", "reachable": True, "rtt_ms": rtt, "error": None}
    except Exception as exc:
        return {"target": f"{host}:{port}", "reachable": False, "rtt_ms": None, "error": type(exc).__name__}


async def _probe_dns_poisoning(resolver_ip: str = "8.8.8.8", domain: str = "google.com", timeout: float = 2.0) -> dict:
    t0 = time.monotonic()
    try:
        q = dns.message.make_query(domain, dns.rdatatype.A)
        raw = await udp_dns_exchange(resolver_ip, 53, q.to_wire(), timeout=timeout)
        resp = dns.message.from_wire(raw)
        ips = []
        for rrset in resp.answer:
            if rrset.rdtype == dns.rdatatype.A:
                for item in rrset:
                    ips.append(item.address)
        poisoned = any(ip in KNOWN_IRAN_SINKHOLE_IPS for ip in ips)
        return {
            "resolver": resolver_ip,
            "domain": domain,
            "alive": True,
            "poisoned": poisoned,
            "answers": ips,
            "rtt_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    except Exception as exc:
        return {
            "resolver": resolver_ip,
            "domain": domain,
            "alive": False,
            "poisoned": False,
            "answers": [],
            "error": type(exc).__name__,
        }


class BlackoutAutopsyProbe:
    @classmethod
    async def run(
        cls,
        timeout: float = 2.0,
        domestic_targets: Optional[List[Tuple[str, int]]] = None,
        intl_targets: Optional[List[Tuple[str, int]]] = None,
        dns_candidates: Optional[List[Tuple[str, int]]] = None,
        offline_simulation: Optional[str] = None,
    ) -> dict:
        if offline_simulation:
            return cls._simulate(offline_simulation)

        dom_list = domestic_targets or [("aparat.com", 80), ("digikala.com", 80)]
        intl_list = intl_targets or [("1.1.1.1", 443), ("8.8.8.8", 443)]
        dns_list = dns_candidates or [("1.1.1.1", 53), ("8.8.8.8", 53), ("178.22.122.100", 53)]

        dom_results, intl_results, dns_results = await asyncio.gather(
            asyncio.gather(*(_probe_tcp(h, p, timeout=timeout) for h, p in dom_list)),
            asyncio.gather(*(_probe_tcp(h, p, timeout=timeout) for h, p in intl_list)),
            asyncio.gather(*(_probe_dns_poisoning(ip, "google.com", timeout=timeout) for ip, _ in dns_list)),
        )

        dom_ok = any(r["reachable"] for r in dom_results)
        intl_ok = any(r["reachable"] for r in intl_results)
        dns_ok = any(r["alive"] for r in dns_results)
        dns_poisoned = any(r["poisoned"] for r in dns_results)
        regime, plan = cls._classify_and_plan(dom_ok, intl_ok, dns_ok, dns_poisoned)

        observations = cls._build_observations(dom_ok, intl_ok, dns_ok, dns_poisoned)
        return {
            "timestamp": int(time.time()),
            "host_os": platform.system(),
            "evidence_type": "live_probe",
            "regime": regime,
            "observations": observations["observations"],
            "uncertainty": observations["uncertainty"],
            "next_discriminating_check": observations["next_discriminating_check"],
            "summary": {
                "domestic_http_alive": dom_ok,
                "international_tcp443_alive": intl_ok,
                "dns_udp53_alive": dns_ok,
                "dns_poisoning_detected": dns_poisoned,
            },
            "probes": {
                "domestic": list(dom_results),
                "international": list(intl_results),
                "dns": list(dns_results),
            },
            "recommended_plan": plan,
        }

    @staticmethod
    def _build_observations(dom_ok: bool, intl_ok: bool, dns_ok: bool, dns_poisoned: bool) -> dict:
        obs: List[str] = []
        if dns_poisoned:
            obs.append("DNS response anomaly (known sinkhole IP returned)")
        elif not dns_ok:
            obs.append("DNS UDP/53 queries timed out or failed")
        if intl_ok and (dns_poisoned or not dns_ok):
            return {
                "observations": obs + ["International TCP/443 reachable, DNS degraded"],
                "uncertainty": "TLS/SNI DPI not directly verified by TCP connect + DNS checks alone",
                "next_discriminating_check": "Run a real TLS ClientHello SNI probe against a permitted endpoint",
            }
        if not intl_ok and not dom_ok and not dns_ok:
            return {
                "observations": ["No tested route available (domestic TCP/80, international TCP/443, and DNS UDP/53 all failed)"],
                "uncertainty": "Insufficient evidence to distinguish RF blackout from local firewall or interface outage; mesh/DTN requires a reachable peer with outside routing",
                "next_discriminating_check": "Verify local interface link state, gateway ARP/ping, and local firewall rules",
            }
        return {
            "observations": obs or ["Tested endpoints responded within timeout"],
            "uncertainty": "TCP connect success does not guarantee sustained payload transfer without stall checks",
            "next_discriminating_check": "Run authenticated end-to-end transfer check under kdn frag-ping or impairment harness",
        }

    @staticmethod
    def _classify_and_plan(dom_ok: bool, intl_ok: bool, dns_ok: bool, dns_poisoned: bool) -> Tuple[str, dict]:
        if intl_ok and dns_ok and not dns_poisoned:
            return "OPEN_INTERNET", {
                "primary_carrier": "splithttp",
                "backup_carrier": "fakehttp",
                "evasion": {"tls_fragment": "sni-split", "chaff": False},
                "cli_hint": "kdn up --carrier fakehttp --spoof-host cdn.aparat.com",
            }
        if intl_ok and (dns_poisoned or not dns_ok):
            return "SNI_DPI_FILTERED", {
                "primary_carrier": "splithttp",
                "backup_carrier": "fakehttp",
                "evasion": {"tls_fragment": "tls-record-split", "mirage_offset": 2, "udp_noise": 3},
                "cli_hint": "kdn up --carrier splithttp --fragment tls-record-split --spoof-host static.digikala.com",
            }
        if not intl_ok and dom_ok and dns_ok:
            return "NIN_INTRANET_ONLY", {
                "primary_carrier": "fakehttp",
                "backup_carrier": "dns",
                "evasion": {
                    "spoof_host": "cdn.aparat.com",
                    "dns_record_type": "TXT",
                    "dns_qname_clamp": 101,
                    "chinvat_bridge": True,
                },
                "cli_hint": "kdn dns-scan --tunnel-domain t.yourdomain.com && kdn up --carrier dns --multi-resolver",
            }
        if not intl_ok and not dom_ok and dns_ok:
            return "DNS_ONLY_SURVIVAL", {
                "primary_carrier": "dns",
                "backup_carrier": "mesh",
                "evasion": {
                    "dns_record_type": "AAAA",
                    "dns_qname_clamp": 101,
                    "multi_resolver_striping": True,
                },
                "cli_hint": "kdn up --carrier dns --record-type AAAA --mtu 50",
            }
        return "TOTAL_RF_BLACKOUT", {
            "primary_carrier": "mesh",
            "backup_carrier": "dtn-spool",
            "evasion": {"wifi_direct": True, "dtn_store_and_forward": True},
            "cli_hint": "kdn mesh start --discover --dtn-spool",
        }

    @classmethod
    def _simulate(cls, mode: str) -> dict:
        presets = {
            "nin-blackout": (True, False, True, True),
            "dns-only": (False, False, True, True),
            "dpi-sni": (True, True, True, True),
            "total-cut": (False, False, False, False),
            "open": (True, True, True, False),
        }
        dom_ok, intl_ok, dns_ok, dns_poisoned = presets.get(mode, (True, False, True, True))
        regime, plan = cls._classify_and_plan(dom_ok, intl_ok, dns_ok, dns_poisoned)
        return {
            "timestamp": int(time.time()),
            "host_os": platform.system(),
            "simulated": mode,
            "regime": regime,
            "summary": {
                "domestic_http_alive": dom_ok,
                "international_tcp443_alive": intl_ok,
                "dns_udp53_alive": dns_ok,
                "dns_poisoning_detected": dns_poisoned,
            },
            "recommended_plan": plan,
        }
