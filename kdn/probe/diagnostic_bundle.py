"""
KDN Automated Censorship Diagnostic Bundle & Health Snapshot Exporter
=====================================================================
(`kdn.probe.diagnostic_bundle`)

Collects a coordinated multi-probe censorship & health snapshot across:
1. Host OS & Privilege Environment (Windows / Linux / Rooted Android Magisk/KernelSU)
2. Blackout Autopsy Regime Classification & Bypass Recommendation
3. JA4 TLS ClientHello Fingerprint Audit (Firefox / Chrome / Legacy)
4. Adaptive Traffic Mimicry & ML-Evasion Verification (FakeHTTP loopback)
5. 6-Strategy L3/L4 DPI Evasion Matrix Simulation
6. Optional Live Telemetry / Failover Event Bus Context

Before serialization, **DiagnosticRedactor** scrubs all secrets (PSKs, passphrases,
private keys, PEM blocks, API/Bearer tokens, `kdn://boot/v1/...` URIs, CLI secret flags)
and optionally pseudonymizes non-reference IPv4 addresses via an ephemeral per-bundle
HMAC salt (`anon-ip-<8hex>`) so operators and Local AI agents can safely share incident
reports over DTN, SMS, GitHub issues, or bridge-operator channels.

Exports either a structured JSON bundle or a tamper-evident `.tar.gz` / `.zip` archive
with per-section SHA-256 checksums, canonical `bundle_sha256`, optional HMAC-SHA256
signature, and an embedded `INCIDENT_REPORT.md` triage brief.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import platform
import re
import secrets
import tarfile
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from kdn import __engine_name__, __version__
from kdn.evasion.traffic_mimicry import (
    BUILTIN_TRAFFIC_PROFILES,
    audit_kdn_ja4_profiles,
    run_live_traffic_mimicry_test,
)
from kdn.platforms.drivers import detect_host_environment
from kdn.probe.autopsy import BlackoutAutopsyProbe, KNOWN_IRAN_SINKHOLE_IPS
from kdn.probe.evasion_matrix import EvasionMatrixRunner


BUNDLE_SCHEMA_VERSION = "kdn-diag/v1"

# Well-known public resolvers, loopback, and Iran DPI sinkholes preserved for triage.
PRESERVED_REFERENCE_IPS: Set[str] = {
    "127.0.0.1",
    "0.0.0.0",
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "178.22.122.100",  # Shecan
    "185.51.200.2",    # Shecan
    "10.202.10.202",   # Radar/403
    "10.202.10.102",   # Radar/403
    *KNOWN_IRAN_SINKHOLE_IPS,
}

SENSITIVE_KEY_TOKENS: Tuple[str, ...] = (
    "password",
    "passphrase",
    "secret",
    "private_key",
    "privkey",
    "priv_key",
    "psk",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "cookie",
    "credential",
    "mnemonic",
    "signing_key",
    "hmac_key",
    "master_key",
    "session_key",
    "shared_key",
)

_RE_BOOTSTRAP_URI = re.compile(r"kdn://boot/v1/[A-Za-z0-9_\-=]{8,}")
_RE_BEARER_TOKEN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}")
_RE_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_RE_CLI_SECRET_FLAG = re.compile(
    r"(--(?:passphrase|password|psk|secret|token|signing-key|private-key)(?:=|\s+))([^\s\"']+)"
)
_RE_KV_SECRET = re.compile(
    r"(?i)\b(passphrase|password|psk|api_key|secret|token)\s*[:=]\s*([^\s,;\"']+)"
)
_RE_IPV4 = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)


@dataclass
class RedactionStats:
    keys_redacted: int = 0
    patterns_redacted: int = 0
    ips_anonymized: int = 0
    anonymize_ips_enabled: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "keys_redacted": self.keys_redacted,
            "patterns_redacted": self.patterns_redacted,
            "ips_anonymized": self.ips_anonymized,
            "anonymize_ips_enabled": self.anonymize_ips_enabled,
        }


class DiagnosticRedactor:
    """Deterministic per-bundle secret scrubber and optional IPv4 pseudonymizer."""

    def __init__(
        self,
        anonymize_ips: bool = True,
        salt: Optional[bytes] = None,
        preserved_ips: Optional[Set[str]] = None,
    ) -> None:
        self.anonymize_ips = anonymize_ips
        self._salt = salt if salt is not None else secrets.token_bytes(16)
        self._preserved_ips = preserved_ips if preserved_ips is not None else set(PRESERVED_REFERENCE_IPS)
        self.stats = RedactionStats(anonymize_ips_enabled=anonymize_ips)

    def _is_sensitive_key(self, key: str) -> bool:
        norm = str(key).strip().lower().replace("-", "_")
        if norm in {"hmac_sha256", "bundle_sha256", "section_hashes", "public_key", "pubkey", "exit_pubkey_hex"}:
            return False
        return any(tok in norm for tok in SENSITIVE_KEY_TOKENS)

    def _pseudonymize_ip(self, ip: str) -> str:
        digest = hmac.new(self._salt, ip.encode("utf-8"), hashlib.sha256).hexdigest()[:8]
        return f"anon-ip-{digest}"

    def redact_string(self, text: str) -> str:
        out = text

        out, n1 = _RE_PEM_BLOCK.subn("[REDACTED_PEM_PRIVATE_KEY]", out)
        self.stats.patterns_redacted += n1

        out, n2 = _RE_BOOTSTRAP_URI.subn("kdn://boot/v1/[REDACTED_BOOTSTRAP_URI]", out)
        self.stats.patterns_redacted += n2

        out, n3 = _RE_BEARER_TOKEN.subn("Bearer [REDACTED_TOKEN]", out)
        self.stats.patterns_redacted += n3

        out, n4 = _RE_CLI_SECRET_FLAG.subn(r"\1[REDACTED]", out)
        self.stats.patterns_redacted += n4

        def _kv_repl(m: re.Match[str]) -> str:
            if m.group(2).startswith("[REDACTED"):
                return m.group(0)
            self.stats.patterns_redacted += 1
            return f"{m.group(1)}=[REDACTED]"

        out = _RE_KV_SECRET.sub(_kv_repl, out)

        if self.anonymize_ips:
            def _ip_repl(m: re.Match[str]) -> str:
                ip = m.group(0)
                if ip in self._preserved_ips:
                    return ip
                self.stats.ips_anonymized += 1
                return self._pseudonymize_ip(ip)

            out = _RE_IPV4.sub(_ip_repl, out)

        return out

    def redact(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            cleaned: Dict[str, Any] = {}
            for k, v in obj.items():
                key_str = str(k)
                if self._is_sensitive_key(key_str):
                    cleaned[key_str] = f"[REDACTED:{key_str}]"
                    self.stats.keys_redacted += 1
                else:
                    cleaned[key_str] = self.redact(v)
            return cleaned
        if isinstance(obj, list):
            return [self.redact(item) for item in obj]
        if isinstance(obj, tuple):
            return [self.redact(item) for item in obj]
        if isinstance(obj, str):
            return self.redact_string(obj)
        return obj


def redact_sensitive_data(
    payload: Any,
    *,
    anonymize_ips: bool = True,
    salt: Optional[bytes] = None,
) -> Tuple[Any, RedactionStats]:
    """Scrub secrets and optionally pseudonymize IPv4 addresses in arbitrary JSON-like data."""
    redactor = DiagnosticRedactor(anonymize_ips=anonymize_ips, salt=salt)
    cleaned = redactor.redact(payload)
    return cleaned, redactor.stats


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _compute_bundle_digest(
    manifest_core: Dict[str, Any],
    section_hashes: Dict[str, str],
) -> str:
    envelope = {
        "manifest": manifest_core,
        "section_hashes": section_hashes,
    }
    return _sha256_hex(_canonical_json_bytes(envelope))


def _scan_for_unredacted_secrets(serialized_text: str) -> List[str]:
    findings: List[str] = []
    if _RE_PEM_BLOCK.search(serialized_text):
        findings.append("unredacted_pem_private_key")
    for m in _RE_BOOTSTRAP_URI.finditer(serialized_text):
        if "[REDACTED" not in m.group(0):
            findings.append("unredacted_bootstrap_uri")
            break
    for m in _RE_BEARER_TOKEN.finditer(serialized_text):
        if "[REDACTED" not in m.group(0):
            findings.append("unredacted_bearer_token")
            break
    return findings


def render_incident_report_markdown(
    manifest: Dict[str, Any],
    sections: Dict[str, Any],
) -> str:
    """Render a concise Markdown incident triage report embedded inside the diagnostic bundle."""
    autopsy = sections.get("blackout_autopsy") or {}
    host = sections.get("host_environment") or {}
    ja4 = sections.get("ja4_audit") or {}
    mimicry = sections.get("traffic_mimicry") or {}
    evasion = sections.get("evasion_matrix") or {}
    redaction = manifest.get("redaction_stats") or {}

    regime = autopsy.get("regime", "UNKNOWN")
    rec = autopsy.get("recommendation") or {}
    primary_carrier = rec.get("primary_carrier") or rec.get("carrier") or "n/a"
    cli_cmd = rec.get("cli_command") or rec.get("command") or "n/a"

    mim_metrics = mimicry.get("mimicry_metrics") or {}
    mim_score = mim_metrics.get("mimicry_score", "n/a")
    ml_evasion = mim_metrics.get("ml_evasion_improvement_pct", "n/a")

    winner = evasion.get("winner") or {}
    winner_name = winner.get("name", "n/a") if isinstance(winner, dict) else str(winner)
    winner_score = winner.get("score", "n/a") if isinstance(winner, dict) else "n/a"

    lines = [
        f"# KDN Censorship Diagnostic Incident Report (`{manifest.get('bundle_id')}`)",
        "",
        f"- **Schema:** `{manifest.get('schema_version')}`",
        f"- **Engine:** {manifest.get('engine_name')} `v{manifest.get('kdn_version')}`",
        f"- **Created (UTC epoch):** `{manifest.get('created_at')}`",
        f"- **Bundle SHA-256:** `{manifest.get('bundle_sha256')}`",
        f"- **HMAC Signed:** `{'yes' if manifest.get('hmac_sha256') else 'no'}`",
        "",
        "## 1. Host Environment",
        f"- **OS / Arch:** `{host.get('os', 'unknown')}` / `{host.get('arch', 'unknown')}`",
        f"- **Root / Privileged:** `{host.get('is_root', False)}`",
        f"- **Android Magisk / KernelSU:** `{host.get('magisk_detected', False)}` / `{host.get('kernelsu_detected', False)}`",
        f"- **Packet Tools:** `nft={host.get('has_nft', False)}`, `iptables={host.get('has_iptables', False)}`, `netsh={host.get('has_netsh', False)}`, `adb={host.get('has_adb', False)}`",
        "",
        "## 2. Blackout Autopsy",
        f"- **Detected Regime:** `{regime}`",
        f"- **Recommended Primary Carrier:** `{primary_carrier}`",
        f"- **Suggested CLI Command:** `{cli_cmd}`",
        "",
        "## 3. JA4 TLS Audit & Traffic Mimicry",
        f"- **Distinct JA4 Fingerprints:** `{ja4.get('distinct_ja4_count', 'n/a')}` (all distinct: `{ja4.get('all_distinct', 'n/a')}`)",
        f"- **Mimicry Profile:** `{mimicry.get('profile', 'skipped')}`",
        f"- **Mimicry Score / ML Evasion Gain:** `{mim_score}` / `{ml_evasion}%`",
        "",
        "## 4. DPI Evasion Matrix",
        f"- **Winning Strategy:** `{winner_name}` (score: `{winner_score}`)",
        f"- **Strategies Evaluated:** `{len(evasion.get('rows') or [])}`",
        "",
        "## 5. Privacy & Redaction Summary",
        f"- **Sensitive Keys Redacted:** `{redaction.get('keys_redacted', 0)}`",
        f"- **Secret Patterns Scrubbed:** `{redaction.get('patterns_redacted', 0)}`",
        f"- **IPv4 Addresses Anonymized:** `{redaction.get('ips_anonymized', 0)}` (enabled: `{redaction.get('anonymize_ips_enabled', True)}`)",
        "",
    ]
    return "\n".join(lines)


async def collect_diagnostic_bundle(
    *,
    simulate_regime: Optional[str] = "NIN_INTRANET_ONLY",
    mimicry_profile: str = "aparat_hls_video",
    sni: str = "cdn.aparat.com",
    include_live_mimicry: bool = True,
    include_evasion_matrix: bool = True,
    anonymize_ips: bool = True,
    extra_context: Optional[Dict[str, Any]] = None,
    signing_key: Optional[str] = None,
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Collect a complete, secret-redacted, checksummed KDN diagnostic bundle.

    Defaults to `simulate_regime='NIN_INTRANET_ONLY'` for deterministic offline/blackout
    operation; pass `simulate_regime=None` to run live network probes in BlackoutAutopsyProbe.
    """
    t0 = time.monotonic()
    if mimicry_profile not in BUILTIN_TRAFFIC_PROFILES:
        raise ValueError(
            f"Unknown mimicry_profile '{mimicry_profile}'. Choose from: {sorted(BUILTIN_TRAFFIC_PROFILES)}"
        )

    bundle_id = f"kdn-diag-{int(time.time())}-{secrets.token_hex(4)}"
    created_at = int(time.time())

    # 1. Host Environment
    host_env = detect_host_environment()
    host_env["python_version"] = platform.python_version()
    host_env["kdn_version"] = __version__

    # 2. Blackout Autopsy
    _sim_alias = {
        "OPEN_INTERNET": "open",
        "SNI_DPI_FILTERED": "dpi-sni",
        "NIN_INTRANET_ONLY": "nin-blackout",
        "DNS_ONLY_SURVIVAL": "dns-only",
        "TOTAL_RF_BLACKOUT": "total-cut",
    }
    sim_token = _sim_alias.get(simulate_regime, simulate_regime) if simulate_regime else None
    autopsy_res = await BlackoutAutopsyProbe.run(offline_simulation=sim_token)

    # 3. JA4 TLS ClientHello Audit
    ja4_res = audit_kdn_ja4_profiles(sni=sni)

    # 4. Live Adaptive Traffic Mimicry Verification (FakeHTTP loopback)
    if include_live_mimicry:
        mimicry_res = await run_live_traffic_mimicry_test(
            profile_name=mimicry_profile,
            payload_bytes=8192,
            sni=sni,
        )
    else:
        mimicry_res = {"skipped": True, "profile": mimicry_profile}

    # 5. Deterministic 6-Strategy DPI Evasion Matrix
    if include_evasion_matrix:
        evasion_report = await EvasionMatrixRunner().run()
        evasion_res = evasion_report.to_dict()
    else:
        evasion_res = {"skipped": True}

    raw_sections: Dict[str, Any] = {
        "host_environment": host_env,
        "blackout_autopsy": autopsy_res,
        "ja4_audit": ja4_res,
        "traffic_mimicry": mimicry_res,
        "evasion_matrix": evasion_res,
    }
    if extra_context is not None:
        raw_sections["extra_context"] = extra_context

    # Scrub all secrets & optionally pseudonymize IPv4 addresses
    redactor = DiagnosticRedactor(anonymize_ips=anonymize_ips)
    sections = redactor.redact(raw_sections)

    section_hashes: Dict[str, str] = {
        name: _sha256_hex(_canonical_json_bytes(content))
        for name, content in sorted(sections.items())
    }

    manifest_core: Dict[str, Any] = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "bundle_id": bundle_id,
        "engine_name": __engine_name__,
        "kdn_version": __version__,
        "created_at": created_at,
        "simulate_regime": simulate_regime,
        "sni": sni,
        "mimicry_profile": mimicry_profile,
        "sections": sorted(sections.keys()),
        "redaction_stats": redactor.stats.to_dict(),
    }

    bundle_sha256 = _compute_bundle_digest(manifest_core, section_hashes)
    hmac_sig: Optional[str] = None
    if signing_key:
        hmac_sig = hmac.new(
            signing_key.encode("utf-8"),
            bundle_sha256.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    manifest: Dict[str, Any] = {
        **manifest_core,
        "section_hashes": section_hashes,
        "bundle_sha256": bundle_sha256,
        "hmac_sha256": hmac_sig,
    }

    incident_report_md = render_incident_report_markdown(manifest, sections)
    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)

    bundle = {
        "manifest": manifest,
        "sections": sections,
        "incident_report_md": incident_report_md,
        "elapsed_ms": elapsed_ms,
    }

    if event_bus is not None and hasattr(event_bus, "publish"):
        event_bus.publish(
            {
                "event_type": "DIAGNOSTIC_BUNDLE_EXPORTED",
                "bundle_id": bundle_id,
                "regime": autopsy_res.get("regime"),
                "sections_count": len(sections),
                "keys_redacted": redactor.stats.keys_redacted,
                "ips_anonymized": redactor.stats.ips_anonymized,
                "bundle_sha256": bundle_sha256[:16],
                "signed": bool(hmac_sig),
                "elapsed_ms": elapsed_ms,
            }
        )

    return bundle


def export_diagnostic_archive(
    bundle: Dict[str, Any],
    output_path: Union[str, Path],
) -> Dict[str, Any]:
    """
    Write a collected diagnostic bundle to a portable `.tar.gz` (default) or `.zip` archive.
    Returns archive path, byte size, file count, and SHA-256 of the archive file itself.
    """
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)

    manifest = bundle["manifest"]
    sections = bundle["sections"]
    report_md = bundle.get("incident_report_md") or render_incident_report_markdown(manifest, sections)

    files: Dict[str, bytes] = {
        "manifest.json": (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "INCIDENT_REPORT.md": report_md.encode("utf-8"),
    }
    for name, content in sorted(sections.items()):
        files[f"sections/{name}.json"] = (json.dumps(content, indent=2, sort_keys=True) + "\n").encode("utf-8")

    is_zip = dest.suffix.lower() == ".zip"
    if is_zip:
        with zipfile.ZipFile(dest, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for rel_path, data in files.items():
                zf.writestr(rel_path, data)
    else:
        with tarfile.open(dest, "w:gz") as tf:
            for rel_path, data in files.items():
                info = tarfile.TarInfo(name=rel_path)
                info.size = len(data)
                info.mtime = int(manifest.get("created_at") or time.time())
                tf.addfile(info, io.BytesIO(data))

    raw_archive = dest.read_bytes()
    return {
        "archive_path": str(dest),
        "format": "zip" if is_zip else "tar.gz",
        "size_bytes": len(raw_archive),
        "file_count": len(files),
        "archive_sha256": _sha256_hex(raw_archive),
        "bundle_id": manifest.get("bundle_id"),
    }


def load_diagnostic_archive(archive_path: Union[str, Path]) -> Dict[str, Any]:
    """Load a previously exported `.tar.gz` or `.zip` diagnostic bundle back into memory."""
    src = Path(archive_path)
    if not src.exists():
        raise FileNotFoundError(f"Diagnostic archive not found: {src}")

    files: Dict[str, bytes] = {}
    if src.suffix.lower() == ".zip":
        with zipfile.ZipFile(src, "r") as zf:
            for name in zf.namelist():
                files[name] = zf.read(name)
    else:
        with tarfile.open(src, "r:gz") as tf:
            for member in tf.getmembers():
                if member.isfile():
                    f = tf.extractfile(member)
                    if f is not None:
                        files[member.name] = f.read()

    if "manifest.json" not in files:
        raise ValueError("Invalid diagnostic archive: missing manifest.json")

    manifest = json.loads(files["manifest.json"].decode("utf-8"))
    sections: Dict[str, Any] = {}
    for rel_path, data in sorted(files.items()):
        if rel_path.startswith("sections/") and rel_path.endswith(".json"):
            sec_name = rel_path[len("sections/") : -len(".json")]
            sections[sec_name] = json.loads(data.decode("utf-8"))

    report_md = files.get("INCIDENT_REPORT.md", b"").decode("utf-8", errors="replace")
    return {
        "manifest": manifest,
        "sections": sections,
        "incident_report_md": report_md,
    }


def verify_diagnostic_bundle(
    bundle_or_path: Union[Dict[str, Any], str, Path],
    *,
    signing_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Verify integrity (per-section SHA-256 + canonical bundle_sha256), optional HMAC-SHA256
    signature, and unredacted-secret leak absence for an in-memory bundle or archive path.
    """
    if isinstance(bundle_or_path, (str, Path)):
        bundle = load_diagnostic_archive(bundle_or_path)
    else:
        bundle = bundle_or_path

    manifest = bundle.get("manifest") or {}
    sections = bundle.get("sections") or {}
    expected_hashes = manifest.get("section_hashes") or {}

    mismatched_sections: List[str] = []
    missing_sections: List[str] = []
    recomputed_hashes: Dict[str, str] = {}

    for sec_name, expected_digest in sorted(expected_hashes.items()):
        if sec_name not in sections:
            missing_sections.append(sec_name)
            continue
        actual_digest = _sha256_hex(_canonical_json_bytes(sections[sec_name]))
        recomputed_hashes[sec_name] = actual_digest
        if not hmac.compare_digest(actual_digest, str(expected_digest)):
            mismatched_sections.append(sec_name)

    extra_sections = sorted(set(sections.keys()) - set(expected_hashes.keys()))

    manifest_core = {
        k: v
        for k, v in manifest.items()
        if k not in {"section_hashes", "bundle_sha256", "hmac_sha256"}
    }
    expected_bundle_sha = str(manifest.get("bundle_sha256") or "")
    actual_bundle_sha = _compute_bundle_digest(manifest_core, expected_hashes)
    bundle_hash_ok = bool(expected_bundle_sha) and hmac.compare_digest(actual_bundle_sha, expected_bundle_sha)

    sections_ok = (
        len(missing_sections) == 0
        and len(mismatched_sections) == 0
        and len(extra_sections) == 0
        and len(expected_hashes) > 0
    )

    recorded_hmac = manifest.get("hmac_sha256")
    hmac_checked = False
    hmac_ok: Optional[bool] = None
    if signing_key is not None:
        hmac_checked = True
        if not recorded_hmac:
            hmac_ok = False
        else:
            expected_hmac = hmac.new(
                signing_key.encode("utf-8"),
                expected_bundle_sha.encode("utf-8"),
                hashlib.sha256,
            ).hexdigest()
            hmac_ok = hmac.compare_digest(expected_hmac, str(recorded_hmac))

    serialized = json.dumps(sections, ensure_ascii=False) + "\n" + str(bundle.get("incident_report_md") or "")
    leak_findings = _scan_for_unredacted_secrets(serialized)
    leak_check_clean = len(leak_findings) == 0

    valid = sections_ok and bundle_hash_ok and leak_check_clean and (hmac_ok is not False)
    return {
        "valid": valid,
        "bundle_id": manifest.get("bundle_id"),
        "schema_version": manifest.get("schema_version"),
        "sections_ok": sections_ok,
        "bundle_hash_ok": bundle_hash_ok,
        "hmac_checked": hmac_checked,
        "hmac_ok": hmac_ok,
        "leak_check_clean": leak_check_clean,
        "leak_findings": leak_findings,
        "missing_sections": missing_sections,
        "mismatched_sections": mismatched_sections,
        "extra_sections": extra_sections,
    }


async def run_diagnostic_bundle_selftest(
    *,
    simulate_regime: str = "NIN_INTRANET_ONLY",
    mimicry_profile: str = "aparat_hls_video",
    sni: str = "cdn.aparat.com",
    signing_key: str = "kdn-diag-selftest-hmac-key",
    event_bus: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    End-to-end self-test verifying secret redaction, IP pseudonymization, `.tar.gz` archive
    roundtrip, HMAC signature verification, and tamper detection.
    """
    t0 = time.monotonic()
    canary_context = {
        "operator_note": "Testing exit 203.0.113.77 with --passphrase super-secret-pass and kdn://boot/v1/ABCDEFGH12345678",
        "psk": "top-secret-psk-value-999",
        "api_token": "Bearer eyJhbGciOiJIUzI1NiJ9.canarytoken",
        "public_resolver_check": "8.8.8.8",
        "sinkhole_seen": "10.10.34.34",
    }
    bundle = await collect_diagnostic_bundle(
        simulate_regime=simulate_regime,
        mimicry_profile=mimicry_profile,
        sni=sni,
        include_live_mimicry=True,
        include_evasion_matrix=True,
        anonymize_ips=True,
        extra_context=canary_context,
        signing_key=signing_key,
        event_bus=event_bus,
    )

    with tempfile.TemporaryDirectory(prefix="kdn_diag_selftest_") as td:
        tar_path = Path(td) / "snapshot.kdn-diag.tar.gz"
        archive_info = export_diagnostic_archive(bundle, tar_path)
        verify_ok = verify_diagnostic_bundle(tar_path, signing_key=signing_key)
        verify_bad_key = verify_diagnostic_bundle(tar_path, signing_key="wrong-key")

        # Tamper with a section in memory and confirm verification fails
        tampered = load_diagnostic_archive(tar_path)
        tampered["sections"]["host_environment"]["tampered"] = True
        verify_tampered = verify_diagnostic_bundle(tampered, signing_key=signing_key)

    serialized = json.dumps(bundle["sections"])
    canaries_scrubbed = (
        "top-secret-psk-value-999" not in serialized
        and "super-secret-pass" not in serialized
        and "ABCDEFGH12345678" not in serialized
        and "203.0.113.77" not in serialized
        and "10.10.34.34" in serialized
        and "8.8.8.8" in serialized
    )

    passed = bool(
        verify_ok["valid"]
        and verify_ok["hmac_ok"] is True
        and verify_bad_key["valid"] is False
        and verify_tampered["valid"] is False
        and canaries_scrubbed
    )
    return {
        "passed": passed,
        "bundle_id": bundle["manifest"]["bundle_id"],
        "regime": bundle["sections"]["blackout_autopsy"].get("regime"),
        "sections_count": len(bundle["sections"]),
        "redaction_stats": bundle["manifest"]["redaction_stats"],
        "archive_size_bytes": archive_info["size_bytes"],
        "canaries_scrubbed": canaries_scrubbed,
        "verify_valid": verify_ok["valid"],
        "bad_hmac_rejected": verify_bad_key["valid"] is False,
        "tamper_detected": verify_tampered["valid"] is False,
        "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
    }
