"""
Project KDN v2.59.0 — Windows Task Scheduler & Linux systemd Unattended
Multi-Day Field-Study Collector Packager (`kdn.platforms.host_study_service`)
=============================================================================

Generates deterministic, zero-PII, cryptographically verified unattended
field-study collector bundles for desktop/server hosts:

- **Linux (`systemd`)**: hardened `kdn-study.service` + `kdn-study.timer`
  (with `RandomizedDelaySec` jitter to avoid periodic DPI signature lock-on),
  `kdn-study.conf`, POSIX `collect_snapshot.sh`, `install.sh`, `uninstall.sh`,
  and `MANIFEST.json` with SHA-256 digests.
- **Windows (Task Scheduler)**: Task Scheduler 1.2 `kdn-study-task.xml`
  (with `RunOnlyIfNetworkAvailable`, configurable battery guard, and
  `MultipleInstancesPolicy=IgnoreNew`), `kdn-study.conf.json`, PowerShell
  `collect_snapshot.ps1`, `install.ps1`, `uninstall.ps1`, and `MANIFEST.json`.

Strictly enforces zero-PII script hygiene (no usernames, hostnames, MAC
addresses, Wi-Fi SSIDs, machine-ids, or external subscriber-IP reflectors)
and honest evidence provenance (`dry_run_demo` vs. live host measurements).
"""

from __future__ import annotations

import hashlib
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


SCHEMA_VERSION = "kdn.host_study_service.v1"
SUPPORTED_HOST_OSES: Tuple[str, ...] = ("linux", "windows")

REQUIRED_LINUX_ENTRIES: Tuple[str, ...] = (
    "MANIFEST.json",
    "collect_snapshot.sh",
    "install.sh",
    "kdn-study.conf",
    "kdn-study.service",
    "kdn-study.timer",
    "uninstall.sh",
)

REQUIRED_WINDOWS_ENTRIES: Tuple[str, ...] = (
    "MANIFEST.json",
    "collect_snapshot.ps1",
    "install.ps1",
    "kdn-study-task.xml",
    "kdn-study.conf.json",
    "uninstall.ps1",
)

FORBIDDEN_HOST_PII_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("whoami_username", re.compile(r"\bwhoami\b", re.IGNORECASE)),
    ("env_username", re.compile(r"\$env:(?:USERNAME|USERDOMAIN|COMPUTERNAME)\b", re.IGNORECASE)),
    ("hostname_cmd", re.compile(r"(?:^|[;\s|`$(])hostname(?:\s|$|[;)`\"'])", re.IGNORECASE)),
    ("etc_hostname_or_machine_id", re.compile(r"/etc/(?:hostname|machine-id)\b", re.IGNORECASE)),
    ("mac_address_read", re.compile(r"\bgetmac\b|/sys/class/net/[^/\s]+/address|\bMacAddress\b", re.IGNORECASE)),
    ("wifi_ssid_read", re.compile(r"\bnetsh\s+wlan\b|\bnmcli\b.*wifi|\biwgetid\b", re.IGNORECASE)),
    ("external_ip_reflector", re.compile(r"ifconfig\.me|icanhazip\.com|api\.ipify\.org", re.IGNORECASE)),
)

_SAFE_SLUG_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_DETERMINISTIC_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def _sanitize_slug(raw: str, default: str) -> str:
    cleaned = _SAFE_SLUG_RE.sub("-", (raw or "").strip().lower()).strip("-.")
    return cleaned[:48] if cleaned else default


def _clamp_int(val: int, lo: int, hi: int) -> int:
    return max(lo, min(hi, int(val)))


def _iso8601_duration(seconds: int) -> str:
    sec = max(1, int(seconds))
    hours, rem = divmod(sec, 3600)
    minutes, secs = divmod(rem, 60)
    parts = ["PT"]
    if hours:
        parts.append(f"{hours}H")
    if minutes:
        parts.append(f"{minutes}M")
    if secs or (not hours and not minutes):
        parts.append(f"{secs}S")
    return "".join(parts)


@dataclass
class HostStudyServiceConfig:
    target_os: str = "linux"
    isp_label: str = "isp-field"
    interval_sec: int = 3600
    randomized_delay_sec: int = 180
    max_bundles_retained: int = 48
    output_dir: str = ""
    kdn_python_bin: str = ""
    service_name: str = "kdn-field-study"
    require_default_route: bool = True
    disallow_on_battery: bool = False
    dry_run_demo: bool = False

    def normalized(self) -> "HostStudyServiceConfig":
        os_norm = (self.target_os or "linux").strip().lower()
        if os_norm not in SUPPORTED_HOST_OSES:
            raise ValueError(
                f"Unsupported target_os '{self.target_os}'. Expected one of {SUPPORTED_HOST_OSES}."
            )
        default_out = (
            "/var/lib/kdn-study/bundles"
            if os_norm == "linux"
            else r"C:\ProgramData\KDN-Study\bundles"
        )
        default_py = "python3" if os_norm == "linux" else "python.exe"
        return HostStudyServiceConfig(
            target_os=os_norm,
            isp_label=_sanitize_slug(self.isp_label, "isp-field"),
            interval_sec=_clamp_int(self.interval_sec, 300, 86400),
            randomized_delay_sec=_clamp_int(self.randomized_delay_sec, 0, 1800),
            max_bundles_retained=_clamp_int(self.max_bundles_retained, 1, 336),
            output_dir=(self.output_dir or default_out).strip(),
            kdn_python_bin=(self.kdn_python_bin or default_py).strip(),
            service_name=_sanitize_slug(self.service_name, "kdn-field-study"),
            require_default_route=bool(self.require_default_route),
            disallow_on_battery=bool(self.disallow_on_battery),
            dry_run_demo=bool(self.dry_run_demo),
        )


def audit_host_study_scripts_pii(scripts: Dict[str, str]) -> Dict[str, Any]:
    """Scan all generated scripts, configs, and service units for forbidden PII reads."""
    violations: List[Dict[str, Any]] = []
    for filename, content in sorted(scripts.items()):
        for lineno, line in enumerate(content.splitlines(), start=1):
            for rule_name, pattern in FORBIDDEN_HOST_PII_PATTERNS:
                if pattern.search(line):
                    violations.append(
                        {
                            "file": filename,
                            "line": lineno,
                            "rule": rule_name,
                            "snippet": line.strip()[:120],
                        }
                    )
    return {
        "passed": len(violations) == 0,
        "files_scanned": len(scripts),
        "violation_count": len(violations),
        "violations": violations,
    }


def _render_linux_files(cfg: HostStudyServiceConfig) -> Dict[str, str]:
    provenance_mode = "dry_run_demo" if cfg.dry_run_demo else "live_host_field_study"
    conf = "\n".join(
        [
            "# Project KDN v2.59.0 — Linux systemd Unattended Field-Study Collector Config",
            f'KDN_SERVICE_NAME="{cfg.service_name}"',
            f'KDN_ISP_LABEL="{cfg.isp_label}"',
            f'KDN_OUTPUT_DIR="{cfg.output_dir}"',
            f'KDN_PYTHON_BIN="{cfg.kdn_python_bin}"',
            f"KDN_INTERVAL_SEC={cfg.interval_sec}",
            f"KDN_RANDOMIZED_DELAY_SEC={cfg.randomized_delay_sec}",
            f"KDN_MAX_BUNDLES={cfg.max_bundles_retained}",
            f"KDN_REQUIRE_DEFAULT_ROUTE={1 if cfg.require_default_route else 0}",
            f"KDN_DRY_RUN_DEMO={1 if cfg.dry_run_demo else 0}",
            f'KDN_PROVENANCE_MODE="{provenance_mode}"',
            "",
        ]
    )

    collect_sh = "\n".join(
        [
            "#!/bin/sh",
            "# Project KDN v2.59.0 — Zero-PII Linux Unattended Snapshot Collector",
            "set -eu",
            "",
            'CONF_FILE="${KDN_STUDY_CONF:-/etc/kdn-study/kdn-study.conf}"',
            'if [ -f "$CONF_FILE" ]; then',
            '  . "$CONF_FILE"',
            "fi",
            "",
            f'ISP_LABEL="${{KDN_ISP_LABEL:-{cfg.isp_label}}}"',
            f'OUT_DIR="${{KDN_OUTPUT_DIR:-{cfg.output_dir}}}"',
            f'PY_BIN="${{KDN_PYTHON_BIN:-{cfg.kdn_python_bin}}}"',
            f'MAX_BUNDLES="${{KDN_MAX_BUNDLES:-{cfg.max_bundles_retained}}}"',
            f'REQ_ROUTE="${{KDN_REQUIRE_DEFAULT_ROUTE:-{1 if cfg.require_default_route else 0}}}"',
            f'DRY_DEMO="${{KDN_DRY_RUN_DEMO:-{1 if cfg.dry_run_demo else 0}}}"',
            "",
            'mkdir -p "$OUT_DIR"',
            "",
            'if [ "$REQ_ROUTE" = "1" ] && command -v ip >/dev/null 2>&1; then',
            "  if ! ip route show default 2>/dev/null | grep -q '^default'; then",
            '    echo "[kdn-study] skip: no default route present"',
            "    exit 0",
            "  fi",
            "fi",
            "",
            'TS="$(date -u +%Y%m%dT%H%M%SZ)"',
            'BUNDLE_ZIP="${OUT_DIR}/kdn_${ISP_LABEL}_${TS}.zip"',
            "",
            'if [ "$DRY_DEMO" = "1" ]; then',
            '  "$PY_BIN" -m kdn.cli study-pack --isp-label "$ISP_LABEL" --out-zip "$BUNDLE_ZIP" --dry-run-demo',
            "else",
            '  "$PY_BIN" -m kdn.cli study-pack --isp-label "$ISP_LABEL" --out-zip "$BUNDLE_ZIP"',
            "fi",
            "",
            "# Rolling retention cap: keep newest MAX_BUNDLES archives",
            'COUNT=0',
            'for f in $(ls -1t "${OUT_DIR}"/kdn_*.zip 2>/dev/null || true); do',
            '  COUNT=$((COUNT + 1))',
            '  if [ "$COUNT" -gt "$MAX_BUNDLES" ]; then',
            '    rm -f "$f"',
            "  fi",
            "done",
            "",
        ]
    )

    ac_condition = "ConditionACPower=true\n" if cfg.disallow_on_battery else ""
    service_unit = (
        "[Unit]\n"
        f"Description=Project KDN Unattended Zero-PII Field-Study Collector ({cfg.isp_label})\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n"
        f"{ac_condition}\n"
        "[Service]\n"
        "Type=oneshot\n"
        "ExecStart=/usr/local/libexec/kdn-study/collect_snapshot.sh\n"
        "Environment=KDN_STUDY_CONF=/etc/kdn-study/kdn-study.conf\n"
        "NoNewPrivileges=yes\n"
        "PrivateTmp=yes\n"
        "ProtectSystem=strict\n"
        "ProtectHome=yes\n"
        f"ReadWritePaths={cfg.output_dir}\n"
        "TimeoutStartSec=300\n"
        "\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )

    timer_unit = (
        "[Unit]\n"
        f"Description=Periodic timer for Project KDN Field-Study Collector ({cfg.isp_label})\n"
        "\n"
        "[Timer]\n"
        "OnBootSec=2min\n"
        f"OnUnitActiveSec={cfg.interval_sec}s\n"
        f"RandomizedDelaySec={cfg.randomized_delay_sec}s\n"
        "Persistent=true\n"
        f"Unit={cfg.service_name}.service\n"
        "\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )

    install_sh = "\n".join(
        [
            "#!/bin/sh",
            "# Project KDN v2.59.0 — Install Linux systemd Field-Study Collector",
            "set -eu",
            'SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"',
            f'SVC="{cfg.service_name}"',
            "",
            'install -d -m 0755 /etc/kdn-study /usr/local/libexec/kdn-study',
            f'install -d -m 0750 "{cfg.output_dir}"',
            'install -m 0644 "${SCRIPT_DIR}/kdn-study.conf" /etc/kdn-study/kdn-study.conf',
            'install -m 0755 "${SCRIPT_DIR}/collect_snapshot.sh" /usr/local/libexec/kdn-study/collect_snapshot.sh',
            'install -m 0644 "${SCRIPT_DIR}/kdn-study.service" "/etc/systemd/system/${SVC}.service"',
            'install -m 0644 "${SCRIPT_DIR}/kdn-study.timer" "/etc/systemd/system/${SVC}.timer"',
            "",
            "systemctl daemon-reload",
            'systemctl enable --now "${SVC}.timer"',
            'echo "[kdn-study] installed and started ${SVC}.timer"',
            "",
        ]
    )

    uninstall_sh = "\n".join(
        [
            "#!/bin/sh",
            "# Project KDN v2.59.0 — Uninstall Linux systemd Field-Study Collector",
            "set -eu",
            f'SVC="{cfg.service_name}"',
            'systemctl disable --now "${SVC}.timer" 2>/dev/null || true',
            'rm -f "/etc/systemd/system/${SVC}.service" "/etc/systemd/system/${SVC}.timer"',
            "rm -f /usr/local/libexec/kdn-study/collect_snapshot.sh /etc/kdn-study/kdn-study.conf",
            "systemctl daemon-reload",
            'echo "[kdn-study] removed ${SVC} units (collected bundles preserved)"',
            "",
        ]
    )

    return {
        "kdn-study.conf": conf,
        "collect_snapshot.sh": collect_sh,
        "kdn-study.service": service_unit,
        "kdn-study.timer": timer_unit,
        "install.sh": install_sh,
        "uninstall.sh": uninstall_sh,
    }


def _render_windows_files(cfg: HostStudyServiceConfig) -> Dict[str, str]:
    provenance_mode = "dry_run_demo" if cfg.dry_run_demo else "live_host_field_study"
    conf_obj = {
        "schema_version": SCHEMA_VERSION,
        "service_name": cfg.service_name,
        "isp_label": cfg.isp_label,
        "output_dir": cfg.output_dir,
        "kdn_python_bin": cfg.kdn_python_bin,
        "interval_sec": cfg.interval_sec,
        "randomized_delay_sec": cfg.randomized_delay_sec,
        "max_bundles_retained": cfg.max_bundles_retained,
        "require_default_route": cfg.require_default_route,
        "disallow_on_battery": cfg.disallow_on_battery,
        "dry_run_demo": cfg.dry_run_demo,
        "provenance_mode": provenance_mode,
    }
    conf_json = json.dumps(conf_obj, indent=2) + "\n"

    interval_iso = _iso8601_duration(cfg.interval_sec)
    delay_iso = _iso8601_duration(cfg.randomized_delay_sec) if cfg.randomized_delay_sec > 0 else "PT0S"
    disallow_bat = "true" if cfg.disallow_on_battery else "false"
    req_net = "true" if cfg.require_default_route else "false"

    task_xml = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">\n'
        "  <RegistrationInfo>\n"
        f"    <Description>Project KDN v2.59.0 Unattended Zero-PII Field-Study Collector ({cfg.isp_label})</Description>\n"
        f"    <URI>\\KDN\\{cfg.service_name}</URI>\n"
        "  </RegistrationInfo>\n"
        "  <Triggers>\n"
        "    <TimeTrigger>\n"
        "      <Repetition>\n"
        f"        <Interval>{interval_iso}</Interval>\n"
        "        <StopAtDurationEnd>false</StopAtDurationEnd>\n"
        "      </Repetition>\n"
        "      <StartBoundary>2026-01-01T00:05:00Z</StartBoundary>\n"
        f"      <RandomDelay>{delay_iso}</RandomDelay>\n"
        "      <Enabled>true</Enabled>\n"
        "    </TimeTrigger>\n"
        "  </Triggers>\n"
        "  <Settings>\n"
        "    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n"
        f"    <DisallowStartIfOnBatteries>{disallow_bat}</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <StartWhenAvailable>true</StartWhenAvailable>\n"
        f"    <RunOnlyIfNetworkAvailable>{req_net}</RunOnlyIfNetworkAvailable>\n"
        "    <Enabled>true</Enabled>\n"
        "    <Hidden>true</Hidden>\n"
        "    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>\n"
        "  </Settings>\n"
        "  <Actions Context=\"Author\">\n"
        "    <Exec>\n"
        "      <Command>powershell.exe</Command>\n"
        '      <Arguments>-NoProfile -ExecutionPolicy Bypass -File "C:\\ProgramData\\KDN-Study\\collect_snapshot.ps1"</Arguments>\n'
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n"
    )

    collect_ps1 = "\n".join(
        [
            "# Project KDN v2.59.0 - Zero-PII Windows Unattended Snapshot Collector",
            '$ErrorActionPreference = "Stop"',
            '$ConfPath = "C:\\ProgramData\\KDN-Study\\kdn-study.conf.json"',
            '$Conf = Get-Content -Raw -Path $ConfPath | ConvertFrom-Json',
            '$OutDir = $Conf.output_dir',
            'New-Item -ItemType Directory -Force -Path $OutDir | Out-Null',
            "",
            'if ($Conf.require_default_route) {',
            '  $Route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1',
            '  if (-not $Route) {',
            '    Write-Output "[kdn-study] skip: no IPv4 default route present"',
            '    exit 0',
            "  }",
            "}",
            "",
            '$Ts = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")',
            '$BundleZip = Join-Path $OutDir ("kdn_" + $Conf.isp_label + "_" + $Ts + ".zip")',
            '$PyArgs = @("-m", "kdn.cli", "study-pack", "--isp-label", $Conf.isp_label, "--out-zip", $BundleZip)',
            'if ($Conf.dry_run_demo) { $PyArgs += "--dry-run-demo" }',
            '& $Conf.kdn_python_bin @PyArgs',
            "",
            "# Rolling retention cap",
            '$Files = Get-ChildItem -Path $OutDir -Filter "kdn_*.zip" | Sort-Object LastWriteTimeUtc -Descending',
            'if ($Files.Count -gt [int]$Conf.max_bundles_retained) {',
            '  $Files | Select-Object -Skip ([int]$Conf.max_bundles_retained) | Remove-Item -Force',
            "}",
            "",
        ]
    )

    install_ps1 = "\n".join(
        [
            "# Project KDN v2.59.0 - Install Windows Task Scheduler Field-Study Collector",
            '$ErrorActionPreference = "Stop"',
            '$BaseDir = "C:\\ProgramData\\KDN-Study"',
            'New-Item -ItemType Directory -Force -Path $BaseDir | Out-Null',
            'Copy-Item -Force -Path (Join-Path $PSScriptRoot "kdn-study.conf.json") -Destination (Join-Path $BaseDir "kdn-study.conf.json")',
            'Copy-Item -Force -Path (Join-Path $PSScriptRoot "collect_snapshot.ps1") -Destination (Join-Path $BaseDir "collect_snapshot.ps1")',
            f'$TaskName = "\\KDN\\{cfg.service_name}"',
            '$XmlPath = Join-Path $PSScriptRoot "kdn-study-task.xml"',
            'schtasks.exe /Create /TN $TaskName /XML $XmlPath /F',
            'Write-Output "[kdn-study] registered Windows Scheduled Task $TaskName"',
            "",
        ]
    )

    uninstall_ps1 = "\n".join(
        [
            "# Project KDN v2.59.0 - Uninstall Windows Task Scheduler Field-Study Collector",
            '$ErrorActionPreference = "SilentlyContinue"',
            f'$TaskName = "\\KDN\\{cfg.service_name}"',
            'schtasks.exe /Delete /TN $TaskName /F',
            'Remove-Item -Force -Path "C:\\ProgramData\\KDN-Study\\collect_snapshot.ps1", "C:\\ProgramData\\KDN-Study\\kdn-study.conf.json"',
            'Write-Output "[kdn-study] removed Windows Scheduled Task $TaskName (collected bundles preserved)"',
            "",
        ]
    )

    return {
        "kdn-study.conf.json": conf_json,
        "kdn-study-task.xml": task_xml,
        "collect_snapshot.ps1": collect_ps1,
        "install.ps1": install_ps1,
        "uninstall.ps1": uninstall_ps1,
    }


def verify_host_study_service_zip_bytes(
    zip_bytes: bytes,
    target_os: Optional[str] = None,
) -> Dict[str, Any]:
    """Verify structure, digests, line endings, XML validity, and zero-PII hygiene of a host study bundle."""
    errors: List[str] = []
    text_files: Dict[str, str] = {}

    try:
        zf = zipfile.ZipFile(io.BytesIO(zip_bytes), "r")
    except zipfile.BadZipFile as exc:
        return {"ok": False, "errors": [f"Invalid ZIP archive: {exc}"]}

    with zf:
        names = set(zf.namelist())
        if "MANIFEST.json" not in names:
            return {"ok": False, "errors": ["Missing MANIFEST.json in archive."]}

        try:
            manifest = json.loads(zf.read("MANIFEST.json").decode("utf-8"))
        except Exception as exc:
            return {"ok": False, "errors": [f"Corrupt MANIFEST.json: {exc}"]}

        resolved_os = (target_os or manifest.get("target_os") or "linux").strip().lower()
        required = REQUIRED_LINUX_ENTRIES if resolved_os == "linux" else REQUIRED_WINDOWS_ENTRIES
        missing = sorted(set(required) - names)
        if missing:
            errors.append(f"Missing required {resolved_os} entries: {missing}")

        manifest_files = manifest.get("files", {})
        if not isinstance(manifest_files, dict) or not manifest_files:
            errors.append("MANIFEST.json missing non-empty 'files' digest map.")
        else:
            for fname, expected_sha in sorted(manifest_files.items()):
                if fname not in names:
                    errors.append(f"Manifest entry missing from ZIP: {fname}")
                    continue
                raw = zf.read(fname)
                actual_sha = hashlib.sha256(raw).hexdigest()
                if actual_sha != expected_sha:
                    errors.append(
                        f"SHA-256 mismatch for {fname}: expected {expected_sha[:12]}..., got {actual_sha[:12]}..."
                    )

        for fname in sorted(names):
            raw = zf.read(fname)
            try:
                decoded = raw.decode("utf-8")
            except UnicodeDecodeError:
                errors.append(f"Non-UTF-8 file in host study bundle: {fname}")
                continue
            text_files[fname] = decoded

            if resolved_os == "linux" and fname.endswith((".sh", ".service", ".timer", ".conf")):
                if "\r\n" in decoded:
                    errors.append(f"CRLF line endings forbidden in Linux file: {fname}")
                if fname.endswith(".sh") and not decoded.startswith("#!/bin/sh\n"):
                    errors.append(f"Missing POSIX #!/bin/sh shebang in {fname}")

            if resolved_os == "windows" and fname == "kdn-study-task.xml":
                try:
                    root = ET.fromstring(decoded)
                    if not root.tag.endswith("Task"):
                        errors.append(f"Unexpected root XML element in {fname}: {root.tag}")
                except ET.ParseError as exc:
                    errors.append(f"Invalid XML in {fname}: {exc}")

    pii_audit = audit_host_study_scripts_pii(text_files)
    if not pii_audit["passed"]:
        errors.append(f"PII audit failed with {pii_audit['violation_count']} violation(s).")

    return {
        "ok": len(errors) == 0,
        "target_os": resolved_os,
        "file_count": len(text_files),
        "pii_audit": pii_audit,
        "errors": errors,
    }


def build_host_study_service_bundle(
    cfg: HostStudyServiceConfig,
    out_zip_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Build, cryptographically seal, and self-verify a Linux or Windows host study collector ZIP."""
    norm = cfg.normalized()
    files = _render_linux_files(norm) if norm.target_os == "linux" else _render_windows_files(norm)
    pii_audit = audit_host_study_scripts_pii(files)

    digests = {
        fname: hashlib.sha256(content.encode("utf-8")).hexdigest()
        for fname, content in sorted(files.items())
    }
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "target_os": norm.target_os,
        "service_name": norm.service_name,
        "isp_label": norm.isp_label,
        "interval_sec": norm.interval_sec,
        "randomized_delay_sec": norm.randomized_delay_sec,
        "max_bundles_retained": norm.max_bundles_retained,
        "output_dir": norm.output_dir,
        "provenance_mode": "dry_run_demo" if norm.dry_run_demo else "live_host_field_study",
        "files": digests,
    }
    all_files = dict(files)
    all_files["MANIFEST.json"] = json.dumps(manifest, indent=2, sort_keys=True) + "\n"

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname in sorted(all_files.keys()):
            zi = zipfile.ZipInfo(filename=fname, date_time=_DETERMINISTIC_ZIP_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            mode = 0o755 if fname.endswith(".sh") else 0o644
            zi.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zi, all_files[fname].encode("utf-8"))

    zip_bytes = buf.getvalue()
    zip_sha256 = hashlib.sha256(zip_bytes).hexdigest()
    verification = verify_host_study_service_zip_bytes(zip_bytes, target_os=norm.target_os)

    written_path: Optional[str] = None
    if out_zip_path is not None:
        out_path = Path(out_zip_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(zip_bytes)
        written_path = str(out_path)

    zip_filename = f"kdn-host-study-{norm.target_os}-{norm.isp_label}.zip"
    return {
        "ok": bool(verification["ok"] and pii_audit["passed"]),
        "schema_version": SCHEMA_VERSION,
        "target_os": norm.target_os,
        "service_name": norm.service_name,
        "isp_label": norm.isp_label,
        "interval_sec": norm.interval_sec,
        "randomized_delay_sec": norm.randomized_delay_sec,
        "max_bundles_retained": norm.max_bundles_retained,
        "output_dir": norm.output_dir,
        "provenance_mode": manifest["provenance_mode"],
        "zip_filename": zip_filename,
        "zip_size_bytes": len(zip_bytes),
        "zip_sha256": zip_sha256,
        "file_count": len(all_files),
        "files": sorted(all_files.keys()),
        "pii_audit": pii_audit,
        "verification": verification,
        "out_zip_path": written_path,
        "_bundle_zip_bytes": zip_bytes,
    }


def build_host_study_service_os_plan(
    target_os: str = "linux",
    service_name: str = "kdn-field-study",
) -> Dict[str, Any]:
    """Return concrete operator install/check/uninstall commands for Windows, Linux, and Rooted Android."""
    os_norm = (target_os or "linux").strip().lower()
    svc = _sanitize_slug(service_name, "kdn-field-study")
    if os_norm == "windows":
        return {
            "target_os": "windows",
            "install_commands": [
                "Expand-Archive -Path kdn-host-study-windows-*.zip -DestinationPath .\\kdn-study-pkg -Force",
                "powershell.exe -ExecutionPolicy Bypass -File .\\kdn-study-pkg\\install.ps1",
            ],
            "verify_commands": [
                f'schtasks.exe /Query /TN "\\KDN\\{svc}" /V /FO LIST',
                'Get-ChildItem "C:\\ProgramData\\KDN-Study\\bundles"',
            ],
            "uninstall_commands": [
                "powershell.exe -ExecutionPolicy Bypass -File .\\kdn-study-pkg\\uninstall.ps1",
            ],
        }
    if os_norm == "android-root":
        return {
            "target_os": "android-root",
            "note": "For Rooted Android (su), use `kdn android-study-module` to build the Magisk/KernelSU ZIP module.",
            "install_commands": [
                "kdn android-study-module --isp-label auto --out-zip kdn-field-study-magisk.zip",
                "adb push kdn-field-study-magisk.zip /sdcard/Download/",
                "adb shell su -c 'magisk --install-module /sdcard/Download/kdn-field-study-magisk.zip'",
            ],
        }
    return {
        "target_os": "linux",
        "install_commands": [
            "unzip -o kdn-host-study-linux-*.zip -d ./kdn-study-pkg",
            "sudo sh ./kdn-study-pkg/install.sh",
        ],
        "verify_commands": [
            f"systemctl list-timers --all '{svc}.timer'",
            f"journalctl -u '{svc}.service' -n 30 --no-pager",
        ],
        "uninstall_commands": [
            "sudo sh ./kdn-study-pkg/uninstall.sh",
        ],
    }


__all__ = [
    "SCHEMA_VERSION",
    "SUPPORTED_HOST_OSES",
    "REQUIRED_LINUX_ENTRIES",
    "REQUIRED_WINDOWS_ENTRIES",
    "FORBIDDEN_HOST_PII_PATTERNS",
    "HostStudyServiceConfig",
    "audit_host_study_scripts_pii",
    "build_host_study_service_bundle",
    "verify_host_study_service_zip_bytes",
    "build_host_study_service_os_plan",
]
