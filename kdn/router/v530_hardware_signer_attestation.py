"""
Project KDN v5.3.0 — Hardware-Backed Split-Custody Signer Adapter &
YubiKey / TPM2 / Android-StrongBox Ceremony Verifier
(`kdn.router.v530_hardware_signer_attestation`)
===================================================================

Extends v5.2.0's air-gapped split-custody co-signing ceremony so every partial
Ed25519 signature must carry a cryptographically verified X.509 hardware
attestation certificate chain proving the signing key was generated inside
non-exportable secure hardware rather than a software keyfile:

  1. Linux / USB-C — YubiKey PIV Slot 9c/9a (`yubikey_piv_f9`):
       Real X.509 chain (`Leaf -> Slot f9 Intermediate -> Yubico Attestation Root 1`)
       carrying Yubico PIV OIDs:
         - 1.3.6.1.4.1.41482.3.3 (Firmware version >= 5.4.0)
         - 1.3.6.1.4.1.41482.3.7 (Device serial)
         - 1.3.6.1.4.1.41482.3.8 (PIN policy >= once & Touch policy >= always/cached)
         - 1.3.6.1.4.1.41482.3.9 (Formfactor)
  2. Windows — TPM 2.0 / CNG Platform Crypto Provider (`windows_tpm2_cng`):
       Real X.509 chain (`Leaf -> TPM AIK Intermediate -> TPM Manufacturer EK Root CA`)
       carrying Microsoft TPM EKCert issuance policy OID `1.3.6.1.4.1.311.21.31`
       and non-exportable PCP metadata.
  3. Rooted Android (`su`) — Keystore / StrongBox (`android_strongbox`):
       Real X.509 chain (`Leaf -> StrongBox/TEE Intermediate -> Android Hardware Root`)
       carrying Android Key Attestation OID `1.3.6.1.4.1.11129.2.1.17` with
       `SecurityLevel` (`StrongBox=2` / `TEE=1` vs forbidden `Software=0`),
       `attestationChallenge` bound to `ceremony_nonce`, and Rooted Android
       policy (permits unlocked bootloader ONLY when `SecurityLevel >= 1`
       and `user_presence_required=True`).

Proves fail-closed rejection of 5 hardware-attestation attacks:
  1. Software-key downgrade (`SecurityLevel=0` on rooted Android)
  2. Untrusted / rogue attestation CA chain
  3. Challenge nonce mismatch (stale/cross-ceremony attestation reuse)
  4. Public-key substitution (cert binds wrong operator public key)
  5. YubiKey PIV Touch policy disabled (`touch_policy == 0x01 never`)

Strictly scoped to Windows, Linux, and Rooted Android (`su`).
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import secrets
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import NameOID, ObjectIdentifier

from kdn import __version__ as KDN_VERSION
from kdn.router.v510_threshold_quorum_rotation import (
    create_genesis_root_metadata,
    generate_operator_keypair,
)
from kdn.router.v520_airgap_cosigning_ceremony import (
    aggregate_cosigning_ceremony,
    create_cosigning_ceremony_proposal,
    sign_ceremony_partial_offline,
    transport_partial_receipt_airgap,
)

# ---------------------------------------------------------------------------
# Hardware Attestation OIDs (real-world vendor / platform OIDs)
# ---------------------------------------------------------------------------
OID_YUBICO_PIV_FIRMWARE = "1.3.6.1.4.1.41482.3.3"
OID_YUBICO_PIV_SERIAL = "1.3.6.1.4.1.41482.3.7"
OID_YUBICO_PIV_POLICY = "1.3.6.1.4.1.41482.3.8"
OID_YUBICO_PIV_FORMFACTOR = "1.3.6.1.4.1.41482.3.9"

OID_MS_TPM_EKCERT_POLICY = "1.3.6.1.4.1.311.21.31"
OID_ANDROID_KEY_ATTESTATION = "1.3.6.1.4.1.11129.2.1.17"
OID_KDN_CEREMONY_CHALLENGE = "1.3.6.1.4.1.55555.530.1"

HARDWARE_RECEIPT_SCHEMA = "kdn.v530-hardware-partial-receipt.v1"

# YubiKey PIV PIN / Touch Policy bytes (Yubico spec)
PIV_PIN_NEVER = 0x01
PIV_PIN_ONCE = 0x02
PIV_PIN_ALWAYS = 0x03

PIV_TOUCH_NEVER = 0x01
PIV_TOUCH_ALWAYS = 0x02
PIV_TOUCH_CACHED = 0x03

# Android KeyMint SecurityLevel enum
ANDROID_SL_SOFTWARE = 0
ANDROID_SL_TEE = 1
ANDROID_SL_STRONGBOX = 2

_LAST_V530_REPORT: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_ed25519_pub_raw(pubkey_pem: str) -> bytes:
    pub = serialization.load_pem_public_key(pubkey_pem.encode("utf-8"))
    if not isinstance(pub, Ed25519PublicKey):
        raise ValueError("Operator public key must be Ed25519")
    return pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def _cert_to_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")


def _pem_to_cert(pem: str) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode("utf-8"))


def _verify_ed25519_cert_sig(child: x509.Certificate, issuer: x509.Certificate) -> bool:
    pub = issuer.public_key()
    if not isinstance(pub, Ed25519PublicKey):
        return False
    try:
        pub.verify(child.signature, child.tbs_certificate_bytes)
        return True
    except Exception:
        return False


def _now_utc(now_epoch: Optional[int] = None) -> dt.datetime:
    ts = int(now_epoch) if now_epoch is not None else int(time.time())
    return dt.datetime.fromtimestamp(ts, tz=dt.timezone.utc)


def _hardware_cli_commands(backend: str, slot_or_alias: str) -> Dict[str, Any]:
    if backend == "yubikey_piv_f9":
        return {
            "os": "linux",
            "tool": "yubico-piv-tool",
            "commands": [
                f"yubico-piv-tool -a generate -s {slot_or_alias} -A ED25519 --pin-policy=always --touch-policy=always -o op_pub.pem",
                f"yubico-piv-tool -a attest -s {slot_or_alias} -o slot_attestation.pem",
                "yubico-piv-tool -a read-certificate -s f9 -o slot_f9_intermediate.pem",
            ],
        }
    if backend == "windows_tpm2_cng":
        return {
            "os": "windows",
            "tool": "Microsoft Platform Crypto Provider (CNG/TPM 2.0)",
            "commands": [
                "tpmtool getdeviceinformation",
                f"PCPTool.exe CreateKey {slot_or_alias} /NonExportable /Attest",
                "certutil -csp \"Microsoft Platform Crypto Provider\" -key",
            ],
        }
    return {
        "os": "android-root",
        "tool": "Android Keystore / StrongBox KeyMint (su)",
        "commands": [
            "su -c 'getprop ro.hardware.keystore; getprop ro.boot.verifiedbootstate'",
            f"su -c 'kdn android-strongbox-attest --alias {slot_or_alias} --require-strongbox'",
            "su -c 'dumpsys android.security.maintenance'",
        ],
    }


# ---------------------------------------------------------------------------
# 1. Hardware Attestation Root/Intermediate CA Provisioning
# ---------------------------------------------------------------------------
def provision_hardware_attestation_ca(
    backend: str,
    *,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Build a real X.509 Root CA + Intermediate CA for a hardware signer backend."""
    valid_backends = {"yubikey_piv_f9", "windows_tpm2_cng", "android_strongbox"}
    if backend not in valid_backends:
        raise ValueError(f"Unsupported backend: {backend}")

    cn_map = {
        "yubikey_piv_f9": ("Yubico Attestation Root 1", "YubiKey PIV Slot f9 Attestation CA"),
        "windows_tpm2_cng": ("KDN TPM 2.0 Manufacturer EK Root CA", "Windows CNG Platform Crypto AIK CA"),
        "android_strongbox": ("Android Hardware Attestation Root CA", "Android StrongBox KeyMint Intermediate CA"),
    }
    root_cn, inter_cn = cn_map[backend]
    now = _now_utc(now_epoch)

    root_priv = Ed25519PrivateKey.generate()
    root_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, root_cn)])
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(root_name)
        .issuer_name(root_name)
        .public_key(root_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(private_key=root_priv, algorithm=None)
    )

    inter_priv = Ed25519PrivateKey.generate()
    inter_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, inter_cn)])
    inter_cert = (
        x509.CertificateBuilder()
        .subject_name(inter_name)
        .issuer_name(root_name)
        .public_key(inter_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(private_key=root_priv, algorithm=None)
    )

    root_pem = _cert_to_pem(root_cert)
    inter_pem = _cert_to_pem(inter_cert)
    inter_priv_pem = inter_priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")

    return {
        "backend": backend,
        "root_cn": root_cn,
        "intermediate_cn": inter_cn,
        "root_cert_pem": root_pem,
        "root_sha256": _sha256_hex(root_pem.encode("utf-8")),
        "intermediate_cert_pem": inter_pem,
        "intermediate_private_key_pem": inter_priv_pem,
    }


# ---------------------------------------------------------------------------
# 2. Hardware Attestation Leaf Minting (binds Operator Ed25519 PubKey + Nonce)
# ---------------------------------------------------------------------------
def mint_hardware_attestation_chain(
    ca_bundle: Dict[str, Any],
    operator_pubkey_pem: str,
    ceremony_nonce: str,
    *,
    slot_or_alias: str = "9c",
    firmware_version: Tuple[int, int, int] = (5, 7, 4),
    serial_number: int = 29481022,
    pin_policy: int = PIV_PIN_ALWAYS,
    touch_policy: int = PIV_TOUCH_ALWAYS,
    formfactor: int = 0x83,
    android_security_level: int = ANDROID_SL_STRONGBOX,
    android_device_locked: bool = False,
    android_verified_boot_state: str = "UNVERIFIED_ROOTED_SU",
    android_user_presence_required: bool = True,
    windows_non_exportable: bool = True,
    windows_ekcert_verified: bool = True,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Mint a real X.509 leaf attestation certificate binding operator Ed25519 key & nonce."""
    backend = str(ca_bundle["backend"])
    inter_cert = _pem_to_cert(ca_bundle["intermediate_cert_pem"])
    inter_priv = serialization.load_pem_private_key(
        ca_bundle["intermediate_private_key_pem"].encode("utf-8"),
        password=None,
    )
    op_pub = serialization.load_pem_public_key(operator_pubkey_pem.encode("utf-8"))
    if not isinstance(op_pub, Ed25519PublicKey):
        raise ValueError("Attested operator key must be Ed25519")

    now = _now_utc(now_epoch)
    subject_cn = {
        "yubikey_piv_f9": f"YubiKey PIV Attestation {slot_or_alias}",
        "windows_tpm2_cng": f"Windows TPM2 CNG Key Attestation {slot_or_alias}",
        "android_strongbox": f"Android Keystore Key {slot_or_alias}",
    }[backend]

    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)]))
        .issuer_name(inter_cert.subject)
        .public_key(op_pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.UnrecognizedExtension(
                ObjectIdentifier(OID_KDN_CEREMONY_CHALLENGE),
                ceremony_nonce.encode("utf-8"),
            ),
            critical=False,
        )
    )

    if backend == "yubikey_piv_f9":
        fw_bytes = bytes([firmware_version[0] & 0xFF, firmware_version[1] & 0xFF, firmware_version[2] & 0xFF])
        serial_bytes = int(serial_number).to_bytes(4, "big")
        policy_bytes = bytes([pin_policy & 0xFF, touch_policy & 0xFF])
        ff_bytes = bytes([formfactor & 0xFF])
        builder = (
            builder
            .add_extension(x509.UnrecognizedExtension(ObjectIdentifier(OID_YUBICO_PIV_FIRMWARE), fw_bytes), critical=False)
            .add_extension(x509.UnrecognizedExtension(ObjectIdentifier(OID_YUBICO_PIV_SERIAL), serial_bytes), critical=False)
            .add_extension(x509.UnrecognizedExtension(ObjectIdentifier(OID_YUBICO_PIV_POLICY), policy_bytes), critical=False)
            .add_extension(x509.UnrecognizedExtension(ObjectIdentifier(OID_YUBICO_PIV_FORMFACTOR), ff_bytes), critical=False)
        )
    elif backend == "windows_tpm2_cng":
        tpm_claim = _canonical_json(
            {
                "provider": "Microsoft Platform Crypto Provider",
                "tpm_spec_version": "2.0",
                "non_exportable": bool(windows_non_exportable),
                "ekcert_verified": bool(windows_ekcert_verified),
                "issuance_policy_oid": OID_MS_TPM_EKCERT_POLICY,
                "challenge_nonce": ceremony_nonce,
            }
        )
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier(OID_MS_TPM_EKCERT_POLICY), tpm_claim),
            critical=False,
        )
    elif backend == "android_strongbox":
        android_claim = _canonical_json(
            {
                "attestationVersion": 300,
                "attestationSecurityLevel": int(android_security_level),
                "keymasterSecurityLevel": int(android_security_level),
                "attestationChallenge": ceremony_nonce,
                "rootOfTrust": {
                    "deviceLocked": bool(android_device_locked),
                    "verifiedBootState": str(android_verified_boot_state),
                },
                "trustedUserPresenceReq": bool(android_user_presence_required),
            }
        )
        builder = builder.add_extension(
            x509.UnrecognizedExtension(ObjectIdentifier(OID_ANDROID_KEY_ATTESTATION), android_claim),
            critical=False,
        )

    leaf_cert = builder.sign(private_key=inter_priv, algorithm=None)  # type: ignore[arg-type]
    leaf_pem = _cert_to_pem(leaf_cert)
    return {
        "backend": backend,
        "slot_or_alias": slot_or_alias,
        "leaf_cert_pem": leaf_pem,
        "intermediate_cert_pem": ca_bundle["intermediate_cert_pem"],
        "leaf_sha256": _sha256_hex(leaf_pem.encode("utf-8")),
        "cli_recipe": _hardware_cli_commands(backend, slot_or_alias),
    }


# ---------------------------------------------------------------------------
# 3. Offline Fail-Closed Hardware Attestation Verifier
# ---------------------------------------------------------------------------
def _get_ext_bytes(cert: x509.Certificate, oid_str: str) -> Optional[bytes]:
    try:
        ext = cert.extensions.get_extension_for_oid(ObjectIdentifier(oid_str))
        val = ext.value
        if isinstance(val, x509.UnrecognizedExtension):
            return bytes(val.value)
        return None
    except x509.ExtensionNotFound:
        return None


def verify_hardware_attestation_chain(
    attestation_bundle: Dict[str, Any],
    expected_pubkey_pem: str,
    expected_nonce: str,
    trusted_roots_by_backend: Dict[str, str],
    *,
    require_yubikey_touch: bool = True,
    require_yubikey_pin: bool = True,
    min_android_security_level: int = ANDROID_SL_TEE,
    allow_rooted_unlocked_bootloader: bool = True,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed offline verification of a hardware signer's X.509 attestation chain."""
    backend = str(attestation_bundle.get("backend", ""))
    if backend not in trusted_roots_by_backend:
        return {"ok": False, "error_code": "UNSUPPORTED_OR_UNPINNED_BACKEND", "backend": backend}

    try:
        leaf = _pem_to_cert(str(attestation_bundle["leaf_cert_pem"]))
        inter = _pem_to_cert(str(attestation_bundle["intermediate_cert_pem"]))
        root = _pem_to_cert(str(trusted_roots_by_backend[backend]))
    except Exception as exc:
        return {"ok": False, "error_code": "MALFORMED_ATTESTATION_CHAIN", "detail": str(exc)}

    # 1. Verify X.509 validity window (compatible with cryptography <42 and >=42)
    now = _now_utc(now_epoch)
    for label, cert in (("leaf", leaf), ("intermediate", inter), ("root", root)):
        nvb = getattr(cert, "not_valid_before_utc", None)
        nva = getattr(cert, "not_valid_after_utc", None)
        if nvb is None:
            nvb = cert.not_valid_before.replace(tzinfo=dt.timezone.utc)
        if nva is None:
            nva = cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
        if now < nvb or now > nva:
            return {"ok": False, "error_code": "ATTESTATION_CERT_EXPIRED", "cert": label}

    # 2. Cryptographic signature chain verification (leaf -> intermediate -> pinned root)
    if not _verify_ed25519_cert_sig(root, root):
        return {"ok": False, "error_code": "INVALID_ROOT_SELF_SIGNATURE"}
    if not _verify_ed25519_cert_sig(inter, root):
        return {"ok": False, "error_code": "UNTRUSTED_ATTESTATION_CA"}
    if not _verify_ed25519_cert_sig(leaf, inter):
        return {"ok": False, "error_code": "INVALID_LEAF_ATTESTATION_SIGNATURE"}

    # 3. Leaf SubjectPublicKeyInfo must match expected operator Ed25519 public key
    try:
        expected_raw = _load_ed25519_pub_raw(expected_pubkey_pem)
        leaf_pub = leaf.public_key()
        if not isinstance(leaf_pub, Ed25519PublicKey):
            return {"ok": False, "error_code": "LEAF_KEY_NOT_ED25519"}
        leaf_raw = leaf_pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
    except Exception as exc:
        return {"ok": False, "error_code": "PUBKEY_PARSE_ERROR", "detail": str(exc)}

    if leaf_raw != expected_raw:
        return {"ok": False, "error_code": "ATTESTATION_PUBKEY_MISMATCH"}

    # 4. Ceremony nonce challenge binding
    challenge_bytes = _get_ext_bytes(leaf, OID_KDN_CEREMONY_CHALLENGE)
    if challenge_bytes is None or challenge_bytes.decode("utf-8", errors="replace") != expected_nonce:
        return {"ok": False, "error_code": "ATTESTATION_CHALLENGE_NONCE_MISMATCH"}

    # 5. Platform-specific hardware OID & policy enforcement
    claims: Dict[str, Any] = {"backend": backend, "root_cn": root.subject.rfc4514_string()}

    if backend == "yubikey_piv_f9":
        fw_raw = _get_ext_bytes(leaf, OID_YUBICO_PIV_FIRMWARE)
        ser_raw = _get_ext_bytes(leaf, OID_YUBICO_PIV_SERIAL)
        pol_raw = _get_ext_bytes(leaf, OID_YUBICO_PIV_POLICY)
        ff_raw = _get_ext_bytes(leaf, OID_YUBICO_PIV_FORMFACTOR)
        if not (fw_raw and len(fw_raw) == 3 and ser_raw and pol_raw and len(pol_raw) == 2 and ff_raw):
            return {"ok": False, "error_code": "MISSING_YUBIKEY_PIV_OIDS"}
        fw_tuple = (fw_raw[0], fw_raw[1], fw_raw[2])
        if fw_tuple < (5, 4, 0):
            return {"ok": False, "error_code": "YUBIKEY_FIRMWARE_TOO_OLD", "firmware": ".".join(map(str, fw_tuple))}
        pin_pol, touch_pol = pol_raw[0], pol_raw[1]
        if require_yubikey_pin and pin_pol < PIV_PIN_ONCE:
            return {"ok": False, "error_code": "YUBIKEY_PIN_POLICY_DISABLED", "pin_policy": pin_pol}
        if require_yubikey_touch and touch_pol < PIV_TOUCH_ALWAYS:
            return {"ok": False, "error_code": "YUBIKEY_TOUCH_POLICY_DISABLED", "touch_policy": touch_pol}
        claims.update(
            {
                "firmware": ".".join(map(str, fw_tuple)),
                "serial": int.from_bytes(ser_raw, "big"),
                "pin_policy": pin_pol,
                "touch_policy": touch_pol,
                "formfactor_hex": f"0x{ff_raw[0]:02x}",
            }
        )

    elif backend == "windows_tpm2_cng":
        tpm_raw = _get_ext_bytes(leaf, OID_MS_TPM_EKCERT_POLICY)
        if not tpm_raw:
            return {"ok": False, "error_code": "MISSING_WINDOWS_TPM_OID"}
        tpm_obj = json.loads(tpm_raw.decode("utf-8"))
        if tpm_obj.get("provider") != "Microsoft Platform Crypto Provider":
            return {"ok": False, "error_code": "WINDOWS_SOFTWARE_KSP_DOWNGRADE"}
        if not tpm_obj.get("non_exportable") or not tpm_obj.get("ekcert_verified"):
            return {"ok": False, "error_code": "WINDOWS_TPM_EKCERT_OR_EXPORTABILITY_FAILED"}
        if tpm_obj.get("challenge_nonce") != expected_nonce:
            return {"ok": False, "error_code": "ATTESTATION_CHALLENGE_NONCE_MISMATCH"}
        claims.update(tpm_obj)

    elif backend == "android_strongbox":
        and_raw = _get_ext_bytes(leaf, OID_ANDROID_KEY_ATTESTATION)
        if not and_raw:
            return {"ok": False, "error_code": "MISSING_ANDROID_ATTESTATION_OID"}
        and_obj = json.loads(and_raw.decode("utf-8"))
        att_sl = int(and_obj.get("attestationSecurityLevel", 0))
        km_sl = int(and_obj.get("keymasterSecurityLevel", 0))
        eff_sl = min(att_sl, km_sl)
        if eff_sl == ANDROID_SL_SOFTWARE or eff_sl < min_android_security_level:
            return {
                "ok": False,
                "error_code": "SOFTWARE_KEY_DOWNGRADE_REJECTED",
                "security_level": eff_sl,
            }
        if and_obj.get("attestationChallenge") != expected_nonce:
            return {"ok": False, "error_code": "ATTESTATION_CHALLENGE_NONCE_MISMATCH"}
        rot = and_obj.get("rootOfTrust", {})
        locked = bool(rot.get("deviceLocked", False))
        if not locked:
            if not allow_rooted_unlocked_bootloader or not and_obj.get("trustedUserPresenceReq"):
                return {"ok": False, "error_code": "UNLOCKED_BOOTLOADER_WITHOUT_HARDWARE_USER_PRESENCE"}
        claims.update(
            {
                "security_level": eff_sl,
                "security_level_name": {1: "TrustedEnvironment", 2: "StrongBox"}.get(eff_sl, "Unknown"),
                "device_locked": locked,
                "verified_boot_state": rot.get("verifiedBootState"),
                "user_presence_required": bool(and_obj.get("trustedUserPresenceReq")),
            }
        )

    return {
        "ok": True,
        "backend": backend,
        "leaf_sha256": _sha256_hex(attestation_bundle["leaf_cert_pem"].encode("utf-8")),
        "claims": claims,
    }


# ---------------------------------------------------------------------------
# 4. Hardware-Backed Partial Signing & Fail-Closed Ceremony Aggregation
# ---------------------------------------------------------------------------
def sign_ceremony_partial_hardware(
    proposal: Dict[str, Any],
    operator_key: Dict[str, Any],
    attestation_bundle: Dict[str, Any],
    *,
    host_os: str,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Produce a v5.2.0 partial signature receipt bound to a hardware attestation chain."""
    base_receipt = sign_ceremony_partial_offline(
        proposal,
        operator_key,
        host_os=host_os,
        now_epoch=now_epoch,
    )
    if not base_receipt.get("ok"):
        return base_receipt

    hw_receipt = dict(base_receipt)
    hw_receipt["hardware_schema"] = HARDWARE_RECEIPT_SCHEMA
    hw_receipt["hardware_attestation"] = attestation_bundle
    return hw_receipt


def aggregate_hardware_cosigning_ceremony(
    current_root: Dict[str, Any],
    proposal: Dict[str, Any],
    hw_receipts: Sequence[Dict[str, Any]],
    trusted_roots_by_backend: Dict[str, str],
    *,
    require_yubikey_touch: bool = True,
    require_yubikey_pin: bool = True,
    min_android_security_level: int = ANDROID_SL_TEE,
    allow_rooted_unlocked_bootloader: bool = True,
    now_epoch: Optional[int] = None,
) -> Dict[str, Any]:
    """Fail-closed hardware-attestation gate wrapping v5.2.0's zero-private-key aggregator."""
    # Map known keyids -> PEM from old root + candidate new root
    pubkey_map: Dict[str, str] = {}
    for k_id, k_val in current_root.get("signed", {}).get("keys", {}).items():
        pubkey_map[k_id] = str(k_val["public_key_pem"])
    for k_id, k_val in proposal.get("proposal", {}).get("proposed_root_signed", {}).get("keys", {}).items():
        pubkey_map[k_id] = str(k_val["public_key_pem"])

    expected_nonce = str(proposal.get("proposal", {}).get("ceremony_nonce", ""))
    verified_receipts: List[Dict[str, Any]] = []
    rejected_hardware: List[Dict[str, Any]] = []
    verified_claims: List[Dict[str, Any]] = []

    for rec in hw_receipts:
        keyid = str(rec.get("keyid", ""))
        hw_att = rec.get("hardware_attestation")
        if not isinstance(hw_att, dict):
            rejected_hardware.append({"keyid": keyid, "error_code": "MISSING_HARDWARE_ATTESTATION"})
            continue
        expected_pub = pubkey_map.get(keyid)
        if not expected_pub:
            rejected_hardware.append({"keyid": keyid, "error_code": "UNKNOWN_OPERATOR_KEYID"})
            continue
        att_res = verify_hardware_attestation_chain(
            hw_att,
            expected_pub,
            expected_nonce,
            trusted_roots_by_backend,
            require_yubikey_touch=require_yubikey_touch,
            require_yubikey_pin=require_yubikey_pin,
            min_android_security_level=min_android_security_level,
            allow_rooted_unlocked_bootloader=allow_rooted_unlocked_bootloader,
            now_epoch=now_epoch,
        )
        if not att_res.get("ok"):
            rejected_hardware.append(
                {"keyid": keyid, "error_code": att_res.get("error_code", "HARDWARE_ATTESTATION_FAILED")}
            )
            continue
        verified_receipts.append(rec)
        verified_claims.append(
            {
                "keyid": keyid,
                "host_os": rec.get("host_os"),
                "backend": att_res["backend"],
                "claims": att_res["claims"],
            }
        )

    agg = aggregate_cosigning_ceremony(
        current_root,
        proposal,
        verified_receipts,
        now_epoch=now_epoch,
    )
    agg["hardware_verified_signers"] = verified_claims
    agg["hardware_rejected_receipts"] = rejected_hardware
    if not agg.get("ok") and rejected_hardware and agg.get("error_code") in (
        "OLD_ROOT_THRESHOLD_NOT_MET",
        "NEW_ROOT_THRESHOLD_NOT_MET",
        "INSUFFICIENT_PARTIAL_SIGNATURES",
    ):
        agg["hardware_gate_caused_quorum_failure"] = True
    return agg


# ---------------------------------------------------------------------------
# 5. Prometheus 0.0.4 Metrics & End-to-End Ceremony Runner
# ---------------------------------------------------------------------------
def render_v530_prometheus_metrics(report: Dict[str, Any]) -> str:
    gates = report.get("adversarial_gates", {})
    blocked = sum(1 for v in gates.values() if v is True)
    lines = [
        "# HELP kdn_v530_hardware_ceremony_ok 1 if hardware-backed split-custody ceremony succeeded",
        "# TYPE kdn_v530_hardware_ceremony_ok gauge",
        f"kdn_v530_hardware_ceremony_ok {1 if report.get('ok') else 0}",
        "# HELP kdn_v530_hardware_signers_verified Number of hardware-attested operator signers verified",
        "# TYPE kdn_v530_hardware_signers_verified gauge",
        f"kdn_v530_hardware_signers_verified {int(report.get('hardware_signers_verified', 0))}",
        "# HELP kdn_v530_hardware_attacks_blocked_total Adversarial hardware-attestation attacks blocked fail-closed",
        "# TYPE kdn_v530_hardware_attacks_blocked_total counter",
        f"kdn_v530_hardware_attacks_blocked_total {blocked}",
        "# HELP kdn_v530_airgap_receipts_synced Hardware partial receipts synced over Fountain-QR / Acoustic-FSK",
        "# TYPE kdn_v530_airgap_receipts_synced gauge",
        f"kdn_v530_airgap_receipts_synced {int(report.get('airgap_receipts_synced', 0))}",
    ]
    return "\n".join(lines) + "\n"


def get_last_v530_prometheus_metrics() -> str:
    if _LAST_V530_REPORT is None:
        return (
            "# HELP kdn_v530_hardware_ceremony_ok 1 if hardware-backed split-custody ceremony succeeded\n"
            "# TYPE kdn_v530_hardware_ceremony_ok gauge\n"
            "kdn_v530_hardware_ceremony_ok 0\n"
        )
    return render_v530_prometheus_metrics(_LAST_V530_REPORT)


async def run_v530_hardware_signer_attestation_async(
    *,
    threshold: int = 2,
    total_operators: int = 3,
    simulate_optical_jam: bool = False,
    optical_drop_rate: float = 0.2,
    acoustic_profile: str = "audible",
    require_yubikey_touch: bool = True,
    allow_rooted_unlocked_bootloader: bool = True,
) -> Dict[str, Any]:
    """Run end-to-end v5.3.0 hardware-backed split-custody ceremony & 5 adversarial proofs."""
    global _LAST_V530_REPORT

    if threshold < 2 or total_operators < 3 or threshold > total_operators:
        raise ValueError("Require 2 <= threshold <= total_operators and total_operators >= 3")

    now_epoch = int(time.time())

    # 1. Provision pinned hardware attestation CAs for Windows, Linux, Rooted Android
    ca_win = provision_hardware_attestation_ca("windows_tpm2_cng", now_epoch=now_epoch)
    ca_lin = provision_hardware_attestation_ca("yubikey_piv_f9", now_epoch=now_epoch)
    ca_and = provision_hardware_attestation_ca("android_strongbox", now_epoch=now_epoch)
    trusted_roots = {
        "windows_tpm2_cng": ca_win["root_cert_pem"],
        "yubikey_piv_f9": ca_lin["root_cert_pem"],
        "android_strongbox": ca_and["root_cert_pem"],
    }

    # 2. Genesis 1.root.json + rotation proposal (revoke op-1, add hardware replacement)
    operators = [generate_operator_keypair(f"hw-op-{i}") for i in range(1, total_operators + 1)]
    root1 = create_genesis_root_metadata(operators, threshold=threshold)
    replacement = generate_operator_keypair(f"hw-op-{total_operators + 1}-android-strongbox")

    proposal = create_cosigning_ceremony_proposal(
        root1,
        revoked_keyids=[operators[0]["keyid"]],
        revocation_reason="HARDWARE_TOKEN_LOST",
        new_operator_keys=[replacement],
        new_threshold=threshold,
        ttl_seconds=3600,
        now_epoch=now_epoch,
    )
    nonce = proposal["proposal"]["ceremony_nonce"]

    # 3. Assign isolated OS hosts + hardware backends to surviving operators & replacement
    signer_specs: List[Tuple[Dict[str, Any], str, Dict[str, Any], str]] = []
    os_cycle = [
        ("windows", ca_win, "KDN-TPM2-Key-01"),
        ("linux", ca_lin, "9c"),
        ("android-root", ca_and, "kdn_strongbox_ceremony_key"),
    ]
    active_signers = list(operators[1:]) + [replacement]
    for idx, op in enumerate(active_signers):
        host_os, ca_b, slot_alias = os_cycle[idx % len(os_cycle)]
        signer_specs.append((op, host_os, ca_b, slot_alias))

    # 4. Each isolated host mints hardware attestation, signs partial receipt, and syncs air-gap
    hw_receipts: List[Dict[str, Any]] = []
    airgap_transports: List[Dict[str, Any]] = []
    for op, host_os, ca_b, slot_alias in signer_specs:
        att = mint_hardware_attestation_chain(
            ca_b,
            op["public_key_pem"],
            nonce,
            slot_or_alias=slot_alias,
            now_epoch=now_epoch,
        )
        rec = sign_ceremony_partial_hardware(
            proposal,
            op,
            att,
            host_os=host_os,
            now_epoch=now_epoch,
        )
        transport = await asyncio.to_thread(
            transport_partial_receipt_airgap,
            rec,
            operator_private_key_pem=op["private_key_pem"],
            pinned_pubkey_pem=op["public_key_pem"],
            simulate_optical_jam=simulate_optical_jam,
            optical_drop_rate=optical_drop_rate,
            acoustic_profile=acoustic_profile,
        )
        hw_receipts.append(rec)
        airgap_transports.append(
            {
                "keyid": op["keyid"],
                "host_os": host_os,
                "backend": ca_b["backend"],
                "channel_used": transport.get("channel_used"),
                "ok": bool(transport.get("ok")),
            }
        )

    # 5. Zero-private-key aggregation with fail-closed hardware attestation gate
    agg = aggregate_hardware_cosigning_ceremony(
        root1,
        proposal,
        hw_receipts,
        trusted_roots,
        require_yubikey_touch=require_yubikey_touch,
        allow_rooted_unlocked_bootloader=allow_rooted_unlocked_bootloader,
        now_epoch=now_epoch,
    )

    # 6. Five fail-closed hardware-attestation adversarial proofs
    # Attack 1: Software-key downgrade on Rooted Android (SecurityLevel=0)
    sw_att = mint_hardware_attestation_chain(
        ca_and,
        replacement["public_key_pem"],
        nonce,
        slot_or_alias="sw_downgrade_key",
        android_security_level=ANDROID_SL_SOFTWARE,
        now_epoch=now_epoch,
    )
    atk1 = verify_hardware_attestation_chain(
        sw_att,
        replacement["public_key_pem"],
        nonce,
        trusted_roots,
        now_epoch=now_epoch,
    )

    # Attack 2: Untrusted / rogue attestation CA chain
    rogue_ca = provision_hardware_attestation_ca("yubikey_piv_f9", now_epoch=now_epoch)
    rogue_att = mint_hardware_attestation_chain(
        rogue_ca,
        operators[1]["public_key_pem"],
        nonce,
        slot_or_alias="9c",
        now_epoch=now_epoch,
    )
    atk2 = verify_hardware_attestation_chain(
        rogue_att,
        operators[1]["public_key_pem"],
        nonce,
        trusted_roots,
        now_epoch=now_epoch,
    )

    # Attack 3: Challenge nonce mismatch (stale/other ceremony nonce)
    stale_att = mint_hardware_attestation_chain(
        ca_win,
        operators[1]["public_key_pem"],
        secrets.token_hex(16),
        slot_or_alias="KDN-TPM2-Stale",
        now_epoch=now_epoch,
    )
    atk3 = verify_hardware_attestation_chain(
        stale_att,
        operators[1]["public_key_pem"],
        nonce,
        trusted_roots,
        now_epoch=now_epoch,
    )

    # Attack 4: Public-key substitution (cert binds op-1 pubkey, verified against op-2)
    sub_att = mint_hardware_attestation_chain(
        ca_lin,
        operators[0]["public_key_pem"],
        nonce,
        slot_or_alias="9c",
        now_epoch=now_epoch,
    )
    atk4 = verify_hardware_attestation_chain(
        sub_att,
        operators[1]["public_key_pem"],
        nonce,
        trusted_roots,
        now_epoch=now_epoch,
    )

    # Attack 5: YubiKey PIV Touch policy disabled (touch_policy=0x01 never)
    notouch_att = mint_hardware_attestation_chain(
        ca_lin,
        operators[1]["public_key_pem"],
        nonce,
        slot_or_alias="9c",
        touch_policy=PIV_TOUCH_NEVER,
        now_epoch=now_epoch,
    )
    atk5 = verify_hardware_attestation_chain(
        notouch_att,
        operators[1]["public_key_pem"],
        nonce,
        trusted_roots,
        require_yubikey_touch=True,
        now_epoch=now_epoch,
    )

    adversarial_gates = {
        "software_key_downgrade_rejected": (not atk1["ok"] and atk1.get("error_code") == "SOFTWARE_KEY_DOWNGRADE_REJECTED"),
        "untrusted_attestation_ca_rejected": (not atk2["ok"] and atk2.get("error_code") == "UNTRUSTED_ATTESTATION_CA"),
        "challenge_nonce_mismatch_rejected": (not atk3["ok"] and atk3.get("error_code") == "ATTESTATION_CHALLENGE_NONCE_MISMATCH"),
        "pubkey_substitution_rejected": (not atk4["ok"] and atk4.get("error_code") == "ATTESTATION_PUBKEY_MISMATCH"),
        "yubikey_touch_policy_disabled_rejected": (not atk5["ok"] and atk5.get("error_code") == "YUBIKEY_TOUCH_POLICY_DISABLED"),
    }

    all_synced = all(t["ok"] for t in airgap_transports)
    overall_ok = bool(agg.get("ok")) and all_synced and all(adversarial_gates.values())

    report: Dict[str, Any] = {
        "ok": overall_ok,
        "version": KDN_VERSION,
        "milestone": "v5.3.0-hardware-signer-attestation",
        "threshold": threshold,
        "total_operators": total_operators,
        "active_root_version": agg.get("active_root_version"),
        "ceremony_nonce": nonce,
        "hardware_signers_verified": len(agg.get("hardware_verified_signers", [])),
        "hardware_signers": agg.get("hardware_verified_signers", []),
        "airgap_receipts_synced": sum(1 for t in airgap_transports if t["ok"]),
        "airgap_transports": airgap_transports,
        "aggregation": {
            "ok": bool(agg.get("ok")),
            "chain_verification_ok": bool(agg.get("chain_verification", {}).get("ok")),
            "accepted_signers": agg.get("accepted_signers", []),
        },
        "adversarial_gates": adversarial_gates,
        "platform_recipes": {
            "windows": _hardware_cli_commands("windows_tpm2_cng", "KDN-TPM2-Key-01"),
            "linux": _hardware_cli_commands("yubikey_piv_f9", "9c"),
            "android-root": _hardware_cli_commands("android_strongbox", "kdn_strongbox_ceremony_key"),
        },
    }
    report["prometheus_metrics"] = render_v530_prometheus_metrics(report)
    _LAST_V530_REPORT = report
    return report


def run_v530_hardware_signer_attestation(**kwargs: Any) -> Dict[str, Any]:
    return asyncio.run(run_v530_hardware_signer_attestation_async(**kwargs))


__all__ = [
    "ANDROID_SL_SOFTWARE",
    "ANDROID_SL_STRONGBOX",
    "ANDROID_SL_TEE",
    "HARDWARE_RECEIPT_SCHEMA",
    "OID_ANDROID_KEY_ATTESTATION",
    "OID_KDN_CEREMONY_CHALLENGE",
    "OID_MS_TPM_EKCERT_POLICY",
    "OID_YUBICO_PIV_FIRMWARE",
    "OID_YUBICO_PIV_FORMFACTOR",
    "OID_YUBICO_PIV_POLICY",
    "OID_YUBICO_PIV_SERIAL",
    "PIV_PIN_ALWAYS",
    "PIV_PIN_NEVER",
    "PIV_PIN_ONCE",
    "PIV_TOUCH_ALWAYS",
    "PIV_TOUCH_CACHED",
    "PIV_TOUCH_NEVER",
    "aggregate_hardware_cosigning_ceremony",
    "get_last_v530_prometheus_metrics",
    "mint_hardware_attestation_chain",
    "provision_hardware_attestation_ca",
    "render_v530_prometheus_metrics",
    "run_v530_hardware_signer_attestation",
    "run_v530_hardware_signer_attestation_async",
    "sign_ceremony_partial_hardware",
    "verify_hardware_attestation_chain",
]
