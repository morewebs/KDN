"""
Project KDN — Server Identity Persistence & Explicit Client Authorization (`kdn.crypto.auth`)
=============================================================================================

Replaces predictable demo seeds (`kdn-demo-server`) and public default PSKs with:
  1. Cryptographically random, persisted X25519 server identity + per-deployment PSK.
  2. Explicit `ClientAuthRegistry` supporting per-client authorization, constant-time
     verification, and immediate revocation.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Set, Tuple

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from . import KeyPair


PUBLIC_DEFAULT_PSK = b"kdn-default-community-psk-v1"


def load_or_create_server_identity(identity_path: Path) -> Tuple[KeyPair, bytes]:
    """
    Loads an existing random X25519 server identity + per-deployment 32-byte PSK
    from `identity_path`, or generates and persists a fresh one with 0600 permissions.
    """
    path = Path(identity_path)
    if path.exists():
        data = json.loads(path.read_text(encoding="utf-8"))
        priv = bytes.fromhex(data["private_key_hex"])
        psk = bytes.fromhex(data["psk_hex"])
        pub = bytes.fromhex(data['public_key_hex'])
        return KeyPair(private_bytes=priv, public_bytes=pub), psk

    kp = KeyPair.generate()
    psk = secrets.token_bytes(32)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "private_key_hex": kp.private_bytes.hex(),
        "public_key_hex": kp.public_bytes.hex(),
        "psk_hex": psk.hex(),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return kp, psk


@dataclass
class ClientCredential:
    client_id: str
    token_hash_hex: str
    allow_tcp_egress: bool = True
    allow_sftp: bool = False
    allow_ssh_exec: bool = False
    revoked: bool = False


@dataclass
class ClientAuthRegistry:
    """Explicit client authorization and revocation registry for KDN exit servers."""

    require_explicit_auth: bool = True
    _clients: Dict[str, ClientCredential] = field(default_factory=dict)
    _revoked_ids: Set[str] = field(default_factory=set)

    @staticmethod
    def _hash_token(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def authorize_client(
        self,
        client_id: str,
        token: Optional[str] = None,
        *,
        allow_tcp_egress: bool = True,
        allow_sftp: bool = False,
        allow_ssh_exec: bool = False,
    ) -> str:
        raw_token = token or secrets.token_urlsafe(32)
        self._revoked_ids.discard(client_id)
        self._clients[client_id] = ClientCredential(
            client_id=client_id,
            token_hash_hex=self._hash_token(raw_token),
            allow_tcp_egress=allow_tcp_egress,
            allow_sftp=allow_sftp,
            allow_ssh_exec=allow_ssh_exec,
            revoked=False,
        )
        return raw_token

    def revoke_client(self, client_id: str) -> bool:
        self._revoked_ids.add(client_id)
        cred = self._clients.get(client_id)
        if cred is not None:
            cred.revoked = True
            return True
        return False

    def verify(self, client_id: str, token: str, *, capability: str = "tcp") -> bool:
        if client_id in self._revoked_ids:
            return False
        cred = self._clients.get(client_id)
        if cred is None or cred.revoked:
            return False
        if not hmac.compare_digest(cred.token_hash_hex, self._hash_token(token)):
            return False
        if capability == "tcp":
            return cred.allow_tcp_egress
        if capability == "sftp":
            return cred.allow_sftp
        if capability == "ssh-exec":
            return cred.allow_ssh_exec
        return False


def reject_public_default_psk(psk: bytes) -> None:
    if hmac.compare_digest(psk, PUBLIC_DEFAULT_PSK):
        raise ValueError(
            "Refusing to start production server with public default PSK; "
            "generate a unique per-deployment PSK via load_or_create_server_identity()."
        )


__all__ = [
    "PUBLIC_DEFAULT_PSK",
    "ClientCredential",
    "ClientAuthRegistry",
    "load_or_create_server_identity",
    "reject_public_default_psk",
]
