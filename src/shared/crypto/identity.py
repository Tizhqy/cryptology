"""Server Ed25519 identity key management, hello signing, and fingerprint pinning."""

from __future__ import annotations

import base64
import hashlib
import hmac

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_SERVER_HELLO_DOMAIN = b"cryptology-v1-server-hello\x00"


def _build_server_hello_message(
    key_exchange: str,
    client_id: str,
    server_nonce: bytes,
    server_payload: bytes,
) -> bytes:
    return (
        _SERVER_HELLO_DOMAIN
        + key_exchange.encode("utf-8")
        + b"\x00"
        + client_id.encode("utf-8")
        + b"\x00"
        + server_nonce
        + server_payload
    )


class ServerIdentity:
    """Server-side Ed25519 identity keypair used to authenticate handshake payloads."""

    def __init__(self, private_key: Ed25519PrivateKey | None = None) -> None:
        if private_key is not None and not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("private_key must be an Ed25519PrivateKey.")
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self._public_key_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def public_key_bytes(self) -> bytes:
        """Return the raw 32-byte Ed25519 public key."""
        return self._public_key_bytes

    def public_key_b64(self) -> str:
        """Return the base64-encoded 32-byte Ed25519 public key."""
        return base64.b64encode(self._public_key_bytes).decode("ascii")

    def fingerprint(self) -> str:
        """Return lowercase hex SHA-256 fingerprint of the raw Ed25519 public key."""
        return hashlib.sha256(self._public_key_bytes).hexdigest()

    def sign_server_hello(
        self,
        key_exchange: str,
        client_id: str,
        server_nonce: bytes,
        server_payload: bytes,
    ) -> bytes:
        """Sign the server hello transcript parameters with the Ed25519 private key."""
        message = _build_server_hello_message(
            key_exchange=key_exchange,
            client_id=client_id,
            server_nonce=server_nonce,
            server_payload=server_payload,
        )
        return self._private_key.sign(message)


def verify_server_hello(
    public_key_bytes: bytes,
    signature: bytes,
    key_exchange: str,
    client_id: str,
    server_nonce: bytes,
    server_payload: bytes,
    pinned_fingerprint: str | None = None,
) -> str:
    """Verify server Ed25519 hello signature and optional pinned SHA-256 fingerprint."""
    if not isinstance(public_key_bytes, bytes) or len(public_key_bytes) != 32:
        raise ValueError("Server Ed25519 public key must be exactly 32 bytes.")
    if not isinstance(signature, bytes) or len(signature) != 64:
        raise ValueError("Server Ed25519 signature must be exactly 64 bytes.")
    if not isinstance(server_nonce, bytes) or len(server_nonce) < 16:
        raise ValueError("Server nonce must be at least 16 bytes.")

    actual_fingerprint = hashlib.sha256(public_key_bytes).hexdigest()
    if pinned_fingerprint is not None:
        expected_fp = pinned_fingerprint.strip().lower()
        if not hmac.compare_digest(actual_fingerprint, expected_fp):
            raise ValueError(
                f"Server identity fingerprint mismatch: expected {expected_fp}, got {actual_fingerprint}."
            )

    public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
    message = _build_server_hello_message(
        key_exchange=key_exchange,
        client_id=client_id,
        server_nonce=server_nonce,
        server_payload=server_payload,
    )
    try:
        public_key.verify(signature, message)
    except InvalidSignature as exc:
        raise ValueError("Server handshake signature verification failed.") from exc

    return actual_fingerprint
