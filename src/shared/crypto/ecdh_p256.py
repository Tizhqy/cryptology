"""ECDH (NIST P-256) ephemeral key exchange with HKDF-SHA256."""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .key_exchange import (
    AES_128_KEY_SIZE_BYTES,
    ClientKeyExchangeProvider,
    ServerKeyExchangeProvider,
)
from .metrics import Stopwatch

ECDH_P256_PUBLIC_KEY_BYTES = 65  # 0x04 || X(32B) || Y(32B) uncompressed ANSI X9.62 point
ECDH_P256_SHARED_SECRET_BYTES = 32
HKDF_SESSION_KEY_INFO = b"cryptology-v1-ecdh-p256-aes-128-key"


def validate_ecdh_p256_public_bytes(public_bytes: bytes) -> ec.EllipticCurvePublicKey:
    """Validate 65-byte uncompressed NIST P-256 point and verify curve membership."""
    if not isinstance(public_bytes, bytes) or len(public_bytes) != ECDH_P256_PUBLIC_KEY_BYTES:
        raise ValueError(
            f"ECDH P-256 public key must be exactly {ECDH_P256_PUBLIC_KEY_BYTES} bytes."
        )
    if public_bytes[0] != 0x04:
        raise ValueError("ECDH P-256 public key must use uncompressed point format (0x04).")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public_bytes)
    except ValueError as exc:
        raise ValueError(f"Invalid ECDH P-256 public point: {exc}") from exc


def _generate_ephemeral_keypair() -> tuple[ec.EllipticCurvePrivateKey, bytes, float]:
    with Stopwatch() as timer:
        private_key = ec.generate_private_key(ec.SECP256R1())
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return private_key, public_bytes, timer.elapsed_ms


def derive_ecdh_aes_128_key(shared_secret: bytes, transcript_hash: bytes) -> bytes:
    """Derive a 16-byte AES-128 session key from ECDH shared secret using HKDF-SHA256."""
    if (
        not isinstance(shared_secret, bytes)
        or len(shared_secret) != ECDH_P256_SHARED_SECRET_BYTES
        or not any(shared_secret)
    ):
        raise ValueError("ECDH P-256 shared secret must be 32 non-zero bytes.")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES_128_KEY_SIZE_BYTES,
        salt=transcript_hash,
        info=HKDF_SESSION_KEY_INFO,
    ).derive(shared_secret)


class EcdhP256ServerProvider(ServerKeyExchangeProvider):
    """Ephemeral ECDH P-256 server-side key exchange provider."""

    method = "ecdh"

    def create_server_hello(self, client_id: str) -> tuple[bytes, Any, float]:
        private_key, public_bytes, key_generation_ms = _generate_ephemeral_keypair()
        return public_bytes, private_key, key_generation_ms

    def complete_exchange(
        self,
        client_payload: bytes,
        state: Any,
        transcript_hash: bytes,
    ) -> bytes:
        if not isinstance(state, ec.EllipticCurvePrivateKey):
            raise TypeError("Invalid ECDH P-256 server state.")
        peer_public_key = validate_ecdh_p256_public_bytes(client_payload)
        shared_secret = state.exchange(ec.ECDH(), peer_public_key)
        return derive_ecdh_aes_128_key(shared_secret, transcript_hash)


class EcdhP256ClientProvider(ClientKeyExchangeProvider):
    """Ephemeral ECDH P-256 client-side key exchange provider."""

    method = "ecdh"

    def prepare_client_exchange(self, server_payload: bytes) -> tuple[bytes, Any, float]:
        server_public_key = validate_ecdh_p256_public_bytes(server_payload)
        private_key, public_bytes, key_generation_ms = _generate_ephemeral_keypair()
        shared_secret = private_key.exchange(ec.ECDH(), server_public_key)
        return public_bytes, shared_secret, key_generation_ms

    def finalize_session_key(self, state: Any, transcript_hash: bytes) -> bytes:
        if not isinstance(state, bytes):
            raise TypeError("Invalid ECDH P-256 client shared secret state.")
        return derive_ecdh_aes_128_key(state, transcript_hash)
