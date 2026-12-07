"""Diffie-Hellman 2048-bit (RFC 3526 Group 14) ephemeral key exchange with HKDF-SHA256."""

from __future__ import annotations

import warnings
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import dh
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.utils import CryptographyDeprecationWarning

from .key_exchange import (
    AES_128_KEY_SIZE_BYTES,
    ClientKeyExchangeProvider,
    ServerKeyExchangeProvider,
)
from .metrics import Stopwatch

# RFC 3526 Section 3: 2048-bit MODP Group (Group 14)
_DH_2048_PRIME_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
DH_2048_PRIME_P = int(_DH_2048_PRIME_HEX, 16)
DH_2048_SUBGROUP_Q = (DH_2048_PRIME_P - 1) // 2
DH_2048_GENERATOR_G = 2
DH_2048_PUBLIC_KEY_BYTES = 256
HKDF_SESSION_KEY_INFO = b"cryptology-v1-dh-2048-aes-128-key"


def _build_dh_parameters() -> dh.DHParameters:
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        return dh.DHParameterNumbers(
            DH_2048_PRIME_P,
            DH_2048_GENERATOR_G,
            DH_2048_SUBGROUP_Q,
        ).parameters()


_DH_PARAMETERS = _build_dh_parameters()


def validate_dh_public_bytes(public_bytes: bytes) -> int:
    """Validate 256-byte big-endian DH public key for range [2, p-2] and prime-order subgroup q."""
    if not isinstance(public_bytes, bytes) or len(public_bytes) != DH_2048_PUBLIC_KEY_BYTES:
        raise ValueError(
            f"DH-2048 public key must be exactly {DH_2048_PUBLIC_KEY_BYTES} bytes."
        )
    y = int.from_bytes(public_bytes, "big")
    if not (2 <= y <= DH_2048_PRIME_P - 2):
        raise ValueError("DH-2048 public key value out of safe range [2, p-2].")
    if pow(y, DH_2048_SUBGROUP_Q, DH_2048_PRIME_P) != 1:
        raise ValueError("DH-2048 public key is not in the prime-order subgroup q.")
    return y


def _generate_ephemeral_keypair() -> tuple[dh.DHPrivateKey, bytes, float]:
    with Stopwatch() as timer:
        private_key = _DH_PARAMETERS.generate_private_key()
    public_y = private_key.public_key().public_numbers().y
    public_bytes = public_y.to_bytes(DH_2048_PUBLIC_KEY_BYTES, "big")
    return private_key, public_bytes, timer.elapsed_ms


def _compute_shared_secret(private_key: dh.DHPrivateKey, peer_public_bytes: bytes) -> bytes:
    peer_y = validate_dh_public_bytes(peer_public_bytes)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        peer_public_key = dh.DHPublicNumbers(
            peer_y,
            _DH_PARAMETERS.parameter_numbers(),
        ).public_key()
        shared_secret = private_key.exchange(peer_public_key)
    if len(shared_secret) != DH_2048_PUBLIC_KEY_BYTES or not any(shared_secret):
        raise ValueError("DH-2048 shared secret is invalid.")
    return shared_secret


def derive_dh_aes_128_key(shared_secret: bytes, transcript_hash: bytes) -> bytes:
    """Derive a 16-byte AES-128 session key from DH shared secret using HKDF-SHA256."""
    if not isinstance(shared_secret, bytes) or not any(shared_secret):
        raise ValueError("DH-2048 shared secret must be non-empty and non-zero.")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES_128_KEY_SIZE_BYTES,
        salt=transcript_hash,
        info=HKDF_SESSION_KEY_INFO,
    ).derive(shared_secret)


class Dh2048ServerProvider(ServerKeyExchangeProvider):
    """Ephemeral DH-2048 (RFC 3526 Group 14) server-side key exchange provider."""

    method = "dh-2048"

    def create_server_hello(self, client_id: str) -> tuple[bytes, Any, float]:
        private_key, public_bytes, key_generation_ms = _generate_ephemeral_keypair()
        return public_bytes, private_key, key_generation_ms

    def complete_exchange(
        self,
        client_payload: bytes,
        state: Any,
        transcript_hash: bytes,
    ) -> bytes:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            valid_state = isinstance(state, dh.DHPrivateKey)
        if not valid_state:
            raise TypeError("Invalid DH-2048 server state.")
        shared_secret = _compute_shared_secret(state, client_payload)
        return derive_dh_aes_128_key(shared_secret, transcript_hash)


class Dh2048ClientProvider(ClientKeyExchangeProvider):
    """Ephemeral DH-2048 (RFC 3526 Group 14) client-side key exchange provider."""

    method = "dh-2048"

    def prepare_client_exchange(self, server_payload: bytes) -> tuple[bytes, Any, float]:
        # Validate server DH public value before generating and sending client share.
        validate_dh_public_bytes(server_payload)
        private_key, public_bytes, key_generation_ms = _generate_ephemeral_keypair()
        shared_secret = _compute_shared_secret(private_key, server_payload)
        return public_bytes, shared_secret, key_generation_ms

    def finalize_session_key(self, state: Any, transcript_hash: bytes) -> bytes:
        if not isinstance(state, bytes):
            raise TypeError("Invalid DH-2048 client shared secret state.")
        return derive_dh_aes_128_key(state, transcript_hash)
