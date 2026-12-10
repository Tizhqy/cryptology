"""ML-KEM-768 (FIPS 203) post-quantum key encapsulation with HKDF-SHA256."""

from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .key_exchange import (
    AES_128_KEY_SIZE_BYTES,
    ClientKeyExchangeProvider,
    ServerKeyExchangeProvider,
)
from .metrics import Stopwatch

ML_KEM_768_PUBLIC_KEY_BYTES = 1184
ML_KEM_768_CIPHERTEXT_BYTES = 1088
ML_KEM_768_SHARED_SECRET_BYTES = 32
HKDF_SESSION_KEY_INFO = b"cryptology-v1-ml-kem-768-aes-128-key"


def validate_mlkem768_public_bytes(public_bytes: bytes) -> mlkem.MLKEM768PublicKey:
    """Validate 1184-byte ML-KEM-768 encapsulation key and construct public key."""
    if not isinstance(public_bytes, bytes) or len(public_bytes) != ML_KEM_768_PUBLIC_KEY_BYTES:
        raise ValueError(
            f"ML-KEM-768 public key must be exactly {ML_KEM_768_PUBLIC_KEY_BYTES} bytes."
        )
    return mlkem.MLKEM768PublicKey.from_public_bytes(public_bytes)


def validate_mlkem768_ciphertext_bytes(ciphertext: bytes) -> bytes:
    """Validate 1088-byte ML-KEM-768 ciphertext byte length."""
    if not isinstance(ciphertext, bytes) or len(ciphertext) != ML_KEM_768_CIPHERTEXT_BYTES:
        raise ValueError(
            f"ML-KEM-768 ciphertext must be exactly {ML_KEM_768_CIPHERTEXT_BYTES} bytes."
        )
    return ciphertext


def derive_mlkem_aes_128_key(shared_secret: bytes, transcript_hash: bytes) -> bytes:
    """Derive a 16-byte AES-128 session key from ML-KEM-768 shared secret via HKDF-SHA256."""
    if not isinstance(shared_secret, bytes) or len(shared_secret) != ML_KEM_768_SHARED_SECRET_BYTES:
        raise ValueError(
            f"ML-KEM-768 shared secret must be exactly {ML_KEM_768_SHARED_SECRET_BYTES} bytes."
        )
    return HKDF(
        algorithm=hashes.SHA256(),
        length=AES_128_KEY_SIZE_BYTES,
        salt=transcript_hash,
        info=HKDF_SESSION_KEY_INFO,
    ).derive(shared_secret)


class MlKem768ServerProvider(ServerKeyExchangeProvider):
    """ML-KEM-768 (FIPS 203) server-side key encapsulation provider."""

    method = "ml-kem-768"

    def create_server_hello(self, client_id: str) -> tuple[bytes, Any, float]:
        with Stopwatch() as timer:
            private_key = mlkem.MLKEM768PrivateKey.generate()
        public_bytes = private_key.public_key().public_bytes_raw()
        return public_bytes, private_key, timer.elapsed_ms

    def complete_exchange(
        self,
        client_payload: bytes,
        state: Any,
        transcript_hash: bytes,
    ) -> bytes:
        if not isinstance(state, mlkem.MLKEM768PrivateKey):
            raise TypeError("Invalid ML-KEM-768 server state.")
        ciphertext = validate_mlkem768_ciphertext_bytes(client_payload)
        shared_secret = state.decapsulate(ciphertext)
        return derive_mlkem_aes_128_key(shared_secret, transcript_hash)


class MlKem768ClientProvider(ClientKeyExchangeProvider):
    """ML-KEM-768 (FIPS 203) client-side key encapsulation provider."""

    method = "ml-kem-768"

    def prepare_client_exchange(self, server_payload: bytes) -> tuple[bytes, Any, float]:
        server_public_key = validate_mlkem768_public_bytes(server_payload)
        with Stopwatch() as timer:
            shared_secret, ciphertext = server_public_key.encapsulate()
        if len(shared_secret) != ML_KEM_768_SHARED_SECRET_BYTES:
            raise ValueError("Unexpected ML-KEM-768 shared secret length.")
        if len(ciphertext) != ML_KEM_768_CIPHERTEXT_BYTES:
            raise ValueError("Unexpected ML-KEM-768 ciphertext length.")
        return ciphertext, shared_secret, timer.elapsed_ms

    def finalize_session_key(self, state: Any, transcript_hash: bytes) -> bytes:
        if not isinstance(state, bytes):
            raise TypeError("Invalid ML-KEM-768 client shared secret state.")
        return derive_mlkem_aes_128_key(state, transcript_hash)
