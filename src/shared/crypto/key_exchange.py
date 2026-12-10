"""Common key exchange provider interfaces, transcript hashing, and key confirmation."""

from __future__ import annotations

import hashlib
import hmac
import json
from abc import ABC, abstractmethod
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .metrics import Stopwatch
from .rsa_oaep import RSAKeyExchangeClient, RSAKeyExchangeServer

AES_128_KEY_SIZE_BYTES = 16
_KEY_CONFIRM_INFO = b"cryptology-v1-key-confirm"
_KEY_CONFIRM_LABEL = b"server-confirm"


def _canonical_json_bytes(obj: dict[str, Any]) -> bytes:
    normalized = {k: v for k, v in obj.items() if k != "payload_length"}
    return json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")


def compute_handshake_transcript_hash(
    register_header: dict[str, Any],
    registered_header: dict[str, Any],
    server_public_key_header: dict[str, Any],
    server_payload: bytes,
    key_exchange_header: dict[str, Any],
    client_payload: bytes,
) -> bytes:
    """Compute SHA-256 hash binding all handshake headers and payloads."""
    digest = hashlib.sha256()
    for part in (
        _canonical_json_bytes(register_header),
        _canonical_json_bytes(registered_header),
        _canonical_json_bytes(server_public_key_header),
        server_payload,
        _canonical_json_bytes(key_exchange_header),
        client_payload,
    ):
        digest.update(len(part).to_bytes(4, "big"))
        digest.update(part)
    return digest.digest()


def derive_key_confirmation_mac(session_key: bytes, transcript_hash: bytes) -> str:
    """Derive HMAC-SHA256 key confirmation tag over the handshake transcript."""
    if len(session_key) != AES_128_KEY_SIZE_BYTES:
        raise ValueError(f"session_key must be exactly {AES_128_KEY_SIZE_BYTES} bytes.")
    confirm_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=transcript_hash,
        info=_KEY_CONFIRM_INFO,
    ).derive(session_key)
    return hmac.new(
        confirm_key,
        _KEY_CONFIRM_LABEL + transcript_hash,
        hashlib.sha256,
    ).hexdigest()


def verify_key_confirmation_mac(
    session_key: bytes,
    transcript_hash: bytes,
    received_mac: str,
) -> None:
    """Verify server key confirmation MAC using constant-time comparison."""
    if not isinstance(received_mac, str) or not received_mac:
        raise ValueError("Missing handshake key confirmation MAC.")
    expected_mac = derive_key_confirmation_mac(session_key, transcript_hash)
    if not hmac.compare_digest(expected_mac, received_mac.lower()):
        raise ValueError("Handshake key confirmation MAC mismatch.")


class ServerKeyExchangeProvider(ABC):
    """Abstract server-side key exchange provider."""

    method: str

    @abstractmethod
    def create_server_hello(self, client_id: str) -> tuple[bytes, Any, float]:
        """Return (server_payload, per_handshake_state, key_generation_ms)."""

    @abstractmethod
    def complete_exchange(
        self,
        client_payload: bytes,
        state: Any,
        transcript_hash: bytes,
    ) -> bytes:
        """Complete exchange and return a 16-byte AES-128 session key."""


class ClientKeyExchangeProvider(ABC):
    """Abstract client-side key exchange provider."""

    method: str

    @abstractmethod
    def prepare_client_exchange(self, server_payload: bytes) -> tuple[bytes, Any, float]:
        """Return (client_payload, per_handshake_state, key_generation_ms)."""

    @abstractmethod
    def finalize_session_key(self, state: Any, transcript_hash: bytes) -> bytes:
        """Finalize and return the 16-byte AES-128 session key."""


class RsaOaepServerProvider(ServerKeyExchangeProvider):
    """RSA-2048 OAEP (SHA-256) server-side key exchange provider."""

    method = "rsa-oaep"

    def __init__(self, rsa_server: RSAKeyExchangeServer | None = None) -> None:
        if rsa_server is not None:
            self._rsa_server = rsa_server
            self._key_generation_ms = 0.0
        else:
            with Stopwatch() as timer:
                self._rsa_server = RSAKeyExchangeServer()
            self._key_generation_ms = timer.elapsed_ms

    def public_key_pem(self) -> bytes:
        """Return the server's RSA public key in SPKI PEM format."""
        return self._rsa_server.export_public_key_pem()

    def create_server_hello(self, client_id: str) -> tuple[bytes, Any, float]:
        return self._rsa_server.export_public_key_pem(), None, self._key_generation_ms

    def complete_exchange(
        self,
        client_payload: bytes,
        state: Any,
        transcript_hash: bytes,
    ) -> bytes:
        return self._rsa_server.unwrap_aes_key(
            client_payload,
            expected_key_sizes=(AES_128_KEY_SIZE_BYTES,),
        )


class RsaOaepClientProvider(ClientKeyExchangeProvider):
    """RSA-2048 OAEP (SHA-256) client-side key exchange provider."""

    method = "rsa-oaep"

    def prepare_client_exchange(self, server_payload: bytes) -> tuple[bytes, Any, float]:
        rsa_client = RSAKeyExchangeClient.from_public_key_pem(server_payload)
        with Stopwatch() as timer:
            aes_key = rsa_client.generate_aes_key(AES_128_KEY_SIZE_BYTES)
        wrapped_key = rsa_client.wrap_aes_key(aes_key)
        return wrapped_key, aes_key, timer.elapsed_ms

    def finalize_session_key(self, state: Any, transcript_hash: bytes) -> bytes:
        if not isinstance(state, bytes) or len(state) != AES_128_KEY_SIZE_BYTES:
            raise ValueError("Invalid RSA-OAEP session key state.")
        return state


SUPPORTED_KEY_EXCHANGE_METHODS = ("rsa-oaep", "dh-2048", "ecdh", "ml-kem-768")


def create_server_provider(
    method: str,
    *,
    rsa_server: RSAKeyExchangeServer | None = None,
) -> ServerKeyExchangeProvider:
    """Instantiate a ServerKeyExchangeProvider for the requested method."""
    if method == "rsa-oaep":
        return RsaOaepServerProvider(rsa_server=rsa_server)
    if method == "dh-2048":
        from .dh_2048 import Dh2048ServerProvider

        return Dh2048ServerProvider()
    if method == "ecdh":
        from .ecdh_p256 import EcdhP256ServerProvider

        return EcdhP256ServerProvider()
    if method == "ml-kem-768":
        from .ml_kem_768 import MlKem768ServerProvider

        return MlKem768ServerProvider()
    raise ValueError(f"Unsupported key_exchange method: {method}")


def create_client_provider(method: str) -> ClientKeyExchangeProvider:
    """Instantiate a ClientKeyExchangeProvider for the requested method."""
    if method == "rsa-oaep":
        return RsaOaepClientProvider()
    if method == "dh-2048":
        from .dh_2048 import Dh2048ClientProvider

        return Dh2048ClientProvider()
    if method == "ecdh":
        from .ecdh_p256 import EcdhP256ClientProvider

        return EcdhP256ClientProvider()
    if method == "ml-kem-768":
        from .ml_kem_768 import MlKem768ClientProvider

        return MlKem768ClientProvider()
    raise ValueError(f"Unsupported key_exchange method: {method}")
