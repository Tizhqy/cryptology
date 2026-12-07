"""Server-side AES-128-GCM infrastructure adapter re-exporting shared SecureChannel."""

from __future__ import annotations

from shared.crypto.aes_gcm import (
    AES_128_KEY_SIZE_BYTES,
    AES_GCM_OVERHEAD_BYTES,
    GCM_TAG_SIZE_BYTES,
    NONCE_SIZE_BYTES,
    SecureChannel,
    build_frame_aad,
)


class ServerAesGcmAdapter:
    """Thin server-side factory/adapter for per-client AES-128-GCM SecureChannel instances."""

    def create_channel(self, session_key: bytes, client_id: str) -> SecureChannel:
        """Create a server-side SecureChannel for the given authenticated client session."""
        return SecureChannel(session_key, client_id, is_server=True)


__all__ = [
    "AES_128_KEY_SIZE_BYTES",
    "AES_GCM_OVERHEAD_BYTES",
    "GCM_TAG_SIZE_BYTES",
    "NONCE_SIZE_BYTES",
    "SecureChannel",
    "ServerAesGcmAdapter",
    "build_frame_aad",
]
