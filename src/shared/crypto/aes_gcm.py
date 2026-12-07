"""Shared AES-128-GCM transport channel with direction-scoped nonces and replay protection."""

from __future__ import annotations

import json
import os
import struct
import threading
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_128_KEY_SIZE_BYTES = 16
NONCE_SIZE_BYTES = 12
GCM_TAG_SIZE_BYTES = 16
AES_GCM_OVERHEAD_BYTES = NONCE_SIZE_BYTES + GCM_TAG_SIZE_BYTES

DIR_CLIENT_TO_SERVER = 0x01
DIR_SERVER_TO_CLIENT = 0x02

_AAD_FIELDS = (
    "encrypted",
    "file_id",
    "message_id",
    "message_type",
    "receiver_id",
    "sender_id",
    "seq",
    "sequence_number",
)


def build_frame_aad(header: dict[str, Any]) -> bytes:
    """Build deterministic compact JSON AAD over security-critical frame header fields."""
    aad_payload = {field: header[field] for field in _AAD_FIELDS if field in header}
    return json.dumps(aad_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class SecureChannel:
    """Authenticated AES-128-GCM transport channel for one client<->server TCP session."""

    def __init__(self, session_key: bytes, client_id: str, *, is_server: bool) -> None:
        if not isinstance(session_key, bytes) or len(session_key) != AES_128_KEY_SIZE_BYTES:
            raise ValueError(f"AES-128 key must be exactly {AES_128_KEY_SIZE_BYTES} bytes.")
        if not client_id:
            raise ValueError("client_id must not be empty.")

        self.client_id = client_id
        self.is_server = is_server
        self._aesgcm = AESGCM(session_key)

        if is_server:
            self._send_dir = DIR_SERVER_TO_CLIENT
            self._recv_dir = DIR_CLIENT_TO_SERVER
        else:
            self._send_dir = DIR_CLIENT_TO_SERVER
            self._recv_dir = DIR_SERVER_TO_CLIENT

        self._send_salt = os.urandom(3)
        self._send_counter = 0
        self._last_recv_counter = 0
        self._send_lock = threading.Lock()
        self._recv_lock = threading.Lock()

    def encrypt_frame(self, header: dict[str, Any], plaintext: bytes) -> tuple[dict[str, Any], bytes]:
        """Encrypt plaintext with a fresh monotonic nonce and bind header AAD."""
        if not isinstance(plaintext, bytes):
            raise TypeError("plaintext must be bytes.")

        with self._send_lock:
            self._send_counter += 1
            seq = self._send_counter
            out_header = dict(header)
            out_header["encrypted"] = True
            out_header["seq"] = seq
            nonce = struct.pack("!B3sQ", self._send_dir, self._send_salt, seq)
            aad = build_frame_aad(out_header)
            ciphertext_and_tag = self._aesgcm.encrypt(nonce, plaintext, aad)
            return out_header, nonce + ciphertext_and_tag

    def decrypt_frame(self, header: dict[str, Any], payload: bytes) -> bytes:
        """Verify direction, monotonic sequence, AAD, and GCM tag; return plaintext."""
        if header.get("encrypted") is not True:
            raise ValueError("Expected encrypted frame header.")

        seq = header.get("seq")
        if isinstance(seq, bool) or not isinstance(seq, int) or seq <= 0:
            raise ValueError("Encrypted frame requires a positive integer seq.")

        if not isinstance(payload, bytes) or len(payload) < AES_GCM_OVERHEAD_BYTES:
            raise ValueError("Encrypted payload is too short to contain nonce and GCM tag.")

        nonce = payload[:NONCE_SIZE_BYTES]
        ciphertext_and_tag = payload[NONCE_SIZE_BYTES:]
        direction, _salt, nonce_counter = struct.unpack("!B3sQ", nonce)

        if direction != self._recv_dir:
            raise ValueError("Frame direction mismatch (possible reflection attack).")
        if nonce_counter != seq:
            raise ValueError("Nonce counter does not match header seq.")

        aad = build_frame_aad(header)

        with self._recv_lock:
            if seq <= self._last_recv_counter:
                raise ValueError(
                    f"Replay or out-of-order frame detected: seq={seq} <= {self._last_recv_counter}."
                )
            try:
                plaintext = self._aesgcm.decrypt(nonce, ciphertext_and_tag, aad)
            except InvalidTag as exc:
                raise ValueError("AES-GCM authentication tag verification failed.") from exc
            self._last_recv_counter = seq
            return plaintext
