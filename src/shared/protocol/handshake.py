"""RSA-OAEP handshake protocol contract and wire-size measurement helpers."""

from __future__ import annotations

import json
import socket
from typing import Any

from .framing import ProtocolError, receive_frame, send_frame

MODE_INSECURE = "insecure"
MODE_SECURE = "secure"
VALID_MODES = frozenset({MODE_INSECURE, MODE_SECURE})

KEY_EXCHANGE_RSA_OAEP = "rsa-oaep"
KEY_EXCHANGE_DH_2048 = "dh-2048"
KEY_EXCHANGE_ECDH = "ecdh"
KEY_EXCHANGE_ML_KEM_768 = "ml-kem-768"
VALID_KEY_EXCHANGES = frozenset({
    KEY_EXCHANGE_RSA_OAEP,
    KEY_EXCHANGE_DH_2048,
    KEY_EXCHANGE_ECDH,
    KEY_EXCHANGE_ML_KEM_768,
})
AES_128_KEY_SIZE_BYTES = 16
MAX_HANDSHAKE_PAYLOAD_SIZE = 16 * 1024  # 16 KiB ceiling for PEM keys and wrapped keys

MSG_REGISTER = "register"
MSG_REGISTERED = "registered"
MSG_SERVER_PUBLIC_KEY = "server_public_key"
MSG_KEY_EXCHANGE = "key_exchange"
MSG_KEY_EXCHANGE_COMPLETE = "key_exchange_complete"
MSG_ERROR = "error"


def build_register_header(
    client_id: str,
    mode: str = MODE_INSECURE,
    key_exchange: str | None = None,
) -> dict[str, Any]:
    """Build the initial client registration frame header."""
    header: dict[str, Any] = {
        "message_type": MSG_REGISTER,
        "client_id": client_id,
    }
    if mode != MODE_INSECURE:
        header["mode"] = mode
    if key_exchange is not None:
        header["key_exchange"] = key_exchange
    return header


def build_registered_header(
    client_id: str,
    mode: str = MODE_INSECURE,
    key_exchange: str | None = None,
) -> dict[str, Any]:
    """Build the server registration acknowledgement frame header."""
    header: dict[str, Any] = {
        "message_type": MSG_REGISTERED,
        "client_id": client_id,
    }
    if mode != MODE_INSECURE:
        header["mode"] = mode
    if key_exchange is not None:
        header["key_exchange"] = key_exchange
    return header


def build_server_public_key_header(
    key_exchange: str = KEY_EXCHANGE_RSA_OAEP,
    *,
    server_nonce: str | None = None,
    server_identity_pub: str | None = None,
    server_signature: str | None = None,
) -> dict[str, Any]:
    """Build the server -> client public key distribution frame header."""
    header: dict[str, Any] = {
        "message_type": MSG_SERVER_PUBLIC_KEY,
        "key_exchange": key_exchange,
    }
    if server_nonce is not None:
        header["server_nonce"] = server_nonce
    if server_identity_pub is not None:
        header["server_identity_pub"] = server_identity_pub
    if server_signature is not None:
        header["server_signature"] = server_signature
    return header


def build_key_exchange_header(
    client_id: str,
    key_exchange: str = KEY_EXCHANGE_RSA_OAEP,
) -> dict[str, Any]:
    """Build the client -> server wrapped session key frame header."""
    return {
        "message_type": MSG_KEY_EXCHANGE,
        "client_id": client_id,
        "key_exchange": key_exchange,
    }


def build_key_exchange_complete_header(
    client_id: str,
    key_exchange: str = KEY_EXCHANGE_RSA_OAEP,
    *,
    key_confirm: str | None = None,
) -> dict[str, Any]:
    """Build the server -> client handshake completion acknowledgement header."""
    header: dict[str, Any] = {
        "message_type": MSG_KEY_EXCHANGE_COMPLETE,
        "client_id": client_id,
        "key_exchange": key_exchange,
    }
    if key_confirm is not None:
        header["key_confirm"] = key_confirm
    return header


def validate_handshake_header(
    header: dict[str, Any],
    expected_type: str,
    expected_key_exchange: str | None = None,
) -> None:
    """Validate message_type (and optional key_exchange) of a handshake frame."""
    message_type = header.get("message_type")
    if message_type == MSG_ERROR:
        detail = header.get("detail", "Handshake rejected by peer")
        raise ProtocolError(f"Handshake error: {detail}")
    if message_type != expected_type:
        raise ProtocolError(
            f"Expected handshake frame '{expected_type}', got '{message_type}'"
        )
    if expected_key_exchange is not None:
        actual_ke = header.get("key_exchange")
        if actual_ke != expected_key_exchange:
            raise ProtocolError(
                f"Expected key_exchange '{expected_key_exchange}', got '{actual_ke}'"
            )


def calculate_frame_wire_size(header: dict[str, Any], payload: bytes = b"") -> int:
    """Return the exact number of TCP wire bytes for a frame (4-byte length + JSON + payload)."""
    frame_header = dict(header)
    frame_header["payload_length"] = len(payload)
    encoded_header = json.dumps(frame_header, separators=(",", ":")).encode("utf-8")
    return 4 + len(encoded_header) + len(payload)


def send_frame_measured(
    connection: socket.socket,
    header: dict[str, Any],
    payload: bytes = b"",
) -> int:
    """Send a frame over TCP and return the exact wire byte count transmitted."""
    wire_bytes = calculate_frame_wire_size(header, payload)
    send_frame(connection, header, payload)
    return wire_bytes


def receive_frame_measured(
    connection: socket.socket,
    max_payload_size: int = MAX_HANDSHAKE_PAYLOAD_SIZE,
) -> tuple[dict[str, Any], bytes, int] | None:
    """Receive a frame over TCP and return (header, payload, wire_bytes_received)."""
    result = receive_frame(connection, max_payload_size)
    if result is None:
        return None
    header, payload = result
    wire_bytes = calculate_frame_wire_size(header, payload)
    return header, payload, wire_bytes
