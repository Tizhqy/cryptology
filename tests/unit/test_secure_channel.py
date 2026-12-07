"""Unit tests for shared AES-128-GCM SecureChannel transport security."""

from __future__ import annotations

import os
import struct

import pytest

from shared.crypto import (
    AES_GCM_OVERHEAD_BYTES,
    DIR_CLIENT_TO_SERVER,
    DIR_SERVER_TO_CLIENT,
    SecureChannel,
)


def test_secure_channel_rejects_non_16_byte_keys() -> None:
    for bad_key in (b"", b"\x00" * 15, b"\x00" * 24, b"\x00" * 32):
        with pytest.raises(ValueError, match="16 bytes"):
            SecureChannel(bad_key, "client-a", is_server=False)


def test_encrypt_decrypt_roundtrip_and_unique_nonces() -> None:
    key = os.urandom(16)
    client_ch = SecureChannel(key, "client-a", is_server=False)
    server_ch = SecureChannel(key, "client-a", is_server=True)

    nonces = set()
    for idx in range(5):
        header, payload = client_ch.encrypt_frame(
            {"message_type": "text", "sender_id": "client-a", "receiver_id": "client-b", "message_id": f"m{idx}"},
            f"msg-{idx}".encode("utf-8"),
        )
        assert header["encrypted"] is True
        assert header["seq"] == idx + 1
        assert len(payload) == len(f"msg-{idx}") + AES_GCM_OVERHEAD_BYTES
        nonces.add(payload[:12])
        assert server_ch.decrypt_frame(header, payload) == f"msg-{idx}".encode("utf-8")

    assert len(nonces) == 5


def test_tampered_ciphertext_or_tag_is_rejected_without_advancing_replay_counter() -> None:
    key = os.urandom(16)
    client_ch = SecureChannel(key, "client-a", is_server=False)
    server_ch = SecureChannel(key, "client-a", is_server=True)

    header, payload = client_ch.encrypt_frame(
        {"message_type": "text", "sender_id": "client-a", "receiver_id": "client-b", "message_id": "m1"},
        b"authentic payload",
    )
    tampered = bytearray(payload)
    tampered[-1] ^= 0xFF
    with pytest.raises(ValueError, match="tag verification failed"):
        server_ch.decrypt_frame(header, bytes(tampered))

    # Original valid seq=1 frame must still succeed because failed decrypt did not advance counter.
    assert server_ch.decrypt_frame(header, payload) == b"authentic payload"


def test_aad_header_tampering_is_rejected() -> None:
    key = os.urandom(16)
    client_ch = SecureChannel(key, "client-a", is_server=False)
    server_ch = SecureChannel(key, "client-a", is_server=True)

    header, payload = client_ch.encrypt_frame(
        {"message_type": "text", "sender_id": "client-a", "receiver_id": "client-b", "message_id": "m1"},
        b"secret",
    )
    tampered_header = dict(header)
    tampered_header["receiver_id"] = "client-a"
    with pytest.raises(ValueError, match="tag verification failed"):
        server_ch.decrypt_frame(tampered_header, payload)


def test_reflection_attack_direction_mismatch_is_rejected() -> None:
    key = os.urandom(16)
    client_ch = SecureChannel(key, "client-a", is_server=False)

    header, payload = client_ch.encrypt_frame(
        {"message_type": "text", "sender_id": "client-a", "receiver_id": "client-b", "message_id": "m1"},
        b"reflected",
    )
    direction, _salt, _seq = struct.unpack("!B3sQ", payload[:12])
    assert direction == DIR_CLIENT_TO_SERVER

    # Client expects DIR_SERVER_TO_CLIENT, so feeding its own outgoing frame back fails.
    with pytest.raises(ValueError, match="direction mismatch"):
        client_ch.decrypt_frame(header, payload)

    server_ch = SecureChannel(key, "client-a", is_server=True)
    srv_header, srv_payload = server_ch.encrypt_frame(
        {"message_type": "text", "sender_id": "client-b", "receiver_id": "client-a", "message_id": "m2"},
        b"to-client",
    )
    srv_dir, _, _ = struct.unpack("!B3sQ", srv_payload[:12])
    assert srv_dir == DIR_SERVER_TO_CLIENT
    assert client_ch.decrypt_frame(srv_header, srv_payload) == b"to-client"


def test_replay_and_out_of_order_frames_are_rejected() -> None:
    key = os.urandom(16)
    client_ch = SecureChannel(key, "client-a", is_server=False)
    server_ch = SecureChannel(key, "client-a", is_server=True)

    h1, p1 = client_ch.encrypt_frame({"message_type": "text", "message_id": "1"}, b"one")
    h2, p2 = client_ch.encrypt_frame({"message_type": "text", "message_id": "2"}, b"two")

    # Deliver seq=2 first
    assert server_ch.decrypt_frame(h2, p2) == b"two"

    # Replaying seq=2 fails
    with pytest.raises(ValueError, match="Replay"):
        server_ch.decrypt_frame(h2, p2)

    # Delayed/older seq=1 also fails
    with pytest.raises(ValueError, match="Replay"):
        server_ch.decrypt_frame(h1, p1)


def test_plaintext_frame_is_rejected() -> None:
    key = os.urandom(16)
    server_ch = SecureChannel(key, "client-a", is_server=True)
    with pytest.raises(ValueError, match="Expected encrypted"):
        server_ch.decrypt_frame({"message_type": "text", "seq": 1}, b"\x00" * 32)
