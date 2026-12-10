"""Unit tests for ECDH P-256 ephemeral key exchange, point validation, and HKDF-SHA256."""

from __future__ import annotations

import os

import pytest

from shared.crypto import (
    ECDH_P256_PUBLIC_KEY_BYTES,
    EcdhP256ClientProvider,
    EcdhP256ServerProvider,
    validate_ecdh_p256_public_bytes,
)


def test_ecdh_p256_roundtrip_and_ephemeral_uniqueness() -> None:
    srv = EcdhP256ServerProvider()
    cli = EcdhP256ClientProvider()
    transcript = os.urandom(32)

    srv_pub1, state_s1, srv_ms1 = srv.create_server_hello("client-a")
    cli_pub1, state_c1, cli_ms1 = cli.prepare_client_exchange(srv_pub1)

    assert len(srv_pub1) == ECDH_P256_PUBLIC_KEY_BYTES and srv_pub1[0] == 0x04
    assert len(cli_pub1) == ECDH_P256_PUBLIC_KEY_BYTES and cli_pub1[0] == 0x04
    assert srv_ms1 >= 0 and cli_ms1 >= 0

    key_s1 = srv.complete_exchange(cli_pub1, state_s1, transcript)
    key_c1 = cli.finalize_session_key(state_c1, transcript)
    assert len(key_s1) == 16
    assert key_s1 == key_c1

    # Transcript binding
    assert cli.finalize_session_key(state_c1, os.urandom(32)) != key_c1

    # Fresh ephemeral keys on next handshake
    srv_pub2, state_s2, _ = srv.create_server_hello("client-a")
    cli_pub2, state_c2, _ = cli.prepare_client_exchange(srv_pub2)
    assert srv_pub2 != srv_pub1
    assert cli_pub2 != cli_pub1
    key_s2 = srv.complete_exchange(cli_pub2, state_s2, transcript)
    key_c2 = cli.finalize_session_key(state_c2, transcript)
    assert key_s2 == key_c2 and key_s2 != key_s1


def test_validate_ecdh_p256_public_bytes_rejects_invalid_and_off_curve_points() -> None:
    for bad in (b"", b"\x04" * 64, b"\x04" * 66):
        with pytest.raises(ValueError, match="65 bytes"):
            validate_ecdh_p256_public_bytes(bad)

    for bad_prefix in (0x00, 0x02, 0x03):
        with pytest.raises(ValueError, match="0x04"):
            validate_ecdh_p256_public_bytes(bytes([bad_prefix]) + b"\x01" * 64)

    # All-zero coordinates are not on P-256
    with pytest.raises(ValueError, match="Invalid ECDH P-256"):
        validate_ecdh_p256_public_bytes(b"\x04" + b"\x00" * 64)

    # Flipping last bit of Y of a valid P-256 point moves it off the curve
    srv = EcdhP256ServerProvider()
    valid_pub, _, _ = srv.create_server_hello("client-a")
    off_curve = bytearray(valid_pub)
    off_curve[-1] ^= 0x01
    with pytest.raises(ValueError, match="Invalid ECDH P-256"):
        validate_ecdh_p256_public_bytes(bytes(off_curve))
