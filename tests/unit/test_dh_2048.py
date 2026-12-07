"""Unit tests for DH-2048 (RFC 3526 Group 14), subgroup validation, and HKDF-SHA256."""

from __future__ import annotations

import os

import pytest

from shared.crypto import (
    DH_2048_GENERATOR_G,
    DH_2048_PRIME_P,
    DH_2048_PUBLIC_KEY_BYTES,
    DH_2048_SUBGROUP_Q,
    Dh2048ClientProvider,
    Dh2048ServerProvider,
    validate_dh_public_bytes,
)


def test_rfc3526_group14_constants() -> None:
    assert DH_2048_PRIME_P.bit_length() == 2048
    assert DH_2048_PRIME_P == 2 * DH_2048_SUBGROUP_Q + 1
    assert DH_2048_GENERATOR_G == 2
    assert pow(DH_2048_GENERATOR_G, DH_2048_SUBGROUP_Q, DH_2048_PRIME_P) == 1


def test_dh_2048_provider_roundtrip_and_ephemeral_uniqueness() -> None:
    srv = Dh2048ServerProvider()
    cli = Dh2048ClientProvider()
    transcript = os.urandom(32)

    srv_pub1, state_s1, srv_ms1 = srv.create_server_hello("client-a")
    cli_pub1, state_c1, cli_ms1 = cli.prepare_client_exchange(srv_pub1)
    assert len(srv_pub1) == DH_2048_PUBLIC_KEY_BYTES
    assert len(cli_pub1) == DH_2048_PUBLIC_KEY_BYTES
    assert srv_ms1 > 0 and cli_ms1 >= 0

    key_s1 = srv.complete_exchange(cli_pub1, state_s1, transcript)
    key_c1 = cli.finalize_session_key(state_c1, transcript)
    assert len(key_s1) == 16
    assert key_s1 == key_c1

    # Different transcript produces different derived session key
    assert cli.finalize_session_key(state_c1, os.urandom(32)) != key_c1

    # Ephemeral keys are fresh on every handshake
    srv_pub2, state_s2, _ = srv.create_server_hello("client-a")
    cli_pub2, state_c2, _ = cli.prepare_client_exchange(srv_pub2)
    assert srv_pub2 != srv_pub1
    assert cli_pub2 != cli_pub1
    key_s2 = srv.complete_exchange(cli_pub2, state_s2, transcript)
    key_c2 = cli.finalize_session_key(state_c2, transcript)
    assert key_s2 == key_c2
    assert key_s2 != key_s1


def test_validate_dh_public_bytes_rejects_invalid_and_non_subgroup_values() -> None:
    # Wrong lengths
    for bad in (b"", b"\x02" * 255, b"\x02" * 257):
        with pytest.raises(ValueError, match="256 bytes"):
            validate_dh_public_bytes(bad)

    # Degenerate range boundaries: 0, 1, p-1, p, p+1 (wrapped in 256 bytes where applicable)
    for bad_int in (0, 1, DH_2048_PRIME_P - 1, DH_2048_PRIME_P):
        with pytest.raises(ValueError, match="safe range"):
            validate_dh_public_bytes(bad_int.to_bytes(256, "big"))

    # Find a small integer in [2, p-2] that is NOT in the order-q subgroup (order 2q)
    non_subgroup = next(
        k for k in range(2, 200) if pow(k, DH_2048_SUBGROUP_Q, DH_2048_PRIME_P) != 1
    )
    with pytest.raises(ValueError, match="prime-order subgroup"):
        validate_dh_public_bytes(non_subgroup.to_bytes(256, "big"))
