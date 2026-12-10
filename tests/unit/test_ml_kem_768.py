"""Unit tests for ML-KEM-768 (FIPS 203) encapsulation, validation, implicit reject, and HKDF."""

from __future__ import annotations

import os

import pytest

from shared.crypto import (
    ML_KEM_768_CIPHERTEXT_BYTES,
    ML_KEM_768_PUBLIC_KEY_BYTES,
    MlKem768ClientProvider,
    MlKem768ServerProvider,
    validate_mlkem768_ciphertext_bytes,
    validate_mlkem768_public_bytes,
)


def test_ml_kem_768_roundtrip_and_ephemeral_uniqueness() -> None:
    srv = MlKem768ServerProvider()
    cli = MlKem768ClientProvider()
    transcript = os.urandom(32)

    ek1, state_s1, srv_ms1 = srv.create_server_hello("client-a")
    ct1, state_c1, cli_ms1 = cli.prepare_client_exchange(ek1)

    assert len(ek1) == ML_KEM_768_PUBLIC_KEY_BYTES
    assert len(ct1) == ML_KEM_768_CIPHERTEXT_BYTES
    assert srv_ms1 >= 0 and cli_ms1 >= 0

    key_s1 = srv.complete_exchange(ct1, state_s1, transcript)
    key_c1 = cli.finalize_session_key(state_c1, transcript)
    assert len(key_s1) == 16
    assert key_s1 == key_c1

    # Different transcript yields different AES key
    assert cli.finalize_session_key(state_c1, os.urandom(32)) != key_c1

    # Fresh keypair & ciphertext on second run
    ek2, state_s2, _ = srv.create_server_hello("client-a")
    ct2, state_c2, _ = cli.prepare_client_exchange(ek2)
    assert ek2 != ek1 and ct2 != ct1
    key_s2 = srv.complete_exchange(ct2, state_s2, transcript)
    key_c2 = cli.finalize_session_key(state_c2, transcript)
    assert key_s2 == key_c2 and key_s2 != key_s1


def test_ml_kem_768_rejects_bad_lengths_and_implicit_rejects_tampered_ciphertext() -> None:
    for bad_pk in (b"", b"\x00" * 1183, b"\x00" * 1185):
        with pytest.raises(ValueError, match="1184 bytes"):
            validate_mlkem768_public_bytes(bad_pk)

    for bad_ct in (b"", b"\x00" * 1087, b"\x00" * 1089):
        with pytest.raises(ValueError, match="1088 bytes"):
            validate_mlkem768_ciphertext_bytes(bad_ct)

    srv = MlKem768ServerProvider()
    cli = MlKem768ClientProvider()
    transcript = os.urandom(32)
    ek, state_s, _ = srv.create_server_hello("client-a")
    ct, state_c, _ = cli.prepare_client_exchange(ek)

    tampered_ct = bytearray(ct)
    tampered_ct[0] ^= 0xFF
    key_client = cli.finalize_session_key(state_c, transcript)
    key_server_implicit_reject = srv.complete_exchange(bytes(tampered_ct), state_s, transcript)
    assert len(key_server_implicit_reject) == 16
    assert key_server_implicit_reject != key_client
