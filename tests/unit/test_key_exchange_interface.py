"""Unit tests for Ed25519 ServerIdentity, transcript hash, key confirmation, and RSA provider."""

from __future__ import annotations

import os

import pytest

from shared.crypto import (
    RsaOaepClientProvider,
    RsaOaepServerProvider,
    ServerIdentity,
    compute_handshake_transcript_hash,
    derive_key_confirmation_mac,
    verify_key_confirmation_mac,
    verify_server_hello,
)


def test_server_identity_signs_and_verifies_with_pinned_fingerprint() -> None:
    identity = ServerIdentity()
    nonce = os.urandom(16)
    payload = b"server-public-key-payload"
    sig = identity.sign_server_hello("rsa-oaep", "client-a", nonce, payload)

    fp = verify_server_hello(
        public_key_bytes=identity.public_key_bytes(),
        signature=sig,
        key_exchange="rsa-oaep",
        client_id="client-a",
        server_nonce=nonce,
        server_payload=payload,
        pinned_fingerprint=identity.fingerprint(),
    )
    assert fp == identity.fingerprint()


def test_server_identity_rejects_wrong_fingerprint_and_tampered_fields() -> None:
    identity = ServerIdentity()
    nonce = os.urandom(16)
    payload = b"server-public-key-payload"
    sig = identity.sign_server_hello("rsa-oaep", "client-a", nonce, payload)

    with pytest.raises(ValueError, match="fingerprint mismatch"):
        verify_server_hello(
            identity.public_key_bytes(),
            sig,
            "rsa-oaep",
            "client-a",
            nonce,
            payload,
            pinned_fingerprint="0" * 64,
        )

    with pytest.raises(ValueError, match="signature verification failed"):
        verify_server_hello(
            identity.public_key_bytes(),
            sig,
            "dh-2048",  # algorithm altered
            "client-a",
            nonce,
            payload,
        )

    with pytest.raises(ValueError, match="signature verification failed"):
        verify_server_hello(
            identity.public_key_bytes(),
            sig,
            "rsa-oaep",
            "client-a",
            nonce,
            b"tampered-payload",
        )


def test_transcript_hash_and_key_confirmation_mac() -> None:
    reg = {"message_type": "register", "client_id": "client-a", "mode": "secure", "key_exchange": "rsa-oaep"}
    regd = {"message_type": "registered", "client_id": "client-a", "mode": "secure", "key_exchange": "rsa-oaep"}
    spk = {"message_type": "server_public_key", "key_exchange": "rsa-oaep"}
    ke = {"message_type": "key_exchange", "client_id": "client-a", "key_exchange": "rsa-oaep"}

    th1 = compute_handshake_transcript_hash(reg, regd, spk, b"srv", ke, b"cli")
    th2 = compute_handshake_transcript_hash(reg, regd, spk, b"srv", ke, b"cli")
    th_diff = compute_handshake_transcript_hash(reg, regd, spk, b"srv", ke, b"cli2")
    assert th1 == th2
    assert th1 != th_diff

    session_key = os.urandom(16)
    mac = derive_key_confirmation_mac(session_key, th1)
    verify_key_confirmation_mac(session_key, th1, mac)

    with pytest.raises(ValueError, match="MAC mismatch"):
        verify_key_confirmation_mac(session_key, th_diff, mac)

    with pytest.raises(ValueError, match="MAC mismatch"):
        verify_key_confirmation_mac(os.urandom(16), th1, mac)


def test_rsa_oaep_provider_roundtrip() -> None:
    server_provider = RsaOaepServerProvider()
    client_provider = RsaOaepClientProvider()

    server_payload, state_s, srv_keygen_ms = server_provider.create_server_hello("client-a")
    assert srv_keygen_ms > 0

    client_payload, state_c, cli_keygen_ms = client_provider.prepare_client_exchange(server_payload)
    assert cli_keygen_ms >= 0

    th = os.urandom(32)
    key_c = client_provider.finalize_session_key(state_c, th)
    key_s = server_provider.complete_exchange(client_payload, state_s, th)
    assert len(key_c) == 16
    assert key_c == key_s
