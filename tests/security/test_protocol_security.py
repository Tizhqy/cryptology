"""Day 10 Protocol Security & Negative Regression Tests.

Verifies controlled rejection of:
1. Wrong AES-128 key / tampered AES-GCM authentication tag
2. Replay attacks (duplicate monotonic sequence/nonce)
3. Missing / out-of-order PDF chunks and corrupted PDF SHA-256 digests
4. Abrupt TCP disconnects mid-handshake and mid-file transfer
5. Protocol downgrade / plaintext frame injection in secure mode & MITM fingerprint mismatch
6. Dual ACK integrity and rejection of unauthenticated delivery_ack frames
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import socket
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from server.relay import RelayServer
from shared.crypto import SecureChannel
from shared.protocol.framing import ProtocolError, receive_frame, send_frame
from shared.protocol.handshake import (
    MAX_HANDSHAKE_PAYLOAD_SIZE,
    MODE_SECURE,
    MSG_ERROR,
    build_register_header,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
CLIENT_CORE_PATH = REPO_ROOT / "src" / "clients" / "client-app" / "application" / "client_core.py"
SPEC = importlib.util.spec_from_file_location("cryptology_security_client_core", CLIENT_CORE_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)
ClientCore = MOD.ClientCore


def _settings(port: int, client_id: str) -> dict[str, Any]:
    return {
        "node": {
            "role": "client",
            "client_id": client_id,
            "server_host": "127.0.0.1",
            "server_port": port,
        },
        "transfer": {
            "max_file_size_bytes": 1024 * 1024,
            "chunk_size_bytes": 4096,
        },
    }


def _wait_until(predicate: Any, timeout: float = 2.5) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.015)
    return bool(predicate())


def test_wrong_aes_key_and_tampered_gcm_tag_are_rejected_without_relaying(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "recv", mode="secure", key_exchange="ecdh"
    )
    relay.start()
    fp = relay.identity_fingerprint()
    client_a = ClientCore(_settings(relay.port, "client-a"), "secure", str(tmp_path / "a"), key_exchange="ecdh", pinned_server_fingerprint=fp, silent=True)
    client_b = ClientCore(_settings(relay.port, "client-b"), "secure", str(tmp_path / "b"), key_exchange="ecdh", pinned_server_fingerprint=fp, silent=True)

    try:
        client_b.connect()
        client_a.connect()
        assert _wait_until(lambda: relay.get_session_key("client-a") is not None)

        # Encrypt a frame using a WRONG 16-byte AES key and send over Client A's socket
        wrong_channel = SecureChannel(os.urandom(16), "client-a", is_server=False)
        bad_hdr, bad_payload = wrong_channel.encrypt_frame(
            {
                "message_type": "text",
                "sender_id": "client-a",
                "receiver_id": "client-b",
                "message_id": uuid.uuid4().hex,
            },
            b"forged ciphertext with wrong key",
        )
        assert client_a.connection is not None
        client_a.send(bad_hdr, bad_payload)

        assert _wait_until(
            lambda: any("AES-GCM verification failed" in err for err in client_a.received_errors)
        )
        assert client_b.received_messages == []
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_replayed_encrypted_frame_is_rejected_by_server(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "recv", mode="secure", key_exchange="ecdh"
    )
    relay.start()
    fp = relay.identity_fingerprint()
    client_a = ClientCore(_settings(relay.port, "client-a"), "secure", str(tmp_path / "a"), key_exchange="ecdh", pinned_server_fingerprint=fp, silent=True)
    client_b = ClientCore(_settings(relay.port, "client-b"), "secure", str(tmp_path / "b"), key_exchange="ecdh", pinned_server_fingerprint=fp, silent=True)

    try:
        client_b.connect()
        client_a.connect()
        assert client_a.channel is not None

        # Craft one valid encrypted frame (seq=1) and transmit it
        hdr, enc_payload = client_a.channel.encrypt_frame(
            {
                "message_type": "text",
                "sender_id": "client-a",
                "receiver_id": "client-b",
                "message_id": "msg-seq-1",
            },
            b"legitimate payment instruction",
        )
        client_a.send(hdr, enc_payload)
        assert _wait_until(lambda: len(client_b.received_messages) == 1)

        # Replay the exact same frame (duplicate seq=1 and nonce)
        client_a.send(hdr, enc_payload)
        assert _wait_until(
            lambda: any("Replay or out-of-order frame" in err for err in client_a.received_errors)
        )
        # Client B must NOT receive a second replayed copy
        time.sleep(0.05)
        assert len(client_b.received_messages) == 1
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_missing_pdf_chunk_and_corrupted_sha256_are_rejected(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "recv", mode="secure", key_exchange="rsa-oaep"
    )
    relay.start()
    fp = relay.identity_fingerprint()

    # Scenario A: Missing chunk (skip sequence_number=0 -> send sequence_number=1)
    client_a = ClientCore(_settings(relay.port, "client-a"), "secure", str(tmp_path / "a"), key_exchange="rsa-oaep", pinned_server_fingerprint=fp, silent=True)
    client_b = ClientCore(_settings(relay.port, "client-b"), "secure", str(tmp_path / "b"), key_exchange="rsa-oaep", pinned_server_fingerprint=fp, silent=True)

    try:
        client_b.connect()
        client_a.connect()
        file_id = uuid.uuid4().hex
        sample = b"%PDF-1.4\nchunk0-data\n%%EOF"
        meta = json.dumps({
            "file_name": "missing_chunk.pdf",
            "file_size": len(sample),
            "sha256": hashlib.sha256(sample).hexdigest(),
        }).encode("utf-8")

        client_a.send_application_frame(
            {"message_type": "file_start", "receiver_id": "client-b", "file_id": file_id},
            meta,
        )
        # Intentionally skip sequence_number=0 and send sequence_number=1
        client_a.send_application_frame(
            {
                "message_type": "file_chunk",
                "receiver_id": "client-b",
                "file_id": file_id,
                "sequence_number": 1,
            },
            sample,
        )
        # Server drops the violating connection cleanly; Client B never completes the file
        assert _wait_until(lambda: relay.get_session_key("client-a") is None)
        assert client_b.received_files == []

        # Scenario B: Reconnect Client A, send in-order chunk, but lie about expected SHA-256
        client_a2 = ClientCore(_settings(relay.port, "client-a"), "secure", str(tmp_path / "a2"), key_exchange="rsa-oaep", pinned_server_fingerprint=fp, silent=True)
        try:
            client_a2.connect()
            bad_hash_id = uuid.uuid4().hex
            wrong_meta = json.dumps({
                "file_name": "bad_digest.pdf",
                "file_size": len(sample),
                "sha256": "0" * 64,
            }).encode("utf-8")
            client_a2.send_application_frame(
                {"message_type": "file_start", "receiver_id": "client-b", "file_id": bad_hash_id},
                wrong_meta,
            )
            client_a2.send_application_frame(
                {
                    "message_type": "file_chunk",
                    "receiver_id": "client-b",
                    "file_id": bad_hash_id,
                    "sequence_number": 0,
                },
                sample,
            )
            client_a2.send_application_frame(
                {"message_type": "file_complete", "receiver_id": "client-b", "file_id": bad_hash_id}
            )
            assert _wait_until(lambda: relay.get_session_key("client-a") is None)
            assert client_b.received_files == []
        finally:
            client_a2.close()
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_abrupt_disconnect_mid_handshake_and_mid_transfer_leaves_server_healthy(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "recv", mode="secure", key_exchange="ml-kem-768"
    )
    relay.start()
    fp = relay.identity_fingerprint()

    try:
        # 1. Abrupt disconnect in the middle of ML-KEM-768 handshake
        raw_sock = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
        send_frame(
            raw_sock,
            build_register_header("client-a", mode=MODE_SECURE, key_exchange="ml-kem-768"),
        )
        _ = receive_frame(raw_sock, 0)  # registered
        _ = receive_frame(raw_sock, MAX_HANDSHAKE_PAYLOAD_SIZE)  # server_public_key
        raw_sock.close()  # Slam socket shut before sending key_exchange!

        # 2. Abrupt disconnect mid-PDF transfer
        drop_client = ClientCore(_settings(relay.port, "client-a"), "secure", str(tmp_path / "drop"), key_exchange="ml-kem-768", pinned_server_fingerprint=fp, silent=True)
        peer_b = ClientCore(_settings(relay.port, "client-b"), "secure", str(tmp_path / "b"), key_exchange="ml-kem-768", pinned_server_fingerprint=fp, silent=True)
        peer_b.connect()
        drop_client.connect()

        fid = uuid.uuid4().hex
        meta = json.dumps({"file_name": "partial.pdf", "file_size": 8192, "sha256": "a" * 64}).encode("utf-8")
        drop_client.send_application_frame(
            {"message_type": "file_start", "receiver_id": "client-b", "file_id": fid}, meta
        )
        drop_client.send_application_frame(
            {"message_type": "file_chunk", "receiver_id": "client-b", "file_id": fid, "sequence_number": 0},
            b"%PDF-1.4 partial bytes",
        )
        drop_client.close()
        assert _wait_until(lambda: relay.get_session_key("client-a") is None)

        # 3. Subsequent fresh Client A connects and exchanges messages cleanly
        healthy_a = ClientCore(_settings(relay.port, "client-a"), "secure", str(tmp_path / "ok-a"), key_exchange="ml-kem-768", pinned_server_fingerprint=fp, silent=True)
        try:
            healthy_a.connect()
            msg_id = healthy_a.send_text("Server survived abrupt disconnects!")
            assert _wait_until(
                lambda: any(m.get("message_id") == msg_id for m in peer_b.received_messages)
            )
        finally:
            healthy_a.close()
            peer_b.close()
    finally:
        relay.stop()


def test_downgrade_plaintext_injection_and_wrong_server_fingerprint_are_rejected(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "recv", mode="secure", key_exchange="dh-2048"
    )
    relay.start()
    real_fp = relay.identity_fingerprint()
    assert real_fp is not None

    try:
        # 1. Wrong pinned Ed25519 server fingerprint (simulated MITM) must be rejected on connect
        mitm_victim = ClientCore(
            _settings(relay.port, "client-a"),
            "secure",
            str(tmp_path / "mitm"),
            key_exchange="dh-2048",
            pinned_server_fingerprint="f" * 64,
            silent=True,
        )
        with pytest.raises((ProtocolError, ValueError), match="fingerprint"):
            mitm_victim.connect()

        # 2. Downgrade: injecting an unencrypted text OR delivery_ack frame after secure handshake
        client_a = ClientCore(_settings(relay.port, "client-a"), "secure", str(tmp_path / "a"), key_exchange="dh-2048", pinned_server_fingerprint=real_fp, silent=True)
        client_b = ClientCore(_settings(relay.port, "client-b"), "secure", str(tmp_path / "b"), key_exchange="dh-2048", pinned_server_fingerprint=real_fp, silent=True)
        try:
            client_b.connect()
            client_a.connect()

            # Verify normal dual-ACK flow works first
            valid_id = client_a.send_text("Authenticated message")
            assert _wait_until(
                lambda: {
                    a.get("ack_stage")
                    for a in client_a.received_acks
                    if a.get("message_id") == valid_id
                }
                == {"server_received", "receiver_delivered"}
            )

            # Attempt to inject a plaintext (downgraded) delivery_ack frame directly on socket
            client_a.send(
                {
                    "message_type": "delivery_ack",
                    "receiver_id": "client-b",
                    "message_id": "forged-ack-id",
                }
            )
            assert _wait_until(
                lambda: any(
                    "Plaintext frame rejected in secure mode" in err
                    for err in client_a.received_errors
                )
            )
            assert not any(a.get("message_id") == "forged-ack-id" for a in client_b.received_acks)
        finally:
            client_a.close()
            client_b.close()
    finally:
        relay.stop()
