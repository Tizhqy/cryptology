"""Integration tests for end-to-end AES-128-GCM secure text and PDF relay."""

from __future__ import annotations

import hashlib
import importlib.util
import socket
import time
import uuid
from pathlib import Path
from typing import Any

from server.relay import RelayServer
from shared.crypto import SecureChannel
from shared.protocol.framing import receive_frame, send_frame

CLIENT_MAIN_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "clients" / "client-app" / "main.py"
)
CLIENT_SPEC = importlib.util.spec_from_file_location("cryptology_client_main_gcm", CLIENT_MAIN_PATH)
assert CLIENT_SPEC is not None and CLIENT_SPEC.loader is not None
CLIENT_MODULE = importlib.util.module_from_spec(CLIENT_SPEC)
CLIENT_SPEC.loader.exec_module(CLIENT_MODULE)
Client = CLIENT_MODULE.Client


def _make_settings(port: int, client_id: str, chunk_size: int = 4096) -> dict[str, Any]:
    return {
        "node": {
            "client_id": client_id,
            "server_host": "127.0.0.1",
            "server_port": port,
        },
        "transfer": {
            "max_file_size_bytes": 1024 * 1024,
            "chunk_size_bytes": chunk_size,
        },
    }


def _wait_until(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_secure_text_relay_with_distinct_keys_and_dual_ack(tmp_path, capsys) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure"
    )
    relay.start()
    client_a = Client(_make_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a"))
    client_b = Client(_make_settings(relay.port, "client-b"), "secure", str(tmp_path / "dl-b"))

    captured_wire_frames: list[tuple[dict[str, Any], bytes]] = []
    try:
        client_a.connect()
        client_b.connect()
        assert client_a.session_key != client_b.session_key

        orig_encrypt = client_a.channel.encrypt_frame
        assert client_a.channel is not None

        def spy_encrypt(header: dict[str, Any], plaintext: bytes):
            out_h, out_p = orig_encrypt(header, plaintext)
            captured_wire_frames.append((out_h, out_p))
            return out_h, out_p

        client_a.channel.encrypt_frame = spy_encrypt  # type: ignore[method-assign]

        secret_text = "Gizli mesaj: 123456-AES-GCM-TEST"
        msg_id = client_a.send_text(secret_text)

        assert _wait_until(lambda: len(client_b.received_messages) == 1)
        assert client_b.received_messages[0]["text"] == secret_text
        assert client_b.received_messages[0]["sender_id"] == "client-a"
        assert client_b.received_messages[0]["encrypted"] is True

        assert _wait_until(
            lambda: {a.get("ack_stage") for a in client_a.received_acks}
            == {"server_received", "receiver_delivered"}
        )
        assert all(a["message_id"] == msg_id for a in client_a.received_acks)

        # Wire payload must not leak plaintext
        assert len(captured_wire_frames) == 1
        wire_header, wire_payload = captured_wire_frames[0]
        assert wire_header["encrypted"] is True
        assert secret_text.encode("utf-8") not in wire_payload

        # Server logged decrypted plaintext
        stdout_text = capsys.readouterr().out
        assert f"[SECURE] Decrypted text from client-a to client-b: {secret_text}" in stdout_text
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_secure_pdf_relay_reconstructs_exact_file_on_server_and_receiver(tmp_path) -> None:
    received_dir = tmp_path / "server-received"
    dl_b = tmp_path / "dl-b"
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 257, received_dir, mode="secure")
    relay.start()
    client_a = Client(_make_settings(relay.port, "client-a", chunk_size=257), "secure", str(tmp_path / "dl-a"))
    client_b = Client(_make_settings(relay.port, "client-b", chunk_size=257), "secure", str(dl_b))

    source_pdf = tmp_path / "secret_report.pdf"
    expected_bytes = b"%PDF-1.4\n" + bytes(range(256)) * 18 + b"\n%%EOF"
    source_pdf.write_bytes(expected_bytes)

    captured_wire_payloads: list[bytes] = []
    try:
        client_a.connect()
        client_b.connect()
        assert client_a.channel is not None
        orig_encrypt = client_a.channel.encrypt_frame

        def spy_encrypt(header: dict[str, Any], plaintext: bytes):
            out_h, out_p = orig_encrypt(header, plaintext)
            captured_wire_payloads.append(out_p)
            return out_h, out_p

        client_a.channel.encrypt_frame = spy_encrypt  # type: ignore[method-assign]

        file_id = client_a.send_pdf(source_pdf)

        assert _wait_until(lambda: len(client_b.received_files) == 1)
        assert _wait_until(
            lambda: {a.get("ack_stage") for a in client_a.received_acks}
            == {"server_received", "receiver_delivered"}
        )

        saved_on_b = list(dl_b.glob("*_secret_report.pdf"))
        saved_on_server = list(received_dir.glob("*_secret_report.pdf"))
        assert len(saved_on_b) == 1
        assert len(saved_on_server) == 1
        assert saved_on_b[0].read_bytes() == expected_bytes
        assert saved_on_server[0].read_bytes() == expected_bytes
        assert client_b.received_files[0]["file_id"] == file_id
        assert client_b.received_files[0]["sha256"] == hashlib.sha256(expected_bytes).hexdigest()

        # Verify PDF signature/content was encrypted on the wire
        assert all(b"%PDF-1.4" not in p for p in captured_wire_payloads)
        assert all(b"secret_report.pdf" not in p for p in captured_wire_payloads)
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_tampered_ciphertext_and_replay_and_plaintext_rejected_in_secure_mode(tmp_path) -> None:
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure")
    relay.start()
    client_a = Client(_make_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a"))
    client_b = Client(_make_settings(relay.port, "client-b"), "secure", str(tmp_path / "dl-b"))

    try:
        client_a.connect()
        client_b.connect()
        assert client_a.connection is not None and client_a.channel is not None

        # 1. Tampered GCM tag must be rejected by server and never forwarded to B
        bad_header, bad_payload = client_a.channel.encrypt_frame(
            {
                "message_type": "text",
                "sender_id": "client-a",
                "receiver_id": "client-b",
                "message_id": uuid.uuid4().hex,
            },
            b"tamper-me",
        )
        tampered = bytearray(bad_payload)
        tampered[-1] ^= 0xAA
        client_a.send(bad_header, bytes(tampered))

        assert _wait_until(lambda: any("AES-GCM verification failed" in e for e in client_a.received_errors))
        time.sleep(0.05)
        assert len(client_b.received_messages) == 0

        # Reconnect A cleanly and verify replay + plaintext rejection
        client_a.close()
        client_a2 = Client(_make_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a2"))
        client_a2.connect()
        assert client_a2.channel is not None

        # Encrypt seq=1 directly and send twice -> second must be rejected as replay
        h1, p1 = client_a2.channel.encrypt_frame(
            {
                "message_type": "text",
                "sender_id": "client-a",
                "receiver_id": "client-b",
                "message_id": uuid.uuid4().hex,
            },
            b"valid-once",
        )
        client_a2.send(h1, p1)
        assert _wait_until(lambda: len(client_b.received_messages) == 1)

        client_a2.send(h1, p1)  # replay seq=1
        assert _wait_until(lambda: any("Replay" in e or "AES-GCM verification failed" in e for e in client_a2.received_errors))
        time.sleep(0.05)
        assert len(client_b.received_messages) == 1
        client_a2.close()

        # 3. Plaintext frame in secure mode must be rejected
        client_a3 = Client(_make_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a3"))
        client_a3.connect()
        client_a3.send(
            {
                "message_type": "text",
                "receiver_id": "client-b",
                "message_id": uuid.uuid4().hex,
            },
            b"plaintext-attack",
        )
        assert _wait_until(lambda: any("Plaintext frame rejected" in e for e in client_a3.received_errors))
        time.sleep(0.05)
        assert len(client_b.received_messages) == 1
        client_a3.close()
    finally:
        client_a.close()
        client_b.close()
        relay.stop()
