"""Integration tests for RSA-OAEP handshake with Ed25519 identity pinning, key confirm & anti-downgrade."""

from __future__ import annotations

import base64
import importlib.util
import os
import socket
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from server.relay import RelayServer
from shared.crypto import RSAKeyExchangeServer, ServerIdentity
from shared.protocol.framing import ProtocolError, receive_frame, send_frame
from shared.protocol.handshake import (
    KEY_EXCHANGE_RSA_OAEP,
    MODE_INSECURE,
    MODE_SECURE,
    build_key_exchange_complete_header,
    build_registered_header,
    build_server_public_key_header,
)

CLIENT_MAIN_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "clients" / "client-app" / "main.py"
)
CLIENT_SPEC = importlib.util.spec_from_file_location("cryptology_client_main_rsa_auth", CLIENT_MAIN_PATH)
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


def test_rsa_oaep_pinned_fingerprint_text_and_pdf_transfer(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 300, tmp_path / "received", mode="secure", key_exchange="rsa-oaep"
    )
    relay.start()
    fp = relay.identity_fingerprint()
    assert fp is not None and len(fp) == 64

    client_a = Client(
        _make_settings(relay.port, "client-a", chunk_size=300),
        "secure",
        str(tmp_path / "dl-a"),
        key_exchange="rsa-oaep",
        pinned_server_fingerprint=fp,
    )
    client_b = Client(
        _make_settings(relay.port, "client-b", chunk_size=300),
        "secure",
        str(tmp_path / "dl-b"),
        key_exchange="rsa-oaep",
        pinned_server_fingerprint=fp,
    )

    source_pdf = tmp_path / "rsa_test.pdf"
    pdf_bytes = b"%PDF-1.4\nRSA-OAEP-TEST\n" + os.urandom(900) + b"\n%%EOF"
    source_pdf.write_bytes(pdf_bytes)

    try:
        client_a.connect()
        client_b.connect()
        assert client_a.verified_server_fingerprint == fp
        assert client_b.verified_server_fingerprint == fp

        client_a.send_text("Merhaba RSA-OAEP")
        assert _wait_until(lambda: len(client_b.received_messages) == 1)
        assert client_b.received_messages[0]["text"] == "Merhaba RSA-OAEP"

        client_a.send_pdf(source_pdf)
        assert _wait_until(lambda: len(client_b.received_files) == 1)
        assert _wait_until(lambda: len(client_a.received_acks) >= 4)
        saved_b = list((tmp_path / "dl-b").glob("*_rsa_test.pdf"))
        assert len(saved_b) == 1
        assert saved_b[0].read_bytes() == pdf_bytes
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_wrong_pinned_fingerprint_aborts_before_sending_wrapped_key(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure", key_exchange="rsa-oaep"
    )
    relay.start()
    client_a = Client(
        _make_settings(relay.port, "client-a"),
        "secure",
        str(tmp_path / "dl-a"),
        key_exchange="rsa-oaep",
        pinned_server_fingerprint="f" * 64,
    )
    try:
        with pytest.raises(ValueError, match="fingerprint mismatch"):
            client_a.connect()
        assert client_a.session_key is None
        assert relay.get_session_key("client-a") is None
    finally:
        client_a.close()
        relay.stop()


def test_rogue_server_bad_signature_bad_key_confirm_and_downgrade_rejected(tmp_path) -> None:
    def run_mock_server(handler):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def worker():
            conn, _ = srv.accept()
            try:
                handler(conn)
            finally:
                conn.close()
                srv.close()

        t = threading.Thread(target=worker, daemon=True)
        t.start()
        return port, t

    # 1. Downgrade attempt: server responds mode="insecure" to secure client
    def downgrade_handler(conn: socket.socket) -> None:
        receive_frame(conn, 0)
        send_frame(conn, build_registered_header("client-a", mode=MODE_INSECURE))

    port1, t1 = run_mock_server(downgrade_handler)
    c1 = Client(_make_settings(port1, "client-a"), "secure", str(tmp_path / "d1"))
    with pytest.raises(ProtocolError, match="Downgrade"):
        c1.connect()
    t1.join(timeout=1)

    # 2. Tampered Ed25519 signature
    rsa_srv = RSAKeyExchangeServer()
    identity = ServerIdentity()

    def bad_sig_handler(conn: socket.socket) -> None:
        receive_frame(conn, 0)
        send_frame(conn, build_registered_header("client-a", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_RSA_OAEP))
        pem = rsa_srv.export_public_key_pem()
        nonce = os.urandom(16)
        bad_sig = bytearray(identity.sign_server_hello(KEY_EXCHANGE_RSA_OAEP, "client-a", nonce, pem))
        bad_sig[0] ^= 0xFF
        send_frame(
            conn,
            build_server_public_key_header(
                KEY_EXCHANGE_RSA_OAEP,
                server_nonce=base64.b64encode(nonce).decode("ascii"),
                server_identity_pub=identity.public_key_b64(),
                server_signature=base64.b64encode(bytes(bad_sig)).decode("ascii"),
            ),
            pem,
        )

    port2, t2 = run_mock_server(bad_sig_handler)
    c2 = Client(_make_settings(port2, "client-a"), "secure", str(tmp_path / "d2"))
    with pytest.raises(ValueError, match="signature verification failed"):
        c2.connect()
    t2.join(timeout=1)

    # 3. Bad key_confirm MAC
    def bad_confirm_handler(conn: socket.socket) -> None:
        receive_frame(conn, 0)
        send_frame(conn, build_registered_header("client-a", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_RSA_OAEP))
        pem = rsa_srv.export_public_key_pem()
        nonce = os.urandom(16)
        sig = identity.sign_server_hello(KEY_EXCHANGE_RSA_OAEP, "client-a", nonce, pem)
        send_frame(
            conn,
            build_server_public_key_header(
                KEY_EXCHANGE_RSA_OAEP,
                server_nonce=base64.b64encode(nonce).decode("ascii"),
                server_identity_pub=identity.public_key_b64(),
                server_signature=base64.b64encode(sig).decode("ascii"),
            ),
            pem,
        )
        receive_frame(conn, 16 * 1024)
        send_frame(
            conn,
            build_key_exchange_complete_header("client-a", KEY_EXCHANGE_RSA_OAEP, key_confirm="0" * 64),
        )

    port3, t3 = run_mock_server(bad_confirm_handler)
    c3 = Client(_make_settings(port3, "client-a"), "secure", str(tmp_path / "d3"))
    with pytest.raises(ValueError, match="key confirmation MAC mismatch"):
        c3.connect()
    assert c3.session_key is None
    t3.join(timeout=1)
