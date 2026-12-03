"""Integration tests for TCP RSA-OAEP handshake, session keys, and metrics."""

from __future__ import annotations

import csv
import importlib.util
import json
import socket
import time
from pathlib import Path
from typing import Any

import pytest

from server.relay import RelayServer
from shared.crypto import RSAKeyExchangeClient
from shared.protocol.framing import receive_frame, send_frame
from shared.protocol.handshake import (
    KEY_EXCHANGE_RSA_OAEP,
    MAX_HANDSHAKE_PAYLOAD_SIZE,
    MODE_SECURE,
    MSG_ERROR,
    MSG_REGISTERED,
    MSG_SERVER_PUBLIC_KEY,
    build_key_exchange_header,
    build_register_header,
)

CLIENT_MAIN_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "clients" / "client-app" / "main.py"
)
CLIENT_SPEC = importlib.util.spec_from_file_location("cryptology_client_main_secure", CLIENT_MAIN_PATH)
assert CLIENT_SPEC is not None and CLIENT_SPEC.loader is not None
CLIENT_MODULE = importlib.util.module_from_spec(CLIENT_SPEC)
CLIENT_SPEC.loader.exec_module(CLIENT_MODULE)
Client = CLIENT_MODULE.Client


def _make_client_settings(port: int, client_id: str) -> dict[str, Any]:
    return {
        "node": {
            "client_id": client_id,
            "server_host": "127.0.0.1",
            "server_port": port,
        },
        "transfer": {
            "max_file_size_bytes": 1024 * 1024,
            "chunk_size_bytes": 4096,
        },
    }


def _wait_until(predicate, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return predicate()


def test_secure_clients_establish_distinct_matching_session_keys_with_server(tmp_path) -> None:
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure")
    relay.start()
    client_a = Client(_make_client_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a"))
    client_b = Client(_make_client_settings(relay.port, "client-b"), "secure", str(tmp_path / "dl-b"))

    try:
        client_a.connect()
        client_b.connect()

        assert _wait_until(lambda: relay.get_session_key("client-a") is not None)
        assert _wait_until(lambda: relay.get_session_key("client-b") is not None)

        assert client_a.session_key is not None and len(client_a.session_key) == 16
        assert client_b.session_key is not None and len(client_b.session_key) == 16
        assert client_a.session_key != client_b.session_key

        assert relay.get_session_key("client-a") == client_a.session_key
        assert relay.get_session_key("client-b") == client_b.session_key
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_disconnect_clears_session_key_and_reconnect_rotates_key(tmp_path) -> None:
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure")
    relay.start()
    client_a = Client(_make_client_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a"))
    client_b = Client(_make_client_settings(relay.port, "client-b"), "secure", str(tmp_path / "dl-b"))

    try:
        client_a.connect()
        client_b.connect()
        assert _wait_until(lambda: relay.get_session_key("client-a") is not None)
        assert _wait_until(lambda: relay.get_session_key("client-b") is not None)

        first_key_a = client_a.session_key
        key_b = client_b.session_key
        assert first_key_a is not None

        client_a.close()
        assert client_a.session_key is None
        assert _wait_until(lambda: relay.get_session_key("client-a") is None)
        # Client B's session key remains active and unaffected.
        assert relay.get_session_key("client-b") == key_b

        client_a_reconnected = Client(
            _make_client_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a")
        )
        try:
            client_a_reconnected.connect()
            assert _wait_until(lambda: relay.get_session_key("client-a") is not None)
            assert client_a_reconnected.session_key is not None
            assert client_a_reconnected.session_key != first_key_a
            assert relay.get_session_key("client-a") == client_a_reconnected.session_key
        finally:
            client_a_reconnected.close()
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_tampered_wrapped_key_is_rejected_and_does_not_overwrite_active_session(tmp_path) -> None:
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure")
    relay.start()
    legit_client_a = Client(
        _make_client_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl-a")
    )
    raw_conn: socket.socket | None = None

    try:
        legit_client_a.connect()
        assert _wait_until(lambda: relay.get_session_key("client-a") is not None)
        original_key = legit_client_a.session_key

        raw_conn = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
        send_frame(
            raw_conn,
            build_register_header("client-a", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_RSA_OAEP),
        )
        reg = receive_frame(raw_conn, 0)
        assert reg is not None and reg[0]["message_type"] == MSG_REGISTERED

        pk_frame = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert pk_frame is not None and pk_frame[0]["message_type"] == MSG_SERVER_PUBLIC_KEY

        rsa_client = RSAKeyExchangeClient.from_public_key_pem(pk_frame[1])
        _, wrapped_key = rsa_client.generate_and_wrap_key(key_size=16)
        tampered = bytearray(wrapped_key)
        tampered[0] ^= 0xFF

        send_frame(
            raw_conn,
            build_key_exchange_header("client-a", KEY_EXCHANGE_RSA_OAEP),
            bytes(tampered),
        )
        error_frame = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert error_frame is not None
        assert error_frame[0]["message_type"] == MSG_ERROR

        # Legitimate client-a session key must remain intact!
        assert relay.get_session_key("client-a") == original_key
    finally:
        if raw_conn is not None:
            raw_conn.close()
        legit_client_a.close()
        relay.stop()


def test_non_16_byte_wrapped_aes_key_is_rejected_by_server(tmp_path) -> None:
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure")
    relay.start()
    raw_conn: socket.socket | None = None

    try:
        raw_conn = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
        send_frame(
            raw_conn,
            build_register_header("client-b", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_RSA_OAEP),
        )
        reg = receive_frame(raw_conn, 0)
        assert reg is not None and reg[0]["message_type"] == MSG_REGISTERED

        pk_frame = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert pk_frame is not None

        rsa_client = RSAKeyExchangeClient.from_public_key_pem(pk_frame[1])
        # Wrap a 32-byte key instead of the protocol-mandated 16-byte AES-128 key.
        _, wrapped_256_key = rsa_client.generate_and_wrap_key(key_size=32)
        send_frame(
            raw_conn,
            build_key_exchange_header("client-b", KEY_EXCHANGE_RSA_OAEP),
            wrapped_256_key,
        )

        error_frame = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert error_frame is not None
        assert error_frame[0]["message_type"] == MSG_ERROR
        assert relay.get_session_key("client-b") is None
    finally:
        if raw_conn is not None:
            raw_conn.close()
        relay.stop()


def test_mode_mismatch_between_client_and_server_raises_connection_error(tmp_path) -> None:
    secure_relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received-sec", mode="secure"
    )
    insecure_relay = RelayServer(
        "127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received-insec", mode="insecure"
    )
    secure_relay.start()
    insecure_relay.start()

    try:
        insecure_client = Client(
            _make_client_settings(secure_relay.port, "client-a"), "insecure", str(tmp_path / "dl1")
        )
        with pytest.raises(ConnectionError, match="Server rejected registration"):
            insecure_client.connect()

        secure_client = Client(
            _make_client_settings(insecure_relay.port, "client-a"), "secure", str(tmp_path / "dl2")
        )
        with pytest.raises(ConnectionError, match="Server rejected registration"):
            secure_client.connect()
    finally:
        secure_relay.stop()
        insecure_relay.stop()


def test_handshake_metrics_symmetry_and_multi_run_benchmark_export(tmp_path) -> None:
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="secure")
    relay.start()
    client = Client(_make_client_settings(relay.port, "client-a"), "secure", str(tmp_path / "dl"))

    iterations = 5
    try:
        for _ in range(iterations):
            client.connect()
            assert _wait_until(lambda: relay.get_session_key("client-a") is not None)
            client.close()
            assert _wait_until(lambda: relay.get_session_key("client-a") is None)

        client_records = client.handshake_recorder.records
        server_records = relay.handshake_recorder.records
        assert len(client_records) == iterations
        assert len(server_records) == iterations

        for c_metric, s_metric in zip(client_records, server_records):
            assert c_metric.bytes_sent == s_metric.bytes_received
            assert c_metric.bytes_received == s_metric.bytes_sent
            assert c_metric.network_bytes == s_metric.network_bytes
            assert c_metric.key_exchange_ms > 0
            assert s_metric.key_exchange_ms > 0

        raw_json = client.handshake_recorder.export_raw_json(tmp_path / "bench" / "client_raw.json")
        summary_csv = relay.handshake_recorder.export_summary_csv(
            tmp_path / "bench" / "server_summary.csv"
        )

        assert len(json.loads(raw_json.read_text(encoding="utf-8"))) == iterations
        with summary_csv.open("r", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        assert len(rows) == 1
        assert int(rows[0]["sample_count"]) == iterations
        assert float(rows[0]["avg_network_bytes"]) > 0
    finally:
        client.close()
        relay.stop()
