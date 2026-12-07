"""Integration tests for DH-2048 secure text/PDF transfer, subgroup rejection, and metrics."""

from __future__ import annotations

import csv
import importlib.util
import json
import os
import socket
import time
from pathlib import Path
from typing import Any

import pytest

from server.relay import RelayServer
from shared.crypto import DH_2048_PUBLIC_KEY_BYTES
from shared.protocol.framing import receive_frame, send_frame
from shared.protocol.handshake import (
    KEY_EXCHANGE_DH_2048,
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
CLIENT_SPEC = importlib.util.spec_from_file_location("cryptology_client_main_dh", CLIENT_MAIN_PATH)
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


def test_dh_2048_secure_text_and_pdf_transfer_with_distinct_ephemeral_keys(tmp_path) -> None:
    received_dir = tmp_path / "received"
    dl_b = tmp_path / "dl-b"
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        333,
        received_dir,
        mode="secure",
        key_exchange=KEY_EXCHANGE_DH_2048,
    )
    relay.start()
    fp = relay.identity_fingerprint()
    assert fp is not None

    client_a = Client(
        _make_settings(relay.port, "client-a", chunk_size=333),
        "secure",
        str(tmp_path / "dl-a"),
        key_exchange=KEY_EXCHANGE_DH_2048,
        pinned_server_fingerprint=fp,
    )
    client_b = Client(
        _make_settings(relay.port, "client-b", chunk_size=333),
        "secure",
        str(dl_b),
        key_exchange=KEY_EXCHANGE_DH_2048,
        pinned_server_fingerprint=fp,
    )

    source_pdf = tmp_path / "dh_sample.pdf"
    pdf_bytes = b"%PDF-1.4\nDH-2048-GROUP-14\n" + os.urandom(1500) + b"\n%%EOF"
    source_pdf.write_bytes(pdf_bytes)

    try:
        client_a.connect()
        client_b.connect()

        assert client_a.session_key is not None and len(client_a.session_key) == 16
        assert client_b.session_key is not None and len(client_b.session_key) == 16
        assert client_a.session_key != client_b.session_key
        assert relay.get_session_key("client-a") == client_a.session_key
        assert relay.get_session_key("client-b") == client_b.session_key

        client_a.send_text("Merhaba DH-2048!")
        assert _wait_until(lambda: len(client_b.received_messages) == 1)
        assert client_b.received_messages[0]["text"] == "Merhaba DH-2048!"

        client_a.send_pdf(source_pdf)
        assert _wait_until(lambda: len(client_b.received_files) == 1)
        assert _wait_until(lambda: len(client_a.received_acks) >= 4)

        saved_b = list(dl_b.glob("*_dh_sample.pdf"))
        saved_srv = list(received_dir.glob("*_dh_sample.pdf"))
        assert len(saved_b) == 1 and len(saved_srv) == 1
        assert saved_b[0].read_bytes() == pdf_bytes
        assert saved_srv[0].read_bytes() == pdf_bytes

        # Reconnect client_a -> ephemeral DH rotates session key
        first_key_a = client_a.session_key
        client_a.close()
        assert _wait_until(lambda: relay.get_session_key("client-a") is None)

        client_a2 = Client(
            _make_settings(relay.port, "client-a", chunk_size=333),
            "secure",
            str(tmp_path / "dl-a2"),
            key_exchange=KEY_EXCHANGE_DH_2048,
            pinned_server_fingerprint=fp,
        )
        try:
            client_a2.connect()
            assert client_a2.session_key is not None
            assert client_a2.session_key != first_key_a
        finally:
            client_a2.close()
    finally:
        client_a.close()
        client_b.close()
        relay.stop()


def test_dh_2048_rejects_degenerate_public_key_and_algorithm_mismatch(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        4096,
        tmp_path / "received",
        mode="secure",
        key_exchange=KEY_EXCHANGE_DH_2048,
    )
    relay.start()

    raw_conn: socket.socket | None = None
    try:
        # 1. Algorithm mismatch (rsa-oaep client against dh-2048 server)
        wrong_alg_client = Client(
            _make_settings(relay.port, "client-a"),
            "secure",
            str(tmp_path / "dl-wrong"),
            key_exchange="rsa-oaep",
        )
        with pytest.raises(ConnectionError, match="Server rejected registration"):
            wrong_alg_client.connect()

        # 2. Raw client sends degenerate DH public value y=1
        raw_conn = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
        send_frame(
            raw_conn,
            build_register_header("client-b", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_DH_2048),
        )
        reg = receive_frame(raw_conn, 0)
        assert reg is not None and reg[0]["message_type"] == MSG_REGISTERED

        spk = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert spk is not None and spk[0]["message_type"] == MSG_SERVER_PUBLIC_KEY
        assert len(spk[1]) == DH_2048_PUBLIC_KEY_BYTES

        bad_y = (1).to_bytes(DH_2048_PUBLIC_KEY_BYTES, "big")
        send_frame(raw_conn, build_key_exchange_header("client-b", KEY_EXCHANGE_DH_2048), bad_y)
        err = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert err is not None and err[0]["message_type"] == MSG_ERROR
        assert relay.get_session_key("client-b") is None
    finally:
        if raw_conn is not None:
            raw_conn.close()
        relay.stop()


def test_dh_2048_ten_run_metrics_symmetry_and_export(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        4096,
        tmp_path / "received",
        mode="secure",
        key_exchange=KEY_EXCHANGE_DH_2048,
    )
    relay.start()
    client = Client(
        _make_settings(relay.port, "client-a"),
        "secure",
        str(tmp_path / "dl"),
        key_exchange=KEY_EXCHANGE_DH_2048,
        pinned_server_fingerprint=relay.identity_fingerprint(),
    )

    iterations = 10
    try:
        for _ in range(iterations):
            client.connect()
            assert _wait_until(lambda: relay.get_session_key("client-a") is not None)
            client.close()
            assert _wait_until(lambda: relay.get_session_key("client-a") is None)

        c_records = client.handshake_recorder.records
        s_records = relay.handshake_recorder.records
        assert len(c_records) == iterations
        assert len(s_records) == iterations
        for c_m, s_m in zip(c_records, s_records):
            assert c_m.method == KEY_EXCHANGE_DH_2048
            assert c_m.bytes_sent == s_m.bytes_received
            assert c_m.bytes_received == s_m.bytes_sent
            assert c_m.network_bytes == s_m.network_bytes
            assert c_m.key_generation_ms > 0
            assert c_m.key_exchange_ms > 0

        summary_csv = client.handshake_recorder.export_summary_csv(
            tmp_path / "results" / "dh_summary.csv"
        )
        raw_json = client.handshake_recorder.export_raw_json(
            tmp_path / "results" / "dh_raw.json"
        )
        assert len(json.loads(raw_json.read_text(encoding="utf-8"))) == iterations
        with summary_csv.open("r", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        assert len(rows) == 1
        assert rows[0]["method"] == KEY_EXCHANGE_DH_2048
        assert int(rows[0]["sample_count"]) == iterations
    finally:
        client.close()
        relay.stop()
