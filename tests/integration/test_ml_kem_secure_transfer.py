"""Integration tests for ML-KEM-768 (FIPS 203) secure text/PDF transfer and implicit rejection."""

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
from shared.crypto import (
    ML_KEM_768_CIPHERTEXT_BYTES,
    ML_KEM_768_PUBLIC_KEY_BYTES,
    MlKem768ClientProvider,
)
from shared.protocol.framing import receive_frame, send_frame
from shared.protocol.handshake import (
    KEY_EXCHANGE_ML_KEM_768,
    MAX_HANDSHAKE_PAYLOAD_SIZE,
    MODE_SECURE,
    MSG_ERROR,
    MSG_KEY_EXCHANGE_COMPLETE,
    MSG_REGISTERED,
    MSG_SERVER_PUBLIC_KEY,
    build_key_exchange_header,
    build_register_header,
)

CLIENT_MAIN_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "clients" / "client-app" / "main.py"
)
CLIENT_SPEC = importlib.util.spec_from_file_location("cryptology_client_main_mlkem", CLIENT_MAIN_PATH)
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


def test_ml_kem_768_secure_text_and_pdf_transfer_with_ephemeral_rotation(tmp_path) -> None:
    received_dir = tmp_path / "received"
    dl_b = tmp_path / "dl-b"
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        355,
        received_dir,
        mode="secure",
        key_exchange=KEY_EXCHANGE_ML_KEM_768,
    )
    relay.start()
    fp = relay.identity_fingerprint()
    assert fp is not None

    client_a = Client(
        _make_settings(relay.port, "client-a", chunk_size=355),
        "secure",
        str(tmp_path / "dl-a"),
        key_exchange=KEY_EXCHANGE_ML_KEM_768,
        pinned_server_fingerprint=fp,
    )
    client_b = Client(
        _make_settings(relay.port, "client-b", chunk_size=355),
        "secure",
        str(dl_b),
        key_exchange=KEY_EXCHANGE_ML_KEM_768,
        pinned_server_fingerprint=fp,
    )

    source_pdf = tmp_path / "mlkem_sample.pdf"
    pdf_bytes = b"%PDF-1.4\nML-KEM-768-FIPS-203\n" + os.urandom(1400) + b"\n%%EOF"
    source_pdf.write_bytes(pdf_bytes)

    try:
        client_a.connect()
        client_b.connect()

        assert client_a.session_key is not None and len(client_a.session_key) == 16
        assert client_b.session_key is not None and len(client_b.session_key) == 16
        assert client_a.session_key != client_b.session_key
        assert relay.get_session_key("client-a") == client_a.session_key
        assert relay.get_session_key("client-b") == client_b.session_key

        client_a.send_text("Merhaba Post-Kuantum ML-KEM-768!")
        assert _wait_until(lambda: len(client_b.received_messages) == 1)
        assert client_b.received_messages[0]["text"] == "Merhaba Post-Kuantum ML-KEM-768!"

        client_a.send_pdf(source_pdf)
        assert _wait_until(lambda: len(client_b.received_files) == 1)
        assert _wait_until(lambda: len(client_a.received_acks) >= 4)

        saved_b = list(dl_b.glob("*_mlkem_sample.pdf"))
        saved_srv = list(received_dir.glob("*_mlkem_sample.pdf"))
        assert len(saved_b) == 1 and len(saved_srv) == 1
        assert saved_b[0].read_bytes() == pdf_bytes
        assert saved_srv[0].read_bytes() == pdf_bytes

        first_key_a = client_a.session_key
        client_a.close()
        assert _wait_until(lambda: relay.get_session_key("client-a") is None)

        client_a2 = Client(
            _make_settings(relay.port, "client-a", chunk_size=355),
            "secure",
            str(tmp_path / "dl-a2"),
            key_exchange=KEY_EXCHANGE_ML_KEM_768,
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


def test_ml_kem_768_rejects_malformed_ciphertext_and_catches_tampered_ct_via_key_confirm(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        4096,
        tmp_path / "received",
        mode="secure",
        key_exchange=KEY_EXCHANGE_ML_KEM_768,
    )
    relay.start()
    raw_conn: socket.socket | None = None
    try:
        # 1. Wrong-length ciphertext rejected immediately by server
        raw_conn = socket.create_connection(("127.0.0.1", relay.port), timeout=2)
        send_frame(
            raw_conn,
            build_register_header("client-b", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_ML_KEM_768),
        )
        reg = receive_frame(raw_conn, 0)
        assert reg is not None and reg[0]["message_type"] == MSG_REGISTERED
        spk = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert spk is not None and spk[0]["message_type"] == MSG_SERVER_PUBLIC_KEY
        assert len(spk[1]) == ML_KEM_768_PUBLIC_KEY_BYTES

        send_frame(
            raw_conn,
            build_key_exchange_header("client-b", KEY_EXCHANGE_ML_KEM_768),
            b"\xaa" * 100,
        )
        err = receive_frame(raw_conn, MAX_HANDSHAKE_PAYLOAD_SIZE)
        assert err is not None and err[0]["message_type"] == MSG_ERROR
        assert relay.get_session_key("client-b") is None
        raw_conn.close()
        raw_conn = None

        # 2. Bit-flipped 1088B ciphertext -> server implicit-rejects into different secret,
        #    so server's key_confirm MAC does not match client's derived session key!
        orig_prepare = MlKem768ClientProvider.prepare_client_exchange

        def tamper_ct_prepare(self, server_payload: bytes):
            ct, ss, ms = orig_prepare(self, server_payload)
            tampered = bytearray(ct)
            tampered[10] ^= 0xFF
            return bytes(tampered), ss, ms

        monkey_client = Client(
            _make_settings(relay.port, "client-a"),
            "secure",
            str(tmp_path / "dl-tamper"),
            key_exchange=KEY_EXCHANGE_ML_KEM_768,
            pinned_server_fingerprint=relay.identity_fingerprint(),
        )
        orig_cls_method = MlKem768ClientProvider.prepare_client_exchange
        MlKem768ClientProvider.prepare_client_exchange = tamper_ct_prepare  # type: ignore[method-assign]
        try:
            with pytest.raises(ValueError, match="key confirmation MAC mismatch"):
                monkey_client.connect()
            assert monkey_client.session_key is None
        finally:
            MlKem768ClientProvider.prepare_client_exchange = orig_cls_method  # type: ignore[method-assign]
            monkey_client.close()
    finally:
        if raw_conn is not None:
            raw_conn.close()
        relay.stop()


def test_ml_kem_768_ten_run_metrics_symmetry_and_export(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        4096,
        tmp_path / "received",
        mode="secure",
        key_exchange=KEY_EXCHANGE_ML_KEM_768,
    )
    relay.start()
    client = Client(
        _make_settings(relay.port, "client-a"),
        "secure",
        str(tmp_path / "dl"),
        key_exchange=KEY_EXCHANGE_ML_KEM_768,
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
        assert len(c_records) == iterations and len(s_records) == iterations
        for c_m, s_m in zip(c_records, s_records):
            assert c_m.method == KEY_EXCHANGE_ML_KEM_768
            assert c_m.bytes_sent == s_m.bytes_received
            assert c_m.bytes_received == s_m.bytes_sent
            assert c_m.network_bytes == s_m.network_bytes
            assert c_m.network_bytes > ML_KEM_768_PUBLIC_KEY_BYTES + ML_KEM_768_CIPHERTEXT_BYTES
            assert c_m.key_exchange_ms > 0

        summary_csv = client.handshake_recorder.export_summary_csv(
            tmp_path / "results" / "mlkem_summary.csv"
        )
        raw_json = client.handshake_recorder.export_raw_json(
            tmp_path / "results" / "mlkem_raw.json"
        )
        assert len(json.loads(raw_json.read_text(encoding="utf-8"))) == iterations
        with summary_csv.open("r", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        assert len(rows) == 1
        assert rows[0]["method"] == KEY_EXCHANGE_ML_KEM_768
        assert int(rows[0]["sample_count"]) == iterations
    finally:
        client.close()
        relay.stop()
