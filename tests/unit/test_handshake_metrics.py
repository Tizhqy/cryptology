"""Unit tests for RSA-OAEP handshake framing helpers and measurement recorder."""

from __future__ import annotations

import csv
import json
import socket
import time

import pytest

from shared.crypto import (
    KeyExchangeMeasurementRecorder,
    KeyExchangeMetrics,
    Stopwatch,
)
from shared.protocol.framing import ProtocolError
from shared.protocol.handshake import (
    KEY_EXCHANGE_RSA_OAEP,
    MODE_INSECURE,
    MODE_SECURE,
    MSG_ERROR,
    MSG_KEY_EXCHANGE,
    MSG_KEY_EXCHANGE_COMPLETE,
    MSG_REGISTER,
    MSG_REGISTERED,
    MSG_SERVER_PUBLIC_KEY,
    build_key_exchange_complete_header,
    build_key_exchange_header,
    build_register_header,
    build_registered_header,
    build_server_public_key_header,
    calculate_frame_wire_size,
    receive_frame_measured,
    send_frame_measured,
    validate_handshake_header,
)


class TestHandshakeProtocolContract:
    """Tests for handshake header builders, validators, and exact wire-byte accounting."""

    def test_register_and_registered_headers_omit_secure_fields_in_insecure_mode(self) -> None:
        reg = build_register_header("client-a")
        ack = build_registered_header("client-a")

        assert reg == {"message_type": MSG_REGISTER, "client_id": "client-a"}
        assert ack == {"message_type": MSG_REGISTERED, "client_id": "client-a"}

    def test_register_and_registered_headers_include_mode_and_key_exchange_in_secure_mode(
        self,
    ) -> None:
        reg = build_register_header("client-b", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_RSA_OAEP)
        ack = build_registered_header(
            "client-b", mode=MODE_SECURE, key_exchange=KEY_EXCHANGE_RSA_OAEP
        )

        assert reg == {
            "message_type": MSG_REGISTER,
            "client_id": "client-b",
            "mode": MODE_SECURE,
            "key_exchange": KEY_EXCHANGE_RSA_OAEP,
        }
        assert ack == {
            "message_type": MSG_REGISTERED,
            "client_id": "client-b",
            "mode": MODE_SECURE,
            "key_exchange": KEY_EXCHANGE_RSA_OAEP,
        }

    def test_handshake_stage_header_builders(self) -> None:
        assert build_server_public_key_header() == {
            "message_type": MSG_SERVER_PUBLIC_KEY,
            "key_exchange": KEY_EXCHANGE_RSA_OAEP,
        }
        assert build_key_exchange_header("client-a") == {
            "message_type": MSG_KEY_EXCHANGE,
            "client_id": "client-a",
            "key_exchange": KEY_EXCHANGE_RSA_OAEP,
        }
        assert build_key_exchange_complete_header("client-a") == {
            "message_type": MSG_KEY_EXCHANGE_COMPLETE,
            "client_id": "client-a",
            "key_exchange": KEY_EXCHANGE_RSA_OAEP,
        }

    def test_validate_handshake_header_accepts_expected_frame(self) -> None:
        header = build_server_public_key_header(KEY_EXCHANGE_RSA_OAEP)
        validate_handshake_header(header, MSG_SERVER_PUBLIC_KEY, KEY_EXCHANGE_RSA_OAEP)

    def test_validate_handshake_header_surfaces_peer_error_detail(self) -> None:
        error_header = {"message_type": MSG_ERROR, "detail": "Invalid OAEP padding"}
        with pytest.raises(ProtocolError, match="Invalid OAEP padding"):
            validate_handshake_header(error_header, MSG_KEY_EXCHANGE_COMPLETE)

    def test_validate_handshake_header_rejects_wrong_type_or_algorithm(self) -> None:
        with pytest.raises(ProtocolError, match="Expected handshake frame"):
            validate_handshake_header({"message_type": "text"}, MSG_KEY_EXCHANGE)

        with pytest.raises(ProtocolError, match="Expected key_exchange"):
            validate_handshake_header(
                {"message_type": MSG_KEY_EXCHANGE, "key_exchange": "dh-2048"},
                MSG_KEY_EXCHANGE,
                KEY_EXCHANGE_RSA_OAEP,
            )

    def test_send_and_receive_measured_match_exact_raw_socket_bytes(self) -> None:
        sender, receiver = socket.socketpair()
        payload = b"wrapped-session-key-bytes" * 4
        header = build_key_exchange_header("client-a", KEY_EXCHANGE_RSA_OAEP)
        try:
            expected_wire_bytes = calculate_frame_wire_size(header, payload)
            sent_bytes = send_frame_measured(sender, header, payload)
            sender.shutdown(socket.SHUT_WR)

            raw_stream = bytearray()
            while chunk := receiver.recv(4096):
                raw_stream.extend(chunk)

            assert sent_bytes == expected_wire_bytes
            assert len(raw_stream) == expected_wire_bytes
        finally:
            sender.close()
            receiver.close()

    def test_receive_frame_measured_returns_bytes_and_handles_clean_eof(self) -> None:
        sender, receiver = socket.socketpair()
        payload = b"\xaa" * 256
        header = build_key_exchange_header("client-b")
        try:
            sent_bytes = send_frame_measured(sender, header, payload)
            sender.close()

            parsed = receive_frame_measured(receiver)
            assert parsed is not None
            received_header, received_payload, received_bytes = parsed
            assert received_header["message_type"] == MSG_KEY_EXCHANGE
            assert received_payload == payload
            assert received_bytes == sent_bytes

            assert receive_frame_measured(receiver) is None
        finally:
            receiver.close()


class TestKeyExchangeMetricsAndRecorder:
    """Tests for Stopwatch, KeyExchangeMetrics validation, and JSON/CSV export."""

    def test_stopwatch_measures_positive_elapsed_milliseconds(self) -> None:
        with Stopwatch() as timer:
            time.sleep(0.005)
        first_reading = timer.elapsed_ms
        time.sleep(0.002)
        assert first_reading > 0
        assert timer.elapsed_ms == first_reading

    def test_metrics_computes_network_bytes_and_validates_inputs(self) -> None:
        metrics = KeyExchangeMetrics(
            method=KEY_EXCHANGE_RSA_OAEP,
            role="client",
            client_id="client-a",
            key_generation_ms=0.05,
            key_exchange_ms=3.25,
            bytes_sent=361,
            bytes_received=650,
        )
        assert metrics.network_bytes == 1011
        serialized = metrics.to_dict()
        assert serialized["network_bytes"] == 1011
        assert serialized["method"] == KEY_EXCHANGE_RSA_OAEP

        with pytest.raises(ValueError, match="role must be"):
            KeyExchangeMetrics("rsa-oaep", "attacker", "client-a", 0.1, 1.0, 10, 20)

        with pytest.raises(ValueError, match="non-negative"):
            KeyExchangeMetrics("rsa-oaep", "server", "client-a", -0.1, 1.0, 10, 20)

        with pytest.raises(ValueError, match="must equal"):
            KeyExchangeMetrics(
                "rsa-oaep", "server", "client-a", 0.1, 1.0, 10, 20, network_bytes=999
            )

    def test_recorder_aggregates_and_exports_json_and_csv(self, tmp_path) -> None:
        recorder = KeyExchangeMeasurementRecorder()
        recorder.record(
            KeyExchangeMetrics("rsa-oaep", "client", "client-a", 0.02, 2.0, 361, 650)
        )
        recorder.record(
            KeyExchangeMetrics("rsa-oaep", "client", "client-b", 0.04, 4.0, 361, 650)
        )
        recorder.record(
            KeyExchangeMetrics("rsa-oaep", "server", "client-a", 45.0, 3.0, 650, 361)
        )

        latest_a = recorder.latest_for_client("client-a")
        assert latest_a is not None and latest_a.role == "server"
        assert recorder.latest_for_client("unknown") is None

        client_summary = recorder.summarize(method="rsa-oaep", role="client")
        assert len(client_summary) == 1
        row = client_summary[0]
        assert row["sample_count"] == 2
        assert row["avg_key_exchange_ms"] == 3.0
        assert row["min_key_exchange_ms"] == 2.0
        assert row["max_key_exchange_ms"] == 4.0
        assert row["avg_bytes_sent"] == 361.0
        assert row["avg_bytes_received"] == 650.0
        assert row["avg_network_bytes"] == 1011.0
        assert row["total_network_bytes"] == 2022

        json_path = recorder.export_raw_json(tmp_path / "measurements" / "raw.json")
        csv_path = recorder.export_summary_csv(tmp_path / "measurements" / "summary.csv")

        loaded_json = json.loads(json_path.read_text(encoding="utf-8"))
        assert len(loaded_json) == 3

        with csv_path.open("r", encoding="utf-8", newline="") as handle:
            csv_rows = list(csv.DictReader(handle))
        assert len(csv_rows) == 2
        assert {r["role"] for r in csv_rows} == {"client", "server"}

        recorder.clear()
        assert recorder.records == []
