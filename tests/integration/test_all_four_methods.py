"""Parametrized end-to-end integration tests covering all 4 key exchange algorithms."""

from __future__ import annotations

import importlib.util
import os
import time
import uuid
from pathlib import Path
from typing import Any

import pytest

from server.relay import RelayServer
from shared.crypto import SUPPORTED_KEY_EXCHANGE_METHODS

CLIENT_MAIN_PATH = (
    Path(__file__).resolve().parents[2] / "src" / "clients" / "client-app" / "main.py"
)
CLIENT_SPEC = importlib.util.spec_from_file_location("cryptology_client_main_all4", CLIENT_MAIN_PATH)
assert CLIENT_SPEC is not None and CLIENT_SPEC.loader is not None
CLIENT_MODULE = importlib.util.module_from_spec(CLIENT_SPEC)
CLIENT_SPEC.loader.exec_module(CLIENT_MODULE)
Client = CLIENT_MODULE.Client


def _make_settings(port: int, client_id: str, chunk_size: int = 333) -> dict[str, Any]:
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


@pytest.mark.parametrize("algorithm", list(SUPPORTED_KEY_EXCHANGE_METHODS))
def test_all_four_key_exchange_methods_end_to_end(tmp_path, algorithm: str) -> None:
    received_dir = tmp_path / "received"
    dl_b = tmp_path / "dl-b"
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        333,
        received_dir,
        mode="secure",
        key_exchange=algorithm,
    )
    relay.start()
    fp = relay.identity_fingerprint()
    assert fp is not None and len(fp) == 64

    client_a = Client(
        _make_settings(relay.port, "client-a"),
        "secure",
        str(tmp_path / "dl-a"),
        key_exchange=algorithm,
        pinned_server_fingerprint=fp,
    )
    client_b = Client(
        _make_settings(relay.port, "client-b"),
        "secure",
        str(dl_b),
        key_exchange=algorithm,
        pinned_server_fingerprint=fp,
    )

    source_pdf = tmp_path / f"sample_{algorithm}.pdf"
    pdf_bytes = b"%PDF-1.4\n" + algorithm.encode("ascii") + b"\n" + os.urandom(900) + b"\n%%EOF"
    source_pdf.write_bytes(pdf_bytes)

    try:
        client_a.connect()
        client_b.connect()

        assert client_a.session_key is not None and len(client_a.session_key) == 16
        assert client_b.session_key is not None and len(client_b.session_key) == 16
        assert client_a.session_key != client_b.session_key
        assert relay.get_session_key("client-a") == client_a.session_key
        assert relay.get_session_key("client-b") == client_b.session_key

        # Encrypted text + dual ACK
        msg_text = f"Test message via {algorithm}"
        msg_id = client_a.send_text(msg_text)
        assert _wait_until(lambda: len(client_b.received_messages) == 1)
        assert client_b.received_messages[0]["text"] == msg_text
        assert _wait_until(
            lambda: {
                a.get("ack_stage")
                for a in client_a.received_acks
                if a.get("message_id") == msg_id
            }
            == {"server_received", "receiver_delivered"}
        )

        # Encrypted multi-chunk PDF + SHA-256 verification + dual ACK
        file_id = client_a.send_pdf(source_pdf)
        assert _wait_until(lambda: len(client_b.received_files) == 1)
        assert _wait_until(
            lambda: {
                a.get("ack_stage")
                for a in client_a.received_acks
                if a.get("message_id") == file_id
            }
            == {"server_received", "receiver_delivered"}
        )

        saved_b = list(dl_b.glob(f"*_sample_{algorithm}.pdf"))
        saved_srv = list(received_dir.glob(f"*_sample_{algorithm}.pdf"))
        assert len(saved_b) == 1 and len(saved_srv) == 1
        assert saved_b[0].read_bytes() == pdf_bytes
        assert saved_srv[0].read_bytes() == pdf_bytes

        # Metrics symmetry check
        c_m = client_a.last_handshake_metrics
        s_m = relay.get_handshake_metrics("client-a")
        assert c_m is not None and s_m is not None
        assert c_m.bytes_sent == s_m.bytes_received
        assert c_m.bytes_received == s_m.bytes_sent

        # Wrong fingerprint rejection
        bad_fp_client = Client(
            _make_settings(relay.port, "client-a"),
            "secure",
            str(tmp_path / "dl-bad"),
            key_exchange=algorithm,
            pinned_server_fingerprint="0" * 64,
        )
        with pytest.raises(ValueError, match="fingerprint mismatch"):
            bad_fp_client.connect()

        # Tampered AES-GCM tag rejection
        assert client_b.channel is not None
        bad_h, bad_p = client_b.channel.encrypt_frame(
            {
                "message_type": "text",
                "sender_id": "client-b",
                "receiver_id": "client-a",
                "message_id": uuid.uuid4().hex,
            },
            b"tampered",
        )
        tampered = bytearray(bad_p)
        tampered[-1] ^= 0xFF
        client_b.send(bad_h, bytes(tampered))
        assert _wait_until(
            lambda: any("AES-GCM verification failed" in err for err in client_b.received_errors)
        )
    finally:
        client_a.close()
        client_b.close()
        relay.stop()
