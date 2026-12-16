"""Integration tests for live no-restart RelayServer mode & algorithm switching."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "src"))
sys.path.insert(0, str(REPO_ROOT / "src" / "clients" / "client-app"))

from application.client_core import ClientCore
from server.relay import RelayServer


def _wait_until(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _make_settings(client_id: str, port: int) -> dict:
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


def test_live_mode_switch_between_secure_algorithms_and_insecure_without_restart(tmp_path: Path) -> None:
    relay = RelayServer(
        "127.0.0.1",
        0,
        1024 * 1024,
        4096,
        tmp_path / "received",
        mode="secure",
        key_exchange="ml-kem-768",
    )
    relay.start()
    port = relay.port
    fp_initial = relay.identity_fingerprint()
    assert fp_initial is not None

    try:
        # 1. Secure ML-KEM-768 works; insecure client is strictly rejected
        bad_insecure = ClientCore(_make_settings("client-a", port), "insecure", str(tmp_path / "dl-bad"), silent=True)
        with pytest.raises(ConnectionError):
            bad_insecure.connect()
        bad_insecure.close()

        ev_b: list[dict] = []
        cb = ClientCore(
            _make_settings("client-b", port),
            "secure",
            str(tmp_path / "dl-b1"),
            key_exchange="ml-kem-768",
            pinned_server_fingerprint=fp_initial,
            on_event=ev_b.append,
            silent=True,
        )
        ca = ClientCore(
            _make_settings("client-a", port),
            "secure",
            str(tmp_path / "dl-a1"),
            key_exchange="ml-kem-768",
            pinned_server_fingerprint=fp_initial,
            silent=True,
        )
        cb.connect()
        ca.connect()
        ca.send_text("Secure ML-KEM message")
        assert _wait_until(
            lambda: any(e.get("event") == "message_received" and e["payload"]["text"] == "Secure ML-KEM message" for e in ev_b)
        )

        # 2. Switch LIVE to insecure on the SAME port (no restart!)
        status = relay.switch_mode("insecure")
        assert status["mode"] == "insecure"
        assert status["disconnected_clients"] == 2
        assert relay.port == port
        ca.close()
        cb.close()

        # Secure client must now be rejected while in insecure mode
        bad_secure = ClientCore(
            _make_settings("client-a", port),
            "secure",
            str(tmp_path / "dl-bad2"),
            key_exchange="ml-kem-768",
            silent=True,
        )
        with pytest.raises(ConnectionError):
            bad_secure.connect()
        bad_secure.close()

        ev_b2: list[dict] = []
        cb2 = ClientCore(
            _make_settings("client-b", port),
            "insecure",
            str(tmp_path / "dl-b2"),
            on_event=ev_b2.append,
            silent=True,
        )
        ca2 = ClientCore(
            _make_settings("client-a", port),
            "insecure",
            str(tmp_path / "dl-a2"),
            silent=True,
        )
        cb2.connect()
        ca2.connect()
        ca2.send_text("Plaintext after live switch")
        assert _wait_until(
            lambda: any(
                e.get("event") == "message_received"
                and e["payload"]["text"] == "Plaintext after live switch"
                and e["payload"]["encrypted"] is False
                for e in ev_b2
            )
        )

        # 3. Switch LIVE back to secure (ecdh) on the SAME port
        status_ecdh = relay.switch_mode("secure", "ecdh")
        assert status_ecdh["mode"] == "secure"
        assert status_ecdh["key_exchange"] == "ecdh"
        assert status_ecdh["server_fingerprint"] == fp_initial
        ca2.close()
        cb2.close()

        ev_b3: list[dict] = []
        cb3 = ClientCore(
            _make_settings("client-b", port),
            "secure",
            str(tmp_path / "dl-b3"),
            key_exchange="ecdh",
            pinned_server_fingerprint=fp_initial,
            on_event=ev_b3.append,
            silent=True,
        )
        ca3 = ClientCore(
            _make_settings("client-a", port),
            "secure",
            str(tmp_path / "dl-a3"),
            key_exchange="ecdh",
            pinned_server_fingerprint=fp_initial,
            silent=True,
        )
        cb3.connect()
        ca3.connect()
        ca3.send_text("Secure ECDH after live switch")
        assert _wait_until(
            lambda: any(
                e.get("event") == "message_received"
                and e["payload"]["text"] == "Secure ECDH after live switch"
                and e["payload"]["encrypted"] is True
                for e in ev_b3
            )
        )
        ca3.close()
        cb3.close()
    finally:
        relay.stop()


def test_live_mode_switch_starting_from_insecure_initializes_ed25519_identity(tmp_path: Path) -> None:
    relay = RelayServer("127.0.0.1", 0, 1024 * 1024, 4096, tmp_path / "received", mode="insecure")
    relay.start()
    assert relay.identity_fingerprint() is None

    try:
        status = relay.switch_mode("secure", "rsa-oaep")
        assert status["mode"] == "secure"
        assert status["key_exchange"] == "rsa-oaep"
        assert status["server_fingerprint"] is not None

        ev_b: list[dict] = []
        cb = ClientCore(
            _make_settings("client-b", relay.port),
            "secure",
            str(tmp_path / "dl-b"),
            key_exchange="rsa-oaep",
            pinned_server_fingerprint=status["server_fingerprint"],
            on_event=ev_b.append,
            silent=True,
        )
        ca = ClientCore(
            _make_settings("client-a", relay.port),
            "secure",
            str(tmp_path / "dl-a"),
            key_exchange="rsa-oaep",
            pinned_server_fingerprint=status["server_fingerprint"],
            silent=True,
        )
        cb.connect()
        ca.connect()
        ca.send_text("RSA after starting insecure")
        assert _wait_until(
            lambda: any(
                e.get("event") == "message_received"
                and e["payload"]["text"] == "RSA after starting insecure"
                and e["payload"]["encrypted"] is True
                for e in ev_b
            )
        )
        ca.close()
        cb.close()
    finally:
        relay.stop()
