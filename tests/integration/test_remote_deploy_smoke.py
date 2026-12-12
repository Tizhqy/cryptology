"""Integration tests for the Day 3 remote/deployed TCP server smoke verifier."""

from __future__ import annotations

import pytest

from scripts.verify_remote_server import run_remote_smoke_test
from server.relay import RelayServer


def test_remote_smoke_verifier_rejects_non_loopback_insecure_without_opt_in() -> None:
    with pytest.raises(ValueError, match="allow_remote_insecure"):
        run_remote_smoke_test("203.0.113.10", 5050, mode="insecure", allow_remote_insecure=False)


def test_smoke_verifier_validates_two_client_insecure_text_and_pdf(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1",
        0,
        5 * 1024 * 1024,
        4096,
        tmp_path / "server-received",
        mode="insecure",
    )
    relay.start()
    try:
        result = run_remote_smoke_test("127.0.0.1", relay.port, mode="insecure")
        assert result["ok"] is True
        assert result["mode"] == "insecure"
        assert result["text_verified"] is True
        assert result["pdf_verified"] is True
        assert result["pdf_size_bytes"] > 8192
        assert len(result["pdf_sha256"]) == 64
    finally:
        relay.stop()


def test_smoke_verifier_validates_two_client_secure_mlkem_text_and_pdf(tmp_path) -> None:
    relay = RelayServer(
        "127.0.0.1",
        0,
        5 * 1024 * 1024,
        4096,
        tmp_path / "server-received-secure",
        mode="secure",
        key_exchange="ml-kem-768",
    )
    relay.start()
    try:
        result = run_remote_smoke_test(
            "127.0.0.1",
            relay.port,
            mode="secure",
            key_exchange="ml-kem-768",
            pinned_fingerprint=relay.identity_fingerprint(),
        )
        assert result["ok"] is True
        assert result["mode"] == "secure"
        assert result["algorithm"] == "ml-kem-768"
        assert result["server_fingerprint"] == relay.identity_fingerprint()
        assert result["text_verified"] is True
        assert result["pdf_verified"] is True
    finally:
        relay.stop()
