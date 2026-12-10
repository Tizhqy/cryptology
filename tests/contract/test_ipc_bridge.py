"""Contract tests for JSON Lines stdin/stdout client_bridge.py IPC protocol."""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from server.relay import RelayServer
from shared.crypto import SUPPORTED_KEY_EXCHANGE_METHODS

REPO_ROOT = Path(__file__).resolve().parents[2]
BRIDGE_SCRIPT = REPO_ROOT / "src" / "clients" / "client-app" / "client_bridge.py"
CLIENT_MAIN_PATH = REPO_ROOT / "src" / "clients" / "client-app" / "main.py"

CLIENT_SPEC = importlib.util.spec_from_file_location("cryptology_client_main_ipc", CLIENT_MAIN_PATH)
assert CLIENT_SPEC is not None and CLIENT_SPEC.loader is not None
CLIENT_MODULE = importlib.util.module_from_spec(CLIENT_SPEC)
CLIENT_SPEC.loader.exec_module(CLIENT_MODULE)
Client = CLIENT_MODULE.Client


def _wait_until(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def test_ipc_bridge_subprocess_json_lines_contract(tmp_path) -> None:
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
    fp = relay.identity_fingerprint()
    assert fp is not None

    # Connect Client B directly to receive message and PDF sent via IPC Client A
    client_b = Client(
        {
            "node": {"client_id": "client-b", "server_host": "127.0.0.1", "server_port": relay.port},
            "transfer": {"max_file_size_bytes": 1024 * 1024, "chunk_size_bytes": 4096},
        },
        "secure",
        str(tmp_path / "dl-b"),
        key_exchange="ml-kem-768",
        pinned_server_fingerprint=fp,
    )

    sample_pdf = tmp_path / "bridge_doc.pdf"
    sample_pdf.write_bytes(b"%PDF-1.4\nIPC-BRIDGE-PDF\n" + os.urandom(9000) + b"\n%%EOF")
    bench_results_dir = tmp_path / "bench_results"

    proc: subprocess.Popen[str] | None = None
    try:
        client_b.connect()

        proc = subprocess.Popen(
            [sys.executable, str(BRIDGE_SCRIPT)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            cwd=str(REPO_ROOT),
        )
        assert proc.stdin is not None and proc.stdout is not None

        def send_cmd(cmd: dict[str, Any]) -> None:
            proc.stdin.write(json.dumps(cmd) + "\n")
            proc.stdin.flush()

        # 1. Malformed JSON should return non-fatal error and keep bridge alive
        proc.stdin.write("{broken-json\n")
        proc.stdin.flush()
        # 2. Initial status
        send_cmd({"id": "c1", "command": "get_status"})
        # 3. Manual AES test
        send_cmd({
            "id": "c2",
            "command": "run_aes_test",
            "payload": {
                "plaintext_hex": "00112233445566778899aabbccddeeff",
                "key_hex": "000102030405060708090a0b0c0d0e0f",
            },
        })
        # 4. Connect as client-a using ml-kem-768
        send_cmd({
            "id": "c3",
            "command": "connect",
            "payload": {
                "host": "127.0.0.1",
                "port": relay.port,
                "client_id": "client-a",
                "mode": "secure",
                "algorithm": "ml-kem-768",
                "pinned_fingerprint": fp,
                "downloads_dir": str(tmp_path / "dl-a"),
            },
        })
        # Wait until client_a handshake is established on relay before sending
        assert _wait_until(lambda: relay.get_session_key("client-a") is not None)

        # 5. Send text and PDF
        send_cmd({"id": "c4", "command": "send_message", "payload": {"text": "IPC Merhaba!"}})
        send_cmd({"id": "c5", "command": "send_file", "payload": {"path": str(sample_pdf)}})

        assert _wait_until(lambda: len(client_b.received_messages) == 1)
        assert client_b.received_messages[0]["text"] == "IPC Merhaba!"
        assert _wait_until(lambda: len(client_b.received_files) == 1)

        # Send a message from B -> A so bridge emits message_received too
        client_b.send_text("Reply from B")

        # 6. Run 4-algorithm benchmark (2 iterations each for fast CI)
        send_cmd({
            "id": "c6",
            "command": "run_benchmark",
            "payload": {
                "algorithms": list(SUPPORTED_KEY_EXCHANGE_METHODS),
                "iterations": 2,
                "results_dir": str(bench_results_dir),
            },
        })
        # 7. Disconnect
        send_cmd({"id": "c7", "command": "disconnect"})
        proc.stdin.close()

        stdout_data = proc.stdout.read()
        stderr_data = proc.stderr.read() if proc.stderr is not None else ""
        return_code = proc.wait(timeout=15)
        assert return_code == 0, f"Bridge exited with {return_code}: {stderr_data}"

        lines = [line for line in stdout_data.splitlines() if line.strip()]
        assert len(lines) >= 8

        # Every single stdout line must be valid JSON and contain no secret session key
        events = [json.loads(line) for line in lines]
        session_key_b = client_b.session_key
        assert session_key_b is not None
        assert session_key_b.hex() not in stdout_data
        assert session_key_b.hex() not in stderr_data

        event_types = {ev["event"] for ev in events}
        assert {"error", "status", "aes_test_result", "connected", "file_progress", "ack", "message_received", "benchmark_result"}.issubset(event_types)

        aes_ev = next(ev for ev in events if ev["event"] == "aes_test_result")
        assert aes_ev["payload"]["match"] is True
        assert aes_ev["payload"]["manual_hex"] == "69c4e0d86a7b0430d8cdb78070b4c55a"

        bench_ev = next(ev for ev in events if ev["event"] == "benchmark_result")
        bench_methods = {row["method"] for row in bench_ev["payload"]["results"]}
        assert bench_methods == set(SUPPORTED_KEY_EXCHANGE_METHODS)
        assert (bench_results_dir / "benchmark_raw.csv").exists()
        assert (bench_results_dir / "benchmark_summary.csv").exists()
        assert (bench_results_dir / "benchmark_summary.json").exists()

        msg_ev = next(ev for ev in events if ev["event"] == "message_received")
        assert msg_ev["payload"]["text"] == "Reply from B"
        assert msg_ev["payload"]["encrypted"] is True
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
        client_b.close()
        relay.stop()
