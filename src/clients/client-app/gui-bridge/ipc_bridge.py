"""JSON Lines (NDJSON) stdin/stdout IPC bridge for Electron <-> Python ClientCore."""

from __future__ import annotations

import contextlib
import importlib.util
import json
import sys
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

APP_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = Path(__file__).resolve().parents[4]
SOURCE_ROOT = REPO_ROOT / "src"
for path_entry in (str(APP_ROOT), str(SOURCE_ROOT)):
    if path_entry not in sys.path:
        sys.path.insert(0, path_entry)

from application.client_core import ClientCore  # noqa: E402
from server.relay import RelayServer  # noqa: E402
from shared.crypto import (  # noqa: E402
    SUPPORTED_KEY_EXCHANGE_METHODS,
    KeyExchangeMeasurementRecorder,
    Stopwatch,
)
from shared.protocol.handshake import MODE_INSECURE, MODE_SECURE  # noqa: E402


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _load_manual_aes_module() -> Any:
    manual_aes_path = REPO_ROOT / "experiments" / "manual_aes" / "mehmet_aes.py"
    spec = importlib.util.spec_from_file_location("cryptology_manual_aes_bench", manual_aes_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Unable to load manual AES module from {manual_aes_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class JsonLinesIpcBridge:
    """Line-delimited JSON stdin/stdout controller wrapping ClientCore."""

    DEFAULT_MAX_FILE_SIZE = 5 * 1024 * 1024
    DEFAULT_CHUNK_SIZE = 4096

    def __init__(
        self,
        in_stream: TextIO | None = None,
        out_stream: TextIO | None = None,
        err_stream: TextIO | None = None,
    ) -> None:
        self._in = in_stream if in_stream is not None else sys.stdin
        self._out = out_stream if out_stream is not None else sys.stdout
        self._err = err_stream if err_stream is not None else sys.stderr
        self._write_lock = threading.Lock()
        self._client_lock = threading.Lock()
        self._client: ClientCore | None = None
        self._active_command_id: str | None = None

    def _log_stderr(self, message: str) -> None:
        self._err.write(f"[ipc-bridge] {message}\n")
        self._err.flush()

    def _emit(
        self,
        event: str,
        payload: dict[str, Any],
        *,
        command_id: str | None = None,
    ) -> None:
        record: dict[str, Any] = {
            "event": event,
            "timestamp_utc": _utc_now_iso(),
            "payload": payload,
        }
        if command_id is not None:
            record["command_id"] = command_id
        line = json.dumps(record, separators=(",", ":"))
        with self._write_lock:
            self._out.write(line + "\n")
            self._out.flush()

    def _emit_error(
        self,
        code: str,
        detail: str,
        *,
        fatal: bool = False,
        command_id: str | None = None,
    ) -> None:
        self._emit(
            "error",
            {"code": code, "detail": detail, "fatal": fatal},
            command_id=command_id,
        )

    def _on_client_event(self, event: dict[str, Any]) -> None:
        event_name = str(event.get("event", "unknown"))
        payload = event.get("payload")
        if not isinstance(payload, dict):
            payload = {"detail": str(payload)}
        cmd_id = self._active_command_id if event_name == "connected" else None
        self._emit(event_name, payload, command_id=cmd_id)

    def _current_status(self) -> dict[str, Any]:
        with self._client_lock:
            if self._client is None:
                return {
                    "connected": False,
                    "client_id": None,
                    "mode": None,
                    "algorithm": None,
                    "server_fingerprint": None,
                    "session_established": False,
                }
            return self._client.get_status()

    def _close_active_client(self) -> None:
        with self._client_lock:
            client = self._client
            self._client = None
        if client is not None:
            client.close()

    def _build_client_settings(
        self,
        host: str,
        port: int,
        client_id: str,
    ) -> dict[str, Any]:
        config_candidate = REPO_ROOT / "config" / f"{client_id}.json"
        max_file_size = self.DEFAULT_MAX_FILE_SIZE
        chunk_size = self.DEFAULT_CHUNK_SIZE
        if config_candidate.exists():
            try:
                loaded = json.loads(config_candidate.read_text(encoding="utf-8"))
                transfer = loaded.get("transfer", {})
                max_file_size = int(transfer.get("max_file_size_bytes", max_file_size))
                chunk_size = int(transfer.get("chunk_size_bytes", chunk_size))
            except (OSError, ValueError, TypeError):
                pass
        return {
            "node": {
                "role": "client",
                "client_id": client_id,
                "server_host": host,
                "server_port": port,
            },
            "transfer": {
                "max_file_size_bytes": max_file_size,
                "chunk_size_bytes": chunk_size,
            },
        }

    def handle_command(self, raw_line: str) -> None:
        """Parse and dispatch a single JSON Lines command."""
        try:
            message = json.loads(raw_line)
        except json.JSONDecodeError as exc:
            self._emit_error("INVALID_JSON", f"Malformed JSON command: {exc}")
            return

        if not isinstance(message, dict):
            self._emit_error("INVALID_COMMAND", "Command must be a JSON object.")
            return

        command_id = message.get("id")
        if command_id is not None:
            command_id = str(command_id)
        command = message.get("command")
        payload = message.get("payload") or {}
        if not isinstance(payload, dict):
            self._emit_error("INVALID_PAYLOAD", "Command payload must be an object.", command_id=command_id)
            return

        try:
            if command == "connect":
                self._cmd_connect(payload, command_id)
            elif command == "disconnect":
                self._cmd_disconnect(command_id)
            elif command == "send_message":
                self._cmd_send_message(payload, command_id)
            elif command == "send_file":
                self._cmd_send_file(payload, command_id)
            elif command == "run_benchmark":
                self._cmd_run_benchmark(payload, command_id)
            elif command == "run_aes_test":
                self._cmd_run_aes_test(payload, command_id)
            elif command == "get_status":
                self._emit("status", self._current_status(), command_id=command_id)
            else:
                self._emit_error(
                    "UNKNOWN_COMMAND",
                    f"Unsupported command: {command}",
                    command_id=command_id,
                )
        except Exception as exc:
            self._log_stderr(f"Command '{command}' failed: {exc}")
            self._emit_error(
                "COMMAND_FAILED",
                str(exc),
                fatal=False,
                command_id=command_id,
            )

    def _cmd_connect(self, payload: dict[str, Any], command_id: str | None) -> None:
        host = str(payload.get("host", "127.0.0.1"))
        port = int(payload.get("port", 5050))
        client_id = str(payload.get("client_id", "client-a"))
        mode = str(payload.get("mode", MODE_SECURE))
        algorithm = str(payload.get("algorithm") or "rsa-oaep")
        pinned_fp = payload.get("pinned_fingerprint")
        if pinned_fp is not None:
            pinned_fp = str(pinned_fp)
        downloads_dir = str(payload.get("downloads_dir", "downloads"))

        if mode not in {MODE_INSECURE, MODE_SECURE}:
            raise ValueError(f"Unsupported mode: {mode}")
        if mode == MODE_SECURE and algorithm not in SUPPORTED_KEY_EXCHANGE_METHODS:
            raise ValueError(f"Unsupported algorithm: {algorithm}")

        self._close_active_client()
        settings = self._build_client_settings(host, port, client_id)
        client = ClientCore(
            settings,
            mode,
            downloads_dir,
            key_exchange=algorithm if mode == MODE_SECURE else "rsa-oaep",
            pinned_server_fingerprint=pinned_fp,
            on_event=self._on_client_event,
            silent=True,
            log_fn=self._log_stderr,
        )
        self._active_command_id = command_id
        try:
            client.connect()
        finally:
            self._active_command_id = None

        with self._client_lock:
            self._client = client
        self._emit("status", client.get_status(), command_id=command_id)

    def _cmd_disconnect(self, command_id: str | None) -> None:
        self._close_active_client()
        self._emit("status", self._current_status(), command_id=command_id)

    def _cmd_send_message(self, payload: dict[str, Any], command_id: str | None) -> None:
        text = payload.get("text")
        if not isinstance(text, str) or not text:
            raise ValueError("send_message requires non-empty string 'text'")
        with self._client_lock:
            client = self._client
        if client is None or not client.is_connected():
            self._emit_error("NOT_CONNECTED", "Client is not connected.", command_id=command_id)
            return
        client.send_text(text)

    def _cmd_send_file(self, payload: dict[str, Any], command_id: str | None) -> None:
        raw_path = payload.get("path")
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise ValueError("send_file requires non-empty string 'path'")
        with self._client_lock:
            client = self._client
        if client is None or not client.is_connected():
            self._emit_error("NOT_CONNECTED", "Client is not connected.", command_id=command_id)
            return
        client.send_pdf(Path(raw_path.strip()))

    def _cmd_run_benchmark(self, payload: dict[str, Any], command_id: str | None) -> None:
        requested_algs = payload.get("algorithms") or list(SUPPORTED_KEY_EXCHANGE_METHODS)
        algorithms = [str(alg) for alg in requested_algs]
        for alg in algorithms:
            if alg not in SUPPORTED_KEY_EXCHANGE_METHODS:
                raise ValueError(f"Unsupported benchmark algorithm: {alg}")

        iterations = int(payload.get("iterations", 10))
        if iterations < 1:
            raise ValueError("iterations must be >= 1")

        results_dir = Path(str(payload.get("results_dir", REPO_ROOT / "results")))
        recorder = KeyExchangeMeasurementRecorder()

        with contextlib.redirect_stdout(self._err), tempfile.TemporaryDirectory() as tmp_dir:
            tmp_path = Path(tmp_dir)
            for alg in algorithms:
                relay = RelayServer(
                    "127.0.0.1",
                    0,
                    self.DEFAULT_MAX_FILE_SIZE,
                    self.DEFAULT_CHUNK_SIZE,
                    tmp_path / f"received-{alg}",
                    mode=MODE_SECURE,
                    key_exchange=alg,
                )
                relay.start()
                fp = relay.identity_fingerprint()
                settings = self._build_client_settings("127.0.0.1", relay.port, "client-a")
                bench_client = ClientCore(
                    settings,
                    MODE_SECURE,
                    str(tmp_path / f"dl-{alg}"),
                    key_exchange=alg,
                    pinned_server_fingerprint=fp,
                    silent=True,
                    log_fn=self._log_stderr,
                )
                try:
                    for _ in range(iterations):
                        bench_client.connect()
                        if bench_client.last_handshake_metrics is not None:
                            recorder.record(bench_client.last_handshake_metrics)
                        bench_client.close()
                    for srv_metric in relay.handshake_recorder.records:
                        recorder.record(srv_metric)
                finally:
                    bench_client.close()
                    relay.stop()

        raw_csv_path = recorder.export_raw_csv(results_dir / "benchmark_raw.csv")
        summary_csv_path = recorder.export_summary_csv(
            results_dir / "benchmark_summary.csv",
            role="client",
        )
        summary_json_path = recorder.export_summary_json(
            results_dir / "benchmark_summary.json",
            role="client",
        )
        client_summary = recorder.summarize(role="client")
        self._emit(
            "benchmark_result",
            {
                "iterations": iterations,
                "results": client_summary,
                "raw_path": str(raw_csv_path),
                "summary_csv_path": str(summary_csv_path),
                "summary_json_path": str(summary_json_path),
            },
            command_id=command_id,
        )

    def _cmd_run_aes_test(self, payload: dict[str, Any], command_id: str | None) -> None:
        plaintext_hex = str(payload.get("plaintext_hex", "00112233445566778899aabbccddeeff"))
        key_hex = str(payload.get("key_hex", "000102030405060708090a0b0c0d0e0f"))
        plaintext = bytes.fromhex(plaintext_hex)
        key = bytes.fromhex(key_hex)
        if len(plaintext) != 16:
            raise ValueError("plaintext_hex must decode to exactly 16 bytes")
        if len(key) != 16:
            raise ValueError("key_hex must decode to exactly 16 bytes")

        manual_aes = _load_manual_aes_module()
        with Stopwatch() as manual_timer:
            manual_out = manual_aes.encrypt_block(plaintext, key, 128)
        with Stopwatch() as lib_timer:
            lib_out = manual_aes.library_aes_encrypt(plaintext, key, 128)

        self._emit(
            "aes_test_result",
            {
                "manual_hex": manual_out.hex(),
                "library_hex": lib_out.hex(),
                "match": manual_out == lib_out,
                "manual_ms": round(manual_timer.elapsed_ms, 4),
                "library_ms": round(lib_timer.elapsed_ms, 4),
            },
            command_id=command_id,
        )

    def run(self) -> None:
        """Read JSON Lines commands until EOF and close active connection on exit."""
        try:
            for raw_line in self._in:
                stripped = raw_line.strip()
                if not stripped:
                    continue
                self.handle_command(stripped)
        finally:
            self._close_active_client()
