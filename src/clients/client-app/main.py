"""Run one client instance; use separate configs for Client A and Client B."""
# this file runs one client and lets it send and receive messages through the server.

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import socket
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

SOURCE_ROOT = Path(__file__).resolve().parents[3] / "src"
sys.path.insert(0, str(SOURCE_ROOT))

from shared.crypto import (  # noqa: E402
    AES_GCM_OVERHEAD_BYTES,
    SUPPORTED_KEY_EXCHANGE_METHODS,
    KeyExchangeMeasurementRecorder,
    KeyExchangeMetrics,
    SecureChannel,
    Stopwatch,
    compute_handshake_transcript_hash,
    create_client_provider,
    verify_key_confirmation_mac,
    verify_server_hello,
)
from shared.protocol.framing import ProtocolError, receive_frame, send_frame  # noqa: E402
from shared.protocol.handshake import (  # noqa: E402
    AES_128_KEY_SIZE_BYTES,
    KEY_EXCHANGE_RSA_OAEP,
    MAX_HANDSHAKE_PAYLOAD_SIZE,
    MODE_INSECURE,
    MODE_SECURE,
    MSG_ERROR,
    MSG_KEY_EXCHANGE_COMPLETE,
    MSG_REGISTERED,
    MSG_SERVER_PUBLIC_KEY,
    VALID_MODES,
    build_key_exchange_header,
    build_register_header,
    receive_frame_measured,
    send_frame_measured,
    validate_handshake_header,
)


class Client:   # manages the client connection and receive/send operations
    def __init__(
        self,
        settings: dict[str, Any],
        mode: str,
        download_directory: str,
        *,
        key_exchange: str = KEY_EXCHANGE_RSA_OAEP,
        pinned_server_fingerprint: str | None = None,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode}")
        if mode == MODE_SECURE and key_exchange not in SUPPORTED_KEY_EXCHANGE_METHODS:
            raise ValueError(f"Unsupported key_exchange: {key_exchange}")

        self.settings = settings
        self.mode = mode
        self.key_exchange = key_exchange
        configured_fp = settings.get("security", {}).get("pinned_server_fingerprint")
        self.pinned_server_fingerprint = (
            pinned_server_fingerprint if pinned_server_fingerprint is not None else configured_fp
        )
        self.verified_server_fingerprint: str | None = None
        self.client_id = settings["node"]["client_id"]
        self.receiver_id = "client-b" if self.client_id == "client-a" else "client-a"
        self.max_file_size = settings["transfer"]["max_file_size_bytes"]
        self.chunk_size = settings["transfer"]["chunk_size_bytes"]
        self.download_directory = Path(download_directory)
        self.connection: socket.socket | None = None
        self.session_key: bytes | None = None
        self.channel: SecureChannel | None = None
        self.last_handshake_metrics: KeyExchangeMetrics | None = None
        self.handshake_recorder = KeyExchangeMeasurementRecorder()
        self.on_event = on_event
        self._events_lock = threading.Lock()
        self.received_messages: list[dict[str, Any]] = []
        self.received_files: list[dict[str, Any]] = []
        self.received_acks: list[dict[str, Any]] = []
        self.received_errors: list[str] = []
        self.send_lock = threading.Lock()
        self.stop_event = threading.Event()
        self._receive_thread: threading.Thread | None = None

    def _emit_event(self, event: dict[str, Any]) -> None:
        if self.on_event is not None:
            self.on_event(event)

    def connect(self) -> None:  # opens tcp connection on server, registers, and establishes session key if secure
        node = self.settings["node"]
        self.stop_event.clear()
        self.connection = socket.create_connection((node["server_host"], node["server_port"]))
        try:
            register_header = build_register_header(
                self.client_id,
                mode=self.mode,
                key_exchange=self.key_exchange if self.mode == MODE_SECURE else None,
            )
            self.send(register_header)
            response = receive_frame(self.connection, 0)
            if response is None:
                raise ConnectionError("Server did not register this client")
            registered_header = response[0]
            response_type = registered_header.get("message_type")
            if response_type == MSG_ERROR:
                detail = registered_header.get("detail", "Registration rejected")
                raise ConnectionError(f"Server rejected registration: {detail}")
            if response_type != MSG_REGISTERED:
                raise ConnectionError("Server did not register this client")

            if self.mode == MODE_SECURE:
                if (
                    registered_header.get("mode") != MODE_SECURE
                    or registered_header.get("key_exchange") != self.key_exchange
                ):
                    raise ProtocolError("Downgrade or algorithm mismatch detected during registration")
                self.session_key = self._perform_handshake(register_header, registered_header)
                self.channel = SecureChannel(self.session_key, self.client_id, is_server=False)
                print(f"Established 16-byte AES-128 session key via {self.key_exchange}")
        except Exception:
            self.connection.close()
            self.connection = None
            self.session_key = None
            self.channel = None
            self.verified_server_fingerprint = None
            raise

        self.connection.settimeout(None)
        print(f"Connected as {self.client_id}; sending to {self.receiver_id}")
        self._receive_thread = threading.Thread(target=self._receive_loop)
        self._receive_thread.start()

    def _perform_handshake(
        self,
        register_header: dict[str, Any],
        registered_header: dict[str, Any],
    ) -> bytes:
        assert self.connection is not None
        provider = create_client_provider(self.key_exchange)

        with Stopwatch() as exchange_timer:
            pk_result = receive_frame_measured(self.connection, MAX_HANDSHAKE_PAYLOAD_SIZE)
            if pk_result is None:
                raise ProtocolError("Connection closed before receiving server public key")
            pk_header, server_payload, bytes_received = pk_result
            validate_handshake_header(pk_header, MSG_SERVER_PUBLIC_KEY, self.key_exchange)

            try:
                nonce_b64 = pk_header["server_nonce"]
                id_pub_b64 = pk_header["server_identity_pub"]
                sig_b64 = pk_header["server_signature"]
                server_nonce = base64.b64decode(nonce_b64, validate=True)
                server_identity_pub = base64.b64decode(id_pub_b64, validate=True)
                server_signature = base64.b64decode(sig_b64, validate=True)
            except (KeyError, TypeError, binascii.Error) as error:
                raise ProtocolError("Server hello is missing valid Ed25519 authentication fields") from error

            self.verified_server_fingerprint = verify_server_hello(
                public_key_bytes=server_identity_pub,
                signature=server_signature,
                key_exchange=self.key_exchange,
                client_id=self.client_id,
                server_nonce=server_nonce,
                server_payload=server_payload,
                pinned_fingerprint=self.pinned_server_fingerprint,
            )

            client_payload, provider_state, key_generation_ms = provider.prepare_client_exchange(
                server_payload
            )
            ke_header = build_key_exchange_header(self.client_id, self.key_exchange)
            bytes_sent = self.send_measured(ke_header, client_payload)

            transcript_hash = compute_handshake_transcript_hash(
                register_header,
                registered_header,
                pk_header,
                server_payload,
                ke_header,
                client_payload,
            )
            session_key = provider.finalize_session_key(provider_state, transcript_hash)
            if len(session_key) != AES_128_KEY_SIZE_BYTES:
                raise ProtocolError("Derived session key must be 16 bytes")

            complete_result = receive_frame_measured(self.connection, MAX_HANDSHAKE_PAYLOAD_SIZE)
            if complete_result is None:
                raise ProtocolError("Connection closed before key_exchange_complete")
            complete_header, _, complete_bytes = complete_result
            bytes_received += complete_bytes
            validate_handshake_header(complete_header, MSG_KEY_EXCHANGE_COMPLETE, self.key_exchange)
            verify_key_confirmation_mac(
                session_key,
                transcript_hash,
                str(complete_header.get("key_confirm", "")),
            )

        metrics = KeyExchangeMetrics(
            method=self.key_exchange,
            role="client",
            client_id=self.client_id,
            key_generation_ms=key_generation_ms,
            key_exchange_ms=exchange_timer.elapsed_ms,
            bytes_sent=bytes_sent,
            bytes_received=bytes_received,
        )
        self.last_handshake_metrics = metrics
        self.handshake_recorder.record(metrics)
        return session_key

    def send(self, header: dict[str, Any], payload: bytes = b"") -> None:
        # Check the connection, then ask framing.py to package and send the frame.
        if self.connection is None:
            raise ConnectionError("Client is not connected")
        with self.send_lock:
            send_frame(self.connection, header, payload)

    def send_measured(self, header: dict[str, Any], payload: bytes = b"") -> int:
        if self.connection is None:
            raise ConnectionError("Client is not connected")
        with self.send_lock:
            return send_frame_measured(self.connection, header, payload)

    def send_application_frame(self, header: dict[str, Any], payload: bytes = b"") -> None:
        if self.connection is None:
            raise ConnectionError("Client is not connected")
        with self.send_lock:
            if self.mode == MODE_SECURE:
                if self.channel is None:
                    raise ConnectionError("Secure channel is not established")
                secure_header = dict(header)
                secure_header["sender_id"] = self.client_id
                out_header, out_payload = self.channel.encrypt_frame(secure_header, payload)
                send_frame(self.connection, out_header, out_payload)
            else:
                send_frame(self.connection, header, payload)

    def send_text(self, text: str) -> str:
        # Convert the text to UTF-8 bytes and prepare its message header.
        message_id = uuid.uuid4().hex
        self.send_application_frame({
            "message_type": "text",
            "receiver_id": self.receiver_id,
            "message_id": message_id,
        }, text.encode("utf-8"))
        return message_id

    def send_pdf(self, path: Path) -> str: # pdf check; size, hash and separate the file
        # Send file metadata first, then chunks, and finally a completion frame.
        if path.suffix.lower() != ".pdf":
            raise ValueError("Only PDF files are supported")
        file_size = path.stat().st_size
        if file_size > self.max_file_size:
            raise ValueError(f"PDF exceeds configured maximum of {self.max_file_size} bytes")
        digest = hashlib.sha256()
        with path.open("rb") as source:
            while chunk := source.read(self.chunk_size):
                digest.update(chunk)
        file_id = uuid.uuid4().hex
        expected_hash = digest.hexdigest()
        common = {"receiver_id": self.receiver_id, "file_id": file_id}
        if self.mode == MODE_SECURE:
            metadata_bytes = json.dumps(
                {
                    "file_name": path.name,
                    "file_size": file_size,
                    "sha256": expected_hash,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            self.send_application_frame({**common, "message_type": "file_start"}, metadata_bytes)
        else:
            self.send_application_frame({
                **common,
                "message_type": "file_start",
                "file_name": path.name,
                "file_size": file_size,
                "sha256": expected_hash,
            })
        with path.open("rb") as source:
            sequence = 0
            while chunk := source.read(self.chunk_size):
                self.send_application_frame({
                    **common,
                    "message_type": "file_chunk",
                    "sequence_number": sequence,
                }, chunk)
                sequence += 1
        self.send_application_frame({**common, "message_type": "file_complete"})
        print(f"Sent {path.name} in {sequence} chunks")
        return file_id

    def _receive_loop(self) -> None:
        # Keep reading frames from the server while this client is connected.
        assert self.connection is not None
        active_files: dict[str, dict[str, Any]] = {}
        max_payload = (
            self.max_file_size + AES_GCM_OVERHEAD_BYTES
            if self.mode == MODE_SECURE
            else self.max_file_size
        )
        try:
            while not self.stop_event.is_set():
                result = receive_frame(self.connection, max_payload)
                if result is None:
                    break
                header, payload = result
                message_type = header.get("message_type")
                if message_type == "ack":
                    with self._events_lock:
                        self.received_acks.append(header)
                    stage = header.get("ack_stage", "server_received")
                    print(f"\nACK ({stage}): {header.get('message_id')}")
                    self._emit_event({"event": "ack", "payload": header})
                    continue
                if message_type == "error":
                    detail = str(header.get("detail", "Unknown server error"))
                    with self._events_lock:
                        self.received_errors.append(detail)
                    print(f"\nServer error: {detail}")
                    self._emit_event({"event": "error", "payload": {"detail": detail}})
                    continue

                if message_type not in {"text", "file_start", "file_chunk", "file_complete"}:
                    continue

                if self.mode == MODE_SECURE:
                    if self.channel is None or header.get("encrypted") is not True:
                        detail = "Rejected unencrypted application frame in secure mode"
                        with self._events_lock:
                            self.received_errors.append(detail)
                        print(f"\nSecurity error: {detail}")
                        break
                    try:
                        payload = self.channel.decrypt_frame(header, payload)
                    except ValueError as error:
                        detail = f"AES-GCM verification failed: {error}"
                        with self._events_lock:
                            self.received_errors.append(detail)
                        print(f"\nSecurity error: {detail}")
                        break

                if message_type == "text":
                    text = payload.decode("utf-8")
                    sender_id = header.get("sender_id")
                    message_id = header.get("message_id")
                    record = {
                        "sender_id": sender_id,
                        "message_id": message_id,
                        "text": text,
                        "encrypted": self.mode == MODE_SECURE,
                    }
                    with self._events_lock:
                        self.received_messages.append(record)
                    print(f"\n[{sender_id}] {text}")
                    self._emit_event({"event": "message_received", "payload": record})
                    if sender_id in {"client-a", "client-b"} and message_id:
                        self.send_application_frame({
                            "message_type": "delivery_ack",
                            "receiver_id": sender_id,
                            "message_id": message_id,
                        })
                elif message_type == "file_start":
                    self._start_file(header, payload, active_files)
                elif message_type == "file_chunk":
                    self._write_chunk(header, payload, active_files)
                elif message_type == "file_complete":
                    file_record = self._complete_file(header, active_files)
                    with self._events_lock:
                        self.received_files.append(file_record)
                    self._emit_event({"event": "file_received", "payload": file_record})
                    sender_id = header.get("sender_id")
                    file_id = header.get("file_id")
                    if sender_id in {"client-a", "client-b"} and file_id:
                        self.send_application_frame({
                            "message_type": "delivery_ack",
                            "receiver_id": sender_id,
                            "message_id": file_id,
                        })
        except (OSError, ProtocolError, ValueError) as error:
            if not self.stop_event.is_set():
                with self._events_lock:
                    self.received_errors.append(str(error))
                print(f"Receive loop stopped: {error}")
        finally:
            for file_state in active_files.values():
                file_state["file"].close()

    def _start_file(
        self,
        header: dict[str, Any],
        payload: bytes,
        active_files: dict[str, dict[str, Any]],
    ) -> None:
        file_id = header["file_id"]
        if self.mode == MODE_SECURE:
            try:
                metadata = json.loads(payload.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ProtocolError("Invalid encrypted PDF metadata") from error
            file_name = Path(str(metadata["file_name"])).name
            expected_size = metadata["file_size"]
            expected_hash = metadata["sha256"]
        else:
            file_name = Path(header["file_name"]).name
            expected_size = header["file_size"]
            expected_hash = header["sha256"]
        self.download_directory.mkdir(parents=True, exist_ok=True)
        output_path = self.download_directory / f"{file_id[:8]}_{file_name}"
        active_files[file_id] = {
            "file": output_path.open("wb"),
            "path": output_path,
            "file_name": file_name,
            "sender_id": header.get("sender_id"),
            "hash": hashlib.sha256(),
            "size": 0,
            "expected_size": expected_size,
            "expected_hash": expected_hash,
            "next_sequence": 0,
        }
        print(f"\nReceiving PDF: {output_path.name}")

    def _write_chunk(
        self,
        header: dict[str, Any],
        payload: bytes,
        active_files: dict[str, dict[str, Any]],
    ) -> None:
        state = active_files[header["file_id"]]
        if header["sequence_number"] != state["next_sequence"]:
            raise ProtocolError("Unexpected PDF chunk sequence")
        state["file"].write(payload)
        state["hash"].update(payload)
        state["size"] += len(payload)
        state["next_sequence"] += 1

    def _complete_file(
        self,
        header: dict[str, Any],
        active_files: dict[str, dict[str, Any]],
    ) -> dict[str, Any]:
        file_id = header["file_id"]
        state = active_files.pop(file_id)
        state["file"].close()
        if state["size"] != state["expected_size"]:
            raise ProtocolError("Received PDF size does not match metadata")
        if state["hash"].hexdigest() != state["expected_hash"]:
            raise ProtocolError("Received PDF SHA-256 does not match metadata")
        print(f"PDF saved and verified: {state['path']}")
        return {
            "sender_id": state["sender_id"],
            "file_id": file_id,
            "file_name": state["file_name"],
            "saved_path": str(state["path"]),
            "sha256": state["expected_hash"],
            "file_size": state["expected_size"],
            "encrypted": self.mode == MODE_SECURE,
        }

    def close(self) -> None:
        self.stop_event.set()
        if self.connection is not None:
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.connection.close()
            self.connection = None
        if self._receive_thread is not None:
            self._receive_thread.join()
        self.session_key = None
        self.channel = None


def main() -> None:
    # Load one client's config, connect it, then handle user commands.
    parser = argparse.ArgumentParser(description="Cryptology lab client")
    parser.add_argument("--config", required=True, help="Path to client-a.json or client-b.json")
    parser.add_argument("--mode", choices=["insecure", "secure"], required=True)
    parser.add_argument("--key-exchange", choices=list(SUPPORTED_KEY_EXCHANGE_METHODS), default="rsa-oaep")
    parser.add_argument("--pinned-fingerprint", default=None)
    parser.add_argument("--downloads", default="downloads")
    arguments = parser.parse_args()
    settings = json.loads(Path(arguments.config).read_text(encoding="utf-8"))

    client = Client(
        settings,
        arguments.mode,
        arguments.downloads,
        key_exchange=arguments.key_exchange,
        pinned_server_fingerprint=arguments.pinned_fingerprint,
    )
    try:
        client.connect()
        print("Type a message, /file <path-to-pdf>, or /quit")
        while True:
            command = input("> ").strip()
            if command == "/quit":
                break
            if command.startswith("/file "):
                client.send_pdf(Path(command[6:].strip().strip('"')))
            elif command:
                client.send_text(command)
    except (OSError, ValueError, ConnectionError, ProtocolError) as error:
        print(f"Client error: {error}")
        raise SystemExit(1) from error
    finally:
        client.close()


if __name__ == "__main__":
    main()


# Project flow: Client A sends a text message to Client B through the server.
# 1. src/server/main.py loads server.json and starts RelayServer.
# 2. This file's main() loads client-a.json or client-b.json and connects that client.
# 3. Client.send_text() encodes text as UTF-8 and prepares the header.
# 4. Client.send() calls send_frame() from src/shared/protocol/framing.py.
# 5. RelayServer._handle_connection() reads the frame with receive_frame().
# 6. RelayServer._relay_frame() finds receiver_id and forwards the frame with send_frame().
# 7. The receiving client's _receive_loop() reads the frame and displays the text.
# 8. The server sends an ACK to the sending client.
#
# For a PDF, Client.send_pdf() sends file_start, file_chunk, and file_complete frames.
# The server saves and forwards the chunks; the receiving client rebuilds and verifies the PDF.
# This first milestone is insecure: text and PDF payloads are not encrypted.