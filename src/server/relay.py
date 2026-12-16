"""Minimal plaintext relay for the first end-to-end project milestone."""
# this file manages the connection between client a and client b,
# takes msg from one to another
# 14.10.2026-> there is no encryption at the moment


from __future__ import annotations

import base64
import hashlib      #our summary verifier
import json
import os
import socket
import threading    #manage more than one client connection at once
import uuid         #unique pdf ids
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from shared.crypto import (
    AES_128_KEY_SIZE_BYTES,
    AES_GCM_OVERHEAD_BYTES,
    SUPPORTED_KEY_EXCHANGE_METHODS,
    KeyExchangeMeasurementRecorder,
    KeyExchangeMetrics,
    RSAKeyExchangeServer,
    RsaOaepServerProvider,
    SecureChannel,
    ServerIdentity,
    ServerKeyExchangeProvider,
    Stopwatch,
    compute_handshake_transcript_hash,
    create_server_provider,
    derive_key_confirmation_mac,
)
from shared.protocol.framing import ProtocolError, receive_frame, send_frame
from shared.protocol.handshake import (
    KEY_EXCHANGE_RSA_OAEP,
    MAX_HANDSHAKE_PAYLOAD_SIZE,
    MODE_INSECURE,
    MODE_SECURE,
    MSG_ERROR,
    MSG_KEY_EXCHANGE,
    MSG_REGISTER,
    VALID_MODES,
    build_key_exchange_complete_header,
    build_registered_header,
    build_server_public_key_header,
    receive_frame_measured,
    send_frame_measured,
    validate_handshake_header,
)

# relay.py does not create the frame format. It reads frames with receive_frame,
# sends them with send_frame, and raises ProtocolError for invalid messages.

@dataclass
# A ConnectedClient stores one client's ID, its open TCP connection, and any established session key.
class ConnectedClient:
    client_id: str              #client-a
    connection: socket.socket   #open tcp connection with client-a
    session_key: bytes | None = None
    channel: SecureChannel | None = None
    send_lock: threading.Lock = field(default_factory=threading.Lock)
                # Each client has its own lock; it prevents overlapping sends on that connection.
    def send(self, header: dict[str, Any], payload: bytes = b"") -> None:
        with self.send_lock:
            send_frame(self.connection, header, payload)

    def send_measured(self, header: dict[str, Any], payload: bytes = b"") -> int:
        with self.send_lock:
            return send_frame_measured(self.connection, header, payload)

    def send_secure(self, header: dict[str, Any], plaintext: bytes = b"") -> None:
        if self.channel is None:
            raise ProtocolError(f"Secure channel is not initialized for {self.client_id}")
        with self.send_lock:
            out_header, out_payload = self.channel.encrypt_frame(header, plaintext)
            send_frame(self.connection, out_header, out_payload)


class RelayServer:
    # The server is the transfer hub: both clients connect here, not to each other.
    def __init__(
        self,
        host: str,
        port: int,
        max_file_size_bytes: int,
        chunk_size_bytes: int,
        received_directory: str | Path = "received",
        *,
        mode: str = MODE_INSECURE,
        key_exchange: str = KEY_EXCHANGE_RSA_OAEP,
        rsa_server: RSAKeyExchangeServer | None = None,
        identity: ServerIdentity | None = None,
    ) -> None:
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode}")
        if mode == MODE_SECURE and key_exchange not in SUPPORTED_KEY_EXCHANGE_METHODS:
            raise ValueError(f"Unsupported key_exchange: {key_exchange}")

        self.host = host
        self.port = port
        self.max_file_size_bytes = max_file_size_bytes
        self.chunk_size_bytes = chunk_size_bytes
        self.received_directory = Path(received_directory)
        self.mode = mode
        self.key_exchange = key_exchange

        self._identity: ServerIdentity | None = None
        self._key_exchange_provider: ServerKeyExchangeProvider | None = None
        if self.mode == MODE_SECURE:
            self._identity = identity if identity is not None else ServerIdentity()
            self._key_exchange_provider = create_server_provider(
                self.key_exchange,
                rsa_server=rsa_server,
            )

        self._clients: dict[str, ConnectedClient] = {}
        self._session_keys: dict[str, bytes] = {}
        self._clients_lock = threading.Lock()  # Protects shared client and session key state.
        self.handshake_recorder = KeyExchangeMeasurementRecorder()
        self._stop = threading.Event()
        self._listener: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None

    def identity_fingerprint(self) -> str | None:
        """Return SHA-256 hex fingerprint of the server Ed25519 identity key."""
        if self._identity is None:
            return None
        return self._identity.fingerprint()

    def identity_public_key_bytes(self) -> bytes | None:
        """Return raw 32-byte Ed25519 identity public key when running in secure mode."""
        if self._identity is None:
            return None
        return self._identity.public_key_bytes()

    def get_session_key(self, client_id: str) -> bytes | None:
        """Return the active 16-byte AES-128 session key for client_id, if established."""
        with self._clients_lock:
            return self._session_keys.get(client_id)

    def get_handshake_metrics(self, client_id: str) -> KeyExchangeMetrics | None:
        """Return the latest recorded handshake measurement for client_id."""
        return self.handshake_recorder.latest_for_client(client_id)

    def public_key_pem(self) -> bytes | None:
        """Return the server's RSA public key in PEM format when using rsa-oaep."""
        if isinstance(self._key_exchange_provider, RsaOaepServerProvider):
            return self._key_exchange_provider.public_key_pem()
        return None

    def get_status(self) -> dict[str, Any]:
        """Return current server mode, algorithm, connected clients, and identity fingerprint."""
        with self._clients_lock:
            connected_clients = sorted(self._clients.keys())
            active_mode = self.mode
            active_ke = self.key_exchange if active_mode == MODE_SECURE else None
            fp = self.identity_fingerprint() if active_mode == MODE_SECURE else None
        return {
            "host": self.host,
            "port": self.port,
            "mode": active_mode,
            "key_exchange": active_ke,
            "connected_clients": connected_clients,
            "server_fingerprint": fp,
        }

    def switch_mode(
        self,
        mode: str,
        key_exchange: str | None = None,
    ) -> dict[str, Any]:
        """Switch server mode/key-exchange live without closing the listening TCP socket.

        Existing client connections from the previous mode are closed cleanly so mixed-mode
        sessions can never coexist, while downgrade protection remains strictly enforced.
        """
        if mode not in VALID_MODES:
            raise ValueError(f"Unsupported mode: {mode}")

        next_ke = self.key_exchange
        new_provider: ServerKeyExchangeProvider | None = None
        if mode == MODE_SECURE:
            next_ke = key_exchange if key_exchange is not None else self.key_exchange
            if next_ke not in SUPPORTED_KEY_EXCHANGE_METHODS:
                raise ValueError(f"Unsupported key_exchange: {next_ke}")
            if self._identity is None:
                self._identity = ServerIdentity()
            new_provider = create_server_provider(next_ke)

        with self._clients_lock:
            self.mode = mode
            self.key_exchange = next_ke
            self._key_exchange_provider = new_provider
            old_clients = list(self._clients.values())
            self._clients.clear()
            self._session_keys.clear()

        for old_client in old_clients:
            try:
                old_client.connection.close()
            except OSError:
                pass

        if mode == MODE_SECURE:
            print(
                f"[SERVER] Live switch -> mode=secure, key_exchange={next_ke} "
                f"(disconnected {len(old_clients)} client(s))",
                flush=True,
            )
            fp = self.identity_fingerprint()
            if fp is not None:
                print(f"Server Identity Fingerprint (SHA-256): {fp}", flush=True)
        else:
            print(
                f"[SERVER] Live switch -> mode=insecure "
                f"(disconnected {len(old_clients)} client(s))",
                flush=True,
            )

        status = self.get_status()
        status["disconnected_clients"] = len(old_clients)
        return status

    def start(self) -> None:  # Start listening for TCP connections.
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind((self.host, self.port))
        self._listener.listen()
        self._listener.settimeout(0.2)
        self.port = self._listener.getsockname()[1]
        self._accept_thread = threading.Thread(target=self._accept_connections, daemon=True)
        self._accept_thread.start()
        print(f"Server listening on {self.host}:{self.port} (mode={self.mode})", flush=True)

    def stop(self) -> None:  # Close the listener and connected clients.
        self._stop.set()
        if self._listener is not None:
            self._listener.close()
        with self._clients_lock:
            clients = list(self._clients.values())
            self._clients.clear()
            self._session_keys.clear()
        for client in clients:
            client.connection.close()
        if self._accept_thread is not None:
            self._accept_thread.join(timeout=1)

    def _accept_connections(self) -> None:  # Wait for clients and give each one a handler thread.
        assert self._listener is not None
        while not self._stop.is_set():
            try:
                connection, address = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            print(f"Connection from {address[0]}:{address[1]}", flush=True)
            threading.Thread(target=self._handle_connection, args=(connection,), daemon=True).start()

    def _validate_registration_mode(self, client: ConnectedClient, header: dict[str, Any]) -> None:
        requested_mode = header.get("mode", MODE_INSECURE)
        if self.mode == MODE_SECURE:
            if requested_mode != MODE_SECURE:
                detail = f"Server requires secure mode with {self.key_exchange} handshake"
                client.send({"message_type": MSG_ERROR, "detail": detail})
                raise ProtocolError(detail)
            requested_ke = header.get("key_exchange", KEY_EXCHANGE_RSA_OAEP)
            if requested_ke != self.key_exchange:
                detail = f"Unsupported key_exchange '{requested_ke}'; expected '{self.key_exchange}'"
                client.send({"message_type": MSG_ERROR, "detail": detail})
                raise ProtocolError(detail)
        elif requested_mode != MODE_INSECURE:
            detail = "Server is running in insecure mode"
            client.send({"message_type": MSG_ERROR, "detail": detail})
            raise ProtocolError(detail)

    def _perform_handshake(
        self,
        client: ConnectedClient,
        register_header: dict[str, Any],
        registered_header: dict[str, Any],
    ) -> bytes:
        assert self._key_exchange_provider is not None
        assert self._identity is not None

        server_payload, provider_state, key_generation_ms = (
            self._key_exchange_provider.create_server_hello(client.client_id)
        )
        server_nonce = os.urandom(16)
        signature = self._identity.sign_server_hello(
            key_exchange=self.key_exchange,
            client_id=client.client_id,
            server_nonce=server_nonce,
            server_payload=server_payload,
        )
        server_pk_header = build_server_public_key_header(
            self.key_exchange,
            server_nonce=base64.b64encode(server_nonce).decode("ascii"),
            server_identity_pub=self._identity.public_key_b64(),
            server_signature=base64.b64encode(signature).decode("ascii"),
        )

        with Stopwatch() as exchange_timer:
            bytes_sent = client.send_measured(server_pk_header, server_payload)
            ke_result = receive_frame_measured(client.connection, MAX_HANDSHAKE_PAYLOAD_SIZE)
            if ke_result is None:
                raise ProtocolError(f"Connection closed during {self.key_exchange} handshake")
            ke_header, client_payload, bytes_received = ke_result

            try:
                validate_handshake_header(ke_header, MSG_KEY_EXCHANGE, self.key_exchange)
                declared_client_id = ke_header.get("client_id")
                if declared_client_id is not None and declared_client_id != client.client_id:
                    raise ProtocolError("Handshake client_id mismatch")
                transcript_hash = compute_handshake_transcript_hash(
                    register_header,
                    registered_header,
                    server_pk_header,
                    server_payload,
                    ke_header,
                    client_payload,
                )
                session_key = self._key_exchange_provider.complete_exchange(
                    client_payload,
                    provider_state,
                    transcript_hash,
                )
                if len(session_key) != AES_128_KEY_SIZE_BYTES:
                    raise ValueError(
                        f"Derived session key must be {AES_128_KEY_SIZE_BYTES} bytes, got {len(session_key)}"
                    )
                key_confirm = derive_key_confirmation_mac(session_key, transcript_hash)
            except (ProtocolError, ValueError, TypeError) as error:
                try:
                    client.send({"message_type": MSG_ERROR, "detail": str(error)})
                except OSError:
                    pass
                raise ProtocolError(
                    f"{self.key_exchange} handshake failed for {client.client_id}: {error}"
                ) from error

            bytes_sent += client.send_measured(
                build_key_exchange_complete_header(
                    client.client_id,
                    self.key_exchange,
                    key_confirm=key_confirm,
                )
            )

        metrics = KeyExchangeMetrics(
            method=self.key_exchange,
            role="server",
            client_id=client.client_id,
            key_generation_ms=key_generation_ms,
            key_exchange_ms=exchange_timer.elapsed_ms,
            bytes_sent=bytes_sent,
            bytes_received=bytes_received,
        )
        self.handshake_recorder.record(metrics)
        return session_key

    def _handle_connection(self, connection: socket.socket) -> None:
        # The first frame identifies the client; later frames contain its messages.
        client: ConnectedClient | None = None
        registered_in_map = False
        # Keep progress for PDF transfers started on this connection.
        active_files: dict[str, dict[str, Any]] = {}
        try:
            registration = receive_frame(connection, 0)
            if registration is None:
                return
            header, _ = registration
            if header.get("message_type") != MSG_REGISTER:
                raise ProtocolError("First frame must register the client")
            client_id = header.get("client_id")
            if client_id not in {"client-a", "client-b"}:
                raise ProtocolError("client_id must be client-a or client-b")

            client = ConnectedClient(client_id, connection)
            self._validate_registration_mode(client, header)

            registered_header = build_registered_header(
                client_id,
                mode=self.mode,
                key_exchange=self.key_exchange if self.mode == MODE_SECURE else None,
            )
            client.send(registered_header)

            if self.mode == MODE_SECURE:
                client.session_key = self._perform_handshake(client, header, registered_header)
                client.channel = SecureChannel(client.session_key, client.client_id, is_server=True)
                print(f"Established {self.key_exchange} session key for {client_id}", flush=True)

            # Add this authenticated connection (and session key, if secure) to the shared state.
            with self._clients_lock:
                previous = self._clients.get(client_id)
                self._clients[client_id] = client
                if client.session_key is not None:
                    self._session_keys[client_id] = client.session_key
                else:
                    self._session_keys.pop(client_id, None)
                registered_in_map = True
            if previous is not None:
                previous.connection.close()
            print(f"Registered {client_id}", flush=True)

            max_payload = (
                self.max_file_size_bytes + AES_GCM_OVERHEAD_BYTES
                if self.mode == MODE_SECURE
                else self.max_file_size_bytes
            )
            while not self._stop.is_set():
                # Read one complete frame, then ask the relay logic to route it.
                result = receive_frame(connection, max_payload)
                if result is None:
                    break
                frame_header, payload = result
                self._relay_frame(client, frame_header, payload, active_files)
        except (OSError, ProtocolError, ValueError) as error:
            if not self._stop.is_set():
                print(f"Client connection ended: {error}", flush=True)
        finally:
            for file_state in active_files.values():
                file_state["file"].close()
            if client is not None and registered_in_map:
                with self._clients_lock:
                    if self._clients.get(client.client_id) is client:
                        del self._clients[client.client_id]
                        self._session_keys.pop(client.client_id, None)
                print(f"Disconnected {client.client_id}", flush=True)
            connection.close()

    def _relay_frame(
        self,
        sender: ConnectedClient,
        header: dict[str, Any],
        payload: bytes,
        active_files: dict[str, dict[str, Any]],
    ) -> None:
        # Find the destination from receiver_id; clients do not connect directly.
        message_type = header.get("message_type")
        receiver_id = header.get("receiver_id")
        if receiver_id not in {"client-a", "client-b"} or receiver_id == sender.client_id:
            raise ProtocolError("Invalid receiver_id")

        if self.mode == MODE_SECURE:
            if sender.channel is None or header.get("encrypted") is not True:
                detail = "Plaintext frame rejected in secure mode"
                try:
                    sender.send({"message_type": MSG_ERROR, "detail": detail})
                except OSError:
                    pass
                raise ProtocolError(detail)

            verify_header = dict(header)
            verify_header["sender_id"] = sender.client_id
            try:
                payload = sender.channel.decrypt_frame(verify_header, payload)
            except ValueError as error:
                detail = f"AES-GCM verification failed: {error}"
                try:
                    sender.send({"message_type": MSG_ERROR, "detail": detail})
                except OSError:
                    pass
                raise ProtocolError(detail) from error

        with self._clients_lock:
            receiver = self._clients.get(receiver_id)
        if receiver is None:
            if message_type != "delivery_ack":
                sender.send({"message_type": MSG_ERROR, "detail": f"{receiver_id} is not connected"})
            return

        if message_type == "delivery_ack":
            receiver.send({
                "message_type": "ack",
                "ack_stage": "receiver_delivered",
                "message_id": header.get("message_id"),
                "receiver_id": sender.client_id,
            })
            return

        if self.mode == MODE_SECURE:
            if receiver.channel is None:
                sender.send({"message_type": MSG_ERROR, "detail": f"{receiver_id} secure channel unavailable"})
                return
            self._relay_secure_frame(sender, receiver, header, payload, active_files)
            return

        outgoing = dict(header)
        outgoing["sender_id"] = sender.client_id

        if message_type == "text":
            # This first milestone is insecure, so the server can read the text.
            text = payload.decode("utf-8")
            print(f"Plaintext from {sender.client_id} to {receiver_id}: {text}", flush=True)
            receiver.send(outgoing, payload)
            sender.send({
                "message_type": "ack",
                "ack_stage": "server_received",
                "message_id": header.get("message_id"),
            })
            return

        file_id = header.get("file_id")
        if not isinstance(file_id, str) or not file_id:
            raise ProtocolError("File frame is missing file_id")

        if message_type == "file_start":
            # Check PDF metadata and prepare a server-side file for incoming chunks.
            file_name = Path(str(header.get("file_name", ""))).name
            file_size = header.get("file_size")
            expected_hash = header.get("sha256")
            if not file_name.lower().endswith(".pdf"):
                raise ProtocolError("Only PDF files are allowed")
            if not isinstance(file_size, int) or not 0 <= file_size <= self.max_file_size_bytes:
                raise ProtocolError("PDF exceeds configured maximum size")
            if not isinstance(expected_hash, str) or len(expected_hash) != 64:
                raise ProtocolError("Invalid PDF SHA-256")
            self.received_directory.mkdir(parents=True, exist_ok=True)
            stored_name = f"{uuid.uuid4().hex}_{file_name}"
            output = (self.received_directory / stored_name).open("wb")
            active_files[file_id] = {
                "file": output,
                "hash": hashlib.sha256(),
                "size": 0,
                "expected_size": file_size,
                "expected_hash": expected_hash,
                "next_sequence": 0,
                "stored_name": stored_name,
            }
            outgoing["file_name"] = file_name
            receiver.send(outgoing)
            return

        state = active_files.get(file_id)
        if state is None:
            raise ProtocolError("File transfer was not started")

        if message_type == "file_chunk":
            # Check order and size, save this chunk, then forward it to the receiver.
            sequence = header.get("sequence_number")
            if sequence != state["next_sequence"]:
                raise ProtocolError("Unexpected PDF chunk sequence")
            if len(payload) > self.chunk_size_bytes:
                raise ProtocolError("PDF chunk exceeds configured chunk size")
            state["file"].write(payload)
            state["hash"].update(payload)
            state["size"] += len(payload)
            state["next_sequence"] += 1
            receiver.send(outgoing, payload)
            return

        if message_type == "file_complete":
            # Check the final size and SHA-256 before confirming the transfer.
            state["file"].close()
            del active_files[file_id]
            if state["size"] != state["expected_size"]:
                raise ProtocolError("Received PDF size does not match metadata")
            if state["hash"].hexdigest() != state["expected_hash"]:
                raise ProtocolError("Received PDF SHA-256 does not match metadata")
            print(f"Saved PDF on server: {state['stored_name']}", flush=True)
            receiver.send(outgoing)
            sender.send({
                "message_type": "ack",
                "ack_stage": "server_received",
                "message_id": file_id,
            })
            return

        raise ProtocolError(f"Unsupported message_type: {message_type}")

    def _relay_secure_frame(
        self,
        sender: ConnectedClient,
        receiver: ConnectedClient,
        header: dict[str, Any],
        plaintext: bytes,
        active_files: dict[str, dict[str, Any]],
    ) -> None:
        message_type = header.get("message_type")
        receiver_id = receiver.client_id

        if message_type == "text":
            text = plaintext.decode("utf-8")
            print(f"[SECURE] Decrypted text from {sender.client_id} to {receiver_id}: {text}", flush=True)
            out_header = {
                "message_type": "text",
                "sender_id": sender.client_id,
                "receiver_id": receiver_id,
                "message_id": header.get("message_id"),
            }
            receiver.send_secure(out_header, plaintext)
            sender.send({
                "message_type": "ack",
                "ack_stage": "server_received",
                "message_id": header.get("message_id"),
            })
            return

        file_id = header.get("file_id")
        if not isinstance(file_id, str) or not file_id:
            raise ProtocolError("File frame is missing file_id")

        if message_type == "file_start":
            try:
                metadata = json.loads(plaintext.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ProtocolError("Invalid encrypted PDF metadata") from error
            if not isinstance(metadata, dict):
                raise ProtocolError("Encrypted PDF metadata must be a JSON object")

            file_name = Path(str(metadata.get("file_name", ""))).name
            file_size = metadata.get("file_size")
            expected_hash = metadata.get("sha256")
            if not file_name.lower().endswith(".pdf"):
                raise ProtocolError("Only PDF files are allowed")
            if not isinstance(file_size, int) or not 0 <= file_size <= self.max_file_size_bytes:
                raise ProtocolError("PDF exceeds configured maximum size")
            if not isinstance(expected_hash, str) or len(expected_hash) != 64:
                raise ProtocolError("Invalid PDF SHA-256")

            self.received_directory.mkdir(parents=True, exist_ok=True)
            stored_name = f"{uuid.uuid4().hex}_{file_name}"
            output = (self.received_directory / stored_name).open("wb")
            active_files[file_id] = {
                "file": output,
                "hash": hashlib.sha256(),
                "size": 0,
                "expected_size": file_size,
                "expected_hash": expected_hash,
                "next_sequence": 0,
                "stored_name": stored_name,
            }
            canonical_meta = json.dumps(
                {"file_name": file_name, "file_size": file_size, "sha256": expected_hash},
                separators=(",", ":"),
            ).encode("utf-8")
            out_header = {
                "message_type": "file_start",
                "sender_id": sender.client_id,
                "receiver_id": receiver_id,
                "file_id": file_id,
            }
            receiver.send_secure(out_header, canonical_meta)
            return

        state = active_files.get(file_id)
        if state is None:
            raise ProtocolError("File transfer was not started")

        if message_type == "file_chunk":
            sequence = header.get("sequence_number")
            if sequence != state["next_sequence"]:
                raise ProtocolError("Unexpected PDF chunk sequence")
            if len(plaintext) > self.chunk_size_bytes:
                raise ProtocolError("PDF chunk exceeds configured chunk size")
            state["file"].write(plaintext)
            state["hash"].update(plaintext)
            state["size"] += len(plaintext)
            state["next_sequence"] += 1
            out_header = {
                "message_type": "file_chunk",
                "sender_id": sender.client_id,
                "receiver_id": receiver_id,
                "file_id": file_id,
                "sequence_number": sequence,
            }
            receiver.send_secure(out_header, plaintext)
            return

        if message_type == "file_complete":
            state["file"].close()
            del active_files[file_id]
            if state["size"] != state["expected_size"]:
                raise ProtocolError("Received PDF size does not match metadata")
            if state["hash"].hexdigest() != state["expected_hash"]:
                raise ProtocolError("Received PDF SHA-256 does not match metadata")
            print(f"[SECURE] Saved decrypted PDF on server: {state['stored_name']}", flush=True)
            out_header = {
                "message_type": "file_complete",
                "sender_id": sender.client_id,
                "receiver_id": receiver_id,
                "file_id": file_id,
            }
            receiver.send_secure(out_header, b"")
            sender.send({
                "message_type": "ack",
                "ack_stage": "server_received",
                "message_id": file_id,
            })
            return

        raise ProtocolError(f"Unsupported message_type: {message_type}")


    # Example: Client A sends a plaintext message to Client B through this server.
    # 1. Client A connects and registers with client_id="client-a".
    # 2. Client B connects and registers with client_id="client-b".
    # 3. Client A sends this frame; send_frame adds payload_length to the header.
    # header_from_a = {
    #     "message_type": "text",
    #     "sender_id": "client-a",
    #     "receiver_id": "client-b",
    #     "message_id": "message-001",
    # }
    # payload_from_a = "Hello, Client B".encode("utf-8")
    #
    # 4. _handle_connection reads the frame from Client A.
    # 5. _relay_frame finds Client B using receiver_id and sends the frame to B.
    # 6. Client B reads the frame and decodes the payload as text.
    # 7. The server sends an ACK back to Client A.
    # This example uses insecure mode, so the text is readable in Wireshark.