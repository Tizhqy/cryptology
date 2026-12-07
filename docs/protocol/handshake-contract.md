# RSA-OAEP Handshake Protocol Contract

This document defines the application-level TCP framing contract for establishing a per-client 16-byte AES-128 session key using RSA-OAEP (SHA-256 / MGF1-SHA256).

## Modes

- `insecure` (default): Legacy plaintext relay flow (`register` -> `registered` -> plaintext `text` / `file_*`). Unchanged for backward compatibility.
- `secure`: Executes the key exchange handshake immediately after registration and before any application data frames are sent.

## Handshake Message Flow (`key_exchange: "rsa-oaep"`)

1. **Client -> Server (`register`)**
   - Header: `{"message_type": "register", "client_id": "client-a", "mode": "secure", "key_exchange": "rsa-oaep"}`
   - Payload: `b""`
2. **Server -> Client (`registered`)**
   - Header: `{"message_type": "registered", "client_id": "client-a", "mode": "secure", "key_exchange": "rsa-oaep"}`
   - Payload: `b""`
3. **Server -> Client (`server_public_key`)**
   - Header: `{"message_type": "server_public_key", "key_exchange": "rsa-oaep"}`
   - Payload: Server RSA-2048 public key in SubjectPublicKeyInfo PEM bytes.
4. **Client -> Server (`key_exchange`)**
   - Client generates a cryptographically secure 16-byte AES-128 key (`os.urandom(16)`) and wraps it with RSA-OAEP (SHA-256).
   - Header: `{"message_type": "key_exchange", "client_id": "client-a", "key_exchange": "rsa-oaep"}`
   - Payload: 256-byte RSA-OAEP wrapped AES-128 key.
5. **Server -> Client (`key_exchange_complete`)**
   - Server unwraps the ciphertext with its RSA private key, validates exact 16-byte AES-128 key length, and stores the session key mapped to `client_id` (`"client-a"` or `"client-b"`).
   - Header: `{"message_type": "key_exchange_complete", "client_id": "client-a", "key_exchange": "rsa-oaep"}`
   - Payload: `b""`

## Error Handling

- If any handshake frame has an invalid type, unsupported `key_exchange`, corrupted ciphertext, or non-16-byte key length, the server responds with `{"message_type": "error", "detail": "..."}` and closes the connection without storing a session key.

## Integration Points for Secure Data Transfer (AES-128-GCM)

- **Server (`RelayServer`)**:
  - Each `ConnectedClient` stores `session_key: bytes | None`.
  - `RelayServer.get_session_key(client_id)` returns the active 16-byte AES-128 session key for `"client-a"` or `"client-b"` (or `None` if disconnected/insecure).
  - Session keys are cleared on disconnect and rotated on reconnect.
- **Client (`Client`)**:
  - `Client.session_key` holds the established 16-byte AES-128 key after `connect()` returns in `secure` mode.
- **Encrypted Payload Convention** (for AES-128-GCM integration):
  - As documented in `AesGcmAdapter`, encrypted frames carry `nonce (12 bytes) + ciphertext + auth_tag (16 bytes)` in the frame payload (or base64 `nonce` in header), authenticated with the client's 16-byte session key.
