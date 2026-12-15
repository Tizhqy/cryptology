# Wire & Cryptographic Protocol Specification

This document specifies the TCP framing, authenticated handshake, key distribution algorithms, AES-128-GCM transport, and ACK semantics of the Cryptology relay system.

## 1. TCP Framing (`src/shared/protocol/framing.py`)

TCP is a byte stream; every application frame uses length-prefixed framing:

```text
+--------------------+-------------------------+----------------------+
| 4B uint32 (!I)     | UTF-8 Compact JSON      | Binary Payload       |
| header_length      | header (<= 64 KiB)      | (0 .. max_payload)   |
+--------------------+-------------------------+----------------------+
```

- `send_frame()` automatically inserts `"payload_length": len(payload)` into the serialized JSON header.
- Exact wire byte count of any frame is `4 + len(encoded_header) + len(payload)` (`calculate_frame_wire_size()`).

---

## 2. Operating Modes & Anti-Downgrade Policy

1. **`insecure` mode**:
   - Messages (`text`) and PDF chunks (`file_start`, `file_chunk`, `file_complete`) are transmitted in plaintext for Wireshark baseline inspection.
   - Server prints plaintext text and saves plaintext PDF under `received/` before forwarding to the peer.
2. **`secure` mode**:
   - Requires a valid `key_exchange` algorithm (`rsa-oaep`, `dh-2048`, `ecdh`, or `ml-kem-768` — all 4 active).
   - **No automatic downgrade**: A server running in `secure` mode rejects `insecure` registration; a client configured for `secure` mode aborts immediately if the server responds with `mode != "secure"` or a mismatched `key_exchange` algorithm.
   - All `text`, `file_start`, `file_chunk`, `file_complete`, and `delivery_ack` frames MUST be AES-128-GCM encrypted. Unencrypted application frames are rejected with `ProtocolError`.

---

## 3. Authenticated Handshake Flow (Common Interface)

Each client (`client-a` and `client-b`) performs an independent handshake with the server. The server holds a separate 16-byte AES-128 session key per connected client (hop-by-hop hub relay, NOT E2EE).

```text
Client                                                    Server
  |--- register (client_id, mode, key_exchange) ----------->|
  |<-- registered (client_id, mode, key_exchange) ----------|
  |<-- server_public_key (server_nonce, identity_pub, sig) -|  [payload = server_payload]
  |      [verify Ed25519 sig & optional pinned fingerprint] |
  |--- key_exchange (client_id, key_exchange) ------------->|  [payload = client_payload]
  |      [both compute transcript_hash & 16B session_key]   |
  |<-- key_exchange_complete (key_confirm HMAC-SHA256) -----|
  |      [verify key_confirm before enabling channel]       |
```

### Server Identity Authentication (`src/shared/crypto/identity.py`)
- Server holds an **Ed25519** identity keypair (`ServerIdentity`).
- Server signs domain-separated hello bytes:
  `b"cryptology-v1-server-hello\x00" + key_exchange + b"\x00" + client_id + b"\x00" + server_nonce + server_payload`
- Client verifies the Ed25519 signature using `server_identity_pub` (base64) and, if `pinned_server_fingerprint` is configured, verifies `SHA-256(raw_ed25519_pub_bytes).hexdigest() == pinned_server_fingerprint` before sending its key exchange payload.

### Transcript Binding & Key Confirmation (`src/shared/crypto/key_exchange.py`)
- `transcript_hash = SHA-256` over canonical JSON of `register`, `registered`, `server_public_key`, `server_payload`, `key_exchange`, and `client_payload`.
- `key_confirm` is computed with `HKDF-SHA256(ikm=session_key, salt=transcript_hash, info=b"cryptology-v1-key-confirm")` -> `HMAC-SHA256(confirm_key, b"server-confirm" + transcript_hash)`.
- Client verifies `key_confirm` in `key_exchange_complete` before activating `SecureChannel`.

---

## 4. Key Distribution Algorithms

| Algorithm ID | Mechanism | `server_payload` | `client_payload` | AES-128 Key Derivation |
|---|---|---|---|---|
| `rsa-oaep` | RSA-2048 OAEP (SHA-256 / MGF1-SHA256) | Server RSA-2048 SPKI PEM | 256 B RSA-OAEP wrapped 16 B key | Client generates `os.urandom(16)` |
| `dh-2048` | RFC 3526 Group 14 (2048-bit MODP), ephemeral keys | 256 B big-endian $g^a \bmod p$ | 256 B big-endian $g^b \bmod p$ | `HKDF-SHA256(shared_secret, salt=transcript_hash, info="cryptology-v1-dh-2048-aes-128-key", len=16)` |
| `ecdh` | ECDH NIST P-256 (`SECP256R1`), ephemeral keys | 65 B X9.62 uncompressed point (`0x04 \|\| X \|\| Y`) | 65 B X9.62 uncompressed point (`0x04 \|\| X \|\| Y`) | `HKDF-SHA256(shared_secret, salt=transcript_hash, info="cryptology-v1-ecdh-p256-aes-128-key", len=16)` |
| `ml-kem-768` | FIPS 203 ML-KEM-768 (`cryptography>=50.0.2`) | 1184 B raw encapsulation key | 1088 B ML-KEM ciphertext | `HKDF-SHA256(shared_secret, salt=transcript_hash, info="cryptology-v1-ml-kem-768-aes-128-key", len=16)` |

### DH-2048 Public Key Validation
Before `exchange()`, both peers parse the 256-byte big-endian integer $y$ and verify:
1. $2 \le y \le p - 2$
2. $y^q \bmod p = 1$ where $q = (p - 1) / 2$ (ensures membership in the prime-order-$q$ subgroup).

---

## 5. AES-128-GCM Transport & Replay Protection (`src/shared/crypto/aes_gcm.py`)

- **Cipher**: `AESGCM` with 16-byte (128-bit) session key and 16-byte authentication tag.
- **12-Byte Nonce Layout** (direction-scoped + random salt + strict monotonic counter):
  ```text
  +--------------------+--------------------+--------------------+
  | 1B Direction       | 3B Random Salt     | 8B Big-Endian Seq  |
  | 0x01 C->S / 0x02 S->C | os.urandom(3)   | seq (1, 2, 3, ...) |
  +--------------------+--------------------+--------------------+
  ```
- **Wire Payload**: `nonce (12 B) || ciphertext || gcm_tag (16 B)` (28 bytes total overhead).
- **AAD**: Deterministic compact JSON (`sort_keys=True`) over `{encrypted, file_id, message_id, message_type, receiver_id, sender_id, seq, sequence_number}` for all present fields.
- **Replay & Reflection Protection**:
  - Receiver verifies `header["encrypted"] is True`, `direction == expected_recv_dir`, `nonce_counter == header["seq"]`, and `seq > last_recv_counter`.
  - `_last_recv_counter` advances **only** after GCM authentication tag verification succeeds.

---

## 6. Server Relay & Dual ACK Semantics

1. Client A encrypts frame with $K_A$ and sends to Server.
2. Server decrypts with $K_A$, logs text (or writes verified PDF chunk under `received/`), and immediately sends `ack` (`"ack_stage": "server_received"`) to Client A upon message/file completion.
3. Server re-encrypts the clean header/plaintext with $K_B$ and a fresh server->B nonce, then forwards to Client B.
4. Client B decrypts with $K_B$, verifies SHA-256 (for PDFs), displays/saves, and sends an encrypted `delivery_ack` back through the server.
5. Server relays that confirmation to Client A as `ack` (`"ack_stage": "receiver_delivered"`).
