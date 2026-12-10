# Electron <-> Python Client Bridge IPC Contract

This document defines the stdin/stdout **JSON Lines (NDJSON)** IPC protocol between the Electron desktop shell (`desktop/electron`) and the Python client core (`src/clients/client-app`).

## 1. Transport & Security Rules

- **Framing**: One UTF-8 JSON object per line (`\n`-terminated) on `stdin` (commands from Electron -> Python) and `stdout` (events from Python -> Electron).
- **Stream Separation**:
  - `stdout` MUST carry **only** valid JSON Lines objects.
  - All diagnostic logs, tracebacks, and human-readable status MUST go to `stderr` or log files.
- **Electron Hardening**:
  - `BrowserWindow` MUST set `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`.
  - The renderer communicates exclusively through a minimal `preload.js` bridge (`contextBridge.exposeInMainWorld`).
- **Secret Hygiene**:
  - Raw AES session keys, DH/ECDH/ML-KEM private keys, RSA private keys, shared secrets, and raw `.pem` private material MUST NEVER be emitted on `stdout`, `stderr`, or UI inspector panels.

---

## 2. Commands (Electron Main -> Python `stdin`)

Every command is a JSON object with `id` (optional request correlation string), `command`, and `payload` (object, omitted if empty).

### `connect`
Establish TCP connection to the relay server and perform key exchange when `mode == "secure"`.
```json
{
  "id": "cmd-1",
  "command": "connect",
  "payload": {
    "host": "127.0.0.1",
    "port": 5050,
    "client_id": "client-a",
    "mode": "secure",
    "algorithm": "dh-2048",
    "pinned_fingerprint": null
  }
}
```
- `client_id`: `"client-a"` or `"client-b"`
- `mode`: `"insecure"` or `"secure"`
- `algorithm`: `"rsa-oaep"`, `"dh-2048"`, `"ecdh"`, `"ml-kem-768"` (all 4 active; entry point: `python src/clients/client-app/client_bridge.py`)
- `pinned_fingerprint`: optional 64-char lowercase hex SHA-256 of the server's Ed25519 identity public key.

### `disconnect`
Close the active TCP session and clear ephemeral session keys.
```json
{"id": "cmd-2", "command": "disconnect"}
```

### `send_message`
Send a UTF-8 text message to the peer client via the server.
```json
{
  "id": "cmd-3",
  "command": "send_message",
  "payload": {
    "text": "Merhaba Client B"
  }
}
```

### `send_file`
Send a `.pdf` file from local disk in chunks (`max_file_size_bytes` and `chunk_size_bytes` from config).
```json
{
  "id": "cmd-4",
  "command": "send_file",
  "payload": {
    "path": "C:\\path\\to\\sample.pdf"
  }
}
```

### `run_benchmark`
Execute `iterations` (default `10`) key-exchange runs per selected algorithm and return aggregated timing and wire-byte metrics.
```json
{
  "id": "cmd-5",
  "command": "run_benchmark",
  "payload": {
    "algorithms": ["rsa-oaep", "dh-2048", "ecdh", "ml-kem-768"],
    "iterations": 10
  }
}
```

### `run_aes_test`
Run manual AES-128 (`experiments/manual_aes`) vs `cryptography` AES comparison on a 16-byte block and key.
```json
{
  "id": "cmd-6",
  "command": "run_aes_test",
  "payload": {
    "plaintext_hex": "00112233445566778899aabbccddeeff",
    "key_hex": "000102030405060708090a0b0c0d0e0f"
  }
}
```

### `get_status`
Query current connection state, mode, algorithm, verified server fingerprint, and active session flag.
```json
{"id": "cmd-7", "command": "get_status"}
```

---

## 3. Events (Python `stdout` -> Electron Main)

Every event is a JSON object with `event`, optional `command_id`, `timestamp_utc`, and `payload`.

| Event | Trigger | Payload Fields |
|---|---|---|
| `connected` | Registration + handshake succeeded | `client_id`, `mode`, `algorithm`, `server_fingerprint`, `metrics` (`key_generation_ms`, `key_exchange_ms`, `bytes_sent`, `bytes_received`, `network_bytes`) |
| `message_received` | Text received & verified (and decrypted in secure mode) | `sender_id`, `message_id`, `text`, `encrypted` |
| `file_progress` | Incoming or outgoing PDF chunk processed | `direction` (`"send"`/`"receive"`), `file_id`, `file_name`, `bytes_processed`, `total_bytes`, `percent` |
| `file_received` | PDF fully reconstructed and SHA-256 verified | `sender_id`, `file_id`, `file_name`, `saved_path`, `sha256`, `file_size`, `encrypted` |
| `ack` | Delivery/receipt acknowledgement received | `message_id`, `ack_stage` (`"server_received"` \| `"receiver_delivered"`), `receiver_id` (when `receiver_delivered`) |
| `error` | Connection, validation, protocol, or decryption error | `code`, `detail`, `fatal` (bool) |
| `benchmark_result` | `run_benchmark` completed | `results` (per-algorithm average `key_generation_ms`, `key_exchange_ms`, `network_bytes`), `raw_path`, `summary_csv_path`, `summary_json_path` |
| `aes_test_result` | `run_aes_test` completed | `manual_hex`, `library_hex`, `match` (bool), `manual_ms`, `library_ms` |
| `status` | Response to `get_status` or disconnect | `connected` (bool), `client_id`, `mode`, `algorithm`, `server_fingerprint`, `session_established` (bool) |
