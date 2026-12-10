# Week 1 Handover Document (Day 7)

This handover summarizes the completed Week 1 cryptography & protocol core (Days 1–7) for Week 2 integration (`Electron UI`, `AWS deployment`, `Benchmark`, `Wireshark captures`, and `Technical Report`).

---

## 1. Completed Week 1 Deliverables

- **Operating Modes**: `insecure` (plaintext baseline) and `secure` (AES-128-GCM per-client relay, no automatic downgrade).
- **4 Key Exchange Methods** (all selectable via `--key-exchange` or IPC `algorithm`):
  1. `rsa-oaep`: RSA-2048 OAEP (SHA-256 / MGF1-SHA256) wrapping 16-byte AES-128 key.
  2. `dh-2048`: RFC 3526 Group 14 ephemeral DH-2048, $2 \le y \le p-2$ & $y^q \equiv 1 \pmod p$ subgroup check, HKDF-SHA256.
  3. `ecdh`: NIST P-256 (`SECP256R1`) ephemeral ECDH, 65-byte uncompressed point validation, HKDF-SHA256.
  4. `ml-kem-768`: FIPS 203 ML-KEM-768 via `cryptography==50.0.2` (OpenSSL 4.x; 1184 B encapsulation key, 1088 B ciphertext), implicit rejection caught via `key_confirm`, HKDF-SHA256.
- **Handshake Security & Transport**:
  - Ed25519 `ServerIdentity` signing `server_nonce` + `server_payload` + optional `--pinned-fingerprint` verification.
  - SHA-256 handshake transcript hash + HKDF/HMAC-SHA256 `key_confirm` verification.
  - `SecureChannel` AES-128-GCM with 12-byte direction-scoped nonce (`0x01` C->S / `0x02` S->C + 3B salt + 8B monotonic `seq`), canonical AAD, strict replay protection, and dual ACK (`server_received` + `receiver_delivered`).
- **Decoupled Client Core & IPC Bridge**:
  - `src/clients/client-app/application/client_core.py` (`ClientCore`, zero `stdout` writes when `silent=True`).
  - `src/clients/client-app/client_bridge.py` & `gui-bridge/ipc_bridge.py` (`JsonLinesIpcBridge`) implementing `docs/IPC_CONTRACT.md`.
- **Pinned Dependencies** (`requirements.txt`):
  - `pytest==9.0.3`
  - `cryptography==50.0.2` (native FIPS 203 ML-KEM-768 on Windows & Linux without C compiler or `liboqs`).

---

## 2. Manual AES Branch Audit

- `experiments/manual_aes/mehmet_aes.py`, `experiments/manual_aes/yusuf_aes.py`, and `experiments/manual_aes/MANUEL_AES_RAPORU.md` are all merged on `master` and verified against NIST FIPS-197 test vectors and `cryptography` via `tests/experiments/test_manual_aes.py` and `tests/experiments/test_mehmet_aes.py`.
- `run_aes_test` in the IPC bridge executes `mehmet_aes.encrypt_block()` vs `library_aes_encrypt()`.

---

## 3. Run Commands (Server, CLI Clients, IPC Bridge)

### Server (`src/server/main.py` — works as script or `-m` module)
```powershell
python src/server/main.py --config config/server.json --mode secure --key-exchange ml-kem-768
# or (systemd / module invocation):
python -m src.server.main --config config/server.json --mode secure --key-exchange ml-kem-768 --non-interactive
```

### CLI Clients
```powershell
python src/clients/client-app/main.py --config config/client-b.json --mode secure --key-exchange ml-kem-768 --downloads downloads-b
python src/clients/client-app/main.py --config config/client-a.json --mode secure --key-exchange ml-kem-768 --downloads downloads-a
```

### JSON Lines IPC Bridge (Electron Spawn Entry Point)
```powershell
python src/clients/client-app/client_bridge.py
```

#### Example `stdin` Commands & `stdout` Events
- **Connect (`stdin`)**:
  `{"id":"1","command":"connect","payload":{"host":"127.0.0.1","port":5050,"client_id":"client-a","mode":"secure","algorithm":"ml-kem-768"}}`
- **Connected (`stdout`)**:
  `{"event":"connected","timestamp_utc":"...","payload":{"client_id":"client-a","mode":"secure","algorithm":"ml-kem-768","server_fingerprint":"<64-hex>","metrics":{...}},"command_id":"1"}`
- **Send Text (`stdin`)**:
  `{"id":"2","command":"send_message","payload":{"text":"Merhaba"}}`
- **Send PDF (`stdin`)**:
  `{"id":"3","command":"send_file","payload":{"path":"C:\\path\\sample.pdf"}}`
- **Run Benchmark (`stdin`)**:
  `{"id":"4","command":"run_benchmark","payload":{"algorithms":["rsa-oaep","dh-2048","ecdh","ml-kem-768"],"iterations":10}}`
  Exports `results/benchmark_raw.csv`, `results/benchmark_summary.csv`, `results/benchmark_summary.json` and emits `benchmark_result`.
- **Run Manual AES Comparison (`stdin`)**:
  `{"id":"5","command":"run_aes_test","payload":{"plaintext_hex":"00112233445566778899aabbccddeeff","key_hex":"000102030405060708090a0b0c0d0e0f"}}`

---

## 4. Known Notes for Week 2

- `stdout` of `client_bridge.py` is strictly reserved for NDJSON events; diagnostics go to `stderr`.
- `run_benchmark` spins up ephemeral loopback `RelayServer` instances in a temporary directory and does **not** disturb any active chat connection.
- `desktop/electron/` remains untouched from Week 1 for clean integration with the Electron UI branch.
