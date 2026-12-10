# System Architecture

## 1. Topology Overview

The system follows a **hub-and-spoke Server–Client A–Client B** architecture. Clients never connect directly to each other.

```text
+------------------+         TCP :5050         +------------------+         TCP :5050         +------------------+
|    Client A      | <=======================> |   Relay Server   | <=======================> |    Client B      |
| (client-a.json)  |   Session Key K_A         | (server.json)    |   Session Key K_B         | (client-b.json)  |
|                  |   AES-128-GCM (C<->S)     | Decrypt & Log/   |   AES-128-GCM (S<->C)     |                  |
|                  |                           | Save, Re-encrypt |                           |                  |
+------------------+                           +------------------+                           +------------------+
```

- **Insecure mode**: Plaintext frames pass through `RelayServer`, allowing Wireshark inspection of text and PDF bytes.
- **Secure mode**: Each client performs an independent authenticated handshake (`rsa-oaep`, `dh-2048`, `ecdh`, or `ml-kem-768`) to establish its own 16-byte AES-128 key with the server. The server decrypts incoming frames from Client A (printing text / saving verified PDF), then re-encrypts them under Client B's session key.

---

## 2. Repository Module Layout (Current)

- `src/shared/protocol/framing.py`: Length-prefixed TCP framing (`4B len + JSON header + payload`).
- `src/shared/protocol/handshake.py`: Handshake message builders, header validators, and wire-byte measurement helpers (`send_frame_measured`, `receive_frame_measured`).
- `src/shared/crypto/aes_gcm.py`: `SecureChannel` (direction-scoped nonces, AAD binding, monotonic replay protection) and `AES-128-GCM` transport wrapper.
- `src/shared/crypto/identity.py`: `ServerIdentity` (Ed25519 hello signing, SHA-256 fingerprint pinning).
- `src/shared/crypto/key_exchange.py`: Common `ServerKeyExchangeProvider` / `ClientKeyExchangeProvider` interfaces, transcript hashing, and HKDF/HMAC key confirmation.
- `src/shared/crypto/rsa_oaep.py`: `RSAKeyExchangeServer` and `RSAKeyExchangeClient` (RSA-2048 OAEP SHA-256).
- `src/shared/crypto/dh_2048.py`: `Dh2048ServerProvider` / `Dh2048ClientProvider` (RFC 3526 Group 14 ephemeral DH + subgroup validation + HKDF-SHA256).
- `src/shared/crypto/ecdh_p256.py`: `EcdhP256ServerProvider` / `EcdhP256ClientProvider` (NIST P-256 ephemeral ECDH + curve point validation + HKDF-SHA256).
- `src/shared/crypto/ml_kem_768.py`: `MlKem768ServerProvider` / `MlKem768ClientProvider` (FIPS 203 ML-KEM-768 encapsulate/decapsulate + HKDF-SHA256).
- `src/shared/crypto/metrics.py`: `Stopwatch`, `KeyExchangeMetrics`, `KeyExchangeMeasurementRecorder` (JSON/CSV export).
- `src/server/main.py` & `src/server/relay.py`: TCP relay server (`python src/server/main.py` or `python -m src.server.main`), per-client session management, PDF saving/verification, and `--non-interactive` systemd support.
- `src/clients/client-app/application/client_core.py`: `ClientCore` decoupled from terminal I/O with structured event callbacks.
- `src/clients/client-app/gui-bridge/ipc_bridge.py` & `client_bridge.py`: JSON Lines stdin/stdout IPC bridge for Electron and PyInstaller.
- `src/clients/client-app/main.py`: Thin CLI adapter around `ClientCore`.
- `experiments/manual_aes/`: Standalone no-library AES implementations (`mehmet_aes.py`, `yusuf_aes.py`, `MANUEL_AES_RAPORU.md`).
- `tests/`: Unit, experiment, and integration tests.
- `infra/`: AWS EC2 Ubuntu `systemd` unit (`cryptology.service`) and deployment script (`deploy.sh`).
- `docs/`: Technical contracts, setup guides, Wireshark, benchmark, and task distribution docs.

---

## 3. Trust Boundaries & Threat Model Summary

- **Network adversary**: Assumed capable of sniffing, modifying, replaying, or reflecting TCP packets on port 5050. Mitigated by AES-128-GCM (confidentiality + integrity), Ed25519 server hello signatures + optional fingerprint pinning, transcript-bound `key_confirm` MAC, direction-tagged nonces, and strict monotonic `seq` numbers.
- **Server trust**: By project specification, the server is trusted to inspect and store relayed text/PDFs (re-encrypting per client). It is not E2EE.
- **Downgrade resistance**: Secure clients reject `insecure` responses or mismatched `key_exchange` algorithms.

---

## 4. Branch Audit & Milestone Status

- **Merged into `master`**:
  - `origin/feature/aes-gcm-transport`: Client AES-GCM adapter + unit tests.
  - `origin/feature/mehmet_manual-aes` & `origin/yusuf-tan-durmus`: Manual AES implementations, NIST test vectors, and report Section 5 notes (`origin/yusuf-tan-durmus` and `origin/feature/yusuf-rsa-oaep-key-exchange` had zero unique file diffs left against `origin/master`).
  - `origin/feature/rsa-handshake`: `handshake.py`, `metrics.py`, `rsa_oaep.py` integration, and handshake tests.
- **Completed Week 1 (Days 1–7)**:
  - Day 1: IPC/Protocol/Architecture/Windows/AWS/Wireshark/Benchmark/Task docs + `infra/` systemd scaffold.
  - Day 2: End-to-end AES-128-GCM text & chunked PDF relay with replay protection and dual ACK.
  - Day 3: Unified handshake interface, Ed25519 server authentication & fingerprint pinning, key confirmation MAC, and anti-downgrade checks.
  - Day 4: DH-2048 (RFC 3526 Group 14) ephemeral key exchange, strict $2 \le y \le p-2$ & $y^q \equiv 1 \pmod p$ validation, HKDF-SHA256 derivation.
  - Day 5: ECDH P-256 ephemeral key exchange with uncompressed point validation and HKDF-SHA256.
  - Day 6: ML-KEM-768 (FIPS 203) post-quantum KEM via `cryptography>=50.0.2` (OpenSSL 4.x), implicit rejection + `key_confirm` protection, pinned dependencies.
  - Day 7: Decoupled `ClientCore`, JSON Lines `client_bridge.py` (`connect`, `disconnect`, `send_message`, `send_file`, `run_benchmark`, `run_aes_test`, `get_status`), 4-method integration & subprocess contract tests, Day 7 handover (`docs/HANDOVER_DAY7.md`).
- **Remaining (Days 8–14)**:
  - Days 8–14: Electron UI integration, Windows EXE packaging, AWS deployment & `.pcapng` captures, 4×10 official benchmarks, and 6–10 page technical PDF report.
