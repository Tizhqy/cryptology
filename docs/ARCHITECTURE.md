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
- **Secure mode**: Each client performs an independent authenticated handshake (`rsa-oaep` or `dh-2048`, plus upcoming `ecdh` and `ml-kem-768`) to establish its own 16-byte AES-128 key with the server. The server decrypts incoming frames from Client A (printing text / saving verified PDF), then re-encrypts them under Client B's session key.

---

## 2. Repository Module Layout (Current)

- `src/shared/protocol/framing.py`: Length-prefixed TCP framing (`4B len + JSON header + payload`).
- `src/shared/protocol/handshake.py`: Handshake message builders, header validators, and wire-byte measurement helpers (`send_frame_measured`, `receive_frame_measured`).
- `src/shared/crypto/aes_gcm.py`: `SecureChannel` (direction-scoped nonces, AAD binding, monotonic replay protection) and `AES-128-GCM` transport wrapper.
- `src/shared/crypto/identity.py`: `ServerIdentity` (Ed25519 hello signing, SHA-256 fingerprint pinning).
- `src/shared/crypto/key_exchange.py`: Common `ServerKeyExchangeProvider` / `ClientKeyExchangeProvider` interfaces, transcript hashing, and HKDF/HMAC key confirmation.
- `src/shared/crypto/rsa_oaep.py`: `RSAKeyExchangeServer` and `RSAKeyExchangeClient` (RSA-2048 OAEP SHA-256).
- `src/shared/crypto/dh_2048.py`: `Dh2048ServerProvider` / `Dh2048ClientProvider` (RFC 3526 Group 14 ephemeral DH + subgroup validation + HKDF-SHA256).
- `src/shared/crypto/metrics.py`: `Stopwatch`, `KeyExchangeMetrics`, `KeyExchangeMeasurementRecorder` (JSON/CSV export).
- `src/server/main.py` & `src/server/relay.py`: TCP relay server, per-client session management, PDF saving/verification, and `--non-interactive` systemd support.
- `src/clients/client-app/main.py`: CLI client core (text, chunked PDF, dual ACK tracking, insecure/secure modes).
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
- **Completed through Day 4**:
  - Day 1: IPC/Protocol/Architecture/Windows/AWS/Wireshark/Benchmark/Task docs + `infra/` systemd scaffold.
  - Day 2: End-to-end AES-128-GCM text & chunked PDF relay with replay protection and dual ACK.
  - Day 3: Unified handshake interface, Ed25519 server authentication & fingerprint pinning, key confirmation MAC, and anti-downgrade checks.
  - Day 4: DH-2048 (RFC 3526 Group 14) ephemeral key exchange, strict $2 \le y \le p-2$ & $y^q \equiv 1 \pmod p$ validation, HKDF-SHA256 derivation.
- **Remaining (Days 5–14)**:
  - Day 5: ECDH P-256 provider.
  - Day 6–7: ML-KEM-768 provider, 4-method benchmark runner, client core stdin/stdout JSON Lines bridge.
  - Days 8–14: Electron UI integration, Windows EXE packaging, AWS deployment & `.pcapng` captures, final technical PDF report.
