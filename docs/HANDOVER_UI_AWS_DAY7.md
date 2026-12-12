# Week 1 Handover Document — Electron UI, IPC Bridge & AWS Deployment (Day 7)

This handover summarizes the completed **Week 1 (Days 1–7) Electron Desktop UI, JSON Lines IPC Bridge, and AWS EC2 Deployment** deliverables on `feature/electron-aws-foundation`, ready for Week 2 verification, benchmarking, Wireshark packet analysis, and partner handover.

Related documents:
- Crypto Core Handover: [docs/HANDOVER_DAY7.md](./HANDOVER_DAY7.md)
- IPC Wire Contract: [docs/IPC_CONTRACT.md](./IPC_CONTRACT.md)
- AWS EC2 Runbook: [docs/SETUP_AWS.md](./SETUP_AWS.md)
- Windows Runbook: [docs/SETUP_WINDOWS.md](./SETUP_WINDOWS.md)

---

## 1. Completed Deliverables (Days 1–7)

1. **Hardened Electron Shell & Preload Bridge (`desktop/electron/`)**:
   - `BrowserWindow` enforces `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, `webSecurity: true`, external navigation blocking, and strict `Content-Security-Policy` (`default-src 'self'`).
   - `preload/preload.js` exposes only the narrow `window.cryptologyBridge` API (`connect`, `disconnect`, `sendMessage`, `sendFile`, `getStatus`, `runBenchmark`, `runAesTest`, `pickPdfFile`, `revealFile`, `getBackendInfo`, `switchBackend`, `triggerMockScenario`, `onEvent`) — raw `ipcRenderer` is never exposed.
   - `shared/ipc-contract.js` validates all 7 commands against `docs/IPC_CONTRACT.md` and strips/redacts secret fields (`session_key`, `private_key`, `shared_secret`, and `-----BEGIN ... PRIVATE KEY-----` PEM blocks) before forwarding events to the UI.
2. **Telegram-Style Messenger UI (`desktop/electron/renderer/`)**:
   - Left conversation sidebar with search filter, live online/offline banner, unread message counter, and peer conversation switching (`Client B` when signed in as `client-a`, `Client A` when signed in as `client-b`, plus `Lab Oturum Günlüğü` audit channel).
   - Right chat pane with incoming/outgoing bubbles, 4-stage delivery indicators (`⏳ Gönderiliyor` -> `✓ Sunucuda` -> `✓✓ İletildi` / `! İletilemedi`), offline composer lock/notice bar, chunked PDF transfer progress bars (`%0 -> %100`), `SHA-256 ✓` badge, and native `"Klasörde Göster"` (`shell.showItemInFolder`).
   - Connection Settings modal opens on initial launch (`Host/IP`, `Port`, `Client ID`, `Mode: secure/insecure`, `Algorithm: rsa-oaep | dh-2048 | ecdh | ml-kem-768`, optional `Ed25519 Fingerprint`, and `Live Python Core / Mock Simulator` selector); changing settings automatically performs a clean `disconnect` -> `connect` reconnect.
   - Zero cryptography or TCP socket code exists in the renderer layer.
3. **Shell-Free Live Python Subprocess Bridge (`desktop/electron/main/python-bridge.js`)**:
   - Spawns `src/clients/client-app/client_bridge.py` via `child_process.spawn` with `shell: false`, `PYTHONUTF8=1`, and `PYTHONUNBUFFERED=1` (auto-detecting `.venv\Scripts\python.exe` or `.venv/bin/python`).
   - Parses chunked `stdout` strictly as `\n`-delimited NDJSON, isolates `stderr` diagnostic logs, assigns per-client download folders (`downloads/client-a`, `downloads/client-b`), handles unexpected process exits cleanly, and terminates child processes on `before-quit`.
4. **AWS EC2 Ubuntu 24.04 & Remote Deployment Smoke Verifier**:
   - `/32`-restricted Security Group rules (`TCP 22` admin `/32`, `TCP 5050` client `/32`s), AWS Budget alarm guide, `infra/cryptology.service`, `infra/deploy.sh`, `infra/update_server.sh`, and two-client remote text + PDF SHA-256 smoke verifier `scripts/verify_remote_server.py`.

---

## 2. Verified Test Suites & Outputs

Run from the repository root before starting Week 2 tasks:

```powershell
# 1. Electron unit, contract, renderer state & live Python core smoke tests (12 tests):
npm --prefix desktop/electron test

# 2. Full Python crypto, protocol, contract & remote deploy smoke tests (126 tests):
python -m pytest -v
```

Verified status at handover:
- **Node / Electron tests**: **`12 passed, 0 failed`** (includes live `PythonIpcBridge <-> client_bridge.py <-> RelayServer` end-to-end encrypted Turkish UTF-8 text + dual ACK + multi-chunk PDF SHA-256 + NIST FIPS-197 manual AES smoke test over `ml-kem-768` + `AES-128-GCM`).
- **Python pytest suite**: **`126 passed, 0 failed`**.

---

## 3. UI & Server Run Commands

### A. Install Electron Runtime (One-Time)
```powershell
cd desktop/electron
npm install
```

### B. Launch UI in Offline Mock Mode (UI / Mock Event Inspection)
```powershell
cd desktop/electron
npm run dev
```
- Opens with `MockIpcBridge` selected; use the Connection Settings modal and bottom-left Mock Simulator buttons (`+ Mesaj`, `+ PDF`, `Kopma`) to test every UI state without starting a TCP server.

### C. Launch Full Live End-to-End Demo (RelayServer + Two Electron Windows)
1. **Terminal 1 — Start Secure RelayServer** (note the printed `Server Identity Fingerprint`):
```powershell
python src/server/main.py --config config/server.json --mode secure --key-exchange ml-kem-768
```
2. **Terminal 2 — Start Electron Window for Client B**:
```powershell
cd desktop/electron
npm start
```
In Bağlantı Ayarları: choose `Canlı Python Core`, `Host: 127.0.0.1` (or AWS `SERVER_IP`), `Port: 5050`, `Client ID: client-b`, `Mode: Güvenli`, `Algorithm: ML-KEM-768`, click **Bağlan / Güncelle**.

3. **Terminal 3 — Start Second Electron Window for Client A**:
```powershell
cd desktop/electron
npm start
```
In Bağlantı Ayarları: choose `Canlı Python Core`, `Client ID: client-a`, same `Mode` & `Algorithm`, click **Bağlan / Güncelle**. Send text messages and `.pdf` files via the paperclip button (`📎`) and verify `✓✓ İletildi` + `SHA-256 ✓` on both windows.

---

## 4. Concrete JSON Lines IPC Examples

### Commands (`Electron Main -> Python stdin`)
```json
{"id":"ui-cmd-1","command":"connect","payload":{"host":"127.0.0.1","port":5050,"client_id":"client-a","mode":"secure","algorithm":"ml-kem-768","downloads_dir":"downloads/client-a"}}
{"id":"ui-send-1","command":"send_message","payload":{"text":"Merhaba Client B"}}
{"id":"ui-file-1","command":"send_file","payload":{"path":"C:\\lab\\sample.pdf"}}
{"id":"ui-cmd-2","command":"run_aes_test","payload":{"plaintext_hex":"00112233445566778899aabbccddeeff","key_hex":"000102030405060708090a0b0c0d0e0f"}}
{"id":"ui-cmd-3","command":"disconnect","payload":{}}
```

### Events (`Python stdout -> Electron Main`)
```json
{"event":"connected","timestamp_utc":"2026-12-11T14:00:01.120000+00:00","payload":{"client_id":"client-a","mode":"secure","algorithm":"ml-kem-768","server_fingerprint":"<64-hex>","metrics":{"key_generation_ms":0.21,"key_exchange_ms":3.42,"bytes_sent":1218,"bytes_received":1542,"network_bytes":2760}},"command_id":"ui-cmd-1"}
{"event":"status","timestamp_utc":"2026-12-11T14:00:01.121000+00:00","payload":{"connected":true,"client_id":"client-a","mode":"secure","algorithm":"ml-kem-768","server_fingerprint":"<64-hex>","session_established":true},"command_id":"ui-cmd-1"}
{"event":"ack","timestamp_utc":"2026-12-11T14:00:02.010000+00:00","payload":{"message_type":"ack","message_id":"<32-hex>","ack_stage":"server_received"}}
{"event":"ack","timestamp_utc":"2026-12-11T14:00:02.018000+00:00","payload":{"message_type":"ack","message_id":"<32-hex>","ack_stage":"receiver_delivered","receiver_id":"client-b"}}
{"event":"file_progress","timestamp_utc":"2026-12-11T14:00:05.100000+00:00","payload":{"direction":"receive","file_id":"<32-hex>","file_name":"sample.pdf","bytes_processed":12288,"total_bytes":12288,"percent":100.0}}
{"event":"file_received","timestamp_utc":"2026-12-11T14:00:05.112000+00:00","payload":{"sender_id":"client-a","file_id":"<32-hex>","file_name":"sample.pdf","saved_path":"downloads/client-b/1a2b3c4d_sample.pdf","sha256":"<64-hex>","file_size":12288,"encrypted":true}}
```

---

## 5. Known Boundaries & Week 2 Handover Notes

- **Chat Screen Clarity**: Per architecture rules, raw benchmark tables and manual AES test panels were deliberately kept out of the main Telegram chat view; `cryptologyBridge.runBenchmark()` and `cryptologyBridge.runAesTest()` are already wired in `preload.js` and tested over live IPC for Week 2 benchmark reporting (`results/`).
- **AWS SSH & Security Group Handover**:
  - Append partner's SSH public key (`~/.ssh/id_ed25519.pub`) to `/home/ubuntu/.ssh/authorized_keys` on EC2; **never transfer personal `.pem` private keys**.
  - Update `/32` inbound rules on TCP `22` and `5050` whenever workstation public IPs change, and **stop** the EC2 instance after each test/capture session.
- **EXE Packaging**: Deferred until all Week 2 mandatory benchmarks, Wireshark `.pcapng` captures, and technical report sections are finalized.
