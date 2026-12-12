# Windows Setup & Runbook

## 1. Prerequisites

- **Python 3.12** (`py -3.12 --version`)
- **Git for Windows**
- **Wireshark + Npcap** (with loopback capture enabled if testing locally on `127.0.0.1`)
- **Node.js LTS** (needed later for Electron desktop UI)

## 2. Environment Installation

Run in PowerShell from the repository root:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Verify everything passes:

```powershell
python -m pytest -v
```

## 3. Running Locally (Single Machine, 3 Terminals)

### Mode A: Insecure (Plaintext Baseline)

1. Terminal 1 (Server):
```powershell
python src/server/main.py --config config/server.json --mode insecure
```
2. Terminal 2 (Client B):
```powershell
python src/clients/client-app/main.py --config config/client-b.json --mode insecure --downloads downloads-b
```
3. Terminal 3 (Client A):
```powershell
python src/clients/client-app/main.py --config config/client-a.json --mode insecure --downloads downloads-a
```

### Mode B: Secure (`rsa-oaep` or `dh-2048`)

1. Terminal 1 (Server):
```powershell
python src/server/main.py --config config/server.json --mode secure --key-exchange dh-2048
```
Copy the printed `Server Identity Fingerprint (SHA-256): <hex>` if you want strict pinning on the clients.

2. Terminal 2 (Client B):
```powershell
python src/clients/client-app/main.py --config config/client-b.json --mode secure --key-exchange dh-2048 --downloads downloads-b
```
3. Terminal 3 (Client A):
```powershell
python src/clients/client-app/main.py --config config/client-a.json --mode secure --key-exchange dh-2048 --downloads downloads-a
```
*(Optional strict pinning: add `--pinned-fingerprint <64-char-hex>`)*

In Client A, type text and press Enter, or send a PDF with:
```text
/file "C:\path\to\sample.pdf"
```
Type `/quit` to disconnect cleanly.

## 4. Two-Computer / AWS Setup & Automated Smoke Verification

1. On the server host (second PC or AWS EC2), ensure TCP port `5050` is restricted to client `/32` IPs in Windows Defender Firewall / AWS Security Group.
2. Verify TCP reachability from PowerShell:
```powershell
Test-NetConnection -ComputerName SERVER_IP -Port 5050
```
3. Run the automated two-client (`client-a` <-> `client-b`) text + multi-chunk PDF SHA-256 smoke test against the deployed server:
```powershell
# Insecure baseline verification (synthetic data only; requires explicit allow flag on non-loopback IP):
python scripts/verify_remote_server.py --host SERVER_IP --port 5050 --mode insecure --allow-remote-insecure

# Secure mode verification (e.g., ml-kem-768 or rsa-oaep):
python scripts/verify_remote_server.py --host SERVER_IP --port 5050 --mode secure --key-exchange ml-kem-768
```
4. For manual interactive CLI sessions on two separate workstations, set `"server_host"` in `config/client-a.json` and `config/client-b.json` (or local copies) to `SERVER_IP` and run Client A and Client B.

## 5. Electron Desktop UI (Live Python Bridge & Mock Mode)

From `desktop/electron`:
```powershell
cd desktop/electron

# Run all 12 Electron unit, contract, and live Python core smoke tests:
npm test

# Install Electron binary (first time only):
npm install

# Start Electron connected to live Python client_bridge.py (JSON Lines stdin/stdout):
npm start

# Or start Electron in offline Mock Simulator mode:
npm run dev
```
See [docs/HANDOVER_UI_AWS_DAY7.md](./HANDOVER_UI_AWS_DAY7.md) for running two simultaneous Electron windows (`client-a` and `client-b`) against a local or AWS EC2 `RelayServer`.
