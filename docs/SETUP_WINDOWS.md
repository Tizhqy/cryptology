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

## 4. Two-Computer / AWS Setup

1. On the server host (second PC or AWS EC2), ensure TCP port `5050` is open in Windows Defender Firewall / AWS Security Group.
2. On Client A and Client B, set `"server_host"` in `config/client-a.json` and `config/client-b.json` (or local copies) to the server's LAN or public IP.
3. Run Client A and Client B pointing at the remote server IP.
