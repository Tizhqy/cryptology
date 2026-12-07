# AWS EC2 Server Setup & Deployment Guide

This guide covers running the relay server on an Ubuntu EC2 instance as the remote second computer for two-machine demos and Wireshark captures.

## 1. EC2 Instance & Security Group

- **OS**: Ubuntu Server 24.04 LTS (or 22.04 LTS), `t3.micro` / `t2.micro`.
- **Inbound Security Group Rules**:
  - `TCP 22 (SSH)`: Source = **My IP** only.
  - `TCP 5050 (Custom TCP)`: Source = client IP(s) during lab testing (remove or restrict when idle).
- Keep your `.pem` SSH key strictly outside the repository (e.g., `~/.ssh/cryptology-key.pem`). Never commit `.pem` or `.key` files.

## 2. Automated Deployment (`infra/deploy.sh`)

SSH into the EC2 instance:

```bash
ssh -i ~/.ssh/cryptology-key.pem ubuntu@SERVER_IP
```

Clone the repository to `/opt/cryptology` (or pull latest `master`) and run `infra/deploy.sh`:

```bash
sudo mkdir -p /opt/cryptology
sudo chown ubuntu:ubuntu /opt/cryptology
git clone https://github.com/Tizhqy/cryptology.git /opt/cryptology
cd /opt/cryptology
sudo bash infra/deploy.sh
```

`infra/deploy.sh` performs:
1. Installs `python3-venv` and `python3-pip` if missing.
2. Creates `/opt/cryptology/.venv` and installs `requirements.txt`.
3. Installs `/etc/systemd/system/cryptology.service` and enables it.
4. Starts/restarts `cryptology.service` in `--non-interactive` mode.

## 3. Switching Mode / Algorithm on AWS

Edit `/etc/default/cryptology` (or override environment variables in the systemd unit):

```bash
echo 'CRYPTOLOGY_MODE=secure' | sudo tee /etc/default/cryptology
echo 'CRYPTOLOGY_KEY_EXCHANGE=dh-2048' | sudo tee -a /etc/default/cryptology
sudo systemctl restart cryptology
```

Check status and logs (including the server's Ed25519 identity fingerprint):

```bash
sudo systemctl status cryptology
sudo journalctl -u cryptology -f
```

## 4. Capturing Packets on AWS

Install `wireshark-common` (`dumpcap`) if not present:

```bash
sudo apt-get update && sudo apt-get install -y tshark
sudo dumpcap -i any -f "tcp port 5050" -w /tmp/server_secure_dh.pcapng
```

Download the capture back to Windows PowerShell using `scp`:

```powershell
scp -i "$HOME\.ssh\cryptology-key.pem" ubuntu@SERVER_IP:/tmp/server_secure_dh.pcapng .\captures\dh\server_secure_dh.pcapng
```

## 5. Teardown & Cost Control

After finishing tests and downloading `.pcapng` captures:
- Stop the instance in AWS Console (or terminate if no longer needed) so compute/public-IPv4 charges do not accumulate.
- Remove temporary captures from `/tmp/` on the server if desired.
