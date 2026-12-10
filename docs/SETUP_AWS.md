# AWS EC2 Server Setup & Deployment Guide

This guide covers provisioning, hardening, cost-controlling, and operating the relay server on an AWS EC2 Ubuntu 24.04 instance for two-machine remote testing and Wireshark packet captures.

---

## 1. EC2 Instance Specification

Launch the instance from **AWS Console -> EC2 -> Launch Instance** (recommended low-latency region from Turkey: `eu-central-1` Frankfurt):

| Setting | Recommended Value | Notes |
|---|---|---|
| **AMI / OS** | Ubuntu Server **24.04 LTS (`x86_64`)** | Includes Python 3.12 and systemd out of the box |
| **Instance Type** | `t3.micro` (or Free-Tier eligible `t2.micro`) | Sufficient for TCP relay + `dumpcap` |
| **Root Storage** | **10 GB `gp3`** | SSD volume; do not over-provision |
| **Network** | Public subnet, **Auto-assign Public IPv4 = Enable** | Check AWS Public IPv4 hourly pricing |
| **SSH Key Pair** | Ed25519 or RSA `.pem` (`cryptology-key.pem`) | Store outside repo (`~/.ssh/`); **never commit** |

---

## 2. Strict `/32` Security Group Rules

Never expose port `22` or `5050` to `0.0.0.0/0`. Restrict every inbound rule to explicit `/32` public IPv4 addresses:

| Type | Protocol | Port | Source CIDR | Purpose |
|---|---|---|---|---|
| **SSH** | TCP | `22` | `<ADMIN_PUBLIC_IP>/32` | Server administration & `scp` capture download |
| **Custom TCP** | TCP | `5050` | `<CLIENT_A_PUBLIC_IP>/32` | Allow Client A workstation |
| **Custom TCP** | TCP | `5050` | `<CLIENT_B_PUBLIC_IP>/32` | Allow Client B workstation |

> **Security & Lab Policy**:
> - If a teammate's home ISP rotates their public IPv4, update their `/32` rule in the Security Group before testing.
> - **Never share personal `.pem` private keys**. For partner handover (Day 7), append the partner's own SSH public key (`ssh-ed25519 AAAA...`) to `/home/ubuntu/.ssh/authorized_keys`.
> - Run `insecure` mode **only** over `/32`-allowlisted test connections and strictly with synthetic test text/PDFs.

---

## 3. AWS Budget Alarm & Cost Hygiene

Set up a billing alarm **before** leaving the instance running:

1. Open **AWS Console -> Billing and Cost Management -> Budgets -> Create budget**.
2. Create both a **Zero-Spend Budget** (alerts on first `$0.01` charge outside Free Tier) and a **Monthly Cost Budget** (e.g., `$3.00` threshold at `50%`, `80%`, `100%` actual/forecasted spend) sending email alerts to team members.
3. **Important**: AWS Budget alarms only notify — they **do not automatically stop** EC2 instances or release paid Public IPv4 addresses. Stop the instance whenever active testing ends.

---

## 4. Initial Provisioning (`infra/deploy.sh`)

Lock down local key permissions and connect over SSH:

```bash
chmod 400 ~/.ssh/cryptology-key.pem
ssh -i ~/.ssh/cryptology-key.pem ubuntu@SERVER_IP
```

Install system packages, clone the repository to `/opt/cryptology`, and run `infra/deploy.sh`:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git tshark tcpdump
sudo mkdir -p /opt/cryptology
sudo chown ubuntu:ubuntu /opt/cryptology
git clone https://github.com/Tizhqy/cryptology.git /opt/cryptology
cd /opt/cryptology
bash infra/deploy.sh
```

`infra/deploy.sh` creates `/opt/cryptology/.venv`, installs pinned dependencies from `requirements.txt`, registers `/etc/systemd/system/cryptology.service` (entry point: `src/server/main.py --config config/server.json --mode ${CRYPTOLOGY_MODE} --key-exchange ${CRYPTOLOGY_KEY_EXCHANGE} --non-interactive`), and starts the service.

---

## 5. Verifying Listener & Client Reachability

On the **Ubuntu EC2 server**, confirm `0.0.0.0:5050` is listening (`config/server.json` sets `"bind_host": "0.0.0.0"`, `"bind_port": 5050`):

```bash
sudo systemctl status cryptology
ss -lntp | grep ':5050'
sudo journalctl -u cryptology -f
```

From **Windows PowerShell** on Client A and Client B, verify TCP port `5050` reachability through the `/32` Security Group:

```powershell
Test-NetConnection -ComputerName SERVER_IP -Port 5050
```
`TcpTestSucceeded : True` confirms firewall and Security Group routing are ready.

---

## 6. Switching Mode / Algorithm & Updating Code (`infra/update_server.sh`)

To switch between `insecure` baseline and `secure` key-exchange methods (`rsa-oaep`, `dh-2048`, `ecdh`, `ml-kem-768`):

```bash
sudo tee /etc/default/cryptology >/dev/null <<'EOF'
CRYPTOLOGY_MODE=secure
CRYPTOLOGY_KEY_EXCHANGE=ml-kem-768
EOF
sudo systemctl restart cryptology
sudo journalctl -u cryptology -n 20 --no-pager
```

To pull new merged commits cleanly without manual steps, run `infra/update_server.sh`:

```bash
cd /opt/cryptology
bash infra/update_server.sh
```
This runs `git pull --ff-only`, updates `.venv` packages, reloads `systemd`, restarts `cryptology.service`, and checks `ss -lntp` on port `5050`.

---

## 7. Capturing Packets on AWS & Teardown

Capture TCP 5050 traffic on the server interface:

```bash
sudo dumpcap -i any -f "tcp port 5050" -w /tmp/server_capture.pcapng
```

Download the capture to Windows PowerShell via `scp`:

```powershell
scp -i "$HOME\.ssh\cryptology-key.pem" ubuntu@SERVER_IP:/tmp/server_capture.pcapng .\captures\
```

When finished:
- Remove temporary captures (`rm -f /tmp/server_capture.pcapng`).
- **Stop** (or **Terminate** after final demo) the EC2 instance in AWS Console to halt compute and Public IPv4 charges.
