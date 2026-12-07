#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/cryptology}"
SERVICE_USER="${SERVICE_USER:-ubuntu}"
PYTHON_BIN="${PYTHON_BIN:-python3}"

if [[ ! -d "$APP_DIR" ]]; then
  echo "Error: APP_DIR ($APP_DIR) does not exist. Clone the repo there first." >&2
  exit 1
fi

if ! "$PYTHON_BIN" -m venv --help >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y python3-venv python3-pip
fi

cd "$APP_DIR"

if [[ ! -d ".venv" ]]; then
  "$PYTHON_BIN" -m venv .venv
fi

.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

sudo cp "$APP_DIR/infra/cryptology.service" /etc/systemd/system/cryptology.service
sudo systemctl daemon-reload
sudo systemctl enable cryptology.service
sudo systemctl restart cryptology.service
sudo systemctl status cryptology.service --no-pager
