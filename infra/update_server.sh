#!/usr/bin/env bash
# Fast-forward update, dependency sync, systemd restart, and TCP 5050 health check
# for the AWS EC2 Ubuntu 24.04 relay server deployment.
set -euo pipefail

APP_DIR="${APP_DIR:-/opt/cryptology}"
SERVICE_NAME="${SERVICE_NAME:-cryptology.service}"
EXPECTED_PORT="${EXPECTED_PORT:-5050}"

if [[ ! -d "$APP_DIR/.git" ]]; then
  echo "Error: Git repository not found at $APP_DIR" >&2
  exit 1
fi

cd "$APP_DIR"

echo "[1/5] Pulling latest commits (fast-forward only)..."
git fetch --all --prune
git pull --ff-only

if [[ ! -x "$APP_DIR/.venv/bin/python" ]]; then
  echo "Error: Virtual environment missing at $APP_DIR/.venv. Run infra/deploy.sh first." >&2
  exit 1
fi

echo "[2/5] Syncing Python dependencies from requirements.txt..."
"$APP_DIR/.venv/bin/python" -m pip install -r requirements.txt

echo "[3/5] Reloading systemd unit and restarting $SERVICE_NAME..."
sudo cp "$APP_DIR/infra/cryptology.service" "/etc/systemd/system/$SERVICE_NAME"
sudo systemctl daemon-reload
sudo systemctl restart "$SERVICE_NAME"

echo "[4/5] Verifying systemd service status..."
sleep 1
sudo systemctl is-active --quiet "$SERVICE_NAME"
sudo systemctl status "$SERVICE_NAME" --no-pager -n 12

echo "[5/5] Verifying TCP listener on 0.0.0.0:$EXPECTED_PORT..."
if command -v ss >/dev/null 2>&1; then
  ss -lntp | grep -E ":${EXPECTED_PORT}\b" || {
    echo "Warning: Port $EXPECTED_PORT not yet visible in ss output. Check journalctl -u $SERVICE_NAME" >&2
    exit 1
  }
fi

echo "Update and health check completed successfully."
