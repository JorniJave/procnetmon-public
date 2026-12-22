#!/usr/bin/env bash
# Run ON the VPS as your deploy user (or root for nginx). Idempotent-ish setup.
set -euo pipefail
APP=/opt/pnm-telemetry
DATA=/var/www/html/procnetmon-data
WEB=/var/www/html/procnetmon
PY=python3

sudo mkdir -p "$APP" "$DATA"
sudo chown -R pnm:pnm "$APP" "$DATA"

# Expect repo files already copied into $APP
cd "$APP"
$PY -m venv .venv
. .venv/bin/activate
pip install -U pip
pip install -r requirements.txt

if [[ ! -f "$DATA/.env" ]]; then
  cp config.example.env "$DATA/.env"
  # Align secret with electron/telemetry.cjs
  sed -i 's/^PNM_TELEMETRY_SECRET=.*/PNM_TELEMETRY_SECRET=change-me-long-random-hex/' "$DATA/.env"
  # Generate admin password if still default
  PW=$(openssl rand -hex 12)
  sed -i "s/^PNM_ADMIN_PASSWORD=.*/PNM_ADMIN_PASSWORD=$PW/" "$DATA/.env"
  sed -i "s|^PNM_DB=.*|PNM_DB=$DATA/pnm.sqlite3|" "$DATA/.env"
  sed -i "s|^PNM_SETUP_FILE=.*|PNM_SETUP_FILE=$WEB/ProcNetMon-Setup-2.0.0.exe|" "$DATA/.env"
  SS=$(openssl rand -hex 24)
  sed -i "s/^PNM_SESSION_SECRET=.*/PNM_SESSION_SECRET=$SS/" "$DATA/.env"
  echo "ADMIN PASSWORD (save it): $PW"
  echo "ADMIN URL: https://procnetmon.xyz/ops-admin/login"
fi

export PNM_ENV="$DATA/.env"
export PNM_DATA="$DATA"

sudo tee /etc/systemd/system/pnm-telemetry.service >/dev/null <<EOF
[Unit]
Description=ProcNetMon telemetry API
After=network.target

[Service]
Type=simple
User=pnm
WorkingDirectory=$APP
Environment=PNM_ENV=$DATA/.env
Environment=PNM_DATA=$DATA
ExecStart=$APP/.venv/bin/uvicorn app:app --host 127.0.0.1 --port 8767 --workers 1
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now pnm-telemetry.service
sudo systemctl restart pnm-telemetry.service
sudo systemctl status pnm-telemetry.service --no-pager | head -20
echo "If nginx not yet wired, append server/nginx-procnetmon-api.conf into procnetmon.xyz server block and nginx -t && reload"
