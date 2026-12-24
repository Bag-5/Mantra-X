#!/usr/bin/env bash
# Install Mantra-X as a per-user systemd service (Linux).
# Backend: packaging/dist/mantra-x-api/mantra-x-api (see packaging/build_backend.sh)
# Data:    ${XDG_DATA_HOME:-~/.local/share}/mantra-x  (.env, data/, logs/)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
EXE_SRC="$ROOT/packaging/dist/mantra-x-api/mantra-x-api"
[ -x "$EXE_SRC" ] || { echo "Frozen backend missing: $EXE_SRC — run packaging/build_backend.sh"; exit 1; }

DATA_DIR="${MANTRAX_DATA_DIR:-${XDG_DATA_HOME:-$HOME/.local/share}/mantra-x}"
mkdir -p "$DATA_DIR/data" "$DATA_DIR/logs"
if [ ! -f "$DATA_DIR/.env" ]; then
  cp "$ROOT/.env.example" "$DATA_DIR/.env"
  echo "Created template config at $DATA_DIR/.env — fill in your API keys, then: systemctl --user restart mantra-x"
fi

UNIT_DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
mkdir -p "$UNIT_DIR"
cat > "$UNIT_DIR/mantra-x.service" <<EOF
[Unit]
Description=Mantra-X hybrid phishing detection service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=$EXE_SRC
WorkingDirectory=$(dirname "$EXE_SRC")
Environment=MANTRAX_DATA_DIR=$DATA_DIR
Restart=always
RestartSec=10
StandardOutput=append:$DATA_DIR/logs/api.log
StandardError=append:$DATA_DIR/logs/api.log

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now mantra-x.service
echo "Mantra-X running at http://localhost:8123 (logs: $DATA_DIR/logs/api.log)"
echo "Tip: enable boot persistence with 'loginctl enable-linger $USER' if not already on."
