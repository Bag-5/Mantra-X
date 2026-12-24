#!/usr/bin/env bash
# Install Mantra-X as a per-user launchd agent (macOS).
# Backend: packaging/dist/mantra-x-api/mantra-x-api (see packaging/build_backend.sh)
# Data:    ~/Library/Application Support/Mantra-X  (.env, data/, logs/)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
EXE_SRC="$ROOT/packaging/dist/mantra-x-api/mantra-x-api"
[ -x "$EXE_SRC" ] || { echo "Frozen backend missing: $EXE_SRC — run packaging/build_backend.sh"; exit 1; }

DATA_DIR="${MANTRAX_DATA_DIR:-$HOME/Library/Application Support/Mantra-X}"
mkdir -p "$DATA_DIR/data" "$DATA_DIR/logs"
if [ ! -f "$DATA_DIR/.env" ]; then
  cp "$ROOT/.env.example" "$DATA_DIR/.env"
  echo "Created template config at $DATA_DIR/.env — fill in your API keys, then reload the agent."
fi

PLIST="$HOME/Library/LaunchAgents/com.mantra-x.api.plist"
mkdir -p "$(dirname "$PLIST")"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.mantra-x.api</string>
  <key>ProgramArguments</key>
  <array><string>$EXE_SRC</string></array>
  <key>WorkingDirectory</key><string>$(dirname "$EXE_SRC")</string>
  <key>EnvironmentVariables</key>
  <dict><key>MANTRAX_DATA_DIR</key><string>$DATA_DIR</string></dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>$DATA_DIR/logs/api.log</string>
  <key>StandardErrorPath</key><string>$DATA_DIR/logs/api.log</string>
</dict>
</plist>
EOF

launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "Mantra-X running at http://localhost:8123 (logs: $DATA_DIR/logs/api.log)"
