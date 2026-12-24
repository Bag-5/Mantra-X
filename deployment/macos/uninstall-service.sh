#!/usr/bin/env bash
# Remove the Mantra-X launchd agent. Data in Application Support is preserved.
set -euo pipefail
PLIST="$HOME/Library/LaunchAgents/com.mantra-x.api.plist"
launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
rm -f "$PLIST"
echo "Mantra-X agent removed. Data preserved in ~/Library/Application Support/Mantra-X"
