#!/usr/bin/env bash
# Remove the Mantra-X systemd user service. Data in the data dir is preserved.
set -euo pipefail
systemctl --user disable --now mantra-x.service || true
rm -f "${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user/mantra-x.service"
systemctl --user daemon-reload
echo "Mantra-X service removed. Data preserved under ${XDG_DATA_HOME:-$HOME/.local/share}/mantra-x"
