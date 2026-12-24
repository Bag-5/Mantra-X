#!/usr/bin/env bash
# Freeze the Mantra-X backend with PyInstaller (Linux / macOS).
# Output: packaging/dist/mantra-x-api/ (gitignored build artefact).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-$ROOT/.venv/bin/python}"
[ -x "$PY" ] || { echo "venv python not found at $PY (set PYTHON=...)"; exit 1; }

"$PY" -m pip install --quiet pyinstaller
"$PY" -m PyInstaller --noconfirm --clean --onedir --name mantra-x-api \
    --distpath "$ROOT/packaging/dist" --workpath "$ROOT/packaging/build" \
    --specpath "$ROOT/packaging" \
    --add-data "$ROOT/models:models" \
    --add-data "$ROOT/static:static" \
    --collect-submodules app \
    --collect-all sklearn \
    "$ROOT/packaging/run_service.py"
echo "Frozen backend: $ROOT/packaging/dist/mantra-x-api/mantra-x-api"
