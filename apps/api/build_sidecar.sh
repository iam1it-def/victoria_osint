#!/usr/bin/env bash
# Builds the FastAPI backend into a single-file PyInstaller binary and drops it into
# apps/desktop/src-tauri/binaries/ under the name Tauri's `externalBin` convention
# expects: victoria-api-<rust-target-triple>[.exe].
#
# Usage: apps/api/build_sidecar.sh [target-triple]
#   target-triple defaults to the host's own triple (via `rustc -vV`), which is what
#   you want for a local `tauri dev`/`tauri build`. CI passes it explicitly per matrix
#   leg since it cross-builds nothing here — the sidecar is compiled natively on each
#   platform in the build matrix (see .github/workflows/desktop-release.yml).
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

TARGET_TRIPLE="${1:-$(rustc -vV | sed -n 's/^host: //p')}"
if [ -z "$TARGET_TRIPLE" ]; then
  echo "error: could not determine a target triple; pass one explicitly" >&2
  exit 1
fi

if [ ! -d .venv ]; then
  uv venv
fi
uv pip install -e . >/dev/null
uv pip install pyinstaller >/dev/null

rm -rf build dist
uv run pyinstaller victoria-api.spec --noconfirm

DEST_DIR="../desktop/src-tauri/binaries"
mkdir -p "$DEST_DIR"

if [ -f dist/victoria-api.exe ]; then
  cp dist/victoria-api.exe "$DEST_DIR/victoria-api-${TARGET_TRIPLE}.exe"
  echo "wrote $DEST_DIR/victoria-api-${TARGET_TRIPLE}.exe"
else
  cp dist/victoria-api "$DEST_DIR/victoria-api-${TARGET_TRIPLE}"
  chmod +x "$DEST_DIR/victoria-api-${TARGET_TRIPLE}"
  echo "wrote $DEST_DIR/victoria-api-${TARGET_TRIPLE}"
fi
