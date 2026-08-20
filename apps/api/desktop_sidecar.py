"""Entry point for the desktop build's bundled sidecar (PyInstaller target: ``victoria-api``).

Not used by `make dev`/`make api` — those run `uvicorn app.main:app` directly, which is
right for iterating on the API itself. This script exists for exactly one caller, the
Tauri shell (`apps/desktop/src-tauri/src/lib.rs`), which spawns it with `VICTORIA_API_PORT`
set to a port it already reserved. Binding is hardcoded to ``127.0.0.1`` — never
``0.0.0.0`` — because a desktop sidecar with no auth in front of it must not be reachable
from anywhere but this machine's own loopback interface, regardless of what a firewall
does or doesn't block.
"""

from __future__ import annotations

import os

import uvicorn

# A direct import, not uvicorn's `"app.main:app"` string form: PyInstaller's static
# analysis follows real `import` statements to decide what to freeze into the binary, and
# cannot see through a string resolved at runtime — the string form silently produced a
# binary missing the entire `app` package.
from app.main import app as fastapi_app


def main() -> None:
    port = int(os.environ.get("VICTORIA_API_PORT", "0"))
    if port == 0:
        raise SystemExit("VICTORIA_API_PORT must be set by the desktop shell that spawns this")

    uvicorn.run(
        fastapi_app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
    )


if __name__ == "__main__":
    main()
