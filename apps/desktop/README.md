# Desktop shell (Tauri)

A thin Tauri frame around the same SPA bundle `apps/web` ships to the browser, plus a
sidecar process running the FastAPI backend (`local` profile) on loopback:

```
tauri app
 ├── webview  → apps/web build output (identical bundle as the web deployment)
 └── sidecar  → PyInstaller-frozen `victoria-api`, spawned on an OS-assigned ephemeral port
```

This builds real, installable bundles today — a `.app`/`.dmg` on macOS, an `.msi`/`.exe`
(NSIS) on Windows, and a `.deb`/`.rpm`/AppImage on Linux — via `tauri build`.

## For end users: download and install

Grab the installer for your OS from the project's [Releases page](../../../releases) (each
tagged `desktop-v*` push publishes one build per platform via
[`.github/workflows/desktop-release.yml`](../../.github/workflows/desktop-release.yml)).

**These builds are not code-signed or notarized** — that requires a paid Apple Developer
certificate and a Microsoft Authenticode certificate this project does not have. Your OS
will warn you on first launch; here's how to proceed anyway:

- **macOS:** Gatekeeper will say the app "cannot be opened because the developer cannot be
  verified." Right-click (or Control-click) the app → **Open** → **Open** in the dialog
  that follows. This is a one-time step per install.
- **Windows:** SmartScreen will show "Windows protected your PC." Click **More info** →
  **Run anyway**.
- **Linux:** the AppImage needs the executable bit (`chmod +x OSINT-Victoria_*.AppImage`)
  before it will run; the `.deb`/`.rpm` install normally through your package manager.

The app needs no login by default and talks to no cloud service — see the root
[README](../../README.md) for what the local profile does and does not do.

## Building it yourself

Requirements: Node 20+, Rust (`cargo`/`rustc`), and the platform's native bundler
prerequisites — Xcode command line tools on macOS, the WebView2 runtime + MSVC build
tools on Windows, `libwebkit2gtk-4.1-dev` and friends on Linux (see the CI workflow for
the exact `apt` list).

```bash
# from the repo root
npm install

# 1. Build the FastAPI backend into the sidecar binary Tauri bundles. This produces
#    apps/desktop/src-tauri/binaries/victoria-api-<target-triple>[.exe].
apps/api/build_sidecar.sh

# 2. Build the web bundle + the desktop app. `tauri build` runs `build:web` itself via
#    its beforeBuildCommand, so step 2 alone is enough once the sidecar exists.
cd apps/desktop
npx tauri build
```

Output lands in `apps/desktop/src-tauri/target/release/bundle/`. For fast iteration
without a full release build, `npm run tauri:dev` runs against the Vite dev server —
build the sidecar once first so there's a binary for it to spawn.

## Design decisions, load-bearing for security

- **Sidecar port is ephemeral and bound to loopback only** (`127.0.0.1`, never `0.0.0.0`),
  reserved in Rust and passed to the sidecar via `VICTORIA_API_PORT` — never a fixed port,
  which any other local process could squat on or probe ahead of us.
- **CSP and the IPC allowlist stay deny-by-default** (`src-tauri/capabilities/default.json`,
  `tauri.conf.json`'s `app.security.csp`). The reason for choosing Tauri over Electron is
  the smaller attack surface; a permissive allowlist would spend it.
- **Refresh tokens live in the OS keychain** (Keychain / Credential Manager / Secret
  Service via the `keyring` crate, exposed to the webview only through the narrow
  `keyring_get`/`keyring_set`/`keyring_delete` commands in `src-tauri/src/lib.rs`) — never
  `localStorage` or a plain file.
- **The webview never gets shell-execute permission.** The sidecar is spawned from Rust
  at startup, not invoked over the frontend's IPC channel.

## Known gaps

- **No code signing or notarization.** See the end-user instructions above for the
  Gatekeeper/SmartScreen workaround this implies. Adding real signing needs this repo's
  owner to provision an Apple Developer ID certificate + Apple notarization credentials
  and a Windows Authenticode certificate as GitHub Actions secrets, then wiring
  `tauri-apps/tauri-action`'s signing inputs — the workflow is structured so that's an
  additive change, not a rewrite.
- **Orphaned sidecar on some quit paths.** `on_window_event`'s `Destroyed` handler kills
  the sidecar when the main window closes; quitting the whole app via the OS app-switcher
  (Cmd+Q on macOS) has been observed to occasionally leave the sidecar process running.
  Not yet root-caused — low severity (the sidecar is a stateless loopback-only process
  that exits on next reboot / can be killed by hand), but worth fixing before a 1.0.
- **Windows and Linux builds are untested on real hardware** — only the CI matrix and
  the macOS build (verified locally: real `tauri build`, launched `.app`, confirmed the
  sidecar spawns on loopback and answers `/health`) have been exercised. The Windows/
  Linux legs use the same PyInstaller spec and Tauri config, but PyInstaller in
  particular is a common source of OS-specific missing-import surprises — expect to
  debug the first CI run on each new platform.
