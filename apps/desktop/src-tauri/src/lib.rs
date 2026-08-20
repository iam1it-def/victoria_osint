//! OSINT Victoria desktop shell.
//!
//! Two responsibilities, both security-load-bearing:
//!
//! 1. **Own the sidecar's lifecycle.** The FastAPI backend (local profile) runs as a
//!    bundled sidecar process, bound to an OS-assigned ephemeral port on loopback only —
//!    never a fixed port, which any other local process could squat on or probe ahead of
//!    us. The sidecar is spawned from Rust at startup, not invoked via the frontend's IPC
//!    channel, so the webview is never granted shell-execute permission at all.
//! 2. **Own the refresh token's storage.** `keyring_get`/`keyring_set`/`keyring_delete`
//!    are the only credential-adjacent surface exposed to the webview, and they proxy to
//!    the OS's own credential store (Keychain / Credential Manager / Secret Service) via
//!    the `keyring` crate — the token is never written to `localStorage` or a plain file
//!    on any platform this ships to.

use std::net::TcpListener;
use std::sync::Mutex;
use std::time::Duration;

use tauri::{Manager, State};
use tauri_plugin_shell::process::{CommandChild, CommandEvent};
use tauri_plugin_shell::ShellExt;

/// One row of the OS credential store, scoped by service name (never a raw email or
/// token in the service string itself, so a keychain listing doesn't leak identities).
const KEYRING_SERVICE: &str = "com.victoria.desktop";

struct SidecarPort(u16);
struct SidecarHandle(Mutex<Option<CommandChild>>);

/// Reserve a free loopback port by binding then immediately releasing it.
///
/// There is a small window between release and the sidecar's own bind where another
/// process could in principle claim the same port — an accepted, documented residual
/// risk for a single-user desktop app talking to itself over loopback, the same category
/// of tradeoff the backend's own egress layer already accepts for its redirect-following
/// (see `apps/api/app/services/egress.py`). Closing it fully would mean the sidecar
/// reporting its own bound port back over its stdout instead of being told one in
/// advance — more robust, more moving parts; not worth it for what this protects here.
fn reserve_ephemeral_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("failed to reserve a loopback port");
    listener.local_addr().expect("listener has no local addr").port()
}

async fn wait_for_health(port: u16) {
    let url = format!("http://127.0.0.1:{port}/health");
    let client = reqwest::Client::new();
    for _ in 0..100 {
        // ~20s at 200ms/attempt — generous for a cold SQLite bootstrap on first launch.
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    eprintln!("sidecar did not become healthy within the startup deadline");
}

#[tauri::command]
fn get_api_port(port: State<SidecarPort>) -> u16 {
    port.0
}

#[tauri::command]
fn keyring_set(account: String, secret: String) -> Result<(), String> {
    keyring::Entry::new(KEYRING_SERVICE, &account)
        .and_then(|entry| entry.set_password(&secret))
        .map_err(|e| e.to_string())
}

#[tauri::command]
fn keyring_get(account: String) -> Result<Option<String>, String> {
    match keyring::Entry::new(KEYRING_SERVICE, &account) {
        Ok(entry) => match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(e.to_string()),
        },
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn keyring_delete(account: String) -> Result<(), String> {
    match keyring::Entry::new(KEYRING_SERVICE, &account) {
        Ok(entry) => match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(e.to_string()),
        },
        Err(e) => Err(e.to_string()),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(SidecarHandle(Mutex::new(None)))
        .invoke_handler(tauri::generate_handler![
            get_api_port,
            keyring_set,
            keyring_get,
            keyring_delete
        ])
        .setup(|app| {
            let port = reserve_ephemeral_port();
            app.manage(SidecarPort(port));

            let shell = app.shell();
            let (mut rx, child) = shell
                .sidecar("victoria-api")
                .expect("victoria-api sidecar binary not found in the bundle")
                .env("VICTORIA_PROFILE", "local")
                .env("VICTORIA_API_PORT", port.to_string())
                .spawn()
                .expect("failed to spawn the victoria-api sidecar");

            app.state::<SidecarHandle>().0.lock().unwrap().replace(child);

            // One task drains the sidecar's single event stream — stderr goes to this
            // shell's log (a silently-dead backend with a webview stuck on a loading
            // spinner would otherwise be the single worst failure mode this app has),
            // and a `Terminated` event tells the webview its backend is gone.
            let handle_for_events = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                while let Some(event) = rx.recv().await {
                    match event {
                        CommandEvent::Stderr(line) => {
                            eprintln!("[victoria-api] {}", String::from_utf8_lossy(&line));
                        }
                        CommandEvent::Terminated(_) => {
                            if let Some(window) = handle_for_events.get_webview_window("main") {
                                let _ = window
                                    .eval("window.dispatchEvent(new Event('victoria-api-crashed'));");
                            }
                            break;
                        }
                        _ => {}
                    }
                }
            });

            let handle_for_ready = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                wait_for_health(port).await;
                if let Some(window) = handle_for_ready.get_webview_window("main") {
                    let _ = window.eval(&format!(
                        "window.__VICTORIA_API_PORT__ = {port}; window.dispatchEvent(new Event('victoria-api-ready'));"
                    ));
                }
            });

            Ok(())
        })
        .on_window_event(|window, event| {
            // Kill the sidecar with the window — this app has no tray/background mode,
            // so an orphaned sidecar bound to a now-forgotten port would just be a leak.
            if matches!(event, tauri::WindowEvent::Destroyed) {
                if let Some(handle) = window.state::<SidecarHandle>().0.lock().unwrap().take() {
                    let _ = handle.kill();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running the OSINT Victoria desktop shell");
}
