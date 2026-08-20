// Prevents an additional console window on Windows in release builds — a GUI app should
// not pop a terminal alongside it.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    osint_victoria_desktop_lib::run()
}
