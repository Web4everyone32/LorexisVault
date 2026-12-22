//! Desktop entry point.

// Do not open a console window next to the application on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    lorexis_desktop::run();
}
