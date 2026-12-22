//! LorexisVault desktop shell. The window shows the bundled interface and
//! reaches the vault only through the commands registered here.

use serde::Serialize;

/// Public facts about this build.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    version: &'static str,
    experimental: bool,
}

#[tauri::command]
fn app_info() -> AppInfo {
    AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        experimental: true,
    }
}

/// Run the application until its window closes.
///
/// # Panics
///
/// Panics if the platform webview cannot be started.
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![app_info])
        .run(tauri::generate_context!())
        .expect("start the desktop application");
}
