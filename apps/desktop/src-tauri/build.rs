//! Declares the application commands, so Tauri checks each one against the
//! window's capability, and embeds the frontend.

use std::{env, fs, path::Path};

/// Every command the window may be granted. A command missing here has no
/// permission to grant and is refused.
const COMMANDS: &[&str] = &[
    "app_info",
    "session_get",
    "vault_choose_new",
    "vault_create",
    "vault_open",
    "vault_close",
    "session_unlock",
    "session_lock",
    "session_touch",
    "entry_list",
    "vault_overview",
    "entry_get",
    "entry_reveal",
    "entry_copy",
    "entry_save",
    "entry_set_favorite",
    "entry_trash",
    "entry_untrash",
    "entry_purge",
    "entry_clear_history",
    "trash_empty",
    "password_generate",
    "password_copy",
    "clipboard_clear",
    "vault_change_passphrase",
    "vault_rotate_key",
    "vault_back_up",
    "recovery_export",
    "recovery_choose",
    "recovery_verify",
    "recovery_restore",
    "settings_get",
    "settings_set",
];

const PLACEHOLDER: &str = "<!doctype html><title>LorexisVault</title>\
<p>The interface has not been built. Run npm run build in apps/desktop.</p>";

fn main() {
    let index = Path::new("../dist/index.html");
    // Lets `cargo test` and `cargo clippy` run without Node.js. A release
    // build without the real interface fails instead.
    if !index.exists() && env::var("PROFILE").as_deref() == Ok("debug") {
        fs::create_dir_all("../dist").expect("create the placeholder directory");
        fs::write(index, PLACEHOLDER).expect("write the placeholder page");
    }
    assert!(
        index.exists(),
        "build the interface first: npm run build in apps/desktop"
    );
    let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("prepare the Tauri build");
}
