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
    println!("cargo:rerun-if-changed={}", index.display());
    if env::var("PROFILE").as_deref() == Ok("debug") {
        // Lets `cargo test` and `cargo clippy` run without Node.js.
        if !index.exists() {
            fs::create_dir_all("../dist").expect("create the placeholder directory");
            fs::write(index, PLACEHOLDER).expect("write the placeholder page");
        }
    } else {
        // Without the `custom-protocol` feature of `tauri`, the window trusts the
        // development server on localhost, where any local program could serve a
        // false interface and receive the passphrase. The Tauri CLI sets the
        // feature on `tauri` itself, so ask Tauri and not this crate's features.
        assert!(
            !tauri_build::is_dev(),
            "this release build would load its interface from the development server; \
             use `npm run tauri -- build` in apps/desktop"
        );
        let page = fs::read_to_string(index).unwrap_or_default();
        assert!(
            !page.is_empty() && page != PLACEHOLDER,
            "the interface has not been built; use `npm run tauri -- build` in apps/desktop"
        );
    }
    let manifest = tauri_build::AppManifest::new().commands(COMMANDS);
    tauri_build::try_build(tauri_build::Attributes::new().app_manifest(manifest))
        .expect("prepare the Tauri build");
}
