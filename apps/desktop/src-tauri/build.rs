//! Declares the application commands, so Tauri checks each one against the
//! window's capability, and embeds the frontend.

use std::{env, fs, path::Path};

/// Every command the window may be granted. A command missing here has no
/// permission to grant and is refused.
const COMMANDS: &[&str] = &["app_info"];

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
