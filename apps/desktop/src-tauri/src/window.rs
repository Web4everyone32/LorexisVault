//! The one window: what it may load, and when it locks the vault.

use std::sync::Arc;

use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, RunEvent, Runtime, Url, WebviewWindow, WebviewWindowBuilder};
use tauri::{Error, WindowEvent};

use vault_app::Settings;

use crate::state::Shell;

const LABEL: &str = "main";

/// Create the window from `tauri.conf.json`, which leaves that to this
/// function because these handlers cannot be set there.
pub fn open<R: Runtime>(app: &AppHandle<R>, shell: &Shell) -> tauri::Result<WebviewWindow<R>> {
    let config = app.config().app.windows.first();
    let config = config.ok_or(Error::WindowNotFound)?;
    WebviewWindowBuilder::from_config(app, config)?
        .content_protected(shell.settings().hide_from_capture)
        .on_navigation(|url| is_bundled(url, tauri::is_dev()))
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .on_download(|_, _| false)
        .build()
}

/// Whether a page belongs to the application.
fn is_bundled(url: &Url, development: bool) -> bool {
    let origin = (url.scheme(), url.host_str(), url.port());
    if development && origin == ("http", Some("localhost"), Some(1420)) {
        return true;
    }
    if cfg!(windows) {
        origin == ("http", Some("tauri.localhost"), None)
    } else {
        origin == ("tauri", Some("localhost"), None)
    }
}

/// Apply the screen capture setting to the open window.
pub fn protect<R: Runtime>(window: &WebviewWindow<R>, settings: Settings) {
    // Fails only when the window is already gone.
    let _ = window.set_content_protected(settings.hide_from_capture);
}

pub fn on_event<R: Runtime>(app: &AppHandle<R>, event: &RunEvent) {
    match event {
        RunEvent::WindowEvent { event, .. } => match event {
            // Minimizing sends a different one of these on each platform.
            WindowEvent::Resized(_) | WindowEvent::Focused(_) => lock_if_minimized(app),
            WindowEvent::CloseRequested { .. } => lock(app),
            _ => {}
        },
        RunEvent::Exit => {
            if let Some(shell) = app.try_state::<Arc<Shell>>() {
                shell.shut_down();
            }
        }
        _ => {}
    }
}

/// Lock if the window is minimized and the user asked for that. Call on the
/// main thread, which knows the answer without waiting.
///
/// This works on Windows, macOS and X11 but not on Wayland. There tao takes
/// the answer from the ICONIFIED state of GTK 3, and the xdg-shell protocol
/// has no such state: "There is no way to know if the surface is currently
/// minimized". `is_minimized` then stays false, and only the idle limit locks.
pub fn lock_if_minimized<R: Runtime>(app: &AppHandle<R>) {
    lock_if(app, || {
        app.get_webview_window(LABEL)
            .is_some_and(|window| window.is_minimized().unwrap_or(false))
    });
}

pub(crate) fn lock_if<R: Runtime>(app: &AppHandle<R>, minimized: impl FnOnce() -> bool) {
    let wanted = app
        .try_state::<Arc<Shell>>()
        .is_some_and(|shell| shell.settings().lock_on_minimize && shell.unlocked());
    if wanted && minimized() {
        lock(app);
    }
}

/// Lock away from the main thread, because clearing the clipboard can wait for
/// another program.
fn lock<R: Runtime>(app: &AppHandle<R>) {
    if let Some(shell) = app.try_state::<Arc<Shell>>() {
        let shell = Arc::clone(&shell);
        tauri::async_runtime::spawn_blocking(move || shell.lock());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundled(url: &str, development: bool) -> bool {
        is_bundled(&url.parse().unwrap(), development)
    }

    #[test]
    fn only_bundled_pages_load() {
        let own = if cfg!(windows) {
            "http://tauri.localhost"
        } else {
            "tauri://localhost"
        };
        assert!(bundled(&format!("{own}/index.html"), false));
        for other in [
            "https://example.com/",
            "http://tauri.localhost.example.com/",
            "http://tauri.localhost:8080/",
            "http://example.com/tauri.localhost",
            "http://user@example.com/",
            "file:///C:/Users/someone/page.html",
            "data:text/html,hello",
            "about:blank",
            "javascript:alert(1)",
            "http://localhost:1420/",
        ] {
            assert!(!bundled(other, false), "{other}");
        }
    }

    #[test]
    fn the_development_server_loads_in_development_only() {
        assert!(bundled("http://localhost:1420/", true));
        assert!(!bundled("http://localhost:1420/", false));
        assert!(!bundled("http://localhost:3000/", true));
    }
}
