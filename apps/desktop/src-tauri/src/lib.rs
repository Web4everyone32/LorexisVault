//! LorexisVault desktop shell. The window shows the bundled interface and
//! reaches the vault only through the commands in [`commands`]. ADR 0011
//! holds the rules.

mod clipboard;
mod commands;
mod dialogs;
mod state;
mod timers;
mod window;

use std::sync::Arc;

use tauri::{App, AppHandle, Emitter, Manager, Runtime};
use vault_app::{Service, SystemClock};

use clipboard::{Keeper, SystemBoard};
use state::{Notice, Shell};

const LOCKED_EVENT: &str = "session-locked";
const CLIPBOARD_EVENT: &str = "clipboard-clear";

/// The application could not start. The user has been told where possible.
#[derive(Clone, Copy, Debug)]
pub struct StartError;

/// Run the application until its window closes.
///
/// # Errors
///
/// Fails if the platform's window system cannot be reached.
pub fn run() -> Result<(), StartError> {
    // A panic message can quote the data that caused it.
    #[cfg(not(debug_assertions))]
    std::panic::set_hook(Box::new(|_| {}));

    let app = commands::register(tauri::Builder::default())
        // An error returned from here would panic inside Tauri.
        .setup(|app| {
            if start(app).is_err() {
                explain_failure();
                app.handle().exit(1);
            }
            Ok(())
        })
        .build(context())
        .map_err(|_| {
            explain_failure();
            StartError
        })?;
    app.run(|app, event| window::on_event(app, &event));
    Ok(())
}

fn context<R: Runtime>() -> tauri::Context<R> {
    tauri::generate_context!()
}

fn start<R: Runtime>(app: &App<R>) -> tauri::Result<()> {
    let handle = app.handle();
    let config = app.path().app_config_dir()?;
    let emitter = handle.clone();
    let shell = Arc::new(Shell::new(
        Service::new(&config, Box::<SystemClock>::default()),
        Keeper::new(Box::<SystemBoard>::default(), Box::<SystemClock>::default()),
        Box::new(move |notice| emit(&emitter, notice)),
    ));
    app.manage(Arc::clone(&shell));
    window::open(handle, &shell)?;
    timers::start(handle.clone(), shell)?;
    Ok(())
}

fn emit<R: Runtime>(app: &AppHandle<R>, notice: Notice) {
    // Fails only when the window is already gone.
    let _ = match notice {
        Notice::Locked(reason) => app.emit(LOCKED_EVENT, reason),
        Notice::Clipboard(cleared) => app.emit(CLIPBOARD_EVENT, cleared),
    };
}

/// Tell the user in a native message. Linux gets only the exit status, because
/// the GTK message can wait forever when there is no display.
fn explain_failure() {
    #[cfg(any(windows, target_os = "macos"))]
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Error)
        .set_title("LorexisVault")
        .set_description(if cfg!(windows) {
            "LorexisVault could not start. Check that the Microsoft Edge WebView2 Runtime is installed."
        } else {
            "LorexisVault could not start."
        })
        .show();
}
