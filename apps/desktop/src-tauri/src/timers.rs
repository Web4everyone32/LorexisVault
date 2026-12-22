//! The background thread that locks when idle and clears the clipboard.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use tauri::{AppHandle, Runtime};

use crate::state::Shell;
use crate::window;

const INTERVAL: Duration = Duration::from_secs(1);

pub fn start<R: Runtime>(app: AppHandle<R>, shell: Arc<Shell>) -> std::io::Result<()> {
    thread::Builder::new()
        .name("timers".into())
        .spawn(move || {
            loop {
                thread::sleep(INTERVAL);
                // Automatic locking must survive a defect in one round.
                let _ = catch_unwind(AssertUnwindSafe(|| shell.tick()));
                if shell.settings().lock_on_minimize {
                    // Asked on the main thread without waiting for it, so a
                    // busy window cannot delay the next round.
                    let handle = app.clone();
                    let _ = app.run_on_main_thread(move || window::lock_if_minimized(&handle));
                }
            }
        })
        .map(drop)
}
