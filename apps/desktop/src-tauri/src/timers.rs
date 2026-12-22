//! Background threads that lock when idle and clear the clipboard.
//!
//! They are separate because the clipboard can wait for another program, and
//! automatic locking must not.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use tauri::{AppHandle, Runtime};

use crate::state::Shell;
use crate::window;

const INTERVAL: Duration = Duration::from_secs(1);

pub fn start<R: Runtime>(app: AppHandle<R>, shell: Arc<Shell>) -> std::io::Result<()> {
    let tended = Arc::clone(&shell);
    every_second("clipboard", move || tended.tend_clipboard())?;
    every_second("auto-lock", move || {
        shell.poll();
        if shell.settings().lock_on_minimize {
            // Asked on the main thread without waiting for it, so a busy
            // window cannot delay the next round.
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || window::lock_if_minimized(&handle));
        }
    })
}

fn every_second(name: &str, run: impl Fn() + Send + 'static) -> std::io::Result<()> {
    thread::Builder::new()
        .name(name.into())
        .spawn(move || {
            loop {
                thread::sleep(INTERVAL);
                // The thread must survive a defect in one round.
                let _ = catch_unwind(AssertUnwindSafe(&run));
            }
        })
        .map(drop)
}
