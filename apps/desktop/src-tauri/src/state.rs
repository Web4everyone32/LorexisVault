//! What the commands, the timer and the window events share.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use vault_app::{
    AppError, ErrorCode, LockReason, PackageInfo, SecretText, Service, SessionPhase, SessionView,
    Settings, VaultRef,
};

use crate::clipboard::{Cleared, Keeper};
use crate::dialogs::vault_ref;

/// Something the interface must hear about without asking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notice {
    Locked(LockReason),
    /// How clearing the clipboard after its limit went. A failure is reported
    /// once and retried until it ends another way.
    Clipboard(Cleared),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Copied {
    clears_in_seconds: u16,
}

pub struct Shell {
    pub service: Service,
    clipboard: Mutex<Keeper>,
    /// Rises at every lock. A copy that began before one must not finish
    /// after it.
    epoch: AtomicU64,
    /// Counts announced session ends. Held while the service locks, so that
    /// each end is announced by exactly one caller.
    ends: Mutex<u64>,
    /// An idle lock left the clipboard to be cleared.
    clear_wanted: AtomicBool,
    clear_failed: AtomicBool,
    /// The last known settings, readable while the service is busy.
    settings: Mutex<Settings>,
    new_vault: Mutex<Option<PathBuf>>,
    package: Mutex<Option<PathBuf>>,
    dialog_open: AtomicBool,
    notify: Box<dyn Fn(Notice) + Send + Sync>,
}

/// A poisoned lock guards plain values that are valid after any panic.
fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

const NOTHING_CHOSEN: AppError = AppError::new(ErrorCode::NothingChosen);

impl Shell {
    pub fn new(
        service: Service,
        clipboard: Keeper,
        notify: Box<dyn Fn(Notice) + Send + Sync>,
    ) -> Self {
        Self {
            settings: Mutex::new(service.settings()),
            service,
            clipboard: Mutex::new(clipboard),
            epoch: AtomicU64::new(0),
            ends: Mutex::new(0),
            clear_wanted: AtomicBool::new(false),
            clear_failed: AtomicBool::new(false),
            new_vault: Mutex::new(None),
            package: Mutex::new(None),
            dialog_open: AtomicBool::new(false),
            notify,
        }
    }

    pub fn settings(&self) -> Settings {
        *hold(&self.settings)
    }

    pub fn set_settings(&self, settings: Settings) -> Result<Settings, AppError> {
        let stored = self.service.set_settings(settings)?;
        *hold(&self.settings) = stored;
        Ok(stored)
    }

    pub fn unlocked(&self) -> bool {
        self.service.session().phase == SessionPhase::Unlocked
    }

    pub fn require_unlocked(&self) -> Result<(), AppError> {
        if self.unlocked() {
            Ok(())
        } else {
            Err(AppError::new(ErrorCode::Locked))
        }
    }

    // Ending a session.

    /// Lock at the user's request. May wait for the clipboard.
    pub fn lock(&self) {
        self.end(|service| service.lock().then_some(LockReason::User));
        self.drop_copies();
    }

    /// Lock if the idle limit has passed. Never waits for the clipboard, so a
    /// program that blocks the clipboard cannot keep the vault open.
    pub fn poll(&self) {
        if self.end(Service::poll) {
            self.epoch.fetch_add(1, Ordering::SeqCst);
            self.clear_wanted.store(true, Ordering::SeqCst);
        }
    }

    /// End the session through `lock` and tell the interface once if there was
    /// one to end.
    fn end(&self, lock: impl FnOnce(&Service) -> Option<LockReason>) -> bool {
        let reason = {
            let mut ends = hold(&self.ends);
            let reason = lock(&self.service);
            *ends += u64::from(reason.is_some());
            reason
        };
        if let Some(reason) = reason {
            (self.notify)(Notice::Locked(reason));
        }
        reason.is_some()
    }

    fn drop_copies(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        hold(&self.clipboard).clear();
    }

    /// Clear the clipboard when due or after an idle lock. This may wait for
    /// another program, so it has a thread of its own.
    pub fn tend_clipboard(&self) {
        let cleared = {
            let mut clipboard = hold(&self.clipboard);
            if self.clear_wanted.swap(false, Ordering::SeqCst) {
                clipboard.clear()
            } else {
                clipboard.tick()
            }
        };
        let failed = cleared == Cleared::Failed;
        let failed_before = self.clear_failed.swap(failed, Ordering::SeqCst);
        if cleared != Cleared::Nothing && !(failed && failed_before) {
            (self.notify)(Notice::Clipboard(cleared));
        }
    }

    /// Lock and clear the clipboard before the process ends, waiting only a
    /// moment for a clipboard that another program holds.
    pub fn shut_down(self: &Arc<Self>) {
        self.service.lock();
        let shell = Arc::clone(self);
        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            shell.drop_copies();
            for _ in 0..20 {
                if hold(&shell.clipboard).clear() != Cleared::Failed {
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
            let _ = done.send(());
        });
        let _ = finished.recv_timeout(Duration::from_secs(2));
    }

    // Choosing and opening a vault.

    pub fn choose_new_vault(&self, path: PathBuf) -> VaultRef {
        let view = vault_ref(&path);
        *hold(&self.new_vault) = Some(path);
        view
    }

    pub fn create_vault(&self, passphrase: SecretText) -> Result<SessionView, AppError> {
        // The choice stays for another try if the passphrase is refused.
        let path = hold(&self.new_vault).clone().ok_or(NOTHING_CHOSEN)?;
        self.switch(false, |service| service.create_vault(&path, passphrase))?;
        *hold(&self.new_vault) = None;
        self.opened()
    }

    pub fn select_vault(&self, path: &Path) -> Result<SessionView, AppError> {
        self.switch(false, |service| service.select_vault(path))
    }

    pub fn close_vault(&self) -> Result<SessionView, AppError> {
        self.switch(false, Service::close_vault)
    }

    pub fn unlock(&self, passphrase: SecretText) -> Result<SessionView, AppError> {
        self.service.unlock(passphrase)?;
        self.opened()
    }

    /// The session as it is now: it may have been locked again meanwhile, and
    /// the interface has then already been told.
    fn opened(&self) -> Result<SessionView, AppError> {
        let view = self.service.session();
        if view.phase == SessionPhase::Unlocked {
            Ok(view)
        } else {
            Err(AppError::new(ErrorCode::Locked))
        }
    }

    /// Run an operation that replaces or closes the current session. The
    /// interface learns of the change from the result if that is a new
    /// session, and otherwise from an event.
    fn switch<T>(
        &self,
        announce: bool,
        run: impl FnOnce(&Service) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        let (was_unlocked, before) = {
            let ends = hold(&self.ends);
            (self.unlocked(), *ends)
        };
        let result = run(&self.service);
        let after = {
            let mut ends = hold(&self.ends);
            let ended = was_unlocked && !self.unlocked() && *ends == before;
            *ends += u64::from(ended);
            After::new(ended, announce, result.is_ok())
        };
        if after.notify {
            (self.notify)(Notice::Locked(LockReason::User));
        }
        if after.clear {
            self.drop_copies();
        }
        result
    }

    // Recovery packages.

    pub fn choose_package(&self, path: PathBuf) -> VaultRef {
        let view = vault_ref(&path);
        *hold(&self.package) = Some(path);
        view
    }

    pub fn package(&self) -> Result<PathBuf, AppError> {
        hold(&self.package).clone().ok_or(NOTHING_CHOSEN)
    }

    pub fn restore(
        &self,
        package: &Path,
        recovery: SecretText,
        passphrase: SecretText,
        destination: &Path,
    ) -> Result<PackageInfo, AppError> {
        self.switch(true, |service| {
            service.restore_recovery(package, recovery, passphrase, destination)
        })
    }

    // Clipboard.

    /// Copy what `read` returns, unless the session ends in between.
    pub fn copy(
        &self,
        read: impl FnOnce(&Service) -> Result<SecretText, AppError>,
    ) -> Result<Copied, AppError> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let value = read(&self.service)?;
        let seconds = self.settings().clipboard_seconds.0;
        let mut clipboard = hold(&self.clipboard);
        // Locking raises the epoch before it waits for the clipboard, so a
        // copy that passes this check is cleared by that lock.
        if epoch != self.epoch.load(Ordering::SeqCst) {
            return Err(AppError::new(ErrorCode::Locked));
        }
        clipboard
            .copy(value.expose(), Duration::from_secs(seconds.into()))
            .map_err(|_| AppError::new(ErrorCode::Clipboard))?;
        Ok(Copied {
            clears_in_seconds: seconds,
        })
    }

    pub fn clear_clipboard(&self) -> Result<Cleared, AppError> {
        match hold(&self.clipboard).clear() {
            Cleared::Failed => Err(AppError::new(ErrorCode::Clipboard)),
            cleared => Ok(cleared),
        }
    }

    // Dialogs.

    /// Reserve the one native dialog that may be open.
    pub fn dialog(self: &Arc<Self>) -> Result<DialogTurn, AppError> {
        if self.dialog_open.swap(true, Ordering::SeqCst) {
            return Err(AppError::new(ErrorCode::DialogOpen));
        }
        Ok(DialogTurn(Arc::clone(self)))
    }
}

/// What follows an operation that may have replaced the session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct After {
    notify: bool,
    clear: bool,
}

impl After {
    /// `ended` means that this operation, and nothing else, ended a session.
    const fn new(ended: bool, announce: bool, succeeded: bool) -> Self {
        Self {
            notify: ended && (announce || !succeeded),
            clear: ended || succeeded,
        }
    }
}

/// Held while a native dialog is open.
pub struct DialogTurn(Arc<Shell>);

impl Drop for DialogTurn {
    fn drop(&mut self) {
        self.0.dialog_open.store(false, Ordering::SeqCst);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::clipboard::tests::Fake;

    type Notices = Arc<Mutex<Vec<Notice>>>;

    /// A directory that does not exist yet, unique to this test.
    pub(crate) fn scratch(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("lorexis-desktop-{}-{name}", std::process::id()))
    }

    fn shell(name: &str) -> (Arc<Shell>, Fake, Notices) {
        let fake = Fake::default();
        let notices = Notices::default();
        let sink = Arc::clone(&notices);
        let shell = Shell::new(
            Service::new(&scratch(name), Box::new(fake.clone())),
            fake.keeper(),
            Box::new(move |notice| sink.lock().unwrap().push(notice)),
        );
        (Arc::new(shell), fake, notices)
    }

    fn secret(text: &str) -> SecretText {
        SecretText::new(Zeroizing::new(text.to_owned()))
    }

    #[test]
    fn a_session_end_is_announced_once_and_clears_the_clipboard() {
        let (shell, fake, notices) = shell("announce");
        shell.copy(|_| Ok(secret("synthetic"))).unwrap();
        shell.end(|_| Some(LockReason::Idle));
        shell.end(|_| None);
        // No vault is open, so these end nothing.
        shell.poll();
        shell.lock();
        assert!(fake.with(|state| state.text.is_none()));
        assert_eq!(*notices.lock().unwrap(), [Notice::Locked(LockReason::Idle)]);
    }

    #[test]
    fn the_timer_reports_a_cleared_clipboard() {
        let (shell, fake, notices) = shell("timer");
        let copied = shell.copy(|_| Ok(secret("synthetic"))).unwrap();
        shell.tend_clipboard();
        assert!(notices.lock().unwrap().is_empty());
        fake.with(|state| state.monotonic += u64::from(copied.clears_in_seconds));
        shell.tend_clipboard();
        shell.tend_clipboard();
        assert_eq!(
            *notices.lock().unwrap(),
            [Notice::Clipboard(Cleared::Removed)]
        );
        assert!(fake.with(|state| state.text.is_none()));
    }

    #[test]
    fn a_failed_clear_is_reported_once_and_then_how_it_ended() {
        let (shell, fake, notices) = shell("failed-clear");
        shell.copy(|_| Ok(secret("synthetic"))).unwrap();
        fake.with(|state| {
            state.monotonic += 3600;
            state.refuse = true;
        });
        shell.tend_clipboard();
        shell.tend_clipboard();
        fake.with(|state| state.refuse = false);
        shell.tend_clipboard();
        assert_eq!(
            *notices.lock().unwrap(),
            [
                Notice::Clipboard(Cleared::Failed),
                Notice::Clipboard(Cleared::Removed)
            ]
        );
    }

    #[test]
    fn an_idle_lock_leaves_the_clipboard_to_its_own_thread() {
        let (shell, fake, notices) = shell("idle");
        shell.copy(|_| Ok(secret("synthetic"))).unwrap();
        shell.clear_wanted.store(true, Ordering::SeqCst);
        shell.tend_clipboard();
        assert!(fake.with(|state| state.text.is_none()));
        assert_eq!(
            *notices.lock().unwrap(),
            [Notice::Clipboard(Cleared::Removed)]
        );
    }

    #[test]
    fn a_blocked_clipboard_does_not_stop_the_idle_timer() {
        let (shell, _, notices) = shell("blocked");
        let clipboard = hold(&shell.clipboard);
        let (done, finished) = mpsc::channel();
        let timer = Arc::clone(&shell);
        thread::spawn(move || {
            timer.end(|_| Some(LockReason::Idle));
            timer.poll();
            done.send(()).unwrap();
        });
        finished.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(clipboard);
        assert_eq!(*notices.lock().unwrap(), [Notice::Locked(LockReason::Idle)]);
    }

    #[test]
    fn a_replaced_session_is_announced_only_when_the_result_does_not_show_it() {
        // ended, announce, succeeded => notify, clear
        for (ended, announce, succeeded, notify, clear) in [
            (true, false, true, false, true),
            (true, false, false, true, true),
            (true, true, true, true, true),
            (true, true, false, true, true),
            (false, false, true, false, true),
            (false, true, true, false, true),
            (false, false, false, false, false),
            (false, true, false, false, false),
        ] {
            assert_eq!(
                After::new(ended, announce, succeeded),
                After { notify, clear }
            );
        }
    }

    #[test]
    fn a_copy_that_overlaps_a_lock_is_refused() {
        let (shell, fake, _) = shell("overlap");
        let result = shell.copy(|_| {
            shell.lock();
            Ok(secret("synthetic"))
        });
        assert_eq!(result, Err(AppError::new(ErrorCode::Locked)));
        assert!(fake.with(|state| state.text.is_none()));
    }

    #[test]
    fn a_refused_clipboard_is_an_error() {
        let (shell, fake, _) = shell("refused");
        fake.with(|state| state.refuse = true);
        let refused = Err(AppError::new(ErrorCode::Clipboard));
        assert_eq!(shell.copy(|_| Ok(secret("synthetic"))), refused);
        assert_eq!(
            shell.clear_clipboard(),
            Err(AppError::new(ErrorCode::Clipboard))
        );
        fake.with(|state| state.refuse = false);
        // The refused copy never got there.
        assert_eq!(shell.clear_clipboard(), Ok(Cleared::Replaced));
    }

    #[test]
    fn shutting_down_clears_the_clipboard() {
        let (shell, fake, _) = shell("exit");
        shell.copy(|_| Ok(secret("synthetic"))).unwrap();
        shell.shut_down();
        assert!(fake.with(|state| state.text.is_none()));
    }

    #[test]
    fn shutting_down_does_not_wait_long_for_a_held_clipboard() {
        let (shell, fake, _) = shell("held");
        shell.copy(|_| Ok(secret("synthetic"))).unwrap();
        fake.with(|state| state.refuse = true);
        let start = std::time::Instant::now();
        shell.shut_down();
        assert!(start.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn operations_without_a_choice_say_so() {
        let (shell, _, _) = shell("choice");
        assert_eq!(
            shell.create_vault(secret("synthetic passphrase")),
            Err(NOTHING_CHOSEN)
        );
        assert_eq!(shell.package(), Err(NOTHING_CHOSEN));
        shell.choose_package(PathBuf::from("a.lvrecovery"));
        assert_eq!(shell.package(), Ok(PathBuf::from("a.lvrecovery")));
    }

    #[test]
    fn only_one_dialog_opens_at_a_time() {
        let (shell, _, _) = shell("dialog");
        let turn = shell.dialog().unwrap();
        assert_eq!(
            shell.dialog().err(),
            Some(AppError::new(ErrorCode::DialogOpen))
        );
        drop(turn);
        assert!(shell.dialog().is_ok());
    }
}
