//! What the commands, the timer and the window events share.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use serde::Serialize;
use vault_app::{
    AppError, ErrorCode, FieldRef, LockReason, PackageInfo, SecretText, Service, SessionPhase,
    SessionView, Settings, VaultRef,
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
    /// Rises at every lock and unlock. A copy that began before one must not finish
    /// after it.
    epoch: AtomicU64,
    /// Counts announced session ends. Held while the service locks, so that
    /// each end is announced by exactly one caller.
    ends: Mutex<u64>,
    /// An idle lock left the clipboard to be cleared.
    clear_wanted: AtomicBool,
    clear_failed: AtomicBool,
    /// The last known settings, never held during a write.
    settings: Mutex<Settings>,
    /// Held while settings are stored and applied.
    settings_turn: Mutex<()>,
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
            settings_turn: Mutex::new(()),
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

    /// Store new settings and `apply` them. One call finishes before the next
    /// starts, so the last one stored is the one in effect.
    pub fn set_settings(
        &self,
        settings: Settings,
        apply: impl FnOnce(Settings),
    ) -> Result<Settings, AppError> {
        let _turn = hold(&self.settings_turn);
        let stored = self.service.set_settings(settings)?;
        *hold(&self.settings) = stored;
        apply(stored);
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
        let ended = {
            let mut ends = hold(&self.ends);
            let ended = self.service.lock();
            *ends += u64::from(ended);
            ended
        };
        if ended {
            (self.notify)(Notice::Locked(LockReason::User));
        }
        self.drop_copies();
    }

    /// Lock if the idle limit has passed, and take up a lock that the service
    /// made during another call. Never waits for the clipboard, so a
    /// program that blocks the clipboard cannot keep the vault open.
    pub fn poll(&self) {
        self.observe();
    }

    /// Announce a lock that the service made by itself, then return whether a
    /// session is open and the count of ends at that moment.
    fn observe(&self) -> (bool, u64) {
        let (open, ends, reason) = {
            let mut ends = hold(&self.ends);
            let open = self.unlocked();
            let reason = self.service.poll();
            *ends += u64::from(reason.is_some());
            (open && reason.is_none(), *ends, reason)
        };
        if let Some(reason) = reason {
            (self.notify)(Notice::Locked(reason));
            self.epoch.fetch_add(1, Ordering::SeqCst);
            self.clear_wanted.store(true, Ordering::SeqCst);
        }
        (open, ends)
    }

    fn drop_copies(&self) {
        self.epoch.fetch_add(1, Ordering::SeqCst);
        let (cleared, resolved) = {
            let mut clipboard = hold(&self.clipboard);
            let cleared = clipboard.clear();
            let resolved =
                cleared != Cleared::Failed && self.clear_failed.swap(false, Ordering::SeqCst);
            (cleared, resolved)
        };
        // The interface still shows that an earlier attempt failed.
        if resolved {
            (self.notify)(Notice::Clipboard(cleared));
        }
    }

    /// Clear the clipboard when due or after an idle lock. This may wait for
    /// another program, so it has a thread of its own.
    pub fn tend_clipboard(&self) {
        // `clear_failed` changes only while the clipboard is held, so a new copy
        // cannot come between the result and its record.
        let (cleared, failed, failed_before) = {
            let mut clipboard = hold(&self.clipboard);
            let cleared = if self.clear_wanted.swap(false, Ordering::SeqCst) {
                clipboard.clear()
            } else {
                clipboard.tick()
            };
            let failed = cleared == Cleared::Failed;
            let failed_before = self.clear_failed.swap(failed, Ordering::SeqCst);
            (cleared, failed, failed_before)
        };
        if (cleared != Cleared::Nothing || failed_before) && !(failed && failed_before) {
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
        self.switch(Reply::Opened, |service| {
            service.create_vault(&path, passphrase)
        })?;
        *hold(&self.new_vault) = None;
        self.opened()
    }

    pub fn select_vault(&self, path: &Path) -> Result<SessionView, AppError> {
        self.switch(Reply::View, |service| service.select_vault(path))
    }

    pub fn close_vault(&self) -> Result<SessionView, AppError> {
        self.switch(Reply::View, Service::close_vault)
    }

    pub fn unlock(&self, passphrase: SecretText) -> Result<SessionView, AppError> {
        self.switch(Reply::Opened, |service| service.unlock(passphrase))?;
        self.opened()
    }

    /// The session as it is now. It may have been locked again meanwhile. If
    /// that ended a session, the interface has been told or is told at the
    /// next poll.
    fn opened(&self) -> Result<SessionView, AppError> {
        let view = self.service.session();
        if view.phase == SessionPhase::Unlocked {
            Ok(view)
        } else {
            Err(AppError::new(ErrorCode::Locked))
        }
    }

    /// Run an operation that opens, replaces or closes a session, and
    /// announce the end of the session before it if the reply does not show it.
    fn switch<T>(
        &self,
        reply: Reply,
        run: impl FnOnce(&Service) -> Result<T, AppError>,
    ) -> Result<T, AppError> {
        // The service forgets an unreported lock when it selects or opens a
        // vault, so take that up first.
        let (was_unlocked, before) = self.observe();
        let result = run(&self.service);
        let (ended, reason) = {
            let mut ends = hold(&self.ends);
            // The service may have locked during the operation, for a reason
            // of its own that nobody has announced.
            let pending = self.service.poll();
            let replaced = was_unlocked && !self.unlocked() && *ends == before;
            let ended = pending.is_some() || replaced;
            *ends += u64::from(ended);
            let hidden = match reply {
                Reply::View => result.is_err(),
                Reply::Opened | Reply::Other => true,
            };
            let reason = match reply {
                // Creating leaves an open session unless the old one expired
                // meanwhile, and the service then no longer says how.
                Reply::Opened => LockReason::Idle,
                Reply::View | Reply::Other => LockReason::User,
            };
            (ended, pending.or((replaced && hidden).then_some(reason)))
        };
        if let Some(reason) = reason {
            (self.notify)(Notice::Locked(reason));
        }
        if ended || result.is_ok() {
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
        self.switch(Reply::Other, |service| {
            service.restore_recovery(package, recovery, passphrase, destination)
        })
    }

    // Clipboard.

    /// Copy one field of an entry, unless the session ends in between.
    pub fn copy_field(&self, id: &str, field: &FieldRef) -> Result<Copied, AppError> {
        self.copy(true, |service| service.reveal(id, field))
    }

    /// Copy a value that the interface supplied. Needs no session.
    pub fn copy_value(&self, value: SecretText) -> Result<Copied, AppError> {
        self.copy(false, |_| Ok(value))
    }

    fn copy(
        &self,
        from_vault: bool,
        read: impl FnOnce(&Service) -> Result<SecretText, AppError>,
    ) -> Result<Copied, AppError> {
        let epoch = self.epoch.load(Ordering::SeqCst);
        let value = read(&self.service)?;
        let seconds = self.settings().clipboard_seconds.0;
        let mut clipboard = hold(&self.clipboard);
        // Clearing that is still due after an earlier lock must not take this
        // copy instead.
        if self.clear_wanted.swap(false, Ordering::SeqCst) {
            clipboard.clear();
        }
        // Locking raises the epoch before it waits for the clipboard, so a
        // copy that passes this check is cleared by that lock. The service can
        // also lock by itself. If it did so already, the session shows it; if
        // it does so from here on, `poll` has the clipboard cleared.
        if epoch != self.epoch.load(Ordering::SeqCst) || (from_vault && !self.unlocked()) {
            return Err(AppError::new(ErrorCode::Locked));
        }
        clipboard
            .copy(value.expose(), Duration::from_secs(seconds.into()))
            .map_err(|_| AppError::new(ErrorCode::Clipboard))?;
        // The new value took the place of one that could not be cleared.
        self.clear_failed.store(false, Ordering::SeqCst);
        Ok(Copied {
            clears_in_seconds: seconds,
        })
    }

    pub fn clear_clipboard(&self) -> Result<Cleared, AppError> {
        let mut clipboard = hold(&self.clipboard);
        match clipboard.clear() {
            Cleared::Failed => {
                // The answer shows it, so what follows has to resolve it.
                self.clear_failed.store(true, Ordering::SeqCst);
                Err(AppError::new(ErrorCode::Clipboard))
            }
            cleared => {
                self.clear_failed.store(false, Ordering::SeqCst);
                Ok(cleared)
            }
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

/// What the reply to an operation tells the interface about the session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Reply {
    /// A successful reply shows the session, open or not.
    View,
    /// A successful reply shows an open session. If there is none, the reply
    /// is an error.
    Opened,
    /// The reply is about something else.
    Other,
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
    use vault_app::{EntryDraft, EntryKind, SecretEdit, Theme};
    use vault_core::KdfProfile;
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
            Service::with_profile(
                &scratch(name),
                Box::new(fake.clone()),
                KdfProfile::V1_MINIMUM,
            ),
            fake.keeper(),
            Box::new(move |notice| sink.lock().unwrap().push(notice)),
        );
        (Arc::new(shell), fake, notices)
    }

    fn secret(text: &str) -> SecretText {
        SecretText::new(Zeroizing::new(text.to_owned()))
    }

    #[test]
    fn the_timer_reports_a_cleared_clipboard() {
        let (shell, fake, notices) = shell("timer");
        let copied = shell.copy_value(secret("synthetic")).unwrap();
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
        shell.copy_value(secret("synthetic")).unwrap();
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
    fn a_later_clearing_resolves_a_reported_failure() {
        let (shell, fake, notices) = shell("resolved");
        shell.copy_value(secret("synthetic")).unwrap();
        fake.with(|state| state.refuse = true);
        shell.clear_wanted.store(true, Ordering::SeqCst);
        shell.tend_clipboard();
        fake.with(|state| state.refuse = false);
        shell.drop_copies();
        shell.drop_copies();
        assert_eq!(
            *notices.lock().unwrap(),
            [
                Notice::Clipboard(Cleared::Failed),
                Notice::Clipboard(Cleared::Removed),
            ]
        );
    }

    #[test]
    fn a_failure_that_was_answered_is_resolved_by_an_event() {
        let (shell, fake, notices) = shell("answered");
        shell.copy_value(secret("synthetic")).unwrap();
        fake.with(|state| state.refuse = true);
        assert!(shell.clear_clipboard().is_err());
        fake.with(|state| state.refuse = false);
        shell.drop_copies();
        shell.tend_clipboard();
        assert_eq!(
            *notices.lock().unwrap(),
            [Notice::Clipboard(Cleared::Removed)]
        );
    }

    #[test]
    fn a_new_copy_resolves_a_failure_without_an_event() {
        let (shell, fake, notices) = shell("superseded");
        shell.copy_value(secret("synthetic")).unwrap();
        fake.with(|state| state.refuse = true);
        assert!(shell.clear_clipboard().is_err());
        fake.with(|state| state.refuse = false);
        shell.copy_value(secret("another")).unwrap();
        shell.tend_clipboard();
        assert!(notices.lock().unwrap().is_empty());
    }

    #[test]
    fn a_copy_that_overlaps_a_lock_is_refused() {
        let (shell, fake, _) = shell("overlap");
        let result = shell.copy(false, |_| {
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
        assert_eq!(shell.copy_value(secret("synthetic")), refused);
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
        shell.copy_value(secret("synthetic")).unwrap();
        shell.shut_down();
        assert!(fake.with(|state| state.text.is_none()));
    }

    #[test]
    fn shutting_down_does_not_wait_long_for_a_held_clipboard() {
        let (shell, fake, _) = shell("held");
        shell.copy_value(secret("synthetic")).unwrap();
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

    // With a real vault.

    const PASSPHRASE: &str = "synthetic passphrase one";
    const NEXT: &str = "synthetic passphrase two";
    /// Past the default idle limit.
    const LONG: u64 = 6 * 60;

    /// A shell with an open vault that holds one login.
    struct Open {
        shell: Arc<Shell>,
        fake: Fake,
        notices: Notices,
        directory: PathBuf,
        id: String,
    }

    impl Drop for Open {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    impl Open {
        fn new(name: &str) -> Self {
            let directory = scratch(name);
            let (shell, fake, notices) = shell(name);
            shell.choose_new_vault(directory.join("main.lvault"));
            shell.create_vault(secret(PASSPHRASE)).unwrap();
            let id = shell.service.save(login()).unwrap().id;
            assert!(notices.lock().unwrap().is_empty());
            Self {
                shell,
                fake,
                notices,
                directory,
                id,
            }
        }

        fn copy(&self) -> Result<Copied, AppError> {
            self.shell.copy_field(&self.id, &FieldRef::Password)
        }

        fn pass(&self, seconds: u64) {
            self.fake.wait(seconds);
        }

        /// Let the service notice by itself that the session expired.
        fn expire(&self) {
            self.pass(LONG);
            self.shell.service.touch();
        }

        /// One round of both timers.
        fn round(&self) {
            self.shell.poll();
            self.shell.tend_clipboard();
        }

        fn copied(&self) -> bool {
            self.fake.with(|state| state.text.is_some())
        }

        fn locks(&self) -> Vec<LockReason> {
            let notices = self.notices.lock().unwrap();
            let reason = |notice: &Notice| match notice {
                Notice::Locked(reason) => Some(*reason),
                Notice::Clipboard(_) => None,
            };
            notices.iter().filter_map(reason).collect()
        }

        /// Change the passphrase as another program would, and run into it.
        fn change_elsewhere(&self) {
            let path = self.directory.join("main.lvault");
            let config = self.directory.join("other");
            let clock = Box::new(self.fake.clone());
            let other = Service::with_profile(&config, clock, KdfProfile::V1_MINIMUM);
            other.select_vault(&path).unwrap();
            other.unlock(secret(PASSPHRASE)).unwrap();
            other
                .change_passphrase(secret(PASSPHRASE), secret(NEXT))
                .unwrap();
            let conflict = self.shell.service.save(login()).unwrap_err();
            assert_eq!(conflict.code, ErrorCode::Conflict);
            assert!(!self.shell.unlocked());
        }
    }

    fn login() -> EntryDraft {
        EntryDraft {
            id: None,
            revision: None,
            kind: EntryKind::Login,
            title: "synthetic".into(),
            username: "synthetic-user".into(),
            url: String::new(),
            category: None,
            tags: Vec::new(),
            favorite: false,
            password: SecretEdit::Set {
                value: secret("synthetic-password"),
            },
            notes: SecretEdit::Keep,
            custom_fields: Vec::new(),
        }
    }

    #[test]
    fn a_user_lock_ends_the_session_and_clears_the_clipboard() {
        let open = Open::new("real-lock");
        open.copy().unwrap();
        assert!(open.copied());
        open.shell.lock();
        open.shell.lock();
        open.round();
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::User]);
        assert_eq!(open.copy(), Err(AppError::new(ErrorCode::Locked)));
    }

    #[test]
    fn an_idle_lock_clears_the_clipboard_before_its_limit() {
        let open = Open::new("real-idle");
        let settings = Settings {
            auto_lock_minutes: vault_app::AutoLock(1),
            clipboard_seconds: vault_app::ClipboardClear(300),
            ..open.shell.settings()
        };
        open.shell.set_settings(settings, drop).unwrap();
        open.copy().unwrap();
        open.pass(59);
        open.round();
        assert!(open.copied() && open.locks().is_empty());
        open.pass(1);
        open.round();
        open.round();
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn a_blocked_clipboard_does_not_stop_the_idle_timer() {
        let open = Open::new("blocked");
        let clipboard = hold(&open.shell.clipboard);
        open.pass(LONG);
        let (done, finished) = mpsc::channel();
        let timer = Arc::clone(&open.shell);
        thread::spawn(move || {
            timer.poll();
            done.send(()).unwrap();
        });
        finished.recv_timeout(Duration::from_secs(5)).unwrap();
        drop(clipboard);
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn a_vault_changed_elsewhere_locks_and_clears_the_clipboard() {
        let open = Open::new("real-changed");
        open.copy().unwrap();
        open.change_elsewhere();
        open.round();
        open.round();
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::Changed]);
    }

    #[test]
    fn a_copy_is_refused_once_the_service_has_locked() {
        let locked = Err(AppError::new(ErrorCode::Locked));
        let open = Open::new("copy-expired");
        let late = open.shell.copy(true, |service| {
            let value = service.reveal(&open.id, &FieldRef::Password);
            open.expire();
            value
        });
        assert_eq!(late, locked);
        assert!(!open.copied());

        let open = Open::new("copy-changed");
        let late = open.shell.copy(true, |service| {
            let value = service.reveal(&open.id, &FieldRef::Password);
            open.change_elsewhere();
            value
        });
        assert_eq!(late, locked);
        assert!(!open.copied());
    }

    #[test]
    fn a_copy_that_is_just_ahead_of_an_idle_lock_is_cleared() {
        let open = Open::new("copy-ahead");
        // The service locks after the last check, while the text is placed.
        let (shell, fake) = (Arc::clone(&open.shell), open.fake.clone());
        open.fake.before_set(move || {
            fake.wait(LONG);
            assert!(!shell.unlocked());
        });
        open.copy().unwrap();
        assert!(open.copied());
        open.shell.poll();
        // This would clear nothing if only the copy's own limit counted.
        open.shell.tend_clipboard();
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn a_copy_from_an_ended_session_does_not_reach_the_next_one() {
        let open = Open::new("copy-next");
        let late = open.shell.copy(true, |service| {
            let value = service.reveal(&open.id, &FieldRef::Password);
            open.expire();
            open.shell.unlock(secret(PASSPHRASE)).unwrap();
            value
        });
        assert_eq!(late, Err(AppError::new(ErrorCode::Locked)));
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn a_generated_password_does_not_outlast_an_idle_lock() {
        let open = Open::new("copy-generated-idle");
        let late = open.shell.copy(false, |_| {
            open.pass(LONG);
            open.shell.poll();
            Ok(secret("synthetic"))
        });
        assert_eq!(late, Err(AppError::new(ErrorCode::Locked)));
        assert!(!open.copied());
    }

    #[test]
    fn a_generated_password_needs_no_session() {
        let open = Open::new("copy-generated");
        open.shell.close_vault().unwrap();
        open.shell.copy_value(secret("synthetic")).unwrap();
        open.round();
        assert!(open.copied());
    }

    #[test]
    fn a_reply_that_shows_the_new_session_needs_no_event() {
        let open = Open::new("switch-shown");
        let main = open.directory.join("main.lvault");
        open.copy().unwrap();
        let view = open.shell.select_vault(&main).unwrap();
        assert_eq!(view.phase, SessionPhase::Locked);
        assert!(!open.copied());

        open.shell.unlock(secret(PASSPHRASE)).unwrap();
        open.copy().unwrap();
        open.shell
            .choose_new_vault(open.directory.join("second.lvault"));
        let view = open.shell.create_vault(secret(PASSPHRASE)).unwrap();
        assert_eq!(view.phase, SessionPhase::Unlocked);
        assert!(!open.copied());

        let view = open.shell.close_vault().unwrap();
        assert_eq!(view.phase, SessionPhase::NoVault);
        open.round();
        assert!(open.locks().is_empty());
    }

    #[test]
    fn a_reply_that_hides_the_end_of_a_session_comes_with_an_event() {
        // Restoring selects the new vault but replies only with its name.
        let open = Open::new("switch-hidden");
        let main = open.directory.join("main.lvault");
        open.copy().unwrap();
        open.shell
            .switch(Reply::Other, |service| service.select_vault(&main))
            .unwrap();
        open.round();
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::User]);
    }

    #[test]
    fn a_failed_switch_keeps_the_session() {
        let open = Open::new("switch-failed");
        open.copy().unwrap();
        let missing = open.directory.join("missing.lvault");
        assert!(open.shell.select_vault(&missing).is_err());
        open.round();
        assert!(open.shell.unlocked() && open.copied());
        assert!(open.locks().is_empty());
    }

    #[test]
    fn a_session_that_expires_during_a_failed_switch_is_announced_once() {
        let open = Open::new("switch-expired");
        open.copy().unwrap();
        let missing = open.directory.join("missing.lvault");
        let result = open.shell.switch(Reply::View, |service| {
            open.expire();
            service.select_vault(&missing)
        });
        assert!(result.is_err());
        assert!(!open.copied());
        open.round();
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn a_session_that_the_timer_ends_during_a_switch_is_announced_once() {
        let open = Open::new("switch-timer");
        let main = open.directory.join("main.lvault");
        open.shell
            .switch(Reply::Other, |service| {
                open.pass(LONG);
                open.shell.poll();
                service.select_vault(&main)
            })
            .unwrap();
        open.round();
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn an_unreported_lock_survives_the_next_switch() {
        let open = Open::new("switch-unreported");
        let main = open.directory.join("main.lvault");
        open.copy().unwrap();
        open.expire();
        open.shell.select_vault(&main).unwrap();
        open.round();
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn creating_a_vault_announces_an_old_session_that_expired_meanwhile() {
        let open = Open::new("create-expired");
        open.copy().unwrap();
        let second = open.directory.join("second.lvault");
        open.shell.choose_new_vault(second.clone());
        // The first look at the clock after the file was written.
        open.fake.when_read(move || second.exists(), LONG);
        let result = open.shell.create_vault(secret(PASSPHRASE));
        assert_eq!(result, Err(AppError::new(ErrorCode::Locked)));
        open.round();
        assert!(!open.copied());
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn unlocking_reports_an_earlier_lock_first() {
        let open = Open::new("unlock");
        open.copy().unwrap();
        open.expire();
        open.shell.unlock(secret(PASSPHRASE)).unwrap();
        assert_eq!(open.locks(), [LockReason::Idle]);
        assert!(!open.copied());
        open.round();
        assert!(open.shell.unlocked());
        assert_eq!(open.locks(), [LockReason::Idle]);
    }

    #[test]
    fn clearing_after_an_earlier_lock_spares_a_new_copy() {
        let open = Open::new("late-clear");
        open.copy().unwrap();
        open.expire();
        open.shell.unlock(secret(PASSPHRASE)).unwrap();
        open.copy().unwrap();
        open.shell.tend_clipboard();
        assert!(open.copied());
        open.expire();
        open.round();
        assert!(!open.copied());
    }

    #[test]
    fn concurrent_settings_end_with_the_stored_ones() {
        let open = Open::new("settings");
        let (entered, first_applies) = mpsc::channel();
        let (release, released) = mpsc::channel::<()>();
        let base = open.shell.settings();
        let applied = Mutex::new(Vec::new());
        let (shell, seen) = (&open.shell, &applied);
        thread::scope(|scope| {
            let first = move || {
                let dark = Settings {
                    theme: Theme::Dark,
                    ..base
                };
                let apply = |settings: Settings| {
                    entered.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(10)).unwrap();
                    seen.lock().unwrap().push(settings.theme);
                };
                shell.set_settings(dark, apply).unwrap();
            };
            scope.spawn(first);
            first_applies.recv().unwrap();
            // Reading does not wait for the call that is still at work.
            assert_eq!(open.shell.settings().theme, Theme::Dark);
            scope.spawn(|| {
                let light = Settings {
                    theme: Theme::Light,
                    ..base
                };
                let apply = |settings: Settings| applied.lock().unwrap().push(settings.theme);
                open.shell.set_settings(light, apply).unwrap();
            });
            thread::sleep(Duration::from_millis(100));
            assert_eq!(open.shell.service.settings().theme, Theme::Dark);
            release.send(()).unwrap();
        });
        assert_eq!(*applied.lock().unwrap(), [Theme::Dark, Theme::Light]);
        assert_eq!(open.shell.settings(), open.shell.service.settings());
        assert_eq!(open.shell.settings().theme, Theme::Light);
    }
}
