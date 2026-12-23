//! The service: sessions, vault operations and settings.
//!
//! # Locking
//!
//! Three mutexes, always taken in this order, and each may be skipped:
//!
//! 1. `ops` serialises everything that uses the open vault's file: creating,
//!    unlocking, every change, backup and export. It may be held for seconds.
//! 2. `config` serialises writes to the configuration directory.
//! 3. `state` guards the session and the settings in memory. It is never held
//!    during key derivation, decryption or file access.
//!
//! [`Service::lock`], [`Service::session`], [`Service::poll`],
//! [`Service::touch`] and [`Service::settings`] take only `state`, so they
//! never wait for an operation. Selecting and closing a vault do not take
//! `ops` either.
//!
//! An operation works on its own [`Open`], which names its file, and installs
//! a new session only if [`State::epoch`] is still the one it started under.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use vault_core::{KdfProfile, PasswordClasses, Staged, UnlockedVault, generate_password};
use vault_storage::{StorageError, VaultStore};

use crate::config::{self, ConfigDir};
use crate::entries;
use crate::state::{Open, State};
use crate::{
    AppError, EntryDetail, EntryDraft, EntryList, ErrorCode, FieldRef, GeneratorOptions, ListQuery,
    LockReason, Overview, PackageInfo, SecretText, SessionView, Settings, VaultRef,
};

#[cfg(test)]
mod tests;

const MIN_NEW_PASSPHRASE_CHARS: usize = 12;
const MAX_PASSPHRASE_BYTES: usize = 1024;

/// Time for idle locking. Tests supply their own.
pub trait Clock: Send + Sync {
    /// Time since an arbitrary fixed point, which may stop during sleep.
    fn monotonic(&self) -> Duration;
    /// Civil time, which counts sleep but may be changed by the user.
    fn wall(&self) -> SystemTime;
}

/// The operating system's clocks.
#[derive(Debug)]
pub struct SystemClock(Instant);

impl Default for SystemClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}

impl Clock for SystemClock {
    fn monotonic(&self) -> Duration {
        self.0.elapsed()
    }

    fn wall(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// Points at which tests interrupt an operation. No mutex but `ops` is held.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Stage {
    /// Waiting for `ops`, with the epoch already read.
    Queued,
    /// A new session exists but is not installed.
    Opened,
    /// A change is staged but not written.
    Staged,
    /// A change is written but its session is not installed.
    Committed,
    /// A backup copy exists but is not verified.
    Copied,
    /// A restored vault exists but is not selected.
    Restored,
    /// A value was read from the open vault but is not returned.
    Read,
}

#[cfg(test)]
type Hook = Arc<dyn Fn(&Service, Stage) + Send + Sync>;

/// One application instance: at most one vault, locked or unlocked.
///
/// Every method takes `&self` and may be called from any thread. Methods that
/// derive a key take about a second; [`Service::lock`], [`Service::session`]
/// and [`Service::poll`] never wait for them.
///
/// An operation that needs an open vault returns [`ErrorCode::Locked`] when
/// there is none. If the session ends while a value is being read, the value
/// is withheld and the result is also [`ErrorCode::Locked`]. If it ends while
/// a change is being written, the change completes and is reported as done.
///
/// After [`ErrorCode::Conflict`] the session is usually still open on the
/// reloaded vault, but it is locked if the passphrase or the vault key was
/// changed elsewhere. [`Service::poll`] then reports
/// [`LockReason::Changed`].
pub struct Service {
    clock: Box<dyn Clock>,
    profile: KdfProfile,
    ops: Mutex<()>,
    config: Mutex<ConfigDir>,
    state: Mutex<State>,
    #[cfg(test)]
    hook: Mutex<Option<Hook>>,
}

/// A panic elsewhere cannot leave the guarded values half-updated: every
/// update is a few assignments.
fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An open vault for an operation that may change it, holding `ops`.
struct Exclusive<'a> {
    open: Arc<Open>,
    epoch: u64,
    _ops: MutexGuard<'a, ()>,
}

const LOCKED: AppError = AppError::new(ErrorCode::Locked);

impl Service {
    /// Load settings and the last vault's location from `config_dir`. Invalid
    /// or missing settings fall back to the defaults.
    #[must_use]
    pub fn new(config_dir: &Path, clock: Box<dyn Clock>) -> Self {
        Self::with_profile(config_dir, clock, KdfProfile::V1_DEFAULT)
    }

    /// For tests: create and restore vaults with another KDF profile.
    #[doc(hidden)]
    #[must_use]
    pub fn with_profile(config_dir: &Path, clock: Box<dyn Clock>, profile: KdfProfile) -> Self {
        let config = ConfigDir::new(config_dir);
        let state = State::new(config.load_last_vault(), config.load_settings(), &*clock);
        Self {
            clock,
            profile,
            ops: Mutex::new(()),
            config: Mutex::new(config),
            state: Mutex::new(state),
            #[cfg(test)]
            hook: Mutex::new(None),
        }
    }

    #[must_use]
    pub fn session(&self) -> SessionView {
        self.with_state(|state| state.view())
    }

    /// Create an empty vault at `path`, select it and unlock it. The new
    /// passphrase must have 12 characters to 1024 bytes.
    ///
    /// Missing parent directories are created. If [`Service::lock`] is called
    /// meanwhile, the new vault is selected but locked. If another vault is
    /// selected meanwhile, that choice stands and only the file is created.
    pub fn create_vault(
        &self,
        path: &Path,
        passphrase: SecretText,
    ) -> Result<SessionView, AppError> {
        check_new_passphrase(&passphrase)?;
        let path = absolute(path)?;
        let (epoch, selection) = self.with_state(|state| {
            state.touch(&*self.clock);
            (state.epoch, state.selection)
        });
        self.reached(Stage::Queued);
        let _ops = guard(&self.ops);
        refuse_existing(&path)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|_| AppError::new(ErrorCode::Io))?;
        }
        let Staged { snapshot, session } =
            UnlockedVault::create(passphrase.expose().as_bytes(), self.profile)?;
        drop(passphrase);
        drop(VaultStore::create(&path, &snapshot)?);
        let open = Arc::new(Open {
            path: path.clone(),
            vault: session,
            snapshot,
        });
        self.reached(Stage::Opened);
        let (selected, view, _ended) = self.with_state(|state| {
            if state.selection != selection {
                return (false, state.view(), None);
            }
            let uninterrupted = state.epoch == epoch;
            let ended = state.select(Some(path));
            if uninterrupted {
                state.begin(open, &*self.clock);
            }
            (true, state.view(), ended)
        });
        if selected {
            self.remember_vault();
        }
        Ok(view)
    }

    /// Select an existing vault, locking the current one. Checks that the
    /// file is a supported vault; if it is not, nothing changes. Selecting
    /// the open vault locks it.
    pub fn select_vault(&self, path: &Path) -> Result<SessionView, AppError> {
        let path = absolute(path)?;
        VaultStore::open(&path)?.load()?;
        let (view, _ended) = self.with_state(|state| {
            let ended = state.select(Some(path));
            (state.view(), ended)
        });
        self.remember_vault();
        Ok(view)
    }

    /// Lock and return to the welcome screen. The file is not touched, and
    /// it is offered again at the next start.
    pub fn close_vault(&self) -> Result<SessionView, AppError> {
        let (view, _ended) = self.with_state(|state| {
            let ended = state.select(None);
            (state.view(), ended)
        });
        Ok(view)
    }

    /// Open the selected vault. If it is locked, closed or replaced by another
    /// selection meanwhile, the new session is discarded and the returned
    /// view shows the current state.
    pub fn unlock(&self, passphrase: SecretText) -> Result<SessionView, AppError> {
        let (path, epoch) = self.with_state(|state| (state.selected.clone(), state.epoch));
        let path = path.ok_or(AppError::new(ErrorCode::NothingChosen))?;
        self.reached(Stage::Queued);
        let _ops = guard(&self.ops);
        let (stale, view) = self.with_state(|state| (state.epoch != epoch, state.view()));
        if stale {
            return Ok(view);
        }
        let snapshot = VaultStore::open(&path)?.load()?;
        let vault = UnlockedVault::unlock(&snapshot, passphrase.expose().as_bytes())?;
        drop(passphrase);
        let open = Arc::new(Open {
            path,
            vault,
            snapshot,
        });
        self.reached(Stage::Opened);
        let (view, _ended) = self.with_state(|state| {
            let ended = if state.epoch == epoch {
                state.begin(open, &*self.clock)
            } else {
                Some(open)
            };
            (state.view(), ended)
        });
        Ok(view)
    }

    /// End the session. Returns whether it was unlocked. An unlock that is
    /// still running is discarded; a save that is still running completes.
    pub fn lock(&self) -> bool {
        // Without the idle check of `with_state`: this lock is the user's.
        let ended = guard(&self.state).end();
        ended.is_some()
    }

    /// Record user activity, restarting the idle timer. A session that has
    /// already passed its limit is not revived.
    pub fn touch(&self) {
        self.with_state(|state| state.touch(&*self.clock));
    }

    /// Lock if the idle limit has passed. Call about once a second. Each lock
    /// that the user did not ask for is reported once, including one that
    /// another call made: after the idle limit, or because another program
    /// changed the vault's passphrase or key.
    pub fn poll(&self) -> Option<LockReason> {
        self.with_state(|state| state.unreported.take())
    }

    pub fn list(&self, query: &ListQuery) -> Result<EntryList, AppError> {
        self.read(|open| open.list(query))
    }

    pub fn overview(&self) -> Result<Overview, AppError> {
        self.read(Open::overview)
    }

    pub fn entry(&self, id: &str) -> Result<EntryDetail, AppError> {
        let id = entries::parse_id(id)?;
        self.read(|open| entries::detail(&id, &open.read(&id)?))
    }

    /// Return one field for display or for the clipboard. An empty field is
    /// an empty value; a custom field or history item that does not exist is
    /// [`ErrorCode::NotFound`]. A history position read from an earlier
    /// revision of the entry is a [`ErrorCode::Conflict`].
    pub fn reveal(&self, id: &str, field: &FieldRef) -> Result<SecretText, AppError> {
        let id = entries::parse_id(id)?;
        self.read(|open| entries::reveal(&id, &open.read(&id)?, field))
    }

    /// Create or update an entry. A revision that is no longer current is a
    /// [`ErrorCode::Conflict`], as is a change by another program.
    ///
    /// A replaced password joins the history. The oldest former passwords are
    /// dropped if there are too many or the entry would be too large. If the
    /// replaced password does not fit even alone, it and the whole history
    /// are dropped, and [`EntryDetail::history_dropped`] is set.
    pub fn save(&self, draft: EntryDraft) -> Result<EntryDetail, AppError> {
        let id = draft.id.as_deref().map(entries::parse_id).transpose()?;
        let exclusive = self.exclusive()?;
        let stored = match &id {
            None => None,
            Some(id) => {
                let claimed = draft
                    .revision
                    .as_deref()
                    .ok_or(AppError::invalid("revision"))?;
                let stored = exclusive.open.read(id)?;
                if entries::detail(id, &stored)?.revision != claimed {
                    return Err(AppError::new(ErrorCode::Conflict));
                }
                Some(stored)
            }
        };
        let (entry, history_dropped) = entries::apply(draft, stored, self.now())?;
        let (staged, mut detail) = exclusive.open.stage(id, &entry)?;
        detail.history_dropped = history_dropped;
        self.commit(&exclusive, staged)?;
        Ok(detail)
    }

    pub fn set_favorite(&self, id: &str, favorite: bool) -> Result<EntryDetail, AppError> {
        self.edit(id, |entry, _| {
            let changed = entry.favorite() != favorite;
            entry.set_favorite(favorite);
            changed
        })
    }

    pub fn trash(&self, id: &str) -> Result<(), AppError> {
        self.edit(id, |entry, now| {
            let changed = !entry.is_trashed();
            entry.trash(now);
            changed
        })
        .map(drop)
    }

    /// Delete every former password of an entry. Earlier backups keep them.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::set_favorite`].
    pub fn clear_history(&self, id: &str) -> Result<EntryDetail, AppError> {
        self.edit(id, |entry, _| {
            let changed = !entry.password_history().is_empty();
            entry.clear_password_history();
            changed
        })
    }

    pub fn untrash(&self, id: &str) -> Result<EntryDetail, AppError> {
        self.edit(id, |entry, _| {
            let changed = entry.is_trashed();
            entry.restore();
            changed
        })
    }

    /// Permanently delete an entry that is in the trash.
    pub fn purge(&self, id: &str) -> Result<(), AppError> {
        let id = entries::parse_id(id)?;
        let exclusive = self.exclusive()?;
        let open = &exclusive.open;
        if !open.read(&id)?.is_trashed() {
            return Err(AppError::new(ErrorCode::NotFound));
        }
        let staged = open.vault.remove_record(&open.snapshot, &id)?;
        self.commit(&exclusive, staged)
    }

    /// Permanently delete everything in the trash and return the count.
    pub fn empty_trash(&self) -> Result<usize, AppError> {
        let exclusive = self.exclusive()?;
        let open = &exclusive.open;
        let mut staged: Option<Staged> = None;
        let mut count = 0;
        // Chain the removals, so one commit deletes all of them or none.
        for (id, _) in open.entries()?.iter().filter(|(_, e)| e.is_trashed()) {
            let next = match &staged {
                None => open.vault.remove_record(&open.snapshot, id)?,
                Some(last) => last.session.remove_record(&last.snapshot, id)?,
            };
            staged = Some(next);
            count += 1;
        }
        if let Some(staged) = staged {
            self.commit(&exclusive, staged)?;
        }
        Ok(count)
    }

    /// Generate a password. Needs no session.
    pub fn generate(&self, options: GeneratorOptions) -> Result<SecretText, AppError> {
        let classes = PasswordClasses {
            lowercase: options.lowercase,
            uppercase: options.uppercase,
            digits: options.digits,
            symbols: options.symbols,
        };
        Ok(SecretText::new(generate_password(options.length, classes)?))
    }

    /// Replace the passphrase. The new one has the same limits as in
    /// [`Service::create_vault`].
    pub fn change_passphrase(&self, current: SecretText, next: SecretText) -> Result<(), AppError> {
        check_new_passphrase(&next)?;
        let exclusive = self.exclusive()?;
        let open = &exclusive.open;
        let staged = open.vault.change_passphrase(
            &open.snapshot,
            current.expose().as_bytes(),
            next.expose().as_bytes(),
            self.profile,
        )?;
        drop((current, next));
        self.commit(&exclusive, staged)
    }

    /// Replace the vault key and re-encrypt every entry under the new one.
    /// Every entry's revision changes.
    pub fn rotate_key(&self, passphrase: SecretText) -> Result<(), AppError> {
        let exclusive = self.exclusive()?;
        let open = &exclusive.open;
        let staged = open
            .vault
            .rotate(&open.snapshot, passphrase.expose().as_bytes())?;
        drop(passphrase);
        self.commit(&exclusive, staged)
    }

    /// Write an encrypted copy of the vault, then verify it by unlocking it.
    /// A copy that fails verification is removed.
    ///
    /// The copy is of the file as it is now, including changes by other
    /// programs. The passphrase is checked before anything is written.
    pub fn back_up(
        &self,
        destination: &Path,
        passphrase: SecretText,
    ) -> Result<PackageInfo, AppError> {
        let destination = absolute(destination)?;
        refuse_existing(&destination)?;
        let exclusive = self.exclusive()?;
        let store = VaultStore::open(&exclusive.open.path)?;
        verify_vault(&store, &passphrase)?;
        // The store refuses an existing destination, so after a success the
        // file is this call's to remove.
        store.backup_to(&destination)?;
        self.reached(Stage::Copied);
        let verified = VaultStore::open_untrusted_snapshot(&destination)
            .map_err(AppError::from)
            .and_then(|copy| verify_vault(&copy, &passphrase));
        match verified {
            Ok(records) => Ok(PackageInfo {
                file: VaultRef::of(&destination),
                records,
            }),
            Err(error) => {
                let _ = std::fs::remove_file(&destination);
                Err(error)
            }
        }
    }

    /// Write a recovery package for the open vault. The recovery passphrase
    /// is new, so it has the same limits as in [`Service::create_vault`].
    pub fn export_recovery(
        &self,
        destination: &Path,
        passphrase: SecretText,
        recovery: SecretText,
    ) -> Result<PackageInfo, AppError> {
        check_new_passphrase(&recovery)?;
        let destination = absolute(destination)?;
        let exclusive = self.exclusive()?;
        let summary = vault_recovery::export_vault(
            &exclusive.open.path,
            passphrase.expose().as_bytes(),
            recovery.expose().as_bytes(),
            &destination,
        )?;
        Ok(PackageInfo {
            file: VaultRef::of(&destination),
            records: summary.records,
        })
    }

    /// Check that a package opens with both passphrases. Needs no session.
    pub fn verify_recovery(
        &self,
        package: &Path,
        recovery: SecretText,
        passphrase: SecretText,
    ) -> Result<PackageInfo, AppError> {
        let package = absolute(package)?;
        let summary = vault_recovery::verify_package(
            &package,
            recovery.expose().as_bytes(),
            passphrase.expose().as_bytes(),
        )?;
        Ok(PackageInfo {
            file: VaultRef::of(&package),
            records: summary.records,
        })
    }

    /// Restore a package as a new vault, then select it, locked. If another
    /// vault is selected meanwhile, that choice stands.
    pub fn restore_recovery(
        &self,
        package: &Path,
        recovery: SecretText,
        passphrase: SecretText,
        destination: &Path,
    ) -> Result<PackageInfo, AppError> {
        let package = absolute(package)?;
        let destination = absolute(destination)?;
        let selection = self.with_state(|state| state.selection);
        // Touches no open vault, so it does not hold `ops`.
        let summary = vault_recovery::restore_vault(
            &package,
            recovery.expose().as_bytes(),
            passphrase.expose().as_bytes(),
            &destination,
            self.profile,
        )?;
        drop((recovery, passphrase));
        self.reached(Stage::Restored);
        let info = PackageInfo {
            file: VaultRef::of(&destination),
            records: summary.records,
        };
        let (selected, _ended) = self.with_state(|state| {
            if state.selection == selection {
                (true, state.select(Some(destination)))
            } else {
                (false, None)
            }
        });
        if selected {
            self.remember_vault();
        }
        Ok(info)
    }

    #[must_use]
    pub fn settings(&self) -> Settings {
        self.with_state(|state| state.settings)
    }

    /// Validate, store and apply settings. Nothing is applied if they cannot
    /// be stored.
    pub fn set_settings(&self, settings: Settings) -> Result<Settings, AppError> {
        config::validate(&settings)?;
        let config = guard(&self.config);
        config.store_settings(&settings)?;
        self.with_state(|state| state.settings = settings);
        Ok(settings)
    }

    /// Run `f` on the state, after ending a session that passed its idle
    /// limit. Every access but [`Service::lock`] goes through here, so an
    /// expired session is never used, whoever comes first.
    fn with_state<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        let mut state = guard(&self.state);
        let ended = state.expire(&*self.clock);
        let result = f(&mut state);
        drop(state);
        drop(ended);
        result
    }

    fn current(&self) -> Result<(Arc<Open>, u64), AppError> {
        self.with_state(|state| state.open.clone().map(|open| (open, state.epoch)))
            .ok_or(LOCKED)
    }

    /// Read from the open vault, withholding the result if the session ended.
    fn read<R>(&self, f: impl FnOnce(&Open) -> Result<R, AppError>) -> Result<R, AppError> {
        let (open, epoch) = self.current()?;
        let result = f(&open);
        self.reached(Stage::Read);
        if self.with_state(|state| state.epoch) != epoch {
            return Err(LOCKED);
        }
        result
    }

    /// Wait for other operations, then take the current session. A call made
    /// under an earlier session does not continue in a later one.
    fn exclusive(&self) -> Result<Exclusive<'_>, AppError> {
        let (_, asked) = self.current()?;
        self.reached(Stage::Queued);
        let ops = guard(&self.ops);
        let (open, epoch) = self.current()?;
        if epoch != asked {
            return Err(LOCKED);
        }
        Ok(Exclusive {
            open,
            epoch,
            _ops: ops,
        })
    }

    /// Change one entry. `change` returns whether it changed anything; if
    /// not, nothing is written.
    fn edit(
        &self,
        id: &str,
        change: impl FnOnce(&mut vault_core::Entry, u64) -> bool,
    ) -> Result<EntryDetail, AppError> {
        let id = entries::parse_id(id)?;
        let exclusive = self.exclusive()?;
        let mut entry = exclusive.open.read(&id)?;
        let now = self.now();
        if !change(&mut entry, now) {
            return entries::detail(&id, &entry);
        }
        entries::stamp(&mut entry, now);
        let (staged, detail) = exclusive.open.stage(Some(id), &entry)?;
        self.commit(&exclusive, staged)?;
        Ok(detail)
    }

    /// Write a staged change, then install its rows and session together.
    fn commit(&self, exclusive: &Exclusive<'_>, staged: Staged) -> Result<(), AppError> {
        self.reached(Stage::Staged);
        let open = &exclusive.open;
        let mut store = VaultStore::open(&open.path)?;
        match store.commit(&open.snapshot, &staged.snapshot) {
            Ok(()) => {}
            Err(StorageError::Conflict) => {
                self.reload(exclusive, &store);
                return Err(AppError::new(ErrorCode::Conflict));
            }
            Err(error) => return Err(error.into()),
        }
        drop(store);
        self.reached(Stage::Committed);
        self.replace(
            exclusive.epoch,
            Some(Open {
                path: open.path.clone(),
                vault: staged.session,
                snapshot: staged.snapshot,
            }),
        );
        Ok(())
    }

    /// After another program changed the vault, continue on its rows if the
    /// held key opens them, and lock otherwise.
    fn reload(&self, exclusive: &Exclusive<'_>, store: &VaultStore) {
        let open = &exclusive.open;
        let reloaded = store.load().ok().and_then(|snapshot| {
            let vault = open.vault.reopen(&snapshot).ok()?;
            Some(Open {
                path: open.path.clone(),
                vault,
                snapshot,
            })
        });
        self.replace(exclusive.epoch, reloaded);
    }

    /// Replace the session that was current at `epoch`, or end it for `None`.
    /// If it has ended since, the replacement is dropped.
    fn replace(&self, epoch: u64, next: Option<Open>) {
        let next = next.map(Arc::new);
        let _ended = self.with_state(|state| {
            if state.epoch != epoch {
                return next;
            }
            match next {
                Some(open) => state.open.replace(open),
                None => {
                    state.unreported = Some(LockReason::Changed);
                    state.end()
                }
            }
        });
    }

    /// Record the selected vault for the next start. A failure is ignored:
    /// the vault is open, and only the convenience is lost.
    fn remember_vault(&self) {
        let config = guard(&self.config);
        // Read under `config`, so the last write names the last selection.
        if let Some(path) = self.with_state(|state| state.selected.clone()) {
            let _ = config.store_last_vault(&path);
        }
    }

    fn now(&self) -> u64 {
        self.clock
            .wall()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs())
    }

    #[cfg(test)]
    fn reached(&self, stage: Stage) {
        let hook = guard(&self.hook).clone();
        if let Some(hook) = hook {
            hook(self, stage);
        }
    }

    #[cfg(not(test))]
    #[allow(clippy::unused_self)]
    fn reached(&self, _stage: Stage) {}
}

fn check_new_passphrase(passphrase: &SecretText) -> Result<(), AppError> {
    let text = passphrase.expose();
    if text.len() > MAX_PASSPHRASE_BYTES || text.chars().count() < MIN_NEW_PASSPHRASE_CHARS {
        return Err(AppError::new(ErrorCode::WeakPassphrase));
    }
    Ok(())
}

/// Later work must not depend on the current directory.
fn absolute(path: &Path) -> Result<PathBuf, AppError> {
    std::path::absolute(path).map_err(|_| AppError::invalid("destination"))
}

/// Refuse a new file early, before a key is derived. The storage layer checks
/// again when it creates the file.
fn refuse_existing(path: &Path) -> Result<(), AppError> {
    if vault_storage::has_reserved_suffix(path) {
        return Err(StorageError::ReservedName.into());
    }
    match std::fs::symlink_metadata(path) {
        Ok(_) => Err(AppError::new(ErrorCode::AlreadyExists)),
        Err(_) => Ok(()),
    }
}

/// Unlock a stored vault, authenticate every record, and return their count.
fn verify_vault(store: &VaultStore, passphrase: &SecretText) -> Result<usize, AppError> {
    let snapshot = store.load()?;
    let vault = UnlockedVault::unlock(&snapshot, passphrase.expose().as_bytes())?;
    vault.verify_all(&snapshot)?;
    Ok(snapshot.records.len())
}
