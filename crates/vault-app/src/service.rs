//! The service contract. The backend implementation replaces these bodies.

use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use vault_core::KdfProfile;

use crate::{
    AppError, EntryDetail, EntryDraft, EntryList, ErrorCode, FieldRef, GeneratorOptions, ListQuery,
    LockReason, Overview, PackageInfo, SecretText, SessionView, Settings,
};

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

/// One application instance: at most one vault, locked or unlocked.
///
/// Every method takes `&self` and may be called from any thread. Methods that
/// derive a key take about a second; [`Service::lock`], [`Service::session`]
/// and [`Service::poll`] never wait for them.
pub struct Service {
    _private: (),
}

const TODO: AppError = AppError::new(ErrorCode::Internal);

#[allow(
    clippy::missing_errors_doc,
    clippy::unused_self,
    clippy::needless_pass_by_value
)]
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
    pub fn with_profile(_config: &Path, _clock: Box<dyn Clock>, _profile: KdfProfile) -> Self {
        Self { _private: () }
    }

    #[must_use]
    pub fn session(&self) -> SessionView {
        SessionView {
            phase: crate::SessionPhase::NoVault,
            vault: None,
        }
    }

    /// Create an empty vault at `path`, select it and unlock it. The new
    /// passphrase must have 12 characters to 1024 bytes.
    pub fn create_vault(
        &self,
        _path: &Path,
        _passphrase: SecretText,
    ) -> Result<SessionView, AppError> {
        Err(TODO)
    }

    /// Select an existing vault, locking the current one. Checks that the
    /// file is a supported vault.
    pub fn select_vault(&self, _path: &Path) -> Result<SessionView, AppError> {
        Err(TODO)
    }

    /// Lock and return to the welcome screen. The file is not touched.
    pub fn close_vault(&self) -> Result<SessionView, AppError> {
        Err(TODO)
    }

    pub fn unlock(&self, _passphrase: SecretText) -> Result<SessionView, AppError> {
        Err(TODO)
    }

    /// End the session. Returns whether it was unlocked. An unlock that is
    /// still running is discarded; a save that is still running completes.
    pub fn lock(&self) -> bool {
        false
    }

    /// Record user activity, restarting the idle timer.
    pub fn touch(&self) {}

    /// Lock if the idle limit has passed. Call about once a second.
    pub fn poll(&self) -> Option<LockReason> {
        None
    }

    pub fn list(&self, _query: &ListQuery) -> Result<EntryList, AppError> {
        Err(TODO)
    }

    pub fn overview(&self) -> Result<Overview, AppError> {
        Err(TODO)
    }

    pub fn entry(&self, _id: &str) -> Result<EntryDetail, AppError> {
        Err(TODO)
    }

    /// Return one field for display or for the clipboard.
    pub fn reveal(&self, _id: &str, _field: &FieldRef) -> Result<SecretText, AppError> {
        Err(TODO)
    }

    /// Create or update an entry. A revision that is no longer current is a
    /// [`ErrorCode::Conflict`], as is a change by another program.
    pub fn save(&self, _draft: EntryDraft) -> Result<EntryDetail, AppError> {
        Err(TODO)
    }

    pub fn set_favorite(&self, _id: &str, _favorite: bool) -> Result<EntryDetail, AppError> {
        Err(TODO)
    }

    pub fn trash(&self, _id: &str) -> Result<(), AppError> {
        Err(TODO)
    }

    pub fn untrash(&self, _id: &str) -> Result<EntryDetail, AppError> {
        Err(TODO)
    }

    /// Permanently delete an entry that is in the trash.
    pub fn purge(&self, _id: &str) -> Result<(), AppError> {
        Err(TODO)
    }

    /// Permanently delete everything in the trash and return the count.
    pub fn empty_trash(&self) -> Result<usize, AppError> {
        Err(TODO)
    }

    pub fn generate(&self, _options: GeneratorOptions) -> Result<SecretText, AppError> {
        Err(TODO)
    }

    pub fn change_passphrase(
        &self,
        _current: SecretText,
        _next: SecretText,
    ) -> Result<(), AppError> {
        Err(TODO)
    }

    /// Replace the vault key and re-encrypt every entry under the new one.
    pub fn rotate_key(&self, _passphrase: SecretText) -> Result<(), AppError> {
        Err(TODO)
    }

    /// Write an encrypted copy of the vault, then verify it by unlocking it.
    /// A copy that fails verification is removed.
    pub fn back_up(
        &self,
        _destination: &Path,
        _passphrase: SecretText,
    ) -> Result<PackageInfo, AppError> {
        Err(TODO)
    }

    pub fn export_recovery(
        &self,
        _destination: &Path,
        _passphrase: SecretText,
        _recovery: SecretText,
    ) -> Result<PackageInfo, AppError> {
        Err(TODO)
    }

    /// Check that a package opens with both passphrases. Needs no session.
    pub fn verify_recovery(
        &self,
        _package: &Path,
        _recovery: SecretText,
        _passphrase: SecretText,
    ) -> Result<PackageInfo, AppError> {
        Err(TODO)
    }

    /// Restore a package as a new vault, then select it, locked.
    pub fn restore_recovery(
        &self,
        _package: &Path,
        _recovery: SecretText,
        _passphrase: SecretText,
        _destination: &Path,
    ) -> Result<PackageInfo, AppError> {
        Err(TODO)
    }

    #[must_use]
    pub fn settings(&self) -> Settings {
        Settings::default()
    }

    /// Validate, store and apply settings.
    pub fn set_settings(&self, _settings: Settings) -> Result<Settings, AppError> {
        Err(TODO)
    }
}
