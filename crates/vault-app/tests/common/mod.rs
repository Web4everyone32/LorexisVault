//! Shared fixtures. All passphrases and secrets are synthetic.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vault_app::{
    AppError, Clock, EntryDetail, EntryDraft, EntryKind, ErrorCode, FieldRef, ListQuery,
    SecretEdit, SecretText, Service, SessionView,
};
use vault_core::{Entry, KdfProfile, Staged, UnlockedVault};
use vault_storage::VaultStore;
use zeroize::Zeroizing;

pub const PASSPHRASE: &str = "synthetic passphrase one";
pub const NEXT: &str = "synthetic passphrase two";
pub const RECOVERY: &str = "synthetic recovery phrase";
pub const PASSWORD: &str = "synthetic-password-alpha";
pub const START: u64 = 1_800_000_000;

#[derive(Clone)]
pub struct FakeClock(Arc<Mutex<(Duration, SystemTime)>>);

impl FakeClock {
    fn new() -> Self {
        let wall = UNIX_EPOCH + Duration::from_secs(START);
        Self(Arc::new(Mutex::new((Duration::from_secs(50), wall))))
    }

    /// Time passes while the computer is awake.
    pub fn pass(&self, seconds: u64) {
        self.0.lock().unwrap().0 += Duration::from_secs(seconds);
        self.sleep(seconds);
    }

    /// Time passes while the monotonic clock is stopped.
    pub fn sleep(&self, seconds: u64) {
        self.0.lock().unwrap().1 += Duration::from_secs(seconds);
    }

    /// The user sets the wall clock back.
    pub fn set_back(&self, seconds: u64) {
        self.0.lock().unwrap().1 -= Duration::from_secs(seconds);
    }
}

impl Clock for FakeClock {
    fn monotonic(&self) -> Duration {
        self.0.lock().unwrap().0
    }

    fn wall(&self) -> SystemTime {
        self.0.lock().unwrap().1
    }
}

pub struct Fixture {
    pub service: Service,
    pub clock: FakeClock,
    pub dir: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Fixture {
    /// A service without a vault.
    pub fn empty() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "lorexis-app-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let clock = FakeClock::new();
        let service = start(&dir, &clock);
        Self {
            service,
            clock,
            dir,
        }
    }

    /// A service with the empty vault `main.lvault` open.
    pub fn new() -> Self {
        let fixture = Self::empty();
        fixture
            .service
            .create_vault(&fixture.vault(), secret(PASSPHRASE))
            .unwrap();
        fixture
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    pub fn vault(&self) -> PathBuf {
        self.path("main.lvault")
    }

    /// Start the application again with the same configuration.
    pub fn restart(&mut self) {
        self.service = start(&self.dir, &self.clock);
    }

    pub fn unlock(&self, passphrase: &str) -> Result<SessionView, AppError> {
        self.service.unlock(secret(passphrase))
    }

    pub fn add(&self, draft: EntryDraft) -> EntryDetail {
        self.service.save(draft).unwrap()
    }

    pub fn reveal(&self, id: &str, field: FieldRef) -> String {
        let value = self.service.reveal(id, &field).unwrap();
        value.expose().to_owned()
    }

    pub fn titles(&self, query: &ListQuery) -> Vec<String> {
        let list = self.service.list(query).unwrap();
        list.entries.into_iter().map(|entry| entry.title).collect()
    }

    pub fn all_titles(&self) -> Vec<String> {
        self.titles(&ListQuery::default())
    }

    /// Change the vault file as another program with the passphrase would.
    pub fn elsewhere(
        &self,
        change: impl FnOnce(&UnlockedVault, &vault_format::v1::VaultSnapshot) -> Staged,
    ) {
        write_elsewhere(&self.vault(), change);
    }

    pub fn add_elsewhere(&self, title: &str) {
        let entry = Entry::new(title, START).unwrap();
        self.elsewhere(|vault, snapshot| {
            let encoded = entry.encode().unwrap();
            vault.insert_record(snapshot, &encoded).unwrap().1
        });
    }
}

fn start(dir: &Path, clock: &FakeClock) -> Service {
    Service::with_profile(
        &dir.join("config"),
        Box::new(clock.clone()),
        KdfProfile::V1_MINIMUM,
    )
}

pub fn write_elsewhere(
    path: &Path,
    change: impl FnOnce(&UnlockedVault, &vault_format::v1::VaultSnapshot) -> Staged,
) {
    let mut store = VaultStore::open(path).unwrap();
    let snapshot = store.load().unwrap();
    let vault = UnlockedVault::unlock(&snapshot, PASSPHRASE.as_bytes()).unwrap();
    let staged = change(&vault, &snapshot);
    store.commit(&snapshot, &staged.snapshot).unwrap();
}

pub fn secret(text: &str) -> SecretText {
    SecretText::new(Zeroizing::new(text.to_owned()))
}

pub fn set(text: &str) -> SecretEdit {
    SecretEdit::Set {
        value: secret(text),
    }
}

/// A login with a username and [`PASSWORD`].
pub fn login(title: &str) -> EntryDraft {
    EntryDraft {
        id: None,
        revision: None,
        kind: EntryKind::Login,
        title: title.to_owned(),
        username: "synthetic-user".to_owned(),
        url: String::new(),
        category: None,
        tags: Vec::new(),
        favorite: false,
        password: set(PASSWORD),
        notes: SecretEdit::Keep,
        custom_fields: Vec::new(),
    }
}

pub fn note(title: &str) -> EntryDraft {
    EntryDraft {
        kind: EntryKind::Note,
        username: String::new(),
        password: SecretEdit::Keep,
        notes: set("synthetic note text"),
        ..login(title)
    }
}

/// A draft that changes nothing.
pub fn edit(detail: &EntryDetail) -> EntryDraft {
    EntryDraft {
        id: Some(detail.id.clone()),
        revision: Some(detail.revision.clone()),
        kind: detail.kind,
        title: detail.title.clone(),
        username: detail.username.clone(),
        url: detail.url.clone(),
        category: detail.category.clone(),
        tags: detail.tags.clone(),
        favorite: detail.favorite,
        password: SecretEdit::Keep,
        notes: SecretEdit::Keep,
        custom_fields: detail
            .custom_fields
            .iter()
            .map(|field| vault_app::CustomFieldDraft {
                name: field.name.clone(),
                hidden: field.hidden,
                value: SecretEdit::Keep,
            })
            .collect(),
    }
}

pub fn code<T: std::fmt::Debug>(result: Result<T, AppError>) -> ErrorCode {
    result.unwrap_err().code
}

pub fn invalid_field<T: std::fmt::Debug>(result: Result<T, AppError>) -> &'static str {
    let error = result.unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidInput);
    error.field.unwrap()
}
