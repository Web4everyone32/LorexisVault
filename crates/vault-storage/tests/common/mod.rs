//! Shared synthetic fixtures for the storage tests.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use vault_core::{KdfProfile, Staged, UnlockedVault};
use vault_format::v1::{RecordId, VaultSnapshot};

pub const PASSPHRASE: &[u8] = b"synthetic storage passphrase 4c1e";
pub const NEW_PASSPHRASE: &[u8] = b"synthetic replacement passphrase 9b2d";
pub const MARKER: &[u8] = b"SYNTHETIC-PLAINTEXT-MARKER-7f3a";
pub const PROFILE: KdfProfile = KdfProfile::V1_MINIMUM;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique, empty directory under the Cargo test temporary directory that
/// is removed on drop.
pub struct TestDir {
    path: PathBuf,
}

impl TestDir {
    pub fn new(name: &str) -> Self {
        let count = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
            "vault-storage-{name}-{}-{count}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// Names of all files in the directory, sorted.
    pub fn files(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// A fresh synthetic vault with two records containing the marker.
pub struct Fixture {
    pub snapshot: VaultSnapshot,
    pub session: UnlockedVault,
    pub first: RecordId,
    pub second: RecordId,
}

pub fn contents(label: &str) -> Vec<u8> {
    let mut contents = MARKER.to_vec();
    contents.extend_from_slice(b" ");
    contents.extend_from_slice(label.as_bytes());
    contents
}

pub fn fixture() -> Fixture {
    let Staged { snapshot, session } = UnlockedVault::create(PASSPHRASE, PROFILE).unwrap();
    let (first, staged) = session
        .insert_record(&snapshot, &contents("alpha"))
        .unwrap();
    let (second, staged) = staged
        .session
        .insert_record(&staged.snapshot, &contents("beta"))
        .unwrap();
    Fixture {
        snapshot: staged.snapshot,
        session: staged.session,
        first,
        second,
    }
}

/// Whether `needle` occurs anywhere in `haystack`.
pub fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}
