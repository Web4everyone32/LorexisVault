//! Preferences and the last vault's location, as two small JSON files. Two
//! files, so damage to one does not lose the other. Neither holds a secret.

use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use vault_core::{MAX_GENERATED_LENGTH, MIN_GENERATED_LENGTH};

use crate::{AppError, ErrorCode, GeneratorOptions, Settings};

const SETTINGS_FILE: &str = "settings.json";
const LAST_VAULT_FILE: &str = "last-vault.json";
/// Far above any valid file, so a wrong file is not read into memory.
const MAX_BYTES: u64 = 64 * 1024;
const TEMP_ATTEMPTS: u32 = 16;

static TEMP_COUNTER: AtomicU32 = AtomicU32::new(0);

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LastVault {
    path: PathBuf,
}

pub(crate) struct ConfigDir(PathBuf);

impl ConfigDir {
    pub(crate) fn new(dir: &Path) -> Self {
        Self(dir.to_path_buf())
    }

    /// The stored settings, or the defaults if they are missing, malformed or
    /// out of range.
    pub(crate) fn load_settings(&self) -> Settings {
        read_json(&self.0.join(SETTINGS_FILE))
            .filter(|settings| validate(settings).is_ok())
            .unwrap_or_default()
    }

    pub(crate) fn store_settings(&self, settings: &Settings) -> Result<(), AppError> {
        self.store(SETTINGS_FILE, settings)
    }

    /// The last vault's path. The file is not looked for, because a network
    /// share that is out of reach would delay the start; unlocking reports a
    /// vault that is missing.
    pub(crate) fn load_last_vault(&self) -> Option<PathBuf> {
        let LastVault { path } = read_json(&self.0.join(LAST_VAULT_FILE))?;
        path.is_absolute().then_some(path)
    }

    pub(crate) fn store_last_vault(&self, path: &Path) -> Result<(), AppError> {
        self.store(
            LAST_VAULT_FILE,
            &LastVault {
                path: path.to_path_buf(),
            },
        )
    }

    fn store(&self, name: &str, value: &impl Serialize) -> Result<(), AppError> {
        let bytes =
            serde_json::to_vec_pretty(value).map_err(|_| AppError::new(ErrorCode::Internal))?;
        write_atomic(&self.0, name, &bytes).map_err(|_| AppError::new(ErrorCode::Io))
    }
}

/// Check every range. The error names the setting.
pub(crate) fn validate(settings: &Settings) -> Result<(), AppError> {
    if !(1..=120).contains(&settings.auto_lock_minutes.0) {
        return Err(AppError::invalid("autoLockMinutes"));
    }
    if !(10..=300).contains(&settings.clipboard_seconds.0) {
        return Err(AppError::invalid("clipboardSeconds"));
    }
    let GeneratorOptions {
        length,
        lowercase,
        uppercase,
        digits,
        symbols,
    } = settings.generator;
    if !(MIN_GENERATED_LENGTH..=MAX_GENERATED_LENGTH).contains(&length)
        || !(lowercase || uppercase || digits || symbols)
    {
        return Err(AppError::invalid("generator"));
    }
    Ok(())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Write a new file in `dir`, flush it, and rename it over `name`. The new
/// file is removed if a step fails.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> io::Result<()> {
    create_private_dir(dir)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut attempt = 0;
    let (temp, mut file) = loop {
        let count = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temp = dir.join(format!(".{name}.{}-{count}.tmp", std::process::id()));
        match options.open(&temp) {
            Ok(file) => break (temp, file),
            Err(error)
                if error.kind() == ErrorKind::AlreadyExists && attempt + 1 < TEMP_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(error) => return Err(error),
        }
    };
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| fs::rename(&temp, dir.join(name)));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
        return result;
    }
    #[cfg(unix)]
    if let Ok(dir) = File::open(dir) {
        // Persist the rename; a failure here leaves a valid file.
        let _ = dir.sync_all();
    }
    Ok(())
}

fn create_private_dir(dir: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(dir)
}
