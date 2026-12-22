//! The CLI configuration file: a few non-secret defaults.
//!
//! The file holds `key = value` lines, `#` comments, and blank lines. It is
//! managed by `lvault config set` and `lvault config unset`, which rewrite it
//! atomically (a new temporary file in the same directory, flushed, then
//! renamed over the old one). Concurrent writers do not merge: the last rename
//! wins. The rename replaces the path itself, so if the configuration file is
//! a symbolic link, `set` and `unset` replace the link with a regular file and
//! leave the link's target unchanged. The file never holds secrets, and no key
//! accepts one.
//!
//! Supported keys:
//!
//! * `vault`: the default vault path, used when neither `--vault` nor
//!   `LVAULT_VAULT` is given. It must be an absolute path.
//! * `generate.length`: the default generated password length, 8 to 128.
//!
//! A malformed file is an error that names the file and the line number but
//! never the line's content, so a command never falls back silently to a
//! different vault. `lvault config path` and `lvault config unset` still work
//! on a malformed file.

use std::ffi::OsString;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::error::{CliError, NOT_FOUND, USAGE};
use crate::generate;
use crate::text::{is_invisible_format, path_text};

/// The largest configuration file accepted.
const MAX_FILE_BYTES: u64 = 64 * 1024;
/// The longest accepted vault path, in bytes.
const MAX_PATH_BYTES: usize = 4096;

/// Every supported key, in display order, with a short description.
pub const KEYS: [(&str, &str); 2] = [
    (
        "vault",
        "default vault path when --vault and LVAULT_VAULT are absent (absolute path)",
    ),
    (
        "generate.length",
        "default generated password length (8-128)",
    ),
];

const HEADER: &str =
    "# LorexisVault CLI configuration. Managed by `lvault config`; holds no secrets.\n";

/// Parsed and validated settings.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Config {
    pub vault: Option<PathBuf>,
    pub generate_length: Option<usize>,
}

impl Config {
    /// The stored text of a key, if set.
    pub fn get(&self, key: &str) -> Option<String> {
        match key {
            "vault" => self.vault.as_ref().map(|path| path.display().to_string()),
            "generate.length" => self.generate_length.map(|length| length.to_string()),
            _ => None,
        }
    }
}

/// Where the configuration file lives: `LVAULT_CONFIG`, then the platform
/// configuration directory.
pub fn file_path() -> Result<PathBuf, CliError> {
    file_path_with(|name| std::env::var_os(name))
}

fn file_path_with(env: impl Fn(&str) -> Option<OsString>) -> Result<PathBuf, CliError> {
    if let Some(path) = env("LVAULT_CONFIG").filter(|path| !path.is_empty()) {
        let path = PathBuf::from(path);
        if !path.is_absolute() {
            return Err(CliError::new(
                USAGE,
                "LVAULT_CONFIG must be an absolute path",
            ));
        }
        return Ok(path);
    }
    default_file(&env).ok_or_else(|| {
        CliError::runtime(
            "cannot determine the configuration file location; set LVAULT_CONFIG to an absolute path",
        )
    })
}

fn absolute_dir(env: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<PathBuf> {
    env(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[cfg(windows)]
fn default_file(env: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute_dir(env, "APPDATA").map(|dir| dir.join("LorexisVault").join("config"))
}

#[cfg(target_os = "macos")]
fn default_file(env: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute_dir(env, "HOME").map(|home| {
        home.join("Library")
            .join("Application Support")
            .join("LorexisVault")
            .join("config")
    })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn default_file(env: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute_dir(env, "XDG_CONFIG_HOME")
        .or_else(|| absolute_dir(env, "HOME").map(|home| home.join(".config")))
        .map(|dir| dir.join("lorexisvault").join("config"))
}

/// Load the configuration file. A missing file is an empty configuration.
pub fn load() -> Result<Config, CliError> {
    let path = file_path()?;
    match read(&path)? {
        None => Ok(Config::default()),
        Some(text) => parse(&text).map_err(|error| error.at(&path)),
    }
}

/// Read the file text, or `None` if it does not exist.
fn read(path: &Path) -> Result<Option<String>, CliError> {
    use std::io::Read as _;
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(CliError::runtime(format!(
                "could not read the configuration file {}: {}",
                path_text(path),
                error.kind()
            )));
        }
    };
    let mut bytes = Vec::new();
    file.take(MAX_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| {
            CliError::runtime(format!(
                "could not read the configuration file {}: {}",
                path_text(path),
                error.kind()
            ))
        })?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(CliError::runtime(format!(
            "the configuration file {} is larger than 64 KiB",
            path_text(path)
        )));
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        CliError::runtime(format!(
            "the configuration file {} is not UTF-8",
            path_text(path)
        ))
    })
}

/// A parse failure without the file path, which the caller adds.
#[derive(Debug, Eq, PartialEq)]
pub struct ParseError {
    line: usize,
    reason: &'static str,
}

impl ParseError {
    fn at(&self, path: &Path) -> CliError {
        CliError::runtime(format!(
            "the configuration file {} is invalid at line {}: {}; fix it or run lvault config unset",
            path_text(path),
            self.line,
            self.reason
        ))
    }
}

/// Split a line into key and value, or `None` for a blank or comment line.
fn split(line: &str) -> Option<Result<(&str, &str), &'static str>> {
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return None;
    }
    Some(
        trimmed
            .split_once('=')
            .map(|(key, value)| (key.trim(), value.trim()))
            .ok_or("expected key = value"),
    )
}

/// Parse and validate the whole file. Unknown and repeated keys are errors.
pub fn parse(text: &str) -> Result<Config, ParseError> {
    let mut config = Config::default();
    let mut seen: Vec<&str> = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let fail = |reason| ParseError {
            line: index + 1,
            reason,
        };
        let Some(pair) = split(line) else {
            continue;
        };
        let (key, value) = pair.map_err(fail)?;
        if !KEYS.iter().any(|(known, _)| *known == key) {
            return Err(fail("unknown key"));
        }
        if seen.contains(&key) {
            return Err(fail("the key is set more than once"));
        }
        seen.push(key);
        apply(&mut config, key, value).map_err(fail)?;
    }
    Ok(config)
}

/// Validate `value` for `key` and store it in `config`.
fn apply(config: &mut Config, key: &str, value: &str) -> Result<(), &'static str> {
    match key {
        "vault" => config.vault = Some(validate_vault(value)?),
        "generate.length" => config.generate_length = Some(validate_length(value)?),
        _ => return Err("unknown key"),
    }
    Ok(())
}

fn validate_vault(value: &str) -> Result<PathBuf, &'static str> {
    if value.is_empty() {
        return Err("the vault path is empty");
    }
    if value.len() > MAX_PATH_BYTES {
        return Err("the vault path is longer than 4096 bytes");
    }
    if value
        .chars()
        .any(|c| c.is_control() || is_invisible_format(c))
    {
        return Err("the vault path contains a control or invisible format character");
    }
    let path = PathBuf::from(value);
    if !path.is_absolute() {
        return Err("the vault path must be absolute");
    }
    if vault_storage::has_reserved_suffix(&path) {
        return Err(
            "the vault path is reserved (it looks like a SQLite sidecar or a temporary file)",
        );
    }
    Ok(path)
}

fn validate_length(value: &str) -> Result<usize, &'static str> {
    value
        .parse::<usize>()
        .ok()
        .filter(|length| (generate::MIN_LENGTH..=generate::MAX_LENGTH).contains(length))
        .ok_or("generate.length must be a whole number from 8 to 128")
}

/// Check a key name given on the command line.
fn known_key(key: &str) -> Result<(), CliError> {
    if KEYS.iter().any(|(known, _)| *known == key) {
        Ok(())
    } else {
        Err(CliError::usage(
            "unknown configuration key; run lvault config keys",
        ))
    }
}

/// Rewrite `text` with `key` set to `value`, keeping comments and other keys.
fn set_in(text: &str, key: &str, value: &str) -> String {
    let mut out = String::new();
    let mut replaced = false;
    for line in text.lines() {
        match split(line) {
            Some(Ok((existing, _))) if existing == key => {
                if !replaced {
                    out.push_str(&format!("{key} = {value}\n"));
                    replaced = true;
                }
            }
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    if out.is_empty() {
        out.push_str(HEADER);
    }
    if !replaced {
        out.push_str(&format!("{key} = {value}\n"));
    }
    out
}

/// Rewrite `text` without any line that sets `key`. Returns whether a line
/// was removed. Works on files that do not otherwise validate.
fn unset_in(text: &str, key: &str) -> (String, bool) {
    let mut out = String::new();
    let mut removed = false;
    for line in text.lines() {
        match split(line) {
            Some(Ok((existing, _))) if existing == key => removed = true,
            _ => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    (out, removed)
}

/// How many temporary names `write_atomic` tries before giving up.
const TEMP_ATTEMPTS: u32 = 16;

/// Write `contents` to `path` atomically: a new file next to it, flushed to
/// disk, then renamed over the target. If any step fails after this call
/// created the temporary file, that file is removed; a name that already
/// exists is never touched, and a fresh name is tried instead.
fn write_atomic(path: &Path, contents: &str) -> Result<(), CliError> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "config".to_owned());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    write_atomic_with(path, contents, |attempt| {
        format!(".{name}.tmp-{}-{nanos}-{attempt}", std::process::id())
    })
}

fn write_atomic_with(
    path: &Path,
    contents: &str,
    temp_name: impl Fn(u32) -> String,
) -> Result<(), CliError> {
    let failed = |what: &str, error: std::io::Error| {
        CliError::runtime(format!(
            "could not {what} the configuration file {}: {}",
            path_text(path),
            error.kind()
        ))
    };
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent).map_err(|error| failed("create the directory of", error))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut attempt = 0;
    let (temp, mut file) = loop {
        let temp = parent.join(temp_name(attempt));
        match options.open(&temp) {
            // Only from here on is the temporary file ours to remove.
            Ok(file) => break (temp, file),
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists
                    && attempt + 1 < TEMP_ATTEMPTS =>
            {
                attempt += 1;
            }
            Err(error) => return Err(failed("write", error)),
        }
    };
    let result = (|| {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        #[cfg(unix)]
        if let Ok(dir) = std::fs::File::open(parent) {
            // Persist the rename; a failure here leaves a valid file.
            let _ = dir.sync_all();
        }
        Ok(())
    })();
    result.map_err(|error| {
        let _ = std::fs::remove_file(&temp);
        failed("write", error)
    })
}

/// `lvault config get KEY`: print the stored value; exit 5 if unset.
pub fn get(key: &str) -> Result<String, CliError> {
    known_key(key)?;
    load()?.get(key).ok_or_else(|| {
        CliError::new(
            NOT_FOUND,
            "the key is not set in the configuration file; its built-in default applies",
        )
    })
}

/// Reject a value with leading or trailing whitespace (Unicode whitespace
/// included). The file trims values on reload, so storing one would change
/// it silently.
fn check_untrimmed(value: &str) -> Result<(), CliError> {
    if value.trim() != value {
        return Err(CliError::new(
            USAGE,
            "invalid value: it must not start or end with whitespace",
        ));
    }
    Ok(())
}

/// `lvault config set KEY VALUE`: validate and store one value.
pub fn set(key: &str, value: &str) -> Result<PathBuf, CliError> {
    known_key(key)?;
    check_untrimmed(value)?;
    let mut probe = Config::default();
    apply(&mut probe, key, value)
        .map_err(|reason| CliError::new(USAGE, format!("invalid value: {reason}")))?;
    let path = file_path()?;
    let text = read(&path)?.unwrap_or_default();
    parse(&text).map_err(|error| error.at(&path))?;
    let next = set_in(&text, key, value);
    parse(&next).map_err(|error| error.at(&path))?;
    write_atomic(&path, &next)?;
    Ok(path)
}

/// `lvault config unset KEY`: remove one value. Returns whether it was set.
pub fn unset(key: &str) -> Result<(PathBuf, bool), CliError> {
    known_key(key)?;
    let path = file_path()?;
    let Some(text) = read(&path)? else {
        return Ok((path, false));
    };
    let (next, removed) = unset_in(&text, key);
    if removed {
        write_atomic(&path, &next)?;
    }
    Ok((path, removed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    const ABSOLUTE: &str = r"C:\synthetic\vault.lvault";
    #[cfg(not(windows))]
    const ABSOLUTE: &str = "/synthetic/vault.lvault";

    #[test]
    fn parses_known_keys_comments_and_blank_lines() {
        let text = format!("# comment\n\n  vault = {ABSOLUTE}  \r\ngenerate.length=40\n");
        let config = parse(&text).unwrap();
        assert_eq!(config.vault, Some(PathBuf::from(ABSOLUTE)));
        assert_eq!(config.generate_length, Some(40));
        assert_eq!(config.get("generate.length").as_deref(), Some("40"));
        assert_eq!(parse("").unwrap(), Config::default());
    }

    #[test]
    fn rejects_unknown_repeated_and_invalid_values_by_line() {
        let cases = [
            ("synthetic-secret = x\n", 1),
            ("generate.length = 9\ngenerate.length = 10\n", 2),
            ("# ok\nno equals sign here\n", 2),
            ("vault = relative/path\n", 1),
            ("vault =\n", 1),
            ("generate.length = 7\n", 1),
            ("generate.length = 129\n", 1),
            ("generate.length = twelve\n", 1),
        ];
        for (text, line) in cases {
            let error = parse(text).unwrap_err();
            assert_eq!(error.line, line, "{text:?}");
            let message = error.at(Path::new("cfg")).message;
            assert!(!message.contains("synthetic-secret"), "{message}");
            assert!(!message.contains("twelve"), "{message}");
        }
        let reserved = format!("vault = {ABSOLUTE}-journal\n");
        assert!(parse(&reserved).is_err());
        let control = format!("vault = {ABSOLUTE}\u{1b}x\n");
        assert!(parse(&control).is_err());
        for invisible in ['\u{202e}', '\u{200b}', '\u{2066}', '\u{feff}', '\u{ad}'] {
            let text = format!("vault = {ABSOLUTE}{invisible}x\n");
            assert!(parse(&text).is_err(), "{invisible:?}");
        }
    }

    #[test]
    fn set_and_unset_rewrite_only_the_key() {
        let text = "# keep me\ngenerate.length = 12\n";
        let next = set_in(text, "generate.length", "30");
        assert_eq!(next, "# keep me\ngenerate.length = 30\n");
        let next = set_in(&next, "vault", ABSOLUTE);
        assert_eq!(
            parse(&next).unwrap(),
            Config {
                vault: Some(PathBuf::from(ABSOLUTE)),
                generate_length: Some(30),
            }
        );
        let (next, removed) = unset_in(&next, "generate.length");
        assert!(removed);
        assert!(next.starts_with("# keep me\n"));
        assert_eq!(parse(&next).unwrap().generate_length, None);
        let (_, removed) = unset_in(&next, "generate.length");
        assert!(!removed);
        assert!(set_in("", "vault", ABSOLUTE).starts_with(HEADER));
    }

    #[test]
    fn set_rejects_surrounding_whitespace() {
        for value in [
            " 12",
            "12 ",
            "\t12",
            "12\u{00a0}",
            "\u{2003}12",
            "12\u{3000}",
        ] {
            let error = check_untrimmed(value).unwrap_err();
            assert_eq!(error.code, USAGE, "{value:?}");
            assert!(!error.message.contains("12"));
        }
        assert!(check_untrimmed("12").is_ok());
        assert!(check_untrimmed(&format!("{ABSOLUTE} with inner space")).is_ok());
    }

    #[test]
    fn unset_works_on_a_malformed_file() {
        let (next, removed) = unset_in("generate.length = 7\n", "generate.length");
        assert!(removed);
        assert_eq!(parse(&next).unwrap(), Config::default());
    }

    #[test]
    fn atomic_write_replaces_the_file_and_leaves_no_temporary_files() {
        let dir = std::env::temp_dir().join(format!("lvault-config-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("config");
        write_atomic(&path, "generate.length = 10\n").unwrap();
        write_atomic(&path, "generate.length = 11\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "generate.length = 11\n"
        );
        let names: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from("config")]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn atomic_write_never_removes_a_temporary_name_it_did_not_create() {
        let dir = std::env::temp_dir().join(format!("lvault-config-taken-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config");
        let name = |attempt: u32| format!(".config.tmp-synthetic-{attempt}");
        // Another writer holds the first name: it is skipped and kept.
        std::fs::write(dir.join(name(0)), "synthetic other writer").unwrap();
        write_atomic_with(&path, "generate.length = 10\n", name).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join(name(0))).unwrap(),
            "synthetic other writer"
        );
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "generate.length = 10\n"
        );
        assert!(!dir.join(name(1)).exists());

        // A failure after this call created its file removes only that file.
        let blocked = dir.join("blocked");
        std::fs::create_dir_all(blocked.join("occupied")).unwrap();
        let error = write_atomic_with(&blocked, "x\n", name).unwrap_err();
        assert_eq!(error.code, crate::error::RUNTIME);
        assert!(dir.join(name(0)).exists());
        assert!(!dir.join(name(1)).exists());

        // When every name is taken, nothing is removed.
        let all_taken = |_: u32| ".config.tmp-synthetic-0".to_owned();
        assert!(write_atomic_with(&path, "y\n", all_taken).is_err());
        assert!(dir.join(name(0)).exists());
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "generate.length = 10\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_replaces_a_symlink_with_a_regular_file() {
        let dir = std::env::temp_dir().join(format!("lvault-config-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        std::fs::write(&target, "generate.length = 9\n").unwrap();
        let link = dir.join("config");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        write_atomic(&link, "generate.length = 10\n").unwrap();
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_file()
        );
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            "generate.length = 9\n"
        );
        assert_eq!(
            std::fs::read_to_string(&link).unwrap(),
            "generate.length = 10\n"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn file_location_prefers_lvault_config() {
        let absolute = format!("{ABSOLUTE}.conf");
        let env = |name: &str| (name == "LVAULT_CONFIG").then(|| OsString::from(&absolute));
        assert_eq!(file_path_with(env).unwrap(), PathBuf::from(&absolute));
        // A relative value is refused rather than resolved against the
        // working directory.
        let relative =
            |name: &str| (name == "LVAULT_CONFIG").then(|| OsString::from("custom.conf"));
        let error = file_path_with(relative).unwrap_err();
        assert_eq!(error.code, USAGE);
        assert!(error.message.contains("absolute"));
        let none = |_: &str| None;
        assert!(file_path_with(none).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_lives_under_appdata() {
        let env = |name: &str| (name == "APPDATA").then(|| OsString::from(r"C:\Data"));
        assert_eq!(
            file_path_with(env).unwrap(),
            PathBuf::from(r"C:\Data\LorexisVault\config")
        );
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_file_prefers_xdg_config_home() {
        let env = |name: &str| match name {
            "XDG_CONFIG_HOME" => Some(OsString::from("/xdg")),
            "HOME" => Some(OsString::from("/home/u")),
            _ => None,
        };
        assert_eq!(
            file_path_with(env).unwrap(),
            PathBuf::from("/xdg/lorexisvault/config")
        );
        let env = |name: &str| (name == "HOME").then(|| OsString::from("/home/u"));
        assert_eq!(
            file_path_with(env).unwrap(),
            PathBuf::from("/home/u/.config/lorexisvault/config")
        );
    }
}
