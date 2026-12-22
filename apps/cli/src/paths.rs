//! Vault location resolution from flags and environment variables only.

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::PathBuf;

use crate::error::CliError;

/// Where the vault path came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Source {
    Flag,
    Env,
    Default,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Flag => "--vault option",
            Self::Env => "LVAULT_VAULT environment variable",
            Self::Default => "platform default",
        })
    }
}

/// Resolve the vault path: `--vault`, then `LVAULT_VAULT`, then the platform
/// default under the user's data directory.
pub fn resolve(flag: Option<&OsStr>) -> Result<(PathBuf, Source), CliError> {
    resolve_with(flag, |name| std::env::var_os(name))
}

fn resolve_with(
    flag: Option<&OsStr>,
    env: impl Fn(&str) -> Option<OsString>,
) -> Result<(PathBuf, Source), CliError> {
    if let Some(path) = flag {
        if path.is_empty() {
            return Err(CliError::usage("--vault needs a non-empty path"));
        }
        return Ok((PathBuf::from(path), Source::Flag));
    }
    if let Some(path) = env("LVAULT_VAULT").filter(|path| !path.is_empty()) {
        return Ok((PathBuf::from(path), Source::Env));
    }
    default_path(&env)
        .map(|path| (path, Source::Default))
        .ok_or_else(|| {
            CliError::runtime(
                "cannot determine the default vault location; use --vault or set LVAULT_VAULT",
            )
        })
}

/// An absolute directory from an environment variable.
fn absolute_dir(env: &impl Fn(&str) -> Option<OsString>, name: &str) -> Option<PathBuf> {
    env(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

#[cfg(windows)]
fn default_path(env: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute_dir(env, "APPDATA").map(|dir| dir.join("LorexisVault").join("vault.lvault"))
}

#[cfg(target_os = "macos")]
fn default_path(env: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute_dir(env, "HOME").map(|home| {
        home.join("Library")
            .join("Application Support")
            .join("LorexisVault")
            .join("vault.lvault")
    })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn default_path(env: &impl Fn(&str) -> Option<OsString>) -> Option<PathBuf> {
    absolute_dir(env, "XDG_DATA_HOME")
        .or_else(|| absolute_dir(env, "HOME").map(|home| home.join(".local").join("share")))
        .map(|dir| dir.join("lorexisvault").join("vault.lvault"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn no_env(_: &str) -> Option<OsString> {
        None
    }

    #[test]
    fn flag_wins_over_environment() {
        let env = |_: &str| Some(OsString::from("/env/vault"));
        let (path, source) = resolve_with(Some(OsStr::new("flag.lvault")), env).unwrap();
        assert_eq!(path, PathBuf::from("flag.lvault"));
        assert_eq!(source, Source::Flag);
    }

    #[test]
    fn environment_wins_over_default() {
        let env = |name: &str| (name == "LVAULT_VAULT").then(|| OsString::from("env.lvault"));
        assert_eq!(
            resolve_with(None, env).unwrap(),
            (PathBuf::from("env.lvault"), Source::Env)
        );
    }

    #[test]
    fn empty_values_are_rejected_or_ignored() {
        assert!(resolve_with(Some(OsStr::new("")), no_env).is_err());
        let env = |name: &str| (name == "LVAULT_VAULT").then(OsString::new);
        assert!(resolve_with(None, env).is_err());
    }

    #[test]
    fn relative_data_directories_are_ignored() {
        let env = |_: &str| Some(OsString::from("relative"));
        let env = move |name: &str| {
            if name == "LVAULT_VAULT" {
                None
            } else {
                env(name)
            }
        };
        assert!(resolve_with(None, env).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_uses_appdata() {
        let env = |name: &str| (name == "APPDATA").then(|| OsString::from(r"C:\Data"));
        let (path, source) = resolve_with(None, env).unwrap();
        assert_eq!(path, PathBuf::from(r"C:\Data\LorexisVault\vault.lvault"));
        assert_eq!(source, Source::Default);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_default_prefers_xdg_data_home() {
        let env = |name: &str| match name {
            "XDG_DATA_HOME" => Some(OsString::from("/xdg")),
            "HOME" => Some(OsString::from("/home/u")),
            _ => None,
        };
        assert_eq!(
            resolve_with(None, env).unwrap().0,
            PathBuf::from("/xdg/lorexisvault/vault.lvault")
        );
        let env = |name: &str| (name == "HOME").then(|| OsString::from("/home/u"));
        assert_eq!(
            resolve_with(None, env).unwrap().0,
            PathBuf::from("/home/u/.local/share/lorexisvault/vault.lvault")
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_default_uses_application_support() {
        let env = |name: &str| (name == "HOME").then(|| OsString::from("/Users/u"));
        assert_eq!(
            resolve_with(None, env).unwrap().0,
            PathBuf::from("/Users/u/Library/Application Support/LorexisVault/vault.lvault")
        );
    }
}
