//! Values that cross between the service and an interface. Only
//! [`SecretText`] carries a secret.

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

/// A secret string. It is wiped when dropped and never shown by `Debug`.
/// Serializing it copies the secret into the caller's output.
#[derive(Clone, Default)]
pub struct SecretText(Zeroizing<String>);

impl SecretText {
    #[must_use]
    pub fn new(value: Zeroizing<String>) -> Self {
        Self(value)
    }

    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn into_inner(self) -> Zeroizing<String> {
        self.0
    }
}

impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText(..)")
    }
}

impl Serialize for SecretText {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretText {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self(Zeroizing::new(value)))
    }
}

/// Where the application is in its lifecycle.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SessionPhase {
    /// No vault is selected: show the welcome screen.
    NoVault,
    Locked,
    Unlocked,
}

/// A vault file described for display.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultRef {
    /// The file name without its extension.
    pub name: String,
    /// The containing directory, for display only.
    pub location: String,
}

impl VaultRef {
    pub(crate) fn of(path: &Path) -> Self {
        let text = |part: Option<&std::ffi::OsStr>| {
            part.map_or_else(String::new, |part| part.to_string_lossy().into_owned())
        };
        Self {
            name: text(path.file_stem()),
            location: text(path.parent().map(Path::as_os_str)),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionView {
    pub phase: SessionPhase,
    pub vault: Option<VaultRef>,
}

/// Why a session ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LockReason {
    User,
    Idle,
    /// The computer slept past the idle limit.
    Sleep,
    /// Another program changed the passphrase or key, or replaced the file,
    /// or the changed file could not be read again.
    Changed,
}

/// Derived from the stored fields; see "Secure notes" in ADR 0011.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EntryKind {
    Login,
    Note,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum View {
    #[default]
    All,
    Logins,
    Notes,
    Favorites,
    Trash,
}

/// Which entries to list. Filters combine. `text` matches title, username,
/// URL, category and tags without case, never a secret.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct ListQuery {
    pub view: View,
    pub text: String,
    pub category: Option<String>,
    pub tag: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntrySummary {
    /// The record identifier as 32 lowercase hexadecimal digits.
    pub id: String,
    pub kind: EntryKind,
    pub title: String,
    pub username: String,
    /// The host of the URL, if it has one.
    pub host: Option<String>,
    pub category: Option<String>,
    pub favorite: bool,
    /// Unix seconds.
    pub modified: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NamedCount {
    pub name: String,
    pub count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryList {
    /// Sorted by title without case, then identifier.
    pub entries: Vec<EntrySummary>,
    /// Over all entries outside the trash, sorted by name.
    pub categories: Vec<NamedCount>,
    pub tags: Vec<NamedCount>,
}

/// Facts computed from the vault's contents. Nothing here is estimated.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overview {
    pub logins: usize,
    pub notes: usize,
    pub favorites: usize,
    pub trashed: usize,
    /// Logins outside the trash that have no password.
    pub without_password: Vec<EntrySummary>,
    /// Logins whose password has fewer than 12 characters.
    pub short_passwords: Vec<EntrySummary>,
    /// Groups of logins that share one password.
    pub reused_passwords: Vec<ReusedGroup>,
    /// The most recently changed entries, newest first, at most six.
    pub recent: Vec<EntrySummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReusedGroup {
    pub entries: Vec<EntrySummary>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomFieldView {
    pub name: String,
    pub hidden: bool,
    /// Present only for a field that is not hidden.
    pub value: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryView {
    /// Position for [`FieldRef::History`]; 0 is the newest.
    pub index: usize,
    pub replaced_at: u64,
}

/// An entry without its secrets.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryDetail {
    pub id: String,
    pub kind: EntryKind,
    /// Identifies these exact contents. Send it back when saving.
    pub revision: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub has_password: bool,
    pub has_notes: bool,
    pub custom_fields: Vec<CustomFieldView>,
    pub history: Vec<HistoryView>,
    pub created: u64,
    pub modified: u64,
    pub trashed_at: Option<u64>,
    /// Only in the answer to a save: the replaced password did not fit into
    /// the entry, so it and all former passwords are gone.
    pub history_dropped: bool,
}

/// One field of one entry.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum FieldRef {
    Username,
    Url,
    Password,
    Notes,
    Custom {
        name: String,
    },
    /// A former password. Positions shift when the password changes, so
    /// `revision` names the [`EntryDetail`] that `index` was read from.
    History {
        index: usize,
        revision: String,
    },
}

/// What to do with a secret field when saving.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", tag = "action")]
pub enum SecretEdit {
    /// Leave the stored value alone; for a new entry, leave it empty.
    #[default]
    Keep,
    Set {
        value: SecretText,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CustomFieldDraft {
    pub name: String,
    pub hidden: bool,
    /// `Keep` refers to the stored field of the same name and is invalid if
    /// there is none or if `hidden` would change.
    pub value: SecretEdit,
}

/// The complete desired state of an entry.
#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EntryDraft {
    /// `None` creates an entry.
    pub id: Option<String>,
    /// The revision being edited; required with `id`.
    pub revision: Option<String>,
    pub kind: EntryKind,
    pub title: String,
    pub username: String,
    pub url: String,
    pub category: Option<String>,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub password: SecretEdit,
    pub notes: SecretEdit,
    /// Replaces the stored list; a missing field is removed.
    pub custom_fields: Vec<CustomFieldDraft>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct GeneratorOptions {
    /// 8 to 128.
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 24,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Theme {
    #[default]
    System,
    Light,
    Dark,
}

/// Minutes without activity before locking: 1 to 120.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AutoLock(pub u16);

/// Seconds before the clipboard is cleared: 10 to 300.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClipboardClear(pub u16);

/// Preferences. They hold no secret and are stored as plain JSON.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct Settings {
    pub theme: Theme,
    pub auto_lock_minutes: AutoLock,
    pub clipboard_seconds: ClipboardClear,
    /// Lock when the window is minimized.
    pub lock_on_minimize: bool,
    /// Ask the system to leave the window out of screen captures.
    pub hide_from_capture: bool,
    pub generator: GeneratorOptions,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: Theme::System,
            auto_lock_minutes: AutoLock(5),
            clipboard_seconds: ClipboardClear(30),
            lock_on_minimize: false,
            hide_from_capture: true,
            generator: GeneratorOptions::default(),
        }
    }
}

/// The result of a verified backup, export, check or restore.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageInfo {
    pub file: VaultRef,
    pub records: usize,
}
