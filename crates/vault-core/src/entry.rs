//! Versioned credential entries stored as opaque record contents.
//!
//! An [`Entry`] is the plaintext that a client stores in one vault record. The
//! encoding is deterministic and strictly decoded. Encoding always writes
//! version 2; decoding accepts version 2 and the earlier version 1, which
//! decodes to an entry whose version 2 fields are empty.
//!
//! All integers are big-endian. Text is UTF-8.
//!
//! | Field | Prefix | Limit |
//! | --- | --- | --- |
//! | version | — | `2` (or `1`, see below) |
//! | title | u16 | 1 to 256 Unicode scalar values, no control characters |
//! | username | u16 | 1024 bytes |
//! | password | u16 | 4096 bytes |
//! | url | u16 | 4096 bytes |
//! | notes | u16 | 32768 bytes |
//! | favorite | — | one byte, `0` or `1` |
//! | created, modified | — | u64 Unix seconds |
//! | tags | u8 count | 64 tags of 1 to 64 bytes, u8 prefix, no control characters, strictly ascending |
//! | category | u8 | `0` for none, otherwise 1 to 64 bytes validated like a tag |
//! | trashed | — | one byte `0`, or `1` followed by a u64 Unix seconds |
//! | password history | u8 count | 20 items, oldest first: u64 replacement time, then a u16-prefixed password of 1 to 4096 bytes |
//! | custom fields | u8 count | 32 fields, strictly ascending by name bytes: u16-prefixed name (1 to 64 scalar values, no control characters), kind byte (`0` text, `1` hidden), u16-prefixed value of up to 32768 bytes |
//! | padding | u16 | that many `0x00` bytes |
//!
//! Version 1 is the same layout up to and including the tags, with nothing
//! after them.
//!
//! The padding makes the whole version 2 encoding exactly the smallest of
//! [`ENTRY_SIZE_BUCKETS`] that holds the unpadded fields (including the
//! padding's own length prefix), so a record's length reveals only its bucket.
//! This is plain length padding inside the already-encrypted plaintext, not a
//! cryptographic construction.
//!
//! A whole encoding, padding included, is at most [`MAX_ENTRY_BYTES`]. Every
//! mutator keeps that true, so an `Entry` always encodes. Mutators also reserve
//! the 8 bytes of the trashed time, so readers reject a version 2 entry that
//! is not trashed and whose unpadded length exceeds `MAX_ENTRY_BYTES - 8`. Decoding rejects
//! unknown versions, truncation, trailing data, invalid UTF-8, oversize fields
//! or lists, out-of-range flags and kinds, duplicate or unsorted tags and custom
//! fields, nonzero padding, and any padding length other than the canonical
//! one, so every accepted version 2 encoding re-encodes to the same bytes.
//!
//! Passwords, former passwords, notes, and custom field values are held in
//! buffers that are wiped on drop, and the [`fmt::Debug`] output redacts them.
//! Timestamps are supplied by the caller; this module never reads a clock.

mod duplicates;

use std::fmt;

use zeroize::Zeroizing;

pub use duplicates::{DuplicateGroups, duplicate_groups, normalized_host};

/// The entry encoding version that [`Entry::encode`] writes.
pub const ENTRY_VERSION: u8 = 2;
/// The earlier entry encoding version, still accepted by [`Entry::decode`].
pub const LEGACY_ENTRY_VERSION: u8 = 1;
/// The largest accepted entry encoding in bytes, padding included.
pub const MAX_ENTRY_BYTES: usize = 64 * 1024;
/// The longest title in Unicode scalar values.
pub const MAX_TITLE_CHARS: usize = 256;
/// The longest username in bytes.
pub const MAX_USERNAME_BYTES: usize = 1024;
/// The longest password in bytes.
pub const MAX_PASSWORD_BYTES: usize = 4096;
/// The longest URL in bytes.
pub const MAX_URL_BYTES: usize = 4096;
/// The longest notes field in bytes.
pub const MAX_NOTES_BYTES: usize = 32 * 1024;
/// The most tags on one entry.
pub const MAX_TAGS: usize = 64;
/// The longest tag in bytes.
pub const MAX_TAG_BYTES: usize = 64;
/// The longest category in bytes.
pub const MAX_CATEGORY_BYTES: usize = 64;
/// The most former passwords kept on one entry.
pub const MAX_PASSWORD_HISTORY: usize = 20;
/// The most custom fields on one entry.
pub const MAX_CUSTOM_FIELDS: usize = 32;
/// The longest custom field name in Unicode scalar values.
pub const MAX_CUSTOM_FIELD_NAME_CHARS: usize = 64;
/// The longest custom field value in bytes.
pub const MAX_CUSTOM_FIELD_VALUE_BYTES: usize = 32 * 1024;

/// The permitted lengths of a version 2 encoding: 256, 512, 1024, 2048, then
/// every multiple of 4096 up to [`MAX_ENTRY_BYTES`].
pub const ENTRY_SIZE_BUCKETS: [usize; 20] = [
    256,
    512,
    1024,
    2048,
    4096,
    2 * 4096,
    3 * 4096,
    4 * 4096,
    5 * 4096,
    6 * 4096,
    7 * 4096,
    8 * 4096,
    9 * 4096,
    10 * 4096,
    11 * 4096,
    12 * 4096,
    13 * 4096,
    14 * 4096,
    15 * 4096,
    16 * 4096,
];

/// The smallest bucket in [`ENTRY_SIZE_BUCKETS`] of at least `unpadded`
/// bytes, or `None` above [`MAX_ENTRY_BYTES`].
pub fn padded_len(unpadded: usize) -> Option<usize> {
    ENTRY_SIZE_BUCKETS
        .iter()
        .copied()
        .find(|&bucket| bucket >= unpadded)
}

/// Bytes of the trashed field when set; the budget always reserves them so
/// that [`Entry::trash`] cannot fail.
const TRASHED_RESERVE: usize = 8;

/// A field of an [`Entry`], named in errors without its value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EntryField {
    Title,
    Username,
    Password,
    Url,
    Notes,
    Tag,
    Category,
    PasswordHistory,
    CustomFieldName,
    CustomFieldValue,
}

impl fmt::Display for EntryField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Title => "title",
            Self::Username => "username",
            Self::Password => "password",
            Self::Url => "url",
            Self::Notes => "notes",
            Self::Tag => "tag",
            Self::Category => "category",
            Self::PasswordHistory => "password history",
            Self::CustomFieldName => "custom field name",
            Self::CustomFieldValue => "custom field value",
        })
    }
}

/// An entry could not be built, encoded, or decoded. Field values are never
/// included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EntryError {
    /// The encoding names a version other than [`ENTRY_VERSION`] or
    /// [`LEGACY_ENTRY_VERSION`].
    UnsupportedVersion,
    /// The encoding ends before a declared field.
    Truncated,
    /// Bytes follow the last field.
    TrailingData,
    /// The encoding, or the entry a change would produce, exceeds
    /// [`MAX_ENTRY_BYTES`].
    TooLarge,
    /// A text field is not valid UTF-8.
    InvalidUtf8,
    /// A field is empty where a value is required, too long, or holds a
    /// control character where none is allowed.
    InvalidField(EntryField),
    /// More than [`MAX_TAGS`] tags.
    TooManyTags,
    /// The tags are not strictly ascending, so a tag is duplicated or out of
    /// order.
    UnsortedTags,
    /// A flag byte is neither `0` nor `1`.
    InvalidFlag,
    /// More than [`MAX_PASSWORD_HISTORY`] former passwords.
    TooManyHistoryItems,
    /// More than [`MAX_CUSTOM_FIELDS`] custom fields.
    TooManyCustomFields,
    /// The custom fields are not strictly ascending by name, so a name is
    /// duplicated or out of order.
    UnsortedCustomFields,
    /// A custom field kind byte is unknown.
    InvalidCustomFieldKind,
    /// The padding holds a nonzero byte or does not bring the encoding to
    /// exactly its bucket size.
    InvalidPadding,
}

impl fmt::Display for EntryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedVersion => f.write_str("unsupported entry version"),
            Self::Truncated => f.write_str("entry encoding is truncated"),
            Self::TrailingData => f.write_str("entry encoding has trailing data"),
            Self::TooLarge => f.write_str("entry exceeds the size limit"),
            Self::InvalidUtf8 => f.write_str("entry text is not valid UTF-8"),
            Self::InvalidField(field) => write!(f, "invalid entry {field}"),
            Self::TooManyTags => f.write_str("entry has too many tags"),
            Self::UnsortedTags => f.write_str("entry tags are duplicated or unsorted"),
            Self::InvalidFlag => f.write_str("invalid entry flag"),
            Self::TooManyHistoryItems => f.write_str("entry has too many former passwords"),
            Self::TooManyCustomFields => f.write_str("entry has too many custom fields"),
            Self::UnsortedCustomFields => {
                f.write_str("entry custom fields are duplicated or unsorted")
            }
            Self::InvalidCustomFieldKind => f.write_str("invalid entry custom field kind"),
            Self::InvalidPadding => f.write_str("invalid entry padding"),
        }
    }
}

impl std::error::Error for EntryError {}

/// A former password and the caller-supplied time it was replaced.
#[derive(Clone, Eq, PartialEq)]
pub struct PasswordHistoryItem {
    password: Zeroizing<String>,
    replaced_at: u64,
}

impl PasswordHistoryItem {
    /// Borrow the former password for an authorized operation.
    pub fn password(&self) -> &str {
        &self.password
    }

    /// Unix seconds at which this password was replaced.
    pub fn replaced_at(&self) -> u64 {
        self.replaced_at
    }

    fn encoded_len(&self) -> usize {
        8 + 2 + self.password.len()
    }
}

impl fmt::Debug for PasswordHistoryItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordHistoryItem")
            .field("password", &"[redacted]")
            .field("replaced_at", &self.replaced_at)
            .finish()
    }
}

/// How a client presents a custom field value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CustomFieldKind {
    /// Shown by default.
    Text,
    /// Concealed until the user asks to reveal it.
    Hidden,
}

impl CustomFieldKind {
    fn tag(self) -> u8 {
        match self {
            Self::Text => 0,
            Self::Hidden => 1,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, EntryError> {
        match tag {
            0 => Ok(Self::Text),
            1 => Ok(Self::Hidden),
            _ => Err(EntryError::InvalidCustomFieldKind),
        }
    }
}

/// A named value attached to an entry. Values of both kinds are wiped on drop
/// and redacted in [`fmt::Debug`] output.
#[derive(Clone, Eq, PartialEq)]
pub struct CustomField {
    name: String,
    kind: CustomFieldKind,
    value: Zeroizing<String>,
}

impl CustomField {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn kind(&self) -> CustomFieldKind {
        self.kind
    }

    /// Borrow the value for an authorized operation.
    pub fn value(&self) -> &str {
        &self.value
    }

    fn encoded_len(&self) -> usize {
        2 + self.name.len() + 1 + 2 + self.value.len()
    }
}

impl fmt::Debug for CustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CustomField")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("value", &"[redacted]")
            .finish()
    }
}

/// A credential entry. Every mutator validates its input and the total size,
/// so an `Entry` always encodes successfully.
#[derive(Clone, Eq, PartialEq)]
pub struct Entry {
    title: String,
    username: String,
    password: Zeroizing<String>,
    url: String,
    notes: Zeroizing<String>,
    favorite: bool,
    tags: Vec<String>,
    created: u64,
    modified: u64,
    category: Option<String>,
    trashed_at: Option<u64>,
    password_history: Vec<PasswordHistoryItem>,
    custom_fields: Vec<CustomField>,
}

/// What [`Entry::change_password`] did with the previous password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordChange {
    /// The previous password was appended to the history.
    Recorded,
    /// Nothing was recorded: the previous password was empty or unchanged.
    NotRecorded,
    /// The previous password did not fit, so the whole history, including
    /// it, was dropped.
    HistoryDropped,
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("title", &self.title)
            .field("username", &"[redacted]")
            .field("password", &"[redacted]")
            .field("url", &"[redacted]")
            .field("notes", &"[redacted]")
            .field("favorite", &self.favorite)
            .field("tags", &self.tags)
            .field("created", &self.created)
            .field("modified", &self.modified)
            .field("category", &self.category)
            .field("trashed_at", &self.trashed_at)
            .field("password_history", &self.password_history)
            .field("custom_fields", &self.custom_fields)
            .finish()
    }
}

impl Entry {
    /// Create an entry with a title and the creation time, which is also the
    /// modification time. Other fields start empty.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] for an invalid title.
    pub fn new(title: &str, now: u64) -> Result<Self, EntryError> {
        check_title(title)?;
        Ok(Self {
            title: title.to_owned(),
            username: String::new(),
            password: Zeroizing::new(String::new()),
            url: String::new(),
            notes: Zeroizing::new(String::new()),
            favorite: false,
            tags: Vec::new(),
            created: now,
            modified: now,
            category: None,
            trashed_at: None,
            password_history: Vec::new(),
            custom_fields: Vec::new(),
        })
    }

    pub fn title(&self) -> &str {
        &self.title
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    /// Borrow the password for an authorized operation.
    pub fn password(&self) -> &str {
        &self.password
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// Borrow the notes for an authorized operation.
    pub fn notes(&self) -> &str {
        &self.notes
    }

    pub fn favorite(&self) -> bool {
        self.favorite
    }

    /// The tags in strictly ascending byte order.
    pub fn tags(&self) -> &[String] {
        &self.tags
    }

    pub fn created(&self) -> u64 {
        self.created
    }

    pub fn modified(&self) -> u64 {
        self.modified
    }

    pub fn category(&self) -> Option<&str> {
        self.category.as_deref()
    }

    /// Unix seconds at which the entry was moved to the recycle bin.
    pub fn trashed_at(&self) -> Option<u64> {
        self.trashed_at
    }

    pub fn is_trashed(&self) -> bool {
        self.trashed_at.is_some()
    }

    /// Former passwords, oldest first.
    pub fn password_history(&self) -> &[PasswordHistoryItem] {
        &self.password_history
    }

    /// Custom fields in strictly ascending name order.
    pub fn custom_fields(&self) -> &[CustomField] {
        &self.custom_fields
    }

    /// The custom field with exactly this name.
    pub fn custom_field(&self, name: &str) -> Option<&CustomField> {
        self.custom_field_index(name)
            .ok()
            .map(|index| &self.custom_fields[index])
    }

    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] for an empty or overlong title or
    /// one with a control character, and [`EntryError::TooLarge`] if the
    /// entry would exceed [`MAX_ENTRY_BYTES`].
    pub fn set_title(&mut self, title: &str) -> Result<(), EntryError> {
        check_title(title)?;
        self.check_budget(self.title.len(), title.len())?;
        title.clone_into(&mut self.title);
        Ok(())
    }

    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_USERNAME_BYTES`] and
    /// [`EntryError::TooLarge`] if the entry would exceed [`MAX_ENTRY_BYTES`].
    pub fn set_username(&mut self, username: &str) -> Result<(), EntryError> {
        check_len(username, MAX_USERNAME_BYTES, EntryField::Username)?;
        self.check_budget(self.username.len(), username.len())?;
        username.clone_into(&mut self.username);
        Ok(())
    }

    /// Replace the password without recording the previous one. The previous
    /// value is wiped. Use [`Entry::change_password`] to keep it in the
    /// password history.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_PASSWORD_BYTES`] and
    /// [`EntryError::TooLarge`] if the entry would exceed [`MAX_ENTRY_BYTES`];
    /// the rejected value is wiped.
    pub fn set_password(&mut self, password: Zeroizing<String>) -> Result<(), EntryError> {
        check_len(&password, MAX_PASSWORD_BYTES, EntryField::Password)?;
        self.check_budget(self.password.len(), password.len())?;
        self.password = password;
        Ok(())
    }

    /// Replace the password and, if it changes and was not empty, append the
    /// previous one to the password history with the replacement time `now`.
    ///
    /// The history keeps at most [`MAX_PASSWORD_HISTORY`] items. The oldest
    /// items are evicted first, both to respect that count and, if needed, to
    /// keep the entry within [`MAX_ENTRY_BYTES`]. If the previous password
    /// does not fit even after every older item is evicted, the history is
    /// emptied and the previous password is not recorded; the result says
    /// so with [`PasswordChange::HistoryDropped`] so the caller can tell the
    /// user. The modification time is not changed.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_PASSWORD_BYTES`] and
    /// [`EntryError::TooLarge`] if the new password does not fit even with an
    /// empty history. The entry is unchanged on error and the rejected value
    /// is wiped.
    pub fn change_password(
        &mut self,
        password: Zeroizing<String>,
        now: u64,
    ) -> Result<PasswordChange, EntryError> {
        check_len(&password, MAX_PASSWORD_BYTES, EntryField::Password)?;
        if self.password.is_empty() || *self.password == *password {
            self.set_password(password)?;
            return Ok(PasswordChange::NotRecorded);
        }
        let item = PasswordHistoryItem {
            password: Zeroizing::new(String::new()),
            replaced_at: now,
        };
        let pushed = item.encoded_len() + self.password.len();
        let mut base = self.budget_len() - self.password.len() + password.len() + pushed;
        let mut evict = 0;
        let mut kept = self.password_history.len() + 1;
        while kept > MAX_PASSWORD_HISTORY || base > MAX_ENTRY_BYTES {
            if evict == self.password_history.len() {
                // Only the new history item is left; drop it as well. `base`
                // now counts the new password with an empty history plus
                // that item.
                if base - pushed > MAX_ENTRY_BYTES {
                    return Err(EntryError::TooLarge);
                }
                self.password_history.clear();
                self.password = password;
                return Ok(PasswordChange::HistoryDropped);
            }
            base -= self.password_history[evict].encoded_len();
            evict += 1;
            kept -= 1;
        }
        self.password_history.drain(..evict);
        let previous = std::mem::replace(&mut self.password, password);
        self.password_history.push(PasswordHistoryItem {
            password: previous,
            replaced_at: now,
        });
        Ok(PasswordChange::Recorded)
    }

    /// Remove every former password. The values are wiped.
    pub fn clear_password_history(&mut self) {
        self.password_history.clear();
    }

    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_URL_BYTES`] and
    /// [`EntryError::TooLarge`] if the entry would exceed [`MAX_ENTRY_BYTES`].
    pub fn set_url(&mut self, url: &str) -> Result<(), EntryError> {
        check_len(url, MAX_URL_BYTES, EntryField::Url)?;
        self.check_budget(self.url.len(), url.len())?;
        url.clone_into(&mut self.url);
        Ok(())
    }

    /// Replace the notes. The previous value is wiped.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_NOTES_BYTES`] and
    /// [`EntryError::TooLarge`] if the entry would exceed [`MAX_ENTRY_BYTES`];
    /// the rejected value is wiped.
    pub fn set_notes(&mut self, notes: Zeroizing<String>) -> Result<(), EntryError> {
        check_len(&notes, MAX_NOTES_BYTES, EntryField::Notes)?;
        self.check_budget(self.notes.len(), notes.len())?;
        self.notes = notes;
        Ok(())
    }

    pub fn set_favorite(&mut self, favorite: bool) {
        self.favorite = favorite;
    }

    /// Replace the tags. Duplicates are removed and the tags are sorted.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] for an invalid tag,
    /// [`EntryError::TooManyTags`] above [`MAX_TAGS`] distinct tags, and
    /// [`EntryError::TooLarge`] if the entry would exceed [`MAX_ENTRY_BYTES`].
    pub fn set_tags<I, S>(&mut self, tags: I) -> Result<(), EntryError>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut next = Vec::new();
        for tag in tags {
            let tag = tag.into();
            check_tag(&tag)?;
            next.push(tag);
        }
        next.sort_unstable();
        next.dedup();
        if next.len() > MAX_TAGS {
            return Err(EntryError::TooManyTags);
        }
        self.check_budget(tags_len(&self.tags), tags_len(&next))?;
        self.tags = next;
        Ok(())
    }

    /// Set or clear the category, validated like a tag up to
    /// [`MAX_CATEGORY_BYTES`].
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] for an invalid category and
    /// [`EntryError::TooLarge`] if the entry would exceed [`MAX_ENTRY_BYTES`].
    pub fn set_category(&mut self, category: Option<&str>) -> Result<(), EntryError> {
        if let Some(category) = category {
            check_category(category)?;
        }
        self.check_budget(
            self.category.as_ref().map_or(0, String::len),
            category.map_or(0, str::len),
        )?;
        self.category = category.map(str::to_owned);
        Ok(())
    }

    /// Add a custom field or replace the field with the same name. A replaced
    /// value is wiped.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] for an invalid name or an oversize
    /// value, [`EntryError::TooManyCustomFields`] for a new name beyond
    /// [`MAX_CUSTOM_FIELDS`], and [`EntryError::TooLarge`] if the entry would
    /// exceed [`MAX_ENTRY_BYTES`]. The entry is unchanged on error and the
    /// rejected value is wiped.
    pub fn set_custom_field(
        &mut self,
        name: &str,
        value: Zeroizing<String>,
        kind: CustomFieldKind,
    ) -> Result<(), EntryError> {
        check_custom_name(name)?;
        check_len(
            &value,
            MAX_CUSTOM_FIELD_VALUE_BYTES,
            EntryField::CustomFieldValue,
        )?;
        let field = CustomField {
            name: name.to_owned(),
            kind,
            value,
        };
        match self.custom_field_index(name) {
            Ok(index) => {
                self.check_budget(self.custom_fields[index].encoded_len(), field.encoded_len())?;
                self.custom_fields[index] = field;
            }
            Err(index) => {
                if self.custom_fields.len() >= MAX_CUSTOM_FIELDS {
                    return Err(EntryError::TooManyCustomFields);
                }
                self.check_budget(0, field.encoded_len())?;
                self.custom_fields.insert(index, field);
            }
        }
        Ok(())
    }

    /// Remove the custom field with this name, wiping its value. Returns
    /// whether a field was removed.
    pub fn remove_custom_field(&mut self, name: &str) -> bool {
        match self.custom_field_index(name) {
            Ok(index) => {
                self.custom_fields.remove(index);
                true
            }
            Err(_) => false,
        }
    }

    /// Move the entry to the recycle bin at `now`. An entry already in the
    /// bin keeps its original time.
    pub fn trash(&mut self, now: u64) {
        self.trashed_at.get_or_insert(now);
    }

    /// Take the entry out of the recycle bin.
    pub fn restore(&mut self) {
        self.trashed_at = None;
    }

    /// Set the modification time.
    pub fn set_modified(&mut self, modified: u64) {
        self.modified = modified;
    }

    /// Encode the entry as version 2. The output holds secrets and is wiped on
    /// drop.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::TooLarge`] if the encoding would exceed
    /// [`MAX_ENTRY_BYTES`]. The mutators prevent this for every `Entry`.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, EntryError> {
        let unpadded = self.unpadded_len();
        let total = padded_len(unpadded).ok_or(EntryError::TooLarge)?;
        // Allocate the final size up front so secrets are never copied by a
        // reallocation.
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        out.push(ENTRY_VERSION);
        for field in [
            self.title.as_str(),
            &self.username,
            &self.password,
            &self.url,
            &self.notes,
        ] {
            push16(&mut out, field)?;
        }
        out.push(u8::from(self.favorite));
        out.extend_from_slice(&self.created.to_be_bytes());
        out.extend_from_slice(&self.modified.to_be_bytes());
        out.push(u8::try_from(self.tags.len()).map_err(|_| EntryError::TooManyTags)?);
        for tag in &self.tags {
            push8(&mut out, tag)?;
        }
        push8(&mut out, self.category.as_deref().unwrap_or(""))?;
        match self.trashed_at {
            None => out.push(0),
            Some(at) => {
                out.push(1);
                out.extend_from_slice(&at.to_be_bytes());
            }
        }
        out.push(
            u8::try_from(self.password_history.len())
                .map_err(|_| EntryError::TooManyHistoryItems)?,
        );
        for item in &self.password_history {
            out.extend_from_slice(&item.replaced_at.to_be_bytes());
            push16(&mut out, &item.password)?;
        }
        out.push(
            u8::try_from(self.custom_fields.len()).map_err(|_| EntryError::TooManyCustomFields)?,
        );
        for field in &self.custom_fields {
            push16(&mut out, &field.name)?;
            out.push(field.kind.tag());
            push16(&mut out, &field.value)?;
        }
        let padding = total - unpadded;
        let prefix = u16::try_from(padding).map_err(|_| EntryError::TooLarge)?;
        out.extend_from_slice(&prefix.to_be_bytes());
        out.resize(total, 0);
        debug_assert_eq!(out.len(), total);
        Ok(out)
    }

    /// The version 2 length without padding bytes, including the padding's
    /// length prefix.
    fn unpadded_len(&self) -> usize {
        1 + 2 * 5
            + self.title.len()
            + self.username.len()
            + self.password.len()
            + self.url.len()
            + self.notes.len()
            + 1
            + 16
            + tags_len(&self.tags)
            + 1
            + self.category.as_ref().map_or(0, String::len)
            + 1
            + self.trashed_at.map_or(0, |_| TRASHED_RESERVE)
            + 1
            + self
                .password_history
                .iter()
                .map(PasswordHistoryItem::encoded_len)
                .sum::<usize>()
            + 1
            + self
                .custom_fields
                .iter()
                .map(CustomField::encoded_len)
                .sum::<usize>()
            + 2
    }

    /// The unpadded length with the trashed time always counted, so that
    /// [`Entry::trash`] never pushes an entry past the limit.
    fn budget_len(&self) -> usize {
        self.unpadded_len()
            + if self.trashed_at.is_some() {
                0
            } else {
                TRASHED_RESERVE
            }
    }

    fn check_budget(&self, removed: usize, added: usize) -> Result<(), EntryError> {
        if self.budget_len() - removed + added > MAX_ENTRY_BYTES {
            return Err(EntryError::TooLarge);
        }
        Ok(())
    }

    fn custom_field_index(&self, name: &str) -> Result<usize, usize> {
        self.custom_fields
            .binary_search_by(|field| field.name.as_str().cmp(name))
    }

    /// Strictly decode a version 2 or version 1 entry.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] for any deviation from those encodings.
    pub fn decode(bytes: &[u8]) -> Result<Self, EntryError> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(EntryError::TooLarge);
        }
        let mut reader = Reader { bytes };
        let version = reader.u8()?;
        if version != ENTRY_VERSION && version != LEGACY_ENTRY_VERSION {
            return Err(EntryError::UnsupportedVersion);
        }
        let title = reader.text16()?;
        check_title(title)?;
        let username = reader.text16()?;
        check_len(username, MAX_USERNAME_BYTES, EntryField::Username)?;
        let password = reader.text16()?;
        check_len(password, MAX_PASSWORD_BYTES, EntryField::Password)?;
        let password = Zeroizing::new(password.to_owned());
        let url = reader.text16()?;
        check_len(url, MAX_URL_BYTES, EntryField::Url)?;
        let notes = reader.text16()?;
        check_len(notes, MAX_NOTES_BYTES, EntryField::Notes)?;
        let notes = Zeroizing::new(notes.to_owned());
        let favorite = reader.flag()?;
        let created = reader.u64()?;
        let modified = reader.u64()?;
        let count = usize::from(reader.u8()?);
        if count > MAX_TAGS {
            return Err(EntryError::TooManyTags);
        }
        let mut tags: Vec<String> = Vec::with_capacity(count);
        for _ in 0..count {
            let tag = reader.text8()?;
            check_tag(tag)?;
            if tags.last().is_some_and(|last| last.as_str() >= tag) {
                return Err(EntryError::UnsortedTags);
            }
            tags.push(tag.to_owned());
        }
        let mut entry = Self {
            title: title.to_owned(),
            username: username.to_owned(),
            password,
            url: url.to_owned(),
            notes,
            favorite,
            tags,
            created,
            modified,
            category: None,
            trashed_at: None,
            password_history: Vec::new(),
            custom_fields: Vec::new(),
        };
        if version == ENTRY_VERSION {
            entry.decode_v2_tail(&mut reader)?;
        }
        if !reader.bytes.is_empty() {
            return Err(EntryError::TrailingData);
        }
        if version == ENTRY_VERSION {
            // The unpadded part plus the padding bytes must be exactly the
            // canonical bucket.
            let unpadded = entry.unpadded_len();
            if padded_len(unpadded) != Some(bytes.len()) {
                return Err(EntryError::InvalidPadding);
            }
            // Reject entries the mutators could not have produced.
            if entry.budget_len() > MAX_ENTRY_BYTES {
                return Err(EntryError::TooLarge);
            }
        }
        Ok(entry)
    }

    fn decode_v2_tail(&mut self, reader: &mut Reader<'_>) -> Result<(), EntryError> {
        let category = reader.text8()?;
        if !category.is_empty() {
            check_category(category)?;
            self.category = Some(category.to_owned());
        }
        if reader.flag()? {
            self.trashed_at = Some(reader.u64()?);
        }
        let count = usize::from(reader.u8()?);
        if count > MAX_PASSWORD_HISTORY {
            return Err(EntryError::TooManyHistoryItems);
        }
        self.password_history.reserve_exact(count);
        for _ in 0..count {
            let replaced_at = reader.u64()?;
            let password = reader.text16()?;
            if password.is_empty() || password.len() > MAX_PASSWORD_BYTES {
                return Err(EntryError::InvalidField(EntryField::PasswordHistory));
            }
            self.password_history.push(PasswordHistoryItem {
                password: Zeroizing::new(password.to_owned()),
                replaced_at,
            });
        }
        let count = usize::from(reader.u8()?);
        if count > MAX_CUSTOM_FIELDS {
            return Err(EntryError::TooManyCustomFields);
        }
        self.custom_fields.reserve_exact(count);
        for _ in 0..count {
            let name = reader.text16()?;
            check_custom_name(name)?;
            if self
                .custom_fields
                .last()
                .is_some_and(|last| last.name.as_str() >= name)
            {
                return Err(EntryError::UnsortedCustomFields);
            }
            let kind = CustomFieldKind::from_tag(reader.u8()?)?;
            let value = reader.text16()?;
            check_len(
                value,
                MAX_CUSTOM_FIELD_VALUE_BYTES,
                EntryField::CustomFieldValue,
            )?;
            self.custom_fields.push(CustomField {
                name: name.to_owned(),
                kind,
                value: Zeroizing::new(value.to_owned()),
            });
        }
        let padding = usize::from(reader.u16()?);
        if reader.take(padding)?.iter().any(|&byte| byte != 0) {
            return Err(EntryError::InvalidPadding);
        }
        Ok(())
    }
}

fn tags_len(tags: &[String]) -> usize {
    1 + tags.iter().map(|tag| 1 + tag.len()).sum::<usize>()
}

fn push8(out: &mut Vec<u8>, text: &str) -> Result<(), EntryError> {
    out.push(u8::try_from(text.len()).map_err(|_| EntryError::TooLarge)?);
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

fn push16(out: &mut Vec<u8>, text: &str) -> Result<(), EntryError> {
    let len = u16::try_from(text.len()).map_err(|_| EntryError::TooLarge)?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    Ok(())
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], EntryError> {
        if self.bytes.len() < len {
            return Err(EntryError::Truncated);
        }
        let (head, tail) = self.bytes.split_at(len);
        self.bytes = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, EntryError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, EntryError> {
        let prefix = self.take(2)?;
        Ok(u16::from_be_bytes([prefix[0], prefix[1]]))
    }

    fn u64(&mut self) -> Result<u64, EntryError> {
        let mut value = [0; 8];
        value.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(value))
    }

    fn flag(&mut self) -> Result<bool, EntryError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(EntryError::InvalidFlag),
        }
    }

    fn text8(&mut self) -> Result<&'a str, EntryError> {
        let len = usize::from(self.u8()?);
        utf8(self.take(len)?)
    }

    fn text16(&mut self) -> Result<&'a str, EntryError> {
        let len = usize::from(self.u16()?);
        utf8(self.take(len)?)
    }
}

fn utf8(bytes: &[u8]) -> Result<&str, EntryError> {
    std::str::from_utf8(bytes).map_err(|_| EntryError::InvalidUtf8)
}

/// Characters a label may not contain: control characters (Unicode
/// category Cc) and format or separator characters that reorder or hide
/// text (bidirectional controls, zero-width characters, line and paragraph
/// separators, the soft hyphen, and the byte order mark).
fn is_forbidden_label_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
        )
}

fn bad_label(value: &str) -> bool {
    value.trim().is_empty() || value.chars().any(is_forbidden_label_char)
}

fn check_label(value: &str, max_chars: usize, field: EntryField) -> Result<(), EntryError> {
    if bad_label(value) || value.chars().count() > max_chars {
        return Err(EntryError::InvalidField(field));
    }
    Ok(())
}

fn check_title(title: &str) -> Result<(), EntryError> {
    check_label(title, MAX_TITLE_CHARS, EntryField::Title)
}

fn check_custom_name(name: &str) -> Result<(), EntryError> {
    check_label(
        name,
        MAX_CUSTOM_FIELD_NAME_CHARS,
        EntryField::CustomFieldName,
    )
}

fn check_short_label(value: &str, max: usize, field: EntryField) -> Result<(), EntryError> {
    if bad_label(value) || value.len() > max {
        return Err(EntryError::InvalidField(field));
    }
    Ok(())
}

fn check_tag(tag: &str) -> Result<(), EntryError> {
    check_short_label(tag, MAX_TAG_BYTES, EntryField::Tag)
}

fn check_category(category: &str) -> Result<(), EntryError> {
    check_short_label(category, MAX_CATEGORY_BYTES, EntryField::Category)
}

fn check_len(value: &str, max: usize, field: EntryField) -> Result<(), EntryError> {
    if value.len() > max {
        return Err(EntryError::InvalidField(field));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A near-limit entry whose budget leaves `slack` bytes free.
    fn near_limit(password: &str, history: &str, slack: usize) -> Entry {
        let mut entry = Entry::new("t", 0).unwrap();
        entry
            .set_password(Zeroizing::new(password.to_owned()))
            .unwrap();
        entry.password_history.push(PasswordHistoryItem {
            password: Zeroizing::new(history.to_owned()),
            replaced_at: 1,
        });
        let mut i = 0;
        while entry.budget_len() + slack < MAX_ENTRY_BYTES {
            let room = MAX_ENTRY_BYTES - slack - entry.budget_len();
            let field = CustomField {
                name: format!("{i:02}"),
                kind: CustomFieldKind::Text,
                value: Zeroizing::new(String::new()),
            };
            let value = (room - field.encoded_len()).min(MAX_CUSTOM_FIELD_VALUE_BYTES);
            entry
                .set_custom_field(
                    &field.name,
                    Zeroizing::new("v".repeat(value)),
                    CustomFieldKind::Text,
                )
                .unwrap();
            i += 1;
        }
        assert_eq!(entry.budget_len() + slack, MAX_ENTRY_BYTES);
        entry
    }

    #[test]
    fn change_password_fits_after_evicting_the_whole_history() {
        // Growing the password by 1096 bytes fits once the 1110-byte history
        // item is evicted, but recording the 3000-byte old password does not,
        // so the whole history including the new item is dropped.
        let mut entry = near_limit(&"o".repeat(3000), &"h".repeat(1100), 0);
        let next = "n".repeat(MAX_PASSWORD_BYTES);
        assert_eq!(
            entry
                .change_password(Zeroizing::new(next.clone()), 2)
                .unwrap(),
            PasswordChange::HistoryDropped
        );
        assert_eq!(entry.password(), next);
        assert!(entry.password_history().is_empty());
        assert!(entry.budget_len() <= MAX_ENTRY_BYTES);
        assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
    }

    #[test]
    fn change_password_refuses_when_even_an_empty_history_overflows() {
        let mut entry = near_limit("old", "h", 0);
        let before = entry.clone();
        // Removing the one-byte history item frees 11 bytes; the new password
        // needs far more.
        assert_eq!(
            entry.change_password(Zeroizing::new("n".repeat(100)), 2),
            Err(EntryError::TooLarge)
        );
        assert_eq!(entry, before);
    }
}
