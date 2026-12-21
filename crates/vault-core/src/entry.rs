//! Versioned credential entries stored as opaque record contents.
//!
//! An [`Entry`] is the plaintext that a client stores in one vault record. The
//! encoding is deterministic and strictly decoded: one version byte, the text
//! fields in a fixed order with big-endian length prefixes, the favorite flag,
//! the two timestamps, and the tags in strictly ascending byte order.
//!
//! | Field | Prefix | Limit |
//! | --- | --- | --- |
//! | version | — | exactly `1` |
//! | title | u16 | 1 to 256 Unicode scalar values, no control characters |
//! | username | u16 | 1024 bytes |
//! | password | u16 | 4096 bytes |
//! | url | u16 | 4096 bytes |
//! | notes | u16 | 32768 bytes |
//! | favorite | — | one byte, `0` or `1` |
//! | created, modified | — | u64 big-endian Unix seconds |
//! | tags | u8 count | 64 tags of 1 to 64 bytes, u8 prefix, no control characters |
//!
//! Text is UTF-8. A whole encoding is at most [`MAX_ENTRY_BYTES`]. Decoding
//! rejects unknown versions, truncation, trailing data, invalid UTF-8,
//! oversize fields, out-of-range flags, and duplicate or unsorted tags, so every
//! accepted encoding re-encodes to the same bytes.
//!
//! The password and notes are held in buffers that are wiped on drop, and the
//! [`fmt::Debug`] output redacts them. Timestamps are supplied by the caller.

use std::fmt;

use zeroize::Zeroizing;

/// The only supported entry encoding version.
pub const ENTRY_VERSION: u8 = 1;
/// The largest accepted entry encoding in bytes.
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
        })
    }
}

/// An entry could not be built, encoded, or decoded. Field values are never
/// included.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum EntryError {
    /// The encoding names a version other than [`ENTRY_VERSION`].
    UnsupportedVersion,
    /// The encoding ends before a declared field.
    Truncated,
    /// Bytes follow the last field.
    TrailingData,
    /// The encoding exceeds [`MAX_ENTRY_BYTES`].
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
    /// The favorite flag is neither `0` nor `1`.
    InvalidFlag,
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
        }
    }
}

impl std::error::Error for EntryError {}

/// A credential entry. Every setter validates its field, so an `Entry` always
/// encodes successfully.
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
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Entry")
            .field("title", &self.title)
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("url", &self.url)
            .field("notes", &"[redacted]")
            .field("favorite", &self.favorite)
            .field("tags", &self.tags)
            .field("created", &self.created)
            .field("modified", &self.modified)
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

    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] for an empty or overlong title or
    /// one with a control character.
    pub fn set_title(&mut self, title: &str) -> Result<(), EntryError> {
        check_title(title)?;
        title.clone_into(&mut self.title);
        Ok(())
    }

    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_USERNAME_BYTES`].
    pub fn set_username(&mut self, username: &str) -> Result<(), EntryError> {
        check_len(username, MAX_USERNAME_BYTES, EntryField::Username)?;
        username.clone_into(&mut self.username);
        Ok(())
    }

    /// Replace the password. The previous value is wiped.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_PASSWORD_BYTES`]; the
    /// rejected value is wiped.
    pub fn set_password(&mut self, password: Zeroizing<String>) -> Result<(), EntryError> {
        check_len(&password, MAX_PASSWORD_BYTES, EntryField::Password)?;
        self.password = password;
        Ok(())
    }

    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_URL_BYTES`].
    pub fn set_url(&mut self, url: &str) -> Result<(), EntryError> {
        check_len(url, MAX_URL_BYTES, EntryField::Url)?;
        url.clone_into(&mut self.url);
        Ok(())
    }

    /// Replace the notes. The previous value is wiped.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::InvalidField`] above [`MAX_NOTES_BYTES`]; the
    /// rejected value is wiped.
    pub fn set_notes(&mut self, notes: Zeroizing<String>) -> Result<(), EntryError> {
        check_len(&notes, MAX_NOTES_BYTES, EntryField::Notes)?;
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
    /// Returns [`EntryError::InvalidField`] for an invalid tag and
    /// [`EntryError::TooManyTags`] above [`MAX_TAGS`] distinct tags.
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
        self.tags = next;
        Ok(())
    }

    /// Set the modification time.
    pub fn set_modified(&mut self, modified: u64) {
        self.modified = modified;
    }

    /// Encode the entry. The output holds the password and is wiped on drop.
    ///
    /// # Errors
    ///
    /// Returns [`EntryError::TooLarge`] if the encoding would exceed
    /// [`MAX_ENTRY_BYTES`]. With the field limits this cannot happen for an
    /// entry built through this API.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, EntryError> {
        let mut out = Zeroizing::new(Vec::with_capacity(self.encoded_len()));
        out.push(ENTRY_VERSION);
        for field in [
            self.title.as_str(),
            &self.username,
            &self.password,
            &self.url,
            &self.notes,
        ] {
            let len = u16::try_from(field.len()).map_err(|_| EntryError::TooLarge)?;
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field.as_bytes());
        }
        out.push(u8::from(self.favorite));
        out.extend_from_slice(&self.created.to_be_bytes());
        out.extend_from_slice(&self.modified.to_be_bytes());
        out.push(u8::try_from(self.tags.len()).map_err(|_| EntryError::TooManyTags)?);
        for tag in &self.tags {
            out.push(u8::try_from(tag.len()).map_err(|_| EntryError::TooLarge)?);
            out.extend_from_slice(tag.as_bytes());
        }
        if out.len() > MAX_ENTRY_BYTES {
            return Err(EntryError::TooLarge);
        }
        Ok(out)
    }

    fn encoded_len(&self) -> usize {
        1 + 2 * 5
            + self.title.len()
            + self.username.len()
            + self.password.len()
            + self.url.len()
            + self.notes.len()
            + 1
            + 16
            + 1
            + self.tags.iter().map(|tag| 1 + tag.len()).sum::<usize>()
    }

    /// Strictly decode an entry.
    ///
    /// # Errors
    ///
    /// Returns an [`EntryError`] for any deviation from the v1 encoding.
    pub fn decode(bytes: &[u8]) -> Result<Self, EntryError> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(EntryError::TooLarge);
        }
        let mut reader = Reader { bytes };
        if reader.take(1)?[0] != ENTRY_VERSION {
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
        let favorite = match reader.take(1)?[0] {
            0 => false,
            1 => true,
            _ => return Err(EntryError::InvalidFlag),
        };
        let created = reader.u64()?;
        let modified = reader.u64()?;
        let count = usize::from(reader.take(1)?[0]);
        if count > MAX_TAGS {
            return Err(EntryError::TooManyTags);
        }
        let mut tags: Vec<String> = Vec::with_capacity(count);
        for _ in 0..count {
            let len = usize::from(reader.take(1)?[0]);
            let tag = utf8(reader.take(len)?)?;
            check_tag(tag)?;
            if tags.last().is_some_and(|last| last.as_str() >= tag) {
                return Err(EntryError::UnsortedTags);
            }
            tags.push(tag.to_owned());
        }
        if !reader.bytes.is_empty() {
            return Err(EntryError::TrailingData);
        }
        Ok(Self {
            title: title.to_owned(),
            username: username.to_owned(),
            password,
            url: url.to_owned(),
            notes,
            favorite,
            tags,
            created,
            modified,
        })
    }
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

    fn text16(&mut self) -> Result<&'a str, EntryError> {
        let prefix = self.take(2)?;
        let len = usize::from(u16::from_be_bytes([prefix[0], prefix[1]]));
        utf8(self.take(len)?)
    }

    fn u64(&mut self) -> Result<u64, EntryError> {
        let mut value = [0; 8];
        value.copy_from_slice(self.take(8)?);
        Ok(u64::from_be_bytes(value))
    }
}

fn utf8(bytes: &[u8]) -> Result<&str, EntryError> {
    std::str::from_utf8(bytes).map_err(|_| EntryError::InvalidUtf8)
}

fn check_title(title: &str) -> Result<(), EntryError> {
    if title.is_empty()
        || title.chars().count() > MAX_TITLE_CHARS
        || title.chars().any(char::is_control)
    {
        return Err(EntryError::InvalidField(EntryField::Title));
    }
    Ok(())
}

fn check_tag(tag: &str) -> Result<(), EntryError> {
    if tag.is_empty() || tag.len() > MAX_TAG_BYTES || tag.chars().any(char::is_control) {
        return Err(EntryError::InvalidField(EntryField::Tag));
    }
    Ok(())
}

fn check_len(value: &str, max: usize, field: EntryField) -> Result<(), EntryError> {
    if value.len() > max {
        return Err(EntryError::InvalidField(field));
    }
    Ok(())
}
