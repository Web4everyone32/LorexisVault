use std::fmt;

/// Why a text value was rejected. Carries no part of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextError {
    /// The value is empty.
    Empty,
    /// The value exceeds its length limit.
    TooLong,
    /// The value contains a character the type does not allow, such as a
    /// control, bidirectional-override, or zero-width character.
    InvalidCharacter,
    /// The value starts or ends with whitespace.
    SurroundingWhitespace,
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "value is empty",
            Self::TooLong => "value is too long",
            Self::InvalidCharacter => "value contains a character that is not allowed",
            Self::SurroundingWhitespace => "value starts or ends with whitespace",
        })
    }
}

impl std::error::Error for TextError {}

/// Characters no label may contain: every Unicode control character, and the
/// invisible formatting characters `vault-core` forbids in entry labels
/// (soft hyphen, Arabic letter mark, Mongolian vowel separator, zero-width
/// characters and directional marks, line and paragraph separators,
/// bidirectional embeddings, overrides and isolates, word joiner and invisible
/// operators, byte-order mark, interlinear annotation controls).
///
/// The engine also forbids characters that render as nothing and so let two
/// different labels look identical: the combining grapheme joiner (U+034F),
/// the Hangul fillers (U+115F, U+1160, U+3164, U+FFA0), and the tag characters
/// (U+E0000 to U+E007F). A tag or category that `vault-core` stores with one of
/// these cannot be represented here; the server must treat it as absent,
/// which is safe because selectors only ever allow.
pub(crate) fn is_forbidden_char(c: char) -> bool {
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
                | '\u{034F}'
                | '\u{115F}'
                | '\u{1160}'
                | '\u{3164}'
                | '\u{FFA0}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Validates engine-owned text (display names, descriptions): non-empty, at
/// most `max_bytes` UTF-8 bytes, no forbidden characters, no surrounding
/// whitespace.
fn validate_label(value: &str, max_bytes: usize) -> Result<(), TextError> {
    validate_vault_label(value, max_bytes)?;
    if value.starts_with(char::is_whitespace) || value.ends_with(char::is_whitespace) {
        return Err(TextError::SurroundingWhitespace);
    }
    Ok(())
}

/// Validates vault data (tags, categories) by the same rule as `vault-core`
/// plus the extra forbidden characters: not empty or only whitespace, at most
/// `max_bytes` bytes, no forbidden characters. Surrounding whitespace is
/// allowed, as in `vault-core`, and is significant when comparing.
fn validate_vault_label(value: &str, max_bytes: usize) -> Result<(), TextError> {
    if value.trim().is_empty() {
        return Err(TextError::Empty);
    }
    if value.len() > max_bytes {
        return Err(TextError::TooLong);
    }
    if value.chars().any(is_forbidden_char) {
        return Err(TextError::InvalidCharacter);
    }
    Ok(())
}

macro_rules! text_type {
    ($(#[$meta:meta])* $name:ident, redacted = $redacted:literal) => {
        $(#[$meta])*
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            /// The validated value.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                if $redacted {
                    write!(f, concat!(stringify!($name), "(<{} bytes>)"), self.0.len())
                } else {
                    write!(f, concat!(stringify!($name), "({:?})"), self.0)
                }
            }
        }
    };
}

text_type!(
    /// The display name of an agent identity: 1 to 64 bytes of UTF-8, with no
    /// control or invisible formatting characters (the `vault-core` set plus
    /// the engine's additions) and no surrounding whitespace.
    DisplayName,
    redacted = false
);

impl DisplayName {
    /// The longest display name, in bytes.
    pub const MAX_BYTES: usize = 64;

    /// Validates a display name.
    ///
    /// # Errors
    ///
    /// Returns a [`TextError`] describing the first rule the value breaks.
    pub fn new(value: &str) -> Result<Self, TextError> {
        validate_label(value, Self::MAX_BYTES)?;
        Ok(Self(value.to_owned()))
    }
}

text_type!(
    /// An entry tag, compared exactly (case- and whitespace-sensitively): 1 to
    /// 64 bytes and not only whitespace, the same limit as `vault-core`, with
    /// no forbidden characters.
    /// `Debug` shows only the length, because tags are vault data.
    Tag,
    redacted = true
);

impl Tag {
    /// The longest tag, in bytes.
    pub const MAX_BYTES: usize = 64;

    /// Validates a tag.
    ///
    /// # Errors
    ///
    /// Returns a [`TextError`] describing the first rule the value breaks.
    pub fn new(value: &str) -> Result<Self, TextError> {
        validate_vault_label(value, Self::MAX_BYTES)?;
        Ok(Self(value.to_owned()))
    }
}

text_type!(
    /// An entry category, compared exactly (case- and whitespace-sensitively):
    /// 1 to 64 bytes and not only whitespace, the same limit as `vault-core`,
    /// with no forbidden characters. `Debug` shows only the length, because categories are vault
    /// data.
    Category,
    redacted = true
);

impl Category {
    /// The longest category, in bytes.
    pub const MAX_BYTES: usize = 64;

    /// Validates a category.
    ///
    /// # Errors
    ///
    /// Returns a [`TextError`] describing the first rule the value breaks.
    pub fn new(value: &str) -> Result<Self, TextError> {
        validate_vault_label(value, Self::MAX_BYTES)?;
        Ok(Self(value.to_owned()))
    }
}

text_type!(
    /// A stable reference to one vault entry, as the server resolves it: 1 to
    /// 128 ASCII letters, digits, `-`, or `_`.
    ///
    /// This is deliberately not the MCP entry handle. Handles are random per
    /// server process, so a stored grant could not name one. The server maps
    /// each handle to the entry's stable reference before building a
    /// [`Request`](crate::Request). `Debug` shows only the length, so a
    /// reference cannot leak to an agent through a log line.
    EntryRef,
    redacted = true
);

impl EntryRef {
    /// The longest reference, in bytes.
    pub const MAX_BYTES: usize = 128;

    /// Validates an entry reference.
    ///
    /// # Errors
    ///
    /// Returns a [`TextError`] describing the first rule the value breaks.
    pub fn new(value: &str) -> Result<Self, TextError> {
        if value.is_empty() {
            return Err(TextError::Empty);
        }
        if value.len() > Self::MAX_BYTES {
            return Err(TextError::TooLong);
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(TextError::InvalidCharacter);
        }
        Ok(Self(value.to_owned()))
    }
}

text_type!(
    /// The name of an operation parameter, as the tool schema defines it: 1 to
    /// 64 bytes of ASCII lowercase letters, digits, and `_`, starting with a
    /// letter.
    ParameterName,
    redacted = false
);

impl ParameterName {
    /// The longest parameter name, in bytes.
    pub const MAX_BYTES: usize = 64;

    /// Validates a parameter name.
    ///
    /// # Errors
    ///
    /// Returns a [`TextError`] describing the first rule the value breaks.
    pub fn new(value: &str) -> Result<Self, TextError> {
        if value.is_empty() {
            return Err(TextError::Empty);
        }
        if value.len() > Self::MAX_BYTES {
            return Err(TextError::TooLong);
        }
        let mut bytes = value.bytes();
        let first_ok = bytes.next().is_some_and(|b| b.is_ascii_lowercase());
        if !first_ok || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
            return Err(TextError::InvalidCharacter);
        }
        Ok(Self(value.to_owned()))
    }
}

text_type!(
    /// The canonical, secret-free description of an operation that the
    /// approval surface shows the user: 1 to 1,024 bytes with the
    /// [`DisplayName`] character rules. The server builds it; it must not
    /// contain passwords, notes, field values, tokens, or full URLs with query
    /// strings. `Debug` shows only the length.
    OperationDescription,
    redacted = true
);

impl OperationDescription {
    /// The longest description, in bytes.
    pub const MAX_BYTES: usize = 1024;

    /// Validates a description.
    ///
    /// # Errors
    ///
    /// Returns a [`TextError`] describing the first rule the value breaks.
    pub fn new(value: &str) -> Result<Self, TextError> {
        validate_label(value, Self::MAX_BYTES)?;
        Ok(Self(value.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_reject_bad_text() {
        assert_eq!(DisplayName::new(""), Err(TextError::Empty));
        assert_eq!(DisplayName::new(&"a".repeat(65)), Err(TextError::TooLong));
        assert!(DisplayName::new(&"a".repeat(64)).is_ok());
        assert_eq!(
            DisplayName::new("bad\nname"),
            Err(TextError::InvalidCharacter)
        );
        assert_eq!(
            DisplayName::new("evil\u{202E}txt"),
            Err(TextError::InvalidCharacter)
        );
        assert_eq!(
            DisplayName::new("zero\u{200B}width"),
            Err(TextError::InvalidCharacter)
        );
        assert_eq!(
            DisplayName::new(" padded"),
            Err(TextError::SurroundingWhitespace)
        );
        assert!(DisplayName::new("Release helper ü").is_ok());
        assert!(Tag::new("work").is_ok());
        assert!(Tag::new("work ").is_ok(), "vault-core accepts padding");
        assert_eq!(Tag::new("   "), Err(TextError::Empty));
        for c in [
            '\u{AD}',
            '\u{61C}',
            '\u{180E}',
            '\u{2028}',
            '\u{2029}',
            '\u{FFF9}',
            '\u{FFFB}',
            '\u{E0041}',
            '\u{E0000}',
            '\u{E007F}',
            '\u{3164}',
            '\u{34F}',
            '\u{115F}',
            '\u{1160}',
            '\u{FFA0}',
            '\u{200B}',
            '\u{200D}',
            '\u{2066}',
            '\u{FEFF}',
            '\u{85}',
        ] {
            let text = format!("a{c}b");
            assert_eq!(
                Tag::new(&text),
                Err(TextError::InvalidCharacter),
                "{:04X}",
                c as u32
            );
            assert_eq!(
                OperationDescription::new(&text),
                Err(TextError::InvalidCharacter),
                "{:04X}",
                c as u32
            );
        }
        assert!(Tag::new("caf\u{E9}").is_ok());
        assert!(Tag::new("\u{E0080}x").is_ok(), "just past the tag block");
        assert!(Category::new("Logins").is_ok());
        assert!(OperationDescription::new("Update entry fields: title").is_ok());
    }

    #[test]
    fn entry_refs_and_parameters_are_ascii_tokens() {
        assert!(EntryRef::new("rec_01-AZ").is_ok());
        assert_eq!(EntryRef::new("a/b"), Err(TextError::InvalidCharacter));
        assert_eq!(EntryRef::new(&"a".repeat(129)), Err(TextError::TooLong));
        assert!(ParameterName::new("new_title2").is_ok());
        assert_eq!(
            ParameterName::new("Title"),
            Err(TextError::InvalidCharacter)
        );
        assert_eq!(
            ParameterName::new("2title"),
            Err(TextError::InvalidCharacter)
        );
        assert_eq!(
            ParameterName::new("ti-tle"),
            Err(TextError::InvalidCharacter)
        );
    }

    #[test]
    fn vault_data_debug_is_redacted() {
        let tag = Tag::new("synthetic-secret-tag").unwrap();
        let rendered = format!("{tag:?}");
        assert!(!rendered.contains("synthetic"));
        let entry = EntryRef::new("synthetic_ref").unwrap();
        assert!(!format!("{entry:?}").contains("synthetic"));
        let description = OperationDescription::new("synthetic description").unwrap();
        assert!(!format!("{description:?}").contains("synthetic"));
    }
}
