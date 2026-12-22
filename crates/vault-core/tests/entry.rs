//! Entry encoding: round trips, strict rejections, and redaction. All values
//! are synthetic.

use vault_core::{
    ENTRY_VERSION, Entry, EntryError, EntryField, MAX_ENTRY_BYTES, MAX_NOTES_BYTES,
    MAX_PASSWORD_BYTES, MAX_TAG_BYTES, MAX_TAGS, MAX_TITLE_CHARS, MAX_URL_BYTES,
    MAX_USERNAME_BYTES,
};
use zeroize::Zeroizing;

const PASSWORD: &str = "synthetic-entry-password-7Q";
const NOTES: &str = "synthetic recovery note";

fn sample() -> Entry {
    let mut entry = Entry::new("Example account", 1_700_000_000).unwrap();
    entry.set_username("synthetic-user@example.test").unwrap();
    entry
        .set_password(Zeroizing::new(PASSWORD.to_owned()))
        .unwrap();
    entry.set_url("https://example.test/login").unwrap();
    entry.set_notes(Zeroizing::new(NOTES.to_owned())).unwrap();
    entry.set_favorite(true);
    entry.set_tags(["work", "email", "work"]).unwrap();
    entry.set_modified(1_700_000_100);
    entry
}

/// The encoding of an entry with a one-byte title and nothing else.
fn minimal() -> Vec<u8> {
    Entry::new("t", 5).unwrap().encode().unwrap().to_vec()
}

fn push_text(out: &mut Vec<u8>, text: &[u8]) {
    out.extend_from_slice(&u16::try_from(text.len()).unwrap().to_be_bytes());
    out.extend_from_slice(text);
}

/// Build an encoding from raw parts so invalid combinations can be tested.
fn raw(title: &[u8], favorite: u8, tags: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![ENTRY_VERSION];
    push_text(&mut out, title);
    for _ in 0..4 {
        push_text(&mut out, b"");
    }
    out.push(favorite);
    out.extend_from_slice(&1_u64.to_be_bytes());
    out.extend_from_slice(&2_u64.to_be_bytes());
    out.push(u8::try_from(tags.len()).unwrap());
    for tag in tags {
        out.push(u8::try_from(tag.len()).unwrap());
        out.extend_from_slice(tag);
    }
    out
}

#[test]
fn round_trip_preserves_every_field() {
    let entry = sample();
    let bytes = entry.encode().unwrap();
    let decoded = Entry::decode(&bytes).unwrap();
    assert_eq!(decoded, entry);
    assert_eq!(decoded.title(), "Example account");
    assert_eq!(decoded.username(), "synthetic-user@example.test");
    assert_eq!(decoded.password(), PASSWORD);
    assert_eq!(decoded.url(), "https://example.test/login");
    assert_eq!(decoded.notes(), NOTES);
    assert!(decoded.favorite());
    assert_eq!(decoded.tags(), ["email", "work"]);
    assert_eq!(decoded.created(), 1_700_000_000);
    assert_eq!(decoded.modified(), 1_700_000_100);
    assert_eq!(*decoded.encode().unwrap(), *bytes);
}

#[test]
fn encoding_is_deterministic_and_versioned() {
    let bytes = minimal();
    let mut expected = vec![ENTRY_VERSION, 0, 1, b't'];
    expected.extend_from_slice(&[0; 8]); // Four empty text fields.
    expected.push(0); // Not a favorite.
    expected.extend_from_slice(&5_u64.to_be_bytes());
    expected.extend_from_slice(&5_u64.to_be_bytes());
    expected.push(0); // No tags.
    assert_eq!(bytes, expected);
    assert_eq!(bytes[0], ENTRY_VERSION);
    assert_eq!(*sample().encode().unwrap(), *sample().encode().unwrap());
}

#[test]
fn unicode_and_maximum_fields_round_trip() {
    let mut entry = Entry::new(&"é".repeat(MAX_TITLE_CHARS), 0).unwrap();
    entry.set_username(&"u".repeat(MAX_USERNAME_BYTES)).unwrap();
    entry
        .set_password(Zeroizing::new("p".repeat(MAX_PASSWORD_BYTES)))
        .unwrap();
    entry.set_url(&"h".repeat(MAX_URL_BYTES)).unwrap();
    entry
        .set_notes(Zeroizing::new("n".repeat(MAX_NOTES_BYTES)))
        .unwrap();
    entry
        .set_tags((0..MAX_TAGS).map(|i| format!("{i:0>width$}", width = MAX_TAG_BYTES)))
        .unwrap();
    entry.set_modified(u64::MAX);
    let bytes = entry.encode().unwrap();
    assert!(bytes.len() <= MAX_ENTRY_BYTES);
    assert_eq!(Entry::decode(&bytes).unwrap(), entry);
}

#[test]
fn every_byte_of_a_valid_encoding_is_required() {
    let bytes = sample().encode().unwrap();
    for len in 0..bytes.len() {
        assert_eq!(
            Entry::decode(&bytes[..len]),
            Err(EntryError::Truncated),
            "prefix of {len} bytes"
        );
    }
}

#[test]
fn trailing_data_is_rejected() {
    let mut bytes = minimal();
    bytes.push(0);
    assert_eq!(Entry::decode(&bytes), Err(EntryError::TrailingData));
}

#[test]
fn unknown_versions_are_rejected() {
    for version in [0, 2, 0xff] {
        let mut bytes = minimal();
        bytes[0] = version;
        assert_eq!(Entry::decode(&bytes), Err(EntryError::UnsupportedVersion));
    }
}

#[test]
fn oversize_input_is_rejected_before_parsing() {
    let mut bytes = minimal();
    bytes.resize(MAX_ENTRY_BYTES + 1, 0);
    assert_eq!(Entry::decode(&bytes), Err(EntryError::TooLarge));
}

#[test]
fn invalid_utf8_is_rejected() {
    assert_eq!(
        Entry::decode(&raw(&[0xff], 0, &[])),
        Err(EntryError::InvalidUtf8)
    );
    assert_eq!(
        Entry::decode(&raw(b"t", 0, &[&[0xc3]])),
        Err(EntryError::InvalidUtf8)
    );
    let mut bytes = vec![ENTRY_VERSION];
    push_text(&mut bytes, b"t");
    push_text(&mut bytes, b"");
    push_text(&mut bytes, &[0xed, 0xa0, 0x80]); // An encoded surrogate.
    assert_eq!(Entry::decode(&bytes), Err(EntryError::InvalidUtf8));
}

#[test]
fn invalid_titles_are_rejected() {
    let title = Err(EntryError::InvalidField(EntryField::Title));
    assert_eq!(Entry::new("", 0).map(drop), title);
    assert_eq!(
        Entry::new(&"a".repeat(MAX_TITLE_CHARS + 1), 0).map(drop),
        title
    );
    assert_eq!(Entry::new("line\nbreak", 0).map(drop), title);
    assert_eq!(Entry::new("esc\u{1b}[31m", 0).map(drop), title);
    let mut entry = Entry::new("ok", 0).unwrap();
    assert_eq!(entry.set_title(""), title);
    assert_eq!(entry.title(), "ok");

    assert_eq!(Entry::decode(&raw(b"", 0, &[])).map(drop), title);
    assert_eq!(Entry::decode(&raw(b"a\tb", 0, &[])).map(drop), title);
    let long = "a".repeat(MAX_TITLE_CHARS + 1);
    assert_eq!(
        Entry::decode(&raw(long.as_bytes(), 0, &[])).map(drop),
        title
    );
}

#[test]
fn oversize_fields_are_rejected_by_setters_and_decoder() {
    let mut entry = Entry::new("t", 0).unwrap();
    assert_eq!(
        entry.set_username(&"u".repeat(MAX_USERNAME_BYTES + 1)),
        Err(EntryError::InvalidField(EntryField::Username))
    );
    assert_eq!(
        entry.set_password(Zeroizing::new("p".repeat(MAX_PASSWORD_BYTES + 1))),
        Err(EntryError::InvalidField(EntryField::Password))
    );
    assert_eq!(
        entry.set_url(&"h".repeat(MAX_URL_BYTES + 1)),
        Err(EntryError::InvalidField(EntryField::Url))
    );
    assert_eq!(
        entry.set_notes(Zeroizing::new("n".repeat(MAX_NOTES_BYTES + 1))),
        Err(EntryError::InvalidField(EntryField::Notes))
    );

    let cases = [
        (1, MAX_USERNAME_BYTES, EntryField::Username),
        (2, MAX_PASSWORD_BYTES, EntryField::Password),
        (3, MAX_URL_BYTES, EntryField::Url),
        (4, MAX_NOTES_BYTES, EntryField::Notes),
    ];
    for (index, max, field) in cases {
        let mut bytes = vec![ENTRY_VERSION];
        push_text(&mut bytes, b"t");
        for i in 1..5 {
            let len = if i == index { max + 1 } else { 0 };
            push_text(&mut bytes, &vec![b'x'; len]);
        }
        bytes.extend_from_slice(&[0; 17]);
        bytes.push(0);
        assert_eq!(
            Entry::decode(&bytes),
            Err(EntryError::InvalidField(field)),
            "{field}"
        );
    }
}

#[test]
fn favorite_flag_must_be_canonical() {
    assert!(!Entry::decode(&raw(b"t", 0, &[])).unwrap().favorite());
    assert!(Entry::decode(&raw(b"t", 1, &[])).unwrap().favorite());
    for flag in [2, 0x80, 0xff] {
        assert_eq!(
            Entry::decode(&raw(b"t", flag, &[])),
            Err(EntryError::InvalidFlag)
        );
    }
}

#[test]
fn tags_must_be_strictly_ascending() {
    assert_eq!(
        Entry::decode(&raw(b"t", 0, &[b"a", b"b"])).unwrap().tags(),
        ["a", "b"]
    );
    assert_eq!(
        Entry::decode(&raw(b"t", 0, &[b"b", b"a"])),
        Err(EntryError::UnsortedTags)
    );
    assert_eq!(
        Entry::decode(&raw(b"t", 0, &[b"a", b"a"])),
        Err(EntryError::UnsortedTags)
    );
}

#[test]
fn invalid_tags_are_rejected() {
    let tag = Err(EntryError::InvalidField(EntryField::Tag));
    let mut entry = Entry::new("t", 0).unwrap();
    assert_eq!(entry.set_tags([""]), tag);
    assert_eq!(entry.set_tags(["x".repeat(MAX_TAG_BYTES + 1)]), tag);
    assert_eq!(entry.set_tags(["a\u{7}"]), tag);
    assert_eq!(
        entry.set_tags((0..=MAX_TAGS).map(|i| i.to_string())),
        Err(EntryError::TooManyTags)
    );
    assert!(entry.tags().is_empty());

    assert_eq!(Entry::decode(&raw(b"t", 0, &[b""])).map(drop), tag);
    assert_eq!(Entry::decode(&raw(b"t", 0, &[&[b'x'; 65]])).map(drop), tag);
    assert_eq!(Entry::decode(&raw(b"t", 0, &[b"a\nb"])).map(drop), tag);

    let names: Vec<String> = (0..=MAX_TAGS).map(|i| format!("{i:03}")).collect();
    let refs: Vec<&[u8]> = names.iter().map(|name| name.as_bytes()).collect();
    assert_eq!(
        Entry::decode(&raw(b"t", 0, &refs)),
        Err(EntryError::TooManyTags)
    );
}

#[test]
fn debug_output_redacts_secret_fields() {
    let entry = sample();
    let debug = format!("{entry:?}");
    assert!(!debug.contains(PASSWORD));
    assert!(!debug.contains(NOTES));
    assert!(debug.contains("[redacted]"));
    assert!(debug.contains("Example account"));
    let pretty = format!("{entry:#?}");
    assert!(!pretty.contains(PASSWORD));
    assert!(!pretty.contains(NOTES));
}

#[test]
fn errors_name_fields_without_values() {
    let error = EntryError::InvalidField(EntryField::Password);
    assert_eq!(error.to_string(), "invalid entry password");
    for error in [
        EntryError::UnsupportedVersion,
        EntryError::Truncated,
        EntryError::TrailingData,
        EntryError::TooLarge,
        EntryError::InvalidUtf8,
        EntryError::TooManyTags,
        EntryError::UnsortedTags,
        EntryError::InvalidFlag,
    ] {
        assert!(!error.to_string().is_empty());
    }
}
