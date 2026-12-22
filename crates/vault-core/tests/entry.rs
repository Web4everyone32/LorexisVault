//! Entry encoding: round trips, strict rejections, and redaction. All values
//! are synthetic.

use vault_core::{
    CustomFieldKind, ENTRY_SIZE_BUCKETS, ENTRY_VERSION, Entry, EntryError, EntryField,
    LEGACY_ENTRY_VERSION, MAX_CATEGORY_BYTES, MAX_CUSTOM_FIELD_NAME_CHARS,
    MAX_CUSTOM_FIELD_VALUE_BYTES, MAX_CUSTOM_FIELDS, MAX_ENTRY_BYTES, MAX_NOTES_BYTES,
    MAX_PASSWORD_BYTES, MAX_PASSWORD_HISTORY, MAX_TAG_BYTES, MAX_TAGS, MAX_TITLE_CHARS,
    MAX_URL_BYTES, MAX_USERNAME_BYTES, duplicate_groups, normalized_host, padded_len,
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

/// Build a version 1 encoding from raw parts so invalid combinations can be
/// tested.
fn raw(title: &[u8], favorite: u8, tags: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![LEGACY_ENTRY_VERSION];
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

/// The version 1 encoding of an entry with a one-byte title and nothing else,
/// written byte by byte as the v1 codec produced it.
fn v1_minimal() -> Vec<u8> {
    let mut expected = vec![LEGACY_ENTRY_VERSION, 0, 1, b't'];
    expected.extend_from_slice(&[0; 8]); // Four empty text fields.
    expected.push(0); // Not a favorite.
    expected.extend_from_slice(&5_u64.to_be_bytes());
    expected.extend_from_slice(&5_u64.to_be_bytes());
    expected.push(0); // No tags.
    expected
}

#[test]
fn version_1_vector_decodes_to_an_entry_with_empty_v2_fields() {
    let decoded = Entry::decode(&v1_minimal()).unwrap();
    assert_eq!(decoded, Entry::new("t", 5).unwrap());
    assert_eq!(decoded.category(), None);
    assert!(!decoded.is_trashed());
    assert!(decoded.password_history().is_empty());
    assert!(decoded.custom_fields().is_empty());
}

#[test]
fn encoding_is_deterministic_and_versioned() {
    let bytes = minimal();
    let mut expected = v1_minimal();
    expected[0] = ENTRY_VERSION;
    expected.extend_from_slice(&[0, 0, 0, 0]); // No category, not trashed, no history or custom fields.
    let padding = 256 - expected.len() - 2;
    expected.extend_from_slice(&u16::try_from(padding).unwrap().to_be_bytes());
    expected.resize(256, 0);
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
    for version in [0, 3, 0xff] {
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
    let mut bytes = vec![LEGACY_ENTRY_VERSION];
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
        let mut bytes = vec![LEGACY_ENTRY_VERSION];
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

// Version 2 fields, padding, and helpers.

const OLD_PASSWORD: &str = "synthetic-old-password-3K";
const HIDDEN_VALUE: &str = "synthetic-hidden-pin-8812";
const TEXT_VALUE: &str = "synthetic-text-value-55";

fn secret(value: &str) -> Zeroizing<String> {
    Zeroizing::new(value.to_owned())
}

/// Append the canonical padding to an unpadded version 2 body.
fn pad(mut body: Vec<u8>) -> Vec<u8> {
    let unpadded = body.len() + 2;
    let total = padded_len(unpadded).unwrap();
    body.extend_from_slice(&u16::try_from(total - unpadded).unwrap().to_be_bytes());
    body.resize(total, 0);
    body
}

/// An unpadded version 2 body: a one-byte title, empty v1 fields, then `tail`.
fn v2_body(tail: &[u8]) -> Vec<u8> {
    let mut body = raw(b"t", 0, &[]);
    body[0] = ENTRY_VERSION;
    body.extend_from_slice(tail);
    body
}

/// A canonical version 2 encoding with a one-byte title and the given tail
/// (category, trashed, history, and custom fields).
fn v2(tail: &[u8]) -> Vec<u8> {
    pad(v2_body(tail))
}

fn full_sample() -> Entry {
    let mut entry = sample();
    entry
        .set_password(Zeroizing::new(OLD_PASSWORD.to_owned()))
        .unwrap();
    entry
        .change_password(Zeroizing::new(PASSWORD.to_owned()), 1_700_000_050)
        .unwrap();
    entry.set_category(Some("Finance")).unwrap();
    entry
        .set_custom_field("PIN", secret(HIDDEN_VALUE), CustomFieldKind::Hidden)
        .unwrap();
    entry
        .set_custom_field("Account", secret(TEXT_VALUE), CustomFieldKind::Text)
        .unwrap();
    entry.trash(1_700_000_200);
    entry
}

#[test]
fn version_2_round_trip_preserves_every_field() {
    let entry = full_sample();
    let bytes = entry.encode().unwrap();
    assert_eq!(bytes[0], ENTRY_VERSION);
    assert!(ENTRY_SIZE_BUCKETS.contains(&bytes.len()));
    let decoded = Entry::decode(&bytes).unwrap();
    assert_eq!(decoded, entry);
    assert_eq!(decoded.password(), PASSWORD);
    assert_eq!(decoded.category(), Some("Finance"));
    assert_eq!(decoded.trashed_at(), Some(1_700_000_200));
    let history = decoded.password_history();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].password(), OLD_PASSWORD);
    assert_eq!(history[0].replaced_at(), 1_700_000_050);
    let names: Vec<&str> = decoded.custom_fields().iter().map(|f| f.name()).collect();
    assert_eq!(names, ["Account", "PIN"]);
    let pin = decoded.custom_field("PIN").unwrap();
    assert_eq!(pin.value(), HIDDEN_VALUE);
    assert_eq!(pin.kind(), CustomFieldKind::Hidden);
    assert_eq!(*decoded.encode().unwrap(), *bytes);
}

#[test]
fn version_1_entries_re_encode_as_version_2() {
    let v1 = raw(b"Legacy", 1, &[b"a", b"b"]);
    let decoded = Entry::decode(&v1).unwrap();
    assert_eq!(decoded.title(), "Legacy");
    assert!(decoded.favorite());
    assert_eq!(decoded.tags(), ["a", "b"]);
    let v2 = decoded.encode().unwrap();
    assert_eq!(v2[0], ENTRY_VERSION);
    assert_eq!(Entry::decode(&v2).unwrap(), decoded);
}

#[test]
fn padded_len_follows_the_buckets() {
    assert_eq!(padded_len(0), Some(256));
    assert_eq!(padded_len(256), Some(256));
    assert_eq!(padded_len(257), Some(512));
    assert_eq!(padded_len(2049), Some(4096));
    assert_eq!(padded_len(4097), Some(8192));
    assert_eq!(padded_len(8193), Some(12288));
    assert_eq!(padded_len(MAX_ENTRY_BYTES), Some(MAX_ENTRY_BYTES));
    assert_eq!(padded_len(MAX_ENTRY_BYTES + 1), None);
    assert_eq!(ENTRY_SIZE_BUCKETS.last(), Some(&MAX_ENTRY_BYTES));
    assert!(ENTRY_SIZE_BUCKETS.windows(2).all(|pair| pair[0] < pair[1]));
    for bucket in ENTRY_SIZE_BUCKETS.iter().skip(4) {
        assert_eq!(bucket % 4096, 0);
    }
}

#[test]
fn padding_hides_small_differences_in_content_size() {
    let mut short = Entry::new("t", 0).unwrap();
    short.set_notes(secret(&"n".repeat(10))).unwrap();
    let mut long = Entry::new("t", 0).unwrap();
    long.set_notes(secret(&"n".repeat(200))).unwrap();
    let short = short.encode().unwrap();
    let long = long.encode().unwrap();
    assert_eq!(short.len(), long.len());
    assert_eq!(short.len(), 256);
}

#[test]
fn encodings_land_exactly_on_bucket_boundaries() {
    // A one-byte title with no other content is 36 unpadded bytes.
    let base = 36;
    for (notes, expected) in [(256 - base, 256), (257 - base, 512), (4096 - base, 4096)] {
        let mut entry = Entry::new("t", 0).unwrap();
        entry.set_notes(secret(&"n".repeat(notes))).unwrap();
        let bytes = entry.encode().unwrap();
        assert_eq!(bytes.len(), expected, "{notes} bytes of notes");
        assert_eq!(Entry::decode(&bytes).unwrap(), entry);
    }
}

#[test]
fn nonzero_padding_is_rejected() {
    let mut bytes = minimal();
    *bytes.last_mut().unwrap() = 1;
    assert_eq!(Entry::decode(&bytes), Err(EntryError::InvalidPadding));
    let mut bytes = minimal();
    bytes[50] = 0x80;
    assert_eq!(Entry::decode(&bytes), Err(EntryError::InvalidPadding));
}

#[test]
fn non_canonical_padding_lengths_are_rejected() {
    let body = v2_body(&[0, 0, 0, 0]);
    let unpadded = body.len() + 2;
    // Padding to a larger bucket than the smallest one that fits.
    let mut bigger = body.clone();
    bigger.extend_from_slice(&u16::try_from(512 - unpadded).unwrap().to_be_bytes());
    bigger.resize(512, 0);
    assert_eq!(Entry::decode(&bigger), Err(EntryError::InvalidPadding));
    // No padding at all, so the length is not a bucket.
    let mut none = body.clone();
    none.extend_from_slice(&[0, 0]);
    assert_eq!(Entry::decode(&none), Err(EntryError::InvalidPadding));
    // One byte short of the bucket.
    let mut short = body.clone();
    short.extend_from_slice(&u16::try_from(255 - unpadded).unwrap().to_be_bytes());
    short.resize(255, 0);
    assert_eq!(Entry::decode(&short), Err(EntryError::InvalidPadding));
    // A prefix that claims more bytes than follow.
    let mut overstated = minimal();
    let at = overstated.len() - (256 - unpadded) - 2;
    overstated[at..at + 2]
        .copy_from_slice(&u16::try_from(256 - unpadded + 1).unwrap().to_be_bytes());
    assert_eq!(Entry::decode(&overstated), Err(EntryError::Truncated));
    // A prefix that claims fewer bytes than follow.
    let mut understated = minimal();
    understated[at..at + 2]
        .copy_from_slice(&u16::try_from(256 - unpadded - 1).unwrap().to_be_bytes());
    assert_eq!(Entry::decode(&understated), Err(EntryError::TrailingData));
    assert_eq!(
        Entry::decode(&v2(&[0, 0, 0, 0])).unwrap(),
        Entry::new("t", 1)
            .map(|mut e| {
                e.set_modified(2);
                e
            })
            .unwrap()
    );
}

#[test]
fn version_1_inputs_carry_no_padding() {
    let mut padded = v1_minimal();
    padded.extend_from_slice(&[0, 0]);
    assert_eq!(Entry::decode(&padded), Err(EntryError::TrailingData));
}

#[test]
fn trashed_flag_and_category_must_be_canonical() {
    assert_eq!(
        Entry::decode(&v2(&[0, 2, 0, 0])),
        Err(EntryError::InvalidFlag)
    );
    let mut tail = vec![0, 1];
    tail.extend_from_slice(&9_u64.to_be_bytes());
    tail.extend_from_slice(&[0, 0]);
    assert_eq!(Entry::decode(&v2(&tail)).unwrap().trashed_at(), Some(9));
    let category = Err(EntryError::InvalidField(EntryField::Category));
    assert_eq!(
        Entry::decode(&v2(&[3, b'a', b'\n', b'b', 0, 0, 0])).map(drop),
        category
    );
    assert_eq!(
        Entry::decode(&v2(&[2, b'o', b'k', 0, 0, 0]))
            .unwrap()
            .category(),
        Some("ok")
    );
    let mut long = vec![u8::try_from(MAX_CATEGORY_BYTES + 1).unwrap()];
    long.extend_from_slice(&[b'c'; MAX_CATEGORY_BYTES + 1]);
    long.extend_from_slice(&[0, 0, 0]);
    assert_eq!(Entry::decode(&v2(&long)).map(drop), category);
}

fn history_tail(items: &[(u64, &[u8])]) -> Vec<u8> {
    let mut tail = vec![0, 0, u8::try_from(items.len()).unwrap()];
    for (at, password) in items {
        tail.extend_from_slice(&at.to_be_bytes());
        push_text(&mut tail, password);
    }
    tail.push(0);
    tail
}

#[test]
fn history_must_be_bounded_and_non_empty() {
    let ok: Vec<(u64, &[u8])> = (0..MAX_PASSWORD_HISTORY as u64)
        .map(|i| (i, &b"p"[..]))
        .collect();
    assert_eq!(
        Entry::decode(&v2(&history_tail(&ok)))
            .unwrap()
            .password_history()
            .len(),
        MAX_PASSWORD_HISTORY
    );
    let over: Vec<(u64, &[u8])> = (0..=MAX_PASSWORD_HISTORY as u64)
        .map(|i| (i, &b"p"[..]))
        .collect();
    assert_eq!(
        Entry::decode(&v2(&history_tail(&over))),
        Err(EntryError::TooManyHistoryItems)
    );
    assert_eq!(
        Entry::decode(&v2(&history_tail(&[(1, b"")]))),
        Err(EntryError::InvalidField(EntryField::PasswordHistory))
    );
    let long = vec![b'p'; MAX_PASSWORD_BYTES + 1];
    assert_eq!(
        Entry::decode(&v2(&history_tail(&[(1, &long)]))),
        Err(EntryError::InvalidField(EntryField::PasswordHistory))
    );
    // Order is insertion order, so decreasing timestamps are accepted.
    let decoded = Entry::decode(&v2(&history_tail(&[(9, b"a"), (3, b"b")]))).unwrap();
    assert_eq!(decoded.password_history()[0].replaced_at(), 9);
}

fn custom_tail(fields: &[(&[u8], u8, &[u8])]) -> Vec<u8> {
    let mut tail = vec![0, 0, 0, u8::try_from(fields.len()).unwrap()];
    for (name, kind, value) in fields {
        push_text(&mut tail, name);
        tail.push(*kind);
        push_text(&mut tail, value);
    }
    tail
}

#[test]
fn custom_fields_must_be_canonical() {
    let decoded = Entry::decode(&v2(&custom_tail(&[(b"a", 0, b"x"), (b"b", 1, b"")]))).unwrap();
    assert_eq!(decoded.custom_fields().len(), 2);
    assert_eq!(
        decoded.custom_field("b").unwrap().kind(),
        CustomFieldKind::Hidden
    );
    assert_eq!(
        Entry::decode(&v2(&custom_tail(&[(b"b", 0, b""), (b"a", 0, b"")]))),
        Err(EntryError::UnsortedCustomFields)
    );
    assert_eq!(
        Entry::decode(&v2(&custom_tail(&[(b"a", 0, b""), (b"a", 1, b"")]))),
        Err(EntryError::UnsortedCustomFields)
    );
    for kind in [2, 0x80, 0xff] {
        assert_eq!(
            Entry::decode(&v2(&custom_tail(&[(b"a", kind, b"")]))),
            Err(EntryError::InvalidCustomFieldKind)
        );
    }
    let name = Err(EntryError::InvalidField(EntryField::CustomFieldName));
    assert_eq!(
        Entry::decode(&v2(&custom_tail(&[(b"", 0, b"")]))).map(drop),
        name
    );
    assert_eq!(
        Entry::decode(&v2(&custom_tail(&[(b"a\tb", 0, b"")]))).map(drop),
        name
    );
    let long = "n".repeat(MAX_CUSTOM_FIELD_NAME_CHARS + 1);
    assert_eq!(
        Entry::decode(&v2(&custom_tail(&[(long.as_bytes(), 0, b"")]))).map(drop),
        name
    );
    assert_eq!(
        Entry::decode(&v2(&custom_tail(&[(b"a", 0, &[0xff])]))),
        Err(EntryError::InvalidUtf8)
    );
    let names: Vec<String> = (0..=MAX_CUSTOM_FIELDS).map(|i| format!("{i:03}")).collect();
    let fields: Vec<(&[u8], u8, &[u8])> =
        names.iter().map(|n| (n.as_bytes(), 0, &b""[..])).collect();
    assert_eq!(
        Entry::decode(&v2(&custom_tail(&fields))),
        Err(EntryError::TooManyCustomFields)
    );
    // Values may hold line breaks, like notes.
    let decoded = Entry::decode(&v2(&custom_tail(&[(b"a", 0, b"line\nbreak")]))).unwrap();
    assert_eq!(decoded.custom_field("a").unwrap().value(), "line\nbreak");
}

#[test]
fn every_byte_of_a_full_version_2_encoding_is_required() {
    let bytes = full_sample().encode().unwrap();
    for len in 0..bytes.len() {
        assert_eq!(
            Entry::decode(&bytes[..len]),
            Err(EntryError::Truncated),
            "prefix of {len} bytes"
        );
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert_eq!(Entry::decode(&trailing), Err(EntryError::TrailingData));
}

#[test]
fn debug_output_redacts_history_and_custom_values() {
    let entry = full_sample();
    for debug in [format!("{entry:?}"), format!("{entry:#?}")] {
        for value in [PASSWORD, OLD_PASSWORD, HIDDEN_VALUE, TEXT_VALUE, NOTES] {
            assert!(!debug.contains(value), "Debug leaked a value");
        }
        assert!(debug.contains("PIN"));
        assert!(debug.contains("Hidden"));
        assert!(debug.contains("Finance"));
        assert!(debug.contains("1700000050"));
    }
    let item = format!("{:?}", entry.password_history()[0]);
    assert!(!item.contains(OLD_PASSWORD));
    let field = format!("{:?}", entry.custom_field("PIN").unwrap());
    assert!(!field.contains(HIDDEN_VALUE));
}

#[test]
fn change_password_records_history() {
    let mut entry = Entry::new("t", 0).unwrap();
    entry.change_password(secret("first"), 10).unwrap();
    assert!(
        entry.password_history().is_empty(),
        "an empty password is not recorded"
    );
    entry.change_password(secret("first"), 11).unwrap();
    assert!(
        entry.password_history().is_empty(),
        "an unchanged password is not recorded"
    );
    entry.change_password(secret("second"), 12).unwrap();
    assert_eq!(entry.password(), "second");
    assert_eq!(entry.password_history().len(), 1);
    assert_eq!(entry.password_history()[0].password(), "first");
    assert_eq!(entry.password_history()[0].replaced_at(), 12);
    assert_eq!(
        entry.modified(),
        0,
        "change_password leaves the modification time"
    );
    entry.set_password(secret("third")).unwrap();
    assert_eq!(
        entry.password_history().len(),
        1,
        "set_password does not record"
    );
    entry.change_password(secret(""), 13).unwrap();
    assert_eq!(entry.password_history()[1].password(), "third");
    assert_eq!(
        entry.change_password(Zeroizing::new("p".repeat(MAX_PASSWORD_BYTES + 1)), 14),
        Err(EntryError::InvalidField(EntryField::Password))
    );
    assert_eq!(entry.password_history().len(), 2);
    entry.clear_password_history();
    assert!(entry.password_history().is_empty());
}

#[test]
fn history_evicts_the_oldest_beyond_the_bound() {
    let mut entry = Entry::new("t", 0).unwrap();
    entry.set_password(secret("p0")).unwrap();
    for i in 1..=25_u64 {
        entry
            .change_password(secret(&format!("p{i}")), 100 + i)
            .unwrap();
    }
    let history = entry.password_history();
    assert_eq!(history.len(), MAX_PASSWORD_HISTORY);
    for (offset, item) in history.iter().enumerate() {
        let i = offset as u64 + 5;
        assert_eq!(item.password(), format!("p{i}"));
        assert_eq!(item.replaced_at(), 100 + i + 1);
    }
    assert_eq!(entry.password(), "p25");
    assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
}

/// An entry whose v1 fields are all at their maxima.
fn maximal() -> Entry {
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
    entry
        .set_category(Some(&"c".repeat(MAX_CATEGORY_BYTES)))
        .unwrap();
    entry
}

#[test]
fn history_evicts_by_size_to_stay_within_the_limit() {
    let mut entry = maximal();
    for i in 0..MAX_PASSWORD_HISTORY {
        let next = format!("{i:0>width$}", width = MAX_PASSWORD_BYTES);
        entry
            .change_password(Zeroizing::new(next), i as u64)
            .unwrap();
        let bytes = entry.encode().unwrap();
        assert!(bytes.len() <= MAX_ENTRY_BYTES);
    }
    let history = entry.password_history();
    assert!(!history.is_empty() && history.len() < MAX_PASSWORD_HISTORY);
    // The newest former password is kept and the oldest were evicted.
    let last = history.last().unwrap();
    assert_eq!(last.replaced_at(), MAX_PASSWORD_HISTORY as u64 - 1);
    assert!(
        history
            .windows(2)
            .all(|pair| pair[0].replaced_at() < pair[1].replaced_at())
    );
    entry.trash(1);
    let bytes = entry.encode().unwrap();
    assert!(bytes.len() <= MAX_ENTRY_BYTES);
    assert_eq!(Entry::decode(&bytes).unwrap(), entry);
}

#[test]
fn setters_refuse_to_exceed_the_total_limit() {
    let mut entry = maximal();
    let mut i = 0;
    loop {
        let result = entry.set_custom_field(
            &format!("f{i:02}"),
            Zeroizing::new("v".repeat(4096)),
            CustomFieldKind::Hidden,
        );
        if result == Err(EntryError::TooLarge) {
            break;
        }
        result.unwrap();
        i += 1;
    }
    let before = entry.clone();
    assert_eq!(
        entry.set_notes(Zeroizing::new("n".repeat(MAX_NOTES_BYTES))),
        Ok(())
    );
    assert_eq!(
        entry.set_custom_field(
            "zz",
            Zeroizing::new("v".repeat(4096)),
            CustomFieldKind::Text
        ),
        Err(EntryError::TooLarge)
    );
    assert_eq!(entry, before, "a refused change leaves the entry unchanged");
    entry.trash(5);
    let bytes = entry.encode().unwrap();
    assert!(bytes.len() <= MAX_ENTRY_BYTES);
    assert!(ENTRY_SIZE_BUCKETS.contains(&bytes.len()));
    assert_eq!(Entry::decode(&bytes).unwrap(), entry);
}

#[test]
fn decoder_rejects_entries_the_mutators_cannot_build() {
    // An untrashed entry whose unpadded length leaves no room for trashing.
    let unpadded_target = MAX_ENTRY_BYTES - 4;
    let base = v2_body(&custom_tail(&[(b"a", 0, b""), (b"b", 0, b"")])).len() + 2;
    let extra = unpadded_target - base;
    let first = "x".repeat(MAX_CUSTOM_FIELD_VALUE_BYTES);
    let second = "y".repeat(extra - MAX_CUSTOM_FIELD_VALUE_BYTES);
    let body = v2_body(&custom_tail(&[
        (b"a", 0, first.as_bytes()),
        (b"b", 0, second.as_bytes()),
    ]));
    let bytes = pad(body);
    assert_eq!(bytes.len(), MAX_ENTRY_BYTES);
    assert_eq!(Entry::decode(&bytes), Err(EntryError::TooLarge));
}

#[test]
fn custom_fields_are_sorted_replaced_and_removed() {
    let mut entry = Entry::new("t", 0).unwrap();
    entry
        .set_custom_field("b", secret("1"), CustomFieldKind::Text)
        .unwrap();
    entry
        .set_custom_field("a", secret("2"), CustomFieldKind::Text)
        .unwrap();
    entry
        .set_custom_field("b", secret("3"), CustomFieldKind::Hidden)
        .unwrap();
    let names: Vec<&str> = entry.custom_fields().iter().map(|f| f.name()).collect();
    assert_eq!(names, ["a", "b"]);
    assert_eq!(entry.custom_field("b").unwrap().value(), "3");
    assert!(entry.remove_custom_field("a"));
    assert!(!entry.remove_custom_field("a"));
    assert_eq!(entry.custom_fields().len(), 1);

    let name = Err(EntryError::InvalidField(EntryField::CustomFieldName));
    assert_eq!(
        entry.set_custom_field("", secret(""), CustomFieldKind::Text),
        name
    );
    assert_eq!(
        entry.set_custom_field("a\u{7}", secret(""), CustomFieldKind::Text),
        name
    );
    assert_eq!(
        entry.set_custom_field(
            "v",
            Zeroizing::new("v".repeat(MAX_CUSTOM_FIELD_VALUE_BYTES + 1)),
            CustomFieldKind::Text
        ),
        Err(EntryError::InvalidField(EntryField::CustomFieldValue))
    );
    let mut full = Entry::new("t", 0).unwrap();
    for i in 0..MAX_CUSTOM_FIELDS {
        full.set_custom_field(&format!("{i:02}"), secret(""), CustomFieldKind::Text)
            .unwrap();
    }
    assert_eq!(
        full.set_custom_field("new", secret(""), CustomFieldKind::Text),
        Err(EntryError::TooManyCustomFields)
    );
    full.set_custom_field("00", secret("replace"), CustomFieldKind::Text)
        .unwrap();
    assert_eq!(Entry::decode(&full.encode().unwrap()).unwrap(), full);
}

#[test]
fn category_is_validated_like_a_tag() {
    let mut entry = Entry::new("t", 0).unwrap();
    entry.set_category(Some("Work")).unwrap();
    assert_eq!(entry.category(), Some("Work"));
    let category = Err(EntryError::InvalidField(EntryField::Category));
    assert_eq!(entry.set_category(Some("")), category);
    assert_eq!(entry.set_category(Some("a\nb")), category);
    assert_eq!(
        entry.set_category(Some(&"c".repeat(MAX_CATEGORY_BYTES + 1))),
        category
    );
    assert_eq!(entry.category(), Some("Work"));
    entry.set_category(None).unwrap();
    assert_eq!(entry.category(), None);
}

#[test]
fn trash_and_restore() {
    let mut entry = Entry::new("t", 0).unwrap();
    assert!(!entry.is_trashed());
    entry.trash(10);
    assert!(entry.is_trashed());
    assert_eq!(entry.trashed_at(), Some(10));
    entry.trash(20);
    assert_eq!(
        entry.trashed_at(),
        Some(10),
        "trashing again keeps the first time"
    );
    let decoded = Entry::decode(&entry.encode().unwrap()).unwrap();
    assert_eq!(decoded.trashed_at(), Some(10));
    entry.restore();
    assert!(!entry.is_trashed());
    assert_eq!(entry.trashed_at(), None);
    assert_eq!(Entry::decode(&entry.encode().unwrap()).unwrap(), entry);
}

#[test]
fn new_errors_and_fields_have_messages() {
    for error in [
        EntryError::TooManyHistoryItems,
        EntryError::TooManyCustomFields,
        EntryError::UnsortedCustomFields,
        EntryError::InvalidCustomFieldKind,
        EntryError::InvalidPadding,
    ] {
        assert!(!error.to_string().is_empty());
    }
    assert_eq!(
        EntryError::InvalidField(EntryField::CustomFieldValue).to_string(),
        "invalid entry custom field value"
    );
    for field in [
        EntryField::Category,
        EntryField::PasswordHistory,
        EntryField::CustomFieldName,
    ] {
        assert!(!field.to_string().is_empty());
    }
}

// Duplicate detection.

fn login(title: &str, username: &str, url: &str, password: &str) -> Entry {
    let mut entry = Entry::new(title, 0).unwrap();
    entry.set_username(username).unwrap();
    entry.set_url(url).unwrap();
    entry.set_password(secret(password)).unwrap();
    entry
}

#[test]
fn duplicate_groups_find_reused_passwords_and_logins() {
    let a = login(
        "a",
        "alice",
        "https://Example.test/login",
        "synthetic-shared-1",
    );
    let b = login("b", "bob", "https://other.test", "synthetic-unique-2");
    let c = login(
        "c",
        "alice",
        "http://www.example.test:8443/x?y#z",
        "synthetic-shared-1",
    );
    let d = login("d", "", "https://example.test", "");
    let e = login("e", "bob", "other.test/path", "");
    let mut f = login("f", "alice", "https://example.test", "synthetic-shared-1");
    f.trash(1);
    let g = login("g", "Alice", "https://example.test", "synthetic-unique-3");
    let entries = [
        (1, &a),
        (2, &b),
        (3, &c),
        (4, &d),
        (5, &e),
        (6, &f),
        (7, &g),
    ];
    let groups = duplicate_groups(&entries);
    assert_eq!(groups.same_password, [vec![1, 3]]);
    assert_eq!(groups.same_login, [vec![1, 3], vec![2, 5]]);
    let debug = format!("{groups:?}");
    assert!(!debug.contains("synthetic"));
}

#[test]
fn duplicate_groups_of_unique_entries_are_empty() {
    let a = login("a", "u1", "https://a.test", "synthetic-1");
    let b = login("b", "u1", "https://b.test", "synthetic-2");
    let groups = duplicate_groups(&[("a", &a), ("b", &b)]);
    assert!(groups.same_password.is_empty());
    assert!(groups.same_login.is_empty());
    assert!(duplicate_groups::<u8>(&[]).same_password.is_empty());
}

#[test]
fn hosts_are_normalized() {
    let cases = [
        ("https://Example.TEST/path", Some("example.test")),
        ("https://user:pw@example.test:443/", Some("example.test")),
        ("https://www.example.test.", Some("example.test")),
        ("example.test/login", Some("example.test")),
        ("  example.test  ", Some("example.test")),
        ("http://[2001:DB8::1]:8080/", Some("2001:db8::1")),
        ("android-app://com.example.app", Some("com.example.app")),
        ("", None),
        ("https://", None),
        ("https:///path", None),
        ("https://exa mple.test", None),
        ("http://[::1", None),
    ];
    for (url, expected) in cases {
        assert_eq!(normalized_host(url).as_deref(), expected, "{url}");
    }
}

#[test]
fn labels_reject_invisible_and_blank_text() {
    for bad in [
        "\u{202E}gpj.exe",
        "a\u{200B}b",
        "line\u{2028}sep",
        "\u{FEFF}bom",
        "soft\u{00AD}",
        " ",
        "  \t",
    ] {
        assert!(Entry::new(bad, 0).is_err(), "{bad:?}");
        let mut entry = Entry::new("ok", 0).unwrap();
        assert!(entry.set_tags([bad]).is_err(), "{bad:?}");
        assert!(entry.set_category(Some(bad)).is_err(), "{bad:?}");
        assert!(
            entry
                .set_custom_field(bad, Zeroizing::new(String::new()), CustomFieldKind::Text)
                .is_err(),
            "{bad:?}"
        );
    }
    assert!(Entry::new("Café · Mail", 0).is_ok());
}

#[test]
fn debug_redacts_username_and_url() {
    let mut entry = Entry::new("Mail", 0).unwrap();
    entry.set_username("synthetic-user@example.test").unwrap();
    entry.set_url("https://mail.example.test/").unwrap();
    let shown = format!("{entry:?}");
    assert!(!shown.contains("synthetic-user"));
    assert!(!shown.contains("mail.example.test"));
}
