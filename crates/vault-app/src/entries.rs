//! Reading and editing entries of an open vault: lists, details, and the
//! rules for a saved draft. Plaintext lives only inside these calls.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::OnceLock;

use vault_core::{
    CustomFieldKind, Entry, PasswordChange, RecordContents, Staged, duplicate_groups,
    normalized_host,
};
use vault_crypto::{fill_random, sha256};
use vault_format::v1::RecordId;
use zeroize::Zeroizing;

use crate::state::Open;
use crate::{
    AppError, CustomFieldView, EntryDetail, EntryDraft, EntryKind, EntryList, EntrySummary,
    ErrorCode, FieldRef, HistoryView, ListQuery, NamedCount, Overview, ReusedGroup, SecretEdit,
    SecretText, View,
};

/// Passwords with fewer characters are reported as short.
const SHORT_PASSWORD_CHARS: usize = 12;
const RECENT_ENTRIES: usize = 6;

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// Parse an identifier as the interface received it. Anything else names no
/// entry.
pub(crate) fn parse_id(text: &str) -> Result<RecordId, AppError> {
    let missing = AppError::new(ErrorCode::NotFound);
    let (pairs, rest) = text.as_bytes().as_chunks::<2>();
    if pairs.len() != 16 || !rest.is_empty() {
        return Err(missing);
    }
    let mut bytes = [0; 16];
    for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
        let digit = |c: &u8| match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(missing),
        };
        *byte = digit(high)? << 4 | digit(low)?;
    }
    RecordId::new(bytes).map_err(|_| missing)
}

fn decode(contents: &RecordContents) -> Result<Entry, AppError> {
    Entry::decode(contents.expose_secret()).map_err(|_| AppError::new(ErrorCode::Damaged))
}

fn kind(entry: &Entry) -> EntryKind {
    if entry.username().is_empty() && entry.password().is_empty() && entry.url().is_empty() {
        EntryKind::Note
    } else {
        EntryKind::Login
    }
}

fn summary(id: &RecordId, entry: &Entry) -> EntrySummary {
    EntrySummary {
        id: hex(id.as_bytes()),
        kind: kind(entry),
        title: entry.title().to_owned(),
        username: entry.username().to_owned(),
        host: normalized_host(entry.url()),
        category: entry.category().map(str::to_owned),
        favorite: entry.favorite(),
        modified: entry.modified(),
    }
}

/// The revision of an entry: a digest of its contents, so that replacing the
/// vault key, which rewrites every record, leaves it alone. It starts with a
/// random key of this process, because a plain digest would let whoever sees
/// it test guesses of the contents.
fn revision(id: &RecordId, entry: &Entry) -> Result<String, AppError> {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    let internal = || AppError::new(ErrorCode::Internal);
    let key = match KEY.get() {
        Some(key) => key,
        None => {
            let mut key = [0; 32];
            fill_random(&mut key).map_err(|_| internal())?;
            KEY.get_or_init(|| key)
        }
    };
    let encoded = entry.encode().map_err(|_| internal())?;
    let encoded: &[u8] = encoded.as_ref();
    // Reserved at full size, so that growing leaves no copy behind.
    let mut input = Zeroizing::new(Vec::with_capacity(48 + encoded.len()));
    input.extend_from_slice(key);
    input.extend_from_slice(id.as_bytes());
    input.extend_from_slice(encoded);
    Ok(hex(&sha256(&input)))
}

pub(crate) fn detail(id: &RecordId, entry: &Entry) -> Result<EntryDetail, AppError> {
    Ok(EntryDetail {
        id: hex(id.as_bytes()),
        kind: kind(entry),
        revision: revision(id, entry)?,
        title: entry.title().to_owned(),
        username: entry.username().to_owned(),
        url: entry.url().to_owned(),
        category: entry.category().map(str::to_owned),
        tags: entry.tags().to_vec(),
        favorite: entry.favorite(),
        has_password: !entry.password().is_empty(),
        has_notes: !entry.notes().is_empty(),
        custom_fields: entry
            .custom_fields()
            .iter()
            .map(|field| {
                let hidden = field.kind() == CustomFieldKind::Hidden;
                CustomFieldView {
                    name: field.name().to_owned(),
                    hidden,
                    value: (!hidden).then(|| field.value().to_owned()),
                }
            })
            .collect(),
        history: entry
            .password_history()
            .iter()
            .rev()
            .enumerate()
            .map(|(index, item)| HistoryView {
                index,
                replaced_at: item.replaced_at(),
            })
            .collect(),
        created: entry.created(),
        modified: entry.modified(),
        trashed_at: entry.trashed_at(),
        history_dropped: false,
    })
}

impl Open {
    /// Decrypt every entry, sorted by title without case, then identifier.
    pub(crate) fn entries(&self) -> Result<Vec<(RecordId, Entry)>, AppError> {
        let mut entries = self
            .vault
            .read_all(&self.snapshot)?
            .iter()
            .map(|(id, contents)| Ok((*id, decode(contents)?)))
            .collect::<Result<Vec<_>, AppError>>()?;
        entries.sort_by_cached_key(|(id, entry)| (entry.title().to_lowercase(), *id));
        Ok(entries)
    }

    pub(crate) fn read(&self, id: &RecordId) -> Result<Entry, AppError> {
        decode(&self.vault.read_record(&self.snapshot, id)?)
    }

    /// Stage `entry` as a new record, or over the record `id`.
    pub(crate) fn stage(
        &self,
        id: Option<RecordId>,
        entry: &Entry,
    ) -> Result<(Staged, EntryDetail), AppError> {
        let encoded = entry
            .encode()
            .map_err(|_| AppError::new(ErrorCode::Internal))?;
        let (id, staged) = match id {
            Some(id) => (id, self.vault.put_record(&self.snapshot, &id, &encoded)?),
            None => self.vault.insert_record(&self.snapshot, &encoded)?,
        };
        let detail = detail(&id, entry)?;
        Ok((staged, detail))
    }

    pub(crate) fn list(&self, query: &ListQuery) -> Result<EntryList, AppError> {
        let entries = self.entries()?;
        let mut categories = BTreeMap::new();
        let mut tags = BTreeMap::new();
        for (_, entry) in entries.iter().filter(|(_, entry)| !entry.is_trashed()) {
            if let Some(category) = entry.category() {
                *categories.entry(category).or_insert(0) += 1;
            }
            for tag in entry.tags() {
                *tags.entry(tag.as_str()).or_insert(0) += 1;
            }
        }
        let text = query.text.trim().to_lowercase();
        Ok(EntryList {
            entries: entries
                .iter()
                .filter(|(_, entry)| matches(entry, query, &text))
                .map(|(id, entry)| summary(id, entry))
                .collect(),
            categories: counts(categories),
            tags: counts(tags),
        })
    }

    pub(crate) fn overview(&self) -> Result<Overview, AppError> {
        let entries = self.entries()?;
        let live: Vec<&(RecordId, Entry)> = entries
            .iter()
            .filter(|(_, entry)| !entry.is_trashed())
            .collect();
        let pick = |wanted: &dyn Fn(&Entry) -> bool| -> Vec<EntrySummary> {
            live.iter()
                .filter(|(_, entry)| wanted(entry))
                .map(|(id, entry)| summary(id, entry))
                .collect()
        };
        let is_login = |entry: &Entry| kind(entry) == EntryKind::Login;
        // The groups borrow the passwords and return only positions.
        let indexed: Vec<(usize, &Entry)> = live
            .iter()
            .enumerate()
            .map(|(index, (_, entry))| (index, entry))
            .collect();
        let reused_passwords = duplicate_groups(&indexed)
            .same_password
            .into_iter()
            .map(|members| ReusedGroup {
                entries: members
                    .into_iter()
                    .filter_map(|index| live.get(index))
                    .map(|(id, entry)| summary(id, entry))
                    .collect(),
            })
            .collect();
        let mut recent = pick(&|_| true);
        // Stable, so equal times stay in title order.
        recent.sort_by_key(|entry| std::cmp::Reverse(entry.modified));
        recent.truncate(RECENT_ENTRIES);
        let logins = live.iter().filter(|(_, entry)| is_login(entry)).count();
        Ok(Overview {
            logins,
            notes: live.len() - logins,
            favorites: live.iter().filter(|(_, entry)| entry.favorite()).count(),
            trashed: entries.len() - live.len(),
            without_password: pick(&|entry| is_login(entry) && entry.password().is_empty()),
            short_passwords: pick(&|entry| {
                (1..SHORT_PASSWORD_CHARS).contains(&entry.password().chars().count())
            }),
            reused_passwords,
            recent,
        })
    }
}

fn counts(names: BTreeMap<&str, usize>) -> Vec<NamedCount> {
    names
        .into_iter()
        .map(|(name, count)| NamedCount {
            name: name.to_owned(),
            count,
        })
        .collect()
}

/// `text` is lowercase and trimmed. An empty filter admits everything.
fn matches(entry: &Entry, query: &ListQuery, text: &str) -> bool {
    let in_view = match query.view {
        View::Trash => entry.is_trashed(),
        _ if entry.is_trashed() => false,
        View::All => true,
        View::Logins => kind(entry) == EntryKind::Login,
        View::Notes => kind(entry) == EntryKind::Note,
        View::Favorites => entry.favorite(),
    };
    let category = query.category.as_deref().unwrap_or_default();
    let tag = query.tag.as_deref().unwrap_or_default();
    let has = |value: &str| value.to_lowercase().contains(text);
    in_view
        && (category.is_empty() || entry.category() == Some(category))
        && (tag.is_empty() || entry.tags().iter().any(|known| known == tag))
        && (text.is_empty()
            || has(entry.title())
            || has(entry.username())
            || has(entry.url())
            || entry.category().is_some_and(has)
            || entry.tags().iter().any(|tag| has(tag)))
}

pub(crate) fn reveal(
    id: &RecordId,
    entry: &Entry,
    field: &FieldRef,
) -> Result<SecretText, AppError> {
    let value = match field {
        FieldRef::Username => Some(entry.username()),
        FieldRef::Url => Some(entry.url()),
        FieldRef::Password => Some(entry.password()),
        FieldRef::Notes => Some(entry.notes()),
        FieldRef::Custom { name } => entry.custom_field(name).map(|field| field.value()),
        FieldRef::History {
            revision: claimed, ..
        } if revision(id, entry)? != *claimed => {
            return Err(AppError::new(ErrorCode::Conflict));
        }
        FieldRef::History { index, .. } => entry
            .password_history()
            .iter()
            .rev()
            .nth(*index)
            .map(|item| item.password()),
    };
    value
        .map(|value| SecretText::new(Zeroizing::new(value.to_owned())))
        .ok_or(AppError::new(ErrorCode::NotFound))
}

/// Set the modification time as every edit does.
pub(crate) fn stamp(entry: &mut Entry, now: u64) {
    entry.set_modified(now.max(entry.created()));
}

/// Turn a draft into the entry to store. `stored` is the entry being edited.
/// Also returns whether the replaced password did not fit into the history,
/// which is then gone.
pub(crate) fn apply(
    draft: EntryDraft,
    stored: Option<Entry>,
    now: u64,
) -> Result<(Entry, bool), AppError> {
    check_kind(&draft, stored.as_ref())?;
    check_custom_fields(&draft, stored.as_ref())?;
    let mut entry = match stored {
        Some(entry) => entry,
        None => Entry::new(&draft.title, now).map_err(|_| AppError::invalid("title"))?,
    };

    // Release what the draft replaces first, so the size limit applies to
    // the result and not to old and new values together.
    let kept: BTreeSet<&str> = draft
        .custom_fields
        .iter()
        .filter(|field| matches!(field.value, SecretEdit::Keep))
        .map(|field| field.name.as_str())
        .collect();
    let replaced: Vec<String> = entry
        .custom_fields()
        .iter()
        .map(|field| field.name().to_owned())
        .filter(|name| !kept.contains(name.as_str()))
        .collect();
    for name in &replaced {
        entry.remove_custom_field(name);
    }
    let too_large = |_| AppError::new(ErrorCode::Internal);
    entry.set_username("").map_err(too_large)?;
    entry.set_url("").map_err(too_large)?;
    entry.set_category(None).map_err(too_large)?;
    entry.set_tags(Vec::<String>::new()).map_err(too_large)?;
    if let SecretEdit::Set { .. } = draft.notes {
        entry.set_notes(Zeroizing::default()).map_err(too_large)?;
    }

    entry
        .set_title(&draft.title)
        .map_err(|_| AppError::invalid("title"))?;
    entry
        .set_username(&draft.username)
        .map_err(|_| AppError::invalid("username"))?;
    entry
        .set_url(&draft.url)
        .map_err(|_| AppError::invalid("url"))?;
    entry
        .set_category(draft.category.as_deref().filter(|name| !name.is_empty()))
        .map_err(|_| AppError::invalid("category"))?;
    entry
        .set_tags(draft.tags)
        .map_err(|_| AppError::invalid("tags"))?;
    entry.set_favorite(draft.favorite);
    if let SecretEdit::Set { value } = draft.notes {
        entry
            .set_notes(value.into_inner())
            .map_err(|_| AppError::invalid("notes"))?;
    }
    for field in draft.custom_fields {
        if let SecretEdit::Set { value } = field.value {
            entry
                .set_custom_field(&field.name, value.into_inner(), field_kind(field.hidden))
                .map_err(|_| AppError::invalid("customFields"))?;
        }
    }
    // Last, because it drops old history to fit the final size.
    let mut dropped = false;
    if let SecretEdit::Set { value } = draft.password {
        let change = entry
            .change_password(value.into_inner(), now)
            .map_err(|_| AppError::invalid("password"))?;
        dropped = change == PasswordChange::HistoryDropped;
    }
    stamp(&mut entry, now);
    Ok((entry, dropped))
}

fn field_kind(hidden: bool) -> CustomFieldKind {
    if hidden {
        CustomFieldKind::Hidden
    } else {
        CustomFieldKind::Text
    }
}

/// A login has a username, password or URL; a note has none of them.
fn check_kind(draft: &EntryDraft, stored: Option<&Entry>) -> Result<(), AppError> {
    let has_password = match &draft.password {
        SecretEdit::Set { value } => !value.expose().is_empty(),
        SecretEdit::Keep => stored.is_some_and(|entry| !entry.password().is_empty()),
    };
    let present = [
        ("username", !draft.username.is_empty()),
        ("password", has_password),
        ("url", !draft.url.is_empty()),
    ]
    .into_iter()
    .find_map(|(field, present)| present.then_some(field));
    match (draft.kind, present) {
        (EntryKind::Login, None) => Err(AppError::invalid("username")),
        (EntryKind::Note, Some(field)) => Err(AppError::invalid(field)),
        _ => Ok(()),
    }
}

/// Names are unique, and a kept field exists with the same visibility.
fn check_custom_fields(draft: &EntryDraft, stored: Option<&Entry>) -> Result<(), AppError> {
    let mut names = BTreeSet::new();
    for field in &draft.custom_fields {
        let known = stored.and_then(|entry| entry.custom_field(&field.name));
        let valid = match field.value {
            SecretEdit::Set { .. } => true,
            SecretEdit::Keep => known.is_some_and(|known| known.kind() == field_kind(field.hidden)),
        };
        if !valid || !names.insert(field.name.as_str()) {
            return Err(AppError::invalid("customFields"));
        }
    }
    Ok(())
}
