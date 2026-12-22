//! Duplicate detection across a user's own entries.
//!
//! This is a pure function over decrypted entries. It compares passwords with
//! ordinary equality, because the comparison is between the user's own
//! values, and it neither copies, logs, nor returns any password.

use std::collections::HashMap;
use std::hash::Hash;

use super::Entry;

/// Groups of entries that share a credential, each with at least two members.
///
/// Groups appear in the order of their first member, and members keep the
/// input order.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DuplicateGroups<Id> {
    /// Entries with identical, non-empty passwords.
    pub same_password: Vec<Vec<Id>>,
    /// Entries with the same [`normalized_host`] of their URL and the same,
    /// non-empty username (compared exactly).
    pub same_login: Vec<Vec<Id>>,
}

/// Find entries that reuse a password or duplicate a login.
///
/// Entries in the recycle bin are ignored. Entries with an empty password are
/// left out of `same_password`; entries with an empty username or no host
/// are left out of `same_login`.
pub fn duplicate_groups<Id: Clone>(entries: &[(Id, &Entry)]) -> DuplicateGroups<Id> {
    let live = || entries.iter().filter(|(_, entry)| !entry.is_trashed());
    let same_password = group(live().filter_map(|(id, entry)| {
        (!entry.password().is_empty()).then_some((id, entry.password()))
    }));
    let same_login = group(live().filter_map(|(id, entry)| {
        if entry.username().is_empty() {
            return None;
        }
        let host = normalized_host(entry.url())?;
        Some((id, (host, entry.username())))
    }));
    DuplicateGroups {
        same_password,
        same_login,
    }
}

fn group<'a, Id: Clone + 'a, K: Eq + Hash>(
    items: impl Iterator<Item = (&'a Id, K)>,
) -> Vec<Vec<Id>> {
    let mut index: HashMap<K, usize> = HashMap::new();
    let mut groups: Vec<Vec<Id>> = Vec::new();
    for (id, key) in items {
        let slot = *index.entry(key).or_insert_with(|| {
            groups.push(Vec::new());
            groups.len() - 1
        });
        groups[slot].push(id.clone());
    }
    groups.retain(|members| members.len() >= 2);
    groups
}

/// The host of a URL for duplicate comparison, without a `url` parser.
///
/// The scheme (`name://`), any user information, port, path, query, and
/// fragment are removed. The host is lowercased (ASCII), one trailing dot
/// and a leading `www.` are dropped, and IPv6 literals lose their brackets.
/// A value without `://` is read as starting at the host. Returns `None` if
/// no host remains or it holds whitespace or control characters.
///
/// This is a heuristic for grouping entries only. It does not follow the
/// WHATWG URL parser that browsers use (for example around `\@`,
/// percent-encoding, and internationalized names), so never use it for
/// autofill, origin matching, or any security decision.
pub fn normalized_host(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((scheme, rest))
            if !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) =>
        {
            rest
        }
        _ => url,
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = match host_port.strip_prefix('[') {
        Some(literal) => literal.split_once(']')?.0,
        None => host_port.split(':').next().unwrap_or(""),
    };
    let mut host = host.to_ascii_lowercase();
    if host.ends_with('.') {
        host.pop();
    }
    if let Some(stripped) = host.strip_prefix("www.") {
        host = stripped.to_owned();
    }
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    Some(host)
}
