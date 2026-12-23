//! Saving, listing, revealing and deleting entries.

mod common;

use common::{
    Fixture, PASSPHRASE, PASSWORD, START, code, edit, invalid_field, login, note, secret, set,
};
use vault_app::{
    CustomFieldDraft, EntryDraft, EntryKind, ErrorCode, FieldRef, GeneratorOptions, ListQuery,
    NamedCount, SecretEdit, View,
};

fn custom(name: &str, hidden: bool, value: SecretEdit) -> CustomFieldDraft {
    CustomFieldDraft {
        name: name.to_owned(),
        hidden,
        value,
    }
}

fn search(text: &str) -> ListQuery {
    ListQuery {
        text: text.to_owned(),
        ..ListQuery::default()
    }
}

/// A login with every field filled.
fn full(title: &str) -> EntryDraft {
    EntryDraft {
        url: "https://www.example.com/login".to_owned(),
        category: Some("Work".to_owned()),
        tags: vec!["zeta".to_owned(), "alpha".to_owned(), "zeta".to_owned()],
        favorite: true,
        notes: set("synthetic-notes-beta"),
        custom_fields: vec![
            custom("pin", true, set("synthetic-pin-gamma")),
            custom("branch", false, set("synthetic branch")),
        ],
        ..login(title)
    }
}

#[test]
fn details_and_lists_carry_no_secret() {
    let fixture = Fixture::new();
    let detail = fixture.add(full("Example"));
    assert!(detail.has_password && detail.has_notes);
    assert_eq!(detail.tags, ["alpha", "zeta"]);
    assert_eq!((detail.created, detail.modified), (START, START));
    assert_eq!(
        detail.custom_fields[0].value.as_deref(),
        Some("synthetic branch")
    );
    assert_eq!(detail.custom_fields[1].value, None);
    assert_eq!(fixture.service.entry(&detail.id).unwrap(), detail);

    let list = fixture.service.list(&ListQuery::default()).unwrap();
    assert_eq!(list.entries[0].host.as_deref(), Some("example.com"));
    let overview = fixture.service.overview().unwrap();
    let shown = [
        serde_json::to_string(&detail).unwrap(),
        serde_json::to_string(&list).unwrap(),
        serde_json::to_string(&overview).unwrap(),
        format!("{detail:?}{list:?}{overview:?}"),
    ]
    .concat();
    for hidden in [PASSWORD, "notes-beta", "pin-gamma"] {
        assert!(!shown.contains(hidden), "{hidden}");
    }
}

#[test]
fn drafts_revealed_values_and_errors_do_not_print_secrets() {
    let fixture = Fixture::new();
    let mut draft = full("Example");
    let id = fixture.add(draft.clone()).id;
    let revealed = fixture.service.reveal(&id, &FieldRef::Password).unwrap();
    draft.title = String::new();
    let error = fixture.service.save(draft.clone()).unwrap_err();
    let wrong = fixture.unlock("synthetic wrong one").unwrap_err();
    let shown = format!("{draft:?}{revealed:?}{error:?}{error}{wrong:?}{wrong}");
    for hidden in [PASSWORD, "notes-beta", "pin-gamma", "wrong one", "main"] {
        assert!(!shown.contains(hidden), "{hidden}");
    }
}

#[test]
fn every_field_is_revealed_by_name() {
    let fixture = Fixture::new();
    let detail = fixture.add(full("Example"));
    let mut draft = edit(&detail);
    draft.password = set("synthetic-password-next");
    let revision = fixture.add(draft).revision;
    let history = |index| FieldRef::History {
        index,
        revision: revision.clone(),
    };
    let custom = |name: &str| FieldRef::Custom {
        name: name.to_owned(),
    };
    for (field, value) in [
        (FieldRef::Username, "synthetic-user"),
        (FieldRef::Url, "https://www.example.com/login"),
        (FieldRef::Password, "synthetic-password-next"),
        (FieldRef::Notes, "synthetic-notes-beta"),
        (custom("pin"), "synthetic-pin-gamma"),
        (custom("branch"), "synthetic branch"),
        (history(0), PASSWORD),
    ] {
        assert_eq!(fixture.reveal(&detail.id, field), value);
    }
    for missing in [custom("none"), history(1)] {
        assert_eq!(
            code(fixture.service.reveal(&detail.id, &missing)),
            ErrorCode::NotFound
        );
    }
}

#[test]
fn unknown_and_malformed_identifiers_are_not_found() {
    let fixture = Fixture::new();
    for id in [
        "",
        "zz",
        &"0".repeat(32),
        &"ab".repeat(16),
        &"é".repeat(16),
        &"AB".repeat(16),
    ] {
        assert_eq!(code(fixture.service.entry(id)), ErrorCode::NotFound);
        assert_eq!(code(fixture.service.trash(id)), ErrorCode::NotFound);
    }
}

#[test]
fn consecutive_edits_build_on_each_other() {
    let fixture = Fixture::new();
    let first = fixture.add(full("one"));
    fixture.clock.pass(10);
    let mut draft = edit(&first);
    draft.title = "two".to_owned();
    let second = fixture.add(draft);
    assert_ne!(second.revision, first.revision);
    assert_eq!((second.created, second.modified), (START, START + 10));
    let mut draft = edit(&second);
    draft.username = "synthetic-other".to_owned();
    let third = fixture.add(draft);
    assert_eq!(
        (&*third.title, &*third.username),
        ("two", "synthetic-other")
    );
    assert_eq!(fixture.service.entry(&first.id).unwrap(), third);

    // An edit of an earlier revision is refused before anything is written.
    let mut stale = edit(&first);
    stale.title = "stale".to_owned();
    assert_eq!(code(fixture.service.save(stale)), ErrorCode::Conflict);
    let mut unversioned = edit(&third);
    unversioned.revision = None;
    assert_eq!(invalid_field(fixture.service.save(unversioned)), "revision");
    assert_eq!(fixture.service.entry(&first.id).unwrap(), third);
    // Everything kept survived both edits.
    assert_eq!(fixture.reveal(&first.id, FieldRef::Password), PASSWORD);
    assert_eq!(
        fixture.reveal(&first.id, FieldRef::Notes),
        "synthetic-notes-beta"
    );
    assert_eq!(third.custom_fields, first.custom_fields);
}

#[test]
fn the_kind_must_match_the_fields() {
    let fixture = Fixture::new();
    let bare = EntryDraft {
        username: String::new(),
        password: SecretEdit::Keep,
        ..login("one")
    };
    assert_eq!(
        invalid_field(fixture.service.save(bare.clone())),
        "username"
    );
    let emptied = EntryDraft {
        password: set(""),
        ..bare.clone()
    };
    assert_eq!(invalid_field(fixture.service.save(emptied)), "username");
    // Any one of the three makes a login.
    let by_password = EntryDraft {
        password: set(PASSWORD),
        ..bare.clone()
    };
    let stored = fixture.add(by_password);
    assert_eq!(stored.kind, EntryKind::Login);
    fixture.add(EntryDraft {
        url: "example.com".to_owned(),
        ..bare
    });

    // A kept password counts, in both directions.
    let kept = fixture.add(edit(&stored));
    let mut as_note = edit(&kept);
    as_note.kind = EntryKind::Note;
    assert_eq!(
        invalid_field(fixture.service.save(as_note.clone())),
        "password"
    );
    let mut without = edit(&kept);
    without.password = set("");
    assert_eq!(invalid_field(fixture.service.save(without)), "username");
    as_note.password = set("");
    let converted = fixture.add(as_note);
    assert_eq!(converted.kind, EntryKind::Note);
    // The removed password stays in the history.
    assert_eq!(converted.history.len(), 1);

    let text = fixture.add(note("text"));
    assert_eq!(text.kind, EntryKind::Note);
    for (field, draft) in [
        (
            "username",
            EntryDraft {
                username: "x".to_owned(),
                ..note("n")
            },
        ),
        (
            "url",
            EntryDraft {
                url: "x".to_owned(),
                ..note("n")
            },
        ),
        (
            "password",
            EntryDraft {
                password: set("x"),
                ..note("n")
            },
        ),
    ] {
        assert_eq!(invalid_field(fixture.service.save(draft)), field);
    }
}

#[test]
fn invalid_fields_are_named() {
    let fixture = Fixture::new();
    let long = "x".repeat(40_000);
    let cases = [
        (
            "title",
            EntryDraft {
                title: String::new(),
                ..login("a")
            },
        ),
        (
            "username",
            EntryDraft {
                username: long.clone(),
                ..login("a")
            },
        ),
        (
            "url",
            EntryDraft {
                url: long.clone(),
                ..login("a")
            },
        ),
        (
            "password",
            EntryDraft {
                password: set(&long),
                ..login("a")
            },
        ),
        (
            "notes",
            EntryDraft {
                notes: set(&long),
                ..login("a")
            },
        ),
        (
            "category",
            EntryDraft {
                category: Some("a\nb".to_owned()),
                ..login("a")
            },
        ),
        (
            "tags",
            EntryDraft {
                tags: vec![String::new()],
                ..login("a")
            },
        ),
        (
            "customFields",
            EntryDraft {
                custom_fields: vec![custom("", false, set("x"))],
                ..login("a")
            },
        ),
        (
            "customFields",
            EntryDraft {
                custom_fields: vec![custom("a", false, set("x")), custom("a", true, set("y"))],
                ..login("a")
            },
        ),
    ];
    for (field, draft) in cases {
        assert_eq!(invalid_field(fixture.service.save(draft)), field);
    }
    assert!(fixture.all_titles().is_empty());
    let empty = EntryDraft {
        category: Some(String::new()),
        ..login("a")
    };
    assert_eq!(fixture.add(empty).category, None);
}

#[test]
fn kept_custom_fields_must_exist_unchanged() {
    let fixture = Fixture::new();
    let new = EntryDraft {
        custom_fields: vec![custom("pin", true, SecretEdit::Keep)],
        ..login("one")
    };
    assert_eq!(invalid_field(fixture.service.save(new)), "customFields");

    let stored = fixture.add(full("one"));
    for bad in [
        custom("pin", false, SecretEdit::Keep),
        custom("renamed", true, SecretEdit::Keep),
    ] {
        let mut draft = edit(&stored);
        draft.custom_fields = vec![bad];
        assert_eq!(invalid_field(fixture.service.save(draft)), "customFields");
    }
    // One kept, one replaced and made hidden, one added; order is free.
    let mut draft = edit(&stored);
    draft.custom_fields = vec![
        custom("pin", true, SecretEdit::Keep),
        custom("extra", false, set("synthetic extra")),
        custom("branch", true, set("synthetic moved")),
    ];
    let next = fixture.add(draft);
    let fields: Vec<_> = next
        .custom_fields
        .iter()
        .map(|field| (field.name.as_str(), field.hidden, field.value.as_deref()))
        .collect();
    assert_eq!(
        fields,
        [
            ("branch", true, None),
            ("extra", false, Some("synthetic extra")),
            ("pin", true, None)
        ]
    );
    let pin = FieldRef::Custom {
        name: "pin".to_owned(),
    };
    assert_eq!(fixture.reveal(&next.id, pin.clone()), "synthetic-pin-gamma");
    // A field missing from the draft is removed.
    let mut draft = edit(&next);
    draft.custom_fields.clear();
    let next = fixture.add(draft);
    assert!(next.custom_fields.is_empty());
    assert_eq!(
        code(fixture.service.reveal(&next.id, &pin)),
        ErrorCode::NotFound
    );
}

#[test]
fn an_edit_is_limited_by_its_result_and_not_by_the_old_values() {
    let fixture = Fixture::new();
    let large = "x".repeat(30_000);
    let stored = fixture.add(EntryDraft {
        notes: set(&large),
        custom_fields: vec![custom("a", false, set(&large))],
        ..login("one")
    });
    let mut draft = edit(&stored);
    draft.notes = set("");
    draft.custom_fields = vec![
        custom("b", false, set(&large)),
        custom("c", false, set(&large)),
    ];
    assert_eq!(fixture.add(draft).custom_fields.len(), 2);
}

#[test]
fn replaced_passwords_are_kept_newest_first() {
    let fixture = Fixture::new();
    let mut detail = fixture.add(login("one"));
    for (step, password) in ["synthetic-second", "synthetic-third"].iter().enumerate() {
        fixture.clock.pass(10);
        let mut draft = edit(&detail);
        draft.password = set(password);
        detail = fixture.add(draft);
        assert_eq!(detail.history.len(), step + 1);
    }
    // Saving the same password again records nothing.
    let mut draft = edit(&detail);
    draft.password = set("synthetic-third");
    detail = fixture.add(draft);
    let times: Vec<_> = detail
        .history
        .iter()
        .map(|item| (item.index, item.replaced_at))
        .collect();
    assert_eq!(times, [(0, START + 20), (1, START + 10)]);
    let history = |index| {
        let revision = detail.revision.clone();
        fixture.reveal(&detail.id, FieldRef::History { index, revision })
    };
    assert_eq!(history(0), "synthetic-second");
    assert_eq!(history(1), PASSWORD);
}

#[test]
fn a_history_position_from_an_earlier_revision_is_a_conflict() {
    let fixture = Fixture::new();
    let first = fixture.add(login("one"));
    let mut draft = edit(&first);
    draft.password = set("synthetic-second");
    let seen = fixture.add(draft);
    let newest = |revision: &str| {
        let field = FieldRef::History {
            index: 0,
            revision: revision.to_owned(),
        };
        fixture.service.reveal(&seen.id, &field)
    };
    assert_eq!(newest(&seen.revision).unwrap().expose(), PASSWORD);

    let mut draft = edit(&seen);
    draft.password = set("synthetic-third");
    let now = fixture.add(draft);
    // Position 0 is another password now.
    assert_eq!(code(newest(&seen.revision)), ErrorCode::Conflict);
    assert_eq!(code(newest("")), ErrorCode::Conflict);
    assert_eq!(newest(&now.revision).unwrap().expose(), "synthetic-second");
    // A new vault key changes no contents, so the view stays valid.
    fixture.service.rotate_key(secret(PASSPHRASE)).unwrap();
    assert_eq!(newest(&now.revision).unwrap().expose(), "synthetic-second");
}

#[test]
fn lists_filter_and_sort() {
    let fixture = Fixture::new();
    fixture.add(full("banana"));
    fixture.add(EntryDraft {
        category: Some("Home".to_owned()),
        tags: vec!["alpha".to_owned()],
        ..login("Apple")
    });
    fixture.add(note("cherry"));
    let gone = fixture.add(EntryDraft {
        category: Some("Gone".to_owned()),
        ..login("date")
    });
    fixture.service.trash(&gone.id).unwrap();

    let view = |view| ListQuery {
        view,
        ..ListQuery::default()
    };
    assert_eq!(
        fixture.titles(&view(View::All)),
        ["Apple", "banana", "cherry"]
    );
    assert_eq!(fixture.titles(&view(View::Logins)), ["Apple", "banana"]);
    assert_eq!(fixture.titles(&view(View::Notes)), ["cherry"]);
    assert_eq!(fixture.titles(&view(View::Favorites)), ["banana"]);
    assert_eq!(fixture.titles(&view(View::Trash)), ["date"]);
    let tagged = ListQuery {
        tag: Some("alpha".to_owned()),
        category: Some("Work".to_owned()),
        ..ListQuery::default()
    };
    assert_eq!(fixture.titles(&tagged), ["banana"]);

    let list = fixture.service.list(&search("nothing matches")).unwrap();
    assert!(list.entries.is_empty());
    let count = |name: &str, count| NamedCount {
        name: name.to_owned(),
        count,
    };
    assert_eq!(list.categories, [count("Home", 1), count("Work", 1)]);
    assert_eq!(list.tags, [count("alpha", 2), count("zeta", 1)]);
}

#[test]
fn search_matches_visible_fields_and_never_a_secret() {
    let fixture = Fixture::new();
    let detail = fixture.add(full("Banana"));
    let mut draft = edit(&detail);
    draft.password = set("synthetic-password-next");
    fixture.add(draft);
    for text in [
        "banANA",
        " synthetic-USER ",
        "example.com/log",
        "work",
        "zet",
        "",
    ] {
        assert_eq!(fixture.titles(&search(text)), ["Banana"], "{text}");
    }
    for text in [
        "password-next",
        PASSWORD,
        "notes-beta",
        "pin-gamma",
        "synthetic branch",
        "pin",
    ] {
        assert!(fixture.titles(&search(text)).is_empty(), "{text}");
    }
}

#[test]
fn trash_restore_and_permanent_deletion() {
    let fixture = Fixture::new();
    let one = fixture.add(login("one"));
    let two = fixture.add(login("two"));
    let three = fixture.add(login("three"));
    assert_eq!(code(fixture.service.purge(&one.id)), ErrorCode::NotFound);
    fixture.clock.pass(10);
    fixture.service.trash(&one.id).unwrap();
    let trashed = fixture.service.entry(&one.id).unwrap();
    assert_eq!(trashed.trashed_at, Some(START + 10));
    // Trashing again changes nothing.
    fixture.clock.pass(10);
    fixture.service.trash(&one.id).unwrap();
    assert_eq!(fixture.service.entry(&one.id).unwrap(), trashed);
    assert_eq!(fixture.service.untrash(&one.id).unwrap().trashed_at, None);
    assert_eq!(fixture.all_titles().len(), 3);

    fixture.service.trash(&one.id).unwrap();
    fixture.service.purge(&one.id).unwrap();
    assert_eq!(code(fixture.service.entry(&one.id)), ErrorCode::NotFound);
    assert_eq!(fixture.service.empty_trash().unwrap(), 0);
    fixture.service.trash(&two.id).unwrap();
    fixture.service.trash(&three.id).unwrap();
    fixture.add(note("four"));
    assert_eq!(fixture.service.empty_trash().unwrap(), 2);
    fixture.service.lock();
    fixture.unlock(PASSPHRASE).unwrap();
    assert_eq!(fixture.all_titles(), ["four"]);
    assert_eq!(fixture.service.overview().unwrap().trashed, 0);
}

#[test]
fn favorites_are_set_and_cleared() {
    let fixture = Fixture::new();
    let one = fixture.add(login("one"));
    let on = fixture.service.set_favorite(&one.id, true).unwrap();
    assert!(on.favorite && on.revision != one.revision);
    // No change, no write.
    assert_eq!(fixture.service.set_favorite(&one.id, true).unwrap(), on);
    assert!(
        !fixture
            .service
            .set_favorite(&one.id, false)
            .unwrap()
            .favorite
    );
}

#[test]
fn the_overview_reports_facts_outside_the_trash() {
    let fixture = Fixture::new();
    let with = |title: &str, password: &str| {
        fixture.clock.pass(1);
        fixture.add(EntryDraft {
            password: set(password),
            ..login(title)
        })
    };
    with("none", "");
    with("eleven", "elevenchars");
    with("umlauts", "éééééééééééé");
    with("same b", PASSWORD);
    with("same a", PASSWORD);
    let gone = with("same trashed", PASSWORD);
    with("other b", "synthetic-shared-two");
    with("other a", "synthetic-shared-two");
    fixture.service.trash(&gone.id).unwrap();
    fixture.clock.pass(1);
    fixture.add(EntryDraft {
        favorite: true,
        ..note("text")
    });

    let overview = fixture.service.overview().unwrap();
    assert_eq!((overview.logins, overview.notes), (7, 1));
    assert_eq!((overview.favorites, overview.trashed), (1, 1));
    let titles = |entries: &[vault_app::EntrySummary]| -> Vec<String> {
        entries.iter().map(|entry| entry.title.clone()).collect()
    };
    assert_eq!(titles(&overview.without_password), ["none"]);
    assert_eq!(titles(&overview.short_passwords), ["eleven"]);
    let groups: Vec<_> = overview
        .reused_passwords
        .iter()
        .map(|group| titles(&group.entries))
        .collect();
    assert_eq!(groups, [["other a", "other b"], ["same a", "same b"]]);
    assert_eq!(
        titles(&overview.recent),
        ["text", "other a", "other b", "same a", "same b", "umlauts"]
    );
}

#[test]
fn passwords_are_generated_without_a_session() {
    let fixture = Fixture::empty();
    let options = GeneratorOptions::default();
    let password = fixture.service.generate(options).unwrap();
    assert_eq!(password.expose().len(), 24);
    let digits = GeneratorOptions {
        length: 8,
        lowercase: false,
        uppercase: false,
        symbols: false,
        ..options
    };
    let password = fixture.service.generate(digits).unwrap();
    assert!(password.expose().bytes().all(|byte| byte.is_ascii_digit()));
    for length in [0, 7, 129] {
        let bad = GeneratorOptions { length, ..options };
        assert_eq!(invalid_field(fixture.service.generate(bad)), "length");
    }
    let none = GeneratorOptions {
        digits: false,
        ..digits
    };
    assert_eq!(invalid_field(fixture.service.generate(none)), "classes");
}

#[test]
fn an_undecodable_record_is_reported_as_damaged() {
    let fixture = Fixture::new();
    fixture.elsewhere(|vault, snapshot| vault.insert_record(snapshot, b"synthetic").unwrap().1);
    fixture.service.lock();
    fixture.service.unlock(secret(PASSPHRASE)).unwrap();
    assert_eq!(
        code(fixture.service.list(&ListQuery::default())),
        ErrorCode::Damaged
    );
}

/// Timing for the summary cache decision. Run with
/// `cargo test -p vault-app --release --test entries -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a check"]
fn measure_a_thousand_entries() {
    let fixture = Fixture::new();
    fixture.elsewhere(|vault, snapshot| {
        let mut staged: Option<vault_core::Staged> = None;
        for number in 0..1000 {
            let mut entry = vault_core::Entry::new(&format!("Entry {number}"), START).unwrap();
            entry.set_username("synthetic-user").unwrap();
            entry.set_url("https://www.example.com/login").unwrap();
            let password = format!("synthetic-{}", number / 2);
            entry
                .set_password(zeroize::Zeroizing::new(password))
                .unwrap();
            let encoded = entry.encode().unwrap();
            let next = match &staged {
                None => vault.insert_record(snapshot, &encoded),
                Some(last) => last.session.insert_record(&last.snapshot, &encoded),
            };
            staged = Some(next.unwrap().1);
        }
        staged.unwrap()
    });
    fixture.service.lock();
    fixture.unlock(PASSPHRASE).unwrap();
    let time = |name: &str, run: &dyn Fn()| {
        let start = std::time::Instant::now();
        for _ in 0..10 {
            run();
        }
        println!("{name}: {:?}", start.elapsed() / 10);
    };
    time("list", &|| {
        assert_eq!(fixture.all_titles().len(), 1000);
    });
    time("overview", &|| {
        let overview = fixture.service.overview().unwrap();
        assert_eq!(overview.reused_passwords.len(), 500);
    });
    time("save", &|| {
        fixture.add(login("new"));
    });
}

#[test]
fn former_passwords_can_be_cleared_and_a_dropped_history_is_reported() {
    let fixture = Fixture::new();
    let one = fixture.add(login("one"));
    let mut draft = edit(&one);
    draft.password = set("synthetic-second");
    let two = fixture.service.save(draft).unwrap();
    assert_eq!((two.history.len(), two.history_dropped), (1, false));
    let cleared = fixture.service.clear_history(&two.id).unwrap();
    assert!(cleared.history.is_empty() && cleared.has_password);
    assert_ne!(cleared.revision, two.revision);
    let same = fixture.service.clear_history(&two.id).unwrap();
    assert_eq!(same.revision, cleared.revision);

    // Fill the entry until the old password no longer fits beside the new one.
    let mut draft = edit(&same);
    draft.password = set(&"p".repeat(4000));
    let large = fixture.service.save(draft).unwrap();
    let large = fixture.service.clear_history(&large.id).unwrap();
    let full = (0..200)
        .find_map(|step| {
            let mut draft = edit(&large);
            draft.notes = set(&"n".repeat(32_000));
            let filler = "c".repeat(29_900 - step * 8);
            draft.custom_fields = vec![custom("filler", true, set(&filler))];
            fixture.service.save(draft).ok()
        })
        .unwrap();
    let mut draft = edit(&full);
    draft.password = set("synthetic-last");
    let last = fixture.service.save(draft).unwrap();
    assert!(last.history_dropped && last.history.is_empty());
    assert!(!fixture.service.entry(&last.id).unwrap().history_dropped);
}
