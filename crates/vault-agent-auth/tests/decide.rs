//! Deny-by-default decisions: identities, grants, the kill switch, and every
//! constraint kind. Each denial is paired with a positive control.

mod common;

use common::*;
use vault_agent_auth::{
    AgentId, Capability, Constraints, Destination, DestinationError, EntryFacts, EntryField,
    Limits, Policy, ReasonCode, Request, Timestamp,
};

fn status() -> Request {
    req(Capability::VaultStatus)
}

fn stranger() -> AgentId {
    let mut bytes = [0x11; 16];
    bytes[0] = 99;
    AgentId::from_bytes(bytes).unwrap()
}

#[test]
fn unknown_identity_and_missing_grant_are_denied() {
    let mut p = policy();
    assert_eq!(
        p.gate(stranger()).decide(&status(), at(1)).deny_reason(),
        Some(ReasonCode::UnknownIdentity)
    );
    assert_eq!(
        check(&mut p, 1, &status(), at(1)),
        Deny(ReasonCode::NoGrant)
    );

    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(check(&mut p, 1, &status(), at(1)), Allow(g));
    // The grant names one capability for one identity only.
    assert_eq!(
        check(&mut p, 1, &req(Capability::EntriesList), at(1)),
        Deny(ReasonCode::NoGrant)
    );
    assert_eq!(
        check(&mut p, 2, &status(), at(1)),
        Deny(ReasonCode::NoGrant)
    );
}

#[test]
fn identity_validity_period_is_enforced_at_its_boundaries() {
    let mut p = empty_with(Limits::default());
    p.add_identity(identity(1, Some(at(1_000)))).unwrap();
    // A clock before the identity's creation denies.
    assert_eq!(
        check(&mut p, 1, &status(), Timestamp::from_unix_millis(T0 - 1)),
        Deny(ReasonCode::IdentityNotYetValid)
    );
    grant(&mut p, 1, Capability::VaultStatus, hour());
    assert!(matches!(check(&mut p, 1, &status(), at(999)), Allow(_)));
    assert_eq!(
        check(&mut p, 1, &status(), at(1_000)),
        Deny(ReasonCode::IdentityExpired)
    );
}

#[test]
fn revoked_identity_is_denied_on_the_next_decision() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    assert!(matches!(check(&mut p, 1, &status(), at(1)), Allow(_)));
    p.revoke_identity(&agent(1)).unwrap();
    assert_eq!(
        check(&mut p, 1, &status(), at(2)),
        Deny(ReasonCode::IdentityRevoked)
    );
    // A revoked identifier is never reused.
    assert_eq!(
        p.add_identity(identity(1, None)),
        Err(vault_agent_auth::AdminError::IdentityExists)
    );
}

#[test]
fn grant_validity_period_is_enforced_at_its_boundaries() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::VaultStatus,
        Constraints::new(at(10_000)),
    );
    assert_eq!(check(&mut p, 1, &status(), at(9_999)), Allow(g));
    assert_eq!(
        check(&mut p, 1, &status(), at(10_000)),
        Deny(ReasonCode::GrantExpired)
    );
}

#[test]
fn revoked_grant_is_denied_on_the_next_decision() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(check(&mut p, 1, &status(), at(1)), Allow(g));
    p.revoke_grant(g).unwrap();
    assert_eq!(
        check(&mut p, 1, &status(), at(2)),
        Deny(ReasonCode::GrantRevoked)
    );
}

#[test]
fn kill_switch_denies_everything_until_cleared() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(&mut p, 2, Capability::EntriesList, hour());
    p.set_kill_switch(true);
    assert!(p.kill_switch());
    assert_eq!(
        check(&mut p, 1, &status(), at(1)),
        Deny(ReasonCode::KillSwitchEngaged)
    );
    assert_eq!(
        check(&mut p, 2, &req(Capability::EntriesList), at(1)),
        Deny(ReasonCode::KillSwitchEngaged)
    );
    // The identity check comes first.
    assert_eq!(
        p.gate(stranger()).decide(&status(), at(1)).deny_reason(),
        Some(ReasonCode::UnknownIdentity)
    );
    p.set_kill_switch(false);
    assert_eq!(check(&mut p, 1, &status(), at(2)), Allow(g));
}

#[test]
fn a_policy_can_start_with_the_kill_switch_set() {
    let mut p = Policy::new(Limits::default(), true, instance(1)).unwrap();
    p.add_identity(identity(1, None)).unwrap();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(
        check(&mut p, 1, &status(), at(1)),
        Deny(ReasonCode::KillSwitchEngaged)
    );
}

#[test]
fn single_entry_capabilities_require_an_entry() {
    let mut p = policy();
    for capability in [Capability::EntriesInspect, Capability::EntriesTrash] {
        grant(&mut p, 1, capability, hour());
        assert_eq!(
            check(&mut p, 1, &req(capability), at(1)),
            Deny(ReasonCode::EntryRequired),
            "{capability}"
        );
        let with_entry = req(capability).with_entry(existing("rec1"));
        assert!(
            matches!(check(&mut p, 1, &with_entry, at(1)), Allow(_)),
            "{capability}"
        );
    }
    grant(&mut p, 1, Capability::EntriesUpdate, hour());
    assert_eq!(
        check(&mut p, 1, &req(Capability::EntriesUpdate), at(1)),
        Deny(ReasonCode::EntryRequired)
    );
}

#[test]
fn single_entry_capabilities_reject_an_entry_that_does_not_exist() {
    let mut p = policy();
    for capability in [
        Capability::EntriesInspect,
        Capability::EntriesUpdate,
        Capability::EntriesTrash,
    ] {
        grant(&mut p, 1, capability, hour());
        let new = req(capability).with_entry(EntryFacts::new_entry());
        assert_eq!(
            check(&mut p, 1, &new, at(1)),
            Deny(ReasonCode::EntryRequired),
            "{capability}"
        );
    }
    let mut p = credential_policy().0;
    let new = req(Capability::CredentialUse)
        .with_entry(EntryFacts::new_entry())
        .with_destination(dest("https://api.example.com"));
    assert_eq!(
        check(&mut p, 1, &new, at(1)),
        Deny(ReasonCode::EntryRequired)
    );
    // Creating and generating may name an entry that does not exist yet.
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesCreate, hour());
    grant(&mut p, 1, Capability::GeneratePassword, hour());
    for capability in [Capability::EntriesCreate, Capability::GeneratePassword] {
        let new = req(capability).with_entry(EntryFacts::new_entry());
        assert!(
            matches!(check(&mut p, 1, &new, at(1)), Allow(_)),
            "{capability}"
        );
    }
}

#[test]
fn create_must_not_name_an_existing_entry() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::EntriesCreate, hour());
    assert_eq!(
        check(
            &mut p,
            1,
            &req(Capability::EntriesCreate).with_entry(existing("rec1")),
            at(1)
        ),
        Deny(ReasonCode::InvalidRequest)
    );
    assert_eq!(
        check(
            &mut p,
            1,
            &req(Capability::EntriesCreate).with_entry(EntryFacts::new_entry()),
            at(1)
        ),
        Allow(g)
    );
}

#[test]
fn entry_reference_selector_mismatch_is_denied() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().with_entries([entry_ref("rec1"), entry_ref("rec2")]),
    );
    let inspect = |reference: &str| req(Capability::EntriesInspect).with_entry(existing(reference));
    assert!(matches!(
        check(&mut p, 1, &inspect("rec2"), at(1)),
        Allow(_)
    ));
    for other in ["rec3", "REC1", "rec10", "rec"] {
        assert_eq!(
            check(&mut p, 1, &inspect(other), at(1)),
            Deny(ReasonCode::EntryNotAllowed),
            "{other}"
        );
    }
}

#[test]
fn create_never_matches_an_entry_reference_selector() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesCreate,
        hour().with_entries([entry_ref("rec1")]),
    );
    let create = req(Capability::EntriesCreate).with_entry(EntryFacts::new_entry());
    assert_eq!(
        check(&mut p, 1, &create, at(1)),
        Deny(ReasonCode::EntryNotAllowed)
    );
    assert_eq!(
        check(&mut p, 1, &req(Capability::EntriesCreate), at(1)),
        Deny(ReasonCode::EntryRequired)
    );
}

#[test]
fn generate_password_under_selectors_needs_entry_facts() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::GeneratePassword,
        hour().with_tags([tag("work")]),
    );
    assert_eq!(
        check(&mut p, 1, &req(Capability::GeneratePassword), at(1)),
        Deny(ReasonCode::EntryRequired)
    );
    let facts = existing("rec1").with_tags([tag("work")]);
    assert_eq!(
        check(
            &mut p,
            1,
            &req(Capability::GeneratePassword).with_entry(facts),
            at(1)
        ),
        Allow(g)
    );
}

#[test]
fn tag_selector_needs_one_matching_tag() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().with_tags([tag("work"), tag("shared")]),
    );
    let trash = |tags: &[&str]| {
        req(Capability::EntriesTrash)
            .with_entry(existing("rec1").with_tags(tags.iter().map(|t| tag(t))))
    };
    assert!(matches!(
        check(&mut p, 1, &trash(&["home", "shared"]), at(1)),
        Allow(_)
    ));
    for tags in [&[][..], &["home"], &["Work"], &["work "]] {
        assert_eq!(
            check(&mut p, 1, &trash(tags), at(1)),
            Deny(ReasonCode::TagNotAllowed),
            "{tags:?}"
        );
    }
}

#[test]
fn category_selector_mismatch_is_denied() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().with_categories([category("Logins")]),
    );
    let trash = |facts: EntryFacts| req(Capability::EntriesTrash).with_entry(facts);
    assert!(matches!(
        check(
            &mut p,
            1,
            &trash(existing("rec1").with_category(category("Logins"))),
            at(1)
        ),
        Allow(_)
    ));
    assert_eq!(
        check(
            &mut p,
            1,
            &trash(existing("rec1").with_category(category("logins"))),
            at(1)
        ),
        Deny(ReasonCode::CategoryNotAllowed)
    );
    assert_eq!(
        check(&mut p, 1, &trash(existing("rec1")), at(1)),
        Deny(ReasonCode::CategoryNotAllowed)
    );
}

#[test]
fn selectors_combine_with_and_across_kinds() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour()
            .with_entries([entry_ref("rec1")])
            .with_tags([tag("work")])
            .with_categories([category("Logins")]),
    );
    let full = existing("rec1")
        .with_tags([tag("work")])
        .with_category(category("Logins"));
    let inspect = |facts: EntryFacts| req(Capability::EntriesInspect).with_entry(facts);
    assert_eq!(check(&mut p, 1, &inspect(full.clone()), at(1)), Allow(g));
    assert_eq!(
        check(
            &mut p,
            1,
            &inspect(existing("rec1").with_category(category("Logins"))),
            at(1)
        ),
        Deny(ReasonCode::TagNotAllowed)
    );
    assert_eq!(
        check(
            &mut p,
            1,
            &inspect(existing("rec1").with_tags([tag("work")])),
            at(1)
        ),
        Deny(ReasonCode::CategoryNotAllowed)
    );
    assert!(p.grant(g).unwrap().covers_entry(&full));
    assert!(!p.grant(g).unwrap().covers_entry(&existing("rec1")));
}

#[test]
fn list_under_entry_selectors_needs_the_result_filter_promise() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::EntriesList,
        hour().with_tags([tag("work")]),
    );
    let list = req(Capability::EntriesList);
    assert_eq!(
        check(&mut p, 1, &list, at(1)),
        Deny(ReasonCode::EntryRequired)
    );
    let filtered = list.clone().with_result_filter();
    assert_eq!(check(&mut p, 1, &filtered, at(1)), Allow(g));
    let gate = p.gate(agent(1));
    let allowing = gate.grant(g).unwrap();
    assert!(allowing.covers_entry(&existing("a").with_tags([tag("work")])));
    assert!(!allowing.covers_entry(&existing("b").with_tags([tag("home")])));
    // A gate shows only its own identity's grants.
    assert!(p.gate(agent(2)).grant(g).is_none());

    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesList, hour());
    assert!(matches!(check(&mut p, 1, &list, at(1)), Allow(_)));

    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().with_tags([tag("work")]),
    );
    assert_eq!(
        check(
            &mut p,
            1,
            &req(Capability::EntriesInspect).with_result_filter(),
            at(1)
        ),
        Deny(ReasonCode::EntryRequired)
    );
}

#[test]
fn list_and_search_need_the_filter_promise_even_with_entry_facts() {
    for capability in [Capability::EntriesList, Capability::EntriesSearch] {
        let mut p = policy();
        let g = grant(&mut p, 1, capability, hour().with_tags([tag("work")]));
        let facts = existing("rec1").with_tags([tag("work")]);
        let unfiltered = req(capability).with_entry(facts.clone());
        assert_eq!(
            check(&mut p, 1, &unfiltered, at(1)),
            Deny(ReasonCode::EntryRequired),
            "{capability}"
        );
        let filtered = unfiltered.clone().with_result_filter();
        assert_eq!(check(&mut p, 1, &filtered, at(1)), Allow(g), "{capability}");
        let bare = req(capability).with_result_filter();
        assert_eq!(check(&mut p, 1, &bare, at(1)), Allow(g));
    }
}

#[test]
fn search_may_match_only_the_title_and_granted_fields() {
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesSearch, hour());
    grant(
        &mut p,
        2,
        Capability::EntriesSearch,
        hour().with_fields([EntryField::Host]),
    );
    let search = |fields: &[EntryField]| {
        req(Capability::EntriesSearch).with_searched_fields(fields.iter().copied())
    };
    assert!(matches!(check(&mut p, 1, &search(&[]), at(1)), Allow(_)));
    assert_eq!(
        check(&mut p, 1, &search(&[EntryField::Host]), at(1)),
        Deny(ReasonCode::SearchFieldNotAllowed)
    );
    assert!(matches!(
        check(&mut p, 2, &search(&[EntryField::Host]), at(1)),
        Allow(_)
    ));
    assert_eq!(
        check(
            &mut p,
            2,
            &search(&[EntryField::Host, EntryField::Tags]),
            at(1)
        ),
        Deny(ReasonCode::SearchFieldNotAllowed)
    );
    // Searched fields make no sense on other capabilities.
    grant(
        &mut p,
        1,
        Capability::EntriesList,
        hour().with_fields([EntryField::Host]),
    );
    assert_eq!(
        check(
            &mut p,
            1,
            &req(Capability::EntriesList).with_searched_fields([EntryField::Host]),
            at(1)
        ),
        Deny(ReasonCode::InvalidRequest)
    );
}

#[test]
fn grants_are_never_combined() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().with_entries([entry_ref("rec1")]),
    );
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour()
            .with_entries([entry_ref("rec2")])
            .with_fields([EntryField::Host]),
    );
    let request = req(Capability::EntriesInspect)
        .with_entry(existing("rec1"))
        .with_fields([EntryField::Host]);
    assert!(matches!(check(&mut p, 1, &request, at(1)), Deny(_)));
    let both = grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour()
            .with_entries([entry_ref("rec1")])
            .with_fields([EntryField::Host]),
    );
    assert_eq!(check(&mut p, 1, &request, at(1)), Allow(both));
}

#[test]
fn parameter_and_field_constraints_are_enforced() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesUpdate,
        hour().with_parameters([param("title"), param("url")]),
    );
    let update = |names: &[&str]| {
        req(Capability::EntriesUpdate)
            .with_entry(existing("rec1"))
            .with_resulting_entry(existing("rec1"))
            .with_parameters(names.iter().map(|n| param(n)))
    };
    assert!(matches!(
        check(&mut p, 1, &update(&["title"]), at(1)),
        Allow(_)
    ));
    assert_eq!(
        check(&mut p, 1, &update(&["title", "username"]), at(1)),
        Deny(ReasonCode::ParameterNotAllowed)
    );

    // An empty parameter set allows no parameters.
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesUpdate,
        hour().with_parameters([]),
    );
    assert!(matches!(check(&mut p, 1, &update(&[]), at(1)), Allow(_)));
    assert_eq!(
        check(&mut p, 1, &update(&["title"]), at(1)),
        Deny(ReasonCode::ParameterNotAllowed)
    );

    // Fields default to none beyond handle and title.
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesList, hour());
    grant(
        &mut p,
        2,
        Capability::EntriesList,
        hour().with_fields([EntryField::Host]),
    );
    let list =
        |fields: &[EntryField]| req(Capability::EntriesList).with_fields(fields.iter().copied());
    assert!(matches!(check(&mut p, 1, &list(&[]), at(1)), Allow(_)));
    assert_eq!(
        check(&mut p, 1, &list(&[EntryField::Host]), at(1)),
        Deny(ReasonCode::FieldNotAllowed)
    );
    assert!(matches!(
        check(&mut p, 2, &list(&[EntryField::Host]), at(1)),
        Allow(_)
    ));
    assert_eq!(
        check(
            &mut p,
            2,
            &list(&[EntryField::Host, EntryField::Tags]),
            at(1)
        ),
        Deny(ReasonCode::FieldNotAllowed)
    );
}

fn credential_policy() -> (Policy, vault_agent_auth::GrantId) {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::CredentialUse,
        hour().with_destinations([dest("https://api.example.com")]),
    );
    (p, g)
}

fn use_credential(destination: Destination) -> Request {
    req(Capability::CredentialUse)
        .with_entry(existing("rec1"))
        .with_destination(destination)
}

#[test]
fn credential_use_matches_the_exact_destination_only() {
    let (mut p, g) = credential_policy();
    assert_eq!(
        check(
            &mut p,
            1,
            &use_credential(dest("https://api.example.com")),
            at(1)
        ),
        Allow(g)
    );
    assert_eq!(
        check(
            &mut p,
            1,
            &use_credential(dest("https://api.example.com:443")),
            at(1)
        ),
        Allow(g)
    );
    for near_miss in [
        "https://sub.api.example.com",
        "https://example.com",
        "https://api.example.com:8443",
        "http://api.example.com",
        "http://api.example.com:443",
        "https://api.example.com.evil.example",
        "https://api-example.com",
        "https://api.example.co",
        "https://xn--api-example-xyz.com",
    ] {
        assert_eq!(
            check(&mut p, 1, &use_credential(dest(near_miss)), at(1)),
            Deny(ReasonCode::DestinationNotAllowed),
            "{near_miss}"
        );
    }
}

#[test]
fn credential_grants_are_cross_products_so_pairings_need_separate_grants() {
    // One grant for two entries and two destinations allows every pairing.
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::CredentialUse,
        hour()
            .with_entries([entry_ref("github"), entry_ref("partner")])
            .with_destinations([
                dest("https://github.example"),
                dest("https://partner.example"),
            ]),
    );
    let pair = |entry: &str, to: &str| {
        req(Capability::CredentialUse)
            .with_entry(existing(entry))
            .with_destination(dest(to))
    };
    assert!(matches!(
        check(&mut p, 1, &pair("github", "https://partner.example"), at(1)),
        Allow(_)
    ));
    // One grant per pairing keeps credentials apart.
    let mut p = policy();
    for (entry, to) in [
        ("github", "https://github.example"),
        ("partner", "https://partner.example"),
    ] {
        grant(
            &mut p,
            1,
            Capability::CredentialUse,
            hour()
                .with_entries([entry_ref(entry)])
                .with_destinations([dest(to)]),
        );
    }
    assert!(matches!(
        check(&mut p, 1, &pair("github", "https://github.example"), at(1)),
        Allow(_)
    ));
    assert!(matches!(
        check(&mut p, 1, &pair("github", "https://partner.example"), at(1)),
        Deny(_)
    ));
}

#[test]
fn non_canonical_destinations_cannot_even_be_requested() {
    for (input, error) in [
        ("https://api.example.com.", DestinationError::NonCanonical),
        ("https://API.example.com", DestinationError::NonCanonical),
        (
            "HTTPS://api.example.com",
            DestinationError::UnsupportedScheme,
        ),
        ("https://user@api.example.com", DestinationError::Userinfo),
        (
            "https://api.example.com@evil.example",
            DestinationError::Userinfo,
        ),
        (
            "https://api%2Eexample.com",
            DestinationError::PercentEncoded,
        ),
        ("https://ápi.example.com", DestinationError::NonAscii),
        ("https://*.example.com", DestinationError::Wildcard),
        ("https://api.example.com/", DestinationError::NotAnOrigin),
        ("https://93.184.215.14", DestinationError::IpLiteral),
    ] {
        assert_eq!(Destination::parse(input), Err(error), "{input}");
    }
}

#[test]
fn credential_use_without_a_destination_is_denied() {
    let (mut p, _) = credential_policy();
    let no_destination = req(Capability::CredentialUse).with_entry(existing("rec1"));
    assert_eq!(
        check(&mut p, 1, &no_destination, at(1)),
        Deny(ReasonCode::DestinationRequired)
    );
    let no_entry = req(Capability::CredentialUse).with_destination(dest("https://api.example.com"));
    assert_eq!(
        check(&mut p, 1, &no_entry, at(1)),
        Deny(ReasonCode::EntryRequired)
    );
}

#[test]
fn a_destination_on_another_capability_is_denied() {
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesInspect, hour());
    let request = req(Capability::EntriesInspect)
        .with_entry(existing("rec1"))
        .with_destination(dest("https://api.example.com"));
    assert_eq!(
        check(&mut p, 1, &request, at(1)),
        Deny(ReasonCode::DestinationNotAllowed)
    );
}

#[test]
fn max_uses_are_counted_and_exhausted_grants_do_not_mask_others() {
    let mut p = policy();
    let limited = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(2));
    assert_eq!(check(&mut p, 1, &status(), at(1)), Allow(limited));
    assert_eq!(check(&mut p, 1, &status(), at(2)), Allow(limited));
    assert_eq!(p.grant(limited).unwrap().uses_remaining(), Some(0));
    assert_eq!(
        check(&mut p, 1, &status(), at(3)),
        Deny(ReasonCode::UsesExhausted)
    );
    let unlimited = grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(check(&mut p, 1, &status(), at(4)), Allow(unlimited));
}

#[test]
fn the_reported_reason_comes_from_the_grant_that_got_furthest() {
    let mut p = policy();
    let inspect = req(Capability::EntriesInspect).with_entry(existing("rec1"));
    let revoked = grant(&mut p, 1, Capability::EntriesInspect, hour());
    p.revoke_grant(revoked).unwrap();
    assert_eq!(
        check(&mut p, 1, &inspect, at(1)),
        Deny(ReasonCode::GrantRevoked)
    );
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        Constraints::new(at(100)),
    );
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().with_entries([entry_ref("rec9")]),
    );
    assert_eq!(
        check(&mut p, 1, &inspect, at(200)),
        Deny(ReasonCode::EntryNotAllowed)
    );
}

#[test]
fn a_direct_grant_is_preferred_over_one_needing_approval() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::VaultStatus,
        hour().requiring_approval(),
    );
    let direct = grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(check(&mut p, 1, &status(), at(1)), Allow(direct));
}

#[test]
fn decisions_are_deterministic() {
    let build = || {
        let mut p = policy();
        grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(3));
        grant(
            &mut p,
            1,
            Capability::EntriesList,
            hour().with_tags([tag("work")]),
        );
        p
    };
    let requests = [
        (1, status()),
        (1, req(Capability::EntriesList)),
        (1, req(Capability::EntriesList).with_result_filter()),
        (2, status()),
    ];
    let run = |mut p: Policy| {
        let mut out = Vec::new();
        for step in 0..12u64 {
            let (n, request) = &requests[usize::try_from(step).unwrap() % requests.len()];
            out.push(check(&mut p, *n, request, at(step)));
        }
        out
    };
    assert_eq!(run(build()), run(build()));
}

#[test]
fn denials_and_debug_output_carry_no_request_data() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::CredentialUse,
        hour()
            .with_destinations([dest("https://synthetic-allowed.example")])
            .with_tags([tag("synthetic-tag-value")])
            .with_categories([category("synthetic-category")])
            .with_entries([entry_ref("synthetic_entry_ref")])
            .requiring_approval(),
    );
    let facts = existing("synthetic_entry_ref")
        .with_tags([tag("synthetic-tag-value")])
        .with_category(category("synthetic-category"));
    let denied = req(Capability::CredentialUse)
        .with_entry(facts.clone())
        .with_destination(dest("https://synthetic-denied.example"))
        .with_parameters([param("synthetic_param")])
        .with_approval_context(context(7));
    let decision = decide(&mut p, 1, &denied, at(1));
    assert_eq!(
        decision.deny_reason(),
        Some(ReasonCode::DestinationNotAllowed)
    );
    let asked = req(Capability::CredentialUse)
        .with_entry(facts)
        .with_destination(dest("https://synthetic-allowed.example"))
        .with_approval_context(context(7));
    let approval = decide(&mut p, 1, &asked, at(1));
    assert!(approval.approval().is_some());

    let mut rendered = vec![
        format!("{decision:?}"),
        format!("{approval:?}"),
        format!("{denied:?}"),
        format!("{:?}", p.grant(g).unwrap()),
        format!("{p:?}"),
        format!("{:?}", p.export_state()),
    ];
    for code in ReasonCode::ALL {
        rendered.push(format!("{code:?} {}", code.mcp_error_code()));
    }
    for text in &rendered {
        assert!(!text.contains("synthetic"), "{text}");
        assert!(!text.contains("example"), "{text}");
    }
    // The decision's Debug omits the digest.
    assert!(!format!("{approval:?}").contains(&"07".repeat(32)));
    // Agents see only two coarse codes.
    for code in ReasonCode::ALL {
        assert!(matches!(code.mcp_error_code(), "denied" | "limit_exceeded"));
    }
}

#[test]
fn decision_helpers_report_their_parts() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    let allow = decide(&mut p, 1, &status(), at(1));
    assert!(allow.is_allow());
    assert_eq!(allow.grant(), Some(g));
    assert_eq!(allow.approval(), None);
    assert_eq!(allow.deny_reason(), None);
    let call = allow.into_call().unwrap();
    assert_eq!(call.seq(), 1);
    finish(&mut p, 1, call);
    let deny = decide(&mut p, 2, &status(), at(1));
    assert!(deny.into_call().is_none());
}
