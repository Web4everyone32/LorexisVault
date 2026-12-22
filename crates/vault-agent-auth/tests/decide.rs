//! Deny-by-default decisions: identities, grants, the kill switch, and every
//! constraint kind. Each denial is paired with a positive control.

mod common;

use common::*;
use vault_agent_auth::{
    Capability, Decision, Destination, DestinationError, EntryFacts, EntryField, Identity,
    ReasonCode, Request, Timestamp,
};

fn deny(reason: ReasonCode) -> Decision {
    Decision::Deny { reason }
}

fn status(n: u8) -> Request {
    Request::new(agent(n), Capability::VaultStatus)
}

#[test]
fn unknown_identity_and_missing_grant_are_denied() {
    let mut p = policy();
    let stranger = {
        let mut bytes = [0x11; 16];
        bytes[0] = 99;
        vault_agent_auth::AgentId::from_bytes(bytes).unwrap()
    };
    assert_eq!(
        p.decide(&Request::new(stranger, Capability::VaultStatus), at(1)),
        deny(ReasonCode::UnknownIdentity)
    );
    assert_eq!(p.decide(&status(1), at(1)), deny(ReasonCode::NoGrant));

    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(p.decide(&status(1), at(1)), Decision::Allow { grant: g });
    // The grant names one capability for one identity only.
    assert_eq!(
        p.decide(&Request::new(agent(1), Capability::EntriesList), at(1)),
        deny(ReasonCode::NoGrant)
    );
    assert_eq!(p.decide(&status(2), at(1)), deny(ReasonCode::NoGrant));
}

#[test]
fn identity_validity_period_is_enforced_at_its_boundaries() {
    let mut p = vault_agent_auth::Policy::default();
    p.add_identity(identity(1, Some(at(1_000)))).unwrap();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    assert!(p.decide(&status(1), at(999)).is_allow());
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(&status(1), at(1_000)),
        deny(ReasonCode::IdentityExpired)
    );
    // A clock before the identity's creation denies.
    assert_eq!(
        p.decide(&status(1), Timestamp::from_unix_millis(T0 - 1)),
        deny(ReasonCode::IdentityNotYetValid)
    );
}

#[test]
fn revoked_identity_is_denied_on_the_next_decision() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    assert!(p.decide(&status(1), at(1)).is_allow());
    p.revoke_identity(&agent(1)).unwrap();
    assert_eq!(
        p.decide(&status(1), at(2)),
        deny(ReasonCode::IdentityRevoked)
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
        vault_agent_auth::Constraints::new(at(10_000)),
    );
    assert_eq!(
        p.decide(&status(1), at(9_999)),
        Decision::Allow { grant: g }
    );
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(&status(1), at(10_000)),
        deny(ReasonCode::GrantExpired)
    );
    assert_eq!(
        p.decide(&status(1), Timestamp::from_unix_millis(T0 - 1)),
        deny(ReasonCode::IdentityNotYetValid)
    );
}

#[test]
fn grant_added_later_is_not_valid_before_its_creation() {
    let mut p = policy();
    p.add_grant(agent(1), Capability::VaultStatus, hour(), at(500))
        .unwrap();
    assert_eq!(
        p.decide(&status(1), at(499)),
        deny(ReasonCode::GrantNotYetValid)
    );
    assert!(p.decide(&status(1), at(500)).is_allow());
}

#[test]
fn revoked_grant_is_denied_on_the_next_decision() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    assert!(p.decide(&status(1), at(1)).is_allow());
    p.finish_call(&agent(1));
    p.revoke_grant(g).unwrap();
    assert_eq!(p.decide(&status(1), at(2)), deny(ReasonCode::GrantRevoked));
}

#[test]
fn kill_switch_denies_everything_until_cleared() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(&mut p, 2, Capability::EntriesList, hour());
    p.set_kill_switch(true);
    assert!(p.kill_switch());
    assert_eq!(
        p.decide(&status(1), at(1)),
        deny(ReasonCode::KillSwitchEngaged)
    );
    assert_eq!(
        p.decide(&Request::new(agent(2), Capability::EntriesList), at(1)),
        deny(ReasonCode::KillSwitchEngaged)
    );
    // Even an unknown identity sees the kill switch first.
    assert_eq!(
        p.decide(&Request::new(agent(9), Capability::VaultStatus), at(1)),
        deny(ReasonCode::KillSwitchEngaged)
    );
    p.set_kill_switch(false);
    assert_eq!(p.decide(&status(1), at(2)), Decision::Allow { grant: g });
}

#[test]
fn single_entry_capabilities_require_an_entry() {
    let mut p = policy();
    for capability in [
        Capability::EntriesInspect,
        Capability::EntriesUpdate,
        Capability::EntriesTrash,
    ] {
        grant(&mut p, 1, capability, hour());
        assert_eq!(
            p.decide(&Request::new(agent(1), capability), at(1)),
            deny(ReasonCode::EntryRequired),
            "{capability}"
        );
        let with_entry = Request::new(agent(1), capability).with_entry(existing("rec1"));
        assert!(p.decide(&with_entry, at(1)).is_allow(), "{capability}");
        p.finish_call(&agent(1));
    }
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
    let inspect = |reference: &str| {
        Request::new(agent(1), Capability::EntriesInspect).with_entry(existing(reference))
    };
    assert!(p.decide(&inspect("rec2"), at(1)).is_allow());
    p.finish_call(&agent(1));
    for other in ["rec3", "REC1", "rec10", "rec"] {
        assert_eq!(
            p.decide(&inspect(other), at(1)),
            deny(ReasonCode::EntryNotAllowed),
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
    let create =
        Request::new(agent(1), Capability::EntriesCreate).with_entry(EntryFacts::new_entry());
    assert_eq!(p.decide(&create, at(1)), deny(ReasonCode::EntryNotAllowed));
    // Without facts at all, the selector cannot be checked.
    assert_eq!(
        p.decide(&Request::new(agent(1), Capability::EntriesCreate), at(1)),
        deny(ReasonCode::EntryRequired)
    );
}

#[test]
fn tag_selector_needs_one_matching_tag() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesUpdate,
        hour().with_tags([tag("work"), tag("shared")]),
    );
    let update = |tags: &[&str]| {
        Request::new(agent(1), Capability::EntriesUpdate)
            .with_entry(existing("rec1").with_tags(tags.iter().map(|t| tag(t))))
    };
    assert!(p.decide(&update(&["home", "shared"]), at(1)).is_allow());
    p.finish_call(&agent(1));
    for tags in [&[][..], &["home"], &["Work"]] {
        assert_eq!(
            p.decide(&update(tags), at(1)),
            deny(ReasonCode::TagNotAllowed),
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
    let trash =
        |facts: EntryFacts| Request::new(agent(1), Capability::EntriesTrash).with_entry(facts);
    assert!(
        p.decide(
            &trash(existing("rec1").with_category(category("Logins"))),
            at(1)
        )
        .is_allow()
    );
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(
            &trash(existing("rec1").with_category(category("logins"))),
            at(1)
        ),
        deny(ReasonCode::CategoryNotAllowed)
    );
    assert_eq!(
        p.decide(&trash(existing("rec1")), at(1)),
        deny(ReasonCode::CategoryNotAllowed)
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
    let inspect =
        |facts: EntryFacts| Request::new(agent(1), Capability::EntriesInspect).with_entry(facts);
    assert_eq!(
        p.decide(&inspect(full.clone()), at(1)),
        Decision::Allow { grant: g }
    );
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(
            &inspect(existing("rec1").with_category(category("Logins"))),
            at(1)
        ),
        deny(ReasonCode::TagNotAllowed)
    );
    assert_eq!(
        p.decide(&inspect(existing("rec1").with_tags([tag("work")])), at(1)),
        deny(ReasonCode::CategoryNotAllowed)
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
    let list = Request::new(agent(1), Capability::EntriesList);
    assert_eq!(p.decide(&list, at(1)), deny(ReasonCode::EntryRequired));
    let filtered = list.clone().with_result_filter();
    assert_eq!(p.decide(&filtered, at(1)), Decision::Allow { grant: g });
    let allowing = p.grant(g).unwrap();
    assert!(allowing.covers_entry(&existing("a").with_tags([tag("work")])));
    assert!(!allowing.covers_entry(&existing("b").with_tags([tag("home")])));

    // Without selectors, listing needs no promise.
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesList, hour());
    assert!(p.decide(&list, at(1)).is_allow());

    // The promise has no effect on single-entry capabilities.
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().with_tags([tag("work")]),
    );
    assert_eq!(
        p.decide(
            &Request::new(agent(1), Capability::EntriesInspect).with_result_filter(),
            at(1)
        ),
        deny(ReasonCode::EntryRequired)
    );
}

#[test]
fn list_and_search_need_the_filter_promise_even_with_entry_facts() {
    for capability in [Capability::EntriesList, Capability::EntriesSearch] {
        let mut p = policy();
        let g = grant(&mut p, 1, capability, hour().with_tags([tag("work")]));
        let facts = existing("rec1").with_tags([tag("work")]);
        let unfiltered = Request::new(agent(1), capability).with_entry(facts.clone());
        assert_eq!(
            p.decide(&unfiltered, at(1)),
            deny(ReasonCode::EntryRequired),
            "{capability}"
        );
        let filtered = unfiltered.clone().with_result_filter();
        assert_eq!(
            p.decide(&filtered, at(1)),
            Decision::Allow { grant: g },
            "{capability}"
        );
        let bare = Request::new(agent(1), capability).with_result_filter();
        assert_eq!(p.decide(&bare, at(1)), Decision::Allow { grant: g });
    }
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
        let new = Request::new(agent(1), capability).with_entry(EntryFacts::new_entry());
        assert_eq!(
            p.decide(&new, at(1)),
            deny(ReasonCode::EntryRequired),
            "{capability}"
        );
    }
    let (mut p, _) = credential_policy();
    let new = Request::new(agent(1), Capability::CredentialUse)
        .with_entry(EntryFacts::new_entry())
        .with_destination(dest("https://api.example.com"));
    assert_eq!(p.decide(&new, at(1)), deny(ReasonCode::EntryRequired));
    // Creating and generating may name an entry that does not exist yet.
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesCreate, hour());
    grant(&mut p, 1, Capability::GeneratePassword, hour());
    for capability in [Capability::EntriesCreate, Capability::GeneratePassword] {
        let new = Request::new(agent(1), capability).with_entry(EntryFacts::new_entry());
        assert!(p.decide(&new, at(1)).is_allow(), "{capability}");
    }
}

#[test]
fn grants_are_never_combined() {
    let mut p = policy();
    // One grant selects the entry but allows no extra fields; the other allows
    // the field but selects another entry.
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
    let request = Request::new(agent(1), Capability::EntriesInspect)
        .with_entry(existing("rec1"))
        .with_fields([EntryField::Host]);
    assert!(!p.decide(&request, at(1)).is_allow());
    let both = grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour()
            .with_entries([entry_ref("rec1")])
            .with_fields([EntryField::Host]),
    );
    assert_eq!(p.decide(&request, at(1)), Decision::Allow { grant: both });
}

#[test]
fn parameter_and_field_constraints_are_enforced() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesUpdate,
        hour().with_parameters([param("title"), param("tags")]),
    );
    let update = |names: &[&str]| {
        Request::new(agent(1), Capability::EntriesUpdate)
            .with_entry(existing("rec1"))
            .with_parameters(names.iter().map(|n| param(n)))
    };
    assert!(p.decide(&update(&["title"]), at(1)).is_allow());
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(&update(&["title", "username"]), at(1)),
        deny(ReasonCode::ParameterNotAllowed)
    );

    // An empty parameter set allows no parameters.
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesUpdate,
        hour().with_parameters([]),
    );
    assert!(p.decide(&update(&[]), at(1)).is_allow());
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(&update(&["title"]), at(1)),
        deny(ReasonCode::ParameterNotAllowed)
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
    let list = |n: u8, fields: &[EntryField]| {
        Request::new(agent(n), Capability::EntriesList).with_fields(fields.iter().copied())
    };
    assert!(p.decide(&list(1, &[]), at(1)).is_allow());
    assert_eq!(
        p.decide(&list(1, &[EntryField::Host]), at(1)),
        deny(ReasonCode::FieldNotAllowed)
    );
    assert!(p.decide(&list(2, &[EntryField::Host]), at(1)).is_allow());
    assert_eq!(
        p.decide(&list(2, &[EntryField::Host, EntryField::Tags]), at(1)),
        deny(ReasonCode::FieldNotAllowed)
    );
}

fn credential_policy() -> (vault_agent_auth::Policy, vault_agent_auth::GrantId) {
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
    Request::new(agent(1), Capability::CredentialUse)
        .with_entry(existing("rec1"))
        .with_destination(destination)
}

#[test]
fn credential_use_matches_the_exact_destination_only() {
    let (mut p, g) = credential_policy();
    assert_eq!(
        p.decide(&use_credential(dest("https://api.example.com")), at(1)),
        Decision::Allow { grant: g }
    );
    p.finish_call(&agent(1));
    // The default port is the same destination.
    assert!(
        p.decide(&use_credential(dest("https://api.example.com:443")), at(1))
            .is_allow()
    );
    p.finish_call(&agent(1));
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
            p.decide(&use_credential(dest(near_miss)), at(1)),
            deny(ReasonCode::DestinationNotAllowed),
            "{near_miss}"
        );
    }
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
    let no_destination =
        Request::new(agent(1), Capability::CredentialUse).with_entry(existing("rec1"));
    assert_eq!(
        p.decide(&no_destination, at(1)),
        deny(ReasonCode::DestinationRequired)
    );
    let no_entry = Request::new(agent(1), Capability::CredentialUse)
        .with_destination(dest("https://api.example.com"));
    assert_eq!(p.decide(&no_entry, at(1)), deny(ReasonCode::EntryRequired));
}

#[test]
fn a_destination_on_another_capability_is_denied() {
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesInspect, hour());
    let request = Request::new(agent(1), Capability::EntriesInspect)
        .with_entry(existing("rec1"))
        .with_destination(dest("https://api.example.com"));
    assert_eq!(
        p.decide(&request, at(1)),
        deny(ReasonCode::DestinationNotAllowed)
    );
}

#[test]
fn max_uses_are_counted_and_exhausted_grants_do_not_mask_others() {
    let mut p = policy();
    let limited = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(2));
    assert_eq!(
        p.decide(&status(1), at(1)),
        Decision::Allow { grant: limited }
    );
    assert_eq!(
        p.decide(&status(1), at(2)),
        Decision::Allow { grant: limited }
    );
    assert_eq!(p.grant(limited).unwrap().uses_remaining(), Some(0));
    p.finish_call(&agent(1));
    p.finish_call(&agent(1));
    assert_eq!(p.decide(&status(1), at(3)), deny(ReasonCode::UsesExhausted));
    // A second, unlimited grant still allows.
    let unlimited = grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(
        p.decide(&status(1), at(4)),
        Decision::Allow { grant: unlimited }
    );
}

#[test]
fn the_reported_reason_comes_from_the_grant_that_got_furthest() {
    let mut p = policy();
    let revoked = grant(&mut p, 1, Capability::EntriesInspect, hour());
    p.revoke_grant(revoked).unwrap();
    assert_eq!(
        p.decide(
            &Request::new(agent(1), Capability::EntriesInspect).with_entry(existing("rec1")),
            at(1)
        ),
        deny(ReasonCode::GrantRevoked)
    );
    p.add_grant(
        agent(1),
        Capability::EntriesInspect,
        vault_agent_auth::Constraints::new(at(100)),
        at(0),
    )
    .unwrap();
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().with_entries([entry_ref("rec9")]),
    );
    assert_eq!(
        p.decide(
            &Request::new(agent(1), Capability::EntriesInspect).with_entry(existing("rec1")),
            at(200)
        ),
        deny(ReasonCode::EntryNotAllowed)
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
    assert_eq!(
        p.decide(&status(1), at(1)),
        Decision::Allow { grant: direct }
    );
}

#[test]
fn revalidate_stops_calls_in_progress() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(1));
    assert!(p.decide(&status(1), at(1)).is_allow());
    // Taking the last use does not fail the call in progress.
    assert_eq!(p.revalidate(&agent(1), g, at(2)), Ok(()));
    assert_eq!(p.revalidate(&agent(2), g, at(2)), Err(ReasonCode::NoGrant));
    assert_eq!(
        p.revalidate(&agent(1), g, at(0).saturating_add(HOUR)),
        Err(ReasonCode::GrantExpired)
    );
    p.set_kill_switch(true);
    assert_eq!(
        p.revalidate(&agent(1), g, at(2)),
        Err(ReasonCode::KillSwitchEngaged)
    );
    p.set_kill_switch(false);
    p.revoke_grant(g).unwrap();
    assert_eq!(
        p.revalidate(&agent(1), g, at(2)),
        Err(ReasonCode::GrantRevoked)
    );
    p.revoke_identity(&agent(1)).unwrap();
    assert_eq!(
        p.revalidate(&agent(1), g, at(2)),
        Err(ReasonCode::IdentityRevoked)
    );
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
        status(1),
        Request::new(agent(1), Capability::EntriesList),
        Request::new(agent(1), Capability::EntriesList).with_result_filter(),
        status(2),
    ];
    let run = |mut p: vault_agent_auth::Policy| {
        let mut out = Vec::new();
        for step in 0..12u64 {
            let request = &requests[usize::try_from(step).unwrap() % requests.len()];
            out.push(p.decide(request, at(step)));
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
            .with_entries([entry_ref("synthetic_entry_ref")]),
    );
    let request = Request::new(agent(1), Capability::CredentialUse)
        .with_entry(
            existing("synthetic_entry_ref")
                .with_tags([tag("synthetic-tag-value")])
                .with_category(category("synthetic-category")),
        )
        .with_destination(dest("https://synthetic-denied.example"))
        .with_parameters([param("synthetic_param")])
        .with_approval_context(context(7));
    let decision = p.decide(&request, at(1));
    assert_eq!(decision, deny(ReasonCode::DestinationNotAllowed));

    let mut rendered = vec![
        format!("{decision:?}"),
        format!("{request:?}"),
        format!("{:?}", p.grant(g).unwrap()),
        format!("{p:?}"),
    ];
    for code in ReasonCode::ALL {
        rendered.push(format!("{code} {code:?}"));
    }
    for text in &rendered {
        assert!(!text.contains("synthetic"), "{text}");
        assert!(!text.contains("example"), "{text}");
    }
    let identity: &Identity = p.identity(&agent(1)).unwrap();
    assert_eq!(identity.display_name().as_str(), "Synthetic agent 1");
}
