//! Updates: resulting facts, and retagging only with an explicit,
//! approval-requiring grant.

mod common;

use common::*;
use vault_agent_auth::{Capability, Constraints, EntryFacts, Policy, ReasonCode, Request};

fn update(stored: EntryFacts, resulting: EntryFacts, params: &[&str]) -> Request {
    req(Capability::EntriesUpdate)
        .with_entry(stored)
        .with_resulting_entry(resulting)
        .with_parameters(params.iter().map(|p| param(p)))
}

fn bank(tags: &[&str]) -> EntryFacts {
    existing("bank").with_tags(tags.iter().map(|t| tag(t)))
}

#[test]
fn updates_need_resulting_facts_for_the_same_entry() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::EntriesUpdate, hour());
    let without = req(Capability::EntriesUpdate).with_entry(bank(&[]));
    assert_eq!(
        check(&mut p, 1, &without, at(1)),
        Deny(ReasonCode::ResultingEntryRequired)
    );
    assert_eq!(
        check(&mut p, 1, &update(bank(&[]), existing("other"), &[]), at(1)),
        Deny(ReasonCode::ResultingEntryMismatch)
    );
    assert_eq!(
        check(
            &mut p,
            1,
            &update(bank(&[]), EntryFacts::new_entry(), &[]),
            at(1)
        ),
        Deny(ReasonCode::ResultingEntryMismatch)
    );
    assert_eq!(
        check(&mut p, 1, &update(bank(&[]), bank(&[]), &["title"]), at(1)),
        Allow(g)
    );
    // Resulting facts make no sense on other capabilities.
    grant(&mut p, 1, Capability::EntriesTrash, hour());
    let trash = req(Capability::EntriesTrash)
        .with_entry(bank(&[]))
        .with_resulting_entry(bank(&[]));
    assert_eq!(
        check(&mut p, 1, &trash, at(1)),
        Deny(ReasonCode::InvalidRequest)
    );
}

#[test]
fn an_unrestricted_update_grant_cannot_retag() {
    let mut p = policy();
    grant(&mut p, 1, Capability::EntriesUpdate, hour());
    // The escalation: move an entry into the scope of a credential grant.
    grant(
        &mut p,
        1,
        Capability::CredentialUse,
        hour()
            .with_tags([tag("agent-ok")])
            .with_destinations([dest("https://a.example")]),
    );
    assert_eq!(
        check(
            &mut p,
            1,
            &update(bank(&["private"]), bank(&["agent-ok"]), &["tags"]),
            at(1)
        ),
        Deny(ReasonCode::RetagNotAllowed)
    );
    // Changing tags without naming the parameter is denied too.
    assert_eq!(
        check(
            &mut p,
            1,
            &update(bank(&["private"]), bank(&["agent-ok"]), &[]),
            at(1)
        ),
        Deny(ReasonCode::RetagNotAllowed)
    );
    // Naming it without a change is still not covered.
    assert_eq!(
        check(
            &mut p,
            1,
            &update(bank(&["x"]), bank(&["x"]), &["tags"]),
            at(1)
        ),
        Deny(ReasonCode::RetagNotAllowed)
    );
    let recategorize = update(
        bank(&[]),
        bank(&[]).with_category(category("Shared")),
        &["category"],
    );
    assert_eq!(
        check(&mut p, 1, &recategorize, at(1)),
        Deny(ReasonCode::RetagNotAllowed)
    );
}

#[test]
fn retagging_needs_the_named_parameter_and_approval() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::EntriesUpdate,
        hour().with_parameters([param("tags")]).requiring_approval(),
    );
    let retag = update(bank(&["a"]), bank(&["b"]), &["tags"]).with_approval_context(context(1));
    let id = pending(&mut p, 1, &retag, at(1));
    p.approve(id, &digest(1), at(2)).unwrap();
    assert_eq!(check(&mut p, 1, &retag, at(3)), Allow(g));
    // The parameter covers tags only, not category.
    let recategorize = update(
        bank(&["a"]),
        bank(&["a"]).with_category(category("Shared")),
        &["tags"],
    )
    .with_approval_context(context(2));
    assert_eq!(
        check(&mut p, 1, &recategorize, at(3)),
        Deny(ReasonCode::RetagNotAllowed)
    );
}

#[test]
fn the_grant_must_cover_stored_and_resulting_facts() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::EntriesUpdate,
        hour()
            .with_tags([tag("work")])
            .with_parameters([param("tags"), param("title")])
            .requiring_approval(),
    );
    // Moving an entry out of scope is denied, and so is moving one in.
    let out = update(bank(&["work"]), bank(&["home"]), &["tags"]).with_approval_context(context(1));
    assert_eq!(
        check(&mut p, 1, &out, at(1)),
        Deny(ReasonCode::ResultingEntryMismatch)
    );
    let into =
        update(bank(&["home"]), bank(&["work"]), &["tags"]).with_approval_context(context(2));
    assert_eq!(
        check(&mut p, 1, &into, at(1)),
        Deny(ReasonCode::TagNotAllowed)
    );
    let within = update(bank(&["work"]), bank(&["work", "extra"]), &["tags"])
        .with_approval_context(context(3));
    let id = pending(&mut p, 1, &within, at(1));
    p.approve(id, &digest(3), at(2)).unwrap();
    assert_eq!(check(&mut p, 1, &within, at(3)), Allow(g));
}

#[test]
fn a_grant_with_retag_parameters_is_rejected_without_approval() {
    let mut p: Policy = policy();
    assert!(
        p.add_grant(
            agent(1),
            Capability::EntriesUpdate,
            Constraints::new(at(1_000)).with_parameters([param("tags")]),
            at(0)
        )
        .is_err()
    );
}
