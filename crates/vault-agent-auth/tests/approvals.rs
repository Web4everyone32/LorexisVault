//! Approvals: digest and operation binding, single use, expiry, denial, kill
//! switch, instance-scoped identifiers, and bounds on records.

mod common;

use std::time::Duration;

use common::*;
use vault_agent_auth::{
    AdminError, ApprovalContext, ApprovalId, ApprovalState, Capability, GrantId, Limits,
    OperationDescription, Policy, ReasonCode, Request, Timestamp,
};

fn trash_entry(entry: &str, digest_byte: u8) -> Request {
    req(Capability::EntriesTrash)
        .with_entry(existing(entry))
        .with_approval_context(context(digest_byte))
}

fn trash(digest_byte: u8) -> Request {
    trash_entry("rec1", digest_byte)
}

fn approval_policy() -> (Policy, GrantId) {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    (p, g)
}

fn approve(p: &mut Policy, id: ApprovalId, digest_byte: u8, now: Timestamp) {
    p.approve(id, &digest(digest_byte), now).unwrap();
}

#[test]
fn approval_is_required_bound_to_the_digest_and_used_once() {
    let (mut p, g) = approval_policy();
    let no_context = req(Capability::EntriesTrash).with_entry(existing("rec1"));
    assert_eq!(
        check(&mut p, 1, &no_context, at(1)),
        Deny(ReasonCode::OperationDigestRequired)
    );

    let first = decide(&mut p, 1, &trash(1), at(1));
    let id = first.approval().unwrap();
    assert!(matches!(
        first,
        vault_agent_auth::Decision::ApprovalRequired { digest: d, .. } if d == digest(1)
    ));
    // Asking again reuses the pending record and takes no grant use.
    assert_eq!(pending(&mut p, 1, &trash(1), at(2)), id);
    assert_eq!(p.approvals().count(), 1);
    assert_eq!(p.grant(g).unwrap().uses(), 0);
    let record = p.approval(id).unwrap();
    assert_eq!(record.state(), ApprovalState::Pending);
    assert_eq!(record.digest(), digest(1));
    assert_eq!(record.grant(), g);
    assert_eq!(record.capability(), Capability::EntriesTrash);
    assert!(record.operation().same_operation(&trash(1)));
    assert_eq!(record.description().as_str(), "Synthetic operation 1");
    assert!(!format!("{record:?}").contains("Synthetic operation"));

    approve(&mut p, id, 1, at(3));
    assert_eq!(
        p.approve(id, &digest(1), at(3)),
        Err(AdminError::ApprovalNotPending)
    );
    assert_eq!(check(&mut p, 1, &trash(1), at(4)), Allow(g));
    assert_eq!(p.grant(g).unwrap().uses(), 1);
    assert!(
        p.approval(id).is_none(),
        "an approval is consumed by its use"
    );

    // Reuse: the same operation needs a fresh approval.
    let again = pending(&mut p, 1, &trash(1), at(5));
    assert_ne!(again, id);
}

#[test]
fn approving_needs_the_digest_shown_with_the_identifier() {
    let (mut p, _) = approval_policy();
    let id = pending(&mut p, 1, &trash(1), at(1));
    assert_eq!(
        p.approve(id, &digest(2), at(2)),
        Err(AdminError::DigestMismatch)
    );
    assert_eq!(
        p.deny_approval(id, &digest(2), at(2)),
        Err(AdminError::DigestMismatch)
    );
    assert_eq!(p.approval(id).unwrap().state(), ApprovalState::Pending);
    approve(&mut p, id, 1, at(2));
}

#[test]
fn approval_ids_from_another_instance_never_match() {
    // The client restarts the server: a new policy with a new instance value.
    let mk = |n: u8| {
        let mut p = Policy::new(Limits::default(), false, instance(n)).unwrap();
        p.add_identity(identity(1, None)).unwrap();
        grant(
            &mut p,
            1,
            Capability::EntriesTrash,
            hour().requiring_approval(),
        );
        p
    };
    let mut first = mk(1);
    let shown = pending(&mut first, 1, &trash(1), at(1));
    let mut second = mk(2);
    let new = pending(&mut second, 1, &trash_entry("bank", 2), at(2));
    assert_eq!(shown.seq(), new.seq());
    assert_ne!(shown, new);
    assert_eq!(
        second.approve(shown, &digest(1), at(3)),
        Err(AdminError::UnknownApproval)
    );
    assert_eq!(new.instance(), instance(2));
    assert_eq!(new.to_string().parse(), Ok(new));
}

#[test]
fn an_approval_for_another_digest_is_not_honored() {
    let (mut p, _) = approval_policy();
    let id = pending(&mut p, 1, &trash(1), at(1));
    approve(&mut p, id, 1, at(2));
    let other = pending(&mut p, 1, &trash(2), at(3));
    assert_ne!(other, id);
    assert!(matches!(check(&mut p, 1, &trash(1), at(4)), Allow(_)));
}

#[test]
fn an_approval_is_bound_to_the_whole_operation() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::CredentialUse,
        hour()
            .with_destinations([dest("https://a.example"), dest("https://b.example")])
            .requiring_approval(),
    );
    let at_a = req(Capability::CredentialUse)
        .with_entry(existing("rec1"))
        .with_destination(dest("https://a.example"))
        .with_approval_context(context(1));
    let id = pending(&mut p, 1, &at_a, at(1));
    approve(&mut p, id, 1, at(2));
    // The same digest with a different entry, destination, or parameters.
    let swapped = [
        req(Capability::CredentialUse)
            .with_entry(existing("rec2"))
            .with_destination(dest("https://a.example"))
            .with_approval_context(context(1)),
        req(Capability::CredentialUse)
            .with_entry(existing("rec1"))
            .with_destination(dest("https://b.example"))
            .with_approval_context(context(1)),
        at_a.clone().with_parameters([param("body")]),
    ];
    for request in &swapped {
        assert_eq!(
            check(&mut p, 1, request, at(3)),
            Deny(ReasonCode::ApprovalMismatch),
            "{request:?}"
        );
    }
    // The same operation and digest with a different description.
    let relabelled = req(Capability::CredentialUse)
        .with_entry(existing("rec1"))
        .with_destination(dest("https://a.example"))
        .with_approval_context(ApprovalContext::new(
            digest(1),
            OperationDescription::new("Something harmless").unwrap(),
        ));
    assert_eq!(
        check(&mut p, 1, &relabelled, at(3)),
        Deny(ReasonCode::ApprovalMismatch)
    );
    assert_eq!(p.approval(id).unwrap().state(), ApprovalState::Approved);
    assert!(matches!(check(&mut p, 1, &at_a, at(4)), Allow(_)));
}

#[test]
fn an_approval_under_one_grant_does_not_serve_another() {
    let mut p = policy();
    // The first grant ends early; the second lasts the hour.
    let short = grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        vault_agent_auth::Constraints::new(at(1_000)).requiring_approval(),
    );
    let long = grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let id = pending(&mut p, 1, &trash(1), at(1));
    assert_eq!(p.approval(id).unwrap().grant(), short);
    approve(&mut p, id, 1, at(2));
    // After the first grant expires, its approval does not carry over.
    let fresh = pending(&mut p, 1, &trash(1), at(1_000));
    assert_ne!(fresh, id);
    assert_eq!(p.approval(fresh).unwrap().grant(), long);
}

#[test]
fn an_approval_for_another_identity_is_not_honored() {
    let (mut p, _) = approval_policy();
    let g2 = grant(
        &mut p,
        2,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let id = pending(&mut p, 1, &trash(1), at(1));
    approve(&mut p, id, 1, at(2));
    let theirs = pending(&mut p, 2, &trash(1), at(3));
    assert_ne!(theirs, id);
    assert_eq!(p.approval(theirs).unwrap().grant(), g2);
    assert_eq!(p.approval(theirs).unwrap().agent(), agent(2));
}

#[test]
fn approvals_expire_at_their_original_deadline() {
    let (mut p, _) = approval_policy();
    let ttl = p.limits().approval_ttl;
    let id = pending(&mut p, 1, &trash(1), at(0));
    let deadline = at(0).saturating_add(ttl);
    assert_eq!(p.approval(id).unwrap().expires(), deadline);
    let just_before = Timestamp::from_unix_millis(deadline.as_unix_millis() - 1);
    approve(&mut p, id, 1, just_before);
    let late = pending(&mut p, 1, &trash(1), deadline);
    assert_ne!(late, id);
}

#[test]
fn the_approval_lifetime_comes_from_the_limits() {
    let limits = Limits {
        approval_ttl: Duration::from_secs(7),
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let id = pending(&mut p, 1, &trash(1), at(0));
    assert_eq!(p.approval(id).unwrap().expires(), at(7_000));
}

#[test]
fn an_expired_pending_approval_cannot_be_approved_or_denied() {
    let (mut p, _) = approval_policy();
    let ttl = p.limits().approval_ttl;
    let id = pending(&mut p, 1, &trash(1), at(0));
    let other = pending(&mut p, 1, &trash(2), at(0));
    approve(&mut p, other, 2, at(1));
    let deadline = at(0).saturating_add(ttl);
    assert_eq!(
        p.approve(id, &digest(1), deadline),
        Err(AdminError::ApprovalExpired)
    );
    assert_eq!(
        p.deny_approval(id, &digest(1), deadline),
        Err(AdminError::ApprovalExpired)
    );
}

#[test]
fn a_denied_approval_denies_identical_requests_until_it_expires() {
    let (mut p, _) = approval_policy();
    let ttl = p.limits().approval_ttl;
    let id = pending(&mut p, 1, &trash(1), at(0));
    p.deny_approval(id, &digest(1), at(1)).unwrap();
    assert_eq!(p.approval(id).unwrap().state(), ApprovalState::Denied);
    assert_eq!(
        p.approve(id, &digest(1), at(2)),
        Err(AdminError::ApprovalNotPending)
    );
    assert_eq!(
        check(&mut p, 1, &trash(1), at(2)),
        Deny(ReasonCode::ApprovalDenied)
    );
    let after = at(0).saturating_add(ttl);
    let fresh = pending(&mut p, 1, &trash(1), after);
    assert_ne!(fresh, id);
    assert!(p.approval(id).is_none(), "expired records are pruned");
}

#[test]
fn the_kill_switch_voids_approvals_permanently() {
    let (mut p, _) = approval_policy();
    let waiting = pending(&mut p, 1, &trash(1), at(1));
    let approved = pending(&mut p, 1, &trash(2), at(1));
    approve(&mut p, approved, 2, at(2));
    p.set_kill_switch(true);
    assert_eq!(p.approvals().count(), 0);
    assert_eq!(
        check(&mut p, 1, &trash(2), at(3)),
        Deny(ReasonCode::KillSwitchEngaged)
    );
    assert_eq!(
        p.approve(waiting, &digest(1), at(3)),
        Err(AdminError::KillSwitchEngaged)
    );
    p.set_kill_switch(false);
    let new_id = pending(&mut p, 1, &trash(2), at(4));
    assert_ne!(new_id, approved);
    assert_ne!(new_id, waiting);
}

#[test]
fn revocation_removes_only_the_revoked_records_approvals() {
    let mut p = policy();
    let g1 = grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let g2 = grant(
        &mut p,
        2,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let g1b = grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().requiring_approval(),
    );
    let mine = pending(&mut p, 1, &trash(1), at(1));
    let theirs = pending(&mut p, 2, &trash(1), at(1));
    let inspect = req(Capability::EntriesInspect)
        .with_entry(existing("rec1"))
        .with_approval_context(context(3));
    let mine_inspect = pending(&mut p, 1, &inspect, at(1));
    assert_eq!(p.approval(mine_inspect).unwrap().grant(), g1b);

    p.revoke_grant(g1).unwrap();
    assert!(p.approval(mine).is_none());
    assert!(p.approval(theirs).is_some(), "other grants keep theirs");
    assert!(p.approval(mine_inspect).is_some());
    assert_eq!(
        check(&mut p, 1, &trash(1), at(3)),
        Deny(ReasonCode::GrantRevoked)
    );

    p.revoke_identity(&agent(2)).unwrap();
    assert!(p.approval(theirs).is_none());
    assert!(
        p.approval(mine_inspect).is_some(),
        "other identities keep theirs"
    );
    assert_eq!(
        p.approve(theirs, &digest(1), at(4)),
        Err(AdminError::UnknownApproval)
    );
    let _ = g2;
}

#[test]
fn approval_required_takes_no_use_and_the_approved_use_counts() {
    let mut p = policy();
    let g = grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval().with_max_uses(1),
    );
    let id = pending(&mut p, 1, &trash(1), at(1));
    pending(&mut p, 1, &trash(1), at(2));
    assert_eq!(p.grant(g).unwrap().uses_remaining(), Some(1));
    approve(&mut p, id, 1, at(3));
    assert!(matches!(check(&mut p, 1, &trash(1), at(4)), Allow(_)));
    assert_eq!(
        check(&mut p, 1, &trash(1), at(5)),
        Deny(ReasonCode::UsesExhausted)
    );
}

#[test]
fn an_allow_removes_every_approval_for_its_digest() {
    let (mut p, _) = approval_policy();
    let id = pending(&mut p, 1, &trash(1), at(1));
    approve(&mut p, id, 1, at(2));
    // A direct grant appears and allows the same operation.
    let direct = grant(&mut p, 1, Capability::EntriesTrash, hour());
    assert_eq!(check(&mut p, 1, &trash(1), at(3)), Allow(direct));
    assert!(p.approval(id).is_none(), "no approval is left over");
    p.revoke_grant(direct).unwrap();
    assert!(matches!(check(&mut p, 1, &trash(1), at(4)), Approval(_)));
}

#[test]
fn approval_polls_take_rate_slots() {
    let limits = Limits {
        max_calls_per_window: 3,
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    for _ in 0..3 {
        pending(&mut p, 1, &trash(1), at(1));
    }
    assert_eq!(
        check(&mut p, 1, &trash(1), at(1)),
        Deny(ReasonCode::RateLimit)
    );
}

#[test]
fn an_approval_survives_a_limit_denial() {
    let limits = Limits {
        max_calls_per_window: 2,
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    let g = grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let id = pending(&mut p, 1, &trash(1), at(0));
    approve(&mut p, id, 1, at(1));
    pending(&mut p, 1, &trash(2), at(1));
    assert_eq!(
        check(&mut p, 1, &trash(1), at(2)),
        Deny(ReasonCode::RateLimit)
    );
    assert_eq!(p.approval(id).unwrap().state(), ApprovalState::Approved);
    assert_eq!(p.grant(g).unwrap().uses(), 0);
    let later = at(1).saturating_add(p.limits().rate_window);
    assert_eq!(check(&mut p, 1, &trash(1), later), Allow(g));
}

#[test]
fn approval_records_per_identity_are_bounded_whatever_their_state() {
    let limits = Limits {
        max_pending_approvals: 2,
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    grant(
        &mut p,
        2,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let a = pending(&mut p, 1, &trash(1), at(1));
    let b = pending(&mut p, 1, &trash(2), at(1));
    // Answered records still count until they expire or are used.
    approve(&mut p, a, 1, at(2));
    p.deny_approval(b, &digest(2), at(2)).unwrap();
    assert_eq!(
        check(&mut p, 1, &trash(3), at(3)),
        Deny(ReasonCode::PendingApprovalLimit)
    );
    pending(&mut p, 2, &trash(3), at(3));
    assert_eq!(p.approvals().filter(|r| r.agent() == agent(1)).count(), 2);
}

#[test]
fn concurrency_applies_to_approval_requiring_grants() {
    let limits = Limits {
        max_concurrent_calls: 1,
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let call = start(&mut p, 1, &req(Capability::VaultStatus), at(1));
    assert_eq!(
        check(&mut p, 1, &trash(1), at(1)),
        Deny(ReasonCode::ConcurrencyLimit)
    );
    assert_eq!(p.approvals().count(), 0);
    finish(&mut p, 1, call);
    assert!(matches!(check(&mut p, 1, &trash(1), at(1)), Approval(_)));
}
