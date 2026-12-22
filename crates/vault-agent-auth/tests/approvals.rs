//! Approvals: digest binding, single use, expiry, denial, kill switch, and
//! bounds on pending records.

mod common;

use common::*;
use vault_agent_auth::{
    AdminError, ApprovalId, ApprovalState, Capability, Decision, GrantId, Limits, Policy,
    ReasonCode, Request, Timestamp,
};

fn trash(n: u8, digest_byte: u8) -> Request {
    Request::new(agent(n), Capability::EntriesTrash)
        .with_entry(existing("rec1"))
        .with_approval_context(context(digest_byte))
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

fn required(decision: Decision) -> ApprovalId {
    match decision {
        Decision::ApprovalRequired { approval, .. } => approval,
        other => panic!("expected approval_required, got {other:?}"),
    }
}

#[test]
fn approval_is_required_bound_to_the_digest_and_used_once() {
    let (mut p, g) = approval_policy();
    let no_context = Request::new(agent(1), Capability::EntriesTrash).with_entry(existing("rec1"));
    assert_eq!(
        p.decide(&no_context, at(1)),
        Decision::Deny {
            reason: ReasonCode::OperationDigestRequired
        }
    );

    let first = p.decide(&trash(1, 1), at(1));
    assert_eq!(
        first,
        Decision::ApprovalRequired {
            approval: required(first),
            digest: digest(1)
        }
    );
    let id = required(first);
    // Asking again reuses the pending record and takes no grant use.
    assert_eq!(required(p.decide(&trash(1, 1), at(2))), id);
    assert_eq!(p.approvals().count(), 1);
    assert_eq!(p.grant(g).unwrap().uses(), 0);
    let record = p.approval(id).unwrap();
    assert_eq!(record.state(), ApprovalState::Pending);
    assert_eq!(record.digest(), digest(1));
    assert_eq!(record.grant(), g);
    assert_eq!(record.description().as_str(), "Synthetic operation 1");
    assert!(!format!("{record:?}").contains("Synthetic operation"));

    p.approve(id, at(3)).unwrap();
    assert_eq!(p.approve(id, at(3)), Err(AdminError::ApprovalNotPending));
    assert_eq!(p.decide(&trash(1, 1), at(4)), Decision::Allow { grant: g });
    assert_eq!(p.grant(g).unwrap().uses(), 1);
    assert!(
        p.approval(id).is_none(),
        "an approval is consumed by its use"
    );
    p.finish_call(&agent(1));

    // Reuse: the same operation needs a fresh approval.
    let again = required(p.decide(&trash(1, 1), at(5)));
    assert_ne!(again, id);
}

#[test]
fn an_approval_for_another_digest_is_not_honored() {
    let (mut p, _) = approval_policy();
    let id = required(p.decide(&trash(1, 1), at(1)));
    p.approve(id, at(2)).unwrap();
    let other = p.decide(&trash(1, 2), at(3));
    assert_ne!(required(other), id);
    // The original approval is still there for its own digest.
    assert!(p.decide(&trash(1, 1), at(4)).is_allow());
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
    let id = required(p.decide(&trash(1, 1), at(1)));
    p.approve(id, at(2)).unwrap();
    let theirs = required(p.decide(&trash(2, 1), at(3)));
    assert_ne!(theirs, id);
    assert_eq!(p.approval(theirs).unwrap().grant(), g2);
    assert_eq!(p.approval(theirs).unwrap().agent(), agent(2));
}

#[test]
fn approvals_expire_at_their_original_deadline() {
    let (mut p, _) = approval_policy();
    let ttl = p.limits().approval_ttl;
    let id = required(p.decide(&trash(1, 1), at(0)));
    let deadline = at(0).saturating_add(ttl);
    assert_eq!(p.approval(id).unwrap().expires(), deadline);
    // Approving just before the deadline works but does not extend it.
    let just_before = Timestamp::from_unix_millis(deadline.as_unix_millis() - 1);
    p.approve(id, just_before).unwrap();
    let late = p.decide(&trash(1, 1), deadline);
    assert!(!late.is_allow());
    assert_ne!(required(late), id);
}

#[test]
fn an_expired_pending_approval_cannot_be_approved_or_denied() {
    let (mut p, _) = approval_policy();
    let ttl = p.limits().approval_ttl;
    let id = required(p.decide(&trash(1, 1), at(0)));
    let deadline = at(0).saturating_add(ttl);
    assert_eq!(p.approve(id, deadline), Err(AdminError::ApprovalExpired));
    assert_eq!(
        p.deny_approval(id, deadline),
        Err(AdminError::ApprovalExpired)
    );
    assert_eq!(p.approve(id, at(1)), Ok(()), "still approvable before it");
}

#[test]
fn a_denied_approval_denies_identical_requests_until_it_expires() {
    let (mut p, _) = approval_policy();
    let ttl = p.limits().approval_ttl;
    let id = required(p.decide(&trash(1, 1), at(0)));
    p.deny_approval(id, at(1)).unwrap();
    assert_eq!(p.approval(id).unwrap().state(), ApprovalState::Denied);
    assert_eq!(p.approve(id, at(2)), Err(AdminError::ApprovalNotPending));
    assert_eq!(
        p.decide(&trash(1, 1), at(2)),
        Decision::Deny {
            reason: ReasonCode::ApprovalDenied
        }
    );
    let after = at(0).saturating_add(ttl);
    let fresh = required(p.decide(&trash(1, 1), after));
    assert_ne!(fresh, id);
    assert!(p.approval(id).is_none(), "expired records are pruned");
}

#[test]
fn the_kill_switch_voids_approvals_permanently() {
    let (mut p, _) = approval_policy();
    let pending = required(p.decide(&trash(1, 1), at(1)));
    let approved = required(p.decide(&trash(1, 2), at(1)));
    p.approve(approved, at(2)).unwrap();
    p.set_kill_switch(true);
    assert_eq!(p.approvals().count(), 0);
    assert_eq!(
        p.decide(&trash(1, 2), at(3)),
        Decision::Deny {
            reason: ReasonCode::KillSwitchEngaged
        }
    );
    assert_eq!(
        p.approve(pending, at(3)),
        Err(AdminError::KillSwitchEngaged)
    );
    p.set_kill_switch(false);
    // Clearing the switch revives nothing.
    let after = p.decide(&trash(1, 2), at(4));
    assert!(!after.is_allow());
    let new_id = required(after);
    assert_ne!(new_id, approved);
    assert_ne!(new_id, pending);
}

#[test]
fn revocation_removes_approvals() {
    let (mut p, g) = approval_policy();
    let id = required(p.decide(&trash(1, 1), at(1)));
    p.approve(id, at(2)).unwrap();
    p.revoke_grant(g).unwrap();
    assert!(p.approval(id).is_none());
    assert_eq!(
        p.decide(&trash(1, 1), at(3)),
        Decision::Deny {
            reason: ReasonCode::GrantRevoked
        }
    );

    let (mut p, _) = approval_policy();
    let id = required(p.decide(&trash(1, 1), at(1)));
    p.revoke_identity(&agent(1)).unwrap();
    assert_eq!(p.approve(id, at(2)), Err(AdminError::UnknownApproval));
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
    let id = required(p.decide(&trash(1, 1), at(1)));
    required(p.decide(&trash(1, 1), at(2)));
    assert_eq!(p.grant(g).unwrap().uses_remaining(), Some(1));
    p.approve(id, at(3)).unwrap();
    assert!(p.decide(&trash(1, 1), at(4)).is_allow());
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(&trash(1, 1), at(5)),
        Decision::Deny {
            reason: ReasonCode::UsesExhausted
        }
    );
}

#[test]
fn an_approval_survives_a_limit_denial() {
    let limits = Limits {
        max_calls_per_window: 2,
        ..Limits::default()
    };
    let mut p = Policy::new(limits).unwrap();
    p.add_identity(identity(1, None)).unwrap();
    let g = grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let id = required(p.decide(&trash(1, 1), at(0)));
    p.approve(id, at(1)).unwrap();
    // The first request used one rate slot; another digest takes the second.
    required(p.decide(&trash(1, 2), at(1)));
    assert_eq!(
        p.decide(&trash(1, 1), at(2)),
        Decision::Deny {
            reason: ReasonCode::RateLimit
        }
    );
    assert_eq!(p.approval(id).unwrap().state(), ApprovalState::Approved);
    assert_eq!(p.grant(g).unwrap().uses(), 0);
    let window = p.limits().rate_window;
    let later = at(1).saturating_add(window);
    assert_eq!(p.decide(&trash(1, 1), later), Decision::Allow { grant: g });
}

#[test]
fn pending_approvals_per_identity_are_bounded() {
    let limits = Limits {
        max_pending_approvals: 2,
        ..Limits::default()
    };
    let mut p = Policy::new(limits).unwrap();
    p.add_identity(identity(1, None)).unwrap();
    p.add_identity(identity(2, None)).unwrap();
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
    required(p.decide(&trash(1, 1), at(1)));
    required(p.decide(&trash(1, 2), at(1)));
    assert_eq!(
        p.decide(&trash(1, 3), at(1)),
        Decision::Deny {
            reason: ReasonCode::PendingApprovalLimit
        }
    );
    // Existing records can still be polled, and other identities are unaffected.
    required(p.decide(&trash(1, 1), at(2)));
    required(p.decide(&trash(2, 3), at(2)));
    assert_eq!(p.approvals().filter(|a| a.agent() == agent(1)).count(), 2);
}

#[test]
fn approval_ids_are_unknown_until_issued() {
    let (mut p, _) = approval_policy();
    let id = required(p.decide(&trash(1, 1), at(1)));
    assert_eq!(id.as_u64(), 1);
    let next = required(p.decide(&trash(1, 2), at(1)));
    assert_eq!(next.as_u64(), 2);
    p.revoke_identity(&agent(1)).unwrap();
    assert_eq!(
        p.deny_approval(next, at(2)),
        Err(AdminError::UnknownApproval)
    );
}
