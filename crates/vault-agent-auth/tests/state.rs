//! State export and validating restore.

mod common;

use common::*;
use vault_agent_auth::{
    ApprovalId, ApprovalState, CallRecord, Capability, Constraints, GrantId, Limits, Policy,
    PolicyState, ReasonCode, Request, RestoreError, Timestamp,
};

fn status() -> Request {
    req(Capability::VaultStatus)
}

fn trash(byte: u8) -> Request {
    req(Capability::EntriesTrash)
        .with_entry(existing("rec1"))
        .with_approval_context(context(byte))
}

/// A policy with a used grant, a revoked grant, an approved approval, and a
/// rate log.
fn populated() -> (Policy, GrantId, ApprovalId) {
    let mut p = policy();
    let limited = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(2));
    let revoked = grant(&mut p, 2, Capability::VaultStatus, hour());
    p.revoke_grant(revoked).unwrap();
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    assert_eq!(check(&mut p, 1, &status(), at(5)), Allow(limited));
    let id = pending(&mut p, 1, &trash(1), at(6));
    p.approve(id, &digest(1), at(7)).unwrap();
    p.revoke_identity(&agent(2)).unwrap();
    (p, limited, id)
}

fn restore(state: PolicyState) -> Result<Policy, RestoreError> {
    Policy::restore(Limits::default(), instance(9), state)
}

#[test]
fn a_round_trip_keeps_everything() {
    let (mut p, limited, id) = populated();
    let call = start(&mut p, 1, &status(), at(8));
    let state = p.export_state();
    assert_eq!(state.clock, at(8));
    assert_eq!(state.grants.len(), 3);
    assert_eq!(state.approvals.len(), 1);
    let mut q = restore(state.clone()).unwrap();
    assert_eq!(q.export_state(), state);
    assert_eq!(q.instance(), instance(9));
    assert_eq!(q.in_flight(&agent(1)), 1, "calls in progress are stored");
    // Uses are never reset: the limited grant has none left.
    assert_eq!(q.grant(limited).unwrap().uses(), 2);
    assert_eq!(
        check(&mut q, 1, &status(), at(9)),
        Deny(ReasonCode::UsesExhausted)
    );
    // The revoked identity stays revoked.
    assert_eq!(
        check(&mut q, 2, &status(), at(9)),
        Deny(ReasonCode::IdentityRevoked)
    );
    // The restored approval keeps its id and is still usable once.
    assert_eq!(q.approval(id).unwrap().state(), ApprovalState::Approved);
    assert!(matches!(check(&mut q, 1, &trash(1), at(9)), Allow(_)));
    // New approvals get this instance and continue the sequence.
    let next = pending(&mut q, 1, &trash(2), at(9));
    assert_eq!(next.instance(), instance(9));
    assert!(next.seq() > id.seq());
    // A token from the old instance is unknown here.
    assert_eq!(
        q.gate(agent(1)).revalidate(&call, at(9)),
        Err(ReasonCode::CallUnknown)
    );
    finish(&mut p, 1, call);
}

#[test]
fn restore_keeps_the_kill_switch_and_clock() {
    let (mut p, _, _) = populated();
    p.set_kill_switch(true);
    let mut q = restore(p.export_state()).unwrap();
    assert!(q.kill_switch());
    assert_eq!(q.approvals().count(), 0);
    assert_eq!(
        check(&mut q, 1, &status(), at(1)),
        Deny(ReasonCode::KillSwitchEngaged)
    );
    assert_eq!(q.clock(), at(7));
}

#[test]
fn restore_keeps_future_grants_inactive_after_clock_reset() {
    let mut p = policy();
    let id = p
        .add_grant(agent(1), Capability::VaultStatus, hour(), at(100))
        .unwrap();
    p.reset_clock(at(5));

    let state = p.export_state();
    let mut restored = restore(state.clone()).unwrap();
    assert_eq!(restored.export_state(), state);
    assert_eq!(
        check(&mut restored, 1, &status(), at(99)),
        Deny(ReasonCode::GrantNotYetValid)
    );
    assert_eq!(check(&mut restored, 1, &status(), at(100)), Allow(id));
}

#[test]
fn interruption_does_not_depend_on_the_epoch_counter() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    let mut state = p.export_state();
    state.epoch = u64::MAX;
    let mut restored = restore(state).unwrap();

    let call = start(&mut restored, 1, &status(), at(1));
    restored.set_kill_switch(true);
    restored.set_kill_switch(false);
    assert_eq!(
        restored.gate(agent(1)).revalidate(&call, at(2)),
        Err(ReasonCode::CallInterrupted)
    );
    assert_eq!(restored.in_flight(&agent(1)), 1);
    finish(&mut restored, 1, call);

    let call = start(&mut restored, 1, &status(), at(3));
    restored.reset_clock(at(2));
    assert_eq!(
        restored.gate(agent(1)).revalidate(&call, at(2)),
        Err(ReasonCode::CallInterrupted)
    );
    finish(&mut restored, 1, call);
}

#[test]
fn export_drops_expired_approvals() {
    let (mut p, _, _) = populated();
    p.prune(at(0).saturating_add(HOUR));
    assert!(p.export_state().approvals.is_empty());
}

#[test]
fn restore_rejects_inconsistent_state() {
    let (p, _, _) = populated();
    let good = p.export_state();
    let mut cases: Vec<(PolicyState, RestoreError)> = Vec::new();

    let mut s = good.clone();
    s.next_grant = 0;
    cases.push((s, RestoreError::InvalidCounter));

    let mut s = good.clone();
    s.identities.push(s.identities[0].clone());
    cases.push((s, RestoreError::DuplicateIdentity));

    let mut s = good.clone();
    s.grants.push(s.grants[0].clone());
    cases.push((s, RestoreError::DuplicateGrant));

    let mut s = good.clone();
    s.grants[0].id = GrantId::from_u64(s.next_grant);
    cases.push((s, RestoreError::GrantIdOutOfRange));

    let mut s = good.clone();
    s.grants[0].id = GrantId::from_u64(0);
    cases.push((s, RestoreError::GrantIdOutOfRange));

    let mut s = good.clone();
    s.grants[0].agent = agent(7);
    cases.push((s, RestoreError::UnknownIdentity));

    let mut s = good.clone();
    s.grants[0].uses = 3;
    cases.push((s, RestoreError::UsesAboveMax));

    let mut s = good.clone();
    s.grants[0].constraints = Constraints::new(at(10)).with_max_uses(0);
    cases.push((s, RestoreError::InvalidConstraints));

    let mut s = good.clone();
    s.grants[0].capability = Capability::CredentialUse;
    cases.push((s, RestoreError::InvalidConstraints));

    let mut s = good.clone();
    s.approvals.push(s.approvals[0].clone());
    cases.push((s, RestoreError::DuplicateApproval));

    let mut s = good.clone();
    s.approvals[0].id = ApprovalId::new(instance(1), s.next_approval);
    cases.push((s, RestoreError::ApprovalIdOutOfRange));

    let mut s = good.clone();
    s.approvals[0].grant = GrantId::from_u64(1);
    cases.push((s, RestoreError::InvalidApproval));

    let mut s = good.clone();
    s.approvals[0].grant = GrantId::from_u64(2);
    cases.push((s, RestoreError::UnknownGrant));

    let mut s = good.clone();
    s.approvals[0].requested = Timestamp::MAX;
    s.approvals[0].expires = Timestamp::MAX;
    cases.push((s, RestoreError::InvalidApproval));

    let mut s = good.clone();
    s.approvals[0].operation = trash(1);
    cases.push((s, RestoreError::InvalidApproval));

    let mut s = good.clone();
    s.rate_logs.push(s.rate_logs[0].clone());
    cases.push((s, RestoreError::InvalidRateLog));

    let mut s = good.clone();
    s.rate_logs[0].1.push(at(1_000_000));
    cases.push((s, RestoreError::TimeAfterClock));

    let stored_call = |seq, agent, grant| CallRecord {
        seq,
        instance: instance(1),
        agent,
        grant: GrantId::from_u64(grant),
        expires: at(1_000),
        interrupted: false,
    };
    for (calls, expected) in [
        (
            vec![stored_call(0, agent(1), 1)],
            RestoreError::CallIdOutOfRange,
        ),
        (
            vec![stored_call(good.next_call, agent(1), 1)],
            RestoreError::CallIdOutOfRange,
        ),
        (
            vec![stored_call(1, agent(7), 1)],
            RestoreError::UnknownIdentity,
        ),
        // Grant 2 belongs to agent 2.
        (
            vec![stored_call(1, agent(1), 2)],
            RestoreError::UnknownGrant,
        ),
        (
            vec![stored_call(1, agent(1), 1), stored_call(1, agent(1), 1)],
            RestoreError::DuplicateCall,
        ),
    ] {
        let mut s = good.clone();
        s.calls = calls;
        cases.push((s, expected));
    }

    let mut s = good.clone();
    s.next_call = 0;
    cases.push((s, RestoreError::InvalidCounter));

    for (state, expected) in cases {
        assert_eq!(restore(state).err(), Some(expected), "{expected:?}");
    }
    assert!(restore(good).is_ok());
    let bad_limits = Limits {
        max_concurrent_calls: 0,
        ..Limits::default()
    };
    assert_eq!(
        Policy::restore(bad_limits, instance(9), p.export_state()).err(),
        Some(RestoreError::InvalidLimits)
    );
}

#[test]
fn a_tighter_rate_limit_keeps_the_newest_log_entries() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    for t in 0..10 {
        assert!(matches!(check(&mut p, 1, &status(), at(t)), Allow(_)));
    }
    let limits = Limits {
        max_calls_per_window: 3,
        ..Limits::default()
    };
    let mut q = Policy::restore(limits, instance(9), p.export_state()).unwrap();
    assert_eq!(q.export_state().rate_logs[0].1, vec![at(7), at(8), at(9)]);
    assert_eq!(
        check(&mut q, 1, &status(), at(10)),
        Deny(ReasonCode::RateLimit)
    );
}

/// Moves the state to another process's policy, as shared storage does.
fn hand_over(from: &Policy, to: u8) -> Policy {
    Policy::restore(Limits::default(), instance(to), from.export_state()).unwrap()
}

#[test]
fn calls_are_shared_between_instances() {
    let mut a = policy();
    grant(&mut a, 1, Capability::VaultStatus, hour());
    let a1 = start(&mut a, 1, &status(), at(1));
    let a2 = start(&mut a, 1, &status(), at(1));
    let mut b = hand_over(&a, 2);
    let b1 = start(&mut b, 1, &status(), at(2));
    let b2 = start(&mut b, 1, &status(), at(2));
    // Four calls over two processes reach the limit of four.
    assert_eq!(
        check(&mut b, 1, &status(), at(2)),
        Deny(ReasonCode::ConcurrencyLimit)
    );
    // Neither process can continue or finish the other's call.
    assert_ne!(a1.seq(), b1.seq());
    assert_eq!(
        b.gate(agent(1)).revalidate(&a1, at(2)),
        Err(ReasonCode::CallUnknown)
    );
    finish(&mut b, 1, a1);
    assert_eq!(b.in_flight(&agent(1)), 4);

    // The first process finds its own call again after a reload.
    let mut a = hand_over(&b, 1);
    assert_eq!(a.gate(agent(1)).revalidate(&a2, at(3)), Ok(()));
    a.set_kill_switch(true);
    a.set_kill_switch(false);
    let mut b = hand_over(&a, 2);
    assert_eq!(
        b.gate(agent(1)).revalidate(&b1, at(3)),
        Err(ReasonCode::CallInterrupted)
    );
    finish(&mut b, 1, b1);
    finish(&mut b, 1, b2);
    assert_eq!(b.in_flight(&agent(1)), 2);
}

#[test]
fn a_shorter_call_timeout_shortens_stored_leases() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    let _call = start(&mut p, 1, &status(), at(1));
    let limits = Limits {
        call_timeout: std::time::Duration::from_millis(100),
        ..Limits::default()
    };
    let mut q = Policy::restore(limits, instance(9), p.export_state()).unwrap();
    q.prune(at(100));
    assert_eq!(q.in_flight(&agent(1)), 1);
    q.prune(at(101));
    assert_eq!(q.in_flight(&agent(1)), 0);
}
