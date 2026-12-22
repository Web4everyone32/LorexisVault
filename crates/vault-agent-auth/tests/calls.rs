//! Calls in progress: revalidation, kill-switch interruption, and the clock.

mod common;

use common::*;
use vault_agent_auth::{Capability, Constraints, Limits, ReasonCode, Request, Timestamp};

fn status() -> Request {
    req(Capability::VaultStatus)
}

#[test]
fn revalidate_stops_calls_in_progress() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(2));
    let call = start(&mut p, 1, &status(), at(1));
    // Taking a use does not fail the call in progress.
    assert_eq!(p.gate(agent(1)).revalidate(&call, at(2)), Ok(()));
    // Another identity's gate does not know the call.
    assert_eq!(
        p.gate(agent(2)).revalidate(&call, at(2)),
        Err(ReasonCode::CallUnknown)
    );
    p.revoke_grant(g).unwrap();
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(2)),
        Err(ReasonCode::GrantRevoked)
    );
    finish(&mut p, 1, call);
}

#[test]
fn revalidate_after_the_last_use_and_at_expiry() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::VaultStatus,
        Constraints::new(at(100)).with_max_uses(1),
    );
    let call = start(&mut p, 1, &status(), at(1));
    assert_eq!(p.gate(agent(1)).revalidate(&call, at(99)), Ok(()));
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(100)),
        Err(ReasonCode::GrantExpired)
    );
    finish(&mut p, 1, call);
}

#[test]
fn revalidate_fails_for_a_revoked_identity() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    let call = start(&mut p, 1, &status(), at(1));
    p.revoke_identity(&agent(1)).unwrap();
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(2)),
        Err(ReasonCode::IdentityRevoked)
    );
    finish(&mut p, 1, call);
}

#[test]
fn a_kill_switch_toggle_interrupts_calls_in_progress() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    let call = start(&mut p, 1, &status(), at(1));
    p.set_kill_switch(true);
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(2)),
        Err(ReasonCode::KillSwitchEngaged)
    );
    p.set_kill_switch(false);
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(2)),
        Err(ReasonCode::CallInterrupted)
    );
    // New calls after the toggle are fine.
    let fresh = start(&mut p, 1, &status(), at(3));
    assert_eq!(p.gate(agent(1)).revalidate(&fresh, at(3)), Ok(()));
    finish(&mut p, 1, fresh);
    finish(&mut p, 1, call);
}

#[test]
fn a_finished_call_cannot_be_revalidated() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    let call = start(&mut p, 1, &status(), at(1));
    let other = start(&mut p, 1, &status(), at(1));
    finish(&mut p, 1, other);
    assert_eq!(p.gate(agent(1)).revalidate(&call, at(1)), Ok(()));
    finish(&mut p, 1, call);
    assert_eq!(p.in_flight(&agent(1)), 0);
}

#[test]
fn a_clock_that_moves_back_revives_nothing() {
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::VaultStatus,
        Constraints::new(at(10_000)),
    );
    assert_eq!(
        check(&mut p, 1, &status(), at(20_000)),
        Deny(ReasonCode::GrantExpired)
    );
    assert_eq!(
        check(&mut p, 1, &status(), at(9_000)),
        Deny(ReasonCode::GrantExpired)
    );

    // An approval seen expired stays expired.
    let mut p = policy();
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let trash = req(Capability::EntriesTrash)
        .with_entry(existing("r"))
        .with_approval_context(context(1));
    let id = pending(&mut p, 1, &trash, at(0));
    p.approve(id, &digest(1), at(1)).unwrap();
    assert!(p.approve(id, &digest(1), at(400_000)).is_err());
    assert!(!matches!(check(&mut p, 1, &trash, at(299_000)), Allow(_)));

    // Rate capacity is not freed by a clock excursion.
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    for _ in 0..60 {
        assert!(matches!(check(&mut p, 1, &status(), at(1_000)), Allow(_)));
    }
    assert!(matches!(check(&mut p, 1, &status(), at(61_000)), Allow(_)));
    // Going back to 1 001 reads as 61 000: exactly 59 more calls fit in that
    // window, not the 60 an earlier clock would have allowed.
    let mut extra = 0;
    while matches!(check(&mut p, 1, &status(), at(1_001)), Allow(_)) {
        extra += 1;
    }
    assert_eq!(extra, 59);
}

#[test]
fn a_clock_that_jumps_ahead_and_returns_stays_closed_until_reset() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(
        &mut p,
        1,
        Capability::EntriesTrash,
        hour().requiring_approval(),
    );
    let trash = req(Capability::EntriesTrash)
        .with_entry(existing("r"))
        .with_approval_context(context(1));
    let id = pending(&mut p, 1, &trash, at(1));
    p.approve(id, &digest(1), at(1)).unwrap();
    let call = start(&mut p, 1, &status(), at(2));

    let far = at(0).saturating_add(std::time::Duration::from_secs(365 * 24 * 3600));
    assert_eq!(
        check(&mut p, 1, &status(), far),
        Deny(ReasonCode::GrantExpired)
    );
    // Back to the real time: still closed, and new grants are refused.
    assert_eq!(
        check(&mut p, 1, &status(), at(3)),
        Deny(ReasonCode::GrantExpired)
    );
    assert!(
        p.add_grant(agent(1), Capability::VaultStatus, hour(), at(3))
            .is_err()
    );
    assert_eq!(p.clock(), far);

    // The administrator confirms the time and recovers.
    p.reset_clock(at(3));
    assert_eq!(p.clock(), at(3));
    assert_eq!(p.approvals().count(), 0, "approvals are voided");
    // The excursion ended the call's lease, so the reset cannot revive it.
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(3)),
        Err(ReasonCode::CallExpired)
    );
    finish(&mut p, 1, call);
    assert_eq!(check(&mut p, 1, &status(), at(4)), Allow(g));
    assert!(matches!(check(&mut p, 1, &trash, at(4)), Approval(_)));
}

#[test]
fn the_clock_never_reads_behind_its_high_water_mark() {
    let mut p = policy();
    assert_eq!(p.clock(), Timestamp::EPOCH);
    p.prune(at(50));
    assert_eq!(p.clock(), at(50));
    p.prune(at(10));
    assert_eq!(p.clock(), at(50));
}

#[test]
fn a_lease_ends_exactly_at_the_call_timeout() {
    let mut p = policy_with(Limits {
        max_concurrent_calls: 1,
        ..Limits::default()
    });
    grant(&mut p, 1, Capability::VaultStatus, hour());
    let call = start(&mut p, 1, &status(), at(1));
    assert_eq!(p.gate(agent(1)).revalidate(&call, at(10_000)), Ok(()));
    assert_eq!(
        check(&mut p, 1, &status(), at(10_000)),
        Deny(ReasonCode::ConcurrencyLimit)
    );
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(10_001)),
        Err(ReasonCode::CallExpired)
    );
    assert_eq!(p.in_flight(&agent(1)), 0);
    // The freed slot goes to a new call; the old one can never continue.
    let next = start(&mut p, 1, &status(), at(10_001));
    assert_eq!(
        p.gate(agent(1)).revalidate(&call, at(10_001)),
        Err(ReasonCode::CallExpired),
        "also after the record is gone"
    );
    // Finishing the old call does not release the new call's slot.
    finish(&mut p, 1, call);
    assert_eq!(p.in_flight(&agent(1)), 1);
    finish(&mut p, 1, next);
}

#[test]
fn a_clock_reset_bounds_leases_from_the_false_future() {
    let mut p = policy();
    p.add_grant(
        agent(1),
        Capability::VaultStatus,
        Constraints::new(at(2_000_000)),
        at(0),
    )
    .unwrap();
    // Started while the clock ran 1,000 seconds ahead.
    let call = start(&mut p, 1, &status(), at(1_000_000));
    p.reset_clock(at(5));
    assert_eq!(p.in_flight(&agent(1)), 1, "its current step may still run");
    p.prune(at(10_004));
    assert_eq!(p.in_flight(&agent(1)), 1);
    p.prune(at(10_005));
    assert_eq!(p.in_flight(&agent(1)), 0);
    finish(&mut p, 1, call);
}
