//! Concurrency and rate limits at their boundaries, call tokens, probing
//! bounds, and atomic use counting.

mod common;

use std::time::Duration;

use common::*;
use vault_agent_auth::{
    Capability, Decision, LimitError, Limits, Policy, ReasonCode, Request, Timestamp,
    check_result_size,
};

fn status() -> Request {
    req(Capability::VaultStatus)
}

#[test]
fn concurrency_is_capped_per_identity_and_released_by_finish_call() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(&mut p, 2, Capability::VaultStatus, hour());
    let mut calls: Vec<_> = (0..4).map(|_| start(&mut p, 1, &status(), at(1))).collect();
    assert_eq!(p.in_flight(&agent(1)), 4);
    assert_eq!(
        check(&mut p, 1, &status(), at(1)),
        Deny(ReasonCode::ConcurrencyLimit)
    );
    assert!(matches!(check(&mut p, 2, &status(), at(1)), Allow(_)));
    finish(&mut p, 1, calls.pop().unwrap());
    assert!(matches!(check(&mut p, 1, &status(), at(2)), Allow(_)));
    for call in calls {
        finish(&mut p, 1, call);
    }
    assert_eq!(p.in_flight(&agent(1)), 0);
}

#[test]
fn a_token_releases_only_its_own_call() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(&mut p, 2, Capability::VaultStatus, hour());
    let mine = start(&mut p, 1, &status(), at(1));
    let _other = start(&mut p, 1, &status(), at(1));
    let theirs = start(&mut p, 2, &status(), at(1));
    // Finishing agent 2's token through agent 1's gate releases nothing.
    finish(&mut p, 1, theirs);
    assert_eq!(p.in_flight(&agent(1)), 2);
    assert_eq!(p.in_flight(&agent(2)), 1);
    finish(&mut p, 1, mine);
    assert_eq!(p.in_flight(&agent(1)), 1);
}

#[test]
fn a_token_from_another_instance_matches_nothing() {
    let mk = |n: u8| {
        let mut p = Policy::new(Limits::default(), false, instance(n)).unwrap();
        p.add_identity(identity(1, None)).unwrap();
        grant(&mut p, 1, Capability::VaultStatus, hour());
        p
    };
    let mut a = mk(1);
    let mut b = mk(2);
    let from_a = start(&mut a, 1, &status(), at(1));
    let _from_b = start(&mut b, 1, &status(), at(1));
    assert_eq!(from_a.seq(), 1);
    assert_eq!(
        b.gate(agent(1)).revalidate(&from_a, at(2)),
        Err(ReasonCode::CallUnknown)
    );
    finish(&mut b, 1, from_a);
    assert_eq!(b.in_flight(&agent(1)), 1);
}

#[test]
fn a_limit_denial_changes_no_state() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(10));
    let calls: Vec<_> = (0..4).map(|_| start(&mut p, 1, &status(), at(1))).collect();
    for _ in 0..5 {
        assert_eq!(
            check(&mut p, 1, &status(), at(1)),
            Deny(ReasonCode::ConcurrencyLimit)
        );
    }
    assert_eq!(p.grant(g).unwrap().uses(), 4);
    assert_eq!(p.in_flight(&agent(1)), 4);
    assert_eq!(p.export_state().rate_logs[0].1.len(), 4);
    for call in calls {
        finish(&mut p, 1, call);
    }
}

#[test]
fn the_last_use_goes_to_exactly_one_of_two_parallel_calls() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(1));
    let first = decide(&mut p, 1, &status(), at(1));
    assert_eq!(first.grant(), Some(g));
    assert_eq!(
        check(&mut p, 1, &status(), at(1)),
        Deny(ReasonCode::UsesExhausted)
    );
    finish(&mut p, 1, first.into_call().unwrap());
}

#[test]
fn the_rate_window_is_sliding_and_exact() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    for second in 0..60u64 {
        assert!(matches!(
            check(&mut p, 1, &status(), at(second * 1_000)),
            Allow(_)
        ));
    }
    assert_eq!(
        check(&mut p, 1, &status(), at(59_999)),
        Deny(ReasonCode::RateLimit)
    );
    assert!(matches!(check(&mut p, 1, &status(), at(60_000)), Allow(_)));
    assert_eq!(
        check(&mut p, 1, &status(), at(60_999)),
        Deny(ReasonCode::RateLimit)
    );
    assert!(matches!(check(&mut p, 1, &status(), at(61_000)), Allow(_)));
}

#[test]
fn probing_denials_take_rate_slots_but_limit_denials_do_not() {
    let limits = Limits {
        max_calls_per_window: 5,
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    grant(
        &mut p,
        1,
        Capability::EntriesInspect,
        hour().with_tags([tag("work")]),
    );
    let home = req(Capability::EntriesInspect).with_entry(existing("b").with_tags([tag("home")]));
    let work = req(Capability::EntriesInspect).with_entry(existing("a").with_tags([tag("work")]));
    for _ in 0..5 {
        assert_eq!(
            check(&mut p, 1, &home, at(1)),
            Deny(ReasonCode::TagNotAllowed)
        );
    }
    // Probing is bounded, and limit errors no longer reveal which probe
    // would have matched.
    let a = check(&mut p, 1, &work, at(1));
    let b = check(&mut p, 1, &home, at(1));
    assert_eq!(a, Deny(ReasonCode::RateLimit));
    assert_eq!(b, Deny(ReasonCode::RateLimit));
    assert_eq!(ReasonCode::RateLimit.mcp_error_code(), "limit_exceeded");
    // The 100 rate denials were not recorded: the log stays at the limit.
    for _ in 0..100 {
        let _ = check(&mut p, 1, &home, at(2));
    }
    assert_eq!(p.export_state().rate_logs[0].1.len(), 5);
    assert!(matches!(check(&mut p, 1, &work, at(60_001)), Allow(_)));
}

#[test]
fn unknown_and_disabled_identities_take_no_rate_slot() {
    let limits = Limits {
        max_calls_per_window: 1,
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    grant(&mut p, 1, Capability::VaultStatus, hour());
    p.set_kill_switch(true);
    for _ in 0..3 {
        assert_eq!(
            check(&mut p, 1, &status(), at(1)),
            Deny(ReasonCode::KillSwitchEngaged)
        );
    }
    p.set_kill_switch(false);
    assert!(matches!(check(&mut p, 1, &status(), at(1)), Allow(_)));
}

#[test]
fn rate_limits_are_per_identity_and_configurable() {
    let limits = Limits {
        max_calls_per_window: 1,
        rate_window: Duration::from_millis(10),
        max_concurrent_calls: 1,
        ..Limits::default()
    };
    let mut p = policy_with(limits);
    grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(&mut p, 2, Capability::VaultStatus, hour());
    let call = start(&mut p, 1, &status(), at(0));
    assert_eq!(
        check(&mut p, 1, &status(), at(0)),
        Deny(ReasonCode::ConcurrencyLimit),
        "concurrency is checked before rate"
    );
    finish(&mut p, 1, call);
    assert_eq!(
        check(&mut p, 1, &status(), at(9)),
        Deny(ReasonCode::RateLimit)
    );
    assert!(matches!(check(&mut p, 2, &status(), at(9)), Allow(_)));
    assert!(matches!(check(&mut p, 1, &status(), at(10)), Allow(_)));
}

#[test]
fn limits_are_validated() {
    for limits in [
        Limits {
            max_concurrent_calls: 0,
            ..Limits::default()
        },
        Limits {
            max_calls_per_window: 0,
            ..Limits::default()
        },
        Limits {
            max_result_items: 0,
            ..Limits::default()
        },
        Limits {
            max_result_bytes: 0,
            ..Limits::default()
        },
        Limits {
            max_pending_approvals: 0,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            Policy::new(limits, false, instance(1)).err(),
            Some(LimitError::ZeroLimit)
        );
    }
    for limits in [
        Limits {
            rate_window: Duration::ZERO,
            ..Limits::default()
        },
        Limits {
            call_timeout: Duration::ZERO,
            ..Limits::default()
        },
        Limits {
            approval_ttl: Duration::from_nanos(1),
            ..Limits::default()
        },
        Limits {
            max_grant_lifetime: Duration::ZERO,
            ..Limits::default()
        },
    ] {
        assert_eq!(
            Policy::new(limits, false, instance(1)).err(),
            Some(LimitError::DurationTooShort)
        );
    }
}

#[test]
fn result_caps_and_timeout_are_exposed() {
    let p = empty_with(Limits::default());
    assert_eq!(p.limits().call_timeout, Duration::from_secs(10));
    assert_eq!(p.limits().check_result(100, 64 * 1024), Ok(()));
    assert_eq!(
        p.limits().check_result(101, 1).map_err(|e| e.reason_code()),
        Err(ReasonCode::ResultTooManyItems)
    );
    assert_eq!(
        check_result_size(1, 64 * 1024 + 1).map_err(|e| e.reason_code()),
        Err(ReasonCode::ResultTooLarge)
    );
    assert_eq!(vault_agent_auth::MAX_RESULT_ITEMS, 100);
    assert_eq!(vault_agent_auth::MAX_RESULT_BYTES, 65_536);
    assert_eq!(
        vault_agent_auth::DEFAULT_CALL_TIMEOUT,
        Duration::from_secs(10)
    );
}

#[test]
fn time_at_the_end_of_the_range_does_not_panic() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(
        check(&mut p, 1, &status(), Timestamp::MAX),
        Deny(ReasonCode::GrantExpired)
    );
    assert_eq!(p.clock(), Timestamp::MAX);
    assert_eq!(
        check(&mut p, 1, &status(), Timestamp::EPOCH),
        Deny(ReasonCode::GrantExpired)
    );
    p.prune(Timestamp::MAX);
    let decision = decide(&mut p, 1, &status(), Timestamp::MAX);
    assert!(matches!(decision, Decision::Deny { .. }));
}
