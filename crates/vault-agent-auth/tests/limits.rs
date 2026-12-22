//! Concurrency and rate limits at their boundaries, and atomic use counting.

mod common;

use std::time::Duration;

use common::*;
use vault_agent_auth::{
    Capability, Decision, LimitError, Limits, Policy, ReasonCode, Request, Timestamp,
    check_result_size,
};

fn status(n: u8) -> Request {
    Request::new(agent(n), Capability::VaultStatus)
}

fn deny(reason: ReasonCode) -> Decision {
    Decision::Deny { reason }
}

#[test]
fn concurrency_is_capped_per_identity_and_released_by_finish_call() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(&mut p, 2, Capability::VaultStatus, hour());
    for _ in 0..4 {
        assert_eq!(p.decide(&status(1), at(1)), Decision::Allow { grant: g });
    }
    assert_eq!(p.in_flight(&agent(1)), 4);
    assert_eq!(
        p.decide(&status(1), at(1)),
        deny(ReasonCode::ConcurrencyLimit)
    );
    // Another identity has its own slots.
    assert!(p.decide(&status(2), at(1)).is_allow());
    p.finish_call(&agent(1));
    assert!(p.decide(&status(1), at(2)).is_allow());
    for _ in 0..10 {
        p.finish_call(&agent(1));
    }
    assert_eq!(p.in_flight(&agent(1)), 0, "extra finishes are ignored");
    assert!(p.decide(&status(1), at(3)).is_allow());
}

#[test]
fn a_limit_denial_changes_no_state() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(10));
    for _ in 0..4 {
        assert!(p.decide(&status(1), at(1)).is_allow());
    }
    for _ in 0..5 {
        assert_eq!(
            p.decide(&status(1), at(1)),
            deny(ReasonCode::ConcurrencyLimit)
        );
    }
    assert_eq!(p.grant(g).unwrap().uses(), 4);
    assert_eq!(p.in_flight(&agent(1)), 4);
}

#[test]
fn the_last_use_goes_to_exactly_one_of_two_parallel_calls() {
    let mut p = policy();
    let g = grant(&mut p, 1, Capability::VaultStatus, hour().with_max_uses(1));
    // Two calls decided before either finishes.
    assert_eq!(p.decide(&status(1), at(1)), Decision::Allow { grant: g });
    assert_eq!(p.decide(&status(1), at(1)), deny(ReasonCode::UsesExhausted));
}

#[test]
fn the_rate_window_is_sliding_and_exact() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    // 60 calls spread over the first 59 seconds.
    for second in 0..60u64 {
        assert!(
            p.decide(&status(1), at(second * 1_000)).is_allow(),
            "{second}"
        );
        p.finish_call(&agent(1));
    }
    assert_eq!(
        p.decide(&status(1), at(59_999)),
        deny(ReasonCode::RateLimit)
    );
    // The call at 0 stops counting at exactly 60 000 ms.
    assert!(p.decide(&status(1), at(60_000)).is_allow());
    p.finish_call(&agent(1));
    assert_eq!(
        p.decide(&status(1), at(60_999)),
        deny(ReasonCode::RateLimit)
    );
    assert!(p.decide(&status(1), at(61_000)).is_allow());
}

#[test]
fn a_burst_fills_the_window_and_denials_do_not_count() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    for _ in 0..60 {
        assert!(p.decide(&status(1), at(5)).is_allow());
        p.finish_call(&agent(1));
    }
    for _ in 0..100 {
        assert_eq!(p.decide(&status(1), at(5)), deny(ReasonCode::RateLimit));
    }
    // Denied requests were not recorded, so the window frees at 5 + 60 000.
    assert!(p.decide(&status(1), at(60_005)).is_allow());
}

#[test]
fn turning_the_clock_back_frees_no_capacity() {
    let mut p = policy();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    for _ in 0..60 {
        assert!(p.decide(&status(1), at(120_000)).is_allow());
        p.finish_call(&agent(1));
    }
    assert_eq!(p.decide(&status(1), at(1_000)), deny(ReasonCode::RateLimit));
    p.prune(at(1_000));
    assert_eq!(p.decide(&status(1), at(1_000)), deny(ReasonCode::RateLimit));
    assert!(p.decide(&status(1), at(180_000)).is_allow());
}

#[test]
fn rate_limits_are_per_identity_and_configurable() {
    let limits = Limits {
        max_calls_per_window: 1,
        rate_window: Duration::from_millis(10),
        max_concurrent_calls: 1,
        ..Limits::default()
    };
    let mut p = Policy::new(limits).unwrap();
    p.add_identity(identity(1, None)).unwrap();
    p.add_identity(identity(2, None)).unwrap();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    grant(&mut p, 2, Capability::VaultStatus, hour());
    assert!(p.decide(&status(1), at(0)).is_allow());
    assert_eq!(
        p.decide(&status(1), at(0)),
        deny(ReasonCode::ConcurrencyLimit),
        "concurrency is checked before rate"
    );
    p.finish_call(&agent(1));
    assert_eq!(p.decide(&status(1), at(9)), deny(ReasonCode::RateLimit));
    assert!(p.decide(&status(2), at(9)).is_allow());
    assert!(p.decide(&status(1), at(10)).is_allow());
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
        assert_eq!(Policy::new(limits).err(), Some(LimitError::ZeroLimit));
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
            Policy::new(limits).err(),
            Some(LimitError::DurationTooShort)
        );
    }
}

#[test]
fn result_caps_and_timeout_are_exposed() {
    let p = Policy::default();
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
    let mut p = Policy::default();
    p.add_identity(identity(1, None)).unwrap();
    grant(&mut p, 1, Capability::VaultStatus, hour());
    assert_eq!(
        p.decide(&status(1), Timestamp::MAX),
        deny(ReasonCode::GrantExpired)
    );
    assert_eq!(
        p.decide(&status(1), Timestamp::EPOCH),
        deny(ReasonCode::IdentityNotYetValid)
    );
    p.prune(Timestamp::MAX);
}
