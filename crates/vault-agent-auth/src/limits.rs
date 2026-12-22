use std::fmt;
use std::time::Duration;

use crate::decision::ReasonCode;

/// Default maximum calls in progress per identity.
pub const DEFAULT_MAX_CONCURRENT_CALLS: u32 = 4;
/// Default maximum calls per rate window per identity.
pub const DEFAULT_MAX_CALLS_PER_WINDOW: u32 = 60;
/// Default rate window.
pub const DEFAULT_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Default per-call timeout, which is also how long a call's lease lasts.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Default cap on items in one result.
pub const MAX_RESULT_ITEMS: usize = 100;
/// Default cap on the serialized size of one result, in bytes (64 KiB).
pub const MAX_RESULT_BYTES: usize = 64 * 1024;
/// Default lifetime of a pending or approved approval.
pub const DEFAULT_APPROVAL_TTL: Duration = Duration::from_secs(5 * 60);
/// Default longest lifetime a grant may have.
pub const DEFAULT_MAX_GRANT_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);
/// Default maximum unresolved approvals per identity.
pub const DEFAULT_MAX_PENDING_APPROVALS: u32 = 16;

/// Per-identity limits and policy settings.
///
/// # Rate limit
///
/// The rate limit is a sliding log over the window `(now - rate_window, now]`,
/// where `now` is the policy's clock (see [`Policy`](crate::Policy) on time).
/// Every decision for a known, current identity that passes the kill-switch,
/// concurrency, and rate checks records its time, whatever the outcome after
/// that: allowed, approval required, or denied by a grant or constraint. So an
/// agent cannot probe its grants faster than the rate limit. A denial by the
/// concurrency or rate check itself is not recorded, so the log of one
/// identity never holds more than `max_calls_per_window` entries. A call at
/// time `t` stops counting at exactly `t + rate_window`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Maximum calls in progress per identity.
    pub max_concurrent_calls: u32,
    /// Maximum calls per rate window per identity.
    pub max_calls_per_window: u32,
    /// The rate window.
    pub rate_window: Duration,
    /// Per-call timeout. The server stops a call that reaches it; the engine
    /// ends the call's lease then, which frees its concurrency slot and makes
    /// [`AgentGate::revalidate`](crate::AgentGate::revalidate) fail.
    pub call_timeout: Duration,
    /// Maximum items in one result.
    pub max_result_items: usize,
    /// Maximum serialized result size, in bytes.
    pub max_result_bytes: usize,
    /// How long a pending approval, and the approval that answers it, stays
    /// valid, counted from the request.
    pub approval_ttl: Duration,
    /// Longest lifetime a grant may have, counted from when it is added.
    pub max_grant_lifetime: Duration,
    /// Maximum unexpired approval records (pending, approved but unused, or
    /// denied) per identity. Bounds how many requests an agent can put in
    /// front of the user.
    pub max_pending_approvals: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_concurrent_calls: DEFAULT_MAX_CONCURRENT_CALLS,
            max_calls_per_window: DEFAULT_MAX_CALLS_PER_WINDOW,
            rate_window: DEFAULT_RATE_WINDOW,
            call_timeout: DEFAULT_CALL_TIMEOUT,
            max_result_items: MAX_RESULT_ITEMS,
            max_result_bytes: MAX_RESULT_BYTES,
            approval_ttl: DEFAULT_APPROVAL_TTL,
            max_grant_lifetime: DEFAULT_MAX_GRANT_LIFETIME,
            max_pending_approvals: DEFAULT_MAX_PENDING_APPROVALS,
        }
    }
}

/// A [`Limits`] value is unusable. Every limit must be non-zero, and the rate
/// window, approval lifetime, and grant lifetime must be at least one
/// millisecond, the engine's time resolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitError {
    /// A count or size limit is zero.
    ZeroLimit,
    /// A duration is shorter than one millisecond.
    DurationTooShort,
}

impl fmt::Display for LimitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ZeroLimit => "limits must be non-zero",
            Self::DurationTooShort => "durations must be at least one millisecond",
        })
    }
}

impl std::error::Error for LimitError {}

impl Limits {
    /// Checks that the limits are usable.
    ///
    /// # Errors
    ///
    /// Returns a [`LimitError`] if a limit is zero or a duration is shorter
    /// than one millisecond.
    pub fn validate(&self) -> Result<(), LimitError> {
        if self.max_concurrent_calls == 0
            || self.max_calls_per_window == 0
            || self.max_result_items == 0
            || self.max_result_bytes == 0
            || self.max_pending_approvals == 0
        {
            return Err(LimitError::ZeroLimit);
        }
        let one = Duration::from_millis(1);
        if self.rate_window < one
            || self.call_timeout < one
            || self.approval_ttl < one
            || self.max_grant_lifetime < one
        {
            return Err(LimitError::DurationTooShort);
        }
        Ok(())
    }

    /// Checks a finished result against the item and size caps. The server
    /// calls this after the operation and before sending, because the size of
    /// a result is unknown when the call is decided.
    ///
    /// # Errors
    ///
    /// Returns the cap that was exceeded; items are checked first.
    pub const fn check_result(
        &self,
        items: usize,
        bytes: usize,
    ) -> Result<(), ResultLimitExceeded> {
        if items > self.max_result_items {
            Err(ResultLimitExceeded::TooManyItems)
        } else if bytes > self.max_result_bytes {
            Err(ResultLimitExceeded::TooLarge)
        } else {
            Ok(())
        }
    }
}

/// A result exceeded a cap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResultLimitExceeded {
    /// More items than the item cap.
    TooManyItems,
    /// More serialized bytes than the size cap.
    TooLarge,
}

impl ResultLimitExceeded {
    /// The reason code for the audit log.
    #[must_use]
    pub const fn reason_code(self) -> ReasonCode {
        match self {
            Self::TooManyItems => ReasonCode::ResultTooManyItems,
            Self::TooLarge => ReasonCode::ResultTooLarge,
        }
    }
}

impl fmt::Display for ResultLimitExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason_code().mcp_error_code())
    }
}

impl std::error::Error for ResultLimitExceeded {}

/// Checks a result against the default caps, [`MAX_RESULT_ITEMS`] and
/// [`MAX_RESULT_BYTES`]. A value equal to a cap is allowed.
///
/// # Errors
///
/// Returns the cap that was exceeded; items are checked first.
pub const fn check_result_size(items: usize, bytes: usize) -> Result<(), ResultLimitExceeded> {
    if items > MAX_RESULT_ITEMS {
        Err(ResultLimitExceeded::TooManyItems)
    } else if bytes > MAX_RESULT_BYTES {
        Err(ResultLimitExceeded::TooLarge)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_match_the_specification() {
        let limits = Limits::default();
        assert_eq!(limits.max_concurrent_calls, 4);
        assert_eq!(limits.max_calls_per_window, 60);
        assert_eq!(limits.rate_window, Duration::from_secs(60));
        assert_eq!(limits.call_timeout, Duration::from_secs(10));
        assert_eq!(limits.max_result_items, 100);
        assert_eq!(limits.max_result_bytes, 65_536);
        assert_eq!(limits.approval_ttl, Duration::from_secs(300));
        assert_eq!(limits.max_grant_lifetime, Duration::from_secs(86_400));
        assert_eq!(limits.validate(), Ok(()));
    }

    #[test]
    fn invalid_limits_are_rejected() {
        let zero = Limits {
            max_concurrent_calls: 0,
            ..Limits::default()
        };
        assert_eq!(zero.validate(), Err(LimitError::ZeroLimit));
        let short = Limits {
            rate_window: Duration::from_micros(999),
            ..Limits::default()
        };
        assert_eq!(short.validate(), Err(LimitError::DurationTooShort));
    }

    #[test]
    fn result_caps_are_inclusive() {
        assert_eq!(check_result_size(100, 65_536), Ok(()));
        assert_eq!(
            check_result_size(101, 0),
            Err(ResultLimitExceeded::TooManyItems)
        );
        assert_eq!(
            check_result_size(0, 65_537),
            Err(ResultLimitExceeded::TooLarge)
        );
        let limits = Limits {
            max_result_items: 2,
            max_result_bytes: 10,
            ..Limits::default()
        };
        assert_eq!(limits.check_result(2, 10), Ok(()));
        assert_eq!(
            limits.check_result(3, 10),
            Err(ResultLimitExceeded::TooManyItems)
        );
        assert_eq!(
            limits
                .check_result(2, 11)
                .map_err(ResultLimitExceeded::reason_code),
            Err(ReasonCode::ResultTooLarge)
        );
    }
}
