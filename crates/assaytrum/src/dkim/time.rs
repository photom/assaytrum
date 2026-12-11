//! The time checks of a DKIM-Signature field against the verification time (RFC 6376 §3.5,
//! TIM-001 to TIM-004): whether `x=` has passed, and whether `t=` is in the future. Both run,
//! and with time checks off each still works out what it would have said. They can't both fail,
//! since the field checks hold `x=` later than `t=`.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM evaluation comes later")
)]

use core::ops::Range;

use super::field::Field;
use crate::tags::number::Number;
use crate::{DkimFieldCheck, VerificationTime};

/// What a time check gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeOutcome {
    /// The check passed.
    Passed,
    /// The check failed, with time checks on.
    Permfail,
    /// Time checks are off, and the check would have given this (TIM-004).
    Skipped(Would),
}

/// What a skipped time check would have given.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Would {
    /// It would have passed.
    Passed,
    /// It would have failed.
    Permfail,
}

/// One time check, with the digits it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TimeCheck {
    /// The digits of the tag, as a range of the field value, which the trace shows as written.
    pub(crate) written: Range<usize>,
    /// What the check gave.
    pub(crate) outcome: TimeOutcome,
}

/// The time checks of one field against one verification time: each is `None` when the field
/// has no such tag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TimeChecks {
    /// The verification time that both checks used.
    pub(crate) time: VerificationTime,
    /// `x=` against the verification time.
    pub(crate) expiration: Option<TimeCheck>,
    /// `t=` against the verification time.
    pub(crate) timestamp: Option<TimeCheck>,
}

impl TimeChecks {
    /// The check that gives the signature its reason, if one failed.
    pub(crate) fn failure(&self) -> Option<DkimFieldCheck> {
        if let Some(check) = &self.expiration
            && check.outcome == TimeOutcome::Permfail
        {
            return Some(DkimFieldCheck::Expired);
        }
        if let Some(check) = &self.timestamp
            && check.outcome == TimeOutcome::Permfail
        {
            return Some(DkimFieldCheck::FutureTimestamp);
        }
        None
    }
}

/// Runs both time checks of `field` against `time`, with time checks `on` or off (TIM-002).
pub(crate) fn check_times(field: &Field, time: VerificationTime, on: bool) -> TimeChecks {
    let now = time.unix_seconds();
    let expiration = match &field.expiration {
        // RFC 6376 §3.5: invalid "if the verification time at the Verifier is past the
        // expiration date". An infinite x= never passes (HDR-013).
        Some(expiration) => Some(TimeCheck {
            written: expiration.written.clone(),
            outcome: outcome(passed(expiration.value, now), on),
        }),
        None => None,
    };
    let timestamp = match &field.timestamp {
        // RFC 6376 §3.5: a timestamp in the future. An infinite t= always is (HDR-013).
        Some(timestamp) => Some(TimeCheck {
            written: timestamp.written.clone(),
            outcome: outcome(future(timestamp.value, now), on),
        }),
        None => None,
    };
    TimeChecks {
        time,
        expiration,
        timestamp,
    }
}

/// Whether the expiration `x` has passed at `now`.
fn passed(x: Number, now: u64) -> bool {
    match x {
        Number::Finite(x) => now > x,
        Number::Infinite => false,
    }
}

/// Whether the timestamp `signed` lies after `now`.
fn future(signed: Number, now: u64) -> bool {
    match signed {
        Number::Finite(signed) => signed > now,
        Number::Infinite => true,
    }
}

/// The outcome of a check that `fails` or not, with time checks `on` or off (TIM-004).
fn outcome(fails: bool, on: bool) -> TimeOutcome {
    match (on, fails) {
        (true, true) => TimeOutcome::Permfail,
        (true, false) => TimeOutcome::Passed,
        (false, true) => TimeOutcome::Skipped(Would::Permfail),
        (false, false) => TimeOutcome::Skipped(Would::Passed),
    }
}

#[cfg(test)]
mod tests {
    use super::{TimeCheck, TimeChecks, TimeOutcome, Would, check_times};
    use crate::dkim::field::{Field, check_field};
    use crate::dkim::values::decode_values;
    use crate::tags::{Grammar, TagList};
    use crate::{DkimFieldCheck, VerificationTime};

    /// The tags of a field that passes every field check.
    const BASE: &str = "v=1; a=rsa-sha256; d=void.test; s=sel; h=from; bh=YWJj; b=YWJj";

    /// The verification time of the rows.
    const NOW: u64 = 1_700_000_000;

    /// `BASE` with `times`, checked.
    fn field(times: &str) -> Field {
        let text = format!("{BASE}; {times}");
        let list = TagList::parse(text.as_bytes(), Grammar::Dkim).unwrap();
        let values = decode_values(text.as_bytes(), &list, Grammar::Dkim).unwrap();
        check_field(text.as_bytes(), values).unwrap()
    }

    /// The outcome of `check`, if there is one.
    fn of(check: &Option<TimeCheck>) -> Option<TimeOutcome> {
        match check {
            Some(check) => Some(check.outcome),
            None => None,
        }
    }

    /// The time checks of `BASE` with `times` at `NOW`.
    fn checks(times: &str, on: bool) -> TimeChecks {
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        check_times(&field(times), time, on)
    }

    /// RFC 6376 §3.5, TIM-002: `x=` has passed when the verification time is later, and `t=` is
    /// in the future when it is later than the verification time (VER-015).
    #[test]
    fn ver_015_boundaries() {
        let cases = [
            ("x=1700000000", Some(TimeOutcome::Passed), None),
            ("x=1699999999", Some(TimeOutcome::Permfail), None),
            ("t=1700000000", None, Some(TimeOutcome::Passed)),
            ("t=1700000001", None, Some(TimeOutcome::Permfail)),
        ];
        for (times, expiration, timestamp) in cases {
            let found = checks(times, true);
            assert_eq!(of(&found.expiration), expiration, "{times}");
            assert_eq!(of(&found.timestamp), timestamp, "{times}");
        }
        assert_eq!(
            checks("x=1699999999", true).failure(),
            Some(DkimFieldCheck::Expired)
        );
        assert_eq!(
            checks("t=1700000001", true).failure(),
            Some(DkimFieldCheck::FutureTimestamp)
        );
        assert_eq!(checks("t=1; x=1700000000", true).failure(), None);
    }

    /// HDR-013, TIM-004: an infinite `x=` never passes and an infinite `t=` is always in the
    /// future. With time checks off, each check says what it would have given (VER-016,
    /// STEP-101, STEP-103).
    #[test]
    fn ver_016_infinite_and_skipped() {
        let found = checks("x=17000000000000", true);
        assert_eq!(of(&found.expiration), Some(TimeOutcome::Passed));
        let found = checks("t=17000000000000", true);
        assert_eq!(of(&found.timestamp), Some(TimeOutcome::Permfail));
        let found = checks("t=17000000000000", false);
        assert_eq!(
            of(&found.timestamp),
            Some(TimeOutcome::Skipped(Would::Permfail))
        );
        assert_eq!(found.failure(), None);
        let found = checks("t=1; x=1699913600", false);
        assert_eq!(
            of(&found.expiration),
            Some(TimeOutcome::Skipped(Would::Permfail))
        );
        assert_eq!(
            of(&found.timestamp),
            Some(TimeOutcome::Skipped(Would::Passed))
        );
        assert_eq!(found.failure(), None);
    }

    /// TIM-002, TIM-003, TIM-004: both checks run, so a failed expiration comes with a timestamp
    /// that passed, since `x=` is later than `t=` (VER-017).
    #[test]
    fn ver_017_both_run() {
        let found = checks("t=1699999998; x=1699999999", true);
        assert_eq!(of(&found.expiration), Some(TimeOutcome::Permfail));
        assert_eq!(of(&found.timestamp), Some(TimeOutcome::Passed));
        assert_eq!(found.failure(), Some(DkimFieldCheck::Expired));
    }
}
