//! The timestamp checks of the DKIM2-Signature fields (draft-09 §14.3, TIM-001 to TIM-004): each
//! `t=` against the verification time, the time the message was accepted over SMTP, from the
//! lowest `i=` up. With time checks off, each check still works out what it found.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::custody::digits;
use super::fields::set::Fields;
use crate::VerificationTime;
use crate::tags::number::Number;

/// The longest that a signature may have been created before the verification time: 14 days
/// (draft-09 §14.3).
const OLDEST: u64 = 14 * 86_400;

/// The furthest that a signature's time may lie after the verification time: one day (draft-09
/// §14.3).
const NEWEST: u64 = 86_400;

/// Why a signature's `t=` fails (draft-09 §14.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stale {
    /// It lies more than 14 days before the verification time.
    Expired,
    /// It lies more than one day after the verification time.
    Future,
}

/// What the check of one signature gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// `t=` lies within the bounds, with time checks on.
    Passed,
    /// `t=` fails, with time checks on.
    Failed(Stale),
    /// Time checks are off, and the check found this, or `None` when `t=` lies within the
    /// bounds (TIM-004).
    Skipped(Option<Stale>),
}

/// The check of one signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stamp {
    /// The signature, a place in [`Fields::signatures`].
    pub(crate) at: usize,
    /// What the check gave.
    pub(crate) outcome: Outcome,
}

/// The checks of every signature against one verification time, from the lowest `i=` up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Timestamps {
    /// The verification time that every check used, which the trace shows (TIM-004).
    pub(crate) time: VerificationTime,
    /// The check of each signature.
    pub(crate) stamps: Vec<Stamp>,
}

/// The signature whose `t=` decides the result, with what its check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Failure {
    /// The signature, a place in [`Fields::signatures`].
    pub(crate) at: usize,
    /// What its check found.
    pub(crate) stale: Stale,
}

/// Checks the `t=` of each signature of `fields` against `time`, with time checks `on` or off.
pub(crate) fn check(fields: &Fields, time: VerificationTime, on: bool) -> Timestamps {
    let now = time.unix_seconds();
    let mut stamps = Vec::with_capacity(fields.signature_order.len());
    // signature_order holds a place of fields.signatures for each signature, so the lookup
    // always finds one, as it does in the chain of custody.
    for &at in &fields.signature_order {
        let Some(placed) = fields.signatures.get(at) else {
            continue;
        };
        let outcome = match (on, stale(placed.field.timestamp.value, now)) {
            (true, None) => Outcome::Passed,
            (true, Some(found)) => Outcome::Failed(found),
            (false, found) => Outcome::Skipped(found),
        };
        stamps.push(Stamp { at, outcome });
    }
    Timestamps { time, stamps }
}

/// What the check of the time `signed` finds at `now`. Both bounds are included (draft-09
/// §14.3), and a time too large for 64 bits lies more than a day in the future (HDR-013).
fn stale(signed: Number, now: u64) -> Option<Stale> {
    let Number::Finite(signed) = signed else {
        return Some(Stale::Future);
    };
    match (now.checked_sub(signed), signed.checked_sub(now)) {
        (Some(age), _) if age > OLDEST => Some(Stale::Expired),
        (_, Some(ahead)) if ahead > NEWEST => Some(Stale::Future),
        _ => None,
    }
}

impl Timestamps {
    /// The lowest `i=` whose check failed. With time checks off, no check fails (TIM-002).
    pub(crate) fn failure(&self) -> Option<Failure> {
        for stamp in &self.stamps {
            if let Outcome::Failed(stale) = stamp.outcome {
                return Some(Failure {
                    at: stamp.at,
                    stale,
                });
            }
        }
        None
    }
}

impl Failure {
    /// The string of draft-09 §14.3, with the `i=` digits as the header section `raw` writes
    /// them (ADR 0080), or `None` when `raw` doesn't hold them.
    pub(crate) fn draft_text(&self, raw: &[u8], fields: &Fields) -> Option<String> {
        let digits = digits(raw, fields, self.at)?;
        let problem = match self.stale {
            Stale::Expired => "signature expired",
            Stale::Future => "signature is from the future",
        };
        Some(format!("FAIL: DKIM2-Signature i={digits} {problem}"))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{Outcome, Stale, Stamp, check};
    use crate::dkim2::fields::set::{Fields, read};
    use crate::header::section::split;
    use crate::{Limits, VerificationTime};

    /// The verification time of the scenarios.
    const NOW: u64 = 1_700_000_000;

    /// A header section with DKIM2-Signature fields with the `i=` and `t=` of `signatures`, from
    /// the top.
    pub(crate) fn header(signatures: &[(&str, &str)]) -> String {
        let mut raw = String::from("From: a@void.test\r\n");
        raw.push_str("Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n");
        for (sequence, timestamp) in signatures {
            raw.push_str("DKIM2-Signature: i=");
            raw.push_str(sequence);
            raw.push_str("; m=1; t=");
            raw.push_str(timestamp);
            raw.push_str("; s=one:rsa-sha256:AAAA; d=void.test; mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==");
            raw.push_str("\r\n");
        }
        raw
    }

    /// The DKIM2 fields of the header section `raw`, which must be valid.
    fn fields(raw: &str) -> Fields {
        let bytes = raw.as_bytes();
        read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap()
    }

    /// The string of the timestamp checks of `signatures` at `NOW`, with time checks on, or
    /// `None` when none fails.
    fn text(signatures: &[(&str, &str)]) -> Option<String> {
        let raw = header(signatures);
        let fields = fields(&raw);
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        let failure = check(&fields, time, true).failure()?;
        Some(failure.draft_text(raw.as_bytes(), &fields).unwrap())
    }

    /// `FAIL: DKIM2-Signature i=<sequence> <problem>`.
    fn fail(sequence: &str, problem: &str) -> Option<String> {
        Some(format!("FAIL: DKIM2-Signature i={sequence} {problem}"))
    }

    /// DV2-021, HDR-013, draft-09 §14.3: the bounds of `t=`.
    #[test]
    fn dv2_021_the_bounds() {
        assert_eq!(text(&[("1", "1698790400")]), None);
        let expired = fail("1", "signature expired");
        assert_eq!(text(&[("1", "1698790399")]), expired);
        assert_eq!(text(&[("1", "1700086400")]), None);
        let future = fail("1", "signature is from the future");
        assert_eq!(text(&[("1", "1700086401")]), future);
        let digits = "9".repeat(25);
        assert_eq!(text(&[("1", &digits)]), future);
    }

    /// DV2-022, draft-09 §14.3, ADR 0080: the lowest `i=` that fails, by its digits as written.
    #[test]
    fn dv2_022_the_lowest_i() {
        let signatures = [("2", "1698790399"), ("01", "1700086401")];
        let expected = fail("01", "signature is from the future");
        assert_eq!(text(&signatures), expected);
    }

    /// DV2-023, TIM-001, TIM-002, TIM-004, draft-09 §14.3: time checks off.
    #[test]
    fn dv2_023_time_checks_off() {
        let raw = header(&[
            ("3", "1700000000"),
            ("2", "1698790399"),
            ("01", "1700086401"),
        ]);
        let fields = fields(&raw);
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        let checked = check(&fields, time, false);
        assert_eq!(checked.failure(), None);
        let expected = [
            Stamp {
                at: 2,
                outcome: Outcome::Skipped(Some(Stale::Future)),
            },
            Stamp {
                at: 1,
                outcome: Outcome::Skipped(Some(Stale::Expired)),
            },
            Stamp {
                at: 0,
                outcome: Outcome::Skipped(None),
            },
        ];
        assert_eq!(checked.stamps, expected);
    }
}
