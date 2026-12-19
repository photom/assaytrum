//! The trace steps of draft-09 §14.3: `dkim2.timestamps`, and a `dkim2.timestamp` for each
//! DKIM2-Signature field from the lowest `i=` up (TRC-002, TIM-004).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::codes::{Dkim2Code, SLOT, keyword, sender_data, step};
use super::fields::set::Fields;
use super::timestamps::{Failure, Outcome, Stale, Stamp, Timestamps};
use crate::Value;
use crate::trace::recorder::Recorder;

/// `dkim2.timestamps`, child 2 of `dkim2.verify`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim2-tree)).
pub(crate) const TIMESTAMPS: u64 = 2;

/// The cite of both steps.
const CITE: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §14.3"];

/// The failure of `timestamps`, the lowest `i=` whose check failed, with the position of its
/// `dkim2.timestamp`, numbered as `record_timestamps` numbers it. With time checks off, no check
/// fails (TIM-002).
pub(crate) fn failed_stamp(timestamps: &Timestamps) -> Option<(Failure, Vec<u64>)> {
    let mut child = 0;
    for stamp in &timestamps.stamps {
        child += 1;
        if let Outcome::Failed(stale) = stamp.outcome {
            let failure = Failure {
                at: stamp.at,
                stale,
            };
            return Some((failure, vec![SLOT, TIMESTAMPS, child]));
        }
    }
    None
}

/// Records `dkim2.timestamps` for `timestamps`, the checks of the signatures of `fields`, which
/// the header section `raw` holds, and a `dkim2.timestamp` for each signature, whichever one
/// decides. The children go by `i=`, as the checks ran.
pub(crate) fn record_timestamps(
    recorder: &mut Recorder,
    raw: &[u8],
    fields: &Fields,
    timestamps: &Timestamps,
) {
    if !recorder.records() {
        return;
    }
    let failure = timestamps.failure();
    let mut params = vec![("time", Value::Count(timestamps.time.unix_seconds()))];
    let mut skipped = false;
    let mut child = 0;
    for stamp in &timestamps.stamps {
        child += 1;
        let decided = matches!(failure, Some(Failure { at, .. }) if at == stamp.at);
        if decided {
            params.push(("signature", Value::Count(child)));
        }
        skipped |= matches!(stamp.outcome, Outcome::Skipped(_));
        let position = [SLOT, TIMESTAMPS, child];
        record_stamp(recorder, &position, (raw, fields), stamp, decided);
    }
    // TIM-002: with time checks off, every check is skipped and none fails.
    let outcome = match (failure, skipped) {
        (Some(_), _) => "fail",
        (None, true) => "skipped",
        (None, false) => "passed",
    };
    let decided = failure.is_some();
    let position = [SLOT, TIMESTAMPS];
    let code = &Dkim2Code::Timestamps;
    recorder.record(&step(
        &position,
        code,
        Some(outcome),
        &params,
        &CITE,
        decided,
    ));
}

/// Records `dkim2.timestamp` at `position` for `stamp`, the check of a signature of `fields`,
/// which the header section `raw` holds, with `i=` and `t=` as written (ADR 0080, HDR-013).
fn record_stamp(
    recorder: &mut Recorder,
    position: &[u64],
    (raw, fields): (&[u8], &Fields),
    stamp: &Stamp,
    decided: bool,
) {
    let mut params = Vec::new();
    // Valid fields hold each signature that a check names, with its i= and t= digits.
    if let Some(placed) = fields.signatures.get(stamp.at)
        && let Some(value) = raw.get(placed.value.clone())
    {
        let tags = [
            ("number", &placed.field.sequence),
            ("t", &placed.field.timestamp),
        ];
        for (name, decimal) in tags {
            if let Some(digits) = decimal.digits(value) {
                params.push((name, Value::Number(digits.to_owned())));
            }
        }
    }
    let outcome = match stamp.outcome {
        Outcome::Passed => "passed",
        Outcome::Failed(stale) => {
            params.push(("stale", keyword(stale_keyword(stale))));
            let failure = Failure {
                at: stamp.at,
                stale,
            };
            if let Some(text) = failure.draft_text(raw, fields) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            "fail"
        }
        // TIM-004: the step says what the check would have given.
        Outcome::Skipped(found) => {
            let would = match found {
                Some(stale) => {
                    params.push(("stale", keyword(stale_keyword(stale))));
                    "fail"
                }
                None => "passed",
            };
            params.push(("would", keyword(would)));
            "skipped"
        }
    };
    let code = &Dkim2Code::Timestamp;
    recorder.record(&step(
        position,
        code,
        Some(outcome),
        &params,
        &CITE,
        decided,
    ));
}

/// The keyword of `stale`.
fn stale_keyword(stale: Stale) -> &'static str {
    match stale {
        Stale::Expired => "expired",
        Stale::Future => "future",
    }
}

#[cfg(test)]
mod tests {
    use super::record_timestamps;
    use crate::dkim2::field_steps::tests::{Events, at, events, holds};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::timestamps::check;
    use crate::dkim2::timestamps::tests::header;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limits, VerificationTime};

    /// The verification time of the scenarios.
    const NOW: u64 = 1_700_000_000;

    /// The steps that checking the timestamps of DKIM2-Signature fields with the `i=` and `t=`
    /// of `signatures` at `NOW` records, with time checks `on` or off.
    fn steps(signatures: &[(&str, &str)], on: bool) -> Events {
        let raw = header(signatures);
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default());
        let fields = fields.unwrap().unwrap();
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        let checked = check(&fields, time, on);
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        record_timestamps(&mut recorder, bytes, &fields, &checked);
        events(&mut recorder)
    }

    /// TRC-002, DK2-013, ADR 0080, draft-09 §14.3: a step for each signature in the order of
    /// `i=`, with its digits as written, and the parent names the child that decided
    /// (STEP-197).
    #[test]
    fn step_197_each_signature() {
        let events = steps(&[("2", "1699990000"), ("01", "1698000000")], true);
        let expired = concat!(
            r#""code":"dkim2.timestamp","outcome":"fail","params":{"number":"01","#,
            r#""t":"1698000000","stale":"expired","draft_text":{"#,
            r#""text":"FAIL: DKIM2-Signature i=01 signature expired","from":["sender"]}},"#,
            r#""cite":["draft-ietf-dkim-dkim2-spec-09 §14.3"]"#
        );
        holds(&events, &[4, 2, 1], &[expired], &[]);
        let passed = r#""outcome":"passed","params":{"number":"2","t":"1699990000"}"#;
        holds(&events, &[4, 2, 2], &[passed], &[]);
        let parent = concat!(
            r#""code":"dkim2.timestamps","outcome":"fail","#,
            r#""params":{"time":1700000000,"signature":1},"#,
            r#""cite":["draft-ietf-dkim-dkim2-spec-09 §14.3"]"#
        );
        holds(&events, &[4, 2], &[parent], &[]);
        assert!(at(&events, &[4, 2, 3]).is_none());
    }

    /// DK2-013, HDR-013, draft-09 §14.3: each signature carries its own outcome, the lowest
    /// `i=` that failed decides, and a `t=` too large for 64 bits keeps its digits (STEP-198).
    #[test]
    fn step_198_the_lowest_i_decides() {
        let nines = "9".repeat(25);
        let signatures = [("1", "1700000000"), ("2", "1700086401"), ("3", &nines)];
        let events = steps(&signatures, true);
        let passed = r#""outcome":"passed","params":{"number":"1","t":"1700000000"}"#;
        holds(&events, &[4, 2, 1], &[passed], &["stale"]);
        let future = concat!(
            r#""outcome":"fail","params":{"number":"2","t":"1700086401","stale":"future","#,
            r#""draft_text":{"text":"FAIL: DKIM2-Signature i=2 signature is from the future""#
        );
        holds(&events, &[4, 2, 2], &[future], &[]);
        let large = format!(r#""outcome":"fail","params":{{"number":"3","t":"{nines}","#);
        holds(&events, &[4, 2, 3], &[&large, r#""stale":"future""#], &[]);
        let parent = r#""outcome":"fail","params":{"time":1700000000,"signature":2}"#;
        holds(&events, &[4, 2], &[parent], &[]);
        let single = steps(&[("1", "1700000000")], true);
        let passed = r#""code":"dkim2.timestamps","outcome":"passed","params":{"time":1700000000}"#;
        holds(&single, &[4, 2], &[passed], &["signature"]);
    }

    /// TIM-002, TIM-004, draft-09 §14.3: with time checks off, each step says what its check
    /// would have given, and none fails (STEP-199).
    #[test]
    fn step_199_time_checks_off() {
        let nines = "9".repeat(25);
        let signatures = [("1", "1700000000"), ("2", "1700086401"), ("3", &nines)];
        let events = steps(&signatures, false);
        let passed =
            r#""outcome":"skipped","params":{"number":"1","t":"1700000000","would":"passed"}"#;
        holds(&events, &[4, 2, 1], &[passed], &["stale"]);
        let would = r#""stale":"future","would":"fail"}"#;
        for child in [2, 3] {
            let skipped = r#""outcome":"skipped""#;
            holds(&events, &[4, 2, child], &[skipped, would], &["draft_text"]);
        }
        let parent = r#""outcome":"skipped","params":{"time":1700000000}"#;
        holds(&events, &[4, 2], &[parent], &["signature"]);
    }
}
