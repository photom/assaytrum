//! The trace steps of draft-09 §14.6: a `dkim2.sig_set` for each sig-set of a DKIM2-Signature
//! (TRC-002, DK2-010).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::codes::{Dkim2Code, keyword, sender_data, step};
use super::fields::set::Fields;
use super::key_steps::fault_keyword;
use super::signatures::{Checked, Failed, SetError, SetResult, combine, named};
use crate::Value;
use crate::tags::groups::Groups;
use crate::trace::recorder::Recorder;

/// The cite of `dkim2.sig_set`, and the cites of one with `too_short`.
const SET_CITES: [&str; 1] = ["draft-ietf-dkim-dkim2-spec-09 §14.6"];
const SHORT_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §14.6",
    "draft-ietf-dkim-dkim2-spec-09 §3.2",
];

/// The parameters of a step, in the order its entry lists them.
type Params = Vec<(&'static str, Value)>;

/// The header section, the DKIM2 fields read from it, and the place of a signature in
/// `Fields::signatures`.
type Signature<'a> = (&'a [u8], &'a Fields, usize);

/// Records a `dkim2.sig_set` for each set of `sets`, the sig-sets of `signature`, as children of
/// its `dkim2.signature` at `position`, which `deciding` says is on the decided path or not. The
/// sets that the sets' combined result names decide (ADR 0090).
pub(crate) fn record_sets(
    recorder: &mut Recorder,
    (position, deciding): (&[u64], bool),
    signature: Signature<'_>,
    sets: &Groups<Checked>,
) {
    if !recorder.records() {
        return;
    }
    let combined = combine(sets);
    let (mut group, mut child) = (0, 0);
    for sets in sets {
        group += 1;
        let named = named(sets);
        for set in sets {
            child += 1;
            let decided = deciding && decides(&combined, set, named);
            let position = [position, &[child]].concat();
            record_set(recorder, (&position, decided), signature, (group, set));
        }
    }
}

/// Whether `set` decides `combined`, the result of its signature's sets (ADR 0090): the set
/// that the result names, or, when every group fails, the set that names the result of its
/// group, whose selector is `named`.
fn decides(combined: &Result<(), Failed>, set: &Checked, named: Option<&Range<usize>>) -> bool {
    match combined {
        Ok(()) => false,
        Err(Failed::NoGroupPassed) => named == Some(&set.selector),
        // draft-09 §14.2 lets no selector repeat in s=, so a selector names one set.
        Err(Failed::Incorrect { selector } | Failed::Error { selector, .. }) => {
            *selector == set.selector
        }
    }
}

/// Records the `dkim2.sig_set` at `position` for `set`, a sig-set of `signature` in `group`.
fn record_set(
    recorder: &mut Recorder,
    (position, decided): (&[u64], bool),
    (raw, fields, at): Signature<'_>,
    (group, set): (u64, &Checked),
) {
    let mut params = vec![("group", Value::Count(group))];
    // Valid fields hold the signature, and its sets lie in its value.
    if let Some(placed) = fields.signatures.get(at)
        && let Some(field) = raw.get(placed.value.clone())
    {
        if let Some(selector) = field.get(set.selector.clone()) {
            params.push(("selector", sender_data(selector)));
        }
        if let Some(algorithm) = field.get(set.algorithm.clone()) {
            params.push(("algorithm", sender_data(algorithm)));
        }
    }
    let (outcome, own) = match &set.result {
        SetResult::Pass => ("passed", None),
        SetResult::Incorrect => {
            let selector = set.selector.clone();
            ("fail", Some(Failed::Incorrect { selector }))
        }
        // The `dkim2.key` child says why the key couldn't be had, with its string.
        SetResult::Error(SetError::Key(failure)) => match failure.temporary() {
            true => ("temperror", None),
            false => ("permerror", None),
        },
        // Only a key that couldn't be had gives TEMPERROR (`SetError::temporary`).
        SetResult::Error(error) => {
            push_problem(&mut params, error);
            let (selector, error) = (set.selector.clone(), error.clone());
            ("permerror", Some(Failed::Error { selector, error }))
        }
    };
    if let Some(own) = own
        && let Some(text) = own.draft_text(raw, fields, at)
    {
        params.push(("draft_text", sender_data(text.as_bytes())));
    }
    let cites: &[&str] = match &set.result {
        SetResult::Error(SetError::TooShort { .. }) => &SHORT_CITES,
        SetResult::Pass | SetResult::Incorrect | SetResult::Error(_) => &SET_CITES,
    };
    let code = &Dkim2Code::SigSet;
    recorder.record(&step(
        position,
        code,
        Some(outcome),
        &params,
        cites,
        decided,
    ));
}

/// Adds `problem`, or `limit`, and `bits` for `error`, a PERMERROR of the set's own check.
fn push_problem(params: &mut Params, error: &SetError) {
    let (problem, bits) = match error {
        SetError::Unknown => ("unknown_algorithm", None),
        SetError::TooShort { bits } => ("too_short", Some(*bits)),
        SetError::OverLimit { limit, bits } => {
            params.push(("limit", keyword(limit.name())));
            params.push(("bits", Value::Count(*bits)));
            return;
        }
        SetError::KeyIssue(fault) => (fault_keyword(*fault), None),
        // The `dkim2.key` child explains a key that couldn't be had.
        SetError::Key(_) => return,
    };
    params.push(("problem", keyword(problem)));
    if let Some(bits) = bits {
        params.push(("bits", Value::Count(bits)));
    }
}

#[cfg(test)]
mod tests {
    use super::record_sets;
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::{Events, events, has};
    use crate::dkim2::key::KeyFault;
    use crate::dkim2::keys::KeyFailure;
    use crate::dkim2::signatures::tests::{checked, signed};
    use crate::dkim2::signatures::{SetError, SetResult};
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limit};

    /// The positions of the `dkim2.signature` and of its first three sets.
    const SIGNATURE: [u64; 3] = [4, 4, 1];
    const FIRST: [u64; 4] = [4, 4, 1, 1];
    const SECOND: [u64; 4] = [4, 4, 1, 2];
    const THIRD: [u64; 4] = [4, 4, 1, 3];

    /// The code of the step.
    const SIG_SET: &str = "dkim2.sig_set";

    /// The `s=` values of the sets `a` and `b`, in one group and in two.
    const ONE_GROUP: &str = "a:ed25519-sha256:AAAA,b:rsa-sha256:AAAA";
    const TWO_GROUPS: &str = "a:ed25519-sha256:AAAA|b:rsa-sha256:AAAA";

    /// The selectors and sig-names of the sets `a` and `b`.
    const SET_A: (&str, &str) = ("a", "ed25519-sha256");
    const SET_B: (&str, &str) = ("b", "rsa-sha256");

    /// The steps that recording the sets of a DKIM2-Signature `i=1` whose `s=` is `value` gives,
    /// with the results `results`, at `level`, with the signature on the decided path or not.
    /// At the summary level, stand-ins for the steps above the sets are on the path.
    fn steps(value: &str, results: &[SetResult], (level, deciding): (Level, bool)) -> Events {
        let (raw, fields) = signed(value);
        let sets = checked(&fields, results);
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let place = (raw.as_bytes(), &fields, 0);
        record_sets(&mut recorder, (&SIGNATURE, deciding), place, &sets);
        if level == Level::Summary {
            for (end, decided) in [(1, false), (2, true), (3, deciding)] {
                let above = step(&SIGNATURE[..end], &Dkim2Code::Key, None, &[], &[], decided);
                recorder.record(&above);
            }
        }
        events(&mut recorder)
    }

    /// The steps at the full level for the sets of `value` with `results`.
    fn full(value: &str, results: &[SetResult]) -> Events {
        steps(value, results, (Level::Full, true))
    }

    /// The parameters of a set in `group` with `selector` and `algorithm`, then the members
    /// `more`.
    fn set(group: u64, (selector, algorithm): (&str, &str), more: &str) -> String {
        let selector = format!(r#""selector":{{"text":"{selector}","from":["sender"]}}"#);
        let algorithm = format!(r#""algorithm":{{"text":"{algorithm}","from":["sender"]}}"#);
        format!(r#"{{"group":{group},{selector},{algorithm}{more}}}"#)
    }

    /// The member `draft_text` with `<state>: DKIM2-Signature i=1 <problem>`.
    fn text(state: &str, problem: &str) -> String {
        let text = format!("{state}: DKIM2-Signature i=1 {problem}");
        format!(r#","draft_text":{{"text":"{text}","from":["sender"]}}"#)
    }

    /// DK2-009, DK2-010, draft-09 §14.6: each set with its group, selector and sig-name
    /// (STEP-211).
    #[test]
    fn step_211_the_sets() {
        let results = [SetResult::Pass, SetResult::Incorrect];
        let events = full(ONE_GROUP, &results);
        has(&events, &FIRST, (SIG_SET, "passed"), &set(1, SET_A, ""));
        let fail = text("FAIL", "selector b incorrect signature");
        has(&events, &SECOND, (SIG_SET, "fail"), &set(1, SET_B, &fail));
        let events = full(TWO_GROUPS, &results);
        has(&events, &SECOND, (SIG_SET, "fail"), &set(2, SET_B, &fail));
    }

    /// DK2-010, SAF-002, draft-09 §3.2, §14.5, §14.6, ADR 0090: the problems of a set's own
    /// check, and a key that couldn't be had (STEP-212).
    #[test]
    fn step_212_the_problems_of_a_set() {
        let results = [SetResult::Error(SetError::Unknown), SetResult::Pass];
        let events = full("a:x-new:AAAA,b:rsa-sha256:AAAA", &results);
        let unknown = text("PERMERROR", "selector a algorithm unknown");
        let more = format!(r#","problem":"unknown_algorithm"{unknown}"#);
        let params = set(1, ("a", "x-new"), &more);
        has(&events, &FIRST, (SIG_SET, "permerror"), &params);
        let short = text("PERMERROR", "public key a too short");
        let short = format!(r#","problem":"too_short","bits":1023{short}"#);
        let malformed = text("PERMERROR", "public key a is malformed");
        let malformed = format!(r#","problem":"malformed"{malformed}"#);
        let limit = Limit::RsaKeyBits;
        let cases = [
            (
                SetError::TooShort { bits: 1023 },
                "permerror",
                short.as_str(),
            ),
            (
                SetError::OverLimit { limit, bits: 4097 },
                "permerror",
                r#","limit":"rsa_key_bits","bits":4097"#,
            ),
            (
                SetError::KeyIssue(KeyFault::Malformed),
                "permerror",
                &malformed,
            ),
            (SetError::Key(KeyFailure::Failed(None)), "temperror", ""),
        ];
        for (error, outcome, more) in cases {
            let events = full(ONE_GROUP, &[SetResult::Error(error), SetResult::Pass]);
            has(&events, &FIRST, (SIG_SET, outcome), &set(1, SET_A, more));
        }
    }

    /// The positions of the sets that the summary sends for the sets of `value` with
    /// `results`, with the signature on the decided path or not.
    fn below(value: &str, results: &[SetResult], deciding: bool) -> Vec<Vec<u64>> {
        let events = steps(value, results, (Level::Summary, deciding));
        let mut positions = Vec::new();
        for (position, _) in events {
            if position.len() > SIGNATURE.len() {
                positions.push(position);
            }
        }
        positions
    }

    /// TRC-004, draft-09 §14.6, ADR 0090: at the summary level, the set that the signature's
    /// result names, or the first set that fails in each group when every group fails, and
    /// no set below a signature that passes or is off the path (STEP-213).
    #[test]
    fn step_213_the_decided_path() {
        let (pass, fail) = (SetResult::Pass, SetResult::Incorrect);
        let temporary = SetResult::Error(SetError::Key(KeyFailure::Failed(None)));
        let one = [temporary.clone(), fail.clone()];
        assert_eq!(below(ONE_GROUP, &one, true), vec![SECOND.to_vec()]);
        let both = vec![FIRST.to_vec(), SECOND.to_vec()];
        assert_eq!(below(TWO_GROUPS, &[fail.clone(), fail.clone()], true), both);
        let unknown = SetResult::Error(SetError::Unknown);
        let value = "a:ed25519-sha256:AAAA|b:x-new:AAAA";
        assert_eq!(below(value, &[fail.clone(), unknown], true), both);
        let value = "a:ed25519-sha256:AAAA,b:ed25519-sha256:AAAA|c:ed25519-sha256:AAAA";
        let results = [fail, temporary.clone(), temporary];
        assert_eq!(below(value, &results, true), vec![THIRD.to_vec()]);
        assert!(below(ONE_GROUP, &[pass.clone(), pass], true).is_empty());
        assert!(below(ONE_GROUP, &one, false).is_empty());
    }
}
