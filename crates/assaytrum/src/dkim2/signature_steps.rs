//! The trace steps of draft-09 §14.6: `dkim2.signatures`, a `dkim2.signature` for each
//! DKIM2-Signature, and a `dkim2.sig_set` for each of its sig-sets (TRC-002, DK2-010).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::codes::{Dkim2Code, SLOT, count, keyword, sender_data, step};
use super::custody::digits;
use super::fields::set::Fields;
use super::key_steps::{failed_step, fault_keyword, record_key};
use super::signatures::{
    Checked, Failed, SetError, SetResult, SignatureFailed, combine, combine_signatures, named,
};
use super::verification::{SetKey, Verified};
use super::{Dkim2Reason, State};
use crate::tags::groups::Groups;
use crate::trace::recorder::Recorder;
use crate::trace::wide;
use crate::{Limit, Position, Value};

/// The child of `dkim2.verify` that `dkim2.signatures` is.
const SIGNATURES: u64 = 4;

/// The cites of `dkim2.signatures`.
const SIGNATURES_CITES: [&str; 2] = [
    "draft-ietf-dkim-dkim2-spec-09 §13",
    "draft-ietf-dkim-dkim2-spec-09 §14.6",
];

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

/// Records `dkim2.signatures` for `signatures`, the DKIM2-Signature fields of `fields`, read
/// from the header section `raw`, in any order, with a `dkim2.signature` and its sets for each,
/// and the `dkim2.key` of each set that has a key.
/// The signatures combine as `sig-all`, and the lowest `i=` with the combined state decides
/// (ADR 0095).
pub(crate) fn record_signatures(
    recorder: &mut Recorder,
    (raw, fields): (&[u8], &Fields),
    signatures: &[Verified<'_>],
) {
    if !recorder.records() {
        return;
    }
    let mut checks = Vec::new();
    for signature in signatures {
        checks.push(signature.sets.check());
    }
    let combined = combine_signatures(&checks);
    let mut params = Vec::new();
    for (signature, check) in signatures.iter().zip(&checks) {
        let decided = matches!(&combined, Err(failed) if failed.at == signature.sets.at);
        if decided {
            params.push(("signature", count(signature.sets.number)));
        }
        let place = (raw, fields, signature.sets.at);
        record_signature(recorder, place, (signature, &check.result), decided);
    }
    // The checks of §14 before the signatures passed, and the check reports the first state that
    // decides the outcome (§14.1, the DKIM2 design), so a result that isn't PASS decides, whatever
    // the hashes and the From check give later.
    let (outcome, decided) = match &combined {
        Ok(()) => ("passed", false),
        Err(failed) => (state_outcome(failed.failed.state()), true),
    };
    let (position, code) = ([SLOT, SIGNATURES], &Dkim2Code::Signatures);
    let cites = &SIGNATURES_CITES;
    let step = step(&position, code, Some(outcome), &params, cites, decided);
    recorder.record(&step);
}

/// Records the `dkim2.signature` of `signature`, whose sets give `result`, and a `dkim2.sig_set`
/// for each of its sets. `decided` says whether it decides the signatures.
fn record_signature(
    recorder: &mut Recorder,
    place: Signature<'_>,
    (verified, result): (&Verified<'_>, &Result<(), Failed>),
    decided: bool,
) {
    let signature = &verified.sets;
    let position = [SLOT, SIGNATURES, wide(signature.number)];
    let sets = (&signature.sets, verified.keys.as_slice());
    record_sets(recorder, (&position, decided), place, sets);
    let (raw, fields, at) = place;
    let mut params = Vec::new();
    if let Some(digits) = digits(raw, fields, at) {
        params.push(("number", Value::Number(digits.to_owned())));
    }
    let outcome = match result {
        Ok(()) => "passed",
        Err(failed) => {
            if let Some(set) = named_set(&signature.sets, failed) {
                params.push(("set", Value::Count(set)));
            }
            if let Some(text) = failed.draft_text(raw, fields, at) {
                params.push(("draft_text", sender_data(text.as_bytes())));
            }
            state_outcome(failed.state())
        }
    };
    let code = &Dkim2Code::Signature;
    let step = step(&position, code, Some(outcome), &params, &SET_CITES, decided);
    recorder.record(&step);
}

/// The reason that `failed`, the failure that decides `signatures` (ADR 0095), gives, with the
/// deepest step on the decided path whose outcome gives the state: the `dkim2.key` or
/// `dkim2.key_record` of a key that couldn't be had, or the `dkim2.sig_set` of the set that the
/// result names, or the `dkim2.signature` of a FAIL with more than one group, which names no set
/// and holds the string (the DKIM2 design). A PERMERROR that a limit decides has the reason
/// `Limit` (ADR 0098).
pub(crate) fn reason(signatures: &[Verified<'_>], failed: &SignatureFailed) -> Dkim2Reason {
    let fault = &failed.failed;
    if let Some(limit) = fault.limit()
        && fault.state() == State::Permanent
    {
        return Dkim2Reason::Limit(limit);
    }
    let mut position = vec![SLOT, SIGNATURES];
    for signature in signatures {
        if signature.sets.at == failed.at {
            position.push(wide(signature.sets.number));
            return set_reason(signature, fault, position);
        }
    }
    // Unreached: the failure names one of `signatures`. `dkim2.signatures` is decided too.
    let step = Position { path: position };
    Dkim2Reason::Signatures { step }
}

/// The reason that `failed` gives within `signature`, whose `dkim2.signature` is at `position`.
fn set_reason(signature: &Verified<'_>, failed: &Failed, mut position: Vec<u64>) -> Dkim2Reason {
    let Some(child) = named_set(&signature.sets.sets, failed) else {
        let step = Position { path: position };
        return Dkim2Reason::Signatures { step };
    };
    position.push(child);
    let Failed::Error {
        error: SetError::Key(failure),
        ..
    } = failed
    else {
        let step = Position { path: position };
        return Dkim2Reason::Signatures { step };
    };
    let asked = match usize::try_from(child.saturating_sub(1)) {
        Ok(index) => match signature.keys.get(index) {
            Some(Some(key)) => key.asked,
            Some(None) | None => None,
        },
        Err(_) => None,
    };
    let path = failed_step(&position, (asked, failure));
    Dkim2Reason::Keys {
        step: Position { path },
    }
}

/// The child number of the set of `sets` that `failed` names, or `None` for a FAIL with several
/// groups, which names no set (ADR 0090).
fn named_set(sets: &Groups<Checked>, failed: &Failed) -> Option<u64> {
    let selector = match failed {
        Failed::NoGroupPassed => return None,
        Failed::Incorrect { selector } | Failed::Error { selector, .. } => selector,
    };
    let mut child = 0;
    for group in sets {
        for set in group {
            child += 1;
            // draft-09 §14.2 lets no selector repeat in s=, so a selector names one set.
            if set.selector == *selector {
                return Some(child);
            }
        }
    }
    None
}

/// The outcome of a step for `state`.
pub(super) fn state_outcome(state: State) -> &'static str {
    match state {
        State::Fail => "fail",
        State::Temporary => "temperror",
        State::Permanent => "permerror",
    }
}

/// Records a `dkim2.sig_set` for each set of `sets`, the sig-sets of `signature`, as children of
/// its `dkim2.signature` at `position`, which `deciding` says is on the decided path or not, and
/// the `dkim2.key` of each set with a key in `keys`, which holds one entry for each set in the
/// order of `s=`. The sets that the sets' combined result names decide (ADR 0090).
fn record_sets(
    recorder: &mut Recorder,
    (position, deciding): (&[u64], bool),
    signature: Signature<'_>,
    (sets, keys): (&Groups<Checked>, &[Option<SetKey<'_>>]),
) {
    if !recorder.records() {
        return;
    }
    let combined = combine(sets);
    let (mut group, mut child) = (0, 0);
    let mut keys = keys.iter();
    for sets in sets {
        group += 1;
        let named = named(sets);
        for set in sets {
            child += 1;
            let decided = deciding && decides(&combined, set, named);
            let position = [position, &[child]].concat();
            record_set(recorder, (&position, decided), signature, (group, set));
            if let Some(Some(key)) = keys.next() {
                let (raw, fields, at) = signature;
                let selector = ((raw, fields), at, &set.selector);
                let asked = (key.asked, &key.key);
                record_key(recorder, (&position, decided), selector, asked);
            }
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
        SetError::OverLimit { bits } => {
            params.push(("limit", keyword(Limit::RsaKeyBits.name())));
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
    use super::{record_sets, record_signatures};
    use crate::dkim2::codes::{Dkim2Code, step};
    use crate::dkim2::field_steps::tests::at;
    use crate::dkim2::field_steps::tests::{Events, events, has};
    use crate::dkim2::fields::set::{Fields, read};
    use crate::dkim2::key::KeyFault;
    use crate::dkim2::keys::KeyFailure;
    use crate::dkim2::questions::asked;
    use crate::dkim2::signatures::tests::{checked, signed};
    use crate::dkim2::signatures::{SetError, SetResult, SignatureSets};
    use crate::dkim2::verification::tests::{answers, message};
    use crate::dkim2::verification::{Verified, verify};
    use crate::dns::codes::Lookup;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Level, Limits};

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
        let sets = checked(&fields, 0, results);
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let place = (raw.as_bytes(), &fields, 0);
        record_sets(&mut recorder, (&SIGNATURE, deciding), place, (&sets, &[]));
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
        text_at("1", state, problem)
    }

    /// The member `draft_text` with `<state>: DKIM2-Signature i=<number> <problem>`.
    fn text_at(number: &str, state: &str, problem: &str) -> String {
        let text = format!("{state}: DKIM2-Signature i={number} {problem}");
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
        let cases = [
            (
                SetError::TooShort { bits: 1023 },
                "permerror",
                short.as_str(),
            ),
            (
                SetError::OverLimit { bits: 4097 },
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

    /// The code of a signature step and of the parent step.
    const SIGNATURE_CODE: &str = "dkim2.signature";
    const SIGNATURES: &str = "dkim2.signatures";

    /// The positions of the parent step, of the signatures `i=1` and `i=2`, and of the first
    /// set of `i=2`.
    const PARENT: [u64; 2] = [4, 4];
    const LOWEST: [u64; 3] = [4, 4, 1];
    const HIGHEST: [u64; 3] = [4, 4, 2];
    const HIGHEST_FIRST: [u64; 4] = [4, 4, 2, 1];

    /// The `s=` values of one set `a` and one set `b`.
    const SET_A_ONLY: &str = "a:ed25519-sha256:AAAA";
    const SET_B_ONLY: &str = "b:ed25519-sha256:AAAA";

    /// The header section of STEP-214, with `i=2` whose `s=` is `highest` above `i=1` whose
    /// `s=` is `lowest`, and its DKIM2 fields.
    fn two(lowest: &str, highest: &str) -> (String, Fields) {
        let raw = format!(
            "Message-Instance: m=1; h=sha256:AAAA:BBBB\r\n\
             DKIM2-Signature: i=2; m=1; t=1700000000; s={highest}; d=void.test; \
             mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n\
             DKIM2-Signature: i=1; m=1; t=1700000000; s={lowest}; d=void.test; \
             mf=PD4=; rt=PGJAdm9pZC50ZXN0Pg==\r\n"
        );
        let bytes = raw.as_bytes();
        let fields = read(bytes, &split(bytes), &Limits::default())
            .unwrap()
            .unwrap();
        (raw, fields)
    }

    /// The sets of the signature `i=number` of `fields`, whose results are `results`, with no
    /// key.
    fn sets(fields: &Fields, number: usize, results: &[SetResult]) -> Verified<'static> {
        let at = fields.signature_order[number - 1];
        let sets = checked(fields, at, results);
        let sets = SignatureSets { number, at, sets };
        let keys = Vec::new();
        Verified { sets, keys }
    }

    /// The steps that recording `i=1` with the `s=` value `lowest` and `i=2` with `highest`,
    /// whose sets give `below` and `above`, gives at `level`. The signatures are handed over in
    /// the order of the header section, `i=2` first. At the summary level, a stand-in for the
    /// top step is at `[4]`.
    fn signatures(
        (lowest, highest): (&str, &str),
        (below, above): (&[SetResult], &[SetResult]),
        level: Level,
    ) -> Events {
        let (raw, fields) = two(lowest, highest);
        let signed = [sets(&fields, 2, above), sets(&fields, 1, below)];
        let mut recorder = Recorder::new(level, None, 1 << 20);
        record_signatures(&mut recorder, (raw.as_bytes(), &fields), &signed);
        if level == Level::Summary {
            recorder.record(&step(&[4], &Dkim2Code::Key, None, &[], &[], false));
        }
        events(&mut recorder)
    }

    /// The steps of [`signatures`] for `i=1` with the one set `a`, whose result is `lowest`, and
    /// `i=2` with the one set `b`, whose result is `highest`.
    fn pair(lowest: SetResult, highest: SetResult, level: Level) -> Events {
        let values = (SET_A_ONLY, SET_B_ONLY);
        signatures(values, (&[lowest], &[highest]), level)
    }

    /// The positions below `[4]` that [`pair`] gives at the summary level.
    fn path(lowest: SetResult, highest: SetResult) -> Vec<Vec<u64>> {
        let mut positions = Vec::new();
        for (position, _) in pair(lowest, highest, Level::Summary) {
            if position.len() > 1 {
                positions.push(position);
            }
        }
        positions
    }

    /// The parameters of a signature step with `number`, then the members `more`.
    fn signature(number: &str, more: &str) -> String {
        format!(r#"{{"number":"{number}"{more}}}"#)
    }

    /// DK2-010, DK2-013, draft-09 §14.6, ADR 0095: each signature with its sets, and the
    /// signature that decides (STEP-214).
    #[test]
    fn step_214_the_signatures() {
        let (pass, fail) = (SetResult::Pass, SetResult::Incorrect);
        let events = pair(pass.clone(), fail, Level::Full);
        let passed = signature("1", "");
        has(&events, &LOWEST, (SIGNATURE_CODE, "passed"), &passed);
        let first = set(1, SET_A, "");
        has(&events, &FIRST, (SIG_SET, "passed"), &first);
        let text = text_at("2", "FAIL", "selector b incorrect signature");
        let failed = signature("2", &format!(r#","set":1{text}"#));
        has(&events, &HIGHEST, (SIGNATURE_CODE, "fail"), &failed);
        let decided = r#"{"signature":2}"#;
        has(&events, &PARENT, (SIGNATURES, "fail"), decided);
        let events = pair(pass.clone(), pass, Level::Full);
        has(&events, &PARENT, (SIGNATURES, "passed"), "{}");
    }

    /// draft-09 §13, §14.6, ADR 0090, ADR 0095: TEMPERROR from the lowest `i=`, a FAIL with
    /// several groups, which names no set, and a limit, which has no string (STEP-215).
    #[test]
    fn step_215_what_a_signature_names() {
        let temporary = SetResult::Error(SetError::Key(KeyFailure::Failed(None)));
        let events = pair(temporary.clone(), temporary, Level::Full);
        let decided = r#"{"signature":1}"#;
        has(&events, &PARENT, (SIGNATURES, "temperror"), decided);
        let (pass, fail) = (SetResult::Pass, SetResult::Incorrect);
        let values = (SET_A_ONLY, "b:ed25519-sha256:AAAA|c:ed25519-sha256:AAAA");
        let results = [pass.clone(), fail.clone(), fail];
        let events = signatures(values, results.split_at(1), Level::Full);
        let text = text_at("2", "FAIL", "no group of signatures passed");
        let none = signature("2", &text);
        has(&events, &HIGHEST, (SIGNATURE_CODE, "fail"), &none);
        let over = SetResult::Error(SetError::OverLimit { bits: 4097 });
        let events = pair(over, pass, Level::Full);
        let named = signature("1", r#","set":1"#);
        has(&events, &LOWEST, (SIGNATURE_CODE, "permerror"), &named);
    }

    /// TRC-004, draft-09 §14.6, ADR 0095: at the summary level, the signatures, the signature
    /// that decides and its set, and nothing when every signature passes (STEP-216).
    #[test]
    fn step_216_the_decided_path() {
        let (pass, fail) = (SetResult::Pass, SetResult::Incorrect);
        let decided = vec![PARENT.to_vec(), HIGHEST.to_vec(), HIGHEST_FIRST.to_vec()];
        assert_eq!(path(pass.clone(), fail), decided);
        assert!(path(pass.clone(), pass).is_empty());
    }

    /// Whether the event at `position` of `events` has the code and the outcome of `step`.
    fn is(events: &Events, position: &[u64], (code, outcome): (&str, &str)) -> bool {
        let Some(event) = at(events, position) else {
            return false;
        };
        let code = format!(r#""code":"{code}""#);
        event.contains(&code) && event.contains(&format!(r#""outcome":"{outcome}""#))
    }

    /// The steps that recording `verified`, checked from the header section `raw` with its
    /// `fields`, gives at `level`, with a stand-in top step at `[4]` at the summary level.
    fn recorded(raw: &[u8], fields: &Fields, verified: &[Verified<'_>], level: Level) -> Events {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        record_signatures(&mut recorder, (raw, fields), verified);
        if level == Level::Summary {
            recorder.record(&step(&[4], &Dkim2Code::Key, None, &[], &[], false));
        }
        events(&mut recorder)
    }

    /// TRC-002, TRC-004, DNS-007, draft-09 §14.5, §14.6, ADR 0090: the `dkim2.key` of each set
    /// that has a key, under its set, and the key steps on the decided path (STEP-252).
    #[test]
    fn step_252_the_key_steps() {
        let (section, fields) = message();
        let raw = section.as_bytes();
        let records = answers();
        let lookups = [
            Lookup::Answer(&records[0]),
            Lookup::Answer(&records[1]),
            Lookup::Answer(&records[2]),
        ];
        let questions = asked(raw, &fields);
        let answers = questions.answers(&lookups);
        let verified = verify(raw, &fields, &answers, &Limits::default()).unwrap();
        let full = recorded(raw, &fields, &verified, Level::Full);
        let (key, txt) = ("dkim2.key", "dns.txt");
        let steps: [(&[u64], (&str, &str)); 8] = [
            (&[4, 4, 1, 1, 1], (key, "found")),
            (&[4, 4, 1, 1, 1, 1], (txt, "records")),
            (&[4, 4, 1, 1, 1, 2], ("dkim2.key_record", "passed")),
            (&[4, 4, 2, 1, 1], (key, "found")),
            (&[4, 4, 2, 2, 1], (key, "found")),
            (&[4, 4, 2, 3, 1], (key, "permerror")),
            (&[4, 4, 2, 3, 1, 1], (txt, "nodata")),
            (&[4, 4, 2, 4, 1], (key, "permerror")),
        ];
        for (position, step) in steps {
            assert!(is(&full, position, step), "{position:?}: {full:?}");
        }
        assert!(at(&full, &[4, 4, 1, 2, 1]).is_none());
        assert!(at(&full, &[4, 4, 2, 4, 1, 1]).is_none());
        let asked_one = at(&full, &[4, 4, 2, 1, 1, 1]).unwrap();
        assert!(
            asked_one.contains("one._domainkey.void.test"),
            "{asked_one}"
        );
        let long = at(&full, &[4, 4, 2, 4, 1]).unwrap();
        assert!(long.contains(r#""problem":"no_lookup_form""#), "{long}");
        let mut decided = Vec::new();
        for (position, _) in recorded(raw, &fields, &verified, Level::Summary) {
            if position.len() > 4 {
                decided.push(position);
            }
        }
        decided.sort();
        let expected = [
            vec![4, 4, 2, 3, 1],
            vec![4, 4, 2, 3, 1, 1],
            vec![4, 4, 2, 4, 1],
        ];
        assert_eq!(decided, expected);
    }
}
