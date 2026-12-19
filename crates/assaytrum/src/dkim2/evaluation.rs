//! The DKIM2 evaluation of one message (DK2-013). It reads the DKIM2 fields of the header
//! section and decides the result of draft-09 §14.2. A message whose fields pass goes on to the
//! timestamps of §14.3, which decide the result when they fail, and then to the later checks.
//! The steps go under the `dkim2` slot.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::custody::digits;
use super::field_steps::{decided_step, record_fields};
use super::fields::set::{Fields, pick, read};
use super::properties::{header_d, header_i, sender};
use super::result_steps::{Output, RESULT, Verify, record_result, record_verify};
use super::timestamp_steps::{failed_stamp, record_timestamps};
use super::timestamps;
use super::{Dkim2Reason, Dkim2Result, Dkim2State, State, section_text};
use crate::dkim2::codes::SLOT;
use crate::header::section::HeaderSection;
use crate::trace::recorder::Recorder;
use crate::{Data, HeaderLimit, Limits, Position, VerificationTime};

/// The string of draft-09 §14.2 for a message with no DKIM2 field, which ADR 0093 gives as both
/// the draft string and the text.
const NONE_TEXT: &str = "NONE: No DKIM2 header fields found";

/// What a check of draft-09 §14 decided: a result without `header.d`, which the whole message
/// gives (ADR 0099), and without its position, which is always `dkim2.result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decision {
    /// The state.
    pub(crate) state: Dkim2State,
    /// The step that decided it.
    pub(crate) reason: Dkim2Reason,
    /// The string of draft-09 §14, where the draft has one.
    pub(crate) draft_text: Option<String>,
    /// The text of ADR 0093.
    pub(crate) text: Option<String>,
    /// The `header.i` property (ADR 0099).
    pub(crate) header_i: Option<Data>,
}

/// An evaluation whose fields passed draft-09 §14.2 and §14.3, while the later checks run.
pub(crate) struct Checking {
    /// The fields.
    pub(crate) fields: Fields,
    /// The `header.d` property, which every result carries (ADR 0099).
    header_d: Option<Data>,
}

/// The DKIM2 evaluation of one message.
pub(crate) enum Evaluation {
    /// The result is decided.
    Decided(Box<Dkim2Result>),
    /// The fields passed draft-09 §14.2 and §14.3, and the later checks run.
    Checking(Box<Checking>),
}

impl Evaluation {
    /// Starts the evaluation of `raw`, the header section that `section` splits, with
    /// `header_limit`, the header limit that stopped the splitter, if one did (SAF-002), under
    /// `limits`, at `time`, with time checks on or off. It records `dkim2.verify`, the steps of
    /// draft-09 §14.2 and §14.3 that run, and `dkim2.result` when they decide.
    pub(crate) fn start(
        (raw, section): (&[u8], &HeaderSection),
        header_limit: Option<HeaderLimit>,
        (limits, time, time_checks): (&Limits, VerificationTime, bool),
        recorder: &mut Recorder,
    ) -> Evaluation {
        if let Some(limit) = header_limit {
            record_verify(recorder, Verify::Stopped(limit));
            // A header limit stops DKIM2 before any field, so no property can be read.
            let decision = Decision {
                state: Dkim2State::Permerror,
                reason: Dkim2Reason::Limit(limit.limit()),
                draft_text: None,
                text: Some(section_text(limit, limits)),
                header_i: None,
            };
            return decide(recorder, decision, None);
        }
        let read = read(raw, section, limits);
        record_fields(recorder, (raw, section), limits, &read);
        let picked = pick(raw, section);
        let instances = picked.instances.len();
        let signatures = picked.signatures.len();
        record_verify(
            recorder,
            Verify::Checked {
                instances,
                signatures,
            },
        );
        let header_d = header_d(raw, section, limits);
        let invalid = match read {
            Ok(Some(fields)) => {
                return Checking::start(raw, fields, header_d, (time, time_checks), recorder);
            }
            Ok(None) => {
                let none = Some(NONE_TEXT.to_owned());
                let decision = Decision {
                    state: Dkim2State::None,
                    reason: Dkim2Reason::NoFields,
                    draft_text: none.clone(),
                    text: none,
                    header_i: None,
                };
                return decide(recorder, decision, header_d);
            }
            Err(invalid) => invalid,
        };
        let reason = match invalid.limit() {
            Some(limit) => Dkim2Reason::Limit(limit),
            None => Dkim2Reason::Fields {
                step: Position {
                    path: decided_step(raw, section, &invalid),
                },
            },
        };
        let decision = Decision {
            state: Dkim2State::Permerror,
            reason,
            draft_text: invalid.draft_text(raw),
            text: invalid.text(raw, limits),
            header_i: header_i(raw, section, limits, &invalid),
        };
        decide(recorder, decision, header_d)
    }

    /// Finishes an evaluation that is still checking, once the later checks of draft-09 §14 ran,
    /// with `later`, the first of them that decided, if one did. A decided evaluation stays as
    /// it is.
    pub(crate) fn finish(self, recorder: &mut Recorder, later: Option<Decision>) -> Evaluation {
        match self {
            Evaluation::Checking(checking) => checking.finish(recorder, later),
            decided @ Evaluation::Decided(_) => decided,
        }
    }

    /// The result, once decided.
    pub(crate) fn result(&self) -> Option<&Dkim2Result> {
        match self {
            Evaluation::Decided(result) => Some(result),
            Evaluation::Checking(_) => None,
        }
    }
}

impl Checking {
    /// Runs the timestamp checks of draft-09 §14.3 on `fields`, read from the header section
    /// `raw`, at the time of `time`, with time checks on or off, and records their steps. A
    /// failure decides the result, since no check of §14 runs after it.
    fn start(
        raw: &[u8],
        fields: Fields,
        header_d: Option<Data>,
        time: (VerificationTime, bool),
        recorder: &mut Recorder,
    ) -> Evaluation {
        let (time, on) = time;
        let timestamps = timestamps::check(&fields, time, on);
        record_timestamps(recorder, raw, &fields, &timestamps);
        let Some((failure, path)) = failed_stamp(&timestamps) else {
            return Evaluation::Checking(Box::new(Checking { fields, header_d }));
        };
        let text = failure.draft_text(raw, &fields);
        let header_i = match digits(raw, &fields, failure.at) {
            Some(digits) => Some(sender(digits.as_bytes())),
            None => None,
        };
        let decision = Decision {
            state: Dkim2State::Fail,
            reason: Dkim2Reason::Timestamps {
                step: Position { path },
            },
            draft_text: text.clone(),
            text,
            header_i,
        };
        decide(recorder, decision, header_d)
    }

    /// Records `dkim2.result` for `later`, the first of the later checks that decided, or else
    /// for PASS.
    fn finish(self, recorder: &mut Recorder, later: Option<Decision>) -> Evaluation {
        let decision = match later {
            Some(decision) => decision,
            // draft-09 §13, §14.1: a message that passes every check is a Fully Verified DKIM2
            // Message, which is PASS.
            None => Decision {
                state: Dkim2State::Pass,
                reason: Dkim2Reason::Verified,
                draft_text: None,
                text: None,
                header_i: None,
            },
        };
        decide(recorder, decision, self.header_d)
    }
}

/// Records `dkim2.result` for `decision`, with `header_d`, and gives the evaluation that it
/// decides. The step has `limit` exactly when the reason is `Limit` (ADR 0098).
fn decide(recorder: &mut Recorder, decision: Decision, header_d: Option<Data>) -> Evaluation {
    let state = match decision.state {
        Dkim2State::None | Dkim2State::Pass => None,
        Dkim2State::Fail => Some(State::Fail),
        Dkim2State::Temperror => Some(State::Temporary),
        Dkim2State::Permerror => Some(State::Permanent),
    };
    let limit = match &decision.reason {
        Dkim2Reason::Limit(limit) => Some(*limit),
        Dkim2Reason::NoFields
        | Dkim2Reason::Verified
        | Dkim2Reason::Fields { .. }
        | Dkim2Reason::Timestamps { .. }
        | Dkim2Reason::ChainOfCustody { .. }
        | Dkim2Reason::AwaitingSignature { .. }
        | Dkim2Reason::Keys { .. }
        | Dkim2Reason::Signatures { .. }
        | Dkim2Reason::Hashes { .. }
        | Dkim2Reason::AuthenticFrom { .. } => None,
    };
    let output = match (decision.state, state) {
        (_, Some(state)) => Output::NotPass {
            state,
            draft_text: decision.draft_text.clone(),
            limit,
        },
        (Dkim2State::Pass, None) => Output::Pass,
        (_, None) => Output::None,
    };
    record_result(recorder, &output);
    Evaluation::Decided(Box::new(Dkim2Result {
        state: decision.state,
        reason: decision.reason,
        draft_text: decision.draft_text,
        text: decision.text,
        header_d,
        header_i: decision.header_i,
        position: Position {
            path: vec![SLOT, RESULT],
        },
    }))
}

#[cfg(test)]
mod tests {
    use super::{Decision, Evaluation, NONE_TEXT};
    use crate::dkim2::field_steps::tests::{Events, at, events, has, holds};
    use crate::dkim2::fields::set::tests::{header, instance, limited, section, signature};
    use crate::dkim2::timestamps::tests::header as timestamped;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Data, Dkim2Reason, Dkim2Result, Dkim2State, HeaderLimit, Level, Limit, Limits};
    use crate::{Position, VerificationTime};

    /// The verification time of the scenarios.
    const NOW: u64 = 1_700_000_000;

    /// The state and the reason of a result, then its draft string, text, `header.d` and
    /// `header.i`.
    type Parts = (Dkim2State, Dkim2Reason, [Option<String>; 4]);

    /// The evaluation of a header section with `fields`, started under `limits` with the header
    /// limit `stopped` at `NOW` with time checks on, and its steps at `level`.
    fn started(
        fields: &[String],
        (limits, stopped): (&Limits, Option<HeaderLimit>),
        level: Level,
    ) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let evaluation = begin(&section(fields), (limits, stopped), true, &mut recorder);
        (evaluation, events(&mut recorder))
    }

    /// Starts the evaluation of the header section `raw` under `limits` with the header limit
    /// `stopped` at `NOW`, with time checks on or off, into `recorder`.
    fn begin(
        raw: &str,
        (limits, stopped): (&Limits, Option<HeaderLimit>),
        time_checks: bool,
        recorder: &mut Recorder,
    ) -> Evaluation {
        let header = (raw.as_bytes(), &split(raw.as_bytes()));
        let time = VerificationTime::from_unix_seconds(NOW).unwrap();
        Evaluation::start(header, stopped, (limits, time, time_checks), recorder)
    }

    /// The parts of the decided result of `fields`, started with no trace, which is at `[4,7]`.
    fn decided(fields: &[String], context: (&Limits, Option<HeaderLimit>)) -> Parts {
        let (evaluation, _) = started(fields, context, Level::Off);
        parts(evaluation.result().unwrap())
    }

    /// The parts of `result`, which is at `[4,7]`.
    fn parts(result: &Dkim2Result) -> Parts {
        let result = result.clone();
        assert_eq!(result.position, Position { path: vec![4, 7] });
        let (header_d, header_i) = (owned(&result.header_d), owned(&result.header_i));
        let strings = [result.draft_text, result.text, header_d, header_i];
        (result.state, result.reason, strings)
    }

    /// The evaluation of the header section `raw`, started at `NOW` with time checks on or off
    /// and finished after later checks of which `later` decided, and its steps at `level`.
    fn finished(
        raw: &str,
        time_checks: bool,
        later: Option<Decision>,
        level: Level,
    ) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let limits = Limits::default();
        let evaluation = begin(raw, (&limits, None), time_checks, &mut recorder);
        let evaluation = evaluation.finish(&mut recorder, later);
        (evaluation, events(&mut recorder))
    }

    /// The evaluation of the header section `raw`, started at `NOW` with time checks on or off,
    /// and its steps at `level`.
    fn begun(raw: &str, time_checks: bool, level: Level) -> (Evaluation, Events) {
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let evaluation = begin(raw, (&Limits::default(), None), time_checks, &mut recorder);
        (evaluation, events(&mut recorder))
    }

    /// The parts of the result of `raw` with time checks on or off: once the evaluation starts,
    /// when it decides then; once it finishes after later checks that pass; and once it
    /// finishes after the PERMERROR of `later`.
    fn outcomes(raw: &str, time_checks: bool) -> (Option<Parts>, Parts, Parts) {
        let (evaluation, _) = begun(raw, time_checks, Level::Off);
        let start = match evaluation.result() {
            Some(result) => Some(parts(result)),
            None => None,
        };
        let (passed, _) = finished(raw, time_checks, None, Level::Off);
        let (failed, _) = finished(raw, time_checks, Some(later()), Level::Off);
        let finish = (
            parts(passed.result().unwrap()),
            parts(failed.result().unwrap()),
        );
        (start, finish.0, finish.1)
    }

    /// A later check that gives PERMERROR: draft-09 §14.5, a key of the signature `i=1` that the
    /// DNS doesn't hold.
    fn later() -> Decision {
        let step = Position {
            path: vec![4, 4, 1, 1, 1],
        };
        let draft = some("PERMERROR: DKIM2-Signature i=1 public key one does not exist");
        Decision {
            state: Dkim2State::Permerror,
            reason: Dkim2Reason::Keys { step },
            draft_text: draft.clone(),
            text: draft,
            header_i: None,
        }
    }

    /// The parts of the result of `later` with `header.d` `void.test`, and of PASS.
    fn later_and_pass() -> (Parts, Parts) {
        let (later, domain) = (later(), some("void.test"));
        let strings = [later.draft_text, later.text, domain.clone(), None];
        let pass = (
            Dkim2State::Pass,
            Dkim2Reason::Verified,
            [None, None, domain, None],
        );
        ((later.state, later.reason, strings), pass)
    }

    /// The text of `data`, which the sender controls.
    fn owned(data: &Option<Data>) -> Option<String> {
        let data = data.as_ref()?;
        assert!(data.from.sender);
        Some(String::from_utf8(data.bytes.clone()).unwrap())
    }

    /// `text` as an owned string.
    fn some(text: &str) -> Option<String> {
        Some(text.to_owned())
    }

    /// The parameters of `dkim2.verify` with `checked`.
    fn counts(instances: u64, signatures: u64) -> String {
        format!(r#"{{"instances":{instances},"signatures":{signatures}}}"#)
    }

    /// A DKIM2-Signature `i=2` with `m=2` whose `rt=` path breaks its rule, below Message-Instance
    /// fields `m=2` and `m=1` and a DKIM2-Signature `i=1` with `m=1`.
    fn broken() -> Vec<String> {
        let path = "rt=PGJAdm9pZC50ZXN0Pg==";
        let broken = signature("2", "2").replace(path, &format!("{path},!"));
        vec![instance("2"), instance("1"), signature("1", "1"), broken]
    }

    /// DV2-058, DK2-013, AR-004, ADR 0093, ADR 0098, ADR 0099, draft-09 §14.1, §14.2: the result
    /// that the DKIM2 fields decide.
    #[test]
    fn dv2_058_the_result_of_the_fields() {
        let (limits, permerror) = (Limits::default(), Dkim2State::Permerror);
        let (one, domain) = (header(&["1"], &[("1", "1")]), some("void.test"));
        let field_count = limited(Limit::HeaderFieldCount, 2);
        let stopped = (&field_count, Some(HeaderLimit::HeaderFieldCount));
        let limit = Dkim2Reason::Limit(Limit::HeaderFieldCount);
        let text = some("PERMERROR: header section has more than 2 fields and malformed lines");
        let expected = (permerror, limit, [None, text, None, None]);
        assert_eq!(decided(&one, stopped), expected);
        let none = some(NONE_TEXT);
        let expected = (
            Dkim2State::None,
            Dkim2Reason::NoFields,
            [none.clone(), none, None, None],
        );
        assert_eq!(decided(&[], (&limits, None)), expected);
        let two = limited(Limit::MessageInstanceCount, 2);
        let over = header(&["3", "2", "1"], &[("1", "3")]);
        let limit = Dkim2Reason::Limit(Limit::MessageInstanceCount);
        let text = some("PERMERROR: more than 2 Message-Instance fields");
        let expected = (permerror, limit, [None, text, domain.clone(), None]);
        assert_eq!(decided(&over, (&two, None)), expected);
        let small = limited(Limit::RecipeSize, 1);
        let recipes = [
            instance("1").replace("BBBB", "BBBB; r=e30="),
            one[1].clone(),
        ];
        let text = some("PERMERROR: Message-Instance m=1 JSON is unacceptably complex");
        let limit = Dkim2Reason::Limit(Limit::RecipeSize);
        let expected = (
            permerror,
            limit,
            [text.clone(), text, domain.clone(), some("1")],
        );
        assert_eq!(decided(&recipes, (&small, None)), expected);
        let missing = header(&["1"], &[("1", "1"), ("2", "2")]);
        let cases = [
            (broken(), vec![4, 1, 4], "DKIM2-Signature i=2 syntax error"),
            (missing, vec![4, 1], "Message-Instance m=2 missing"),
        ];
        for (fields, path, problem) in cases {
            let reason = Dkim2Reason::Fields {
                step: Position { path },
            };
            let text = some(&format!("PERMERROR: {problem}"));
            let expected = (
                permerror,
                reason,
                [text.clone(), text, domain.clone(), some("2")],
            );
            assert_eq!(decided(&fields, (&limits, None)), expected);
        }
        let valid = header(&["2", "1"], &[("2", "2"), ("1", "1")]);
        let (evaluation, _) = started(&valid, (&limits, None), Level::Off);
        let Evaluation::Checking(checking) = evaluation else {
            panic!("the fields decided");
        };
        let fields = &checking.fields;
        assert_eq!((fields.instances.len(), fields.signatures.len()), (2, 2));
    }

    /// STEP-249, TRC-002, DK2-013, draft-09 §14.1, §14.2: the steps of an evaluation that the
    /// DKIM2 fields decide, or that goes on to the later checks.
    #[test]
    fn step_249_the_steps_of_the_fields() {
        let (limits, field_count) = (Limits::default(), limited(Limit::HeaderFieldCount, 2));
        let stopped = (&field_count, Some(HeaderLimit::HeaderFieldCount));
        let (_, events) = started(&header(&["1"], &[("1", "1")]), stopped, Level::Full);
        let limit = r#"{"limit":"header_field_count"}"#;
        has(&events, &[4], ("dkim2.verify", "permerror"), limit);
        has(&events, &[4, 7], ("dkim2.result", "permerror"), limit);
        holds(&events, &[], &[r#""events":2"#], &[]);
        let (_, events) = started(&[], (&limits, None), Level::Full);
        has(&events, &[4], ("dkim2.verify", "checked"), &counts(0, 0));
        has(&events, &[4, 7], ("dkim2.result", "none"), "{}");
        assert!(at(&events, &[4, 1]).is_none(), "{events:?}");
        for level in [Level::Full, Level::Summary] {
            let (_, events) = started(&broken(), (&limits, None), level);
            has(&events, &[4], ("dkim2.verify", "checked"), &counts(2, 2));
            for (position, code) in [
                (
                    &[4, 1][..],
                    r#""code":"dkim2.fields","outcome":"permerror""#,
                ),
                (
                    &[4, 1, 4][..],
                    r#""code":"dkim2.field","outcome":"permerror""#,
                ),
                (
                    &[4, 7][..],
                    r#""code":"dkim2.result","outcome":"permerror""#,
                ),
            ] {
                holds(&events, position, &[code], &[]);
            }
            let other = at(&events, &[4, 1, 3]);
            assert_eq!(other.is_none(), level == Level::Summary, "{events:?}");
        }
        let valid = header(&["2", "1"], &[("2", "2"), ("1", "1")]);
        for level in [Level::Full, Level::Summary] {
            let (_, events) = started(&valid, (&limits, None), level);
            has(&events, &[4], ("dkim2.verify", "checked"), &counts(2, 2));
            let fields = at(&events, &[4, 1]);
            assert_eq!(fields.is_none(), level == Level::Summary, "{events:?}");
            assert!(at(&events, &[4, 7]).is_none(), "{events:?}");
        }
    }

    /// DV2-059, DK2-013, TIM-002, ADR 0099, authres-02 §3.2.2, draft-09 §14.1, §14.3: a timestamp
    /// that fails decides the result once the evaluation starts.
    #[test]
    fn dv2_059_the_timestamps_decide_first() {
        let expired = timestamped(&[("2", "1699827200"), ("1", "1698704000")]);
        let in_bounds = timestamped(&[("2", "1700000000"), ("1", "1700000000")]);
        let ((failed, pass), domain) = (later_and_pass(), some("void.test"));
        let reason = Dkim2Reason::Timestamps {
            step: Position {
                path: vec![4, 2, 1],
            },
        };
        let text = some("FAIL: DKIM2-Signature i=1 signature expired");
        let stale = (
            Dkim2State::Fail,
            reason,
            [text.clone(), text, domain, some("1")],
        );
        let stopped = (Some(stale.clone()), stale.clone(), stale);
        let checking = (None, pass, failed);
        for (raw, on, expected) in [
            (&expired, true, &stopped),
            (&expired, false, &checking),
            (&in_bounds, true, &checking),
        ] {
            assert_eq!(&outcomes(raw, on), expected, "{raw}");
        }
    }

    /// STEP-250, TRC-002, TIM-004, draft-09 §14.1, §14.3: the timestamp steps and `dkim2.result`
    /// once the evaluation starts, for a timestamp that fails.
    #[test]
    fn step_250_the_steps_of_the_timestamps() {
        let expired = timestamped(&[("2", "1699827200"), ("1", "1698704000")]);
        let (_, events) = begun(&expired, true, Level::Summary);
        let fail = r#""outcome":"fail""#;
        for (position, code) in [
            (&[4, 2][..], r#""code":"dkim2.timestamps""#),
            (&[4, 2, 1][..], r#""code":"dkim2.timestamp""#),
        ] {
            holds(&events, position, &[code, fail], &[]);
        }
        let text = "FAIL: DKIM2-Signature i=1 signature expired";
        let params = format!(r#"{{"draft_text":{{"text":"{text}","from":["sender"]}}}}"#);
        has(&events, &[4, 7], ("dkim2.result", "fail"), &params);
        assert!(at(&events, &[4, 3]).is_none(), "{events:?}");
        let in_bounds = timestamped(&[("2", "1700000000"), ("1", "1700000000")]);
        let (_, events) = finished(&in_bounds, true, None, Level::Summary);
        assert!(at(&events, &[4, 2]).is_none(), "{events:?}");
        has(&events, &[4, 7], ("dkim2.result", "pass"), "{}");
    }
}
