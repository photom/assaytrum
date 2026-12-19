//! The DKIM2 evaluation of one message (DK2-013). It reads the DKIM2 fields of the header
//! section and decides the result of draft-09 §14.2; a message whose fields pass waits for the
//! later checks. The steps go under the `dkim2` slot.
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use super::field_steps::{decided_step, record_fields};
use super::fields::set::{Fields, pick, read};
use super::properties::{header_d, header_i};
use super::result_steps::{Output, RESULT, Verify, record_result, record_verify};
use super::{Dkim2Reason, Dkim2Result, Dkim2State, State, section_text};
use crate::dkim2::codes::SLOT;
use crate::header::section::HeaderSection;
use crate::trace::recorder::Recorder;
use crate::{HeaderLimit, Limits, Position};

/// The string of draft-09 §14.2 for a message with no DKIM2 field, which ADR 0093 gives as both
/// the draft string and the text.
const NONE_TEXT: &str = "NONE: No DKIM2 header fields found";

/// The DKIM2 evaluation of one message.
pub(crate) enum Evaluation {
    /// The result is decided.
    Decided(Box<Dkim2Result>),
    /// The fields passed draft-09 §14.2, and the later checks decide.
    Checking(Box<Fields>),
}

impl Evaluation {
    /// Starts the evaluation of `raw`, the header section that `section` splits, with
    /// `header_limit`, the header limit that stopped the splitter, if one did (SAF-002), under
    /// `limits`. It records `dkim2.verify`, the steps of draft-09 §14.2, and `dkim2.result` when
    /// they decide.
    pub(crate) fn start(
        (raw, section): (&[u8], &HeaderSection),
        header_limit: Option<HeaderLimit>,
        limits: &Limits,
        recorder: &mut Recorder,
    ) -> Evaluation {
        if let Some(limit) = header_limit {
            record_verify(recorder, Verify::Stopped(limit));
            // A header limit stops DKIM2 before any field, so no property can be read.
            let result = Dkim2Result {
                state: Dkim2State::Permerror,
                reason: Dkim2Reason::Limit(limit.limit()),
                draft_text: None,
                text: Some(section_text(limit, limits)),
                header_d: None,
                header_i: None,
                position: result_position(),
            };
            return decide(recorder, result);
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
        let invalid = match read {
            Ok(Some(fields)) => return Evaluation::Checking(Box::new(fields)),
            Ok(None) => {
                let result = Dkim2Result {
                    state: Dkim2State::None,
                    reason: Dkim2Reason::NoFields,
                    draft_text: Some(NONE_TEXT.to_owned()),
                    text: Some(NONE_TEXT.to_owned()),
                    header_d: None,
                    header_i: None,
                    position: result_position(),
                };
                return decide(recorder, result);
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
        let result = Dkim2Result {
            state: Dkim2State::Permerror,
            reason,
            draft_text: invalid.draft_text(raw),
            text: invalid.text(raw, limits),
            header_d: header_d(raw, section, limits),
            header_i: header_i(raw, section, limits, &invalid),
            position: result_position(),
        };
        decide(recorder, result)
    }

    /// The result, once decided.
    pub(crate) fn result(&self) -> Option<&Dkim2Result> {
        match self {
            Evaluation::Decided(result) => Some(result),
            Evaluation::Checking(_) => None,
        }
    }
}

/// The position of `dkim2.result`.
fn result_position() -> Position {
    Position {
        path: vec![SLOT, RESULT],
    }
}

/// Records `dkim2.result` for `result`, and gives the evaluation that it decides. The step has
/// `limit` exactly when the reason is `Limit` (ADR 0098).
fn decide(recorder: &mut Recorder, result: Dkim2Result) -> Evaluation {
    let state = match result.state {
        Dkim2State::None | Dkim2State::Pass => None,
        Dkim2State::Fail => Some(State::Fail),
        Dkim2State::Temperror => Some(State::Temporary),
        Dkim2State::Permerror => Some(State::Permanent),
    };
    let limit = match &result.reason {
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
    let output = match (result.state, state) {
        (_, Some(state)) => Output::NotPass {
            state,
            draft_text: result.draft_text.clone(),
            limit,
        },
        (Dkim2State::Pass, None) => Output::Pass,
        (_, None) => Output::None,
    };
    record_result(recorder, &output);
    Evaluation::Decided(Box::new(result))
}

#[cfg(test)]
mod tests {
    use super::{Evaluation, NONE_TEXT};
    use crate::dkim2::field_steps::tests::{Events, at, events, has, holds};
    use crate::dkim2::fields::set::tests::{header, instance, limited, section, signature};
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::{Data, Dkim2Reason, Dkim2State, HeaderLimit, Level, Limit, Limits, Position};

    /// The state and the reason of a result, then its draft string, text, `header.d` and
    /// `header.i`.
    type Parts = (Dkim2State, Dkim2Reason, [Option<String>; 4]);

    /// The evaluation of a header section with `fields`, started under `limits` with the header
    /// limit `stopped`, and its steps at `level`.
    fn started(
        fields: &[String],
        (limits, stopped): (&Limits, Option<HeaderLimit>),
        level: Level,
    ) -> (Evaluation, Events) {
        let raw = section(fields);
        let mut recorder = Recorder::new(level, None, 1 << 20);
        let header = (raw.as_bytes(), &split(raw.as_bytes()));
        let evaluation = Evaluation::start(header, stopped, limits, &mut recorder);
        (evaluation, events(&mut recorder))
    }

    /// The parts of the decided result of `fields`, started with no trace, which is at `[4,7]`.
    fn decided(fields: &[String], context: (&Limits, Option<HeaderLimit>)) -> Parts {
        let (evaluation, _) = started(fields, context, Level::Off);
        let result = evaluation.result().unwrap().clone();
        assert_eq!(result.position, Position { path: vec![4, 7] });
        let (header_d, header_i) = (owned(&result.header_d), owned(&result.header_i));
        let strings = [result.draft_text, result.text, header_d, header_i];
        (result.state, result.reason, strings)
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
        let Evaluation::Checking(fields) = evaluation else {
            panic!("the fields decided");
        };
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
}
