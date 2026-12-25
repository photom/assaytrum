//! The explanation of a `fail` (RFC 7208 §6.2), from the `exp=` of the record
//! whose own term gave it: the target's after a `redirect`, never an include
//! target's. Any problem leaves none. The step is child 6 + n of that
//! record's `spf.check_host`, for a record of n terms.

use super::frames::{EXPLANATION_BASE, Frame};
use super::lookups::{Shown, Target, envelope, macro_letters};
use super::validation::Resume;
use super::{Evaluation, State, step};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType, Record};
use crate::spf::codes::SpfCode;
use crate::spf::macros::explain_string;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Limit, Parties, Value};

/// The reason of `spf.explanation`, and the limit it names, when the check
/// refused a question of the explanation, past `dns_question_count`
/// (SAF-002).
pub(super) const REFUSED: (&Result<Data, &str>, Option<Limit>) =
    (&Err("limit"), Some(Limit::DnsQuestionCount));

/// A `fail` that waits for the TXT answer of its explanation.
pub(super) struct Explaining {
    /// The reason of the `fail`.
    reason: SpfReason,
    /// The child of the frame at which the `spf.explanation` step goes. Only
    /// the trace reads its place, which it builds when it records (TRC-004).
    child: u64,
    /// The TXT question in lookup form, and as the trace gives it.
    pub(super) name: String,
    asked: Shown,
}

impl Evaluation {
    /// Starts the explanation of a `fail` that `source`, the frame whose own
    /// term gave it, may explain with its `exp=` (RFC 7208 §6.2). An invalid
    /// target leaves no explanation (REC-015).
    pub(super) fn start_explanation(
        &mut self,
        source: Frame,
        reason: SpfReason,
        recorder: &mut Recorder,
    ) {
        let Frame { base, domain, exp } = source;
        let Some((spec, terms)) = exp else {
            return self.explained(reason, None, recorder);
        };
        // The expansion takes `%{d}` from the frame whose record holds `exp=`.
        self.frame = Frame {
            base,
            domain,
            exp: None,
        };
        let child = EXPLANATION_BASE + terms;
        if macro_letters(&spec).contains(&b'p') {
            return self.start_validation(Resume::Explanation(reason, spec, child));
        }
        self.explain_target(reason, child, &spec, None, recorder);
    }

    /// Expands the `exp=` target `spec`, with `validated` for `%{p}`, and asks
    /// for its TXT record. An invalid target leaves no explanation (REC-015).
    pub(super) fn explain_target(
        &mut self,
        reason: SpfReason,
        child: u64,
        spec: &[u8],
        validated: Option<&str>,
        recorder: &mut Recorder,
    ) {
        let letters = macro_letters(spec);
        let place = (self.frame.base.as_slice(), &[child, EXPLANATION_TARGET][..]);
        match self.target(spec, false, &letters, place, validated, recorder) {
            Target::Valid(name, asked) => {
                let explaining = Explaining {
                    reason,
                    child,
                    name,
                    asked,
                };
                self.state = State::Explaining(explaining);
            }
            Target::Invalid(..) | Target::Broken => {
                let invalid = (&Err("invalid_target"), None);
                record_explanation(recorder, (&self.frame.base, child), None, invalid);
                self.explained(reason, None, recorder);
            }
        }
    }

    /// Takes the TXT answer of the explanation, and ends with the `fail`.
    pub(super) fn answer_explanation(
        &mut self,
        explaining: Explaining,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        let child = explaining.child;
        // The check refused the question, so it has no lookup step (SAF-002).
        if let Lookup::Limited(Limit::DnsQuestionCount) = lookup {
            record_explanation(recorder, (&self.frame.base, child), None, REFUSED);
            return self.explained(explaining.reason, None, recorder);
        }
        // The check kept the name only when the recorder records.
        if let Some(bytes) = explaining.asked.bytes() {
            let position = self.frame.at(&[child]);
            let txt = (QuestionType::Txt, bytes, explaining.asked.from);
            record_lookup(
                recorder,
                (&position, EXPLANATION_LOOKUP),
                txt,
                lookup,
                false,
            );
        }
        let fetched = match lookup {
            Lookup::Answer(Answer::Records(records)) => fetched(records),
            Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => Err((None, "no_record")),
            Lookup::Answer(Answer::TemporaryFailure(_)) | Lookup::Limited(_) => {
                Err((None, "dns_error"))
            }
        };
        let reason = explaining.reason;
        match fetched {
            Err((text, why)) => {
                let at = (self.frame.base.as_slice(), child);
                record_explanation(recorder, at, text.as_deref(), (&Err(why), None));
                self.explained(reason, None, recorder);
            }
            // `%{p}` in the text needs its lookups first (§7.3).
            Ok(text) if macro_letters(&text).contains(&b'p') => {
                self.start_validation(Resume::Text(reason, text, child));
            }
            Ok(text) => self.explain_text(reason, child, &text, None, recorder),
        }
    }

    /// Expands the fetched `text` of the explanation, with `validated` for
    /// `%{p}`, and ends with the `fail`. The result must be US-ASCII, after
    /// `%{l}` or `%{s}` expanded the local part (RFC 7208 §6.2), and text that
    /// an SMTP reply can hold (ADR 0138).
    pub(super) fn explain_text(
        &mut self,
        reason: SpfReason,
        child: u64,
        text: &[u8],
        validated: Option<&str>,
        recorder: &mut Recorder,
    ) {
        let explanation = match self.expand(text, &self.frame.domain.bytes, validated) {
            None => Err("syntax"),
            Some(expanded) if !expanded.is_ascii() => Err("not_ascii"),
            Some(expanded) if !reply_text(&expanded) => Err("control_character"),
            Some(expanded) => Ok(Data {
                bytes: expanded,
                from: Parties {
                    caller: false,
                    dns: true,
                    sender: envelope(&macro_letters(text)),
                },
            }),
        };
        let at = (self.frame.base.as_slice(), child);
        record_explanation(recorder, at, Some(text), (&explanation, None));
        self.explained(reason, explanation.ok(), recorder);
    }

    /// Ends with the `fail` and its explanation, if it has one.
    pub(super) fn explained(
        &mut self,
        reason: SpfReason,
        explanation: Option<Data>,
        recorder: &mut Recorder,
    ) {
        let mut result = self.subject.finish(SpfOutcome::Fail, reason, recorder);
        result.explanation = explanation;
        self.state = State::Done(result);
    }
}

/// Whether an SMTP reply can hold the ASCII `text`: a `textstring` has printable
/// characters, spaces and tabs (RFC 5321 §4.2).
fn reply_text(text: &[u8]) -> bool {
    for octet in text {
        if octet.is_ascii_control() && *octet != b'\t' {
            return false;
        }
    }
    true
}

/// The text of a TXT answer of one record, as fetched, or why it gives no
/// explanation, with the text when there was one record (RFC 7208 §6.2,
/// §7.1).
fn fetched(records: &[Record]) -> Result<Vec<u8>, (Option<Vec<u8>>, &'static str)> {
    let strings = match records {
        [Record::Txt(strings)] => strings,
        [] => return Err((None, "no_record")),
        _ => return Err((None, "several_records")),
    };
    let text = strings.concat();
    if !text.is_ascii() {
        return Err((Some(text), "not_ascii"));
    }
    if explain_string(&text).is_err() {
        return Err((Some(text), "syntax"));
    }
    Ok(text)
}

/// `spf.target`, child 1 of `spf.explanation` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const EXPLANATION_TARGET: u64 = 1;

/// `dns.txt`, the TXT lookup, child 2 of `spf.explanation` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
const EXPLANATION_LOOKUP: u64 = 2;

/// The first lookup that `%{p}` in the fetched text makes, `dns.ptr`, child 3 of
/// `spf.explanation` after `spf.target` and `dns.txt`, and the base of the address lookups of its
/// names, at this child + j for the j-th name, counted from 1 in the order of the answer ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
pub(super) const TEXT_P_LOOKUP: u64 = 3;

/// Records `spf.explanation` at `position`: the text as fetched, and the
/// explanation or why there is none.
pub(super) fn record_explanation(
    recorder: &mut Recorder,
    (parent, child): (&[u64], u64),
    text: Option<&[u8]>,
    (explanation, limit): (&Result<Data, &'static str>, Option<Limit>),
) {
    if !recorder.records() {
        return;
    }
    let position = [parent, &[child]].concat();
    let mut params = Vec::new();
    if let Some(text) = text {
        params.push(("text", dns_data(text)));
    }
    let (outcome, decided) = match explanation {
        Ok(data) => {
            params.push(("explanation", Value::Data(data.clone())));
            ("explained", true)
        }
        Err(reason) => {
            params.push(("reason", Value::Keyword((*reason).to_owned())));
            if let Some(limit) = limit {
                params.push(("limit", Value::Keyword(limit.name().to_owned())));
            }
            ("unexplained", false)
        }
    };
    let cite = ["RFC 7208 §6.2"];
    let explanation = step(&position, &SpfCode::Explanation, outcome, &params, &cite);
    // Only an explanation that the result carries is on its decided path.
    recorder.record(&Step {
        decided,
        ..explanation
    });
}
