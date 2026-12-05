//! The explanation of a `fail` (RFC 7208 §6.2), from the `exp=` of the record
//! whose own term gave it: the target's after a `redirect`, never an include
//! target's. Any problem leaves none. The step is child 6 + n of that
//! record's `spf.check_host`, for a record of n terms.

use super::frames::Frame;
use super::lookups::{Target, envelope, macro_letters};
use super::{Evaluation, State, step};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType, Record};
use crate::spf::codes::SpfCode;
use crate::spf::macros::explain_string;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Parties, Value};

/// A `fail` that waits for the TXT answer of its explanation.
pub(super) struct Explaining {
    /// The reason of the `fail`.
    reason: SpfReason,
    /// The position of the `spf.explanation` step.
    position: Vec<u64>,
    /// The TXT question in lookup form, and as the trace gives it.
    pub(super) name: String,
    asked: Data,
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
        let position = self.frame.at(&[6 + terms]);
        let letters = macro_letters(&spec);
        let child = [position.as_slice(), &[1]].concat();
        match self.target(&spec, false, &letters, &child, None, recorder) {
            Target::Valid(name, asked) => {
                let explaining = Explaining {
                    reason,
                    position,
                    name,
                    asked,
                };
                self.state = State::Explaining(explaining);
            }
            Target::Invalid(..) | Target::Broken => {
                record_explanation(recorder, &position, None, &Err("invalid_target"));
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
        let position = explaining.position.as_slice();
        let child = [position, &[2]].concat();
        let asked = &explaining.asked;
        record_lookup(recorder, &child, QuestionType::Txt, asked, lookup, false);
        let (text, explanation) = match lookup {
            Lookup::Answer(Answer::Records(records)) => self.explain(records),
            Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => (None, Err("no_record")),
            Lookup::Answer(Answer::TemporaryFailure(_)) | Lookup::Limited(_) => {
                (None, Err("dns_error"))
            }
        };
        record_explanation(recorder, position, text.as_deref(), &explanation);
        self.explained(explaining.reason, explanation.ok(), recorder);
    }

    /// The text of the TXT answer as fetched, when it holds one record, and
    /// its expansion, or why it gives none (RFC 7208 §6.2, §7.1).
    fn explain(&self, records: &[Record]) -> (Option<Vec<u8>>, Result<Data, &'static str>) {
        let strings = match records {
            [Record::Txt(strings)] => strings,
            [] => return (None, Err("no_record")),
            _ => return (None, Err("several_records")),
        };
        let text = strings.concat();
        if !text.is_ascii() {
            return (Some(text), Err("not_ascii"));
        }
        if explain_string(&text).is_err() {
            return (Some(text), Err("syntax"));
        }
        let Some(expanded) = self.expand(&text, &self.frame.domain.bytes, None) else {
            return (Some(text), Err("syntax"));
        };
        // The explanation string itself must be US-ASCII, after `%{l}` or
        // `%{s}` expanded the local part (§6.2).
        if !expanded.is_ascii() {
            return (Some(text), Err("not_ascii"));
        }
        let explanation = Data {
            bytes: expanded,
            from: Parties {
                caller: false,
                dns: true,
                sender: envelope(&macro_letters(&text)),
            },
        };
        (Some(text), Ok(explanation))
    }

    /// Ends with the `fail` and its explanation, if it has one.
    fn explained(&mut self, reason: SpfReason, explanation: Option<Data>, recorder: &mut Recorder) {
        let mut result = self.subject.finish(SpfOutcome::Fail, reason, recorder);
        result.explanation = explanation;
        self.state = State::Done(result);
    }
}

/// Records `spf.explanation` at `position`: the text as fetched, and the
/// explanation or why there is none.
fn record_explanation(
    recorder: &mut Recorder,
    position: &[u64],
    text: Option<&[u8]>,
    explanation: &Result<Data, &'static str>,
) {
    if !recorder.records() {
        return;
    }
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
            ("unexplained", false)
        }
    };
    let cite = ["RFC 7208 §6.2"];
    let explanation = step(position, &SpfCode::Explanation, outcome, &params, &cite);
    // Only an explanation that the result carries is on its decided path.
    recorder.record(&Step {
        decided,
        ..explanation
    });
}
