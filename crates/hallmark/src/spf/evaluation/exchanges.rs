//! The exchanges of an `mx` term (RFC 7208 §5.4): the MX answer, the limit
//! of 10 MX records (§4.6.4), and the names of the exchanges. Their address
//! questions come in the next change.

use super::lookups::Pending;
use super::terms::{Terms, range, record_term};
use super::{Evaluation, State, step};
use crate::dns::codes::{Lookup, record_lookup};
use crate::dns::{QuestionType, Record};
use crate::spf::codes::SpfCode;
use crate::spf::macros;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Position, Value};

/// The most MX records an `mx` term reads (RFC 7208 §4.6.4).
const MX_LIMIT: usize = 10;

impl Evaluation {
    /// Takes the MX answer of an `mx` term that holds records: more than 10
    /// give `permerror` (RFC 7208 §4.6.4), and otherwise each exchange gets an
    /// address question. An exchange whose name has no lookup form matches
    /// nothing and asks nothing.
    pub(super) fn start_exchanges(
        &mut self,
        terms: Terms,
        pending: Pending,
        lookup: &Lookup<'_>,
        records: &[Record],
        recorder: &mut Recorder,
    ) {
        let position = pending.position;
        let child = [position.as_slice(), &[2]].concat();
        let mut count = 0;
        let mut names = 0;
        for record in records {
            if let Record::Mx { exchange, .. } = record {
                count += 1;
                names += usize::from(lookup_form(exchange).is_some());
            }
        }
        let over = count > MX_LIMIT;
        record_lookup(
            recorder,
            &child,
            QuestionType::Mx,
            &pending.asked,
            lookup,
            over,
        );
        let term = Position {
            path: position.clone(),
        };
        if over {
            if recorder.records() {
                let count = Value::Count(crate::trace::wide(count));
                let params = [("term", Value::Position(term.clone())), ("count", count)];
                let after = [position.as_slice(), &[3]].concat();
                let cite = ["RFC 7208 §4.6.4"];
                let limit = step(&after, &SpfCode::LimitMx, "permerror", &params, &cite);
                recorder.record(&Step {
                    decided: true,
                    ..limit
                });
            }
            self.record_mx_term(&terms, pending.directive, &position, "permerror", recorder);
            return self.end(SpfOutcome::Permerror, SpfReason::MxLimit { term }, recorder);
        }
        if names == 0 {
            self.record_mx_term(&terms, pending.directive, &position, "no_match", recorder);
            return self.run_terms(terms, recorder);
        }
        // The address questions of the exchanges come in the next change.
        self.state = State::Terms(terms);
    }

    /// Records the `spf.term` step of the `mx` term at `directive`.
    fn record_mx_term(
        &self,
        terms: &Terms,
        directive: usize,
        position: &[u64],
        outcome: &'static str,
        recorder: &mut Recorder,
    ) {
        let Some(found) = terms.record.directives.get(directive) else {
            return;
        };
        let text = range(&terms.text, &found.term);
        let counters = self.counters;
        record_term(
            recorder,
            position,
            text,
            &found.mechanism,
            found.qualifier,
            outcome,
            counters,
        );
    }
}

/// The name of an exchange in lookup form without a final dot, or `None`
/// when it has none: not ASCII, empty, over 253 characters, or with an empty
/// label or one over 63 octets (ADS-004). A name from DNS is never cut, as
/// a macro expansion is (RFC 7208 §7.3).
fn lookup_form(exchange: &[u8]) -> Option<&[u8]> {
    if !exchange.is_ascii() {
        return None;
    }
    let name = match exchange.strip_suffix(b".") {
        Some(relative) => relative,
        None => exchange,
    };
    if name.is_empty() || name.len() > 253 {
        return None;
    }
    macros::target(name).ok()
}
