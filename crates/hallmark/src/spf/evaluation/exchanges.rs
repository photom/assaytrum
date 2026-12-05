//! The exchanges of an `mx` term (RFC 7208 §5.4): the MX answer, the limit
//! of 10 MX records (§4.6.4), and the address question of each exchange.
//! The questions go out together, and the term decides in the order of the
//! MX answer. The answers wait until the term decides, so the result and the
//! trace don't depend on the order in which they arrive (TRC-012).

use super::lookups::Pending;
use super::terms::{Terms, in_ip4, in_ip6, outcome_of, range, record_term};
use super::{Evaluation, State, step};
use crate::dns::codes::{Lookup, record_lookup};
use crate::dns::{Answer, QuestionType, Record};
use crate::spf::codes::SpfCode;
use crate::spf::macros;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Limit, Parties, Position, Value};
use std::net::IpAddr;

/// The most MX records an `mx` term reads (RFC 7208 §4.6.4).
const MX_LIMIT: usize = 10;

/// The parties of an exchange name, which a DNS publisher controls (TRC-013).
const FROM_DNS: Parties = Parties {
    caller: false,
    dns: true,
    sender: false,
};

/// An `mx` term that waits for the addresses of its exchanges.
pub(super) struct Exchanges {
    /// A for an IPv4 client, AAAA for an IPv6 one (RFC 7208 §5).
    pub(super) record_type: QuestionType,
    /// The exchanges, by their place in the MX answer.
    names: Vec<Exchange>,
    /// The term's position in the trace, and its directive in the record.
    position: Vec<u64>,
    directive: usize,
    /// The CIDR lengths of the term.
    ip4: u8,
    ip6: u8,
}

/// One exchange of the MX answer.
struct Exchange {
    /// The record's place in the MX answer, from 0, which gives the position
    /// of its address step.
    index: u64,
    /// The name to ask, in lookup form without a final dot.
    name: String,
    /// The answer, once it came.
    answer: Option<Stored>,
}

/// An answer that an exchange holds until the term decides.
enum Stored {
    /// The resolver's answer.
    Answer(Answer),
    /// A temporary failure because the answer went over a limit.
    Limited(Limit),
}

/// Where the exchanges stand, in the order of the MX answer.
enum Verdict {
    /// An exchange before the first that decides has no answer yet.
    Wait,
    /// Every exchange answered, and none decides: the term doesn't match.
    Miss,
    /// The exchange at this place decides the term.
    Decided(usize, Decision),
}

/// How an exchange decides the term.
enum Decision {
    /// It has an address in the client's network.
    Match,
    /// Its question failed: the name, and the resolver's description or the
    /// limit.
    Failed(String, Option<Vec<u8>>, Option<Limit>),
}

/// What an exchange's answer means for the term.
enum Outcome {
    /// An address in the client's network.
    Match,
    /// No address in the network, or none at all.
    Miss,
    /// A temporary failure, with the resolver's description or the limit.
    Failed(Option<Vec<u8>>, Option<Limit>),
}

impl Exchanges {
    /// The questions the term still waits for.
    pub(super) fn questions(&self) -> Vec<(QuestionType, &str)> {
        let mut questions = Vec::new();
        for exchange in &self.names {
            let name = exchange.name.as_str();
            if exchange.answer.is_none() && !asks(&questions, name) {
                questions.push((self.record_type, name));
            }
        }
        questions
    }

    /// Whether the term waits for this question.
    pub(super) fn waits_for(&self, record_type: QuestionType, name: &str) -> bool {
        if record_type != self.record_type {
            return false;
        }
        for exchange in &self.names {
            if exchange.answer.is_none() && exchange.name.eq_ignore_ascii_case(name) {
                return true;
            }
        }
        false
    }
}

/// Whether `questions` already holds `name`, without regard to ASCII case.
fn asks(questions: &[(QuestionType, &str)], name: &str) -> bool {
    for (_, asked) in questions {
        if asked.eq_ignore_ascii_case(name) {
            return true;
        }
    }
    false
}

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
        lengths: (u8, u8),
        recorder: &mut Recorder,
    ) {
        let (ip4, ip6) = lengths;
        let position = pending.position;
        let child = [position.as_slice(), &[2]].concat();
        let mut count = 0;
        let mut names = Vec::new();
        for record in records {
            let Record::Mx { exchange, .. } = record else {
                continue;
            };
            // The exchange's place among the MX records gives its step.
            let index = crate::trace::wide(count);
            count += 1;
            if let Some(name) = lookup_name(exchange) {
                names.push(Exchange {
                    index,
                    name,
                    answer: None,
                });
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
        if names.is_empty() {
            self.record_mx_term(&terms, pending.directive, &position, "no_match", recorder);
            return self.run_terms(terms, recorder);
        }
        let record_type = match self.subject.client.to_canonical() {
            IpAddr::V4(_) => QuestionType::A,
            IpAddr::V6(_) => QuestionType::Aaaa,
        };
        let exchanges = Exchanges {
            record_type,
            names,
            position,
            directive: pending.directive,
            ip4,
            ip6,
        };
        self.state = State::Exchanges(terms, exchanges);
    }

    /// Takes the answer for an exchange, and decides the term once the
    /// exchanges before the first that decides it have their answers.
    pub(super) fn answer_exchange(
        &mut self,
        terms: Terms,
        mut exchanges: Exchanges,
        name: &str,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        for exchange in &mut exchanges.names {
            if exchange.answer.is_none() && exchange.name.eq_ignore_ascii_case(name) {
                exchange.answer = Some(store(lookup));
            }
        }
        let client = self.subject.client.to_canonical();
        let (deciding, decision) = match decide(&exchanges, client) {
            Verdict::Wait => {
                self.state = State::Exchanges(terms, exchanges);
                return;
            }
            Verdict::Miss => (None, None),
            Verdict::Decided(index, decision) => (Some(index), Some(decision)),
        };
        let position = exchanges.position.as_slice();
        record_exchanges(&exchanges, deciding, recorder);
        let term = Position {
            path: position.to_vec(),
        };
        let directive = exchanges.directive;
        let Some(found) = terms.record.directives.get(directive) else {
            return self.run_terms(terms, recorder);
        };
        let qualifier = found.qualifier;
        match decision {
            None => {
                self.record_mx_term(&terms, directive, position, "no_match", recorder);
                self.run_terms(terms, recorder);
            }
            Some(Decision::Match) => {
                self.record_mx_term(&terms, directive, position, "match", recorder);
                self.end(outcome_of(qualifier), SpfReason::Matched { term }, recorder);
            }
            Some(Decision::Failed(name, description, limit)) => {
                self.record_mx_term(&terms, directive, position, "temperror", recorder);
                let reason = SpfReason::TemporaryFailure {
                    record_type: exchanges.record_type,
                    name: name.into_bytes(),
                    description,
                    limit,
                };
                self.end(SpfOutcome::Temperror, reason, recorder);
            }
        }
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

/// Where the exchanges stand: the first exchange, in the order of the MX
/// answer, whose answer matches or failed decides, once every exchange
/// before it has its answer (RFC 7208 §5, §5.4).
fn decide(exchanges: &Exchanges, client: IpAddr) -> Verdict {
    for (place, exchange) in exchanges.names.iter().enumerate() {
        let Some(stored) = &exchange.answer else {
            return Verdict::Wait;
        };
        match classify(stored, client, exchanges.ip4, exchanges.ip6) {
            Outcome::Miss => {}
            Outcome::Match => return Verdict::Decided(place, Decision::Match),
            Outcome::Failed(description, limit) => {
                let name = exchange.name.clone();
                return Verdict::Decided(place, Decision::Failed(name, description, limit));
            }
        }
    }
    Verdict::Miss
}

/// Records the address steps of the exchanges in the order of the MX answer,
/// up to the one at `deciding`, which decided the term, or all of them when
/// none did.
fn record_exchanges(exchanges: &Exchanges, deciding: Option<usize>, recorder: &mut Recorder) {
    if !recorder.records() {
        return;
    }
    let position = exchanges.position.as_slice();
    for (place, exchange) in exchanges.names.iter().enumerate() {
        let Some(stored) = &exchange.answer else {
            continue;
        };
        let child = [position, &[3 + exchange.index]].concat();
        let asked = Data {
            bytes: exchange.name.as_bytes().to_vec(),
            from: FROM_DNS,
        };
        let lookup = stored.lookup();
        let decided = deciding == Some(place);
        record_lookup(
            recorder,
            &child,
            exchanges.record_type,
            &asked,
            &lookup,
            decided,
        );
        if decided {
            return;
        }
    }
}

impl Stored {
    /// The answer as the trace records it.
    fn lookup(&self) -> Lookup<'_> {
        match self {
            Stored::Answer(answer) => Lookup::Answer(answer),
            Stored::Limited(limit) => Lookup::Limited(*limit),
        }
    }
}

/// The answer to keep until the term decides.
fn store(lookup: &Lookup<'_>) -> Stored {
    match lookup {
        Lookup::Answer(answer) => Stored::Answer((*answer).clone()),
        Lookup::Limited(limit) => Stored::Limited(*limit),
    }
}

/// What an exchange's answer means for the term (RFC 7208 §5.4).
fn classify(stored: &Stored, client: IpAddr, ip4: u8, ip6: u8) -> Outcome {
    let records = match stored {
        Stored::Answer(Answer::Records(records)) => records,
        Stored::Answer(Answer::NameNotFound | Answer::NoRecords) => return Outcome::Miss,
        Stored::Answer(Answer::TemporaryFailure(description)) => {
            return Outcome::Failed(description.clone(), None);
        }
        Stored::Limited(limit) => return Outcome::Failed(None, Some(*limit)),
    };
    for record in records {
        let inside = match record {
            Record::A(address) => in_ip4(client, *address, ip4),
            Record::Aaaa(address) => in_ip6(client, *address, ip6),
            Record::Txt(_) | Record::Mx { .. } | Record::Ptr(_) => false,
        };
        if inside {
            return Outcome::Match;
        }
    }
    Outcome::Miss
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

/// The name to ask for an exchange, or `None` when it has no lookup form.
fn lookup_name(exchange: &[u8]) -> Option<String> {
    let name = lookup_form(exchange)?;
    String::from_utf8(name.to_vec()).ok()
}
