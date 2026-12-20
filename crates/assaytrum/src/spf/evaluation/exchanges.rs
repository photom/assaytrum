//! The names of an `mx` or `ptr` term: the exchanges of an MX answer, with
//! the limit of 10 MX records (RFC 7208 §5.4, §4.6.4), and the first 10 names
//! of a PTR answer (§5.5), each with its address question. The questions go
//! out together, and the term decides in the order of the answer. Each name
//! keeps what its answer means until the term decides, so the result and the
//! trace don't depend on the order in which they arrive (TRC-012). The steps
//! of the names show the answers that the check hands over then, when the
//! trace records (DNS-007, ADR 0101).

use super::lookups::{Pending, record_check_limit};
use super::terms::{
    EXCHANGE_BASE, EXCHANGE_LIMIT, TERM_LOOKUP, Terms, in_ip4, in_ip6, outcome_of, range,
    record_term,
};
use super::{Evaluation, Shown, State, step};
use crate::dns::codes::{Lookup, record_lookup};
use crate::dns::{Answer, QuestionType, Record};
use crate::spf::codes::SpfCode;
use crate::spf::macros;
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Limit, Parties, Position, Value};
use std::net::IpAddr;

/// The most MX records an `mx` term reads (RFC 7208 §4.6.4).
const MX_LIMIT: usize = 10;

/// The most names of a PTR answer that `ptr` validates (RFC 7208 §4.6.4).
const PTR_LIMIT: usize = 10;

/// The parties of an exchange name, which a DNS publisher controls (TRC-013).
const FROM_DNS: Parties = Parties {
    caller: false,
    dns: true,
    sender: false,
};

/// An `mx` or `ptr` term that waits for the addresses of its names.
pub(super) struct Exchanges {
    /// A for an IPv4 client, AAAA for an IPv6 one (RFC 7208 §5).
    pub(super) record_type: QuestionType,
    /// The names, by their place in the answer.
    names: Vec<Exchange>,
    /// The term's position in the trace, and its directive in the record.
    position: Vec<u64>,
    directive: usize,
    /// What makes a name's addresses match the term.
    rule: Rule,
}

/// What makes a name's addresses match the term.
pub(super) enum Rule {
    /// `mx`: an address in the client's network, of these CIDR lengths
    /// (RFC 7208 §5.4).
    Network { ip4: u8, ip6: u8 },
    /// `ptr`: the client's address, for a name that is this target or below
    /// it (RFC 7208 §5.5).
    Validated { target: String },
}

/// One name of the MX or PTR answer.
pub(super) struct Exchange {
    /// The record's place in the answer, from 0, which gives the position of
    /// its address step.
    pub(super) index: u64,
    /// The name to ask, in lookup form without a final dot.
    pub(super) name: String,
    /// What its answer means, and the answer, once it came.
    pub(super) answer: Option<Answered>,
}

/// What a name's answer means, kept from the moment it comes, and the answer
/// for the name's step.
pub(super) struct Answered {
    pub(super) outcome: Outcome,
    pub(super) stored: Stored,
}

/// What validates a name for `%{p}` and `ptr`: an address that is the
/// client's (RFC 7208 §5.5, §7.3).
pub(super) const VALIDATES: Rule = Rule::Network { ip4: 32, ip6: 128 };

/// An answer that a name holds until the term decides.
pub(super) enum Stored {
    /// The resolver's answer.
    Answer(Answer),
    /// A temporary failure because the answer went over a limit.
    Limited(Limit),
}

/// Where the names stand, in the order of the answer.
enum Verdict {
    /// A name before the first that decides has no answer yet.
    Wait,
    /// Every name answered, and none decides: the term doesn't match.
    Miss,
    /// The name at this place decides the term.
    Decided(usize, Decision),
}

/// How a name decides the term.
enum Decision {
    /// Its addresses match: for `mx`, one in the client's network, and for
    /// `ptr`, the client's, with the name at or below the target.
    Match,
    /// The question of an `mx` exchange failed: the name, and the resolver's
    /// description or the limit. A failed `ptr` name is skipped instead.
    Failed(String, Option<Vec<u8>>, Option<Limit>),
    /// The check refused the question of the name, past `dns_question_count`
    /// (SAF-002).
    Refused,
}

/// What a name's answer means for the term.
pub(super) enum Outcome {
    /// The addresses match, as [`Decision::Match`] says.
    Match,
    /// They don't match, there are none, or a `ptr` name's question failed.
    Miss,
    /// The question of an `mx` exchange failed, with the resolver's
    /// description or the limit.
    Failed(Option<Vec<u8>>, Option<Limit>),
    /// The check refused the question, as [`Decision::Refused`] says.
    Refused,
}

impl Exchanges {
    /// The questions the term still waits for.
    pub(super) fn questions(&self) -> Vec<(QuestionType, &str)> {
        questions_of(self.record_type, &self.names)
    }

    /// Whether the term waits for this question.
    pub(super) fn waits_for(&self, record_type: QuestionType, name: &str) -> bool {
        record_type == self.record_type && waits(&self.names, name)
    }
}

/// The questions of type `record_type` that `names` still wait for, each
/// name once.
pub(super) fn questions_of(
    record_type: QuestionType,
    names: &[Exchange],
) -> Vec<(QuestionType, &str)> {
    let mut questions = Vec::new();
    for exchange in names {
        let name = exchange.name.as_str();
        if exchange.answer.is_none() && !asks(&questions, name) {
            questions.push((record_type, name));
        }
    }
    questions
}

/// Whether a name of `names` waits for the answer at `name`.
pub(super) fn waits(names: &[Exchange], name: &str) -> bool {
    for exchange in names {
        if exchange.answer.is_none() && exchange.name.eq_ignore_ascii_case(name) {
            return true;
        }
    }
    false
}

/// Keeps the answer at `name`, and what it means under `rule` for the client
/// `client`, for each name of `names` that waits for it.
pub(super) fn keep(
    names: &mut [Exchange],
    (name, lookup): (&str, &Lookup<'_>),
    (client, rule): (IpAddr, &Rule),
) {
    for exchange in names {
        if exchange.answer.is_none() && exchange.name.eq_ignore_ascii_case(name) {
            let outcome = classify(lookup, client, rule, &exchange.name);
            let stored = store(lookup);
            exchange.answer = Some(Answered { outcome, stored });
        }
    }
}

/// The address question of each name of `names` whose step shows its answer,
/// in the order of the answer, up to the one at `deciding` when one decided.
/// A refused question has no step (SAF-002).
pub(super) fn shown(
    record_type: QuestionType,
    names: &[Exchange],
    deciding: Option<usize>,
) -> Vec<(QuestionType, &str)> {
    let mut questions = Vec::new();
    for (place, exchange) in names.iter().enumerate() {
        if let Some(answered) = &exchange.answer
            && !matches!(answered.outcome, Outcome::Refused)
        {
            questions.push((record_type, exchange.name.as_str()));
        }
        if deciding == Some(place) {
            break;
        }
    }
    questions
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
        if let Some(bytes) = pending.asked.bytes() {
            let asked = (QuestionType::Mx, bytes, pending.asked.from);
            record_lookup(recorder, (&position, TERM_LOOKUP), asked, lookup, over);
        }
        if over {
            let term = Position {
                path: position.clone(),
            };
            if recorder.records() {
                let count = Value::Count(crate::trace::wide(count));
                let params = [("term", Value::Position(term.clone())), ("count", count)];
                let after = [position.as_slice(), &[EXCHANGE_LIMIT]].concat();
                let cite = ["RFC 7208 §4.6.4"];
                let limit = step(&after, &SpfCode::LimitMx, "permerror", &params, &cite);
                recorder.record(&Step {
                    decided: true,
                    ..limit
                });
            }
            self.record_host_term(&terms, pending.directive, &position, "permerror", recorder);
            return self.end(SpfOutcome::Permerror, SpfReason::MxLimit { term }, recorder);
        }
        if names.is_empty() {
            self.record_host_term(&terms, pending.directive, &position, "no_match", recorder);
            return self.run_terms(terms, recorder);
        }
        let exchanges = Exchanges {
            record_type: self.address_type(),
            names,
            position,
            directive: pending.directive,
            rule: Rule::Network { ip4, ip6 },
        };
        self.state = State::Exchanges(terms, exchanges);
    }

    /// Takes the PTR answer of a `ptr` term that holds records: the first 10
    /// names get an address question, and the rest are ignored (RFC 7208
    /// §4.6.4, §5.5). A name with no lookup form can't be validated and asks
    /// nothing.
    pub(super) fn start_names(
        &mut self,
        terms: Terms,
        pending: Pending,
        lookup: &Lookup<'_>,
        records: &[Record],
        recorder: &mut Recorder,
    ) {
        let position = pending.position;
        if let Some(bytes) = pending.asked.bytes() {
            let asked = (QuestionType::Ptr, bytes, pending.asked.from);
            record_lookup(recorder, (&position, TERM_LOOKUP), asked, lookup, false);
        }
        let names = ptr_names(records);
        if names.is_empty() {
            self.record_host_term(&terms, pending.directive, &position, "no_match", recorder);
            return self.run_terms(terms, recorder);
        }
        let exchanges = Exchanges {
            record_type: self.address_type(),
            names,
            position,
            directive: pending.directive,
            rule: Rule::Validated {
                target: pending.target,
            },
        };
        self.state = State::Exchanges(terms, exchanges);
    }

    /// The address question for the client's family: A for IPv4, IPv4-mapped
    /// addresses included, and AAAA for IPv6 (RFC 7208 §5).
    pub(super) fn address_type(&self) -> QuestionType {
        match self.subject.client.to_canonical() {
            IpAddr::V4(_) => QuestionType::A,
            IpAddr::V6(_) => QuestionType::Aaaa,
        }
    }

    /// Takes the answer for a name, and decides the term once the names
    /// before the first that decides it have their answers. When the trace
    /// records and the steps of the names show answers, the term waits for
    /// the check to hand those over (DNS-007, ADR 0101).
    pub(super) fn answer_exchange(
        &mut self,
        terms: Terms,
        mut exchanges: Exchanges,
        name: &str,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        let client = self.subject.client.to_canonical();
        keep(
            &mut exchanges.names,
            (name, lookup),
            (client, &exchanges.rule),
        );
        let verdict = match decide(&exchanges) {
            Verdict::Wait => {
                self.state = State::Exchanges(terms, exchanges);
                return;
            }
            Verdict::Miss => None,
            Verdict::Decided(index, decision) => Some((index, decision)),
        };
        let decided = Decided {
            terms,
            exchanges,
            verdict,
        };
        if recorder.records() && !decided.questions().is_empty() {
            self.state = State::Shown(Shown::Term(decided));
            return;
        }
        self.term_decided(decided, &[], recorder);
    }

    /// Records the steps of a term that `decided`, with `lookups`, the answers
    /// to the questions of [`Decided::questions`] in that order, and goes on.
    pub(super) fn term_decided(
        &mut self,
        decided: Decided,
        lookups: &[Lookup<'_>],
        recorder: &mut Recorder,
    ) {
        let Decided {
            terms,
            exchanges,
            verdict,
        } = decided;
        let (deciding, decision) = match verdict {
            Some((index, decision)) => (Some(index), Some(decision)),
            None => (None, None),
        };
        let position = exchanges.position.as_slice();
        record_exchanges(&exchanges, deciding, lookups, recorder);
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
                self.record_host_term(&terms, directive, position, "no_match", recorder);
                self.run_terms(terms, recorder);
            }
            Some(Decision::Match) => {
                self.record_host_term(&terms, directive, position, "match", recorder);
                self.end(outcome_of(qualifier), SpfReason::Matched { term }, recorder);
            }
            Some(Decision::Refused) => {
                self.record_host_term(&terms, directive, position, "permerror", recorder);
                let limit = Limit::DnsQuestionCount;
                let term = Some(term);
                self.end(
                    SpfOutcome::Permerror,
                    SpfReason::CheckLimit { limit, term },
                    recorder,
                );
            }
            Some(Decision::Failed(name, description, limit)) => {
                self.record_host_term(&terms, directive, position, "temperror", recorder);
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

    /// Records the `spf.term` step of the `mx` or `ptr` term at `directive`.
    fn record_host_term(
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

/// An `mx` or `ptr` term that decided: the place of the name that decided it
/// and how, or none when no name did. Its steps wait for the address answers
/// that the check hands over when the trace records (DNS-007, ADR 0101).
pub(super) struct Decided {
    terms: Terms,
    exchanges: Exchanges,
    verdict: Option<(usize, Decision)>,
}

impl Decided {
    /// The address questions whose answers the steps of the names show, in
    /// the order of the answer.
    pub(super) fn questions(&self) -> Vec<(QuestionType, &str)> {
        let deciding = match &self.verdict {
            Some((place, _)) => Some(*place),
            None => None,
        };
        let names = &self.exchanges.names;
        shown(self.exchanges.record_type, names, deciding)
    }
}

/// Where the names stand: the first name, in the order of the answer, whose
/// answer matches or failed decides, once every name before it has its
/// answer (RFC 7208 §5, §5.4, §5.5).
fn decide(exchanges: &Exchanges) -> Verdict {
    for (place, exchange) in exchanges.names.iter().enumerate() {
        let Some(answered) = &exchange.answer else {
            return Verdict::Wait;
        };
        match &answered.outcome {
            Outcome::Miss => {}
            Outcome::Match => return Verdict::Decided(place, Decision::Match),
            Outcome::Failed(description, limit) => {
                let name = exchange.name.clone();
                let failed = Decision::Failed(name, description.clone(), *limit);
                return Verdict::Decided(place, failed);
            }
            Outcome::Refused => return Verdict::Decided(place, Decision::Refused),
        }
    }
    Verdict::Miss
}

/// Records the address steps of the names in the order of the answer, up to
/// the one at `deciding`, which decided the term, or all of them when none
/// did. `lookups` holds the answers to the questions of [`shown`] in that
/// order.
fn record_exchanges(
    exchanges: &Exchanges,
    deciding: Option<usize>,
    lookups: &[Lookup<'_>],
    recorder: &mut Recorder,
) {
    if !recorder.records() {
        return;
    }
    let position = exchanges.position.as_slice();
    let mut lookups = lookups.iter();
    for (place, exchange) in exchanges.names.iter().enumerate() {
        let Some(answered) = &exchange.answer else {
            continue;
        };
        let j = exchange.index + 1;
        let child = (position, EXCHANGE_BASE + j);
        let decided = deciding == Some(place);
        // A refused question has no lookup step (SAF-002). `decide` stops at
        // the first refused name, so it is the one that decides, and no step
        // follows it, as after any name that decides.
        if let Outcome::Refused = answered.outcome {
            let term = Position {
                path: position.to_vec(),
            };
            record_check_limit(recorder, child, Some(&term));
            return;
        }
        let Some(lookup) = lookups.next() else {
            return;
        };
        let asked = (exchanges.record_type, exchange.name.as_bytes(), FROM_DNS);
        record_lookup(recorder, child, asked, lookup, decided);
        if decided {
            return;
        }
    }
}

/// The first 10 names of a PTR answer that have a lookup form, each with its
/// place among the PTR records. The rest are ignored (RFC 7208 §4.6.4).
pub(super) fn ptr_names(records: &[Record]) -> Vec<Exchange> {
    let mut names = Vec::new();
    let mut count = 0;
    for record in records {
        let Record::Ptr(name) = record else {
            continue;
        };
        if count >= PTR_LIMIT {
            break;
        }
        // The name's place among the PTR records gives its step.
        let index = crate::trace::wide(count);
        count += 1;
        if let Some(name) = lookup_name(name) {
            names.push(Exchange {
                index,
                name,
                answer: None,
            });
        }
    }
    names
}

impl Stored {
    /// The answer as the trace records it.
    pub(super) fn lookup(&self) -> Lookup<'_> {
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

/// What the answer for `name` means for the term (RFC 7208 §5.4, §5.5).
fn classify(lookup: &Lookup<'_>, client: IpAddr, rule: &Rule, name: &str) -> Outcome {
    let records = match lookup {
        Lookup::Answer(Answer::Records(records)) => records,
        Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => return Outcome::Miss,
        Lookup::Limited(Limit::DnsQuestionCount) => return Outcome::Refused,
        // A DNS error skips a `ptr` name, and the search goes on (§5.5). An
        // answer over a limit counts as one.
        _ if matches!(rule, Rule::Validated { .. }) => return Outcome::Miss,
        Lookup::Answer(Answer::TemporaryFailure(description)) => {
            return Outcome::Failed(description.clone(), None);
        }
        Lookup::Limited(limit) => return Outcome::Failed(None, Some(*limit)),
    };
    let (ip4, ip6) = match rule {
        Rule::Network { ip4, ip6 } => (*ip4, *ip6),
        // A name is validated when its addresses hold the client's (§5.5).
        Rule::Validated { target } if within(name.as_bytes(), target.as_bytes()) => (32, 128),
        Rule::Validated { .. } => return Outcome::Miss,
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

/// Whether `name` is `target` or below it, without regard to ASCII case
/// (RFC 7208 §5.5, RFC 4343 §3).
pub(super) fn within(name: &[u8], target: &[u8]) -> bool {
    if name.eq_ignore_ascii_case(target) {
        return true;
    }
    let Some(start) = name.len().checked_sub(target.len() + 1) else {
        return false;
    };
    let Some(tail) = name.get(start..) else {
        return false;
    };
    let Some((dot, rest)) = tail.split_first() else {
        return false;
    };
    *dot == b'.' && rest.eq_ignore_ascii_case(target)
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
