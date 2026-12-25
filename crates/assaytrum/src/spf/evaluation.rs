//! The evaluation of one SPF identity: `check_host()` from the identity to the
//! parsed SPF record (RFC 7208 §4), with its trace steps, and the states in
//! which it waits. `terms` runs the terms of the record.

use super::codes::SpfCode;
use super::record::{self, Record, RecordError, Rule, Selection};
use super::{SpfIdentity, SpfOutcome, SpfReason, SpfResult};
use crate::address::envelope::{PathError, Rule as PathRule};
use crate::dns::codes::{Lookup, dns_data, record_lookup};
use crate::dns::{Answer, QuestionType, Record as DnsRecord};
use crate::idna::lookup::NoLookupForm;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Data, Domain, EventKind, Limit, ParseError, Position, Value};
use exchanges::{Decided, Exchanges};
use explanation::Explaining;
use frames::{DOMAIN_INVALID, Frame, PARSE, RECORD_LOOKUP, RECORDS, Suspended};
use lookups::{Pending, record_check_limit};
use std::net::IpAddr;
use terms::{Counters, Terms};
use validation::{Validated, Validation};

mod exchanges;
mod explanation;
mod frames;
mod lookups;
mod terms;
mod validation;

/// One identity to check: `<ip>`, and `<sender>` as its local part and its
/// `<domain>` (RFC 7208 §4.1, ADS-023).
pub(crate) struct Identity {
    /// HELO or MAIL FROM.
    pub(crate) kind: SpfIdentity,
    /// The SMTP client's address.
    pub(crate) client: IpAddr,
    /// The local part as written, or `postmaster` (RFC 7208 §4.3).
    pub(crate) local: Vec<u8>,
    /// The `<domain>`, or the domain as written and why `check_host()` can't
    /// look it up.
    pub(crate) domain: Result<Domain, (Domain, NoDomain)>,
    /// The rule that MAIL FROM broke and the offset, when its domain could be
    /// read all the same (ADR 0139).
    pub(crate) broke: Option<(PathRule, usize)>,
    /// The HELO name as the client sent it, for `%{h}` (RFC 7208 §7.3).
    pub(crate) helo: Vec<u8>,
    /// The receiving host, for `%{r}`, when the caller gave one (REC-014).
    pub(crate) receiver: Option<Vec<u8>>,
    /// The verification time in seconds since 1970, for `%{t}` (TIM-001).
    pub(crate) time: u64,
    /// The limit `spf_void_lookup_count` (SPF-006).
    pub(crate) void_limit: u32,
}

/// Why an identity's `<domain>` can't be looked up, besides a single label,
/// so that `check_host()` gives `none` (RFC 7208 §4.3, ADS-023).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoDomain {
    /// The name has no lookup form, for the rule it broke, as [`Domain::new`]
    /// gives it (ADS-002 to ADS-004).
    Name(NoLookupForm),
    /// The domain of MAIL FROM can't be read, or the HELO name doesn't parse,
    /// with the parser's error (ADS-020, ADS-022). The domain is the value as
    /// written. The HELO
    /// identity takes only the HELO name, and the MAIL FROM identity takes the
    /// HELO name when MAIL FROM is `<>`.
    Malformed(Source, PathError),
    /// The domain is an address literal (RFC 5321 §4.1.3).
    Literal,
}

/// The envelope value that a `<domain>` comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// MAIL FROM (RFC 5321 §4.1.1.2).
    MailFrom,
    /// The HELO or EHLO name (RFC 5321 §4.1.1.1).
    Helo,
}

/// The SPF evaluation of one identity from its first state, in which it waits
/// for the envelope that gives the identity (ADR 0101).
pub(crate) enum Spf {
    /// The envelope hasn't arrived.
    Envelope,
    /// `check_host()` runs, or has its result.
    Running(Box<Evaluation>),
}

impl Spf {
    /// Starts `check_host()` for `identity`, once the envelope gives it.
    pub(crate) fn start(&mut self, identity: Identity, recorder: &mut Recorder) {
        if let Spf::Envelope = self {
            *self = Spf::Running(Box::new(Evaluation::start(identity, recorder)));
        }
    }

    /// The questions the evaluation waits for, by type and name.
    pub(crate) fn questions(&self) -> Vec<(QuestionType, &str)> {
        match self {
            Spf::Envelope => Vec::new(),
            Spf::Running(evaluation) => evaluation.questions(),
        }
    }

    /// Takes what the check got for the question of `record_type` at `name`.
    pub(crate) fn answer(
        &mut self,
        record_type: QuestionType,
        name: &str,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        if let Spf::Running(evaluation) = self {
            evaluation.answer(record_type, name, lookup, recorder);
        }
    }

    /// The address questions whose answers the evaluation waits for the check to hand over,
    /// as [`Evaluation::hand_over`] gives them.
    pub(crate) fn hand_over(&self) -> Option<Vec<(QuestionType, &str)>> {
        match self {
            Spf::Envelope => None,
            Spf::Running(evaluation) => evaluation.hand_over(),
        }
    }

    /// Takes `lookups`, the answers to the questions of [`Spf::hand_over`] in that order.
    pub(crate) fn answers(&mut self, lookups: &[Lookup<'_>], recorder: &mut Recorder) {
        if let Spf::Running(evaluation) = self {
            evaluation.answers(lookups, recorder);
        }
    }

    /// The result, once there is one.
    pub(crate) fn result(&self) -> Option<&SpfResult> {
        match self {
            Spf::Envelope => None,
            Spf::Running(evaluation) => evaluation.result(),
        }
    }
}

/// The `spf::Evaluation` of one identity.
pub(crate) struct Evaluation {
    subject: Subject,
    /// The current `check_host()`.
    frame: Frame,
    /// The outer `check_host()`s that wait for an `include`, innermost last.
    outer: Vec<Suspended>,
    /// The counts that every `check_host()` of the evaluation shares.
    counters: Counters,
    /// The frame whose own term gave the last `fail`, whose `exp=` may
    /// explain the result (RFC 7208 §6.2).
    explain: Option<Frame>,
    state: State,
}

/// What the evaluation checks, fixed when it starts.
struct Subject {
    kind: SpfIdentity,
    client: IpAddr,
    /// The local part of `<sender>`, for the identity step and the macros.
    local: Vec<u8>,
    domain: Domain,
    /// The domain of MAIL FROM can't be read, so the identity step gives MAIL
    /// FROM as written for `<sender>` as well as for `<domain>`.
    unparsed: bool,
    /// The rule and offset where a MAIL FROM broke whose domain could be read.
    broke: Option<(PathRule, usize)>,
    helo: Vec<u8>,
    receiver: Option<Vec<u8>>,
    time: u64,
    void_limit: u32,
}

/// Where the evaluation stands.
enum State {
    /// It waits for the TXT answer at this name, the lookup form of
    /// `<domain>` (RFC 7208 §4.4).
    Lookup(String),
    /// A term waits for the answer to its question.
    Waiting(Terms, Pending),
    /// An `mx` or `ptr` term waits for the addresses of its names.
    Exchanges(Terms, Exchanges),
    /// A target or an explanation waits for the lookups of `%{p}` (RFC 7208
    /// §7.3).
    Validating(Validation),
    /// A `fail` waits for the TXT answer of its explanation (RFC 7208 §6.2).
    Explaining(Explaining),
    /// The steps of the names of an `mx` or `ptr` term or of `%{p}` wait for
    /// the address answers that the check hands over (DNS-007, ADR 0101).
    Shown(Shown),
    /// The evaluation is taking an answer. No caller sees this state.
    Running,
    /// The result.
    Done(SpfResult),
}

/// What waits for the address answers that the check hands over, once the
/// trace records, for the steps that show them.
enum Shown {
    /// An `mx` or `ptr` term that decided.
    Term(Decided),
    /// The lookups of `%{p}`, with every answer in.
    Names(Validated),
}

impl Evaluation {
    /// Starts `check_host()` for `identity` (RFC 7208 §4.3). A `<domain>` that
    /// it can't look up gives `none` at once: a MAIL FROM whose domain can't be
    /// read, a HELO name that doesn't parse, an address literal, a name with no
    /// lookup form, or a single label (RFC 7208 §2.3 for the HELO identity).
    pub(crate) fn start(identity: Identity, recorder: &mut Recorder) -> Evaluation {
        let Identity {
            kind,
            client,
            local,
            domain,
            broke,
            helo,
            receiver,
            time,
            void_limit,
        } = identity;
        let (domain, broken) = match domain {
            Ok(domain) => (domain, None),
            Err((domain, rule)) => (domain, Some(rule)),
        };
        let unparsed = matches!(broken, Some(NoDomain::Malformed(Source::MailFrom, _)));
        let subject = Subject {
            kind,
            client,
            local,
            domain,
            unparsed,
            broke,
            helo,
            receiver,
            time,
            void_limit,
        };
        let state = match (&subject.domain.lookup, broken) {
            (Some(name), None) if name.trim_end_matches('.').contains('.') => {
                State::Lookup(name.clone())
            }
            (_, rule) => State::Done(subject.invalid(rule, recorder)),
        };
        let counters = Counters {
            lookups: 0,
            void_lookups: 0,
        };
        let frame = Frame {
            base: vec![subject.slot(), CHECK_HOST],
            domain: subject.domain_data(),
            exp: None,
        };
        Evaluation {
            subject,
            frame,
            outer: Vec::new(),
            counters,
            explain: None,
            state,
        }
    }

    /// The questions the evaluation waits for, by type and name. The names
    /// of an `mx` or `ptr` term wait together (RFC 7208 §5.4, §5.5).
    pub(crate) fn questions(&self) -> Vec<(QuestionType, &str)> {
        match &self.state {
            State::Lookup(name) => vec![(QuestionType::Txt, name.as_str())],
            State::Waiting(_, pending) => vec![(pending.record_type, pending.name.as_str())],
            State::Exchanges(_, exchanges) => exchanges.questions(),
            State::Validating(validation) => validation.questions(),
            State::Explaining(explaining) => vec![(QuestionType::Txt, explaining.name.as_str())],
            State::Shown(_) | State::Running | State::Done(_) => Vec::new(),
        }
    }

    /// The address questions whose answers the steps of the names show, in the order of the
    /// MX or PTR answer, once an `mx` or `ptr` term decided or `%{p}` has every answer, and
    /// the evaluation waits for the check to hand those over (DNS-007, ADR 0101).
    pub(crate) fn hand_over(&self) -> Option<Vec<(QuestionType, &str)>> {
        match &self.state {
            State::Shown(Shown::Term(decided)) => Some(decided.questions()),
            State::Shown(Shown::Names(validated)) => Some(validated.questions()),
            _ => None,
        }
    }

    /// Takes `lookups`, the answers to the questions of [`Evaluation::hand_over`] in that
    /// order, records the steps that wait for them, and goes on.
    pub(crate) fn answers(&mut self, lookups: &[Lookup<'_>], recorder: &mut Recorder) {
        if !matches!(self.state, State::Shown(_)) {
            return;
        }
        let State::Shown(shown) = core::mem::replace(&mut self.state, State::Running) else {
            return;
        };
        match shown {
            Shown::Term(decided) => self.term_decided(decided, lookups, recorder),
            Shown::Names(validated) => self.names_answered(validated, lookups, recorder),
        }
    }

    /// The result, once there is one.
    pub(crate) fn result(&self) -> Option<&SpfResult> {
        match &self.state {
            State::Done(result) => Some(result),
            State::Lookup(_)
            | State::Waiting(..)
            | State::Exchanges(..)
            | State::Validating(_)
            | State::Explaining(_)
            | State::Shown(_)
            | State::Running => None,
        }
    }

    /// Takes what the check got for a question. Only the question the
    /// evaluation waits for moves it on.
    pub(crate) fn answer(
        &mut self,
        record_type: QuestionType,
        name: &str,
        lookup: &Lookup<'_>,
        recorder: &mut Recorder,
    ) {
        let waits = match &self.state {
            State::Lookup(asked) => {
                record_type == QuestionType::Txt && asked.eq_ignore_ascii_case(name)
            }
            State::Waiting(_, pending) => {
                record_type == pending.record_type && pending.name.eq_ignore_ascii_case(name)
            }
            State::Exchanges(_, exchanges) => exchanges.waits_for(record_type, name),
            State::Validating(validation) => validation.waits_for(record_type, name),
            State::Explaining(explaining) => {
                record_type == QuestionType::Txt && explaining.name.eq_ignore_ascii_case(name)
            }
            State::Shown(_) | State::Running | State::Done(_) => false,
        };
        if !waits {
            return;
        }
        match core::mem::replace(&mut self.state, State::Running) {
            State::Lookup(asked) => self.answer_record(&asked, lookup, recorder),
            State::Waiting(terms, pending) => self.answer_lookup(terms, pending, lookup, recorder),
            State::Exchanges(terms, exchanges) => {
                self.answer_exchange(terms, exchanges, name, lookup, recorder);
            }
            State::Validating(validation) => {
                self.answer_validation(validation, name, lookup, recorder);
            }
            State::Explaining(explaining) => self.answer_explanation(explaining, lookup, recorder),
            other => self.state = other,
        }
    }

    /// Takes the answer to the TXT question at `asked`, the lookup form of
    /// `<domain>` (RFC 7208 §4.4).
    fn answer_record(&mut self, asked: &str, lookup: &Lookup<'_>, recorder: &mut Recorder) {
        let record_type = QuestionType::Txt;
        // The trace takes the name and its place by reference, so the off
        // level builds nothing for them (TRC-004).
        let txt = (record_type, asked.as_bytes(), self.frame.domain.from);
        let place = (self.frame.base.as_slice(), RECORD_LOOKUP);
        let records = match lookup {
            Lookup::Answer(Answer::Records(records)) => records,
            Lookup::Answer(Answer::NameNotFound | Answer::NoRecords) => {
                record_lookup(recorder, place, txt, lookup, true);
                let reason = self.void_record(recorder);
                return self.end(SpfOutcome::None, reason, recorder);
            }
            Lookup::Answer(Answer::TemporaryFailure(description)) => {
                record_lookup(recorder, place, txt, lookup, true);
                let reason = SpfReason::TemporaryFailure {
                    record_type,
                    name: asked.as_bytes().to_vec(),
                    description: description.clone(),
                    limit: None,
                };
                return self.end(SpfOutcome::Temperror, reason, recorder);
            }
            Lookup::Limited(Limit::DnsQuestionCount) => {
                let term = match self.outer.last() {
                    Some(outer) => Some(Position {
                        path: outer.position().to_vec(),
                    }),
                    None => None,
                };
                record_check_limit(recorder, place, term.as_ref());
                let limit = Limit::DnsQuestionCount;
                let reason = SpfReason::CheckLimit { limit, term };
                return self.end(SpfOutcome::Permerror, reason, recorder);
            }
            Lookup::Limited(limit) => {
                record_lookup(recorder, place, txt, lookup, true);
                let reason = SpfReason::TemporaryFailure {
                    record_type,
                    name: asked.as_bytes().to_vec(),
                    description: None,
                    limit: Some(*limit),
                };
                return self.end(SpfOutcome::Temperror, reason, recorder);
            }
        };
        record_lookup(recorder, place, txt, lookup, false);
        self.select(records, recorder);
    }

    /// Selects the SPF record among the TXT records and parses it (RFC 7208
    /// §4.5, §4.6). Each record's strings are joined (DNS-006).
    fn select(&mut self, records: &[DnsRecord], recorder: &mut Recorder) {
        let mut joined = Vec::with_capacity(records.len());
        for found in records {
            if let DnsRecord::Txt(strings) = found {
                joined.push(strings.concat());
            }
        }
        let selection = record::select(&joined);
        let outcome = match selection {
            Selection::None => "none",
            Selection::One(_) => "one",
            Selection::Many => "several",
        };
        if recorder.records() {
            let mut selected = 0;
            for (index, text) in joined.iter().enumerate() {
                let position = self.frame.at(&[RECORDS, FIRST_RECORD + wide(index)]);
                let spf = record::is_spf(text);
                selected += u64::from(spf);
                // A record decided the selection when it left no SPF record, or
                // when it is one of the several (RFC 7208 §4.5).
                let decided = match selection {
                    Selection::None => true,
                    Selection::One(_) => false,
                    Selection::Many => spf,
                };
                record_step(recorder, &position, text, spf, decided);
            }
            let params = [("selected", Value::Count(selected))];
            let position = self.frame.at(&[RECORDS]);
            let cite = ["RFC 7208 §4.5"];
            let records_step = step(&position, &SpfCode::Records, outcome, &params, &cite);
            recorder.record(&Step {
                decided: !matches!(selection, Selection::One(_)),
                ..records_step
            });
        }
        match selection {
            Selection::None => self.end(SpfOutcome::None, SpfReason::NoRecord, recorder),
            Selection::Many => {
                self.end(SpfOutcome::Permerror, SpfReason::SeveralRecords, recorder);
            }
            Selection::One(text) => self.parse(text, recorder),
        }
    }

    /// Parses the SPF record: a syntax error anywhere gives `permerror`
    /// (RFC 7208 §4.6, REC-010).
    fn parse(&mut self, text: &[u8], recorder: &mut Recorder) {
        match Record::parse(text) {
            Ok(parsed) => {
                if recorder.records() {
                    let position = self.frame.at(&[PARSE]);
                    let cite = ["RFC 7208 §4.6"];
                    recorder.record(&step(&position, &SpfCode::Parse, "parsed", &[], &cite));
                }
                let terms = Terms::new(text.to_vec(), parsed);
                // The explanation of a `fail` may need the `exp=` (§6.2).
                self.frame.exp = terms.exp();
                self.run_terms(terms, recorder);
            }
            Err(RecordError { rule, at }) => {
                if recorder.records() {
                    let position = self.frame.at(&[PARSE]);
                    let params = [
                        ("rule", Value::Keyword(rule.name().to_owned())),
                        ("offset", Value::Count(wide(at))),
                    ];
                    let cites = parse_cites(rule);
                    let parse_step = step(&position, &SpfCode::Parse, "permerror", &params, cites);
                    recorder.record(&Step {
                        decided: true,
                        ..parse_step
                    });
                }
                let error = ParseError {
                    rule: rule.name().to_owned(),
                    offset: wide(at),
                    input: "SPF record".to_owned(),
                    limit: None,
                };
                self.end(SpfOutcome::Permerror, SpfReason::Syntax(error), recorder);
            }
        }
    }

    /// The reason of a `check_host()` whose TXT question found no record. The
    /// TXT query of an include or a redirect is that term's DNS query, so a
    /// void answer there is a void lookup, which the limit stops past
    /// `spf_void_lookup_count` (RFC 7208 §4.6.4).
    fn void_record(&mut self, recorder: &mut Recorder) -> SpfReason {
        let Some(outer) = self.outer.last() else {
            return SpfReason::NoRecord;
        };
        let over = self.counters.void_lookups >= u64::from(self.subject.void_limit);
        self.counters.void_lookups += 1;
        if !over {
            return SpfReason::NoRecord;
        }
        let term = outer.position().to_vec();
        self.record_void_limit(&term, recorder);
        SpfReason::VoidLookupLimit {
            term: Position { path: term },
        }
    }

    /// Ends the evaluation with `outcome`.
    /// The outermost one gives the result, and an inner one goes back to the
    /// `include` or `redirect` that started it.
    fn end(&mut self, outcome: SpfOutcome, reason: SpfReason, recorder: &mut Recorder) {
        // The frame whose own term gave a `fail` holds the `exp=` that may
        // explain it. A `fail` that a `redirect` passes up keeps its frame
        // (RFC 7208 §6.2).
        if outcome == SpfOutcome::Fail
            && let SpfReason::Matched { term } = &reason
            && term.path.len() == self.frame.base.len() + 1
            && term.path.starts_with(&self.frame.base)
        {
            self.explain = Some(self.frame.clone());
        }
        if let Some(outer) = self.outer.pop() {
            return self.return_frame(outer, outcome, reason, recorder);
        }
        if outcome == SpfOutcome::Fail
            && let Some(source) = self.explain.take()
        {
            return self.start_explanation(source, reason, recorder);
        }
        self.state = State::Done(self.subject.finish(outcome, reason, recorder));
    }
}

/// The slot of `spf.helo` under the root ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#slots-under-the-root)).
const HELO_SLOT: u64 = 1;

/// The slot of `spf.mail_from` under the root ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#slots-under-the-root)).
const MAIL_FROM_SLOT: u64 = 2;

/// `spf.check_host`, the outermost, child 1 of `spf.helo` and of `spf.mail_from` ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree)).
const CHECK_HOST: u64 = 1;

impl Subject {
    /// Ends with `none` for a `<domain>` that fails initial processing: the
    /// rule it broke, `single_label` (RFC 7208 §4.3, ADS-004), which cites
    /// §2.3 on HELO, the envelope parser's rule and offset, or
    /// `domain_literal`: only the outermost `check_host()` gets here so far.
    fn invalid(&self, broken: Option<NoDomain>, recorder: &mut Recorder) -> SpfResult {
        if !recorder.records() {
            return self.finish(SpfOutcome::None, SpfReason::NoValidDomain, recorder);
        }
        let mut cites = vec!["RFC 7208 §4.3"];
        let mut params = Vec::new();
        match broken {
            Some(NoDomain::Name(rule)) => {
                let facts = rule.facts();
                facts.push_params(&mut params);
                cites.extend_from_slice(facts.cites);
            }
            Some(NoDomain::Malformed(source, error)) => {
                let (rule, offset) = parse_facts(source, error);
                params.push(("rule", Value::Keyword(rule.to_owned())));
                params.push(("offset", Value::Count(wide(offset))));
                if self.kind == SpfIdentity::Helo {
                    cites.push("RFC 7208 §2.3");
                }
                cites.push(match source {
                    Source::MailFrom => "RFC 5321 §4.1.1.2",
                    Source::Helo => "RFC 5321 §4.1.1.1",
                });
            }
            Some(NoDomain::Literal) => {
                params.push(("rule", Value::Keyword("domain_literal".to_owned())));
                if self.kind == SpfIdentity::Helo {
                    cites.push("RFC 7208 §2.3");
                }
                cites.push("RFC 5321 §4.1.3");
            }
            None => {
                params.push(("rule", Value::Keyword("single_label".to_owned())));
                if self.kind == SpfIdentity::Helo {
                    cites.push("RFC 7208 §2.3");
                }
            }
        }
        let position = [self.slot(), CHECK_HOST, DOMAIN_INVALID];
        let invalid_step = step(&position, &SpfCode::DomainInvalid, "none", &params, &cites);
        recorder.record(&Step {
            decided: true,
            ..invalid_step
        });
        self.finish(SpfOutcome::None, SpfReason::NoValidDomain, recorder)
    }

    /// The result: records the outermost `check_host()` step, then the
    /// identity's step.
    fn finish(&self, outcome: SpfOutcome, reason: SpfReason, recorder: &mut Recorder) -> SpfResult {
        let slot = self.slot();
        let keyword = outcome_keyword(outcome);
        if recorder.records() {
            let params = [("domain", Value::Data(self.domain_data()))];
            let position = [slot, CHECK_HOST];
            let cite = ["RFC 7208 §4"];
            let check_host = step(&position, &SpfCode::CheckHost, keyword, &params, &cite);
            recorder.record(&Step {
                decided: true,
                ..check_host
            });
            let (code, cite) = match self.kind {
                SpfIdentity::Helo => (&SpfCode::Helo, "RFC 7208 §2.3"),
                SpfIdentity::MailFrom => (&SpfCode::MailFrom, "RFC 7208 §2.4"),
            };
            let mut params = vec![
                ("ip", Value::Address(self.client)),
                ("sender", Value::Data(self.sender())),
                ("domain", Value::Data(self.domain_data())),
            ];
            if let Some((rule, offset)) = self.broke {
                params.push(("rule", Value::Keyword(rule_keyword(rule).to_owned())));
                params.push(("offset", Value::Count(wide(offset))));
            }
            let position = [slot];
            recorder.record(&step(&position, code, keyword, &params, &[cite]));
        }
        SpfResult {
            identity: self.kind,
            domain: self.domain.clone(),
            outcome,
            reason,
            explanation: None,
            position: Position { path: vec![slot] },
        }
    }

    /// `<domain>` as check_host() uses it: the lookup form, or the name as
    /// written when it has none (ADS-002, ADS-023).
    fn domain_data(&self) -> Data {
        let bytes = match &self.domain.lookup {
            Some(name) => name.as_bytes().to_vec(),
            None => self.domain.written.bytes.clone(),
        };
        Data {
            bytes,
            from: self.domain.written.from,
        }
    }

    /// `<sender>` (ADS-023), with the parties of `<domain>`: the trace has no
    /// party for the `postmaster` that assaytrum puts in (RFC 7208 §4.3).
    fn sender(&self) -> Data {
        if self.unparsed {
            return self.domain.written.clone();
        }
        let domain = self.domain_data();
        let bytes = [self.local.as_slice(), b"@", &domain.bytes].concat();
        Data { bytes, ..domain }
    }

    /// The identity's slot under the root (Trace codes, Slots under the root).
    fn slot(&self) -> u64 {
        match self.kind {
            SpfIdentity::Helo => HELO_SLOT,
            SpfIdentity::MailFrom => MAIL_FROM_SLOT,
        }
    }
}

/// A fact step of `code` at `position`, which doesn't decide its parent.
fn step<'a>(
    position: &'a [u64],
    code: &'static SpfCode,
    outcome: &'static str,
    params: &'a [(&'static str, Value)],
    cite: &'a [&'static str],
) -> Step<'a> {
    Step {
        position,
        kind: EventKind::Fact,
        code,
        outcome: Some(outcome),
        params,
        cite,
        decided: false,
    }
}

/// The first `spf.record`, child 1 of `spf.records`; the record at `index` in the order of the
/// answer, counted from 0, is child 1 + index ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#spfrecord)).
const FIRST_RECORD: u64 = 1;

/// The `spf.record` step of one TXT record: the record joined, and its version
/// as published, up to the first space (RFC 7208 §4.5).
fn record_step(recorder: &mut Recorder, position: &[u64], text: &[u8], spf: bool, decided: bool) {
    let mut version = text;
    for (index, byte) in text.iter().enumerate() {
        if *byte == b' ' {
            if let Some(first) = text.get(..index) {
                version = first;
            }
            break;
        }
    }
    let outcome = if spf { "selected" } else { "dropped" };
    let params = [("record", dns_data(text)), ("version", dns_data(version))];
    let cite = ["RFC 7208 §4.5"];
    let record = step(position, &SpfCode::Record, outcome, &params, &cite);
    recorder.record(&Step { decided, ..record });
}

/// The keyword and the offset of an envelope parse error for `spf.domain_invalid`:
/// the rule of RFC 5321 that failed, or the limit that a value from `source`
/// went over, with the offset where the parser stopped (ADS-020, ADS-022).
fn parse_facts(source: Source, error: PathError) -> (&'static str, usize) {
    match error {
        PathError::Syntax(rule, offset) => (rule_keyword(rule), offset),
        PathError::TooLong(limit) => match source {
            Source::MailFrom => ("address_size", limit),
            Source::Helo => ("helo_size", limit),
        },
    }
}

/// The keyword of a rule of the envelope parser.
fn rule_keyword(rule: PathRule) -> &'static str {
    match rule {
        PathRule::Path => "path",
        PathRule::Mailbox => "mailbox",
        PathRule::DotString => "dot_string",
        PathRule::QuotedString => "quoted_string",
        PathRule::Domain => "domain",
        PathRule::AddressLiteral | PathRule::Ip(_) => "address_literal",
        PathRule::Ehlo => "ehlo",
    }
}

/// The cites of a parse error: RFC 7208 §4.6, and the section of the rule.
fn parse_cites(rule: Rule) -> &'static [&'static str] {
    match rule {
        Rule::UsAscii => &["RFC 7208 §4.6", "RFC 7208 §3.1"],
        // The macro rules: §7.1 gives the grammar, §7.2 the letters allowed
        // where, and §7.3 the transformers.
        Rule::MacroExpand | Rule::MacroLetter | Rule::Transformers => &[
            "RFC 7208 §4.6",
            "RFC 7208 §7.1",
            "RFC 7208 §7.2",
            "RFC 7208 §7.3",
        ],
        // The rest of the domain-spec grammar of §7.1.
        Rule::MacroLiteral | Rule::DomainEnd | Rule::Toplabel => {
            &["RFC 7208 §4.6", "RFC 7208 §7.1"]
        }
        Rule::Redirect | Rule::Exp => &["RFC 7208 §4.6", "RFC 7208 §6"],
        Rule::Terms
        | Rule::Mechanism
        | Rule::Name
        | Rule::Form(_)
        | Rule::Qnum
        | Rule::Ip4Network
        | Rule::Ip6Network
        | Rule::Ip4Cidr
        | Rule::Ip6Cidr => &["RFC 7208 §4.6"],
    }
}

/// The outcome keyword of an SPF result (RFC 7208 §2.6).
pub(crate) fn outcome_keyword(outcome: SpfOutcome) -> &'static str {
    match outcome {
        SpfOutcome::None => "none",
        SpfOutcome::Neutral => "neutral",
        SpfOutcome::Pass => "pass",
        SpfOutcome::Fail => "fail",
        SpfOutcome::Softfail => "softfail",
        SpfOutcome::Temperror => "temperror",
        SpfOutcome::Permerror => "permerror",
    }
}

/// A count as the trace writes it.
fn wide(count: usize) -> u64 {
    crate::trace::wide(count)
}

#[cfg(test)]
mod tests {
    use super::{Evaluation, Identity, NoDomain, Source};
    use crate::address::envelope::{broken_path, helo, reverse_path};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, QuestionType, Record};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{
        Data, Domain, Level, Limit, Limits, Parties, Position, SpfIdentity, SpfOutcome, SpfReason,
        SpfResult,
    };

    /// The sender as the party that controls envelope values.
    const SENDER: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The identity `kind` with `local@domain` from the client 192.0.2.1.
    fn identity(kind: SpfIdentity, local: &str, domain: &str) -> Identity {
        Identity {
            kind,
            client: "192.0.2.1".parse().unwrap(),
            local: local.as_bytes().to_vec(),
            domain: match Domain::new(domain.as_bytes(), domain, SENDER) {
                Ok(domain) => Ok(domain),
                Err((domain, rule)) => Err((domain, NoDomain::Name(rule))),
            },
            broke: None,
            helo: b"mail.void.test".to_vec(),
            receiver: None,
            time: 0,
            void_limit: 2,
        }
    }

    /// The identity `kind` whose `<domain>` is `written` as written, which
    /// `check_host()` can't look up for the reason `broken`.
    fn unusable(kind: SpfIdentity, written: &str, broken: NoDomain) -> Identity {
        let domain = Domain {
            written: Data {
                bytes: written.as_bytes().to_vec(),
                from: SENDER,
            },
            lookup: None,
        };
        Identity {
            domain: Err((domain, broken)),
            ..identity(kind, "postmaster", "void.test")
        }
    }

    /// A TXT answer of records, each one string.
    fn txt(records: &[&str]) -> Answer {
        let mut found = Vec::new();
        for record in records {
            found.push(Record::Txt(vec![record.as_bytes().to_vec()]));
        }
        Answer::Records(found)
    }

    /// Runs the evaluation at the full level with `answer` to its TXT question,
    /// and gives the evaluation and each event by its position.
    fn run(identity: Identity, answer: Option<&Answer>) -> (Evaluation, Vec<(Vec<u64>, String)>) {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut evaluation = Evaluation::start(identity, &mut recorder);
        if let (Some(answer), Some((record_type, name))) =
            (answer, evaluation.questions().first().copied())
        {
            let name = name.to_owned();
            evaluation.answer(record_type, &name, &Lookup::Answer(answer), &mut recorder);
        }
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, record) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(record, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(record.to_vec()).unwrap()));
        }
        (evaluation, events)
    }

    /// The event at `position`.
    fn event<'a>(events: &'a [(Vec<u64>, String)], position: &[u64]) -> Option<&'a str> {
        for (found, text) in events {
            if found == position {
                return Some(text);
            }
        }
        None
    }

    /// The result's outcome and reason.
    fn outcome(evaluation: &Evaluation) -> (SpfOutcome, &SpfReason) {
        let SpfResult {
            outcome, reason, ..
        } = evaluation.result().unwrap();
        (*outcome, reason)
    }

    /// RFC 7208 §2.3 and §4.3, ADS-023: a single-label `<domain>` gives
    /// `none` for either identity, and a name without a lookup form gives the
    /// rule it broke (STEP-081, SPR-008).
    #[test]
    fn step_081_and_spr_008_a_domain_that_fails_initial_processing() {
        let (helo, events) = run(identity(SpfIdentity::Helo, "postmaster", "localhost"), None);
        assert_eq!(
            outcome(&helo),
            (SpfOutcome::None, &SpfReason::NoValidDomain)
        );
        assert!(helo.questions().first().copied().is_none());
        let invalid = event(&events, &[1, 1, 1]).unwrap();
        let cites = r#""rule":"single_label"},"cite":["RFC 7208 §4.3","RFC 7208 §2.3"]"#;
        assert!(invalid.contains(cites), "{invalid}");
        assert!(event(&events, &[1, 1, 2]).is_none());
        assert!(
            event(&events, &[1, 1])
                .unwrap()
                .contains(r#""outcome":"none""#)
        );
        let (mail, events) = run(identity(SpfIdentity::MailFrom, "user", "localhost"), None);
        assert_eq!(
            outcome(&mail),
            (SpfOutcome::None, &SpfReason::NoValidDomain)
        );
        assert!(mail.questions().first().copied().is_none());
        assert!(event(&events, &[2, 1, 2]).is_none());
        let invalid = event(&events, &[2, 1, 1]).unwrap();
        assert!(invalid.contains(r#""rule":"single_label"},"cite":["RFC 7208 §4.3"]"#));
        let top = event(&events, &[2]).unwrap();
        let sender = r#""ip":"192.0.2.1","sender":{"text":"user@localhost","from":["sender"]}"#;
        assert!(top.contains(sender), "{top}");
        let long = format!("{}.void.test", "a".repeat(64));
        let (broken, events) = run(identity(SpfIdentity::MailFrom, "user", &long), None);
        assert_eq!(outcome(&broken).0, SpfOutcome::None);
        let invalid = event(&events, &[2, 1, 1]).unwrap();
        let rule = r#""rule":"label_length","label":1},"cite":["RFC 7208 §4.3","RFC 1035 §2.3.4"]"#;
        assert!(invalid.contains(rule), "{invalid}");
        // A multi-label <domain> asks for its TXT records instead, in lookup form (§4.4).
        let (valid, events) = run(identity(SpfIdentity::MailFrom, "user", "café.Test"), None);
        assert_eq!(
            valid.questions().first().copied(),
            Some((QuestionType::Txt, "xn--caf-dma.Test"))
        );
        assert!(valid.result().is_none() && events.len() == 1);
    }

    /// RFC 7208 §4.3 and §4.4, GEN-005, DNS-009: no record, no name, and a
    /// temporary failure (STEP-088, RUN-004).
    #[test]
    fn step_088_and_run_004_the_record_lookup() {
        for (answer, keyword) in [
            (Answer::NoRecords, "nodata"),
            (Answer::NameNotFound, "nxdomain"),
        ] {
            let (evaluation, events) = run(
                identity(SpfIdentity::MailFrom, "user", "void.test"),
                Some(&answer),
            );
            assert_eq!(
                outcome(&evaluation),
                (SpfOutcome::None, &SpfReason::NoRecord)
            );
            let lookup = event(&events, &[2, 1, 2]).unwrap();
            assert!(
                lookup.contains(&format!(r#""outcome":"{keyword}""#)),
                "{lookup}"
            );
            assert!(event(&events, &[2, 1, 3]).is_none());
        }
        let failure = Answer::TemporaryFailure(Some(b"timeout".to_vec()));
        let (evaluation, events) = run(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            Some(&failure),
        );
        let expected = SpfReason::TemporaryFailure {
            record_type: QuestionType::Txt,
            name: b"void.test".to_vec(),
            description: Some(b"timeout".to_vec()),
            limit: None,
        };
        assert_eq!(outcome(&evaluation), (SpfOutcome::Temperror, &expected));
        assert!(
            event(&events, &[2, 1])
                .unwrap()
                .contains(r#""outcome":"temperror""#)
        );
        let lookup = event(&events, &[2, 1, 2]).unwrap();
        let description = r#""outcome":"tempfail","params":{"name":{"text":"void.test","from":["sender"]},"description":{"text":"timeout","from":["dns"]}}"#;
        assert!(lookup.contains(description), "{lookup}");
        // An answer over a limit is a temporary failure that names the limit (SAF-004).
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let mut limited = Evaluation::start(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            &mut recorder,
        );
        let over = Lookup::Limited(Limit::AnswerSize);
        limited.answer(QuestionType::Txt, "void.test", &over, &mut recorder);
        let SpfReason::TemporaryFailure { limit, .. } = outcome(&limited).1 else {
            panic!("{:?}", limited.result());
        };
        assert_eq!(*limit, Some(Limit::AnswerSize));
    }

    /// RFC 7208 §4.5, SPF-007, REC-001: the record selection (SPR-002 to
    /// SPR-005).
    #[test]
    fn spr_002_to_005_the_record_selection() {
        for record in ["v=spf10 -all", "v=spf1\t-all"] {
            let answer = txt(&[record]);
            let (evaluation, events) = run(
                identity(SpfIdentity::MailFrom, "user", "void.test"),
                Some(&answer),
            );
            assert_eq!(
                outcome(&evaluation),
                (SpfOutcome::None, &SpfReason::NoRecord)
            );
            let dropped = event(&events, &[2, 1, 3, 1]).unwrap();
            assert!(dropped.contains(r#""outcome":"dropped""#), "{dropped}");
        }
        let version = event(&run_txt(&["v=spf10 -all"]), &[2, 1, 3, 1])
            .unwrap()
            .to_owned();
        assert!(version.contains(r#""version":{"text":"v=spf10","from":["dns"]}"#));
        let answer = txt(&["v=spf1 -all", "v=spf1 +all"]);
        let (evaluation, events) = run(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            Some(&answer),
        );
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::SeveralRecords)
        );
        assert!(
            event(&events, &[2, 1, 3])
                .unwrap()
                .contains(r#""outcome":"several""#)
        );
        assert!(
            event(&events, &[2, 1, 3, 2])
                .unwrap()
                .contains("v=spf1 +all")
        );
        // At the summary level the several SPF records are on the path, and a
        // dropped record isn't (TRC-004).
        let mut recorder = Recorder::new(Level::Summary, None, 1 << 20);
        let mut several = Evaluation::start(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            &mut recorder,
        );
        let answer = txt(&["hello", "v=spf1 -all", "v=spf1 +all"]);
        several.answer(
            QuestionType::Txt,
            "void.test",
            &Lookup::Answer(&answer),
            &mut recorder,
        );
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let summary = String::from_utf8_lossy(&buffer[..length]);
        assert!(!summary.contains(r#""pos":[2,1,3,1]"#), "{summary}");
        assert!(summary.contains(r#""pos":[2,1,3,2]"#) && summary.contains(r#""pos":[2,1,3,3]"#));
        let answer = txt(&["hello", "v=spf1 -all"]);
        let (evaluation, events) = run(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            Some(&answer),
        );
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Fail);
        assert!(
            event(&events, &[2, 1, 3])
                .unwrap()
                .contains(r#""outcome":"one""#)
        );
        assert!(
            event(&events, &[2, 1, 3, 1])
                .unwrap()
                .contains(r#""outcome":"dropped""#)
        );
        assert!(
            event(&events, &[2, 1, 3, 2])
                .unwrap()
                .contains(r#""outcome":"selected""#)
        );
        assert!(
            event(&events, &[2, 1, 4])
                .unwrap()
                .contains(r#""outcome":"parsed""#)
        );
    }

    /// The events of a MAIL FROM evaluation of `user@void.test` with the TXT
    /// records `records`.
    fn run_txt(records: &[&str]) -> Vec<(Vec<u64>, String)> {
        run(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            Some(&txt(records)),
        )
        .1
    }

    /// RFC 7208 §3.1 and §4.6, REC-001, REC-010: a syntax error anywhere
    /// refuses the record before any term runs (STEP-082, SPR-007).
    #[test]
    fn step_082_and_spr_007_a_record_that_doesnt_parse() {
        let answer = txt(&["v=spf1 -all foo"]);
        let (evaluation, events) = run(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            Some(&answer),
        );
        let (found, reason) = outcome(&evaluation);
        assert_eq!(found, SpfOutcome::Permerror);
        let SpfReason::Syntax(error) = reason else {
            panic!("{reason:?}");
        };
        assert_eq!((error.rule.as_str(), error.offset), ("mechanism", 12));
        let parse = event(&events, &[2, 1, 4]).unwrap();
        assert!(
            parse.contains(r#""params":{"rule":"mechanism","offset":12},"cite":["RFC 7208 §4.6"]"#)
        );
        assert!(event(&events, &[2, 1, 5]).is_none());
        let answer = txt(&["v=spf1 a:café.void.test -all"]);
        let (evaluation, events) = run(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            Some(&answer),
        );
        let SpfReason::Syntax(error) = outcome(&evaluation).1 else {
            panic!("{:?}", evaluation.result());
        };
        assert_eq!((error.rule.as_str(), error.offset), ("US-ASCII", 12));
        let parse = event(&events, &[2, 1, 4]).unwrap();
        let expected = r#""rule":"US-ASCII","offset":12},"cite":["RFC 7208 §4.6","RFC 7208 §3.1"]"#;
        assert!(parse.contains(expected), "{parse}");
    }

    /// Runs a MAIL FROM evaluation of `user@void.test` from `client`, with the
    /// TXT records `records`.
    fn from_client(client: &str, records: &[&str]) -> (Evaluation, Vec<(Vec<u64>, String)>) {
        let mut mail = identity(SpfIdentity::MailFrom, "user", "void.test");
        mail.client = client.parse().unwrap();
        run(mail, Some(&txt(records)))
    }

    /// The outcome and the position of the matching term.
    fn matched(evaluation: &Evaluation) -> (SpfOutcome, Vec<u64>) {
        match outcome(evaluation) {
            (found, SpfReason::Matched { term }) => (found, term.path.clone()),
            other => panic!("{other:?}"),
        }
    }

    /// RFC 7208 §4.6.1, §4.6.2 and §5.6, TRC-012, DNS-006: a matching `ip4`
    /// gives its qualifier's result, and the terms after it don't run
    /// (STEP-080, SPR-011, SPR-013, STEP-093).
    #[test]
    fn step_080_a_matching_term_ends_the_evaluation() {
        let (evaluation, events) = from_client("192.0.2.1", &["v=spf1 ip4:192.0.2.1 -all"]);
        assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
        let term = event(&events, &[2, 1, 5]).unwrap();
        let expected = r#""outcome":"match","params":{"text":{"text":"ip4:192.0.2.1","from":["dns"]},"name":"ip4","qualifier":"pass","lookups":0,"void_lookups":0},"cite":["RFC 7208 §5.6"]"#;
        assert!(term.contains(expected), "{term}");
        assert!(event(&events, &[2, 1, 6]).is_none() && event(&events, &[2, 1, 1]).is_none());
        assert!(
            event(&events, &[2])
                .unwrap()
                .contains(r#""outcome":"pass""#)
        );
        for record in [
            "v=spf1  ip4:192.0.2.1   -all  ",
            "v=spf1 IP4:192.0.2.1 -ALL",
        ] {
            let (evaluation, _) = from_client("192.0.2.1", &[record]);
            assert_eq!(matched(&evaluation).0, SpfOutcome::Pass, "{record}");
        }
        let split = Answer::Records(vec![Record::Txt(vec![
            b"v=spf1 ip4:192.0.2.1".to_vec(),
            b" -all".to_vec(),
        ])]);
        let (evaluation, events) = run(
            identity(SpfIdentity::MailFrom, "user", "void.test"),
            Some(&split),
        );
        assert_eq!(matched(&evaluation).0, SpfOutcome::Pass);
        let lookup = event(&events, &[2, 1, 2]).unwrap();
        let strings = r#""records":[[{"text":"v=spf1 ip4:192.0.2.1","from":["dns"]},{"text":" -all","from":["dns"]}]]"#;
        assert!(lookup.contains(strings), "{lookup}");
        assert!(
            event(&events, &[2, 1, 3, 1])
                .unwrap()
                .contains("v=spf1 ip4:192.0.2.1 -all")
        );
    }

    /// RFC 7208 §4.5, §4.7 and §5.1, ADR 0021: `all` and the default result
    /// (SPR-001, SPR-004, SPR-006, STEP-083).
    #[test]
    fn spr_001_004_006_and_step_083_all_and_the_default() {
        for records in [&["V=SPF1 -all"][..], &["hello", "v=spf1 -all"]] {
            let (evaluation, _) = from_client("192.0.2.9", records);
            assert_eq!(matched(&evaluation).0, SpfOutcome::Fail, "{records:?}");
        }
        let (evaluation, events) = from_client("192.0.2.9", &["v=spf1"]);
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Neutral, &SpfReason::Default)
        );
        assert!(
            event(&events, &[2, 1, 5])
                .unwrap()
                .contains(r#""code":"spf.default","outcome":"neutral""#)
        );
        let (evaluation, events) =
            from_client("192.0.2.9", &["v=spf1 ip4:192.0.2.1 exp=x.void.test"]);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Neutral);
        assert!(
            event(&events, &[2, 1, 5])
                .unwrap()
                .contains(r#""outcome":"no_match""#)
        );
        assert!(event(&events, &[2, 1, 6]).is_none());
        assert!(event(&events, &[2, 1, 7]).unwrap().contains("spf.default"));
    }

    /// RFC 7208 §5.1, §6 and §6.1, REC-011: unknown modifiers are ignored and
    /// listed, and `redirect` has no effect in a record that holds `all`
    /// (SPR-014, SPR-015, SPR-019).
    #[test]
    fn spr_014_015_and_019_modifiers_without_an_effect() {
        let (evaluation, events) = from_client("192.0.2.9", &["v=spf1 ip4=192.0.2.1 -all"]);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
        let unknown = event(&events, &[2, 1, 5]).unwrap();
        assert!(unknown.contains(r#""outcome":"ignored","params":{"text":{"text":"ip4=192.0.2.1","from":["dns"]},"name":"unknown""#), "{unknown}");
        let (evaluation, events) = from_client("192.0.2.9", &["v=spf1 foo=bar foo=baz -all"]);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 7]));
        assert!(
            event(&events, &[2, 1, 6])
                .unwrap()
                .contains(r#""text":"foo=baz""#)
        );
        let (evaluation, events) =
            from_client("192.0.2.9", &["v=spf1 redirect=other.void.test -all"]);
        assert_eq!(matched(&evaluation).0, SpfOutcome::Fail);
        assert!(evaluation.questions().first().copied().is_none());
        let redirect = event(&events, &[2, 1, 5]).unwrap();
        assert!(redirect.contains(r#""name":"redirect","lookups":0,"void_lookups":0},"cite":["RFC 7208 §6.1","RFC 7208 §5.1"]"#), "{redirect}");
    }

    /// RFC 7208 §5 and §5.6, RFC 4291 §2.2 and §2.5.5.2: IPv6 networks, and a
    /// client on an IPv4-mapped address (SPR-028, SPR-029, SPR-033, SPR-034).
    #[test]
    fn spr_028_029_033_and_034_ip_networks() {
        let cases = [
            (
                "2001:db8::1",
                "v=spf1 ip6:2001:db8::/32 -all",
                SpfOutcome::Pass,
            ),
            (
                "2001:db8::c000:201",
                "v=spf1 ip6:2001:db8::192.0.2.1 -all",
                SpfOutcome::Pass,
            ),
            (
                "2001:db9::1",
                "v=spf1 ip6:2001:db8::/32 -all",
                SpfOutcome::Fail,
            ),
            (
                "::ffff:192.0.2.1",
                "v=spf1 ip4:192.0.2.0/24 -all",
                SpfOutcome::Pass,
            ),
            (
                "::ffff:192.0.2.1",
                "v=spf1 ip6:::ffff:192.0.2.1 -all",
                SpfOutcome::Fail,
            ),
            ("192.0.2.200", "v=spf1 ip4:0.0.0.0/0 -all", SpfOutcome::Pass),
        ];
        for (client, record, expected) in cases {
            let (evaluation, _) = from_client(client, &[record]);
            assert_eq!(matched(&evaluation).0, expected, "{client} {record}");
        }
    }

    /// Runs a MAIL FROM evaluation of `local@void.test` from 192.0.2.3 with
    /// the TXT records `records` at `void.test`, answering each later
    /// question from `answers`, and stops at the first question it can't
    /// answer.
    fn walk(
        local: &str,
        records: &[&str],
        answers: &[(&str, Answer)],
    ) -> (Evaluation, Vec<(Vec<u64>, String)>) {
        walk_from("192.0.2.3", local, records, answers, false)
    }

    /// [`walk`] from the client `client`.
    fn walk_from(
        client: &str,
        local: &str,
        records: &[&str],
        answers: &[(&str, Answer)],
        reverse: bool,
    ) -> (Evaluation, Vec<(Vec<u64>, String)>) {
        let mut mail = identity(SpfIdentity::MailFrom, local, "void.test");
        mail.client = client.parse().unwrap();
        walk_identity(mail, records, answers, reverse)
    }

    /// [`walk`] for the identity `mail`.
    fn walk_identity(
        mail: Identity,
        records: &[&str],
        answers: &[(&str, Answer)],
        reverse: bool,
    ) -> (Evaluation, Vec<(Vec<u64>, String)>) {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut evaluation = Evaluation::start(mail, &mut recorder);
        let txt = txt(records);
        evaluation.answer(
            QuestionType::Txt,
            "void.test",
            &Lookup::Answer(&txt),
            &mut recorder,
        );
        loop {
            // The check hands over the address answers that the steps show.
            if let Some(questions) = evaluation.hand_over() {
                let lookups = handed(answers, &questions);
                evaluation.answers(&lookups, &mut recorder);
                continue;
            }
            let questions = evaluation.questions();
            let next = if reverse {
                questions.last()
            } else {
                questions.first()
            };
            let Some(&(record_type, name)) = next else {
                break;
            };
            let (record_type, name) = (record_type, name.to_owned());
            let found = answer_for(answers, &name);
            let Some(answer) = found else { break };
            evaluation.answer(record_type, &name, &Lookup::Answer(answer), &mut recorder);
        }
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 18];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, record) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(record, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(record.to_vec()).unwrap()));
        }
        (evaluation, events)
    }

    /// The answers in `answers` to `questions`, in that order.
    fn handed<'a>(
        answers: &'a [(&str, Answer)],
        questions: &[(QuestionType, &str)],
    ) -> Vec<Lookup<'a>> {
        let mut lookups = Vec::new();
        for (_, name) in questions {
            lookups.push(Lookup::Answer(answer_for(answers, name).unwrap()));
        }
        lookups
    }

    /// The answer in `answers` for `name`.
    fn answer_for<'a>(answers: &'a [(&str, Answer)], name: &str) -> Option<&'a Answer> {
        for (asked, answer) in answers {
            if asked.eq_ignore_ascii_case(name) {
                return Some(answer);
            }
        }
        None
    }

    /// RFC 7208 §4.6.4, §5.7 and §7.3, REC-015, ADR 0022: a target name that
    /// expansion makes invalid matches nothing, asks nothing, and still
    /// counts toward the 10 (SPR-070, SPR-071).
    #[test]
    fn spr_070_and_071_invalid_target_names() {
        let (evaluation, events) = walk("\"a..b\"", &["v=spf1 exists:%{l}.void.test -all"], &[]);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Fail);
        let target = event(&events, &[2, 1, 5, 1]).unwrap();
        let expected = r#""outcome":"invalid","params":{"spec":{"text":"%{l}.void.test","from":["dns"]},"name":{"text":"\"a..b\".void.test","from":["dns","sender"]},"rule":"empty_label"},"cite":["RFC 7208 §7.3","RFC 7208 §4.3"]"#;
        assert!(target.contains(expected), "{target}");
        assert!(event(&events, &[2, 1, 5, 2]).is_none());
        let long = "a".repeat(64);
        let record =
            "v=spf1 exists:%{l}.a.void.test exists:%{l}.b.void.test exists:%{l}.c.void.test -all";
        let (evaluation, events) = walk(&long, &[record], &[]);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Fail);
        let third = event(&events, &[2, 1, 7]).unwrap();
        assert!(third.contains(r#""lookups":3,"void_lookups":0"#), "{third}");
        assert!(
            event(&events, &[2, 1, 7, 1])
                .unwrap()
                .contains(r#""rule":"label_length""#)
        );
    }

    /// RFC 8616 §4, ADS-023: `%{l}` of a local part outside ASCII makes the
    /// term match nothing, and the trace says why (PATH-043).
    #[test]
    fn path_043_a_local_part_outside_ascii() {
        let (evaluation, events) = walk("用户", &["v=spf1 exists:%{l}.void.test -all"], &[]);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Fail);
        let target = event(&events, &[2, 1, 5, 1]).unwrap();
        let expected = r#""rule":"local_part_not_ascii"},"cite":["RFC 7208 §7.3","RFC 8616 §4"]"#;
        assert!(target.contains(expected), "{target}");
    }

    /// RFC 8616 §4, ADS-022: `%{h}` of a HELO name outside ASCII makes the
    /// term match nothing (SPR-076).
    #[test]
    fn spr_076_a_helo_name_outside_ascii() {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let mut mail = identity(SpfIdentity::MailFrom, "user", "void.test");
        mail.helo = "mäil.void.test".as_bytes().to_vec();
        let mut evaluation = Evaluation::start(mail, &mut recorder);
        let txt = txt(&["v=spf1 exists:%{h}.void.test -all"]);
        evaluation.answer(
            QuestionType::Txt,
            "void.test",
            &Lookup::Answer(&txt),
            &mut recorder,
        );
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Fail);
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let trace = String::from_utf8(buffer[..length].to_vec()).unwrap();
        assert!(
            trace.contains(r#""rule":"helo_not_ascii"},"cite":["RFC 7208 §7.3","RFC 8616 §4"]"#),
            "{trace}"
        );
    }

    /// RFC 7208 §7.1 and §7.3, TRC-013: a target name is from the sender only
    /// when a macro expanded an envelope value, and `%%` is an escape
    /// (SPR-077).
    #[test]
    fn spr_077_the_parties_of_a_target_name() {
        let cases = [
            (
                "v=spf1 exists:%{i}._spf.void.test -all",
                "192.0.2.3._spf.void.test",
            ),
            ("v=spf1 exists:a%%b.void.test -all", "a%b.void.test"),
            ("v=spf1 exists:%%{p}.void.test -all", "%{p}.void.test"),
        ];
        for (record, name) in cases {
            let (_, events) = walk("user", &[record], &[]);
            let target = event(&events, &[2, 1, 5, 1]).unwrap();
            assert!(target.contains(r#""outcome":"valid""#), "{target}");
            let from_dns = format!(r#""name":{{"text":"{name}","from":["dns"]}}"#);
            assert!(target.contains(&from_dns), "{target}");
        }
    }

    /// RFC 7208 §5.7: `exists` asks for A records for any client (SPR-092).
    #[test]
    fn spr_092_exists_asks_for_a_records() {
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let mut mail = identity(SpfIdentity::MailFrom, "user", "void.test");
        mail.client = "2001:db8::1".parse().unwrap();
        let mut evaluation = Evaluation::start(mail, &mut recorder);
        let txt = txt(&["v=spf1 exists:%{d} -all"]);
        evaluation.answer(
            QuestionType::Txt,
            "void.test",
            &Lookup::Answer(&txt),
            &mut recorder,
        );
        assert_eq!(
            evaluation.questions().first().copied(),
            Some((QuestionType::A, "void.test"))
        );
    }

    /// RFC 7208 §4.6.4 and §5.7, SPF-006: void lookups and their limit, a
    /// match, and a temporary failure (SPR-094).
    #[test]
    fn spr_094_exists_answers() {
        let record = "v=spf1 exists:x1.void.test exists:x2.void.test exists:x3.void.test -all";
        let none = [
            ("x1.void.test", Answer::NameNotFound),
            ("x2.void.test", Answer::NameNotFound),
            ("x3.void.test", Answer::NameNotFound),
        ];
        let (evaluation, events) = walk("user", &[record], &none);
        let term = Position {
            path: vec![2, 1, 7],
        };
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::VoidLookupLimit { term })
        );
        for (term, count) in [(5_u64, 1), (6, 2), (7, 3)] {
            let step = event(&events, &[2, 1, term]).unwrap();
            assert!(
                step.contains(&format!(r#""void_lookups":{count}"#)),
                "{step}"
            );
        }
        let limit = event(&events, &[2, 1, 7, 3]).unwrap();
        assert!(
            limit
                .contains(r#""outcome":"permerror","params":{"term":[2,1,7],"count":3,"limit":2}"#),
            "{limit}"
        );
        let found = Answer::Records(vec![Record::A("198.51.100.7".parse().unwrap())]);
        let answers = [("x1.void.test", Answer::NoRecords), ("x2.void.test", found)];
        let (evaluation, _) = walk("user", &[record], &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 6]));
        let failure = [("x1.void.test", Answer::TemporaryFailure(None))];
        let (evaluation, events) = walk("user", &[record], &failure);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Temperror);
        assert!(event(&events, &[2, 1, 6]).is_none());
    }

    /// RFC 7208 §4.6.4 and §5.3: three void lookups of `a` terms (STEP-086).
    #[test]
    fn step_086_void_lookups_of_a_terms() {
        let record = "v=spf1 a:x1.void.test a:x2.void.test a:x3.void.test -all";
        let none = [
            ("x1.void.test", Answer::NameNotFound),
            ("x2.void.test", Answer::NameNotFound),
            ("x3.void.test", Answer::NameNotFound),
        ];
        let (evaluation, events) = walk("user", &[record], &none);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Permerror);
        for (term, count) in [(5_u64, 1), (6, 2), (7, 3)] {
            let step = event(&events, &[2, 1, term]).unwrap();
            assert!(
                step.contains(&format!(
                    r#""name":"a","qualifier":"pass","lookups":{count},"void_lookups":{count}"#
                )),
                "{step}"
            );
            let lookup = event(&events, &[2, 1, term, 2]).unwrap();
            assert!(
                lookup.contains(r#""code":"dns.a","outcome":"nxdomain""#),
                "{lookup}"
            );
        }
        let limit = event(&events, &[2, 1, 7, 3]).unwrap();
        let expected = r#""code":"spf.limit.void_lookups","outcome":"permerror","params":{"term":[2,1,7],"count":3,"limit":2}"#;
        assert!(limit.contains(expected), "{limit}");
    }

    /// RFC 7208 §4.6.4, REC-015: terms with invalid targets still count, so
    /// the eleventh term goes over the limit (SPR-072).
    #[test]
    fn spr_072_invalid_targets_count_toward_the_limit() {
        let long = "a".repeat(64);
        let mut record = String::from("v=spf1");
        for _ in 0..10 {
            record.push_str(" exists:%{l}.void.test");
        }
        record.push_str(" a -all");
        let (evaluation, events) = walk(&long, &[record.as_str()], &[]);
        let term = Position {
            path: vec![2, 1, 15],
        };
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::LookupLimit { term })
        );
        let limit = event(&events, &[2, 1, 15, 1]).unwrap();
        assert!(limit.contains(r#""code":"spf.limit.lookups","outcome":"permerror","params":{"term":[2,1,15],"count":11}"#), "{limit}");
    }

    /// RFC 7208 §5.3 and §5.6, REC-017: `a` asks for AAAA records for an IPv6
    /// client, takes `<domain>` when it has no domain-spec, and applies the
    /// IPv6 CIDR length (SPR-038).
    #[test]
    fn spr_038_a_with_an_ipv6_length() {
        let aaaa = Answer::Records(vec![Record::Aaaa("2001:db8::ffff".parse().unwrap())]);
        let answers = [("void.test", aaaa)];
        let (evaluation, events) = walk_from(
            "2001:db8::1",
            "user",
            &["v=spf1 a//64 -all"],
            &answers,
            false,
        );
        assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
        let target = event(&events, &[2, 1, 5, 1]).unwrap();
        assert!(target.contains(r#""spec":{"text":"void.test","from":["sender"]},"name":{"text":"void.test","from":["sender"]}"#), "{target}");
        assert!(
            event(&events, &[2, 1, 5, 2])
                .unwrap()
                .contains(r#""code":"dns.aaaa""#)
        );
        let outside = [(
            "void.test",
            Answer::Records(vec![Record::Aaaa("2001:db9::1".parse().unwrap())]),
        )];
        let (evaluation, events) = walk_from(
            "2001:db8::1",
            "user",
            &["v=spf1 a//64 -all"],
            &outside,
            false,
        );
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
        assert!(
            event(&events, &[2, 1, 5])
                .unwrap()
                .contains(r#""outcome":"no_match""#)
        );
    }

    /// RFC 7208 §5.3 and §7.1: the default `<domain>` of `a` is a name, so
    /// a `%` in the sender's domain is no macro (SPR-095).
    #[test]
    fn spr_095_the_default_domain_holds_no_macro() {
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let mut mail = identity(SpfIdentity::MailFrom, "user", "%{l}.void.test");
        mail.client = "192.0.2.3".parse().unwrap();
        let mut evaluation = Evaluation::start(mail, &mut recorder);
        let txt = txt(&["v=spf1 a -all"]);
        evaluation.answer(
            QuestionType::Txt,
            "%{l}.void.test",
            &Lookup::Answer(&txt),
            &mut recorder,
        );
        assert_eq!(
            evaluation.questions().first().copied(),
            Some((QuestionType::A, "%{l}.void.test"))
        );
    }

    /// An MX record.
    fn mx(preference: u16, exchange: &str) -> Record {
        Record::Mx {
            preference,
            exchange: exchange.as_bytes().to_vec(),
        }
    }

    /// RFC 7208 §4.6.4 and §5.4, SPF-006: more than 10 MX records give
    /// permerror before any address question, and no MX records give no
    /// implicit MX (STEP-085, SPR-090, SPR-091).
    #[test]
    fn step_085_spr_090_and_091_the_mx_answer() {
        let mut many = Vec::new();
        for index in 0..11 {
            many.push(mx(10, &format!("m{index}.void.test")));
        }
        let answers = [("void.test", Answer::Records(many))];
        let (evaluation, events) = walk("user", &["v=spf1 mx -all"], &answers);
        let term = Position {
            path: vec![2, 1, 5],
        };
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::MxLimit { term })
        );
        let limit = event(&events, &[2, 1, 5, 3]).unwrap();
        assert!(limit.contains(r#""code":"spf.limit.mx","outcome":"permerror","params":{"term":[2,1,5],"count":11}"#), "{limit}");
        assert!(event(&events, &[2, 1, 5, 4]).is_none());
        let none = [("void.test", Answer::NoRecords)];
        let (evaluation, events) = walk("user", &["v=spf1 mx -all"], &none);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
        assert!(
            event(&events, &[2, 1, 5])
                .unwrap()
                .contains(r#""void_lookups":1"#)
        );
        assert!(event(&events, &[2, 1, 5, 3]).is_none());
        // No implicit MX: no address question for void.test (RFC 7208 §5.4).
        for (_, text) in &events {
            assert!(!text.contains(r#""code":"dns.a""#), "{text}");
        }
    }

    /// The events of `events` sorted by position.
    fn sorted(mut events: Vec<(Vec<u64>, String)>) -> Vec<(Vec<u64>, String)> {
        events.sort();
        events
    }

    /// RFC 7208 §5.4, REC-017, TRC-012: `mx` asks for the addresses of each
    /// exchange in the order of the MX answer, and gives the same result and
    /// trace whatever order the answers come in (STEP-084, RES-005).
    #[test]
    fn step_084_mx_asks_for_each_exchange() {
        let answers = [
            (
                "void.test",
                Answer::Records(vec![mx(20, "b.void.test"), mx(10, "a.void.test")]),
            ),
            ("b.void.test", Answer::NoRecords),
            (
                "a.void.test",
                Answer::Records(vec![Record::A("192.0.2.1".parse().unwrap())]),
            ),
        ];
        // After the MX answer, both exchanges' questions wait together, in order.
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let mut mail = identity(SpfIdentity::MailFrom, "user", "void.test");
        mail.client = "192.0.2.1".parse().unwrap();
        let mut evaluation = Evaluation::start(mail, &mut recorder);
        let txt = txt(&["v=spf1 mx -all"]);
        evaluation.answer(
            QuestionType::Txt,
            "void.test",
            &Lookup::Answer(&txt),
            &mut recorder,
        );
        let (_, mx_answer) = &answers[0];
        evaluation.answer(
            QuestionType::Mx,
            "void.test",
            &Lookup::Answer(mx_answer),
            &mut recorder,
        );
        let expected = [
            (QuestionType::A, "b.void.test"),
            (QuestionType::A, "a.void.test"),
        ];
        assert_eq!(evaluation.questions(), expected);
        let (evaluation, events) =
            walk_from("192.0.2.1", "user", &["v=spf1 mx -all"], &answers, false);
        assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
        assert!(
            event(&events, &[2, 1, 5, 1])
                .unwrap()
                .contains(r#""name":{"text":"void.test""#)
        );
        let mx_step = event(&events, &[2, 1, 5, 2]).unwrap();
        assert!(mx_step.contains(r#""preferences":[20,10],"exchanges":[{"text":"b.void.test","from":["dns"]},{"text":"a.void.test","from":["dns"]}]"#), "{mx_step}");
        assert!(
            event(&events, &[2, 1, 5, 3])
                .unwrap()
                .contains(r#""name":{"text":"b.void.test""#)
        );
        assert!(
            event(&events, &[2, 1, 5, 4])
                .unwrap()
                .contains(r#""name":{"text":"a.void.test""#)
        );
        let (reversed, other) = walk_from("192.0.2.1", "user", &["v=spf1 mx -all"], &answers, true);
        assert_eq!(matched(&reversed), (SpfOutcome::Pass, vec![2, 1, 5]));
        assert_eq!(sorted(other), sorted(events));
    }

    /// RFC 7208 §5 and §5.4, TRC-012: the exchanges decide in the order of
    /// the MX answer, whatever order their answers come in (SPR-096).
    #[test]
    fn spr_096_exchanges_decide_in_order() {
        let mx_answer = Answer::Records(vec![mx(10, "a.void.test"), mx(20, "b.void.test")]);
        let found = Answer::Records(vec![Record::A("192.0.2.3".parse().unwrap())]);
        let failure = Answer::TemporaryFailure(None);
        let first_fails = [
            ("void.test", mx_answer.clone()),
            ("a.void.test", failure.clone()),
            ("b.void.test", found.clone()),
        ];
        let first_matches = [
            ("void.test", mx_answer),
            ("a.void.test", found),
            ("b.void.test", failure),
        ];
        for reverse in [false, true] {
            let (evaluation, _) = walk_from(
                "192.0.2.3",
                "user",
                &["v=spf1 mx -all"],
                &first_fails,
                reverse,
            );
            assert_eq!(outcome(&evaluation).0, SpfOutcome::Temperror, "{reverse}");
            let (evaluation, events) = walk_from(
                "192.0.2.3",
                "user",
                &["v=spf1 mx -all"],
                &first_matches,
                reverse,
            );
            assert_eq!(matched(&evaluation).0, SpfOutcome::Pass, "{reverse}");
            assert!(event(&events, &[2, 1, 5, 4]).is_none(), "{reverse}");
        }
    }

    /// RFC 7208 §4.6.4, SPF-006: the address answers of the exchanges are no
    /// void lookups (SPR-097).
    #[test]
    fn spr_097_exchange_answers_are_no_void_lookups() {
        let record = "v=spf1 mx:m1.void.test mx:m2.void.test mx:m3.void.test -all";
        let answers = [
            (
                "m1.void.test",
                Answer::Records(vec![mx(10, "x1.void.test")]),
            ),
            (
                "m2.void.test",
                Answer::Records(vec![mx(10, "x2.void.test")]),
            ),
            (
                "m3.void.test",
                Answer::Records(vec![mx(10, "x3.void.test")]),
            ),
            ("x1.void.test", Answer::NameNotFound),
            ("x2.void.test", Answer::NameNotFound),
            ("x3.void.test", Answer::NameNotFound),
        ];
        let (evaluation, events) = walk("user", &[record], &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 8]));
        for term in [5_u64, 6, 7] {
            assert!(
                event(&events, &[2, 1, term])
                    .unwrap()
                    .contains(r#""void_lookups":0"#)
            );
        }
    }

    /// RFC 7208 §5.2: the inner `check_host()` of an `include`, and how its
    /// result maps into the term (SPR-098).
    #[test]
    fn spr_098_include_maps_the_inner_result() {
        let record = "v=spf1 include:inner.void.test -all";
        let term = Position {
            path: vec![2, 1, 5],
        };
        let (evaluation, events) = walk(
            "user",
            &[record],
            &[("inner.void.test", txt(&["v=spf1 +all"]))],
        );
        assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
        assert!(
            event(&events, &[2, 1, 5, 1])
                .unwrap()
                .contains(r#""code":"spf.target""#)
        );
        let inner = event(&events, &[2, 1, 5, 2]).unwrap();
        assert!(inner.contains(r#""code":"spf.check_host","outcome":"pass","params":{"domain":{"text":"inner.void.test","from":["dns"]}}"#), "{inner}");
        assert!(
            event(&events, &[2, 1, 5, 2, 5])
                .unwrap()
                .contains(r#""name":"all""#)
        );
        for inner in ["v=spf1 -all", "v=spf1 ~all", "v=spf1 ?all"] {
            let (evaluation, _) = walk("user", &[record], &[("inner.void.test", txt(&[inner]))]);
            assert_eq!(
                matched(&evaluation),
                (SpfOutcome::Fail, vec![2, 1, 6]),
                "{inner}"
            );
        }
        let cases = [
            (Answer::TemporaryFailure(None), SpfOutcome::Temperror),
            (Answer::NameNotFound, SpfOutcome::Permerror),
            (txt(&["v=spf1 foo"]), SpfOutcome::Permerror),
        ];
        for (answer, expected) in cases {
            let (evaluation, _) = walk("user", &[record], &[("inner.void.test", answer)]);
            let nested = SpfReason::Nested { term: term.clone() };
            assert_eq!(outcome(&evaluation), (expected, &nested));
        }
    }

    /// RFC 7208 §4.3, §4.6.4 and §5.2, REC-015: an invalid include target
    /// gives none inside, hence permerror (SPR-073), and each include counts
    /// toward the lookup limit (the count of RUN-010; asking a.void.test once
    /// is the check's part, DNS-007). A target with a final dot is the inner
    /// <domain> without it.
    #[test]
    fn spr_073_and_run_010_include_targets() {
        let long = "a".repeat(64);
        let (evaluation, events) = walk(&long, &["v=spf1 include:%{l}._spf.void.test -all"], &[]);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Permerror);
        let inner = event(&events, &[2, 1, 5, 2, 1]).unwrap();
        assert!(
            inner.contains(
                r#""code":"spf.domain_invalid","outcome":"none","params":{"rule":"label_length"}"#
            ),
            "{inner}"
        );
        let record = "v=spf1 include:a.void.test include:a.void.test -all";
        let (evaluation, events) =
            walk("user", &[record], &[("a.void.test", txt(&["v=spf1 -all"]))]);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 7]));
        assert!(
            event(&events, &[2, 1, 6])
                .unwrap()
                .contains(r#""lookups":2"#)
        );
        let answers = [
            (
                "inner.void.test",
                txt(&["v=spf1 exists:%{d}._spf.void.test -all"]),
            ),
            (
                "inner.void.test._spf.void.test",
                Answer::Records(vec![Record::A("192.0.2.9".parse().unwrap())]),
            ),
        ];
        let (evaluation, _) = walk("user", &["v=spf1 include:inner.void.test. -all"], &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
    }

    /// RFC 7208 §6.1, SPF-004: a redirect applies after the mechanisms, and
    /// its inner check_host() gives the result (STEP-090).
    #[test]
    fn step_090_redirect_applies() {
        let answers = [("_spf.void.test", txt(&["v=spf1 -all"]))];
        let (evaluation, events) = walk("user", &["v=spf1 redirect=_spf.void.test"], &answers);
        assert_eq!(
            matched(&evaluation),
            (SpfOutcome::Fail, vec![2, 1, 5, 2, 5])
        );
        let redirect = event(&events, &[2, 1, 5]).unwrap();
        assert!(redirect.contains(r#""outcome":"applied","params":{"text":{"text":"redirect=_spf.void.test","from":["dns"]},"name":"redirect","lookups":1"#), "{redirect}");
        assert!(
            event(&events, &[2, 1, 5, 1])
                .unwrap()
                .contains(r#""name":{"text":"_spf.void.test""#)
        );
        let inner = event(&events, &[2, 1, 5, 2]).unwrap();
        assert!(inner.contains(r#""code":"spf.check_host","outcome":"fail","params":{"domain":{"text":"_spf.void.test","from":["dns"]}}"#), "{inner}");
    }

    /// RFC 7208 §4.6.4 and §6.1: the result of a redirect, and none, which
    /// gives permerror (SPR-074, SPR-099).
    #[test]
    fn spr_074_and_099_redirect_results() {
        let record = "v=spf1 redirect=_spf.void.test";
        let term = Position {
            path: vec![2, 1, 5],
        };
        let answers = [("_spf.void.test", txt(&["v=spf1 ip4:192.0.2.3 -all"]))];
        let (evaluation, _) = walk("user", &[record], &answers);
        assert_eq!(
            matched(&evaluation),
            (SpfOutcome::Pass, vec![2, 1, 5, 2, 5])
        );
        let cases = [
            (Answer::NameNotFound, SpfOutcome::Permerror),
            (Answer::TemporaryFailure(None), SpfOutcome::Temperror),
        ];
        for (answer, expected) in cases {
            let (evaluation, _) = walk("user", &[record], &[("_spf.void.test", answer)]);
            let nested = SpfReason::Nested { term: term.clone() };
            assert_eq!(outcome(&evaluation), (expected, &nested));
        }
        let long = "a".repeat(64);
        let (evaluation, _) = walk(&long, &["v=spf1 redirect=%{l}._spf.void.test"], &[]);
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::Nested { term })
        );
    }

    /// RFC 7208 §4.6.4 and §6.1: a redirect counts toward the lookup limit,
    /// and a void answer of its target toward the void lookups (SPR-099).
    #[test]
    fn spr_099_redirect_counts_toward_the_limits() {
        let long = "a".repeat(64);
        let mut record = String::from("v=spf1");
        for _ in 0..10 {
            record.push_str(" exists:%{l}.void.test");
        }
        record.push_str(" redirect=_spf.void.test");
        let (evaluation, events) = walk(&long, &[record.as_str()], &[]);
        let term = Position {
            path: vec![2, 1, 15],
        };
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::LookupLimit { term })
        );
        assert!(
            event(&events, &[2, 1, 15, 1])
                .unwrap()
                .contains("spf.limit.lookups")
        );
        let redirect = event(&events, &[2, 1, 15]).unwrap();
        let whole = r#""outcome":"permerror","params":{"text":{"text":"redirect=_spf.void.test""#;
        assert!(redirect.contains(whole), "{redirect}");
        let record = "v=spf1 a:x1.void.test a:x2.void.test redirect=x3.void.test";
        let none = [
            ("x1.void.test", Answer::NameNotFound),
            ("x2.void.test", Answer::NameNotFound),
            ("x3.void.test", Answer::NameNotFound),
        ];
        let (evaluation, events) = walk("user", &[record], &none);
        let term = Position {
            path: vec![2, 1, 7],
        };
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::VoidLookupLimit { term })
        );
        assert!(
            event(&events, &[2, 1, 7, 3])
                .unwrap()
                .contains("spf.limit.void_lookups")
        );
        assert!(
            event(&events, &[2, 1, 7])
                .unwrap()
                .contains(r#""outcome":"permerror""#)
        );
    }

    /// The reverse name of 192.0.2.3 (RFC 1035 §3.5).
    const REVERSE4: &str = "3.2.0.192.in-addr.arpa";

    /// The reverse name of 2001:db8::1 (RFC 3596 §2.5).
    const REVERSE6: &str =
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa";

    /// A PTR answer of `names`.
    fn ptr(names: &[&str]) -> Answer {
        let mut records = Vec::new();
        for name in names {
            records.push(Record::Ptr(name.as_bytes().to_vec()));
        }
        Answer::Records(records)
    }

    /// An A answer of `address`.
    fn a_record(address: &str) -> Answer {
        Answer::Records(vec![Record::A(address.parse().unwrap())])
    }

    /// RFC 1035 §3.5, RFC 3596 §2.5, DNS-008: `ptr` asks for PTR records at
    /// the client's reverse name (RES-013, RES-014).
    #[test]
    fn res_013_and_014_the_reverse_names() {
        let records = ["v=spf1 ptr -all"];
        let (evaluation, _) = walk("user", &records, &[]);
        assert_eq!(evaluation.questions(), [(QuestionType::Ptr, REVERSE4)]);
        let (evaluation, events) = walk_from("2001:db8::1", "user", &records, &[], false);
        assert_eq!(evaluation.questions(), [(QuestionType::Ptr, REVERSE6)]);
        // The target is <domain>, and no limit has been reached.
        assert!(
            event(&events, &[2, 1, 5, 1])
                .unwrap()
                .contains(r#""name":{"text":"void.test""#)
        );
    }

    /// RFC 7208 §5.5, REC-017: `ptr` validates the names of the PTR answer
    /// in its order, and the trace holds their address lookups (STEP-089).
    #[test]
    fn step_089_ptr_validates_each_name() {
        let answers = [
            (REVERSE6, ptr(&["b.void.test", "a.void.test"])),
            ("b.void.test", Answer::NoRecords),
            (
                "a.void.test",
                Answer::Records(vec![Record::Aaaa("2001:db8::1".parse().unwrap())]),
            ),
        ];
        let records = ["v=spf1 ptr -all"];
        for reverse in [false, true] {
            let (evaluation, events) =
                walk_from("2001:db8::1", "user", &records, &answers, reverse);
            assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
            let ptr_step = event(&events, &[2, 1, 5, 2]).unwrap();
            assert!(ptr_step.contains(r#""code":"dns.ptr""#), "{ptr_step}");
            assert!(ptr_step.contains(r#""records":[{"text":"b.void.test","from":["dns"]},{"text":"a.void.test","from":["dns"]}]"#), "{ptr_step}");
            assert!(ptr_step.contains(r#""from":["sender"]"#), "{ptr_step}");
            let first = event(&events, &[2, 1, 5, 3]).unwrap();
            assert!(
                first.contains(r#""code":"dns.aaaa","outcome":"nodata""#),
                "{first}"
            );
            assert!(first.contains(r#""text":"b.void.test""#), "{first}");
            let second = event(&events, &[2, 1, 5, 4]).unwrap();
            assert!(second.contains(r#""records":["2001:db8::1"]"#), "{second}");
        }
    }

    /// RFC 7208 §4.6.4 and §5.5, REC-017: `ptr` asks for the addresses of the
    /// first 10 names only (SPR-093).
    #[test]
    fn spr_093_ptr_validates_the_first_ten_names() {
        let mut names = Vec::new();
        for index in 1..=12 {
            names.push(format!("n{index}.void.test"));
        }
        let mut written = Vec::new();
        for name in &names {
            written.push(name.as_str());
        }
        let mut answers = vec![(REVERSE4, ptr(&written))];
        for name in &written {
            answers.push((name, Answer::NoRecords));
        }
        answers[11] = ("n11.void.test", a_record("192.0.2.3"));
        let (evaluation, events) = walk("user", &["v=spf1 ptr -all"], &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
        assert!(event(&events, &[2, 1, 5, 12]).is_some());
        assert!(event(&events, &[2, 1, 5, 13]).is_none());
        let (evaluation, _) = walk("user", &["v=spf1 ptr -all"], &answers[..1]);
        assert_eq!(evaluation.questions().len(), 10);
    }

    /// RFC 7208 §5.5: a validated name matches when it is the target or
    /// below it (SPR-108).
    #[test]
    fn spr_108_validated_names_at_or_below_the_target() {
        let cases = [
            (
                "v=spf1 ptr -all",
                "mail.void.test",
                "192.0.2.3",
                SpfOutcome::Pass,
            ),
            (
                "v=spf1 ptr -all",
                "void.test",
                "192.0.2.3",
                SpfOutcome::Pass,
            ),
            (
                "v=spf1 ptr -all",
                "mail.bad-void.test",
                "192.0.2.3",
                SpfOutcome::Fail,
            ),
            (
                "v=spf1 ptr -all",
                "mail.void.test",
                "192.0.2.4",
                SpfOutcome::Fail,
            ),
            (
                "v=spf1 ptr:mail.void.test -all",
                "void.test",
                "192.0.2.3",
                SpfOutcome::Fail,
            ),
        ];
        for (record, name, address, expected) in cases {
            let answers = [(REVERSE4, ptr(&[name])), (name, a_record(address))];
            let (evaluation, _) = walk("user", &[record], &answers);
            assert_eq!(
                outcome(&evaluation).0,
                expected,
                "{record} {name} {address}"
            );
        }
    }

    /// RFC 7208 §5.5, TRC-012: a DNS error on the PTR question matches
    /// nothing, and one on an address question skips that name, whatever
    /// order the answers come in (SPR-109).
    #[test]
    fn spr_109_dns_errors_in_ptr() {
        let records = ["v=spf1 ptr -all"];
        let failed = [(REVERSE4, Answer::TemporaryFailure(None))];
        let (evaluation, events) = walk("user", &records, &failed);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
        assert!(
            event(&events, &[2, 1, 5])
                .unwrap()
                .contains(r#""outcome":"no_match""#)
        );
        let answers = [
            (REVERSE4, ptr(&["a.void.test", "b.void.test"])),
            ("a.void.test", Answer::TemporaryFailure(None)),
            ("b.void.test", a_record("192.0.2.3")),
        ];
        for reverse in [false, true] {
            let (evaluation, _) = walk_from("192.0.2.3", "user", &records, &answers, reverse);
            assert_eq!(
                matched(&evaluation),
                (SpfOutcome::Pass, vec![2, 1, 5]),
                "{reverse}"
            );
        }
    }

    /// RFC 7208 §4.6.4, SPF-006: a PTR answer with no name is a void lookup,
    /// and the address answers of its names never are (SPR-110).
    #[test]
    fn spr_110_void_lookups_in_ptr() {
        let records = ["v=spf1 ptr:a.void.test ptr:b.void.test ptr:c.void.test -all"];
        let (evaluation, events) = walk("user", &records, &[(REVERSE4, Answer::NameNotFound)]);
        let term = Position {
            path: vec![2, 1, 7],
        };
        assert_eq!(
            outcome(&evaluation),
            (SpfOutcome::Permerror, &SpfReason::VoidLookupLimit { term })
        );
        assert!(
            event(&events, &[2, 1, 7, 3])
                .unwrap()
                .contains(r#""code":"spf.limit.void_lookups""#)
        );
        let answers = [
            (REVERSE4, ptr(&["mail.void.test"])),
            ("mail.void.test", Answer::NoRecords),
        ];
        let (evaluation, events) = walk("user", &records, &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 8]));
        for place in 5..8 {
            let term = event(&events, &[2, 1, place]).unwrap();
            assert!(term.contains(r#""void_lookups":0"#), "{term}");
        }
    }

    /// RFC 7208 §5.5: an answer over a limit such as `answer_size` acts as a
    /// DNS error, on the PTR question and on an address question (SPR-109).
    #[test]
    fn spr_109_limits_act_as_dns_errors() {
        let over = Lookup::Limited(Limit::AnswerSize);
        let reverse = "1.2.0.192.in-addr.arpa";
        let txt = txt(&["v=spf1 ptr -all"]);
        let names = ptr(&["a.void.test", "b.void.test"]);
        let found = a_record("192.0.2.1");
        for limited_ptr in [true, false] {
            let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
            let mail = identity(SpfIdentity::MailFrom, "user", "void.test");
            let mut evaluation = Evaluation::start(mail, &mut recorder);
            let first = Lookup::Answer(&txt);
            evaluation.answer(QuestionType::Txt, "void.test", &first, &mut recorder);
            if limited_ptr {
                evaluation.answer(QuestionType::Ptr, reverse, &over, &mut recorder);
                assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
                continue;
            }
            let answer = Lookup::Answer(&names);
            evaluation.answer(QuestionType::Ptr, reverse, &answer, &mut recorder);
            evaluation.answer(QuestionType::A, "a.void.test", &over, &mut recorder);
            let answer = Lookup::Answer(&found);
            evaluation.answer(QuestionType::A, "b.void.test", &answer, &mut recorder);
            assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
        }
    }

    /// RFC 7208 §7.3, REC-014: the lookups of `%{p}` sit under the term's
    /// `spf.target` step, which names the expansion (STEP-091).
    #[test]
    fn step_091_the_lookups_of_p() {
        let answers = [
            (REVERSE4, ptr(&["mail.void.test"])),
            ("mail.void.test", a_record("192.0.2.3")),
            ("mail.void.test.void.test", a_record("127.0.0.2")),
        ];
        let records = ["v=spf1 exists:%{p}.void.test -all"];
        let (evaluation, events) = walk("user", &records, &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Pass, vec![2, 1, 5]));
        let target = event(&events, &[2, 1, 5, 1]).unwrap();
        assert!(target.contains(r#""code":"spf.target""#), "{target}");
        assert!(
            target.contains(r#""text":"mail.void.test.void.test""#),
            "{target}"
        );
        let reverse = event(&events, &[2, 1, 5, 1, 1]).unwrap();
        assert!(reverse.contains(r#""code":"dns.ptr""#), "{reverse}");
        let address = event(&events, &[2, 1, 5, 1, 2]).unwrap();
        assert!(address.contains(r#""code":"dns.a""#), "{address}");
        assert!(address.contains(r#""text":"mail.void.test""#), "{address}");
        let lookup = event(&events, &[2, 1, 5, 2]).unwrap();
        assert!(
            lookup.contains(r#""text":"mail.void.test.void.test""#),
            "{lookup}"
        );
    }

    /// The question the evaluation asks after `%{p}` in
    /// `v=spf1 exists:%{p}.x.void.test -all`, with `answers`.
    fn p_question(answers: &[(&str, Answer)], reverse: bool) -> String {
        let records = ["v=spf1 exists:%{p}.x.void.test -all"];
        let (evaluation, _) = walk_from("192.0.2.3", "user", &records, answers, reverse);
        let questions = evaluation.questions();
        assert_eq!(questions.len(), 1, "{questions:?}");
        assert_eq!(questions[0].0, QuestionType::A);
        questions[0].1.to_owned()
    }

    /// RFC 7208 §7.3, REC-014: with `<domain>` `email.void.test`, a
    /// validated name below it comes before the first name, and no PTR
    /// records give `unknown` (SPR-058, SPR-059).
    #[test]
    fn spr_058_and_059_the_validated_name() {
        let found = a_record("192.0.2.3");
        let answers = [
            (
                "email.void.test",
                txt(&["v=spf1 exists:%{p}.x.void.test -all"]),
            ),
            (REVERSE4, ptr(&["a.other.test", "mx.email.void.test"])),
            ("a.other.test", found.clone()),
            ("mx.email.void.test", found),
        ];
        let records = ["v=spf1 include:email.void.test -all"];
        let (evaluation, _) = walk("user", &records, &answers);
        let expected = [(QuestionType::A, "mx.email.void.test.x.void.test")];
        assert_eq!(evaluation.questions(), expected);
        let none = [(REVERSE4, Answer::NoRecords)];
        assert_eq!(p_question(&none, false), "unknown.x.void.test");
    }

    /// RFC 7208 §7.3, REC-014, TRC-012: `%{p}` takes `<domain>` if it
    /// validated, then a validated name below it, then the first validated
    /// name, whatever order the answers come in (SPR-105).
    #[test]
    fn spr_105_the_order_of_preference() {
        let found = a_record("192.0.2.3");
        let names = ptr(&["a.other.test", "mx.email.void.test", "void.test"]);
        let mut answers = vec![
            (REVERSE4, names),
            ("a.other.test", found.clone()),
            ("mx.email.void.test", found.clone()),
            ("void.test", found),
        ];
        let below = "mx.email.void.test.x.void.test";
        for reverse in [false, true] {
            assert_eq!(p_question(&answers, reverse), "void.test.x.void.test");
            answers[3] = ("void.test", Answer::NoRecords);
            assert_eq!(p_question(&answers, reverse), below);
            answers[2] = ("mx.email.void.test", a_record("192.0.2.4"));
            assert_eq!(p_question(&answers, reverse), "a.other.test.x.void.test");
            answers[2] = ("mx.email.void.test", a_record("192.0.2.3"));
            answers[3] = ("void.test", a_record("192.0.2.3"));
        }
    }

    /// RFC 7208 §4.6.4, §5.5 and §7.3, SPF-006: an address error skips a
    /// name, a PTR error gives `unknown`, and the lookups of `%{p}` add
    /// nothing to the counts (SPR-103).
    #[test]
    fn spr_103_errors_and_counts_in_p() {
        let answers = [
            (REVERSE4, ptr(&["a.void.test", "b.void.test"])),
            ("a.void.test", Answer::TemporaryFailure(None)),
            ("b.void.test", a_record("192.0.2.3")),
        ];
        for reverse in [false, true] {
            assert_eq!(p_question(&answers, reverse), "b.void.test.x.void.test");
        }
        let failed = [(REVERSE4, Answer::TemporaryFailure(None))];
        assert_eq!(p_question(&failed, false), "unknown.x.void.test");
        let missing = [
            (REVERSE4, Answer::NameNotFound),
            ("unknown.x.void.test", Answer::NameNotFound),
        ];
        let records = ["v=spf1 exists:%{p}.x.void.test -all"];
        let (evaluation, events) = walk("user", &records, &missing);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
        let term = event(&events, &[2, 1, 5]).unwrap();
        assert!(term.contains(r#""lookups":1,"void_lookups":1"#), "{term}");
    }

    /// RFC 7208 §6.1 and §7.3: a `redirect` target expands `%{p}` before
    /// its inner `check_host()` starts (SPR-104).
    #[test]
    fn spr_104_p_in_a_redirect_target() {
        let answers = [
            (REVERSE4, ptr(&["mail.void.test"])),
            ("mail.void.test", a_record("192.0.2.3")),
            ("_spf.mail.void.test", txt(&["v=spf1 +all"])),
        ];
        let (evaluation, events) = walk("user", &["v=spf1 redirect=_spf.%{p}"], &answers);
        assert_eq!(outcome(&evaluation).0, SpfOutcome::Pass);
        let inner = event(&events, &[2, 1, 5, 2]).unwrap();
        assert!(inner.contains(r#""text":"_spf.mail.void.test""#), "{inner}");
        assert!(event(&events, &[2, 1, 5, 1, 2]).is_some());
    }

    /// RFC 7208 §4.6.4 and §7.3: a term or a `redirect` whose target holds
    /// `%{p}` counts toward the limit of 10 before any of its lookups
    /// (SPR-103).
    #[test]
    fn spr_103_p_past_the_lookup_limit() {
        let mut terms = String::from("v=spf1");
        let mut answers = Vec::new();
        let mut names = Vec::new();
        for index in 1..=10 {
            names.push(format!("a{index}.void.test"));
        }
        for name in &names {
            terms.push_str(&format!(" a:{name}"));
            answers.push((name.as_str(), a_record("192.0.2.99")));
        }
        for (tail, place) in [
            (" exists:%{p}.void.test -all", 15),
            (" redirect=%{p}.void.test", 15),
        ] {
            let record = format!("{terms}{tail}");
            let (evaluation, events) = walk("user", &[record.as_str()], &answers);
            let term = Position {
                path: vec![2, 1, place],
            };
            assert_eq!(
                outcome(&evaluation),
                (SpfOutcome::Permerror, &SpfReason::LookupLimit { term }),
                "{record}"
            );
            for (_, text) in &events {
                assert!(!text.contains(r#""code":"dns.ptr""#), "{text}");
            }
        }
    }

    /// The text of the evaluation's explanation, and whether a macro brought
    /// a value from the sender into it.
    fn explained(evaluation: &Evaluation) -> Option<(String, bool)> {
        let explanation = evaluation.result()?.explanation.as_ref()?;
        let text = String::from_utf8(explanation.bytes.clone()).unwrap();
        Some((text, explanation.from.sender))
    }

    /// The record of the explanation scenarios.
    const EXPLAINED: &str = "v=spf1 -all exp=explain.void.test";

    /// RFC 7208 §6.2, TRC-013: the explanation of a `fail`, expanded and
    /// marked as from DNS, at child 6 + n of `spf.check_host` (STEP-021).
    #[test]
    fn step_021_the_explanation() {
        let text = "%{i} is not allowed <a href=x>";
        let answers = [("explain.void.test", txt(&[text]))];
        let (evaluation, events) = walk_from("192.0.2.1", "user", &[EXPLAINED], &answers, false);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 5]));
        let expected = "192.0.2.1 is not allowed <a href=x>";
        assert_eq!(explained(&evaluation), Some((expected.to_owned(), false)));
        let step = event(&events, &[2, 1, 8]).unwrap();
        assert!(
            step.contains(r#""code":"spf.explanation","outcome":"explained""#),
            "{step}"
        );
        assert!(
            step.contains(
                r#""explanation":{"text":"192.0.2.1 is not allowed <a href=x>","from":["dns"]}"#
            ),
            "{step}"
        );
        assert!(
            event(&events, &[2, 1, 8, 2])
                .unwrap()
                .contains(r#""code":"dns.txt""#)
        );
    }

    /// RFC 7208 §6.2, REC-016: a DNS error leaves the `fail` without an
    /// explanation, and the step says why (STEP-092, SPR-085).
    #[test]
    fn step_092_and_spr_085_an_explanation_lookup_that_fails() {
        let answers = [("explain.void.test", Answer::TemporaryFailure(None))];
        let (evaluation, events) = walk("user", &[EXPLAINED], &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 5]));
        assert_eq!(explained(&evaluation), None);
        let step = event(&events, &[2, 1, 8]).unwrap();
        assert!(
            step.contains(r#""outcome":"unexplained","params":{"reason":"dns_error"}"#),
            "{step}"
        );
        assert!(
            event(&events, &[2, 1, 8, 1])
                .unwrap()
                .contains(r#""code":"spf.target""#)
        );
        let txt_step = event(&events, &[2, 1, 8, 2]).unwrap();
        assert!(txt_step.contains(r#""outcome":"tempfail""#), "{txt_step}");
    }

    /// RFC 7208 §7.3, REC-014, TIM-001: `%{c}`, `%{t}` and `%{r}` expand in
    /// an explanation (SPR-080, SPR-081).
    #[test]
    fn spr_080_and_081_macros_of_explanations() {
        let answers = [("explain.void.test", txt(&["%{c} at %{t} via %{r}"]))];
        let cases = [
            (None, "unknown"),
            (Some(b"mx.void.test".to_vec()), "mx.void.test"),
        ];
        for (receiver, host) in cases {
            let mut mail = identity(SpfIdentity::MailFrom, "user", "void.test");
            mail.client = "2001:db8::cb01".parse().unwrap();
            mail.time = 1_794_614_400;
            mail.receiver = receiver;
            let (evaluation, _) = walk_identity(mail, &[EXPLAINED], &answers, false);
            let expected = format!("2001:db8::cb01 at 1794614400 via {host}");
            assert_eq!(explained(&evaluation), Some((expected, false)));
        }
    }

    /// RFC 7208 §6.2 and §7.1, REC-016: two records, a byte outside
    /// US-ASCII, or text that isn't an `explain-string` leave no explanation
    /// (SPR-082, SPR-083, SPR-084).
    #[test]
    fn spr_082_to_084_text_that_gives_no_explanation() {
        let cases = [
            (txt(&["One", "Two"]), "several_records"),
            (txt(&["café"]), "not_ascii"),
            (txt(&["100% sure"]), "syntax"),
        ];
        for (answer, reason) in cases {
            let answers = [("explain.void.test", answer)];
            let (evaluation, events) = walk("user", &[EXPLAINED], &answers);
            assert_eq!(outcome(&evaluation).0, SpfOutcome::Fail);
            assert_eq!(explained(&evaluation), None, "{reason}");
            let step = event(&events, &[2, 1, 8]).unwrap();
            assert!(step.contains(&format!(r#""reason":"{reason}""#)), "{step}");
        }
    }

    /// RFC 7208 §6.2: an expansion outside US-ASCII leaves no explanation
    /// (SPR-106).
    #[test]
    fn spr_106_an_expansion_outside_ascii() {
        let answers = [("explain.void.test", txt(&["%{l} is not allowed"]))];
        let (evaluation, events) = walk("josé", &[EXPLAINED], &answers);
        assert_eq!(explained(&evaluation), None);
        let step = event(&events, &[2, 1, 8]).unwrap();
        assert!(step.contains(r#""reason":"not_ascii""#), "{step}");
    }

    /// RFC 7208 §6.2, RFC 5321 §4.2, ADR 0138: an expansion that the text of an
    /// SMTP reply can't hold leaves no explanation, and a tab is allowed
    /// (SPR-111).
    #[test]
    fn spr_111_an_expansion_with_a_control_character() {
        let answers = [("explain.void.test", txt(&["%{h} is not allowed"]))];
        for (helo, explanation) in [
            ("mx\r\n250 ok", None),
            ("mx\0", None),
            ("mx\x7f", None),
            ("mx\ttest", Some("mx\ttest is not allowed")),
        ] {
            let mut mail = identity(SpfIdentity::MailFrom, "user", "void.test");
            mail.client = "192.0.2.3".parse().unwrap();
            mail.helo = helo.as_bytes().to_vec();
            let (evaluation, events) = walk_identity(mail, &[EXPLAINED], &answers, false);
            assert_eq!(outcome(&evaluation).0, SpfOutcome::Fail);
            let step = event(&events, &[2, 1, 8]).unwrap();
            let refused = step.contains(r#""reason":"control_character""#);
            assert_eq!(refused, explanation.is_none(), "{step}");
            let found = evaluation.result().unwrap().explanation.as_ref();
            match (found, explanation) {
                (Some(found), Some(text)) => assert_eq!(found.bytes, text.as_bytes()),
                (found, text) => assert!(found.is_none() && text.is_none(), "{found:?}"),
            }
        }
    }

    /// Whether `events` hold a TXT question at `name`.
    fn asks_txt(events: &[(Vec<u64>, String)], name: &str) -> bool {
        let wanted = format!(r#""name":{{"text":"{name}""#);
        for (_, text) in events {
            if text.contains(r#""code":"dns.txt""#) && text.contains(&wanted) {
                return true;
            }
        }
        false
    }

    /// RFC 7208 §6.1 and §6.2, REC-016: after a `redirect`, the target's
    /// `exp=` applies and the original's doesn't (SPR-086, SPR-087).
    #[test]
    fn spr_086_and_087_explanations_after_a_redirect() {
        let original = ["v=spf1 redirect=_spf.void.test exp=explain.void.test"];
        let cases = [
            (
                "v=spf1 -all exp=other.void.test",
                Some(("Target".to_owned(), false)),
            ),
            ("v=spf1 -all", None),
        ];
        for (target, expected) in cases {
            let answers = [
                ("_spf.void.test", txt(&[target])),
                ("explain.void.test", txt(&["Original"])),
                ("other.void.test", txt(&["Target"])),
            ];
            let (evaluation, events) = walk("user", &original, &answers);
            assert_eq!(explained(&evaluation), expected, "{target}");
            assert!(!asks_txt(&events, "explain.void.test"), "{target}");
        }
        let answers = [
            ("_spf.void.test", txt(&["v=spf1 -all exp=other.void.test"])),
            ("other.void.test", txt(&["Target"])),
        ];
        let (_, events) = walk("user", &original, &answers);
        // The target's record has two terms, so the explanation is child 8 of
        // its check_host (RFC 7208 §6.2).
        assert!(event(&events, &[2, 1, 5, 2, 8]).is_some());
    }

    /// RFC 7208 §5.2 and §6.2, REC-016: an include target's `exp=` never
    /// applies (SPR-088).
    #[test]
    fn spr_088_no_explanation_from_an_include_target() {
        let records = ["v=spf1 include:_spf.void.test -all exp=explain.void.test"];
        let answers = [
            ("_spf.void.test", txt(&["v=spf1 -all exp=other.void.test"])),
            ("explain.void.test", txt(&["Outer"])),
            ("other.void.test", txt(&["Inner"])),
        ];
        let (evaluation, events) = walk("user", &records, &answers);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 6]));
        assert_eq!(explained(&evaluation), Some(("Outer".to_owned(), false)));
        assert!(!asks_txt(&events, "other.void.test"));
    }

    /// RFC 7208 §6.2 and §7.3: `%{p}` in the `exp=` target and in the text
    /// each run their lookups, the text's after its TXT lookup (SPR-107).
    #[test]
    fn spr_107_p_in_an_explanation() {
        let answers = [
            (REVERSE4, ptr(&["mail.void.test"])),
            ("mail.void.test", a_record("192.0.2.3")),
            (
                "mail.void.test.explain.void.test",
                txt(&["%{p} is not allowed"]),
            ),
        ];
        let records = ["v=spf1 -all exp=%{p}.explain.void.test"];
        let (evaluation, events) = walk("user", &records, &answers);
        let expected = ("mail.void.test is not allowed".to_owned(), false);
        assert_eq!(explained(&evaluation), Some(expected));
        let expected_steps = [
            (vec![2, 1, 8, 1, 1], "dns.ptr"),
            (vec![2, 1, 8, 1, 2], "dns.a"),
            (vec![2, 1, 8, 2], "dns.txt"),
            (vec![2, 1, 8, 3], "dns.ptr"),
            (vec![2, 1, 8, 4], "dns.a"),
        ];
        for (position, code) in expected_steps {
            let step = event(&events, &position).unwrap();
            assert!(step.contains(&format!(r#""code":"{code}""#)), "{step}");
        }
        let text = [("explain.void.test", txt(&["%{p} is not allowed"]))];
        let names = [
            (REVERSE4, ptr(&["a.void.test", "mail.void.test"])),
            ("a.void.test", Answer::NoRecords),
            ("mail.void.test", a_record("192.0.2.3")),
        ];
        let answers = [&text[..], &names[..]].concat();
        let (evaluation, events) = walk("user", &[EXPLAINED], &answers);
        let expected = ("mail.void.test is not allowed".to_owned(), false);
        assert_eq!(explained(&evaluation), Some(expected));
        let second = event(&events, &[2, 1, 8, 5]).unwrap();
        assert!(second.contains(r#""text":"mail.void.test""#), "{second}");
        let none = [&text[..], &[(REVERSE4, Answer::NameNotFound)]].concat();
        let (evaluation, _) = walk("user", &[EXPLAINED], &none);
        let expected = ("unknown is not allowed".to_owned(), false);
        assert_eq!(explained(&evaluation), Some(expected));
    }

    /// RFC 7208 §6.2, REC-015, REC-016: an `exp=` target that expansion makes
    /// invalid leaves the `fail` without an explanation, and asks nothing
    /// (SPR-075).
    #[test]
    fn spr_075_an_invalid_explanation_target() {
        let long = "a".repeat(64);
        let records = ["v=spf1 -all exp=%{l}._spf.void.test"];
        let (evaluation, events) = walk(&long, &records, &[]);
        assert_eq!(matched(&evaluation), (SpfOutcome::Fail, vec![2, 1, 5]));
        assert_eq!(explained(&evaluation), None);
        let step = event(&events, &[2, 1, 8]).unwrap();
        assert!(step.contains(r#""reason":"invalid_target""#), "{step}");
        let target = event(&events, &[2, 1, 8, 1]).unwrap();
        let name = format!(r#""name":{{"text":"{long}._spf.void.test""#);
        assert!(target.contains(&name), "{target}");
        assert!(target.contains(r#""rule":"label_length""#), "{target}");
        assert!(event(&events, &[2, 1, 8, 2]).is_none());
        assert!(evaluation.questions().is_empty());
    }

    /// RFC 7208 §7.2, TRC-013: a target that `%{l}` expanded is marked as
    /// from DNS and from the sender (STEP-022).
    #[test]
    fn step_022_the_parties_of_an_expansion() {
        let (_, events) = walk("user", &["v=spf1 a:%{l}.void.test -all"], &[]);
        let target = event(&events, &[2, 1, 5, 1]).unwrap();
        let spec = r#""spec":{"text":"%{l}.void.test","from":["dns"]}"#;
        assert!(target.contains(spec), "{target}");
        let expected = r#""name":{"text":"user.void.test","from":["dns","sender"]}"#;
        assert!(target.contains(expected), "{target}");
    }

    /// RFC 7208 §4.3, ADS-020: a MAIL FROM whose domain can't be read gives
    /// `none`, and the step names the parser's rule and offset (STEP-168).
    #[test]
    fn step_168_a_mail_from_whose_domain_cant_be_read() {
        let path = "<a..b@void..test>";
        let first = reverse_path(path.as_bytes(), 1024).unwrap_err();
        let error = broken_path(path.as_bytes(), first).unwrap_err();
        let broken = NoDomain::Malformed(Source::MailFrom, error);
        let (mail, events) = run(unusable(SpfIdentity::MailFrom, path, broken), None);
        let none = (SpfOutcome::None, &SpfReason::NoValidDomain);
        assert_eq!(outcome(&mail), none);
        assert!(mail.questions().is_empty());
        assert!(event(&events, &[2, 1, 2]).is_none());
        let invalid = event(&events, &[2, 1, 1]).unwrap();
        let facts = r#""params":{"rule":"domain","offset":11},"cite":["RFC 7208 §4.3","RFC 5321 §4.1.1.2"]"#;
        assert!(invalid.contains(facts), "{invalid}");
        let top = event(&events, &[2]).unwrap();
        let sender = r#""sender":{"text":"<a..b@void..test>","from":["sender"]}"#;
        let domain = r#""domain":{"text":"<a..b@void..test>","from":["sender"]}"#;
        assert!(top.contains(sender) && top.contains(domain), "{top}");
    }

    /// RFC 7208 §4.3, ADS-022: a HELO name that doesn't parse, or that goes
    /// over `helo_size`, gives `none` with the parser's rule and offset
    /// (STEP-169).
    #[test]
    fn step_169_a_helo_name_that_doesnt_parse() {
        let limit = Limits::default().helo_size;
        let long = "a".repeat(usize::try_from(limit).unwrap() + 1);
        let cases = [
            (
                "mail..void.test",
                r#""rule":"domain","offset":5"#.to_owned(),
            ),
            (
                long.as_str(),
                format!(r#""rule":"helo_size","offset":{limit}"#),
            ),
        ];
        for (name, facts) in cases {
            let size = usize::try_from(limit).unwrap();
            let error = helo(name.as_bytes(), size).unwrap_err();
            let broken = NoDomain::Malformed(Source::Helo, error);
            let (check, events) = run(unusable(SpfIdentity::Helo, name, broken), None);
            assert_eq!(outcome(&check).0, SpfOutcome::None);
            assert!(event(&events, &[1, 1, 2]).is_none());
            let invalid = event(&events, &[1, 1, 1]).unwrap();
            let cites = r#"},"cite":["RFC 7208 §4.3","RFC 7208 §2.3","RFC 5321 §4.1.1.1"]"#;
            let expected = format!("{facts}{cites}");
            assert!(invalid.contains(&expected), "{invalid}");
        }
    }

    /// RFC 7208 §4.3, ADS-022: an address literal isn't a domain name, so the
    /// HELO identity gives `none` with the rule `domain_literal` (STEP-170).
    #[test]
    fn step_170_a_helo_name_that_is_an_address_literal() {
        let literal = "[192.0.2.1]";
        let identity = unusable(SpfIdentity::Helo, literal, NoDomain::Literal);
        let (check, events) = run(identity, None);
        let none = (SpfOutcome::None, &SpfReason::NoValidDomain);
        assert_eq!(outcome(&check), none);
        assert!(event(&events, &[1, 1, 2]).is_none());
        let invalid = event(&events, &[1, 1, 1]).unwrap();
        let facts = r#""params":{"rule":"domain_literal"},"cite":["RFC 7208 §4.3","RFC 7208 §2.3","RFC 5321 §4.1.3"]"#;
        assert!(invalid.contains(facts), "{invalid}");
        let top = event(&events, &[1]).unwrap();
        let domain = r#""domain":{"text":"[192.0.2.1]","from":["sender"]}"#;
        assert!(top.contains(domain), "{top}");
    }
}
