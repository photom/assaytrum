//! The terms of a parsed record, left to right (RFC 7208 §4.6.2, §5, §6):
//! the mechanisms that need no DNS answer, the modifiers that assaytrum
//! ignores, `redirect` after the mechanisms (§6.1), and the default result
//! (§4.7). `lookups` runs the mechanisms that ask DNS questions.

use super::frames::{DEFAULT_BASE, term_child};
use super::lookups::Start;
use super::validation::Resume;
use super::{Evaluation, State, step, wide};
use crate::dns::codes::dns_data;
use crate::spf::codes::SpfCode;
use crate::spf::record::{Mechanism, Qualifier, Record};
use crate::spf::{SpfOutcome, SpfReason};
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{Position, Value};
use core::ops::Range;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A record that parsed, with its terms in record order, and the index of
/// the next term to run.
pub(super) struct Terms {
    /// The record as selected, which the term ranges point into.
    pub(super) text: Vec<u8>,
    pub(super) record: Record,
    order: Vec<Term>,
    next: usize,
}

/// The `redirect` of a record whose mechanisms didn't match and that holds no `all` (RFC 7208
/// §6.1).
pub(super) struct Redirect {
    /// The record as selected, which the ranges point into.
    pub(super) text: Vec<u8>,
    /// The range of the whole term.
    pub(super) span: Range<usize>,
    /// The range of its `domain-spec`.
    pub(super) value: Range<usize>,
    /// Where the step of the term goes.
    pub(super) position: Vec<u64>,
}

/// The counts of RFC 7208 §4.6.4 so far: the terms that caused DNS lookups,
/// and the lookups that found no name or no records. The `spf.term` steps
/// give them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Counters {
    pub(super) lookups: u64,
    pub(super) void_lookups: u64,
}

/// One term of the record, by where it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Term {
    start: usize,
    kind: TermKind,
}

/// Which term it is: an index into the record's directives or unknown
/// modifiers, or one of the two modifiers that appear at most once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum TermKind {
    Directive(usize),
    Unknown(usize),
    Redirect,
    Exp,
}

/// The lengths of `redirect=` and `exp=`, which come before the ranges of
/// their values (RFC 7208 §6).
const REDIRECT: usize = "redirect=".len();
const EXP: usize = "exp=".len();

impl Terms {
    /// The terms of `record`, read from `text`, in record order.
    pub(super) fn new(text: Vec<u8>, record: Record) -> Terms {
        let mut order = Vec::new();
        for (index, directive) in record.directives.iter().enumerate() {
            let kind = TermKind::Directive(index);
            order.push(Term {
                start: directive.term.start,
                kind,
            });
        }
        for (index, unknown) in record.unknown.iter().enumerate() {
            let kind = TermKind::Unknown(index);
            order.push(Term {
                start: unknown.name.start,
                kind,
            });
        }
        if let Some(value) = &record.redirect {
            let start = value.start.saturating_sub(REDIRECT);
            let kind = TermKind::Redirect;
            order.push(Term { start, kind });
        }
        if let Some(value) = &record.exp {
            let start = value.start.saturating_sub(EXP);
            let kind = TermKind::Exp;
            order.push(Term { start, kind });
        }
        order.sort_unstable();
        Terms {
            text,
            record,
            order,
            next: 0,
        }
    }

    /// The `domain-spec` of `exp=` as written, and the number of terms in the
    /// record, which places the explanation step (RFC 7208 §6.2).
    pub(super) fn exp(&self) -> Option<(Vec<u8>, u64)> {
        let value = self.record.exp.as_ref()?;
        Some((range(&self.text, value).to_vec(), wide(self.order.len())))
    }

    /// The place of `redirect=` among the terms, the range of the whole term
    /// in the record, and the range of its `domain-spec`.
    fn redirect_term(&self) -> Option<(usize, Range<usize>, Range<usize>)> {
        let value = self.record.redirect.as_ref()?;
        for (index, term) in self.order.iter().enumerate() {
            if term.kind == TermKind::Redirect {
                return Some((index, term.start..value.end, value.clone()));
            }
        }
        None
    }

    /// Whether the record holds `all`, which makes `redirect` ignored (RFC
    /// 7208 §6.1).
    fn has_all(&self) -> bool {
        for directive in &self.record.directives {
            if directive.mechanism == Mechanism::All {
                return true;
            }
        }
        false
    }
}

impl Evaluation {
    /// Runs the terms from the next one, until one ends the evaluation or
    /// needs a DNS answer.
    pub(super) fn run_terms(&mut self, mut terms: Terms, recorder: &mut Recorder) {
        let client = self.subject.client.to_canonical();
        while let Some(term) = terms.order.get(terms.next).copied() {
            let index = terms.next;
            terms.next += 1;
            let position = self.frame.at(&[term_child(index)]);
            let start = match run_term(&terms, term, &position, client, self.counters, recorder) {
                Flow::Next => Start::Next,
                Flow::Dns(directive) => self.start_lookup(&terms, directive, &position, recorder),
                Flow::End(outcome, reason) => Start::End(outcome, reason),
            };
            let Some(next) = self.follow(terms, start, &position, recorder) else {
                return;
            };
            terms = next;
        }
        // `redirect` applies after the mechanisms, in a record without `all`
        // (RFC 7208 §6.1).
        if !terms.has_all()
            && let Some((index, span, value)) = terms.redirect_term()
        {
            let redirect = Redirect {
                text: terms.text,
                span,
                value,
                position: self.frame.at(&[term_child(index)]),
            };
            return self.start_redirect(redirect, recorder);
        }
        if recorder.records() {
            let n = wide(terms.order.len());
            let position = self.frame.at(&[DEFAULT_BASE + n]);
            let cite = ["RFC 7208 §4.7"];
            let default = step(&position, &SpfCode::Default, "neutral", &[], &cite);
            recorder.record(&Step {
                decided: true,
                ..default
            });
        }
        self.end(SpfOutcome::Neutral, SpfReason::Default, recorder);
    }
}

impl Evaluation {
    /// Goes on from a term at `position` that started as `start`, and gives
    /// the walk back when it goes on with the next term.
    pub(super) fn follow(
        &mut self,
        terms: Terms,
        start: Start,
        position: &[u64],
        recorder: &mut Recorder,
    ) -> Option<Terms> {
        match start {
            Start::Next => return Some(terms),
            Start::Validate(directive) => {
                let resume = Resume::Directive(terms, directive, position.to_vec());
                self.start_validation(resume);
            }
            Start::Include(directive, inner) => {
                self.start_include(terms, directive, position, inner, recorder);
            }
            Start::Ask(pending) => self.state = State::Waiting(terms, pending),
            Start::End(outcome, reason) => self.end(outcome, reason, recorder),
        }
        None
    }
}

/// What a directive leaves the walk to do.
enum Flow {
    /// Go on with the next term.
    Next,
    /// Start the directive at this index, which asks DNS questions.
    Dns(usize),
    /// End with this result.
    End(SpfOutcome, SpfReason),
}

/// Runs one term (RFC 7208 §4.6.2): a directive, or a modifier that has no
/// effect here. `redirect` without `all` applies after the mechanisms, and
/// `exp=` gets no term step (§6.2).
fn run_term(
    terms: &Terms,
    term: Term,
    position: &[u64],
    client: IpAddr,
    counters: Counters,
    recorder: &mut Recorder,
) -> Flow {
    match term.kind {
        TermKind::Directive(directive) => {
            run_directive(terms, directive, position, client, counters, recorder)
        }
        TermKind::Unknown(unknown) => {
            if let Some(found) = terms.record.unknown.get(unknown) {
                let text = range(&terms.text, &(found.name.start..found.value.end));
                let cites = ["RFC 7208 §6"];
                record_modifier(recorder, position, text, "unknown", &cites, counters);
            }
            Flow::Next
        }
        TermKind::Redirect if terms.has_all() => {
            if let Some(value) = &terms.record.redirect {
                let text = range(&terms.text, &(term.start..value.end));
                let cites = ["RFC 7208 §6.1", "RFC 7208 §5.1"];
                record_modifier(recorder, position, text, "redirect", &cites, counters);
            }
            Flow::Next
        }
        TermKind::Redirect | TermKind::Exp => Flow::Next,
    }
}

/// Runs the directive at `index`: a mechanism that needs no DNS answer gives
/// its result if it matches (RFC 7208 §4.6.2), and one that asks DNS
/// questions makes the walk wait.
fn run_directive(
    terms: &Terms,
    index: usize,
    position: &[u64],
    client: IpAddr,
    counters: Counters,
    recorder: &mut Recorder,
) -> Flow {
    let Some(found) = terms.record.directives.get(index) else {
        return Flow::Next;
    };
    let matched = match &found.mechanism {
        Mechanism::All => true,
        Mechanism::Ip4(network, length) => in_ip4(client, *network, *length),
        Mechanism::Ip6(network, length) => in_ip6(client, *network, *length),
        // The mechanisms that ask DNS questions start in `lookups`.
        Mechanism::Include(_)
        | Mechanism::A { .. }
        | Mechanism::Mx { .. }
        | Mechanism::Ptr(_)
        | Mechanism::Exists(_) => return Flow::Dns(index),
    };
    let text = range(&terms.text, &found.term);
    let outcome = if matched { "match" } else { "no_match" };
    record_term(
        recorder,
        position,
        text,
        &found.mechanism,
        found.qualifier,
        outcome,
        counters,
    );
    if !matched {
        return Flow::Next;
    }
    let term = Position {
        path: position.to_vec(),
    };
    Flow::End(outcome_of(found.qualifier), SpfReason::Matched { term })
}

/// `spf.limit.lookups` of a term that went over the limit of 10 terms that cause DNS lookups: child
/// 1, before any question. This is its place on this path, not a slot of every term ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree),
/// the `spf.term` row).
pub(super) const TERM_LIMIT: u64 = 1;

/// `spf.target` of an `a`, `mx`, `ptr`, `exists`, `include` or `redirect` term: child 1, since a
/// term that the limit stopped records no target. This is its place on this path, not a slot of
/// every term ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree),
/// the `spf.term` row).
pub(super) const TERM_TARGET: u64 = 1;

/// The `dns.a`, `dns.aaaa`, `dns.mx` or `dns.ptr` step of an `a`, `mx`, `ptr` or `exists` term:
/// child 2, after `spf.target`. This is its place on this path, not a slot of every term ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree),
/// the `spf.term` row).
pub(super) const TERM_LOOKUP: u64 = 2;

/// The inner `spf.check_host` of an `include` or `redirect` term: child 2, after `spf.target`. This
/// is its place on this path, not a slot of every term ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree),
/// the `spf.term` row).
pub(super) const INNER_CHECK_HOST: u64 = 2;

/// `spf.limit.void_lookups` of a term whose void answer went over the limit: child 3, after
/// `spf.target` and the lookup of an `a`, `mx`, `ptr` or `exists` term, or the inner
/// `spf.check_host` of an `include` or `redirect` term. This is its place on this path, not a slot
/// of every term ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree),
/// the `spf.term` row).
pub(super) const VOID_LIMIT: u64 = 3;

/// `spf.limit.mx` of an `mx` term whose MX answer holds more than 10 records: child 3, after
/// `spf.target` and `dns.mx`. This is its place on this path, not a slot of every term ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree),
/// the `spf.term` row).
pub(super) const EXCHANGE_LIMIT: u64 = 3;

/// The base of the `dns.a` or `dns.aaaa` steps of an `mx` or `ptr` term: child 2 + j for the j-th
/// name of the MX or PTR answer, counted from 1 in the order of the answer, after `spf.target` and
/// `dns.mx` or `dns.ptr`. This is its place on this path, not a slot of every term ([Trace
/// codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-spf-tree),
/// the `spf.term` row).
pub(super) const EXCHANGE_BASE: u64 = 2;

/// Records the `spf.term` step of a mechanism with `outcome`: `match` or
/// `no_match`, or the `temperror` or `permerror` that stopped the evaluation.
/// Any outcome but `no_match` decides its parent.
pub(super) fn record_term(
    recorder: &mut Recorder,
    position: &[u64],
    text: &[u8],
    mechanism: &Mechanism,
    qualifier: Qualifier,
    outcome: &'static str,
    counters: Counters,
) {
    if !recorder.records() {
        return;
    }
    let (name, cite) = mechanism_facts(mechanism);
    let params = [
        ("text", dns_data(text)),
        ("name", Value::Keyword(name.to_owned())),
        (
            "qualifier",
            Value::Keyword(qualifier_keyword(qualifier).to_owned()),
        ),
        ("lookups", Value::Count(counters.lookups)),
        ("void_lookups", Value::Count(counters.void_lookups)),
    ];
    let cite = [cite];
    let term = step(position, &SpfCode::Term, outcome, &params, &cite);
    recorder.record(&Step {
        decided: outcome != "no_match",
        ..term
    });
}

/// Records the `spf.term` step of a modifier that has no effect: an unknown
/// one (RFC 7208 §6), or `redirect` in a record that holds `all` (§6.1).
fn record_modifier(
    recorder: &mut Recorder,
    position: &[u64],
    text: &[u8],
    name: &'static str,
    cites: &[&'static str],
    counters: Counters,
) {
    if !recorder.records() {
        return;
    }
    let params = [
        ("text", dns_data(text)),
        ("name", Value::Keyword(name.to_owned())),
        ("lookups", Value::Count(counters.lookups)),
        ("void_lookups", Value::Count(counters.void_lookups)),
    ];
    recorder.record(&step(position, &SpfCode::Term, "ignored", &params, cites));
}

/// Whether `client` is in the IPv4 network of `length` bits (RFC 7208
/// §5.6). An IPv6 client never is.
pub(super) fn in_ip4(client: IpAddr, network: Ipv4Addr, length: u8) -> bool {
    let IpAddr::V4(address) = client else {
        return false;
    };
    // A length of 0 matches every address, and 1 to 32 keep that many bits.
    let mask = if length == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(length.min(32)))
    };
    u32::from(address) & mask == u32::from(network) & mask
}

/// Whether `client` is in the IPv6 network of `length` bits (RFC 7208
/// §5.6). An IPv4 client, or an IPv4-mapped one (§5), never is.
pub(super) fn in_ip6(client: IpAddr, network: Ipv6Addr, length: u8) -> bool {
    let IpAddr::V6(address) = client else {
        return false;
    };
    let mask = if length == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(length.min(128)))
    };
    u128::from(address) & mask == u128::from(network) & mask
}

/// The bytes of `range` in the record.
pub(super) fn range<'a>(text: &'a [u8], span: &Range<usize>) -> &'a [u8] {
    match text.get(span.clone()) {
        Some(bytes) => bytes,
        None => &[],
    }
}

/// The result that a matching mechanism's qualifier gives (RFC 7208 §4.6.2).
pub(super) fn outcome_of(qualifier: Qualifier) -> SpfOutcome {
    match qualifier {
        Qualifier::Pass => SpfOutcome::Pass,
        Qualifier::Fail => SpfOutcome::Fail,
        Qualifier::SoftFail => SpfOutcome::Softfail,
        Qualifier::Neutral => SpfOutcome::Neutral,
    }
}

/// The keyword of the result that a qualifier gives.
fn qualifier_keyword(qualifier: Qualifier) -> &'static str {
    match qualifier {
        Qualifier::Pass => "pass",
        Qualifier::Fail => "fail",
        Qualifier::SoftFail => "softfail",
        Qualifier::Neutral => "neutral",
    }
}

/// The name of a mechanism in lowercase, and its section (RFC 7208 §5).
fn mechanism_facts(mechanism: &Mechanism) -> (&'static str, &'static str) {
    match mechanism {
        Mechanism::All => ("all", "RFC 7208 §5.1"),
        Mechanism::Include(_) => ("include", "RFC 7208 §5.2"),
        Mechanism::A { .. } => ("a", "RFC 7208 §5.3"),
        Mechanism::Mx { .. } => ("mx", "RFC 7208 §5.4"),
        Mechanism::Ptr(_) => ("ptr", "RFC 7208 §5.5"),
        Mechanism::Ip4(..) => ("ip4", "RFC 7208 §5.6"),
        Mechanism::Ip6(..) => ("ip6", "RFC 7208 §5.6"),
        Mechanism::Exists(_) => ("exists", "RFC 7208 §5.7"),
    }
}
