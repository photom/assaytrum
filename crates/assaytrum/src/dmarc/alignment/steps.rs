//! The steps of alignment (DMC-005, DMC-009): `dmarc.alignment`, the
//! `dmarc.org_domain` of the author domain at child 1, a `dmarc.identifier`
//! for each identifier from child 2 with the `dmarc.org_domain` of its domain
//! at its child 1, `dmarc.hint.forwarded` after them, and a
//! `dmarc.unfinished` for each unfinished result (DMC-013).

use super::{Alignment, Compared, Finding, Kind, OrgDomain, Outcome, Rule, Status, without_dot};
use crate::dmarc::codes::{DmarcCode, step};
use crate::dmarc::discovery::organizational::sender_data;
use crate::dmarc::record::Mode;
use crate::dns::codes::Lookup;
use crate::trace::recorder::Recorder;
use crate::trace::writer::Step;
use crate::{EventKind, Position, Value};

impl Compared {
    /// Records the `dmarc.org_domain` step of this domain at `position`, once
    /// its organizational domain is known or known to be unknown, with
    /// `lookups`, the answers to the questions that its walk hands over.
    fn record(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        decided: bool,
        lookups: &[Lookup<'_>],
    ) {
        match &self.finding {
            Finding::Walk {
                walk,
                ended: Some(ended),
            } => walk.record(recorder, position, (ended, decided), lookups),
            Finding::Suffix(Some(org)) => org.record(recorder, position, decided),
            Finding::Walk { ended: None, .. } | Finding::Suffix(None) => {}
        }
    }
}

impl Alignment {
    /// Records the steps of alignment at `position` once `outcome` gives one,
    /// and nothing before. `spf_failure` is the SPF result for MAIL FROM when
    /// it gave `fail` or `softfail`, for the hint of DMC-009. `lookups` begins
    /// with the answers to the questions of [`Alignment::hand_over`] in that
    /// order, and the lookups past them come back.
    pub(crate) fn record<'a, 'b>(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        spf_failure: Option<&Position>,
        lookups: &'a [Lookup<'b>],
    ) -> &'a [Lookup<'b>] {
        let (shares, rest) = self.shares(lookups);
        if !recorder.records() {
            return rest;
        }
        let (Some(comparisons), Some(outcome)) = (self.comparisons(), self.outcome()) else {
            return rest;
        };
        let mut statuses = Vec::new();
        for (status, _) in &comparisons {
            statuses.push(*status);
        }
        let (mut author_compared, mut author_decided) = (false, false);
        let unknown = matches!(outcome, Outcome::Unknown(_));
        for (place, (identifier, found)) in self.identifiers.iter().zip(comparisons).enumerate() {
            let (status, rule) = found;
            let decided = match &outcome {
                Outcome::AlignedPass { first, .. } => place == *first,
                Outcome::NoAlignedPass => true,
                Outcome::Unfinished { .. } => false,
                Outcome::Unknown(_) => status == Status::Unknown,
            };
            // The identifier at `place`, counted from 0, is the i-th, with i = place + 1.
            let i = crate::trace::wide(place) + 1;
            let child = [position, &[IDENTIFIER_BASE + i]].concat();
            let compares = self.compares(place);
            if compares && rule != Some(Rule::DifferentLastLabel) {
                author_compared = true;
                author_decided |= decided;
            }
            if compares && rule.is_none() {
                let domain = without_dot(&identifier.domain);
                let org = [child.as_slice(), &[IDENTIFIER_ORG_DOMAIN]].concat();
                let found = (domain, shares.as_slice());
                self.record_org_domain(recorder, &org, found, (decided, unknown));
            }
            self.record_identifier(recorder, &child, place, found, decided);
        }
        let (needed, decided) = self.record_unfinished(recorder, position, &outcome);
        author_compared |= needed;
        author_decided |= decided;
        if author_compared {
            let child = [position, &[AUTHOR_ORG_DOMAIN]].concat();
            let decided = (author_decided, unknown);
            let found = (self.author.as_str(), shares.as_slice());
            self.record_org_domain(recorder, &child, found, decided);
        }
        self.record_alignment(recorder, position, &outcome);
        if let (Some(spf), Outcome::AlignedPass { .. }) = (spf_failure, &outcome) {
            self.record_hint(recorder, position, (spf, &statuses));
        }
        rest
    }

    /// The answers of each domain in `compared`, from `lookups`, which begins with the answers
    /// to the questions of [`Alignment::hand_over`] in that order, and the lookups past them.
    fn shares<'a, 'b>(
        &self,
        lookups: &'a [Lookup<'b>],
    ) -> (Vec<&'a [Lookup<'b>]>, &'a [Lookup<'b>]) {
        let mut shares = Vec::new();
        let mut rest = lookups;
        for compared in &self.compared {
            let shown = match &compared.finding {
                Finding::Walk { walk, .. } => walk.shown(),
                Finding::Suffix(_) => 0,
            };
            let (share, past) = match rest.split_at_checked(shown) {
                Some(parts) => parts,
                // The check hands over a lookup for each question, so with fewer, the first
                // questions take them all.
                None => (rest, &[][..]),
            };
            shares.push(share);
            rest = past;
        }
        (shares, rest)
    }

    /// Whether relaxed alignment compares the identifier at `place` with a
    /// different author domain, through their organizational domains.
    fn compares(&self, place: usize) -> bool {
        let (Some(identifier), Some(strict)) =
            (self.identifiers.get(place), self.strict.get(place))
        else {
            return false;
        };
        !*strict && !without_dot(&identifier.domain).eq_ignore_ascii_case(&self.author)
    }

    /// Records the `dmarc.org_domain` step of `domain` at `position`, deciding
    /// with its identifier, but for `unknown` only when it is unknown itself.
    /// `shares` holds the answers of each domain in `compared`.
    fn record_org_domain(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        (domain, shares): (&str, &[&[Lookup<'_>]]),
        (decided, unknown): (bool, bool),
    ) {
        for (compared, lookups) in self.compared.iter().zip(shares) {
            if compared.domain.eq_ignore_ascii_case(domain) {
                let found = matches!(compared.org_domain(), Some(OrgDomain::Found(_)));
                let decided = decided && !(unknown && found);
                compared.record(recorder, position, decided, lookups);
                return;
            }
        }
    }

    /// Records the `dmarc.identifier` step of the identifier at `place`.
    fn record_identifier(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        place: usize,
        (status, rule): (Status, Option<Rule>),
        decided: bool,
    ) {
        let (Some(identifier), Some(strict)) =
            (self.identifiers.get(place), self.strict.get(place))
        else {
            return;
        };
        let mut params = vec![
            ("result", Value::Position(identifier.result.clone())),
            ("domain", sender_data(without_dot(&identifier.domain))),
            ("mode", Value::Keyword(mode_text(*strict).to_owned())),
        ];
        let cite = match (identifier.kind, self.mode) {
            (Kind::Spf, Mode::Rfc9989) => "RFC 9989 §4.4.2",
            (Kind::Spf, Mode::Rfc7489) => "RFC 7489 §3.1.2",
            (Kind::Dkim { testing }, mode) => {
                params.push(("testing", Value::Boolean(testing)));
                match mode {
                    Mode::Rfc9989 => "RFC 9989 §4.4.1",
                    Mode::Rfc7489 => "RFC 7489 §3.1.1",
                }
            }
        };
        let outcome = match status {
            Status::Aligned => "aligned",
            Status::NotAligned => "not_aligned",
            Status::Unknown => "unknown",
        };
        let mut cites = vec![cite];
        if let Some(rule) = rule {
            params.push(("rule", Value::Keyword(rule_text(rule).to_owned())));
            cites.push(rule_cite(self.mode));
        }
        let code = &DmarcCode::Identifier;
        recorder.record(&step(position, code, outcome, &params, &cites, decided));
    }

    /// Records the `dmarc.alignment` step at `position`, which decides the
    /// result.
    fn record_alignment(&self, recorder: &mut Recorder, position: &[u64], outcome: &Outcome) {
        let mut params = vec![
            (
                "aspf",
                Value::Keyword(mode_text(self.record_strict.0).to_owned()),
            ),
            (
                "adkim",
                Value::Keyword(mode_text(self.record_strict.1).to_owned()),
            ),
            (
                "identifiers",
                Value::Count(crate::trace::wide(self.identifiers.len())),
            ),
        ];
        // An aligned pass doesn't look at the unfinished results.
        if !self.unfinished.is_empty() && !matches!(outcome, Outcome::AlignedPass { .. }) {
            let unfinished = Value::Count(crate::trace::wide(self.unfinished.len()));
            params.push(("unfinished", unfinished));
        }
        let outcome = match outcome {
            Outcome::AlignedPass { .. } => "aligned_pass",
            Outcome::Unfinished { .. } => "unfinished",
            Outcome::NoAlignedPass => "no_aligned_pass",
            Outcome::Unknown(_) => "unknown",
        };
        let cite: &[&str] = match self.mode {
            Mode::Rfc9989 => &["RFC 9989 §4.4", "RFC 9989 §5.3.4"],
            Mode::Rfc7489 => &["RFC 7489 §3.1"],
        };
        let code = &DmarcCode::Alignment;
        recorder.record(&step(position, code, outcome, &params, cite, true));
    }

    /// Records `dmarc.hint.forwarded` after the identifiers, naming the SPF
    /// failure `spf` and the first aligned DKIM pass, when there is one
    /// (DMC-009, RFC 7960 §2.2, §3.2.1).
    fn record_hint(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        found: (&Position, &[Status]),
    ) {
        let (spf, statuses) = found;
        let mut dkim = None;
        for (identifier, status) in self.identifiers.iter().zip(statuses) {
            if matches!(identifier.kind, Kind::Dkim { .. }) && *status == Status::Aligned {
                dkim = Some(&identifier.result);
                break;
            }
        }
        let Some(dkim) = dkim else {
            return;
        };
        let params = [
            ("spf", Value::Position(spf.clone())),
            ("dkim", Value::Position(dkim.clone())),
        ];
        let place = FORWARDED_BASE + crate::trace::wide(self.identifiers.len());
        let child = [position, &[place]].concat();
        // A hint goes out on the decided path, under the alignment step.
        recorder.record(&Step {
            position: &child,
            kind: EventKind::Hint,
            code: &DmarcCode::HintForwarded,
            outcome: None,
            params: &params,
            cite: &["RFC 7960 §2.2", "RFC 7960 §3.2.1"],
            decided: true,
        });
    }
}

/// `dmarc.org_domain` of the author domain, child 1 of `dmarc.alignment`, when relaxed
/// alignment compares it with a different domain that ends in the same label
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const AUTHOR_ORG_DOMAIN: u64 = 1;

/// The base of `dmarc.identifier`, child 1 + i of `dmarc.alignment` for the i-th identifier,
/// counted from 1 ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const IDENTIFIER_BASE: u64 = 1;

/// `dmarc.org_domain` of the identifier's domain, child 1 of `dmarc.identifier`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const IDENTIFIER_ORG_DOMAIN: u64 = 1;

/// The base of `dmarc.hint.forwarded`, child 2 + n of `dmarc.alignment`, where the step checked
/// n identifiers ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const FORWARDED_BASE: u64 = 2;

/// The keyword of an alignment mode.
pub(super) fn mode_text(strict: bool) -> &'static str {
    if strict { "strict" } else { "relaxed" }
}

/// The keyword of a rule that decided without an organizational domain of its own (DMC-012).
pub(super) fn rule_text(rule: Rule) -> &'static str {
    match rule {
        Rule::DifferentLastLabel => "different_last_label",
        Rule::Outside => "outside",
        Rule::AuthorUnknown => "author_unknown",
    }
}

/// The section behind those rules in `mode`.
pub(super) fn rule_cite(mode: Mode) -> &'static str {
    match mode {
        Mode::Rfc9989 => "RFC 9989 §4.10.2",
        Mode::Rfc7489 => "RFC 7489 §3.2",
    }
}

#[cfg(test)]
mod tests {
    use crate::dmarc::alignment::tests::answer_at;
    use crate::dmarc::alignment::{Alignment, Candidates, Identifier, Kind};
    use crate::dmarc::discovery::rfc7489::SuffixLookup;
    use crate::dmarc::record::{Mode, parse};
    use crate::dns::codes::Lookup;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{Level, Limit, Position, SuffixAnswer};

    /// The position of `dmarc.alignment` for the first author domain.
    const ALIGNMENT: [u64; 3] = [5, 2, 3];

    /// The events of a trace, by position.
    type Events = Vec<(Vec<u64>, String)>;

    /// `domain`, as the sender wrote it.
    fn written(domain: &str) -> crate::Data {
        crate::Data {
            bytes: domain.as_bytes().to_vec(),
            from: crate::dmarc::discovery::FROM_SENDER,
        }
    }

    /// A DKIM identifier `void.test` at `[3,1]`.
    fn dkim() -> Identifier {
        Identifier {
            kind: Kind::Dkim { testing: false },
            domain: "void.test".to_owned(),
            written: written("void.test"),
            result: Position { path: vec![3, 1] },
        }
    }

    /// Aligns `identifiers` with `author` in `mode`, with the record
    /// `v=DMARC1; p=reject` at `_dmarc.void.test` only and the public suffix
    /// answer 1, and records the steps with the SPF failure `spf_failure`.
    fn steps(
        author: &str,
        identifiers: Vec<Identifier>,
        mode: Mode,
        spf_failure: Option<&Position>,
    ) -> Events {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let record = parse(b"v=DMARC1; p=reject", mode).unwrap();
        let candidates = Candidates::passed(identifiers);
        let mut alignment = Alignment::start(author, candidates, &record, mode);
        let suffix = SuffixAnswer::Suffix {
            labels: 1,
            list: None,
        };
        loop {
            let names = alignment.questions();
            let mut domains = Vec::new();
            for domain in alignment.suffix_questions() {
                domains.push(domain.to_owned());
            }
            if names.is_empty() && domains.is_empty() {
                break;
            }
            for name in names {
                let answer = answer_at(&name, None);
                alignment.answer(&name, &Lookup::Answer(&answer), &recorder);
            }
            for domain in domains {
                alignment.answer_suffix(&domain, &SuffixLookup::Answer(&suffix), true);
            }
        }
        // The check hands over the answers that the walks' steps show, and a lookup past them
        // comes back.
        let mut answers = Vec::new();
        for (_, name) in alignment.hand_over() {
            answers.push(answer_at(name, None));
        }
        let mut lookups = Vec::new();
        for answer in &answers {
            lookups.push(Lookup::Answer(answer));
        }
        lookups.push(Lookup::Limited(Limit::AnswerSize));
        let rest = alignment.record(&mut recorder, &ALIGNMENT, spf_failure, &lookups);
        assert!(matches!(rest, [Lookup::Limited(Limit::AnswerSize)]));
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            if position.starts_with(&ALIGNMENT) {
                events.push((position, String::from_utf8(event.to_vec()).unwrap()));
            }
        }
        events
    }

    /// The event at `[5,2,3]` and `tail`, if there is one.
    fn at<'a>(events: &'a Events, tail: &[u64]) -> Option<&'a str> {
        let position = [ALIGNMENT.as_slice(), tail].concat();
        for (found, text) in events {
            if *found == position {
                return Some(text);
            }
        }
        None
    }

    /// Whether the event at `tail` holds `expected`.
    fn holds(events: &Events, tail: &[u64], expected: &str) -> bool {
        match at(events, tail) {
            Some(text) => text.contains(expected),
            None => false,
        }
    }

    /// RFC 9989 §4.4, §4.4.1: the alignment subtree of STEP-130 and STEP-044,
    /// the step and the identifier that names its result's position, with no
    /// organizational domain for the same domain and no hint (DMC-005).
    #[test]
    fn step_130_and_044_the_alignment_steps() {
        let events = steps("void.test", vec![dkim()], Mode::Rfc9989, None);
        let expected = r#""code":"dmarc.alignment","outcome":"aligned_pass","params":{"aspf":"relaxed","adkim":"relaxed","identifiers":1},"cite":["RFC 9989 §4.4","RFC 9989 §5.3.4"]"#;
        assert!(holds(&events, &[], expected), "{events:?}");
        let expected = r#""code":"dmarc.identifier","outcome":"aligned","params":{"result":[3,1],"domain":{"text":"void.test","from":["sender"]},"mode":"relaxed","testing":false},"cite":["RFC 9989 §4.4.1"]"#;
        assert!(holds(&events, &[2], expected), "{events:?}");
        for tail in [[1], [3]] {
            assert_eq!(at(&events, &tail), None, "{events:?}");
        }
        assert_eq!(events.len(), 2);
    }

    /// RFC 7489 §3.1, RFC 9989 §4.10.2: the organizational domains of the
    /// alignment subtree of STEP-137 and STEP-138, the author domain's at
    /// child 1 and the identifier's at the identifier's child 1, with the
    /// suffix in RFC 7489 mode and the walks' queries in RFC 9989 mode
    /// (DMC-003, TRC-008). Where the record was found is discovery's part.
    #[test]
    fn step_137_and_138_the_organizational_domains() {
        let events = steps("mail.void.test", vec![dkim()], Mode::Rfc7489, None);
        assert!(holds(
            &events,
            &[1],
            r#""organizational":{"text":"void.test""#
        ));
        assert!(holds(&events, &[1, 1], r#""code":"dmarc.suffix""#));
        assert!(holds(&events, &[2], r#""outcome":"aligned""#));
        assert!(holds(&events, &[2, 1], r#""domain":{"text":"void.test""#));
        assert!(holds(&events, &[2, 1, 1], r#""code":"dmarc.suffix""#));
        let events = steps("mail.void.test", vec![dkim()], Mode::Rfc9989, None);
        assert!(holds(
            &events,
            &[1],
            r#""organizational":{"text":"void.test""#
        ));
        let queries = [
            ([1, 2], "_dmarc.mail.void.test"),
            ([1, 3], "_dmarc.void.test"),
            ([1, 4], "_dmarc.test"),
        ];
        for (tail, name) in queries {
            assert!(holds(&events, &tail, name), "{tail:?} {events:?}");
        }
        assert!(holds(&events, &[2, 1, 2], "_dmarc.void.test"));
        assert!(holds(&events, &[2, 1, 3], "_dmarc.test"));
    }

    /// RFC 9989 §4.10.2, DMC-012: the identifiers of STEP-166 that relaxed
    /// alignment decides without their organizational domains, with the rule
    /// that did and no child, and the author domain's organizational domain,
    /// which `outside` needs.
    #[test]
    fn step_166_identifiers_decided_without_their_organizational_domains() {
        let spf = Identifier {
            kind: Kind::Spf,
            domain: "other.test".to_owned(),
            written: written("other.test"),
            result: Position { path: vec![2] },
        };
        let dkim = Identifier {
            kind: Kind::Dkim { testing: false },
            domain: "void.example".to_owned(),
            written: written("void.example"),
            result: Position { path: vec![3, 1] },
        };
        let events = steps("mail.void.test", vec![spf, dkim], Mode::Rfc9989, None);
        let expected = r#""outcome":"not_aligned","params":{"result":[2],"domain":{"text":"other.test","from":["sender"]},"mode":"relaxed","rule":"outside"},"cite":["RFC 9989 §4.4.2","RFC 9989 §4.10.2"]"#;
        assert!(holds(&events, &[2], expected), "{events:?}");
        let expected = r#""outcome":"not_aligned","params":{"result":[3,1],"domain":{"text":"void.example","from":["sender"]},"mode":"relaxed","testing":false,"rule":"different_last_label"},"cite":["RFC 9989 §4.4.1","RFC 9989 §4.10.2"]"#;
        assert!(holds(&events, &[3], expected), "{events:?}");
        let expected = r#""code":"dmarc.org_domain","outcome":"found","params":{"domain":{"text":"mail.void.test""#;
        assert!(holds(&events, &[1], expected), "{events:?}");
        for tail in [[2, 1], [3, 1]] {
            assert_eq!(at(&events, &tail), None, "{events:?}");
        }
    }

    /// RFC 7960 §2.2, §3.2.1: the hint of STEP-074 to STEP-077 after the
    /// identifiers, for an SPF failure next to an aligned DKIM pass, and none
    /// with no aligned DKIM pass or with an SPF pass (DMC-009).
    #[test]
    fn step_074_to_077_the_forwarded_hint() {
        let failure = Position { path: vec![2] };
        let events = steps("void.test", vec![dkim()], Mode::Rfc9989, Some(&failure));
        let expected = r#""kind":"hint","code":"dmarc.hint.forwarded","params":{"spf":[2],"dkim":[3,1]},"cite":["RFC 7960 §2.2","RFC 7960 §3.2.1"]"#;
        assert!(holds(&events, &[3], expected), "{events:?}");
        let events = steps("void.test", Vec::new(), Mode::Rfc9989, Some(&failure));
        assert!(holds(&events, &[], r#""outcome":"no_aligned_pass""#));
        assert_eq!(events.len(), 1);
        let spf = Identifier {
            kind: Kind::Spf,
            domain: "void.test".to_owned(),
            written: written("void.test"),
            result: failure,
        };
        let both = vec![spf, dkim()];
        let events = steps("void.test", both, Mode::Rfc9989, None);
        assert_eq!(at(&events, &[4]), None, "{events:?}");
        assert!(holds(&events, &[2], r#""cite":["RFC 9989 §4.4.2"]"#));
    }
}
