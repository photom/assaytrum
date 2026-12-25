//! Identifier alignment (RFC 9989 §4.4, §4.10.2, RFC 7489 §3.1, DMC-005):
//! each authenticated identifier against the author domain, in strict or
//! relaxed mode from `aspf` and `adkim`. Strict alignment compares the
//! domains, and so does relaxed alignment when they are the same. Otherwise
//! relaxed alignment compares their organizational domains, which a tree walk
//! finds in RFC 9989 mode and a public suffix answer in RFC 7489 mode.
//! An organizational domain is the domain itself or one of its parents, so
//! alignment finds the author domain's first, and then an identifier's only
//! when the identifier can align (DMC-012, ADR 0077). Alignment asks the
//! questions of every domain it compares, even those that policy discovery or
//! another walk asked. The check asks each name once and
//! gives every step the same answer (DNS-007), and the names compare without
//! regard to case. When no identifier aligns, an SPF or DKIM result that a
//! temporary error kept from finishing decides whether the message can be said
//! to fail (DMC-013, ADR 0134).

mod steps;
mod unfinished;

use unfinished::Open;
pub(crate) use unfinished::{Source, Unfinished};

use super::discovery::organizational::{OrgDomain, OrgWalk, SuffixOrg};
use super::discovery::rfc7489::SuffixLookup;
use super::record::{Mode, Record};
use crate::dns::QuestionType;
use crate::dns::codes::Lookup;
use crate::trace::recorder::Recorder;
use crate::{AlignmentMode, AlignmentStatus, Position};

/// What kind of authenticated identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// The domain that SPF authenticated: MAIL FROM's, or the HELO name when
    /// MAIL FROM is null (DMC-005, RFC 9989 §4.4.2).
    Spf,
    /// The `d=` of a DKIM signature that validated, from a key with `t=y`
    /// when `testing` (DMC-008, RFC 9989 §4.4.1).
    Dkim { testing: bool },
}

/// An authenticated identifier: one that passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Identifier {
    pub(crate) kind: Kind,
    /// The domain, in lookup form.
    pub(crate) domain: String,
    /// The domain as the input wrote it, with the parties that control it
    /// (ADS-002, TRC-013).
    pub(crate) written: crate::Data,
    /// The position of the SPF result or the DKIM signature (DMC-005).
    pub(crate) result: Position,
}

/// What SPF and DKIM give to alignment.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Candidates {
    /// The identifiers that passed, the SPF one first and then the DKIM ones in
    /// the order of their positions.
    pub(crate) identifiers: Vec<Identifier>,
    /// The results that a temporary error kept from finishing, in the same
    /// order (DMC-013).
    pub(crate) unfinished: Vec<Unfinished>,
}

impl Candidates {
    /// `identifiers`, with no unfinished result.
    pub(crate) fn passed(identifiers: Vec<Identifier>) -> Candidates {
        Candidates {
            identifiers,
            unfinished: Vec::new(),
        }
    }
}

/// How one identifier compares with the author domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Aligned,
    NotAligned,
    /// An organizational domain it needs is unknown.
    Unknown,
}

/// Why relaxed alignment decided an identifier without its organizational
/// domain (DMC-012, ADR 0077).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The identifier's domain ends in a different label from the author
    /// domain, so no organizational domain can be theirs both.
    DifferentLastLabel,
    /// The identifier's domain isn't the author domain's organizational
    /// domain or below it.
    Outside,
    /// The author domain's organizational domain is unknown.
    AuthorUnknown,
}

/// Where the domain of an SPF or DKIM result lies, as far as the author domain
/// and its organizational domain tell.
enum Place {
    /// It is the author domain.
    Same,
    /// It can't align, and in relaxed mode the rule says why.
    Apart(Option<Rule>),
    /// It is the author domain's organizational domain or below it, in relaxed
    /// mode.
    Within,
    /// The author domain's organizational domain is unknown.
    Unknown,
}

/// The outcome of alignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// An identifier aligned: `first`, the place of the first that did, and
    /// whether the pass rests only on DKIM keys with `t=y` (DMC-008).
    AlignedPass { first: usize, testing_only: bool },
    /// No identifier aligned, and an unfinished result could: `first`, the
    /// place of the first that could (DMC-013).
    Unfinished { first: usize },
    /// No identifier aligned, no unfinished result is known to be able to, and
    /// this organizational domain that one needed is unknown: the first in the
    /// order the domains were needed.
    Unknown(OrgDomain),
    /// No identifier aligned, no unfinished result could, and every
    /// organizational domain needed is known.
    NoAlignedPass,
}

/// Finding the organizational domain of one domain.
enum Finding {
    /// The tree walk, in RFC 9989 mode, and how it ended once it has.
    Walk {
        walk: OrgWalk,
        ended: Option<OrgDomain>,
    },
    /// The public suffix answer, in RFC 7489 mode, once it has come.
    Suffix(Option<SuffixOrg>),
}

/// A domain whose organizational domain relaxed alignment compares.
struct Compared {
    /// The domain, in lookup form without a final dot.
    domain: String,
    finding: Finding,
}

impl Compared {
    /// The organizational domain, once it is known or known to be unknown.
    fn org_domain(&self) -> Option<OrgDomain> {
        match &self.finding {
            Finding::Walk { ended, .. } => ended.clone(),
            Finding::Suffix(answered) => match answered {
                Some(org) => Some(org.org_domain()),
                None => None,
            },
        }
    }
}

/// The alignment of the identifiers of one author domain.
pub(crate) struct Alignment {
    /// The author domain, in lookup form without a final dot.
    author: String,
    mode: Mode,
    /// `aspf=s` and `adkim=s`.
    record_strict: (bool, bool),
    identifiers: Vec<Identifier>,
    /// Whether each identifier compares in strict mode.
    strict: Vec<bool>,
    /// The unfinished results, or none when an identifier has the author domain
    /// itself, which passes whatever they are (DMC-013).
    unfinished: Vec<Unfinished>,
    /// The domains relaxed alignment compares, the author domain first, and
    /// the identifiers' domains once the author domain's organizational
    /// domain is found.
    compared: Vec<Compared>,
    /// Whether the identifiers' domains joined `compared`.
    identifiers_added: bool,
}

impl Alignment {
    /// Starts the alignment of `candidates` with `author`, the author domain in
    /// lookup form, under `record`, read in `mode`.
    pub(crate) fn start(
        author: &str,
        candidates: Candidates,
        record: &Record,
        mode: Mode,
    ) -> Alignment {
        let Candidates {
            identifiers,
            mut unfinished,
        } = candidates;
        let author = without_dot(author);
        let record_strict = (record.aspf_strict, record.adkim_strict);
        let mut strict = Vec::new();
        let mut needed: Vec<&str> = Vec::new();
        for identifier in &identifiers {
            let is_strict = match identifier.kind {
                Kind::Spf => record.aspf_strict,
                Kind::Dkim { .. } => record.adkim_strict,
            };
            strict.push(is_strict);
            let domain = without_dot(&identifier.domain);
            if !is_strict && may_share(domain, author) {
                push_new(&mut needed, author);
            }
            if domain.eq_ignore_ascii_case(author) {
                unfinished.clear();
            }
        }
        for result in &unfinished {
            let is_strict = result.source.is_strict(record_strict);
            if !is_strict && may_share(without_dot(&result.domain), author) {
                push_new(&mut needed, author);
            }
        }
        let mut compared = Vec::new();
        for domain in needed {
            compared.push(Compared::start(domain, mode));
        }
        Alignment {
            author: author.to_owned(),
            mode,
            record_strict,
            identifiers,
            strict,
            unfinished,
            compared,
            identifiers_added: false,
        }
    }

    /// Adds the domains of the identifiers that can align once the author
    /// domain's organizational domain is found: those at or below it.
    fn add_identifiers(&mut self) {
        if self.identifiers_added {
            return;
        }
        let Some(OrgDomain::Found(org)) = self.org_domain_of(&self.author) else {
            return;
        };
        self.identifiers_added = true;
        let mut needed: Vec<&str> = Vec::new();
        for (identifier, strict) in self.identifiers.iter().zip(&self.strict) {
            let domain = without_dot(&identifier.domain);
            if !*strict && may_share(domain, &self.author) && at_or_below(domain, &org) {
                push_new(&mut needed, domain);
            }
        }
        let mut added = Vec::new();
        for domain in needed {
            added.push(Compared::start(domain, self.mode));
        }
        self.compared.append(&mut added);
    }

    /// The TXT questions the walks wait for, each name once without regard
    /// to case.
    pub(crate) fn questions(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for compared in &self.compared {
            if let Finding::Walk { walk, .. } = &compared.finding
                && let Some(name) = walk.question()
            {
                push_new_name(&mut found, name);
            }
        }
        found
    }

    /// The TXT questions whose answers the steps of the walks show, walk by walk in the order
    /// of `compared`, each in walk order (DNS-007, ADR 0101).
    pub(crate) fn hand_over(&self) -> Vec<(QuestionType, &str)> {
        let mut questions = Vec::new();
        for compared in &self.compared {
            if let Finding::Walk { walk, .. } = &compared.finding {
                walk.hand_over(&mut questions);
            }
        }
        questions
    }

    /// The domains whose public suffix answer alignment waits for.
    pub(crate) fn suffix_questions(&self) -> Vec<&str> {
        let mut found = Vec::new();
        for compared in &self.compared {
            if matches!(compared.finding, Finding::Suffix(None)) {
                found.push(compared.domain.as_str());
            }
        }
        found
    }

    /// Takes the answer to the TXT question at `name`, for every walk that
    /// waits for it, without regard to case.
    pub(crate) fn answer(&mut self, name: &str, lookup: &Lookup<'_>, recorder: &Recorder) {
        for compared in &mut self.compared {
            let Finding::Walk { walk, ended } = &mut compared.finding else {
                continue;
            };
            let waits = match walk.question() {
                Some(asked) => asked.eq_ignore_ascii_case(name),
                None => false,
            };
            if !waits {
                continue;
            }
            if let Some(end) = walk.answer(lookup, recorder) {
                *ended = Some(end);
            }
        }
        self.add_identifiers();
    }

    /// Takes the public suffix answer for `domain`, keeping what only the
    /// trace reads when `recording` (TRC-004).
    pub(crate) fn answer_suffix(
        &mut self,
        domain: &str,
        lookup: &SuffixLookup<'_>,
        recording: bool,
    ) {
        for compared in &mut self.compared {
            if let Finding::Suffix(answered @ None) = &mut compared.finding
                && compared.domain.eq_ignore_ascii_case(domain)
            {
                *answered = Some(SuffixOrg::answer(&compared.domain, lookup, recording));
            }
        }
        self.add_identifiers();
    }

    /// How each identifier compares, once every organizational domain needed
    /// is known or known to be unknown.
    pub(crate) fn statuses(&self) -> Option<Vec<Status>> {
        let mut statuses = Vec::new();
        for (status, _) in self.comparisons()? {
            statuses.push(status);
        }
        Some(statuses)
    }

    /// How each identifier compares, with the rule that decided without its
    /// organizational domain, once every organizational domain needed is
    /// known or known to be unknown.
    fn comparisons(&self) -> Option<Vec<(Status, Option<Rule>)>> {
        let mut found = Vec::new();
        for place in 0..self.identifiers.len() {
            found.push(self.compare(place)?);
        }
        Some(found)
    }

    /// How the identifier at `place` compares, and the rule that decided
    /// without its organizational domain, once alignment knows (DMC-012).
    fn compare(&self, place: usize) -> Option<(Status, Option<Rule>)> {
        let identifier = self.identifiers.get(place)?;
        let domain = without_dot(&identifier.domain);
        let found = match self.place_of(domain, *self.strict.get(place)?)? {
            Place::Same => (Status::Aligned, None),
            Place::Apart(rule) => (Status::NotAligned, rule),
            Place::Unknown => (Status::Unknown, Some(Rule::AuthorUnknown)),
            // Relaxed alignment compares both organizational domains.
            Place::Within => {
                let author = self.org_domain_of(&self.author)?;
                (relaxed(&author, &self.org_domain_of(domain)?), None)
            }
        };
        Some(found)
    }

    /// Where `domain` lies in strict or relaxed mode, once the author domain's
    /// organizational domain is known or known to be unknown, if that takes it
    /// (DMC-012).
    fn place_of(&self, domain: &str, is_strict: bool) -> Option<Place> {
        if domain.eq_ignore_ascii_case(&self.author) {
            return Some(Place::Same);
        }
        if is_strict {
            return Some(Place::Apart(None));
        }
        if !may_share(domain, &self.author) {
            return Some(Place::Apart(Some(Rule::DifferentLastLabel)));
        }
        Some(match self.org_domain_of(&self.author)? {
            OrgDomain::Found(org) if at_or_below(domain, &org) => Place::Within,
            OrgDomain::Found(_) => Place::Apart(Some(Rule::Outside)),
            OrgDomain::Unknown { .. } | OrgDomain::SuffixUnavailable { .. } => Place::Unknown,
        })
    }

    /// Each identifier checked, with its mode and whether it aligned, once every organizational
    /// domain needed is known or known to be unknown (DMC-005).
    pub(crate) fn checked(&self) -> Option<Vec<crate::Alignment>> {
        let statuses = self.statuses()?;
        let mut checked = Vec::new();
        for ((identifier, strict), status) in
            self.identifiers.iter().zip(&self.strict).zip(statuses)
        {
            let domain = crate::Domain {
                written: identifier.written.clone(),
                lookup: Some(without_dot(&identifier.domain).to_owned()),
            };
            let mode = match strict {
                true => AlignmentMode::Strict,
                false => AlignmentMode::Relaxed,
            };
            let status = match status {
                Status::Aligned => AlignmentStatus::Aligned,
                Status::NotAligned => AlignmentStatus::NotAligned,
                Status::Unknown => AlignmentStatus::Unknown,
            };
            let identifier = identifier.result.clone();
            checked.push(crate::Alignment {
                identifier,
                domain,
                mode,
                status,
            });
        }
        Some(checked)
    }

    /// The identifier that the outcome names, by index.
    pub(crate) fn identifier(&self, index: usize) -> Option<&Identifier> {
        self.identifiers.get(index)
    }

    /// The domain as the input wrote it of the first identifier whose domain is `domain`, in
    /// lookup form without a final dot.
    pub(crate) fn written_of(&self, domain: &str) -> Option<&crate::Data> {
        for identifier in &self.identifiers {
            if without_dot(&identifier.domain).eq_ignore_ascii_case(domain) {
                return Some(&identifier.written);
            }
        }
        None
    }

    /// The organizational domain of `domain`, which relaxed alignment
    /// compares, once it is known or known to be unknown.
    fn org_domain_of(&self, domain: &str) -> Option<OrgDomain> {
        for compared in &self.compared {
            if compared.domain.eq_ignore_ascii_case(domain) {
                return compared.org_domain();
            }
        }
        None
    }

    /// The outcome, once every organizational domain needed is known or
    /// known to be unknown.
    pub(crate) fn outcome(&self) -> Option<Outcome> {
        let statuses = self.statuses()?;
        let mut first = None;
        let mut testing_only = true;
        for (place, (identifier, status)) in self.identifiers.iter().zip(&statuses).enumerate() {
            if *status != Status::Aligned {
                continue;
            }
            if first.is_none() {
                first = Some(place);
            }
            testing_only &= identifier.kind == Kind::Dkim { testing: true };
        }
        if let Some(first) = first {
            return Some(Outcome::AlignedPass {
                first,
                testing_only,
            });
        }
        let open = self.open()?;
        if let Open::CouldAlign(first) = open {
            return Some(Outcome::Unfinished { first });
        }
        for compared in &self.compared {
            // An unfinished result needs the author domain's, the first of them.
            if let Some(ended) = compared.org_domain()
                && !matches!(ended, OrgDomain::Found(_))
                && (open == Open::Unknown || self.needed(&compared.domain, &statuses))
            {
                return Some(Outcome::Unknown(ended));
            }
        }
        Some(Outcome::NoAlignedPass)
    }

    /// Whether an identifier with the status unknown needs the organizational
    /// domain of `domain`.
    fn needed(&self, domain: &str, statuses: &[Status]) -> bool {
        for (identifier, status) in self.identifiers.iter().zip(statuses) {
            if *status == Status::Unknown
                && (domain.eq_ignore_ascii_case(&self.author)
                    || without_dot(&identifier.domain).eq_ignore_ascii_case(domain))
            {
                return true;
            }
        }
        false
    }
}

impl Compared {
    /// Starts finding the organizational domain of `domain` in `mode`.
    fn start(domain: &str, mode: Mode) -> Compared {
        let finding = match mode {
            Mode::Rfc9989 => Finding::Walk {
                walk: OrgWalk::start(domain),
                ended: None,
            },
            Mode::Rfc7489 => Finding::Suffix(None),
        };
        Compared {
            domain: domain.to_owned(),
            finding,
        }
    }
}

/// Whether `domain` and `author`, which differ, end in the same label, so
/// that a domain can be the parent of both or one the parent of the other.
/// Organizational domains have at least one label (RFC 9989 §4.10, RFC 7489
/// §3.2), so only then can relaxed alignment hold.
fn may_share(domain: &str, author: &str) -> bool {
    !domain.eq_ignore_ascii_case(author)
        && last_label(domain).eq_ignore_ascii_case(last_label(author))
}

/// The last label of `domain`, without a final dot.
fn last_label(domain: &str) -> &str {
    match domain.rsplit_once('.') {
        Some((_, last)) => last,
        None => domain,
    }
}

/// Whether `domain` is `org` or below it, without regard to case.
fn at_or_below(domain: &str, org: &str) -> bool {
    if domain.eq_ignore_ascii_case(org) {
        return true;
    }
    let Some(cut) = domain.len().checked_sub(org.len() + 1) else {
        return false;
    };
    match (domain.get(cut..=cut), domain.get(cut + 1..)) {
        (Some("."), Some(tail)) => tail.eq_ignore_ascii_case(org),
        _ => false,
    }
}

/// `domain` without a final dot.
fn without_dot(domain: &str) -> &str {
    match domain.strip_suffix('.') {
        Some(relative) => relative,
        None => domain,
    }
}

/// How an identifier compares in relaxed mode, from the organizational
/// domains of the author domain and of the identifier's domain.
fn relaxed(author: &OrgDomain, identifier: &OrgDomain) -> Status {
    match (author, identifier) {
        (OrgDomain::Found(left), OrgDomain::Found(right)) if left.eq_ignore_ascii_case(right) => {
            Status::Aligned
        }
        (OrgDomain::Found(_), OrgDomain::Found(_)) => Status::NotAligned,
        _ => Status::Unknown,
    }
}

/// Adds `name` to `names` unless they hold it, without regard to case.
fn push_new_name(names: &mut Vec<String>, name: String) {
    for found in names.iter() {
        if found.eq_ignore_ascii_case(&name) {
            return;
        }
    }
    names.push(name);
}

/// Adds `name` to `names` unless they hold it, without regard to case.
fn push_new<'a>(names: &mut Vec<&'a str>, name: &'a str) {
    for found in names.iter() {
        if found.eq_ignore_ascii_case(name) {
            return;
        }
    }
    names.push(name);
}

#[cfg(test)]
mod tests {
    use super::{Alignment, Candidates, Identifier, Kind, Outcome, Status};
    use crate::dmarc::discovery::Failure;
    use crate::dmarc::discovery::organizational::OrgDomain;
    use crate::dmarc::discovery::rfc7489::{SuffixLookup, Unavailable};
    use crate::dmarc::record::{Mode, parse};
    use crate::dns::codes::Lookup;
    use crate::dns::{Answer, Record};
    use crate::trace::recorder::Recorder;
    use crate::{Level, Position, SuffixAnswer};

    /// An identifier of `kind` with `domain`, at the position `path`.
    fn identifier(kind: Kind, domain: &str, path: &[u64]) -> Identifier {
        let written = crate::Data {
            bytes: domain.as_bytes().to_vec(),
            from: crate::dmarc::discovery::FROM_SENDER,
        };
        Identifier {
            kind,
            domain: domain.to_owned(),
            written,
            result: Position {
                path: path.to_vec(),
            },
        }
    }

    /// An SPF identifier at `[2]`.
    fn spf(domain: &str) -> Identifier {
        identifier(Kind::Spf, domain, &[2])
    }

    /// A DKIM identifier at `[3,place]`, from a key with `t=y` when `testing`.
    pub(super) fn dkim(domain: &str, place: u64, testing: bool) -> Identifier {
        identifier(Kind::Dkim { testing }, domain, &[3, place])
    }

    /// What one alignment run gave: the names and domains asked, round by
    /// round.
    pub(super) struct Run {
        pub(super) txt: Vec<Vec<String>>,
        pub(super) suffixes: Vec<Vec<String>>,
        statuses: Vec<Status>,
        pub(super) outcome: Outcome,
    }

    impl Run {
        /// Whether a round asked the TXT question at `name`.
        pub(super) fn asked(&self, name: &str) -> bool {
            self.txt.concat().contains(&name.to_owned())
        }
    }

    /// Aligns `identifiers` with `mail.void.test` under `record` in `mode`.
    /// The only DMARC record is `v=DMARC1; p=reject` at `_dmarc.void.test`,
    /// and the TXT question at `failing` fails. Each public suffix answer is
    /// 1, but no suffix is available for the domain `failing`.
    fn run(
        identifiers: Vec<Identifier>,
        (record, mode): (&str, Mode),
        failing: Option<&str>,
    ) -> Run {
        run_candidates(Candidates::passed(identifiers), (record, mode), failing)
    }

    /// `run`, with unfinished results next to the identifiers.
    pub(super) fn run_candidates(
        candidates: Candidates,
        (record, mode): (&str, Mode),
        failing: Option<&str>,
    ) -> Run {
        let recorder = Recorder::new(Level::Full, None, 1 << 20);
        let record = parse(record.as_bytes(), mode).unwrap();
        let mut alignment = Alignment::start("mail.void.test", candidates, &record, mode);
        let (mut txt, mut suffixes) = (Vec::new(), Vec::new());
        loop {
            let names = alignment.questions();
            let mut domains = Vec::new();
            for domain in alignment.suffix_questions() {
                domains.push(domain.to_owned());
            }
            if names.is_empty() && domains.is_empty() {
                break;
            }
            for name in &names {
                let answer = answer_at(name, failing);
                alignment.answer(name, &Lookup::Answer(&answer), &recorder);
            }
            for domain in &domains {
                let suffix = suffix_at(domain, failing);
                alignment.answer_suffix(domain, &SuffixLookup::Answer(&suffix), true);
            }
            if !names.is_empty() {
                txt.push(names);
            }
            if !domains.is_empty() {
                suffixes.push(domains);
            }
        }
        Run {
            txt,
            suffixes,
            statuses: alignment.statuses().unwrap(),
            outcome: alignment.outcome().unwrap(),
        }
    }

    /// The answer at `name`: a failure at `failing`, the record at
    /// `_dmarc.void.test`, and no records elsewhere.
    pub(super) fn answer_at(name: &str, failing: Option<&str>) -> Answer {
        if failing == Some(name) {
            Answer::TemporaryFailure(None)
        } else if name == "_dmarc.void.test" {
            Answer::Records(vec![Record::Txt(vec![b"v=DMARC1; p=reject".to_vec()])])
        } else {
            Answer::NoRecords
        }
    }

    /// The public suffix answer for `domain`: none available at `failing`,
    /// and one label elsewhere.
    fn suffix_at(domain: &str, failing: Option<&str>) -> SuffixAnswer {
        if failing == Some(domain) {
            SuffixAnswer::Unavailable(None)
        } else {
            one_label()
        }
    }

    /// A public suffix of one label.
    fn one_label() -> SuffixAnswer {
        SuffixAnswer::Suffix {
            labels: 1,
            list: None,
        }
    }

    /// An aligned pass from the identifier at `first`.
    pub(super) fn aligned(first: usize, testing_only: bool) -> Outcome {
        Outcome::AlignedPass {
            first,
            testing_only,
        }
    }

    /// The organizational domain unknown after the failed question at `name`.
    pub(super) fn unknown_at(name: &str) -> Outcome {
        Outcome::Unknown(OrgDomain::Unknown {
            name: name.to_owned(),
            cause: Failure::Dns(None),
        })
    }

    pub(super) const RELAXED: (&str, Mode) = ("v=DMARC1; p=reject", Mode::Rfc9989);

    /// RFC 9989 §4.4, §4.10.2: relaxed and strict alignment, case, the first
    /// aligned identifier, the author domain's walk before the identifier's,
    /// and an unknown organizational domain that matters and one that doesn't
    /// (DMR-092 to DMR-097).
    #[test]
    fn dmr_092_to_097_alignment() {
        let found = run(vec![dkim("void.test", 1, false)], RELAXED, None);
        assert_eq!(found.outcome, aligned(0, false));
        assert_eq!(found.txt[0], ["_dmarc.mail.void.test"]);
        assert!(found.asked("_dmarc.void.test"));
        let strict = ("v=DMARC1; p=reject; adkim=s", Mode::Rfc9989);
        let found = run(vec![dkim("void.test", 1, false)], strict, None);
        assert_eq!(found.outcome, Outcome::NoAlignedPass);
        assert!(found.txt.is_empty());
        let found = run(vec![dkim("MAIL.void.test", 1, false)], RELAXED, None);
        assert_eq!(found.outcome, aligned(0, false));
        assert!(found.txt.is_empty());
        let both = vec![spf("other.test"), dkim("void.test", 1, false)];
        let found = run(both, RELAXED, None);
        assert_eq!(found.statuses, [Status::NotAligned, Status::Aligned]);
        assert_eq!(found.outcome, aligned(1, false));
        assert!(!found.asked("_dmarc.other.test"));
        let failing = Some("_dmarc.void.test");
        let found = run(vec![dkim("void.test", 1, false)], RELAXED, failing);
        assert_eq!(found.statuses, [Status::Unknown]);
        assert_eq!(found.outcome, unknown_at("_dmarc.void.test"));
        let both = vec![spf("mail.void.test"), dkim("void.test", 1, false)];
        let found = run(both, RELAXED, failing);
        assert_eq!(found.outcome, aligned(0, false));
    }

    /// RFC 9989 §4.10.2, DMC-012: an identifier outside the author domain's
    /// organizational domain, or ending in a different label, doesn't align
    /// and gets no question, and one that may share it is unknown while the
    /// author domain's is unknown (DMR-100 to DMR-103).
    #[test]
    fn dmr_100_to_103_identifiers_that_cant_align() {
        let failing = Some("_dmarc.other.test");
        let found = run(vec![spf("other.test")], RELAXED, failing);
        assert_eq!(found.statuses, [Status::NotAligned]);
        assert_eq!(found.outcome, Outcome::NoAlignedPass);
        assert!(!found.asked("_dmarc.other.test"));
        let found = run(vec![dkim("void.example", 1, false)], RELAXED, None);
        assert_eq!(found.outcome, Outcome::NoAlignedPass);
        assert!(found.txt.is_empty());
        let failing = Some("_dmarc.test");
        let found = run(vec![dkim("sub.other.test", 1, false)], RELAXED, failing);
        assert_eq!(found.statuses, [Status::Unknown]);
        assert_eq!(found.outcome, unknown_at("_dmarc.test"));
        assert!(!found.asked("_dmarc.sub.other.test"));
        let found = run(vec![dkim("void.example", 1, false)], RELAXED, failing);
        assert_eq!(found.outcome, Outcome::NoAlignedPass);
    }

    /// DNS-007, ADS-003: the names of a round differ in more than case, and
    /// an answer under a name in lower case reaches the walk that asked it in
    /// mixed case (DMR-099).
    #[test]
    fn dmr_099_names_without_regard_to_case() {
        let recorder = Recorder::new(Level::Full, None, 1 << 20);
        let record = parse(b"v=DMARC1; p=reject", Mode::Rfc9989).unwrap();
        let identifiers = vec![dkim("void.test", 1, false)];
        let candidates = Candidates::passed(identifiers);
        let mut alignment = Alignment::start("Mail.Void.Test", candidates, &record, Mode::Rfc9989);
        let mut rounds = 0;
        loop {
            let names = alignment.questions();
            if names.is_empty() {
                break;
            }
            rounds += 1;
            assert!(rounds < 10, "{names:?}");
            let mut lower = Vec::new();
            for name in names {
                let name = name.to_ascii_lowercase();
                assert!(!lower.contains(&name), "{name}");
                lower.push(name);
            }
            for name in lower {
                let answer = answer_at(&name, None);
                alignment.answer(&name, &Lookup::Answer(&answer), &recorder);
            }
        }
        assert_eq!(alignment.outcome(), Some(aligned(0, false)));
    }

    /// RFC 7489 §3.1, §3.2, DMC-010 to DMC-012: the organizational domains
    /// from the public suffix answers, the author domain's first, for no
    /// domain that can't align or while the author domain's is unknown, and
    /// no TXT question (DMR-065, DMR-098, DMR-104, DMR-105).
    #[test]
    fn dmr_065_098_104_105_alignment_in_rfc_7489_mode() {
        let older = ("v=DMARC1; p=reject; adkim=r", Mode::Rfc7489);
        let found = run(vec![dkim("void.test", 1, false)], older, None);
        assert_eq!(found.outcome, aligned(0, false));
        assert_eq!(found.suffixes, [["mail.void.test"], ["void.test"]]);
        assert!(found.txt.is_empty());
        let found = run(vec![dkim("void.test", 1, false)], older, Some("void.test"));
        let unknown = OrgDomain::SuffixUnavailable {
            domain: "void.test".to_owned(),
            unavailable: Unavailable::Silent,
        };
        assert_eq!(found.outcome, Outcome::Unknown(unknown));
        assert_eq!(found.suffixes, [["mail.void.test"], ["void.test"]]);
        assert!(found.txt.is_empty());
        let both = vec![spf("other.test"), dkim("void.test", 1, false)];
        let found = run(both, ("v=DMARC1; p=reject", Mode::Rfc7489), None);
        assert_eq!(found.outcome, aligned(1, false));
        assert_eq!(found.suffixes, [["mail.void.test"], ["void.test"]]);
        let author = Some("mail.void.test");
        let found = run(vec![dkim("void.test", 1, false)], older, author);
        let unknown = OrgDomain::SuffixUnavailable {
            domain: "mail.void.test".to_owned(),
            unavailable: Unavailable::Silent,
        };
        assert_eq!(found.statuses, [Status::Unknown]);
        assert_eq!(found.outcome, Outcome::Unknown(unknown));
        assert_eq!(found.suffixes, [["mail.void.test"]]);
    }

    /// DMC-008: a pass that rests only on DKIM keys with `t=y`, and passes
    /// that don't, counting only aligned identifiers (POL-023 to POL-026).
    #[test]
    fn pol_023_to_026_a_pass_from_testing_keys() {
        let cases = [
            (
                vec![spf("other.test"), dkim("void.test", 1, true)],
                aligned(1, true),
            ),
            (
                vec![
                    spf("other.test"),
                    dkim("void.test", 1, true),
                    dkim("void.test", 2, false),
                ],
                aligned(1, false),
            ),
            (
                vec![spf("void.test"), dkim("void.test", 1, true)],
                aligned(0, false),
            ),
            (
                vec![
                    spf("other.test"),
                    dkim("void.test", 1, true),
                    dkim("other.test", 2, false),
                ],
                aligned(1, true),
            ),
        ];
        for (identifiers, expected) in cases {
            assert_eq!(run(identifiers, RELAXED, None).outcome, expected);
        }
    }
}
