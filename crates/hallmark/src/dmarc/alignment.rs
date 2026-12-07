//! Identifier alignment (RFC 9989 §4.4, §4.10.2, RFC 7489 §3.1, DMC-005):
//! each authenticated identifier against the author domain, in strict or
//! relaxed mode from `aspf` and `adkim`. Strict alignment compares the
//! domains, and so does relaxed alignment when they are the same. Otherwise
//! relaxed alignment compares their organizational domains, which a tree walk
//! finds in RFC 9989 mode and a public suffix answer in RFC 7489 mode.
//! Alignment asks the questions of every domain it compares, even those that
//! policy discovery or another walk asked. The check asks each name once and
//! gives every step the same answer (DNS-007), and the names compare without
//! regard to case.

mod steps;

use super::discovery::organizational::{OrgDomain, OrgWalk, SuffixOrg};
use super::discovery::rfc7489::SuffixLookup;
use super::record::{Mode, Record};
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

/// How one identifier compares with the author domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    Aligned,
    NotAligned,
    /// An organizational domain it needs is unknown.
    Unknown,
}

/// The outcome of alignment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// An identifier aligned: `first`, the place of the first that did, and
    /// whether the pass rests only on DKIM keys with `t=y` (DMC-008).
    AlignedPass { first: usize, testing_only: bool },
    /// No identifier aligned, and every organizational domain needed is known.
    NoAlignedPass,
    /// No identifier aligned, and this organizational domain that one needed
    /// is unknown: the first in the order the domains were needed.
    Unknown(OrgDomain),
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
    /// The domains relaxed alignment compares, the author domain first.
    compared: Vec<Compared>,
}

impl Alignment {
    /// Starts the alignment of `identifiers`, the SPF identifier first and
    /// then the DKIM ones in the order of their positions, with `author`, the
    /// author domain in lookup form, under `record`, read in `mode`.
    pub(crate) fn start(
        author: &str,
        identifiers: Vec<Identifier>,
        record: &Record,
        mode: Mode,
    ) -> Alignment {
        let author = without_dot(author);
        let mut strict = Vec::new();
        let mut needed: Vec<&str> = Vec::new();
        for identifier in &identifiers {
            let is_strict = match identifier.kind {
                Kind::Spf => record.aspf_strict,
                Kind::Dkim { .. } => record.adkim_strict,
            };
            strict.push(is_strict);
            let domain = without_dot(&identifier.domain);
            if is_strict || domain.eq_ignore_ascii_case(author) {
                continue;
            }
            push_new(&mut needed, author);
            push_new(&mut needed, domain);
        }
        let mut compared = Vec::new();
        for domain in needed {
            let finding = match mode {
                Mode::Rfc9989 => Finding::Walk {
                    walk: OrgWalk::start(domain),
                    ended: None,
                },
                Mode::Rfc7489 => Finding::Suffix(None),
            };
            let domain = domain.to_owned();
            compared.push(Compared { domain, finding });
        }
        Alignment {
            author: author.to_owned(),
            mode,
            record_strict: (record.aspf_strict, record.adkim_strict),
            identifiers,
            strict,
            compared,
        }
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
    }

    /// Takes the public suffix answer for `domain`.
    pub(crate) fn answer_suffix(&mut self, domain: &str, lookup: &SuffixLookup<'_>) {
        for compared in &mut self.compared {
            if let Finding::Suffix(answered @ None) = &mut compared.finding
                && compared.domain.eq_ignore_ascii_case(domain)
            {
                *answered = Some(SuffixOrg::answer(&compared.domain, lookup));
            }
        }
    }

    /// How each identifier compares, once every organizational domain needed
    /// is known or known to be unknown.
    pub(crate) fn statuses(&self) -> Option<Vec<Status>> {
        let mut statuses = Vec::new();
        for (identifier, strict) in self.identifiers.iter().zip(&self.strict) {
            let domain = without_dot(&identifier.domain);
            let status = if domain.eq_ignore_ascii_case(&self.author) {
                Status::Aligned
            } else if *strict {
                Status::NotAligned
            } else {
                // Relaxed alignment compares both organizational domains.
                let author = self.org_domain_of(&self.author)?;
                relaxed(&author, &self.org_domain_of(domain)?)
            };
            statuses.push(status);
        }
        Some(statuses)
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
        for compared in &self.compared {
            if let Some(ended) = compared.org_domain()
                && !matches!(ended, OrgDomain::Found(_))
                && self.needed(&compared.domain, &statuses)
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
    use super::{Alignment, Identifier, Kind, Outcome, Status};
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
    fn dkim(domain: &str, place: u64, testing: bool) -> Identifier {
        identifier(Kind::Dkim { testing }, domain, &[3, place])
    }

    /// What one alignment run gave.
    struct Run {
        txt: Vec<String>,
        suffixes: Vec<String>,
        statuses: Vec<Status>,
        outcome: Outcome,
    }

    /// Aligns `identifiers` with `mail.void.test` under `record` in `mode`.
    /// The only DMARC record is `v=DMARC1; p=reject` at `_dmarc.void.test`,
    /// the TXT question at `failing` fails, and each public suffix answer is
    /// `suffix`.
    fn run(
        identifiers: Vec<Identifier>,
        (record, mode): (&str, Mode),
        failing: Option<&str>,
        suffix: &SuffixAnswer,
    ) -> Run {
        let recorder = Recorder::new(Level::Full, None, 1 << 20);
        let record = parse(record.as_bytes(), mode).unwrap();
        let mut alignment = Alignment::start("mail.void.test", identifiers, &record, mode);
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
            for name in names {
                let answer = answer_at(&name, failing);
                alignment.answer(&name, &Lookup::Answer(&answer), &recorder);
                txt.push(name);
            }
            for domain in domains {
                alignment.answer_suffix(&domain, &SuffixLookup::Answer(suffix));
                suffixes.push(domain);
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

    /// A public suffix of one label.
    fn one_label() -> SuffixAnswer {
        SuffixAnswer::Suffix {
            labels: 1,
            list: None,
        }
    }

    /// An aligned pass from the identifier at `first`.
    fn aligned(first: usize, testing_only: bool) -> Outcome {
        Outcome::AlignedPass {
            first,
            testing_only,
        }
    }

    const RELAXED: (&str, Mode) = ("v=DMARC1; p=reject", Mode::Rfc9989);

    /// RFC 9989 §4.4, §4.10.2: relaxed and strict alignment, case, the first
    /// aligned identifier, and an unknown organizational domain that matters
    /// and one that doesn't (DMR-092 to DMR-097).
    #[test]
    fn dmr_092_to_097_alignment() {
        let suffix = one_label();
        let found = run(vec![dkim("void.test", 1, false)], RELAXED, None, &suffix);
        assert_eq!(found.outcome, aligned(0, false));
        assert!(found.txt.contains(&"_dmarc.mail.void.test".to_owned()));
        assert!(found.txt.contains(&"_dmarc.void.test".to_owned()));
        let strict = ("v=DMARC1; p=reject; adkim=s", Mode::Rfc9989);
        let found = run(vec![dkim("void.test", 1, false)], strict, None, &suffix);
        assert_eq!(found.outcome, Outcome::NoAlignedPass);
        assert!(found.txt.is_empty());
        let found = run(
            vec![dkim("MAIL.void.test", 1, false)],
            RELAXED,
            None,
            &suffix,
        );
        assert_eq!(found.outcome, aligned(0, false));
        assert!(found.txt.is_empty());
        let both = vec![spf("other.test"), dkim("void.test", 1, false)];
        let found = run(both, RELAXED, None, &suffix);
        assert_eq!(found.statuses, [Status::NotAligned, Status::Aligned]);
        assert_eq!(found.outcome, aligned(1, false));
        assert!(found.txt.contains(&"_dmarc.other.test".to_owned()));
        let failing = Some("_dmarc.void.test");
        let found = run(vec![dkim("void.test", 1, false)], RELAXED, failing, &suffix);
        let name = "_dmarc.void.test".to_owned();
        let unknown = OrgDomain::Unknown {
            name,
            cause: Failure::Dns(None),
        };
        assert_eq!(found.statuses, [Status::Unknown]);
        assert_eq!(found.outcome, Outcome::Unknown(unknown));
        let both = vec![spf("mail.void.test"), dkim("void.test", 1, false)];
        let found = run(both, RELAXED, failing, &suffix);
        assert_eq!(found.outcome, aligned(0, false));
    }

    /// DNS-007, ADS-003: the names of a round differ in more than case, and
    /// an answer under a name in lower case reaches the walk that asked it in
    /// mixed case (DMR-099).
    #[test]
    fn dmr_099_names_without_regard_to_case() {
        let recorder = Recorder::new(Level::Full, None, 1 << 20);
        let record = parse(b"v=DMARC1; p=reject", Mode::Rfc9989).unwrap();
        let identifiers = vec![dkim("void.test", 1, false)];
        let mut alignment = Alignment::start("Mail.Void.Test", identifiers, &record, Mode::Rfc9989);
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

    /// RFC 7489 §3.1, DMC-010, DMC-011: the organizational domains from the
    /// public suffix answers, for both domains and no TXT question (DMR-065,
    /// DMR-098).
    #[test]
    fn dmr_065_and_098_alignment_in_rfc_7489_mode() {
        let older = ("v=DMARC1; p=reject; adkim=r", Mode::Rfc7489);
        let found = run(vec![dkim("void.test", 1, false)], older, None, &one_label());
        assert_eq!(found.outcome, aligned(0, false));
        assert_eq!(found.suffixes, ["mail.void.test", "void.test"]);
        assert!(found.txt.is_empty());
        let none = SuffixAnswer::Unavailable(None);
        let found = run(vec![dkim("void.test", 1, false)], older, None, &none);
        let unknown = OrgDomain::SuffixUnavailable {
            domain: "mail.void.test".to_owned(),
            unavailable: Unavailable::Silent,
        };
        assert_eq!(found.outcome, Outcome::Unknown(unknown));
        assert_eq!(found.suffixes, ["mail.void.test", "void.test"]);
        assert!(found.txt.is_empty());
    }

    /// DMC-008: a pass that rests only on DKIM keys with `t=y`, and passes
    /// that don't, counting only aligned identifiers (POL-023 to POL-026).
    #[test]
    fn pol_023_to_026_a_pass_from_testing_keys() {
        let suffix = one_label();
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
            assert_eq!(run(identifiers, RELAXED, None, &suffix).outcome, expected);
        }
    }
}
