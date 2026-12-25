//! The SPF and DKIM results that a temporary error kept from finishing
//! (DMC-013, ADR 0134). When no identifier aligns and one of them could, the
//! message can't be said to fail (RFC 9989 §5.3.6, RFC 7489 §6.6.2). Alignment
//! asks nothing about their domains.

use super::steps::{mode_text, rule_cite, rule_text};
use super::{Alignment, Outcome, Place, Rule, without_dot};
use crate::dmarc::codes::{DmarcCode, step};
use crate::dmarc::discovery::organizational::sender_data;
use crate::dmarc::record::Mode;
use crate::trace::recorder::Recorder;
use crate::{Position, Value};

/// Which check gave an unfinished result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// SPF for MAIL FROM, with `temperror`.
    Spf,
    /// A DKIM signature, with TEMPFAIL.
    Dkim,
}

impl Source {
    /// Whether results of this check compare in strict mode, by `aspf=s` and
    /// `adkim=s` of the record.
    pub(super) fn is_strict(self, (aspf, adkim): (bool, bool)) -> bool {
        match self {
            Source::Spf => aspf,
            Source::Dkim => adkim,
        }
    }
}

/// An SPF or DKIM result that ended in a temporary error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Unfinished {
    pub(crate) source: Source,
    /// The domain that a pass would authenticate, in lookup form.
    pub(crate) domain: String,
    /// The position of the SPF result or the DKIM signature.
    pub(crate) result: Position,
}

/// What the unfinished results leave open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Open {
    /// The result at this place, the first that could align.
    CouldAlign(usize),
    /// Alignment can't tell whether one could, because the author domain's
    /// organizational domain is unknown.
    Unknown,
    /// Nothing: none of them could align.
    Nothing,
}

impl Alignment {
    /// The unfinished result that the outcome names, by index.
    pub(crate) fn unfinished(&self, index: usize) -> Option<&Unfinished> {
        self.unfinished.get(index)
    }

    /// Where the domain of `result` lies, once alignment knows.
    fn place_of_unfinished(&self, result: &Unfinished) -> Option<Place> {
        let is_strict = result.source.is_strict(self.record_strict);
        self.place_of(without_dot(&result.domain), is_strict)
    }

    /// What the unfinished results leave open when no identifier aligns, once
    /// alignment knows.
    pub(super) fn open(&self) -> Option<Open> {
        let mut open = Open::Nothing;
        for (place, result) in self.unfinished.iter().enumerate() {
            match self.place_of_unfinished(result)? {
                Place::Same | Place::Within => return Some(Open::CouldAlign(place)),
                Place::Unknown => open = Open::Unknown,
                Place::Apart(_) => {}
            }
        }
        Some(open)
    }

    /// Records a `dmarc.unfinished` step for each unfinished result under
    /// `position`, unless an identifier aligned. It gives whether one needed
    /// the author domain's organizational domain, and whether one that did
    /// decided `outcome`.
    pub(super) fn record_unfinished(
        &self,
        recorder: &mut Recorder,
        position: &[u64],
        outcome: &Outcome,
    ) -> (bool, bool) {
        let (mut needed, mut needed_decided) = (false, false);
        for (place, result) in self.unfinished.iter().enumerate() {
            let Some(found) = self.place_of_unfinished(result) else {
                continue;
            };
            let decided = match outcome {
                Outcome::AlignedPass { .. } => break,
                Outcome::Unfinished { first } => place == *first,
                Outcome::Unknown(_) => matches!(found, Place::Unknown),
                Outcome::NoAlignedPass => true,
            };
            let (outcome, rule) = match found {
                Place::Same | Place::Within => ("could_align", None),
                Place::Apart(rule) => ("not_aligned", rule),
                Place::Unknown => ("unknown", Some(Rule::AuthorUnknown)),
            };
            if matches!(found, Place::Within)
                || matches!(rule, Some(Rule::Outside | Rule::AuthorUnknown))
            {
                needed = true;
                needed_decided |= decided;
            }
            let strict = result.source.is_strict(self.record_strict);
            let mut params = vec![
                ("result", Value::Position(result.result.clone())),
                ("domain", sender_data(without_dot(&result.domain))),
                ("mode", Value::Keyword(mode_text(strict).to_owned())),
            ];
            let mut cites = vec![match self.mode {
                Mode::Rfc9989 => "RFC 9989 §5.3.6",
                Mode::Rfc7489 => "RFC 7489 §6.6.2",
            }];
            if let Some(rule) = rule {
                params.push(("rule", Value::Keyword(rule_text(rule).to_owned())));
                cites.push(rule_cite(self.mode));
            }
            // The result at `place`, counted from 0, is the i-th, with i = place + 1.
            let i = crate::trace::wide(place) + 1;
            let identifiers = crate::trace::wide(self.identifiers.len());
            let child = [position, &[UNFINISHED_BASE + identifiers + i]].concat();
            let code = &DmarcCode::Unfinished;
            recorder.record(&step(&child, code, outcome, &params, &cites, decided));
        }
        (needed, needed_decided)
    }
}

/// The base of `dmarc.unfinished`, child 2 + n + i of `dmarc.alignment` for the i-th unfinished
/// result, counted from 1, where the step checked n identifiers ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dmarc-tree)).
const UNFINISHED_BASE: u64 = 2;

#[cfg(test)]
mod tests {
    use super::{Source, Unfinished};
    use crate::Position;
    use crate::dmarc::alignment::tests::{RELAXED, aligned, dkim, run_candidates, unknown_at};
    use crate::dmarc::alignment::{Candidates, Identifier, Outcome};
    use crate::dmarc::record::Mode;

    /// The unfinished result of `source` for `domain`, at the position `path`.
    fn open(source: Source, domain: &str, path: &[u64]) -> Unfinished {
        Unfinished {
            source,
            domain: domain.to_owned(),
            result: Position {
                path: path.to_vec(),
            },
        }
    }

    /// The candidates with the identifiers `passed` and the unfinished results `unfinished`.
    fn both(identifiers: Vec<Identifier>, unfinished: Vec<Unfinished>) -> Candidates {
        Candidates {
            identifiers,
            unfinished,
        }
    }

    /// An unfinished SPF result for `domain` at `[2]`, alone.
    fn spf(domain: &str) -> Candidates {
        both(Vec::new(), vec![open(Source::Spf, domain, &[2])])
    }

    /// An unfinished signature for `domain` at `[3,1]`, alone.
    fn signature(domain: &str) -> Candidates {
        both(Vec::new(), vec![open(Source::Dkim, domain, &[3, 1])])
    }

    const FIRST: Outcome = Outcome::Unfinished { first: 0 };

    const STRICT: (&str, Mode) = ("v=DMARC1; p=reject; aspf=s; adkim=s", Mode::Rfc9989);

    /// DMC-013, RFC 9989 §5.3.6: an unfinished result for the author domain leaves the outcome
    /// open in both alignment modes and asks nothing. One for another subdomain of the
    /// organizational domain does so in relaxed alignment alone, and the check asks nothing
    /// about its domain.
    #[test]
    fn dmr_110_111_results_that_could_align() {
        for mode in [RELAXED, STRICT] {
            for candidates in [spf("mail.void.test"), signature("mail.void.test")] {
                let found = run_candidates(candidates, mode, None);
                assert_eq!(found.outcome, FIRST);
                assert!(found.txt.is_empty());
            }
        }
        let found = run_candidates(spf("x.void.test"), RELAXED, None);
        assert_eq!(found.outcome, FIRST);
        assert!(found.asked("_dmarc.void.test"));
        assert!(!found.asked("_dmarc.x.void.test"));
        for (record, result) in [
            ("v=DMARC1; p=reject; aspf=s", spf("x.void.test")),
            ("v=DMARC1; p=reject; adkim=s", signature("x.void.test")),
        ] {
            let found = run_candidates(result, (record, Mode::Rfc9989), None);
            assert_eq!(found.outcome, Outcome::NoAlignedPass);
            assert!(found.txt.is_empty());
        }
    }

    /// DMC-012, DMC-013, RFC 9989 §4.10.2: an unfinished result that can't align changes
    /// nothing, and one that alignment can't place leaves the outcome unknown.
    #[test]
    fn dmr_112_113_results_that_cant_align_or_that_nobody_can_place() {
        let found = run_candidates(signature("other.test"), RELAXED, None);
        assert_eq!(found.outcome, Outcome::NoAlignedPass);
        assert!(!found.asked("_dmarc.other.test"));
        let found = run_candidates(signature("void.example"), RELAXED, None);
        assert_eq!(found.outcome, Outcome::NoAlignedPass);
        assert!(found.txt.is_empty());
        let found = run_candidates(spf("x.void.test"), RELAXED, Some("_dmarc.test"));
        assert_eq!(found.outcome, unknown_at("_dmarc.test"));
    }

    /// DMC-013, ADR 0134, RFC 9989 §5.3.5: an aligned pass comes before an unfinished result,
    /// which comes before an unknown organizational domain.
    #[test]
    fn dmr_114_115_what_decides_first() {
        let unfinished = vec![open(Source::Spf, "x.void.test", &[2])];
        let candidates = both(vec![dkim("mail.void.test", 1, false)], unfinished.clone());
        let found = run_candidates(candidates, RELAXED, None);
        assert_eq!(found.outcome, aligned(0, false));
        assert!(found.txt.is_empty());
        let candidates = both(vec![dkim("void.test", 1, false)], unfinished);
        let found = run_candidates(candidates, RELAXED, None);
        assert_eq!(found.outcome, aligned(0, false));
        let unfinished = vec![open(Source::Spf, "mail.void.test", &[2])];
        let candidates = both(vec![dkim("void.test", 1, false)], unfinished);
        let found = run_candidates(candidates, RELAXED, Some("_dmarc.void.test"));
        assert_eq!(found.outcome, FIRST);
    }

    /// DMC-010, DMC-013, RFC 7489 §6.6.2: in RFC 7489 mode the check asks for the public suffix
    /// of the author domain alone.
    #[test]
    fn dmr_116_rfc_7489_mode() {
        let mode = ("v=DMARC1; p=reject", Mode::Rfc7489);
        let found = run_candidates(spf("x.void.test"), mode, None);
        assert_eq!(found.outcome, FIRST);
        assert_eq!(found.suffixes, [["mail.void.test"]]);
        let found = run_candidates(spf("x.void.test"), mode, Some("mail.void.test"));
        assert!(matches!(found.outcome, Outcome::Unknown(_)));
        assert_eq!(found.suffixes, [["mail.void.test"]]);
        assert!(found.txt.is_empty());
    }
}
