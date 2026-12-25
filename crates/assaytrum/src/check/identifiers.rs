//! The translation of SPF and DKIM results into DMARC's authenticated
//! identifiers and unfinished results: the only place where DMARC meets SPF
//! and DKIM results (DMC-005, DMC-013,
//! [Modules](https://github.com/photom/assaytrum/blob/main/docs/reference/design/modules.md#inside-the-check)).

use super::{DkimSource, SpfSource};
use crate::dkim::evaluation::Dkim;
use crate::dmarc::alignment::{Candidates, Identifier, Kind, Source, Unfinished};
use crate::trace::TraceOnly;
use crate::{DkimOutcome, DkimResult, Domain, Position, SpfIdentity, SpfOutcome, SpfResult};

/// What DMARC takes from SPF and DKIM: the authenticated identifiers and the
/// unfinished results, and the SPF result for MAIL FROM when it gave `fail` or
/// `softfail`, for the hint of DMC-009, which only the trace reads.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Authenticated {
    pub(super) candidates: Candidates,
    pub(super) spf_failure: TraceOnly<Option<Position>>,
}

/// The identifiers from DMARC's sources (`dmarc_spf`, `dmarc_dkim`): `spf`,
/// the SPF MAIL FROM result of this check, and the results of `dkim`, its DKIM
/// evaluation, or the earlier results the verifying caller passed, or none
/// (DMC-005, GEN-001). `None` while a source in this check has no result yet.
/// The DKIM results are built only for `SameCheck`, once SPF's source has its
/// result. The SPF failure for the hint comes only when `recording`.
pub(super) fn from_sources(
    (spf_source, dkim_source): (&SpfSource, &DkimSource),
    (spf, dkim): (Option<&SpfResult>, Option<&Dkim>),
    recording: bool,
) -> Option<Authenticated> {
    let spf = match spf_source {
        SpfSource::SameCheck => Some(spf?),
        SpfSource::Earlier(result) => Some(result),
        SpfSource::Absent => None,
    };
    let built;
    let dkim: &[DkimResult] = match dkim_source {
        DkimSource::SameCheck => {
            built = dkim?.results()?;
            &built.signatures
        }
        DkimSource::Earlier(results) => results,
        DkimSource::Absent => &[],
    };
    Some(authenticated(spf, dkim, recording))
}

/// The identifiers and unfinished results of `spf`, the SPF result for MAIL
/// FROM when there is one, and of `dkim`, the DKIM results in header order. The
/// SPF failure for the hint, which only the trace reads, comes only when
/// `recording` (TRC-004).
pub(super) fn authenticated(
    spf: Option<&SpfResult>,
    dkim: &[DkimResult],
    recording: bool,
) -> Authenticated {
    let mut identifiers = Vec::new();
    let mut unfinished = Vec::new();
    let mut spf_failure = None;
    if let Some(result) = spf
        && result.identity == SpfIdentity::MailFrom
    {
        match result.outcome {
            SpfOutcome::Pass => {
                identifiers.extend(identifier(Kind::Spf, &result.domain, &result.position))
            }
            SpfOutcome::Temperror => {
                unfinished.extend(open(Source::Spf, &result.domain, &result.position))
            }
            SpfOutcome::Fail | SpfOutcome::Softfail => spf_failure = Some(&result.position),
            // `permerror` is an answer, though not a usable one (ADR 0134).
            SpfOutcome::None | SpfOutcome::Neutral | SpfOutcome::Permerror => {}
        }
    }
    for signature in dkim {
        let Some(domain) = &signature.domain else {
            continue;
        };
        match signature.outcome {
            // Only a signature that validated authenticates its `d=` (RFC 9989
            // §4.4.1).
            DkimOutcome::Success => {
                let kind = Kind::Dkim {
                    testing: signature.testing,
                };
                identifiers.extend(identifier(kind, domain, &signature.position));
            }
            DkimOutcome::Tempfail => {
                unfinished.extend(open(Source::Dkim, domain, &signature.position))
            }
            DkimOutcome::Permfail => {}
        }
    }
    let spf_failure = match (recording, spf_failure) {
        (true, failure) => TraceOnly::Kept(failure.cloned()),
        (false, _) => TraceOnly::Dropped,
    };
    let candidates = Candidates {
        identifiers,
        unfinished,
    };
    Authenticated {
        candidates,
        spf_failure,
    }
}

/// The identifier `kind` of `domain`, from the result at `position`. A pass
/// always has a lookup form, since SPF asked its TXT question, and DKIM its key
/// question, at that form, so `None` never drops a pass.
fn identifier(kind: Kind, domain: &Domain, position: &Position) -> Option<Identifier> {
    let lookup = domain.lookup.as_ref()?;
    Some(Identifier {
        kind,
        domain: lookup.clone(),
        written: domain.written.clone(),
        result: position.clone(),
    })
}

/// The unfinished result of `source` for `domain`, at `position` (DMC-013). It
/// always has a lookup form, since the question that failed used it.
fn open(source: Source, domain: &Domain, position: &Position) -> Option<Unfinished> {
    let lookup = domain.lookup.as_ref()?;
    Some(Unfinished {
        source,
        domain: lookup.clone(),
        result: position.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::authenticated;
    use crate::dmarc::alignment::{Kind, Source, Unfinished};
    use crate::trace::TraceOnly;
    use crate::{
        DkimOutcome, DkimReason, DkimResult, Domain, Limit, Parties, Position, SpfIdentity,
        SpfOutcome, SpfReason, SpfResult,
    };

    /// The parties of the domains of the tests.
    const FROM: Parties = Parties {
        caller: false,
        dns: false,
        sender: true,
    };

    /// The domain `name` with its lookup form.
    fn domain(name: &str) -> Domain {
        Domain::new(name.as_bytes(), name, FROM).unwrap()
    }

    /// The SPF result `outcome` for `identity` and `name`, at `[slot]`.
    fn spf(identity: SpfIdentity, outcome: SpfOutcome, name: &str) -> SpfResult {
        let slot = match identity {
            SpfIdentity::Helo => 1,
            SpfIdentity::MailFrom => 2,
        };
        SpfResult {
            identity,
            domain: domain(name),
            outcome,
            reason: SpfReason::NoRecord,
            explanation: None,
            position: Position { path: vec![slot] },
        }
    }

    /// The DKIM result `outcome` with `d=` `name` at `[3,place]`, from a key
    /// with `t=y` when `testing`.
    fn dkim(outcome: DkimOutcome, name: &str, place: u64, testing: bool) -> DkimResult {
        // A signature that failed gets a reason of a failure.
        let reason = match outcome {
            DkimOutcome::Success => DkimReason::Verified,
            _ => DkimReason::Limit(Limit::KeyRecordCount),
        };
        DkimResult {
            domain: Some(domain(name)),
            identity: None,
            selector: None,
            algorithm: None,
            outcome,
            reason,
            testing,
            key_records: Vec::new(),
            unsigned_body: None,
            position: Position {
                path: vec![3, place],
            },
        }
    }

    /// DMC-005, RFC 7208 §2.4, RFC 9989 §4.4.2: an SPF pass for MAIL FROM
    /// gives the domain SPF checked, with the position of the result. When
    /// MAIL FROM is null, that domain is the HELO name, which the SPF
    /// evaluation puts in its result (PATH-040), so the identifier is the HELO
    /// name (the identifier part of PATH-045).
    #[test]
    fn path_045_the_spf_identifier_is_the_domain_spf_checked() {
        let pass = spf(SpfIdentity::MailFrom, SpfOutcome::Pass, "mail.void.test");
        let found = authenticated(Some(&pass), &[], true);
        let [identifier] = found.candidates.identifiers.as_slice() else {
            panic!("one identifier: {found:?}");
        };
        assert_eq!(identifier.kind, Kind::Spf);
        assert_eq!(identifier.domain, "mail.void.test");
        assert_eq!(identifier.result, Position { path: vec![2] });
        assert_eq!(found.spf_failure, TraceOnly::Kept(None));
        // The HELO identity gives no identifier.
        let helo = spf(SpfIdentity::Helo, SpfOutcome::Pass, "mail.void.test");
        let found = authenticated(Some(&helo), &[], true).candidates;
        assert!(found.identifiers.is_empty());
    }

    /// DMC-008, RFC 9989 §4.4.1: each DKIM signature that passed gives its
    /// `d=`, in header order, with the testing mode of its key, and one that
    /// failed gives none (the identifier part of POL-023 and STEP-076).
    #[test]
    fn pol_023_dkim_identifiers_carry_their_testing_mode() {
        let signatures = [
            dkim(DkimOutcome::Permfail, "bad.void.test", 1, false),
            dkim(DkimOutcome::Success, "void.test", 2, true),
            dkim(DkimOutcome::Success, "other.test", 3, false),
        ];
        let found = authenticated(None, &signatures, true);
        let [first, second] = found.candidates.identifiers.as_slice() else {
            panic!("two identifiers: {found:?}");
        };
        assert_eq!(first.kind, Kind::Dkim { testing: true });
        assert_eq!(first.result, Position { path: vec![3, 2] });
        assert_eq!(second.domain, "other.test");
        assert_eq!(second.kind, Kind::Dkim { testing: false });
    }

    /// DMC-013, ADR 0134, RFC 9989 §5.3.6: a temporary error gives an unfinished result with its
    /// domain and position, and no other outcome does.
    #[test]
    fn dmr_109_only_a_temporary_error_gives_an_unfinished_result() {
        let outcomes = [
            (SpfOutcome::Temperror, 0, 1),
            (SpfOutcome::Pass, 1, 0),
            (SpfOutcome::Permerror, 0, 0),
            (SpfOutcome::Fail, 0, 0),
            (SpfOutcome::Softfail, 0, 0),
            (SpfOutcome::Neutral, 0, 0),
            (SpfOutcome::None, 0, 0),
        ];
        for (outcome, passed, open) in outcomes {
            let result = spf(SpfIdentity::MailFrom, outcome, "void.test");
            let found = authenticated(Some(&result), &[], true).candidates;
            let counts = (found.identifiers.len(), found.unfinished.len());
            assert_eq!(counts, (passed, open), "{outcome:?}");
        }
        let helo = spf(SpfIdentity::Helo, SpfOutcome::Temperror, "void.test");
        let found = authenticated(Some(&helo), &[], true).candidates;
        assert!(found.unfinished.is_empty());
        let result = spf(SpfIdentity::MailFrom, SpfOutcome::Temperror, "void.test");
        let signatures = [
            dkim(DkimOutcome::Permfail, "void.test", 1, false),
            dkim(DkimOutcome::Tempfail, "other.test", 2, false),
            dkim(DkimOutcome::Success, "void.test", 3, false),
        ];
        let found = authenticated(Some(&result), &signatures, true).candidates;
        assert_eq!(found.identifiers.len(), 1);
        let mut expected = Vec::new();
        for (source, name, path) in [
            (Source::Spf, "void.test", vec![2]),
            (Source::Dkim, "other.test", vec![3, 2]),
        ] {
            let domain = name.to_owned();
            let result = Position { path };
            expected.push(Unfinished {
                source,
                domain,
                result,
            });
        }
        assert_eq!(found.unfinished, expected);
    }

    /// DMC-009, RFC 7960 §2.2: SPF `fail` or `softfail` for MAIL FROM gives
    /// no identifier and names its result for the hint, and `pass` names none
    /// (the identifier part of STEP-074, STEP-075 and STEP-077).
    #[test]
    fn step_074_the_spf_failure_for_the_hint() {
        for outcome in [SpfOutcome::Fail, SpfOutcome::Softfail] {
            let failed = spf(SpfIdentity::MailFrom, outcome, "void.test");
            let found = authenticated(Some(&failed), &[], true);
            assert!(found.candidates.identifiers.is_empty());
            let failure = TraceOnly::Kept(Some(Position { path: vec![2] }));
            assert_eq!(found.spf_failure, failure);
            // Only the trace reads it, so a check that doesn't record gets
            // none (TRC-004).
            let dropped = authenticated(Some(&failed), &[], false).spf_failure;
            assert_eq!(dropped, TraceOnly::Dropped);
        }
        let none = spf(SpfIdentity::MailFrom, SpfOutcome::None, "void.test");
        let none = authenticated(Some(&none), &[], true).spf_failure;
        assert_eq!(none, TraceOnly::Kept(None));
    }
}
