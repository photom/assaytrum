//! The translation of SPF and DKIM results into DMARC's authenticated
//! identifiers: the only place where DMARC meets SPF and DKIM results
//! (DMC-005,
//! [Modules](https://github.com/photom/assaytrum/blob/main/docs/reference/design/modules.md#inside-the-check)).

use super::{DkimSource, SpfSource};
use crate::dkim::evaluation::Dkim;
use crate::dmarc::alignment::{Identifier, Kind};
use crate::{DkimOutcome, DkimResult, Domain, Position, SpfIdentity, SpfOutcome, SpfResult};

/// What DMARC takes from SPF and DKIM: the authenticated identifiers, the SPF
/// one first and then the DKIM ones in the order of their positions, and the
/// SPF result for MAIL FROM when it gave `fail` or `softfail`, for the hint of
/// DMC-009.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Authenticated {
    pub(super) list: Vec<Identifier>,
    pub(super) spf_failure: Option<Position>,
}

/// The identifiers from DMARC's sources (`dmarc_spf`, `dmarc_dkim`): `spf`,
/// the SPF MAIL FROM result of this check, and the results of `dkim`, its DKIM
/// evaluation, or the earlier results the verifying caller passed, or none
/// (DMC-005, GEN-001). `None` while a source in this check has no result yet.
/// The DKIM results are built only for `SameCheck`, once SPF's source has its
/// result.
pub(super) fn from_sources(
    (spf_source, dkim_source): (&SpfSource, &DkimSource),
    spf: Option<&SpfResult>,
    dkim: Option<&Dkim>,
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
    Some(authenticated(spf, dkim))
}

/// The identifiers of `spf`, the SPF result for MAIL FROM when there is one,
/// and of `dkim`, the DKIM results in header order.
pub(super) fn authenticated(spf: Option<&SpfResult>, dkim: &[DkimResult]) -> Authenticated {
    let mut list = Vec::new();
    let mut spf_failure = None;
    if let Some(result) = spf
        && result.identity == SpfIdentity::MailFrom
    {
        match result.outcome {
            SpfOutcome::Pass => {
                list.extend(identifier(Kind::Spf, &result.domain, &result.position))
            }
            SpfOutcome::Fail | SpfOutcome::Softfail => spf_failure = Some(result.position.clone()),
            SpfOutcome::None
            | SpfOutcome::Neutral
            | SpfOutcome::Temperror
            | SpfOutcome::Permerror => {}
        }
    }
    // Only a signature that validated authenticates its `d=` (RFC 9989
    // §4.4.1).
    for signature in dkim {
        if signature.outcome == DkimOutcome::Success
            && let Some(domain) = &signature.domain
        {
            let kind = Kind::Dkim {
                testing: signature.testing,
            };
            list.extend(identifier(kind, domain, &signature.position));
        }
    }
    Authenticated { list, spf_failure }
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

#[cfg(test)]
mod tests {
    use super::authenticated;
    use crate::dmarc::alignment::Kind;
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
        let found = authenticated(Some(&pass), &[]);
        let [identifier] = found.list.as_slice() else {
            panic!("one identifier: {found:?}");
        };
        assert_eq!(identifier.kind, Kind::Spf);
        assert_eq!(identifier.domain, "mail.void.test");
        assert_eq!(identifier.result, Position { path: vec![2] });
        assert_eq!(found.spf_failure, None);
        // The HELO identity gives no identifier.
        let helo = spf(SpfIdentity::Helo, SpfOutcome::Pass, "mail.void.test");
        assert!(authenticated(Some(&helo), &[]).list.is_empty());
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
        let found = authenticated(None, &signatures);
        let [first, second] = found.list.as_slice() else {
            panic!("two identifiers: {found:?}");
        };
        assert_eq!(first.kind, Kind::Dkim { testing: true });
        assert_eq!(first.result, Position { path: vec![3, 2] });
        assert_eq!(second.domain, "other.test");
        assert_eq!(second.kind, Kind::Dkim { testing: false });
    }

    /// DMC-009, RFC 7960 §2.2: SPF `fail` or `softfail` for MAIL FROM gives
    /// no identifier and names its result for the hint, and `pass` names none
    /// (the identifier part of STEP-074, STEP-075 and STEP-077).
    #[test]
    fn step_074_the_spf_failure_for_the_hint() {
        for outcome in [SpfOutcome::Fail, SpfOutcome::Softfail] {
            let failed = spf(SpfIdentity::MailFrom, outcome, "void.test");
            let found = authenticated(Some(&failed), &[]);
            assert!(found.list.is_empty());
            assert_eq!(found.spf_failure, Some(Position { path: vec![2] }));
        }
        let none = spf(SpfIdentity::MailFrom, SpfOutcome::None, "void.test");
        assert_eq!(authenticated(Some(&none), &[]).spf_failure, None);
    }
}
