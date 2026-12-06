//! The policy tag and test mode of the record that applies (RFC 9989 §4.7,
//! §4.10.1, RFC 7489 §6.6.3, REC-032, DMC-007): `p` for the author domain's
//! own record; for a subdomain, `np` when it doesn't exist and the record
//! has a valid `np`, else `sp`, else `p`; and the rule of §4.10.1 for an
//! invalid policy tag (ADR 0023). Whether the author domain exists comes
//! from an A question, which the check asks only when `np` can change the
//! policy (ADR 0050). hallmark computes no policy beyond naming the tag.

use super::record::{Mode, Policy, Record, Request, TestMode};

/// The name of a policy tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TagName {
    #[expect(clippy::min_ident_chars, reason = "the tag's name")]
    P,
    Sp,
    Np,
}

/// The rule that chose the policy, as the trace names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Rule {
    /// The author domain's own record, which gives `p`.
    AuthorDomain,
    /// A subdomain that exists, or whose record has no `np` that applies.
    Subdomain,
    /// A subdomain that doesn't exist, whose record has a valid `np`.
    Nonexistent,
    /// The rule of RFC 9989 §4.10.1 for an invalid policy tag, which gives
    /// `none` when `rua` holds a valid URI.
    InvalidTag,
}

/// The answer to the question whether the author domain exists (ADR 0050).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Existence {
    /// Records, or none of that type: the name exists.
    Exists,
    /// The name doesn't exist (RFC 9989 §3.2.13).
    Absent,
    /// The question failed.
    Failed,
}

/// The policy that applies, or why none does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// The policy `policy`, from the tag `tag`, which is absent under the
    /// rule of §4.10.1, by the rule `rule`.
    Applied {
        tag: Option<TagName>,
        policy: Request,
        rule: Rule,
        test_mode: Option<TestMode>,
    },
    /// The question whether the author domain exists failed, and an
    /// identifier aligned and passed, so the result doesn't need the tag.
    Undetermined { test_mode: Option<TestMode> },
    /// The question whether the author domain exists failed, and no
    /// identifier aligned and passed: `temperror` (GEN-005).
    Temperror,
    /// An invalid policy tag, and `rua` holds no valid URI: DMARC isn't
    /// applied (§4.10.1).
    NotApplied,
}

/// The policy of a record, before the answer to the existence question when
/// `np` can change it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Prepared {
    /// The policy needs no question.
    Decided(Decision),
    /// The policy needs to know whether the author domain exists: the check
    /// asks for its A records (ADR 0050).
    Pending(Pending),
}

/// A policy that waits for the answer to the existence question.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Pending {
    /// The value of the valid `np`, for a domain that doesn't exist.
    nonexistent: Request,
    /// The tag and value for a domain that exists: `sp`, else `p`.
    existing: (TagName, Request),
    test_mode: Option<TestMode>,
}

/// The policy of `record`, found at the author domain when `at_author`, in
/// `mode`: decided, or waiting for the existence question when the record
/// was found above the author domain and has a valid `np`, which only RFC
/// 9989 mode reads (ADR 0050).
pub(crate) fn prepare(record: &Record, at_author: bool, mode: Mode) -> Prepared {
    let test_mode = record.test_mode;
    // A missing or invalid `p`, or an invalid `sp` or `np`, starts the rule
    // of §4.10.1 (ADR 0023). RFC 7489 mode has no `np`.
    let (Policy::Valid(policy), false, false) = (
        record.policy,
        record.subdomain_policy == Policy::Invalid,
        record.nonexistent_policy == Policy::Invalid,
    ) else {
        let decision = if record.rua.is_empty() {
            Decision::NotApplied
        } else {
            Decision::Applied {
                tag: None,
                policy: Request::None,
                rule: Rule::InvalidTag,
                test_mode,
            }
        };
        return Prepared::Decided(decision);
    };
    if at_author {
        return Prepared::Decided(Decision::Applied {
            tag: Some(TagName::P),
            policy,
            rule: Rule::AuthorDomain,
            test_mode,
        });
    }
    let existing = match record.subdomain_policy {
        Policy::Valid(subdomain) => (TagName::Sp, subdomain),
        Policy::Absent | Policy::Invalid => (TagName::P, policy),
    };
    match (mode, record.nonexistent_policy) {
        (Mode::Rfc9989, Policy::Valid(nonexistent)) => Prepared::Pending(Pending {
            nonexistent,
            existing,
            test_mode,
        }),
        _ => {
            let (tag, policy) = existing;
            Prepared::Decided(Decision::Applied {
                tag: Some(tag),
                policy,
                rule: Rule::Subdomain,
                test_mode,
            })
        }
    }
}

impl Pending {
    /// The policy with the answer to the existence question, and whether an
    /// identifier aligned and passed (ADR 0050).
    pub(crate) fn decide(self, existence: Existence, aligned_pass: bool) -> Decision {
        let test_mode = self.test_mode;
        let (tag, policy, rule) = match existence {
            Existence::Absent => (TagName::Np, self.nonexistent, Rule::Nonexistent),
            Existence::Exists => (self.existing.0, self.existing.1, Rule::Subdomain),
            Existence::Failed if aligned_pass => return Decision::Undetermined { test_mode },
            Existence::Failed => return Decision::Temperror,
        };
        Decision::Applied {
            tag: Some(tag),
            policy,
            rule,
            test_mode,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Decision, Existence, Pending, Prepared, Rule, TagName, prepare};
    use crate::dmarc::record::{Mode, Record, Request, TestMode, parse};

    /// The record `text` in `mode`.
    fn record(text: &str, mode: Mode) -> Record {
        parse(text.as_bytes(), mode).unwrap()
    }

    /// The decision for `text` in `mode`, at the author domain or above it,
    /// which needs no existence question.
    fn decided(text: &str, at_author: bool, mode: Mode) -> Decision {
        match prepare(&record(text, mode), at_author, mode) {
            Prepared::Decided(decision) => decision,
            Prepared::Pending(pending) => panic!("{text}: {pending:?}"),
        }
    }

    /// The pending policy for `text` in RFC 9989 mode above the author
    /// domain.
    fn pending(text: &str) -> Pending {
        match prepare(&record(text, Mode::Rfc9989), false, Mode::Rfc9989) {
            Prepared::Pending(pending) => pending,
            Prepared::Decided(decision) => panic!("{text}: {decision:?}"),
        }
    }

    /// An applied policy.
    fn applied(tag: TagName, policy: Request, rule: Rule, test: Option<TestMode>) -> Decision {
        Decision::Applied {
            tag: Some(tag),
            policy,
            rule,
            test_mode: test,
        }
    }

    /// The policy `none` by the rule of §4.10.1.
    fn rule_none(test_mode: Option<TestMode>) -> Decision {
        Decision::Applied {
            tag: None,
            policy: Request::None,
            rule: Rule::InvalidTag,
            test_mode,
        }
    }

    /// RFC 9989 §4.10.1, REC-032, ADR 0023, ADR 0050: an invalid or missing
    /// policy tag gives `none` with a valid `rua`, and no DMARC without one,
    /// while the record's other tags keep their values, and asks no existence
    /// question (DMR-030 to DMR-034, DMR-040, DMR-051, DMR-052).
    #[test]
    fn dmr_030_to_034_and_040_invalid_policy_tags() {
        let bis = Mode::Rfc9989;
        let rua = "rua=mailto:dmarc@void.test";
        assert_eq!(decided("v=DMARC1", true, bis), Decision::NotApplied);
        assert_eq!(
            decided(&format!("v=DMARC1; {rua}"), true, bis),
            rule_none(None)
        );
        let sp = "v=DMARC1; p=reject; sp=bogus";
        assert_eq!(decided(sp, true, bis), Decision::NotApplied);
        assert_eq!(decided(&format!("{sp}; {rua}"), true, bis), rule_none(None));
        let np = format!("v=DMARC1; p=reject; np=bogus; {rua}");
        assert_eq!(decided(&np, true, bis), rule_none(None));
        let kept = format!("v=DMARC1; p=bogus; adkim=s; t=y; {rua}");
        assert_eq!(decided(&kept, true, bis), rule_none(Some(TestMode::T)));
        let no_uri = "v=DMARC1; p=bogus; rua=not a uri";
        assert_eq!(decided(no_uri, true, bis), Decision::NotApplied);
        let one = "v=DMARC1; p=bogus; rua=not a uri, mailto:dmarc@void.test";
        assert_eq!(decided(one, true, bis), rule_none(None));
        // `np` can't change the policy of a record with an invalid `p`.
        let invalid_p = format!("v=DMARC1; p=bogus; np=reject; {rua}");
        assert_eq!(decided(&invalid_p, false, bis), rule_none(None));
    }

    /// RFC 9989 §4.7 and §4.10.1, ADR 0050: the tag for a subdomain, and when
    /// the policy waits for the existence question (DMR-035, DMR-036,
    /// DMR-041, DMR-042, DMR-044, DMR-045).
    #[test]
    fn dmr_035_to_045_subdomains() {
        let bis = Mode::Rfc9989;
        let sp_none = applied(TagName::Sp, Request::None, Rule::Subdomain, None);
        assert_eq!(decided("v=DMARC1; p=reject; sp=none", false, bis), sp_none);
        let with_np = "v=DMARC1; p=reject; sp=quarantine; np=none";
        let np = applied(TagName::Np, Request::None, Rule::Nonexistent, None);
        assert_eq!(pending(with_np).decide(Existence::Absent, false), np);
        let sp = applied(TagName::Sp, Request::Quarantine, Rule::Subdomain, None);
        assert_eq!(pending(with_np).decide(Existence::Exists, false), sp);
        let only_p = "v=DMARC1; p=reject; np=none";
        let own_p = applied(TagName::P, Request::Reject, Rule::AuthorDomain, None);
        assert_eq!(decided(only_p, true, bis), own_p);
        let subdomain_p = applied(TagName::P, Request::Reject, Rule::Subdomain, None);
        assert_eq!(
            pending(only_p).decide(Existence::Exists, false),
            subdomain_p
        );
        assert_eq!(decided(with_np, false, Mode::Rfc7489), sp);
    }

    /// ADR 0050, GEN-005: a failed existence question gives `temperror`
    /// without an aligned pass, and an undetermined tag with one (DMR-043,
    /// DMR-046).
    #[test]
    fn dmr_043_and_046_a_failed_existence_question() {
        let with_np = pending("v=DMARC1; p=reject; sp=quarantine; np=none");
        assert_eq!(
            with_np.decide(Existence::Failed, false),
            Decision::Temperror
        );
        let undetermined = Decision::Undetermined { test_mode: None };
        assert_eq!(with_np.decide(Existence::Failed, true), undetermined);
    }

    /// RFC 9989 §4.7, RFC 9989 Appendix A.6, DMC-007: test mode from `t=y`
    /// in RFC 9989 mode and from `pct=0` in RFC 7489 mode, and not from the
    /// other mode's tag (POL-001 to POL-005, POL-007 to POL-009).
    #[test]
    fn pol_001_to_009_test_mode() {
        let bis = Mode::Rfc9989;
        let older = Mode::Rfc7489;
        let cases = [
            ("v=DMARC1; p=reject; t=y", bis, true, Some(TestMode::T)),
            ("v=DMARC1; p=reject", bis, true, None),
            ("v=DMARC1; p=none; t=y", bis, true, Some(TestMode::T)),
            (
                "v=DMARC1; p=reject; sp=quarantine; t=y",
                bis,
                false,
                Some(TestMode::T),
            ),
            (
                "v=DMARC1; p=reject; pct=0",
                older,
                true,
                Some(TestMode::Pct),
            ),
            ("v=DMARC1; p=reject; pct=100", older, true, None),
            ("v=DMARC1; p=reject; pct=0", bis, true, None),
            ("v=DMARC1; p=reject; t=y", older, true, None),
        ];
        for (text, mode, at_author, expected) in cases {
            let Decision::Applied { test_mode, .. } = decided(text, at_author, mode) else {
                panic!("{text}");
            };
            assert_eq!(test_mode, expected, "{text} {mode:?}");
        }
    }
}
