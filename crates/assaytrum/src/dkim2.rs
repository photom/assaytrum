//! The result of DKIM2 verification, and in [`signing::options`] the options of
//! DKIM2 signing. The fields, recipes, key and policy records, verification and
//! the rest of signing stay crate-private. The whole module exists only with the
//! `unstable-dkim2` feature.

pub(crate) mod authentic;
pub(crate) mod bodies;
pub(crate) mod body_steps;
pub(crate) mod codes;
pub(crate) mod custody;
pub(crate) mod custody_steps;
pub(crate) mod digests;
pub(crate) mod domain_match;
pub(crate) mod envelope_match;
pub(crate) mod evaluation;
pub(crate) mod field_steps;
pub(crate) mod fields;
pub(crate) mod from_check;
pub(crate) mod from_steps;
pub(crate) mod hash_steps;
pub(crate) mod hashes;
pub(crate) mod header_hash;
pub(crate) mod header_sets;
pub(crate) mod header_steps;
pub(crate) mod key;
pub(crate) mod key_steps;
pub(crate) mod keys;
pub(crate) mod null_recipes;
pub(crate) mod policy;
pub(crate) mod policy_steps;
pub(crate) mod properties;
pub(crate) mod questions;
pub(crate) mod rebuild;
pub(crate) mod recipe;
pub(crate) mod recipe_steps;
pub(crate) mod recipe_writing;
pub(crate) mod result_steps;
pub(crate) mod sign_steps;
pub(crate) mod signature_steps;
pub(crate) mod signatures;
pub(crate) mod signing;
pub(crate) mod signing_input;
pub(crate) mod timestamp_steps;
pub(crate) mod timestamps;
pub(crate) mod verification;
pub(crate) mod versions;

use crate::{HeaderLimit, Limits};

/// The state of a DKIM2 check that doesn't pass (draft-12 §14.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    /// FAIL.
    Fail,
    /// TEMPERROR.
    Temporary,
    /// PERMERROR.
    Permanent,
}

/// The text for a header section that the splitter stopped at `limit`, with the value that
/// `limits` sets (ADR 0117). The draft has no string for it.
pub(crate) fn section_text(limit: HeaderLimit, limits: &Limits) -> String {
    let problem = match limit {
        HeaderLimit::HeaderFieldCount => {
            let count = limits.header_field_count;
            format!("more than {count} fields and malformed lines")
        }
        HeaderLimit::HeaderFieldSize => {
            format!("a field of more than {} octets", limits.header_field_size)
        }
        HeaderLimit::HeaderSectionSize => {
            format!("more than {} octets", limits.header_section_size)
        }
    };
    format!("PERMERROR: header section has {problem}")
}

#[cfg(doc)]
use crate::{AuthenticationResults, CheckResults};
use crate::{Data, Domain, Limit, Position};

/// The result of DKIM2 verification (DK2-013). Available with the
/// `unstable-dkim2` feature.
///
/// [`CheckResults::dkim2`] holds it. assaytrum builds it, and the verifying
/// caller reads its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dkim2Result {
    /// The output state of draft-12 §14.1 (DK2-013).
    pub state: Dkim2State,
    /// The step that decided the state (GEN-004).
    pub reason: Dkim2Reason,
    /// The human-readable string of draft-12 §14 with its placeholders filled
    /// in, for a state other than PASS and LOCALPASS. `None` where the draft
    /// has no string (DK2-013).
    pub draft_text: Option<String>,
    /// The text for a state other than PASS (ADR 0117): the string of
    /// `draft_text` when the draft has one, otherwise a string of
    /// assaytrum's own in the same form, as
    /// [DKIM2](https://github.com/photom/assaytrum/blob/main/docs/reference/design/dkim2.md#the-text-of-a-result)
    /// lists. `None` only for PASS. Each placeholder is filled as that design
    /// gives it, unescaped and whole, so a value can be as long as the limit
    /// on its input, such as `recipe_size` for a recipe step. Only a MAIL
    /// FROM or RCPT TO longer than `Limits.address_size` shows its first
    /// `address_size` octets. No value holds
    /// CR, LF or another control character below U+0020, but a value can
    /// hold DEL or UTF-8 beyond ASCII. A caller that puts the text into an
    /// SMTP reply or a delivery status notification must fit it to the
    /// limits of that place, such as the 512 octets of an SMTP reply line
    /// and the HT and printable ASCII of its text (RFC 5321 §4.2,
    /// §4.5.3.1.5).
    ///
    /// [`AuthenticationResults::generate`] puts the text of a result other than
    /// NONE and PASS in a comment, escaped, in ASCII and up to 400 characters.
    /// The text can name a recipient, so a caller that delivers one copy of the
    /// message to several recipients can set `text` to `None` first (ADR 0117).
    pub text: Option<String>,
    /// The Message-Instances with a null body recipe, `m=1` included, in
    /// ascending order of `m=`, for [`Dkim2State::Localpass`] and for
    /// [`Dkim2Reason::AwaitingSignature`]. Empty for any other result, because
    /// a signature or a check that didn't pass leaves the domains unproven
    /// (DK2-007, ADR 0120).
    pub null_recipes: Vec<Dkim2NullRecipe>,
    /// The `header.d` property of authres-03 §3.2 (AR-004).
    pub header_d: Option<Data>,
    /// The `header.i` property of authres-03 §3.2 (AR-004).
    pub header_i: Option<Data>,
    /// The result's place in the trace (DMC-005).
    pub position: Position,
}

/// A Message-Instance with a null body recipe: a system changed the body, or
/// replaced it, and says that nobody can rebuild the earlier one (draft-12
/// §5.2, §11.2). Available with the `unstable-dkim2` feature.
///
/// [`Dkim2Result::null_recipes`] holds it. assaytrum builds it, and the
/// verifying caller reads its fields.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Dkim2NullRecipe {
    /// The `m=` of the Message-Instance.
    pub instance: u64,
    /// The `i=` of the signature for the change: the lowest `i=` whose `m=` is
    /// at least `instance`.
    pub signature: u64,
    /// The signing domain for the change: the `d=` of that signature. No other
    /// domain vouches for the body that the change left.
    pub domain: Domain,
}

/// The output state of DKIM2, draft-12 §14.1 (DK2-013). Available with the
/// `unstable-dkim2` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Dkim2State {
    /// NONE.
    None,
    /// PASS: the message is a Fully Verified DKIM2 Message.
    Pass,
    /// LOCALPASS, which isn't a pass: every check passed, but a system replaced
    /// the body and says that nobody can rebuild the earlier one (ADR 0120).
    ///
    /// Such a system can keep the From field (draft-12 §11.2). So anyone who
    /// received a signed message can send another body under the same From
    /// field and get this state, and the author of the From field may never
    /// have seen the text. Refuse the message unless you trust the
    /// [`domain`](Dkim2NullRecipe::domain) of every entry in
    /// [`Dkim2Result::null_recipes`]. Local policy decides this (§13.1), and
    /// assaytrum reports the domains and accepts nothing.
    Localpass,
    /// FAIL.
    Fail,
    /// PERMERROR.
    Permerror,
    /// TEMPERROR.
    Temperror,
}

/// The step that decided the DKIM2 state (GEN-004). Available with the
/// `unstable-dkim2` feature.
///
/// Each step variant names one step of
/// [DKIM2](https://github.com/photom/assaytrum/blob/main/docs/reference/design/dkim2.md#steps)
/// and carries `step`, the trace step that decided the state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Dkim2Reason {
    /// The message has no DKIM2 fields, for `None` (DK2-013, AR-004).
    NoFields,
    /// Every check passed, for `Pass` (DK2-013).
    Verified,
    /// Every check passed, and a Message-Instance has a null body recipe, for
    /// `Localpass` (draft-12 §13, §14.1, ADR 0120).
    NullRecipe {
        /// The trace step of the first entry in
        /// [`Dkim2Result::null_recipes`].
        step: Position,
    },
    /// The DKIM2 header fields aren't valid, for `Permerror` (draft-12
    /// §14.2).
    Fields {
        /// The trace step that decided the state.
        step: Position,
    },
    /// A timestamp check failed, for `Fail` (draft-12 §14.3).
    Timestamps {
        /// The trace step that decided the state.
        step: Position,
    },
    /// The chain of custody check failed, for `Fail` (draft-12 §14.4).
    ChainOfCustody {
        /// The trace step that decided the state.
        step: Position,
    },
    /// The chain of custody found that the highest DKIM2-Signature has
    /// `nd=` naming a domain of
    /// [`CheckOptions::dkim2_next_domains`](crate::CheckOptions::dkim2_next_domains),
    /// and every other check passed: the message isn't yet Fully Verified
    /// and awaits the verifying caller's signature, for `Fail` with no draft
    /// text (draft-12 §12.3, §14.1, §14.4, ADR 0086).
    AwaitingSignature {
        /// The trace step that found the `nd=`.
        step: Position,
    },
    /// A public key couldn't be fetched, or its key record can't be used,
    /// for `Temperror` or `Permerror` (draft-12 §14.5, REC-053).
    Keys {
        /// The trace step that decided the state.
        step: Position,
    },
    /// The signature verification failed, for `Fail` or `Permerror`
    /// (draft-12 §14.6).
    Signatures {
        /// The trace step that decided the state.
        step: Position,
    },
    /// The body or header hashes didn't match, for `Fail`. For `Permerror`,
    /// `h=` names a hash algorithm that assaytrum doesn't implement, or a
    /// step of a recipe copies past the end, so an earlier version can't be
    /// rebuilt (draft-12 §14.2, §14.7, ADR 0096).
    Hashes {
        /// The trace step that decided the state.
        step: Position,
    },
    /// A From header field isn't Authentic, for `Fail`, or the Domain Policy
    /// Record that decides couldn't be fetched, for `Temperror`, or can't be
    /// used, for `Permerror` (draft-12 §14.8, REC-054). A policy question
    /// refused past `dns_question_count` gives `Limit` instead when its check
    /// decides (SAF-002).
    AuthenticFrom {
        /// The trace step that decided the state.
        step: Position,
    },
    /// A system changed the body and kept the From header field, which isn't
    /// Authentic for that system, for `Permerror` (draft-12 §11.2, §14.8,
    /// ADR 0124). The author of the From field didn't write this body.
    FromUnchanged {
        /// The trace step that decided the state.
        step: Position,
    },
    /// The message reached a limit, for `Permerror` (SAF-002, ADR 0098):
    /// every PERMERROR that a limit of [`Limits`] decided, also one whose
    /// case has a draft string, such as `recipe_size`, which stays in
    /// `draft_text`. A FAIL or TEMPERROR that a limit caused, such as an
    /// answer over `answer_size`, keeps the reason of its step.
    Limit(Limit),
}

#[cfg(test)]
mod tests {
    use super::authentic::{NotAuthentic, Unauthentic};
    use super::keys::KeyFailure;
    use super::policy::PolicyFailure;
    use super::section_text;
    use super::signatures::{Failed, SetError};
    use crate::{HeaderLimit, Limit, Limits};

    /// DV2-055, SAF-002, GEN-005, ADR 0098, draft-12 §14.5, §14.8: a later failure gives the
    /// limit that decided its PERMERROR, and none for a TEMPERROR or a FAIL.
    #[test]
    fn dv2_055_the_limit_of_a_later_failure() {
        let questions = Some(Limit::DnsQuestionCount);
        assert_eq!(KeyFailure::Refused.limit(), questions);
        assert_eq!(KeyFailure::Limited(Limit::AnswerSize).limit(), None);
        let over = SetError::OverLimit { bits: 8192 };
        assert_eq!(over.limit(), Some(Limit::RsaKeyBits));
        assert_eq!(SetError::TooShort { bits: 512 }.limit(), None);
        assert_eq!(SetError::Key(KeyFailure::Refused).limit(), questions);
        let selector = 0..3;
        let error = SetError::OverLimit { bits: 8192 };
        assert_eq!(
            Failed::Error { selector, error }.limit(),
            Some(Limit::RsaKeyBits)
        );
        assert_eq!(Failed::NoGroupPassed.limit(), None);
        assert_eq!(PolicyFailure::Refused.limit(), questions);
        assert_eq!(PolicyFailure::Limited(Limit::AnswerSize).limit(), None);
        let (removed, domain) = (1, "void.test".to_owned());
        let failure = PolicyFailure::Refused;
        let policy = Unauthentic::Policy {
            removed,
            domain,
            failure,
        };
        assert_eq!(policy.limit(), questions);
        assert_eq!(Unauthentic::Fields(NotAuthentic::NoField).limit(), None);
        let section = [
            (HeaderLimit::HeaderFieldCount, Limit::HeaderFieldCount),
            (HeaderLimit::HeaderFieldSize, Limit::HeaderFieldSize),
            (HeaderLimit::HeaderSectionSize, Limit::HeaderSectionSize),
        ];
        for (header, limit) in section {
            assert_eq!(header.limit(), limit);
        }
    }

    /// DV2-053, SAF-002, ADR 0117: the text of each header section limit gives the value that
    /// the caller set.
    #[test]
    fn dv2_053_the_text_of_a_header_section_limit() {
        let limits = Limits {
            header_field_count: 2,
            header_field_size: 100,
            header_section_size: 200,
            ..Limits::default()
        };
        let cases = [
            (
                HeaderLimit::HeaderFieldCount,
                "more than 2 fields and malformed lines",
            ),
            (
                HeaderLimit::HeaderFieldSize,
                "a field of more than 100 octets",
            ),
            (HeaderLimit::HeaderSectionSize, "more than 200 octets"),
        ];
        for (limit, problem) in cases {
            let text = format!("PERMERROR: header section has {problem}");
            assert_eq!(section_text(limit, &limits), text);
        }
    }
}
