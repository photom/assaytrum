//! The results of a signing.

use crate::{HeaderFieldOut, HeaderLimit, Limit};
#[cfg(doc)]
use crate::{SignerFailure, Signing, SigningOptions, SigningRequest};

/// The results of a signing: one outcome for DKIM and one for DKIM2.
///
/// [`Signing::take_results`] gives them. Results are output, and reading a
/// field takes no input, so they have no rule to check (ARH-008).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SigningResults {
    /// Present when [`SigningOptions::dkim`] isn't empty (DKS-005).
    pub dkim: Option<SigningOutcome>,
    /// Present when [`SigningOptions::dkim2`] is `Some` (DK2-014). Available
    /// with the `unstable-dkim2` feature.
    #[cfg(feature = "unstable-dkim2")]
    pub dkim2: Option<SigningOutcome>,
}

/// The outcome of DKIM signing or of DKIM2 signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningOutcome {
    /// The header fields to add, in the order they stand at the top of the
    /// header section: for DKIM, the field of the first entry of
    /// [`SigningOptions::dkim`] first (DKS-005, STR-009,
    /// [ADR 0106](https://github.com/photom/assaytrum/blob/main/docs/adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md)),
    /// and for DKIM2, the DKIM2-Signature field, then the Message-Instance
    /// field when the message gets one (DK2-003).
    /// The signing caller puts them above the first header field, as
    /// RFC 6376 §3.5 asks: below a DKIM-Signature field that its `h=` names,
    /// a DKIM field would select itself at verification and fail
    /// ([ADR 0028](https://github.com/photom/assaytrum/blob/main/docs/adr/0028-dkim-h-selection-counts-the-signatures-own-dkim-signature-field.md)).
    Written(Vec<HeaderFieldOut>),
    /// The error that stopped signing. For DKIM, it is the error of the lowest
    /// entry of [`SigningOptions::dkim`] that stopped, and for DKIM2, that of
    /// the first signer of `Dkim2Signing::groups` whose answer gives no
    /// signature to write, whatever the order of the answers (SGN-004,
    /// CHK-003).
    Stopped(SignatureError),
}

/// The error that stopped DKIM or DKIM2 signing, held in
/// [`SigningOutcome::Stopped`] (SGN-004).
///
/// The other kind of signing still finishes, and no header field of the
/// stopped kind comes out. A signer is named by the domain and the selector
/// of its [`SigningRequest`], in lookup form.
///
/// | Code | Variant | Raised at | Rules | Requirements | Scenario |
/// |---|---|---|---|---|---|
/// | `signature.signer_failed` | [`SignerFailed`](Self::SignerFailed) | [`Signing::answer`] | | SGN-004 | SIGN-008 |
/// | `signature.wrong_size` | [`WrongSize`](Self::WrongSize) | [`Signing::answer`] | VAL-142 | SGN-004 | SIGN-007 |
/// | `signature.not_verified` | [`NotVerified`](Self::NotVerified) | [`Signing::answer`], with `verify` on in the signing options | VAL-143 | SGN-006 | SIGN-016 |
/// | `signature.header_limit` | [`HeaderLimit`](Self::HeaderLimit) | The end of the header section | | SAF-002 | SIGN-027 |
/// | `signature.from_count` | [`FromCount`](Self::FromCount) | The end of the header section, for DKIM signing | | DKS-003, ADR 0105 | SIGN-043 |
/// | `signature.first_line_folded` | [`FirstLineFolded`](Self::FirstLineFolded) | The end of the header section | | SGN-007, ADR 0129 | SIGN-094 |
/// | `signature.dkim2_fields_invalid` | [`Dkim2FieldsInvalid`](Self::Dkim2FieldsInvalid) | The end of the header section | | DK2-015, DK2-016, ADR 0125 | SIGN-078, SIGN-095 |
/// | `signature.custody_broken` | [`CustodyBroken`](Self::CustodyBroken) | The end of the header section | | DK2-015, ADR 0125 | SIGN-080, SIGN-081 |
/// | `signature.from_not_authentic` | [`FromNotAuthentic`](Self::FromNotAuthentic) | The end of the header section, for DKIM2 signing | | DK2-015, ADR 0125 | SIGN-082, SIGN-084 |
/// | `signature.from_unchanged` | [`FromUnchanged`](Self::FromUnchanged) | The end of the header section, for DKIM2 signing | | DK2-015, ADR 0125 | SIGN-116 |
/// | `signature.limit` | [`Limit`](Self::Limit) | The end of the header section or of the message, for DKIM2 signing | | DK2-016 | SIGN-087, SIGN-104 |
/// | `signature.exploded_first_signature` | [`ExplodedFirstSignature`](Self::ExplodedFirstSignature) | The end of the header section | | draft-12 §12.5 | SIGN-026 |
/// | `signature.revision_mismatch` | [`RevisionMismatch`](Self::RevisionMismatch) | The end of the message, for DKIM2 signing | | DK2-014 | SIGN-022, SIGN-023, SIGN-097 to SIGN-099 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// `signature.signer_failed`: the signer answered with a
    /// [`SignerFailure`]. Keeps its description.
    SignerFailed {
        /// The signer's domain, in lookup form.
        domain: String,
        /// The signer's selector, in lookup form.
        selector: Vec<u8>,
        /// The description from the [`SignerFailure`].
        description: String,
    },
    /// `signature.wrong_size`: the signature doesn't have the size its
    /// algorithm and key give.
    WrongSize {
        /// The signer's domain, in lookup form.
        domain: String,
        /// The signer's selector, in lookup form.
        selector: Vec<u8>,
        /// The size the algorithm and key give, in octets.
        expected: usize,
        /// The size of the signature, in octets.
        actual: usize,
    },
    /// `signature.not_verified`: the signature doesn't verify with the stated
    /// key.
    NotVerified {
        /// The signer's domain, in lookup form.
        domain: String,
        /// The signer's selector, in lookup form.
        selector: Vec<u8>,
    },
    /// `signature.header_limit`: the header section reached a header limit.
    HeaderLimit(HeaderLimit),
    /// `signature.from_count`: a header section without exactly one From
    /// field, which RFC 5322 §3.6 requires and DMARC needs, so DKIM signing
    /// stops ([ADR 0105](https://github.com/photom/assaytrum/blob/main/docs/adr/0105-dkim-signing-oversigns-the-names-the-signing-caller-lists-and-signs-only-a-message-with-one-from-field.md)).
    FromCount {
        /// The From fields in the header section.
        count: usize,
    },
    /// `signature.first_line_folded`: the first line of the header section
    /// starts with a space or a tab, so it would become part of the new field
    /// that the signing caller puts above it (RFC 5322 §2.2.3,
    /// [ADR 0129](https://github.com/photom/assaytrum/blob/main/docs/adr/0129-signing-stops-and-a-check-says-so-when-the-first-line-of-the-header-section-starts-with-a-space-or-a-tab.md)).
    FirstLineFolded,
    /// `signature.dkim2_fields_invalid`: a DKIM2 field of the message, or
    /// their numbering, breaks a rule of draft-12 §14.2, so the message can't
    /// become a Correctly Transported DKIM2 Message (draft-12 §13).
    Dkim2FieldsInvalid {
        /// The text that a check gives for the same fields, such as
        /// `PERMERROR: DKIM2-Signature i=2 missing`.
        text: String,
    },
    /// `signature.custody_broken`: a link of the chain of custody is broken,
    /// between two earlier signatures or between the highest one and the new
    /// one (draft-12 §7.1, §12.2).
    CustodyBroken {
        /// The text that a check gives for the message with the new
        /// signature, such as
        /// `FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1`.
        text: String,
    },
    /// `signature.from_not_authentic`: the From field can't be Authentic under
    /// the signing domain, and the new signature has to make it so, because it
    /// is `i=1` or the revision changes the From field (draft-12 §11, §12.4).
    /// A signing domain that is a subdomain of the From domain doesn't give
    /// this error, because the Domain Policy Record decides then.
    FromNotAuthentic {
        /// The text that a check gives for the message with the new
        /// signature, such as
        /// `FAIL: DKIM2-Signature i=1 matching From is not authentic`.
        text: String,
    },
    /// `signature.from_unchanged`: the revision changes the body and keeps the
    /// From field, which can't be Authentic under the signing domain (draft-12
    /// §11.2, §12.1). Each `BodyRevision::Earlier` counts as a change, also one
    /// that describes the same body. A signing domain that is a subdomain of
    /// the From domain doesn't give this error, because the Domain Policy
    /// Record decides then.
    ///
    /// The signing caller has these ways to sign the message:
    ///
    /// 1. Put an address of its own domain in the From field, and give the
    ///    earlier value in `Revision::header_fields`.
    /// 2. Sign with a domain that matches the From field, if it has a private
    ///    key for that domain.
    /// 3. Ask for a null body recipe with `BodyRevision::NullRecipe`. A check
    ///    then gives LOCALPASS, which isn't a pass, and a receiver that doesn't
    ///    know the signing domain may refuse the message. This suits only a
    ///    next recipient that trusts the system of the signing caller with the
    ///    whole body.
    FromUnchanged {
        /// The text that a check gives for the message with the new
        /// signature, such as `PERMERROR: Message-Instance m=2 From header
        /// field is unchanged`.
        text: String,
    },
    /// `signature.limit`: a field that DKIM2 signing would write goes over
    /// this limit, so a check with the same limits would refuse the message.
    Limit(Limit),
    /// `signature.exploded_first_signature`: the `exploded` flag on a message
    /// with no DKIM2-Signature yet.
    ExplodedFirstSignature,
    /// `signature.revision_mismatch`: the earlier version rebuilt from the
    /// revision has hashes other than those in the highest Message-Instance, or
    /// the revision calls a line unchanged that the new body doesn't have. With
    /// no revision, the message itself has other hashes.
    RevisionMismatch,
}

impl SignatureError {
    /// The error's code, such as `signature.signer_failed` (STB-001).
    pub fn code(&self) -> &'static str {
        match self {
            SignatureError::SignerFailed { .. } => "signature.signer_failed",
            SignatureError::WrongSize { .. } => "signature.wrong_size",
            SignatureError::NotVerified { .. } => "signature.not_verified",
            SignatureError::HeaderLimit(_) => "signature.header_limit",
            SignatureError::FromCount { .. } => "signature.from_count",
            SignatureError::FirstLineFolded => "signature.first_line_folded",
            SignatureError::Dkim2FieldsInvalid { .. } => "signature.dkim2_fields_invalid",
            SignatureError::CustodyBroken { .. } => "signature.custody_broken",
            SignatureError::FromNotAuthentic { .. } => "signature.from_not_authentic",
            SignatureError::FromUnchanged { .. } => "signature.from_unchanged",
            SignatureError::Limit(_) => "signature.limit",
            SignatureError::ExplodedFirstSignature => "signature.exploded_first_signature",
            SignatureError::RevisionMismatch => "signature.revision_mismatch",
        }
    }
}

/// The message names a signer by its domain and its selector, and escapes
/// each octet of the selector outside printable ASCII. It holds the domain,
/// a signer's description and the text of a check as given, so the signing
/// caller escapes them for its log, as for the values of the trace (TRC-013).
impl core::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: ", self.code())?;
        match self {
            SignatureError::SignerFailed {
                domain,
                selector,
                description,
            } => {
                let selector = selector.escape_ascii();
                write!(
                    f,
                    "the signer of {domain} and {selector} failed: {description}"
                )
            }
            SignatureError::WrongSize {
                domain,
                selector,
                expected,
                actual,
            } => {
                let selector = selector.escape_ascii();
                write!(f, "the signer of {domain} and {selector} gave ")?;
                write!(f, "{actual} octets, not {expected}")
            }
            SignatureError::NotVerified { domain, selector } => {
                let selector = selector.escape_ascii();
                write!(f, "the signature of the signer of {domain} and {selector} ")?;
                f.write_str("doesn't verify with the stated key")
            }
            SignatureError::HeaderLimit(limit) => {
                write!(f, "the header section reached {}", limit.name())
            }
            SignatureError::FromCount { count } => {
                write!(f, "the header section holds {count} From fields, not one")
            }
            SignatureError::FirstLineFolded => {
                f.write_str("the header section starts with a space or a tab")
            }
            SignatureError::Dkim2FieldsInvalid { text } => {
                write!(f, "the DKIM2 fields of the message are invalid: {text}")
            }
            SignatureError::CustodyBroken { text } => {
                write!(f, "the chain of custody is broken: {text}")
            }
            SignatureError::FromNotAuthentic { text } => {
                write!(f, "the From field can't be Authentic: {text}")
            }
            SignatureError::FromUnchanged { text } => {
                write!(f, "the body changed and the From field didn't: {text}")
            }
            SignatureError::Limit(limit) => {
                write!(f, "a field to write goes over {}", limit.name())
            }
            SignatureError::ExplodedFirstSignature => {
                f.write_str("the exploded flag on a message with no DKIM2-Signature field")
            }
            SignatureError::RevisionMismatch => {
                f.write_str("the revision doesn't match the changes made to the message")
            }
        }
    }
}

/// No variant carries another error, so [`Error::source`](std::error::Error::source)
/// gives `None` (ADR 0065).
impl std::error::Error for SignatureError {}

#[cfg(test)]
mod tests {
    use super::SignatureError;
    use crate::{HeaderLimit, Limit};
    use std::error::Error;

    /// The signer of SIGN-066 in an error: its domain and its selector.
    fn named() -> (String, Vec<u8>) {
        ("void.test".to_owned(), b"sel".to_vec())
    }

    /// Checks that an error gives its code, and a message that starts with it.
    fn check((error, code, message): &(SignatureError, &str, &str)) {
        assert_eq!(error.code(), *code);
        assert_eq!(error.to_string(), format!("{code}: {message}"));
        assert!(error.source().is_none());
    }

    /// SIGN-066 and SGN-004: each variant gives the code of its table and a
    /// message that starts with the code.
    #[test]
    fn sign_066_each_signature_error_has_its_code_and_message() {
        let (domain, selector) = named();
        let failed = SignatureError::SignerFailed {
            domain,
            selector,
            description: "HSM offline".to_owned(),
        };
        let (domain, selector) = named();
        let wrong = SignatureError::WrongSize {
            domain,
            selector,
            expected: 64,
            actual: 63,
        };
        let (domain, selector) = named();
        let not_verified = SignatureError::NotVerified { domain, selector };
        let limit = SignatureError::HeaderLimit(HeaderLimit::HeaderFieldCount);
        let cases = [
            (
                failed,
                "signature.signer_failed",
                "the signer of void.test and sel failed: HSM offline",
            ),
            (
                wrong,
                "signature.wrong_size",
                "the signer of void.test and sel gave 63 octets, not 64",
            ),
            (
                not_verified,
                "signature.not_verified",
                "the signature of the signer of void.test and sel doesn't verify with the stated key",
            ),
            (
                limit,
                "signature.header_limit",
                "the header section reached header_field_count",
            ),
            (
                SignatureError::FromCount { count: 2 },
                "signature.from_count",
                "the header section holds 2 From fields, not one",
            ),
            (
                SignatureError::FirstLineFolded,
                "signature.first_line_folded",
                "the header section starts with a space or a tab",
            ),
            (
                SignatureError::ExplodedFirstSignature,
                "signature.exploded_first_signature",
                "the exploded flag on a message with no DKIM2-Signature field",
            ),
            (
                SignatureError::RevisionMismatch,
                "signature.revision_mismatch",
                "the revision doesn't match the changes made to the message",
            ),
        ];
        for case in &cases {
            check(case);
        }
    }

    /// SIGN-066 and SGN-004: the errors that hold what a check gives for the message.
    #[test]
    fn sign_066_each_error_from_a_check_has_its_code_and_message() {
        let cases = [
            (
                SignatureError::Dkim2FieldsInvalid {
                    text: "PERMERROR: DKIM2-Signature i=2 missing".to_owned(),
                },
                "signature.dkim2_fields_invalid",
                "the DKIM2 fields of the message are invalid: PERMERROR: DKIM2-Signature i=2 missing",
            ),
            (
                SignatureError::CustodyBroken {
                    text: "FAIL: DKIM2-Signature i=2 nd= does not match".to_owned(),
                },
                "signature.custody_broken",
                "the chain of custody is broken: FAIL: DKIM2-Signature i=2 nd= does not match",
            ),
            (
                SignatureError::FromNotAuthentic {
                    text: "FAIL: DKIM2-Signature i=1 From uses a domain literal".to_owned(),
                },
                "signature.from_not_authentic",
                "the From field can't be Authentic: FAIL: DKIM2-Signature i=1 From uses a domain literal",
            ),
            (
                SignatureError::FromUnchanged {
                    text: "PERMERROR: Message-Instance m=2 From header field is unchanged"
                        .to_owned(),
                },
                "signature.from_unchanged",
                "the body changed and the From field didn't: PERMERROR: Message-Instance m=2 From header field is unchanged",
            ),
            (
                SignatureError::Limit(Limit::RecipeSize),
                "signature.limit",
                "a field to write goes over recipe_size",
            ),
        ];
        for case in &cases {
            check(case);
        }
    }

    /// SIGN-066 and TRC-013: the message escapes each octet of the selector
    /// outside printable ASCII, and holds the domain and the description as
    /// given.
    #[test]
    fn sign_066_the_message_holds_the_description_as_given() {
        let failed = SignatureError::SignerFailed {
            domain: "void.test".to_owned(),
            selector: b"s\r\xff".to_vec(),
            description: "HSM\r\noffline é".to_owned(),
        };
        let message = "signature.signer_failed: the signer of void.test and s\\r\\xff failed: HSM\r\noffline é";
        assert_eq!(failed.to_string(), message);
    }
}
