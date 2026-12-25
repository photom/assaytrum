//! The results of a signing.

use crate::{HeaderFieldOut, SignatureError};
#[cfg(doc)]
use crate::{Signing, SigningOptions};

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
}
