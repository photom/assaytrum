//! The results of a signing.

use crate::{HeaderFieldOut, HeaderLimit, SignerFailure, Signing, SigningOptions};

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
    /// [ADR 0106](https://github.com/photom/assaytrum/blob/main/docs/adr/0106-a-dkim-signature-field-that-assaytrum-writes-has-a-fixed-tag-order-folds-at-78-characters-and-comes-out-in-the-order-of-the-signings.md)).
    /// The signing caller puts them above the first header field, as
    /// RFC 6376 §3.5 asks: below a DKIM-Signature field that its `h=` names,
    /// a DKIM field would select itself at verification and fail
    /// ([ADR 0028](https://github.com/photom/assaytrum/blob/main/docs/adr/0028-dkim-h-selection-counts-the-signatures-own-dkim-signature-field.md)).
    Written(Vec<HeaderFieldOut>),
    /// The error that stopped signing (SGN-004).
    Stopped(SignatureError),
}

/// The error that stopped DKIM or DKIM2 signing, held in
/// [`SigningOutcome::Stopped`] (SGN-004).
///
/// The other kind of signing still finishes, and no header field of the
/// stopped kind comes out. A signer is named by its domain and selector.
///
/// | Code | Variant | Raised at | Rules | Requirements | Scenario |
/// |---|---|---|---|---|---|
/// | `signature.signer_failed` | [`SignerFailed`](Self::SignerFailed) | [`Signing::answer`] | | SGN-004 | SIGN-008 |
/// | `signature.wrong_size` | [`WrongSize`](Self::WrongSize) | [`Signing::answer`] | VAL-142 | SGN-004 | SIGN-007 |
/// | `signature.not_verified` | [`NotVerified`](Self::NotVerified) | [`Signing::answer`], with `verify` on in the signing options | VAL-143 | SGN-006 | SIGN-016 |
/// | `signature.header_limit` | [`HeaderLimit`](Self::HeaderLimit) | The end of the header section | | SAF-002 | SIGN-027 |
/// | `signature.from_count` | [`FromCount`](Self::FromCount) | The end of the header section, for DKIM signing | | DKS-003, ADR 0105 | SIGN-043 |
/// | `signature.exploded_first_signature` | [`ExplodedFirstSignature`](Self::ExplodedFirstSignature) | The end of the header section | | draft-09 §12.5 | SIGN-026 |
/// | `signature.revision_mismatch` | [`RevisionMismatch`](Self::RevisionMismatch) | The end of the message | | DK2-014 | SIGN-022, SIGN-023 |
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SignatureError {
    /// `signature.signer_failed`: the signer answered with a
    /// [`SignerFailure`]. Keeps its description.
    SignerFailed {
        /// The signer's domain.
        domain: String,
        /// The signer's selector.
        selector: Vec<u8>,
        /// The description from the [`SignerFailure`].
        description: String,
    },
    /// `signature.wrong_size`: the signature doesn't have the size its
    /// algorithm and key give.
    WrongSize {
        /// The signer's domain.
        domain: String,
        /// The signer's selector.
        selector: Vec<u8>,
        /// The size the algorithm and key give, in octets.
        expected: usize,
        /// The size of the signature, in octets.
        actual: usize,
    },
    /// `signature.not_verified`: the signature doesn't verify with the stated
    /// key.
    NotVerified {
        /// The signer's domain.
        domain: String,
        /// The signer's selector.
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
    /// `signature.exploded_first_signature`: the `exploded` flag on a message
    /// with no DKIM2-Signature yet.
    ExplodedFirstSignature,
    /// `signature.revision_mismatch`: the earlier version rebuilt from the
    /// revision has hashes other than those in the highest Message-Instance.
    RevisionMismatch,
}

impl SignatureError {
    /// The error's code, such as `signature.signer_failed` (STB-001).
    pub fn code(&self) -> &'static str {
        unimplemented!()
    }
}

impl core::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        unimplemented!()
    }
}

impl std::error::Error for SignatureError {}
