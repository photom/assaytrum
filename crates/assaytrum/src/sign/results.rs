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
