//! DKIM2 signing: the values that the options fix (DK2-003), and in [`fields`] the fields to write.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "DKIM2 signing writes its fields in a later change"
    )
)]

pub(crate) mod fields;

use super::key::Algorithm;
use fields::OptionTags;

/// The DKIM2 signing of a message from its first state (ADR 0101).
#[derive(Debug)]
pub(crate) struct Signing {
    /// What the options fix.
    checked: Checked,
}

/// What the options fix for DKIM2 signing, as `Signing::new` checked it (VAL-230 to VAL-246).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Checked {
    /// The tags of the DKIM2-Signature field other than its numbers and `s=`.
    pub(crate) tags: OptionTags,
    /// `s=`: the signers of each group.
    pub(crate) groups: Vec<Vec<SignerTags>>,
}

/// What one signer gives `s=` besides its signature (draft-09 §10.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignerTags {
    /// The selector, in lookup form (draft-09 §18).
    pub(crate) selector: String,
    /// The algorithm.
    pub(crate) algorithm: Algorithm,
    /// The size of each signature that the stated key gives, in octets: the octets of the RSA
    /// modulus (RFC 8017 §8.2.1), 64 for Ed25519 (RFC 8032 §5.1.6) or 2,420 for ML-DSA-44
    /// (FIPS 204 Table 2).
    pub(crate) signature_size: usize,
}

impl Signing {
    /// DKIM2 signing with what the options fix, `checked`.
    pub(crate) fn new(checked: Checked) -> Signing {
        Signing { checked }
    }

    /// What the options fix.
    #[cfg(test)]
    pub(crate) fn checked(&self) -> &Checked {
        &self.checked
    }
}
