//! DKIM2 signing: the values that the options fix (DK2-003), the plan of the fields to write, and in
//! [`fields`] the fields themselves. It stops where the earlier fields break a rule
//! ([ADR 0110](https://github.com/photom/assaytrum/blob/main/docs/adr/0110-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-or-the-from-field-break-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)).

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "DKIM2 signing writes its fields in a later change"
    )
)]

pub(crate) mod fields;

use super::fields::set::{Invalid, numbered, pick};
use super::key::Algorithm;
use crate::header::section::HeaderSection;
use crate::trace::wide;
use crate::{HeaderLimit, Limits, SignatureError};
use fields::{Numbers, OptionTags};

/// The error where no input leads, such as a fault without a text, which takes a header section
/// other than the fault's own. DKIM2 signing stops as at the limit of the section, so the signing
/// still finishes (ADR 0004).
const UNREACHED: SignatureError = SignatureError::HeaderLimit(HeaderLimit::HeaderSectionSize);

/// The DKIM2 signing of a message from its first state (ADR 0101).
#[derive(Debug)]
pub(crate) struct Signing {
    /// What the options fix.
    checked: Checked,
    /// What the end of the header section gave.
    header: Header,
}

/// What the end of the header section gave DKIM2 signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Header {
    /// The header section hasn't ended.
    Open,
    /// The fields to write.
    Planned(Plan),
    /// DKIM2 signing writes no field (SGN-004, ADR 0110).
    Stopped(SignatureError),
}

/// The fields that DKIM2 signing writes for a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    /// The numbers of the DKIM2-Signature: `i=` is one more than the highest (draft-09 §10.1).
    pub(crate) numbers: Numbers,
    /// Whether the message gets a Message-Instance, with the `m=` of `numbers` (§12.1).
    pub(crate) adds_instance: bool,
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
        Signing {
            checked,
            header: Header::Open,
        }
    }

    /// Ends the header section `input`, split into `section`, which reached the header limit
    /// `limit` if one is given: plans the fields to write, or stops DKIM2 signing, at that limit
    /// (SAF-002) or as [`plan`] says.
    pub(crate) fn end_header(
        &mut self,
        (input, section): (&[u8], &HeaderSection),
        limit: Option<HeaderLimit>,
        limits: &Limits,
    ) {
        let planned = match limit {
            Some(limit) => Err(SignatureError::HeaderLimit(limit)),
            None => plan(&self.checked, (input, section), limits),
        };
        self.header = match planned {
            Ok(plan) => Header::Planned(plan),
            Err(error) => Header::Stopped(error),
        };
    }

    /// What the options fix.
    #[cfg(test)]
    pub(crate) fn checked(&self) -> &Checked {
        &self.checked
    }

    /// What the end of the header section gave.
    #[cfg(test)]
    pub(crate) fn header(&self) -> &Header {
        &self.header
    }
}

/// The fields to write above the header section `input`, split into `section`, or the error that
/// stops DKIM2 signing: the earlier DKIM2 fields are invalid for a verifier with the limits `limits`
/// (DK2-015), or `checked` asks for the `exploded` flag on the first signature.
fn plan(
    checked: &Checked,
    (input, section): (&[u8], &HeaderSection),
    limits: &Limits,
) -> Result<Plan, SignatureError> {
    let earlier = pick(input, section);
    let signatures = wide(earlier.signatures.len());
    let instances = wide(earlier.instances.len());
    if !earlier.is_empty()
        && let Err(invalid) = numbered(earlier, limits)
    {
        return Err(fields_invalid(&invalid, input, limits));
    }
    // draft-09 §12.5: the flag never stands on the first signature.
    if signatures == 0 && checked.tags.flags.exploded {
        return Err(SignatureError::ExplodedFirstSignature);
    }
    // Valid fields have the numbers from 1 to their count (draft-09 §9.1, §10.1).
    let adds_instance = instances == 0;
    Ok(Plan {
        numbers: Numbers {
            sequence: signatures + 1,
            instance: instances + u64::from(adds_instance),
        },
        adds_instance,
    })
}

/// The error for the `invalid` DKIM2 fields of the header section `raw`, read with `limits`.
fn fields_invalid(invalid: &Invalid, raw: &[u8], limits: &Limits) -> SignatureError {
    match invalid.text(raw, limits) {
        Some(text) => SignatureError::Dkim2FieldsInvalid { text },
        None => UNREACHED,
    }
}

#[cfg(test)]
mod tests {
    use super::{UNREACHED, fields_invalid};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::fields::set::tests::{instance, section, signature};
    use crate::header::section::split;
    use crate::{Limits, SignatureError};

    /// ADR 0004: a fault that meets another header section has no text, and stops DKIM2 signing as
    /// at the limit of the section.
    #[test]
    fn a_fault_without_a_text_stops_as_at_the_header_limit() {
        let limits = Limits::default();
        let hash = instance("1").replace("AAAA:BBBB", "AAAA");
        let raw = section(&[signature("1", "1"), hash]);
        let invalid = read(raw.as_bytes(), &split(raw.as_bytes()), &limits).unwrap_err();
        let text = "PERMERROR: Message-Instance m=1 syntax error".to_owned();
        let given = fields_invalid(&invalid, raw.as_bytes(), &limits);
        assert_eq!(given, SignatureError::Dkim2FieldsInvalid { text });
        assert_eq!(fields_invalid(&invalid, b"", &limits), UNREACHED);
    }
}
