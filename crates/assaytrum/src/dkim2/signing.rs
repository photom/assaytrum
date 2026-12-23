//! DKIM2 signing: the values that the options fix (DK2-003), the plan of the fields to write, which
//! has to pass a verifier's checks
//! ([ADR 0110](https://github.com/photom/assaytrum/blob/main/docs/adr/0110-dkim2-signing-stops-when-the-earlier-fields-the-chain-of-custody-or-the-from-field-break-a-rule-hashes-with-sha-256-and-writes-its-tags-in-a-fixed-order.md)),
//! and in [`fields`] the fields themselves.

#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "DKIM2 signing writes its fields in a later change"
    )
)]

pub(crate) mod fields;

use super::custody::{Broken, links};
use super::fields::set::{Fields, INSTANCE, Invalid, SIGNATURE, numbered, pick};
use super::from_check::{NotBuilt, versions};
use super::hashes::Failed;
use super::key::Algorithm;
use super::recipe::Recipes;
use super::recipe_writing::json;
use crate::header::section::{HeaderLine, HeaderSection, split};
use crate::limits::as_size;
use crate::trace::wide;
use crate::{FieldForm, HeaderLimit, Limit, Limits, SignatureError};
use fields::{InstanceTags, Numbers, OptionTags, SignatureSet, write_instance, write_signature};

/// The place of the new DKIM2-Signature among those of the outgoing header section, whose top it
/// takes.
const NEW: usize = 0;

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
    /// The recipes of the new Message-Instance, when the revision describes a change (DK2-014).
    pub(crate) recipes: Option<Recipes>,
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
/// stops DKIM2 signing. The new fields go on top of `input` with placeholders for what the header
/// section doesn't show yet, and pass three checks of a verifier with the limits `limits`: that of
/// the DKIM2 fields, with their counts, that of the chain of custody, and the From check
/// (DK2-015, DK2-016). No new field goes over `header_field_size`.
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
    // §12.1: the first signature describes the message, and a Reviser its changes. Valid fields
    // have the numbers from 1 to their count (§9.1, §10.1).
    let adds_instance = instances == 0 || checked.recipes.is_some();
    let plan = Plan {
        numbers: Numbers {
            sequence: signatures + 1,
            instance: instances + u64::from(adds_instance),
        },
        adds_instance,
    };
    let raw = outgoing(checked, &plan, input);
    let lines = split(&raw);
    // The new fields are the first lines. A verifier splits the header section before it reads a
    // field, so this limit comes first.
    for line in lines.lines().iter().take(1 + usize::from(adds_instance)) {
        if line.raw.len() > as_size(limits.header_field_size) {
            return Err(SignatureError::Limit(Limit::HeaderFieldSize));
        }
    }
    let fields = match numbered(pick(&raw, &lines), limits) {
        Ok(fields) => fields,
        Err(invalid) => {
            return Err(match invalid.limit() {
                Some(limit) => SignatureError::Limit(limit),
                None => fields_invalid(&invalid, &raw, limits),
            });
        }
    };
    if let Err(broken) = links(&fields) {
        return Err(custody_broken(&broken, &raw, &fields));
    }
    from_authentic((&raw, lines.lines()), &fields, limits)?;
    Ok(plan)
}

/// Checks that the new signature makes the From fields Authentic where it has to: on `i=1`, and on
/// a version whose From fields the revision changes (draft-09 §12.4, ADR 0092). `fields` are the
/// DKIM2 fields of the outgoing header section `raw`, split into `lines`. A `d=` that is a
/// subdomain of the From domain passes, because the Domain Policy Record decides then (ADR 0110).
fn from_authentic(
    (raw, lines): (&[u8], &[HeaderLine]),
    fields: &Fields,
    limits: &Limits,
) -> Result<(), SignatureError> {
    let checks = match versions((raw, lines), fields, limits) {
        Ok(checks) => checks,
        Err(not_built) => return Err(recipe_invalid(&not_built, raw, fields)),
    };
    for check in &checks {
        if check.relevant.at == NEW
            && let Err(why) = &check.matched
        {
            return Err(match why.draft_text(raw, fields, NEW) {
                Some(text) => SignatureError::FromNotAuthentic { text },
                None => UNREACHED,
            });
        }
    }
    Ok(())
}

/// The error for the versions of `fields` that `not_built` leaves out: a header recipe in the
/// header section `raw` copies a field past the end, so no verifier rebuilds them (draft-09 §14.2,
/// ADR 0096).
fn recipe_invalid(not_built: &NotBuilt, raw: &[u8], fields: &Fields) -> SignatureError {
    let NotBuilt::Recipe { at, step } = *not_built else {
        return UNREACHED;
    };
    let Some(placed) = fields.instances.get(at) else {
        return UNREACHED;
    };
    let Some(field) = raw.get(placed.value.clone()) else {
        return UNREACHED;
    };
    match (Failed::Recipe { step }).draft_text(field, &placed.field) {
        Some(text) => SignatureError::Dkim2FieldsInvalid { text },
        None => UNREACHED,
    }
}

/// The error for the `invalid` DKIM2 fields of the header section `raw`, read with `limits`.
fn fields_invalid(invalid: &Invalid, raw: &[u8], limits: &Limits) -> SignatureError {
    match invalid.text(raw, limits) {
        Some(text) => SignatureError::Dkim2FieldsInvalid { text },
        None => UNREACHED,
    }
}

/// The error for the chain of custody of `fields`, read from the header section `raw`, which breaks
/// at `broken`.
fn custody_broken(broken: &Broken, raw: &[u8], fields: &Fields) -> SignatureError {
    match broken.draft_text(raw, fields) {
        Some(text) => SignatureError::CustodyBroken { text },
        None => UNREACHED,
    }
}

/// The header section `input` with the fields of `plan` on top, the DKIM2-Signature first, as a
/// verifier gets them. Zeros stand for the hashes and the signatures, in the sizes that the real
/// ones have.
fn outgoing(checked: &Checked, plan: &Plan, input: &[u8]) -> Vec<u8> {
    let mut groups = Vec::with_capacity(checked.groups.len());
    for group in &checked.groups {
        let mut signatures = Vec::with_capacity(group.len());
        for signer in group {
            signatures.push(SignatureSet {
                selector: &signer.selector,
                algorithm: signer.algorithm,
                signature: vec![0; signer.signature_size],
            });
        }
        groups.push(signatures);
    }
    let form = FieldForm::default();
    let mut raw = Vec::new();
    let value = write_signature(plan.numbers, &checked.tags, &groups, form);
    push_field(SIGNATURE, &value, &mut raw);
    if plan.adds_instance {
        let json = match &checked.recipes {
            Some(recipes) => Some(json(recipes)),
            None => None,
        };
        let tags = InstanceTags {
            number: plan.numbers.instance,
            header_hash: &[0; 32],
            body_hash: &[0; 32],
            recipes: json.as_deref(),
        };
        push_field(INSTANCE, &write_instance(&tags, form), &mut raw);
    }
    raw.extend_from_slice(input);
    raw
}

/// Appends the field `name` with `value` and its CRLF to `raw`.
fn push_field(name: &str, value: &[u8], raw: &mut Vec<u8>) {
    raw.extend_from_slice(name.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(value);
    raw.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::{UNREACHED, custody_broken, fields_invalid, from_authentic, recipe_invalid};
    use crate::dkim2::custody::links;
    use crate::dkim2::custody::tests::{envelope, header};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::fields::set::tests::{instance, section, signature};
    use crate::dkim2::from_check::NotBuilt;
    use crate::dkim2::from_check::tests::{PAST, two_versions};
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
        let one = envelope("<a@void.test>", &["<b@other.test>"]);
        let raw = header(&[("2", "void.test", one.clone()), ("1", "void.test", one)]);
        let lines = split(raw.as_bytes());
        let fields = read(raw.as_bytes(), &lines, &limits).unwrap().unwrap();
        let broken = links(&fields).unwrap_err();
        let text = "FAIL: DKIM2-Signature i=2 mf= does not match the rt= of i=1".to_owned();
        let given = custody_broken(&broken, raw.as_bytes(), &fields);
        assert_eq!(given, SignatureError::CustodyBroken { text });
        assert_eq!(custody_broken(&broken, b"", &fields), UNREACHED);
        let other = NotBuilt::OtherSection;
        assert_eq!(recipe_invalid(&other, raw.as_bytes(), &fields), UNREACHED);
        let raw = two_versions("void.test", PAST, ("void.test", "void.test"));
        let lines = split(raw.as_bytes());
        let fields = read(raw.as_bytes(), &lines, &limits).unwrap().unwrap();
        let given = from_authentic((b"", &[]), &fields, &limits);
        assert_eq!(given, Err(UNREACHED));
    }
}
