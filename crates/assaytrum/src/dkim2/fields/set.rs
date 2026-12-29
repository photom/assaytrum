//! The DKIM2 fields of one message (draft-12 §14.2): the Message-Instance and DKIM2-Signature
//! fields of the header section, each read on its own, then their numbering and the instances
//! that no signature covers.

use core::ops::Range;

use super::instance::{self, MessageInstance};
use super::signature::{self, Signature};
use super::size;
use crate::header::section::{HeaderSection, LineKind};
use crate::tags::number::Number;
use crate::trace::wide;
use crate::{Limit, Limits};

/// The name of a Message-Instance field (draft-12 §9).
pub(crate) const INSTANCE: &str = "Message-Instance";

/// The name of a DKIM2-Signature field (draft-12 §10).
pub(crate) const SIGNATURE: &str = "DKIM2-Signature";

/// One field that passed its own checks, with the value's range in the header section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Placed<T> {
    /// The place of the field's line in the lines of the header section.
    pub(crate) line: usize,
    /// Where the field's value stands in the header section.
    pub(crate) value: Range<usize>,
    /// The field as read.
    pub(crate) field: T,
}

/// The DKIM2 fields of a message that passed the checks of draft-12 §14.2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Fields {
    /// The Message-Instance fields, from the top of the header section.
    pub(crate) instances: Vec<Placed<MessageInstance>>,
    /// The DKIM2-Signature fields, from the top of the header section. Each `m=` runs from 1
    /// to the count of Message-Instance fields, and the highest equals the count.
    pub(crate) signatures: Vec<Placed<Signature>>,
    /// Whether the Message-Instance fields stand in descending order of `m=` from the top, as
    /// trace fields do when no system reorders them (RFC 5322 §3.6).
    pub(crate) instances_in_order: bool,
    /// Whether the DKIM2-Signature fields stand in descending order of `i=` from the top.
    pub(crate) signatures_in_order: bool,
    /// The places in `signatures` in ascending order of `i=`, which takes each value from 1 to
    /// the count once.
    pub(crate) signature_order: Vec<usize>,
    /// The places in `instances` in ascending order of `m=`, which takes each value from 1 to
    /// the count once.
    pub(crate) instance_order: Vec<usize>,
}

impl Fields {
    /// The place in `signatures` of the signature of the system that added the Message-Instance
    /// numbered `instance`: the lowest `i=` whose `m=` is `instance` or more (draft-12 §11,
    /// §11.2).
    pub(crate) fn covering(&self, instance: Number) -> Option<usize> {
        for &at in &self.signature_order {
            if self.signatures.get(at)?.field.instance.value >= instance {
                return Some(at);
            }
        }
        None
    }
}

/// The first check that the DKIM2 fields of a message failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Invalid {
    /// More fields of a kind, or more signatures in them, than the limit (SAF-002).
    Limit(CountLimit),
    /// A Message-Instance field failed its own checks.
    Instance {
        /// Where the field's value stands in the header section.
        value: Range<usize>,
        /// The field's place among the Message-Instance fields, from 1 at the top.
        place: usize,
        /// What failed.
        invalid: instance::Invalid,
    },
    /// A DKIM2-Signature field failed its own checks.
    Signature {
        /// Where the field's value stands in the header section.
        value: Range<usize>,
        /// The field's place among the DKIM2-Signature fields, from 1 at the top.
        place: usize,
        /// What failed.
        invalid: signature::Invalid,
    },
    /// No Message-Instance field has this `m=`.
    InstanceMissing(u64),
    /// Two Message-Instance fields have this `m=`.
    InstanceDuplicated(u64),
    /// No DKIM2-Signature field has this `i=`.
    SignatureMissing(u64),
    /// Two DKIM2-Signature fields have this `i=`.
    SignatureDuplicated(u64),
    /// No DKIM2-Signature field has an `m=` as high as this Message-Instance's.
    NotSigned(u64),
}

/// A limit on the count of DKIM2 fields of a kind, or of the signatures in them (SAF-002). Each
/// variant names its [`Limit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CountLimit {
    /// `message_instance_count`: Message-Instance fields.
    Instances,
    /// `dkim2_signature_count`: DKIM2-Signature fields.
    Signatures,
    /// `dkim2_sig_set_count`: sig-sets in the `s=` tags of all DKIM2-Signature fields together.
    SigSets,
}

impl CountLimit {
    /// The name that [Limits](https://github.com/photom/assaytrum/blob/main/docs/reference/design/limits.md) writes, such as `message_instance_count`.
    pub(crate) fn name(self) -> &'static str {
        self.limit().name()
    }

    /// The [`Limit`] that this count is held to.
    pub(crate) fn limit(self) -> Limit {
        match self {
            CountLimit::Instances => Limit::MessageInstanceCount,
            CountLimit::Signatures => Limit::Dkim2SignatureCount,
            CountLimit::SigSets => Limit::Dkim2SigSetCount,
        }
    }

    /// The text for more than the limit, with the value that `limits` sets (ADR 0117).
    fn text(self, limits: &Limits) -> String {
        let (count, counted) = match self {
            CountLimit::Instances => (limits.message_instance_count, "Message-Instance fields"),
            CountLimit::Signatures => (limits.dkim2_signature_count, "DKIM2-Signature fields"),
            CountLimit::SigSets => (
                limits.dkim2_sig_set_count,
                "signatures in the DKIM2-Signature fields",
            ),
        };
        format!("PERMERROR: more than {count} {counted}")
    }
}

/// The DKIM2 fields of a header section, each kind from the top, each with the place of its line
/// in the lines of the header section, its value's range in the header section, and its value.
pub(crate) struct Picked<'a> {
    /// The Message-Instance fields.
    pub(crate) instances: Vec<(usize, Range<usize>, &'a [u8])>,
    /// The DKIM2-Signature fields.
    pub(crate) signatures: Vec<(usize, Range<usize>, &'a [u8])>,
}

impl Picked<'_> {
    /// Whether the message has no DKIM2 field.
    pub(crate) fn is_empty(&self) -> bool {
        self.instances.is_empty() && self.signatures.is_empty()
    }
}

/// Picks the DKIM2 fields of `section`, which splits `raw`, by their names.
pub(crate) fn pick<'a>(raw: &'a [u8], section: &HeaderSection) -> Picked<'a> {
    let mut picked = Picked {
        instances: Vec::new(),
        signatures: Vec::new(),
    };
    for (place, line) in section.lines().iter().enumerate() {
        let LineKind::Field { value, .. } = &line.kind else {
            continue;
        };
        let Some(bytes) = raw.get(value.clone()) else {
            continue;
        };
        // draft-12 §9, §10: the ABNF quotes the field names, which ignore case (RFC 5234 §2.3).
        if line.has_name(raw, INSTANCE) {
            picked.instances.push((place, value.clone(), bytes));
        } else if line.has_name(raw, SIGNATURE) {
            picked.signatures.push((place, value.clone(), bytes));
        }
    }
    picked
}

/// Reads the DKIM2 fields of `section`, which splits `raw`, with the limits of `limits`.
/// `None` when the message has no DKIM2 field (NONE).
pub(crate) fn read(
    raw: &[u8],
    section: &HeaderSection,
    limits: &Limits,
) -> Result<Option<Fields>, Invalid> {
    let picked = pick(raw, section);
    if picked.is_empty() {
        return Ok(None);
    }
    Ok(Some(numbered(picked, limits)?))
}

/// Reads the DKIM2 fields `picked`, one or more, with the limits of `limits`.
pub(crate) fn numbered(picked: Picked<'_>, limits: &Limits) -> Result<Fields, Invalid> {
    let (instance_values, signature_values) = (picked.instances, picked.signatures);
    // SAF-002: the counts of the fields are checked before any field is read.
    if instance_values.len() > size(limits.message_instance_count) {
        return Err(Invalid::Limit(CountLimit::Instances));
    }
    if signature_values.len() > size(limits.dkim2_signature_count) {
        return Err(Invalid::Limit(CountLimit::Signatures));
    }
    let mut instances = Vec::new();
    for (line, value, bytes) in instance_values {
        match instance::read(bytes, limits) {
            Ok(field) => instances.push(Placed { line, value, field }),
            Err(invalid) => {
                let place = instances.len() + 1;
                return Err(Invalid::Instance {
                    value,
                    place,
                    invalid,
                });
            }
        }
    }
    let mut signatures = Vec::new();
    for (line, value, bytes) in signature_values {
        match signature::read(bytes, limits) {
            Ok(field) => signatures.push(Placed { line, value, field }),
            Err(invalid) => {
                let place = signatures.len() + 1;
                return Err(Invalid::Signature {
                    value,
                    place,
                    invalid,
                });
            }
        }
    }
    // SAF-002, ADR 0147: each signature can need a key question of its own.
    if sig_sets(&signatures) > size(limits.dkim2_sig_set_count) {
        return Err(Invalid::Limit(CountLimit::SigSets));
    }
    numbering(instances, signatures)
}

/// How many sig-sets the `s=` tags of `signatures` hold together.
fn sig_sets(signatures: &[Placed<Signature>]) -> usize {
    let mut count = 0;
    for signature in signatures {
        for group in &signature.field.signatures {
            count += 1 + group.rest.len();
        }
    }
    count
}

/// Checks the numbering of fields that each passed their own checks: the `m=` numbering, the
/// `i=` numbering, then the instances that no signature covers (draft-12 §9.1, §10.1, §14.2).
fn numbering(
    instances: Vec<Placed<MessageInstance>>,
    signatures: Vec<Placed<Signature>>,
) -> Result<Fields, Invalid> {
    let mut instance_numbers = Vec::new();
    for instance in &instances {
        instance_numbers.push(instance.field.number.value);
    }
    let mut sequences = Vec::new();
    let mut highest = Number::Finite(0);
    let mut names_zero = false;
    for signature in &signatures {
        sequences.push(signature.field.sequence.value);
        highest = highest.max(signature.field.instance.value);
        names_zero |= signature.field.instance.value == Number::Finite(0);
    }
    let count = wide(instance_numbers.len());
    match lowest_break(&instance_numbers) {
        Some(Break::Missing(number)) => return Err(Invalid::InstanceMissing(number)),
        Some(Break::Duplicated(number)) => return Err(Invalid::InstanceDuplicated(number)),
        // draft-12 §12.1: a message with DKIM2 fields has at least `m=1`.
        None if count == 0 => return Err(Invalid::InstanceMissing(1)),
        // draft-12 §10.2: a signature's `m=` names the highest Message-Instance when it was
        // added, which the message holds. 0 names one that no message holds, and with no gap
        // from 1 to the count, no Message-Instance here holds 0. The lower number goes first.
        None if names_zero => return Err(Invalid::InstanceMissing(0)),
        None if highest > Number::Finite(count) => {
            return Err(Invalid::InstanceMissing(count + 1));
        }
        None => {}
    }
    match lowest_break(&sequences) {
        Some(Break::Missing(number)) => return Err(Invalid::SignatureMissing(number)),
        Some(Break::Duplicated(number)) => return Err(Invalid::SignatureDuplicated(number)),
        None if sequences.is_empty() => return Err(Invalid::SignatureMissing(1)),
        None => {}
    }
    if let Number::Finite(signed) = highest
        && signed < count
    {
        return Err(Invalid::NotSigned(signed + 1));
    }
    Ok(Fields {
        instances,
        signatures,
        instances_in_order: descending(&instance_numbers),
        signatures_in_order: descending(&sequences),
        signature_order: ascending(&sequences),
        instance_order: ascending(&instance_numbers),
    })
}

/// A number that breaks a numbering of 1 to the count of fields.
enum Break {
    /// No field has the number.
    Missing(u64),
    /// Two fields have the number.
    Duplicated(u64),
}

/// The lowest number from 1 to the count of `numbers` that `numbers` holds no time or more
/// than once. With none, `numbers` holds each of them once, and nothing else.
fn lowest_break(numbers: &[Number]) -> Option<Break> {
    for wanted in 1..=wide(numbers.len()) {
        let mut seen = 0;
        for number in numbers {
            if *number == Number::Finite(wanted) {
                seen += 1;
            }
        }
        match seen {
            0 => return Some(Break::Missing(wanted)),
            1 => {}
            _ => return Some(Break::Duplicated(wanted)),
        }
    }
    None
}

/// The places in `numbers` in ascending order of their numbers, which `lowest_break` found to
/// run from 1 to the count once each.
fn ascending(numbers: &[Number]) -> Vec<usize> {
    let mut order = Vec::with_capacity(numbers.len());
    for wanted in 1..=wide(numbers.len()) {
        for (at, number) in numbers.iter().enumerate() {
            if *number == Number::Finite(wanted) {
                order.push(at);
            }
        }
    }
    order
}

/// Whether `numbers`, from the top of the header section, descend.
fn descending(numbers: &[Number]) -> bool {
    for pair in numbers.windows(2) {
        if let [upper, lower] = pair
            && upper <= lower
        {
            return false;
        }
    }
    true
}

impl Invalid {
    /// The limit that decided the failure, which is then the reason of the result (ADR 0098).
    pub(crate) fn limit(&self) -> Option<Limit> {
        match self {
            Invalid::Limit(limit) => Some(limit.limit()),
            Invalid::Instance { invalid, .. } => invalid.limit(),
            Invalid::Signature { invalid, .. } => invalid.limit(),
            Invalid::InstanceMissing(_)
            | Invalid::InstanceDuplicated(_)
            | Invalid::SignatureMissing(_)
            | Invalid::SignatureDuplicated(_)
            | Invalid::NotSigned(_) => None,
        }
    }

    /// The string of draft-12 §14.2 for the fault in the header section `raw`, or `None` where
    /// the draft has none.
    pub(crate) fn draft_text(&self, raw: &[u8]) -> Option<String> {
        let text = match self {
            // draft-12 §14.2 has no string for a limit (DK2-013).
            Invalid::Limit(_) => return None,
            Invalid::Instance { value, invalid, .. } => {
                return invalid.draft_text(raw.get(value.clone())?);
            }
            Invalid::Signature { value, invalid, .. } => {
                return invalid.draft_text(raw.get(value.clone())?);
            }
            Invalid::InstanceMissing(number) => format!("Message-Instance m={number} missing"),
            Invalid::InstanceDuplicated(number) => {
                format!("Message-Instance m={number} is duplicated")
            }
            Invalid::SignatureMissing(number) => format!("DKIM2-Signature i={number} missing"),
            Invalid::SignatureDuplicated(number) => {
                format!("DKIM2-Signature i={number} is duplicated")
            }
            Invalid::NotSigned(number) => format!("Message-Instance m={number} is not signed"),
        };
        Some(format!("PERMERROR: {text}"))
    }

    /// The text for the fault in the header section `raw` (ADR 0117): its draft string, or a
    /// string of assaytrum's own with the value that `limits` sets for a limit, and with a
    /// field with no digits named by its place.
    pub(crate) fn text(&self, raw: &[u8], limits: &Limits) -> Option<String> {
        match self {
            Invalid::Limit(limit) => Some(limit.text(limits)),
            Invalid::Instance {
                value,
                place,
                invalid,
            } => invalid.text(raw.get(value.clone())?, *place),
            Invalid::Signature {
                value,
                place,
                invalid,
            } => invalid.text(raw.get(value.clone())?, *place, limits),
            Invalid::InstanceMissing(_)
            | Invalid::InstanceDuplicated(_)
            | Invalid::SignatureMissing(_)
            | Invalid::SignatureDuplicated(_)
            | Invalid::NotSigned(_) => self.draft_text(raw),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{CountLimit, Fields, Invalid, read};
    use crate::header::section::split;
    use crate::{Limit, Limits};

    /// A Message-Instance field with `m=<number>`, valid otherwise.
    pub(crate) fn instance(number: &str) -> String {
        format!("Message-Instance: m={number}; h=sha256:AAAA:BBBB\r\n")
    }

    /// A Message-Instance field with `m=<number>` and a null body recipe, `{"b":null}`.
    pub(crate) fn null_instance(number: &str) -> String {
        instance(number).replace("BBBB", "BBBB; r=eyJiIjpudWxsfQ==")
    }

    /// A DKIM2-Signature field with `i=<sequence>` and `m=<instance>`, valid otherwise.
    pub(crate) fn signature(sequence: &str, instance: &str) -> String {
        let tags = "t=1700000000; d=void.test; s=one:rsa-sha256:AAAA; mf=PD4=";
        let header = format!("DKIM2-Signature: i={sequence}; m={instance}; {tags}");
        format!("{header}; rt=PGJAdm9pZC50ZXN0Pg==\r\n")
    }

    /// Message-Instance fields numbered `instances`, then DKIM2-Signature fields with the `i=`
    /// and `m=` of `signatures`, from the top.
    pub(crate) fn header(instances: &[&str], signatures: &[(&str, &str)]) -> Vec<String> {
        let mut fields = Vec::new();
        for number in instances {
            fields.push(instance(number));
        }
        for (sequence, number) in signatures {
            fields.push(signature(sequence, number));
        }
        fields
    }

    /// The DKIM2 fields of a header section with a From field and `fields`, read with
    /// `limits`, and the string for them when they are invalid.
    fn outcome(
        fields: &[String],
        limits: &Limits,
    ) -> (Result<Option<Fields>, Invalid>, Option<String>) {
        let raw = section(fields);
        let read = read(raw.as_bytes(), &split(raw.as_bytes()), limits);
        let text = match &read {
            Err(invalid) => invalid.draft_text(raw.as_bytes()),
            Ok(_) => None,
        };
        (read, text)
    }

    /// A header section with a From field and `fields`.
    pub(crate) fn section(fields: &[String]) -> String {
        let mut raw = String::from("From: a@void.test\r\n");
        for field in fields {
            raw.push_str(field);
        }
        raw
    }

    /// The text for `fields`, read with `limits`, after `PERMERROR: `, and their draft string.
    /// The fields must be invalid.
    fn texts(fields: &[String], limits: &Limits) -> (String, Option<String>) {
        let raw = section(fields);
        let invalid = read(raw.as_bytes(), &split(raw.as_bytes()), limits).unwrap_err();
        let text = invalid.text(raw.as_bytes(), limits).unwrap();
        let text = text.strip_prefix("PERMERROR: ").unwrap().to_owned();
        (text, invalid.draft_text(raw.as_bytes()))
    }

    /// The DKIM2 fields of `fields`, which must be valid.
    fn valid(fields: &[String]) -> Fields {
        outcome(fields, &Limits::default()).0.unwrap().unwrap()
    }

    /// The string for `fields`, which must be invalid, after `PERMERROR: `.
    fn text(fields: &[String]) -> String {
        let (read, text) = outcome(fields, &Limits::default());
        assert!(read.is_err());
        text.unwrap()
            .strip_prefix("PERMERROR: ")
            .unwrap()
            .to_owned()
    }

    /// DK2-013, draft-12 §14.2: a message with no DKIM2 field.
    #[test]
    fn dv2_001_no_dkim2_field() {
        let dkim = vec!["DKIM-Signature: v=1\r\n".to_owned()];
        assert_eq!(outcome(&dkim, &Limits::default()).0, Ok(None));
    }

    /// DK2-003, draft-12 §9.1, §10.1, §14.2: fields numbered without gaps, newest at the top.
    #[test]
    fn dv2_002_a_valid_set() {
        let fields = valid(&header(&["2", "1"], &[("2", "2"), ("1", "1")]));
        assert_eq!((fields.instances.len(), fields.signatures.len()), (2, 2));
        assert!(fields.instances_in_order && fields.signatures_in_order);
    }

    /// DK2-013, draft-12 §14.2: each field's own checks come first, Message-Instance fields
    /// before DKIM2-Signature fields, and from the top within each kind.
    #[test]
    fn dv2_003_which_fault_decides() {
        let bad_instance = "Message-Instance: m=1; h=sha256:AAAA\r\n".to_owned();
        let bad_signature = signature("2", "2").replace("rsa-sha256:AAAA", "rsa-sha256:");
        let both = [instance("2"), bad_instance.clone(), bad_signature.clone()];
        assert_eq!(text(&both), "Message-Instance m=1 syntax error");
        let one = [
            instance("2"),
            instance("1"),
            bad_signature,
            signature("1", "1"),
        ];
        assert_eq!(text(&one), "DKIM2-Signature i=2 syntax error");
        let top = "Message-Instance: m=2; h=x\r\n".to_owned();
        let two = [top, bad_instance, signature("1", "2")];
        assert_eq!(text(&two), "Message-Instance m=2 syntax error");
    }

    /// DK2-013, draft-12 §9.1, §10.2, §12.1, §14.2: the lowest number that breaks `m=` numbering.
    #[test]
    fn dv2_004_the_instance_numbering() {
        let cases = [
            (header(&["1", "3", "5"], &[("1", "1")]), "m=2 missing"),
            (header(&["1", "1"], &[("1", "1")]), "m=1 is duplicated"),
            (header(&["1", "1", "3"], &[("1", "1")]), "m=1 is duplicated"),
            (header(&[], &[("1", "1")]), "m=1 missing"),
            (header(&["1"], &[("1", "2")]), "m=2 missing"),
            (header(&["1"], &[("1", "0"), ("2", "1")]), "m=0 missing"),
            (
                header(&["0", "1"], &[("1", "0"), ("2", "1")]),
                "m=2 missing",
            ),
            (header(&["1"], &[("1", "0"), ("2", "2")]), "m=0 missing"),
        ];
        for (fields, problem) in cases {
            assert_eq!(text(&fields), format!("Message-Instance {problem}"));
        }
    }

    /// DK2-013, draft-12 §10.1, §14.2: the lowest number that breaks the `i=` numbering.
    #[test]
    fn dv2_005_the_signature_numbering() {
        let gap = header(&["1"], &[("1", "1"), ("3", "1")]);
        assert_eq!(text(&gap), "DKIM2-Signature i=2 missing");
        let twice = header(&["1"], &[("2", "1"), ("2", "1")]);
        assert_eq!(text(&twice), "DKIM2-Signature i=1 missing");
        assert_eq!(text(&header(&["1"], &[])), "DKIM2-Signature i=1 missing");
        let zero = header(&["1"], &[("0", "1"), ("1", "1")]);
        assert_eq!(text(&zero), "DKIM2-Signature i=2 missing");
    }

    /// DK2-013, draft-12 §14.2: a Message-Instance above every signature's `m=`.
    #[test]
    fn dv2_006_an_instance_not_signed() {
        let fields = header(&["2", "1"], &[("1", "1")]);
        assert_eq!(text(&fields), "Message-Instance m=2 is not signed");
    }

    /// SAF-002, DK2-013: the count limits, for which the draft has no string.
    #[test]
    fn dv2_007_the_count_limits() {
        let two = Limits {
            message_instance_count: 2,
            dkim2_signature_count: 2,
            ..Limits::default()
        };
        let instances = header(&["3", "2", "1"], &[("1", "3")]);
        let limit = Err(Invalid::Limit(CountLimit::Instances));
        assert_eq!(outcome(&instances, &two), (limit, None));
        let signatures = header(&["1"], &[("3", "1"), ("2", "1"), ("1", "1")]);
        let limit = Err(Invalid::Limit(CountLimit::Signatures));
        assert_eq!(outcome(&signatures, &two), (limit, None));
    }

    /// The limit of the failure of `fields`, read with `limits`, which must be invalid.
    fn limit_of(fields: &[String], limits: &Limits) -> Option<Limit> {
        let raw = section(fields);
        let invalid = read(raw.as_bytes(), &split(raw.as_bytes()), limits).unwrap_err();
        invalid.limit()
    }

    /// The default limits with `limit` set to `value`.
    pub(crate) fn limited(limit: Limit, value: u32) -> Limits {
        let mut limits = Limits::default();
        match limit {
            Limit::HeaderFieldCount => limits.header_field_count = value,
            Limit::HeaderFieldSize => limits.header_field_size = value,
            Limit::Dkim2SignatureCount => limits.dkim2_signature_count = value,
            Limit::Dkim2SigSetCount => limits.dkim2_sig_set_count = value,
            Limit::MessageInstanceCount => limits.message_instance_count = value,
            Limit::RecipeSize => limits.recipe_size = value,
            Limit::RecipeDepth => limits.recipe_depth = value,
            Limit::RecipeStepCount => limits.recipe_step_count = value,
            Limit::RtEntryCount => limits.rt_entry_count = value,
            Limit::AddressSize => limits.address_size = value,
            _ => panic!("no case for {limit:?}"),
        }
        limits
    }

    /// A Message-Instance `m=1` with the recipes `r=<recipes>`, and a signature of it.
    fn with_recipes(recipes: &str) -> Vec<String> {
        let field = instance("1").replace("BBBB", &format!("BBBB; r={recipes}"));
        vec![field, signature("1", "1")]
    }

    /// DV2-054, SAF-002, DK2-013, ADR 0098, draft-12 §14.2: a field failure that a limit decides
    /// gives the limit, also where the draft gives the case a string.
    #[test]
    fn dv2_054_the_limit_of_a_field_failure() {
        let two = Limits {
            message_instance_count: 2,
            dkim2_signature_count: 2,
            ..Limits::default()
        };
        let instances = header(&["3", "2", "1"], &[("1", "3")]);
        assert_eq!(
            limit_of(&instances, &two),
            Some(Limit::MessageInstanceCount)
        );
        let signatures = header(&["1"], &[("3", "1"), ("2", "1"), ("1", "1")]);
        assert_eq!(
            limit_of(&signatures, &two),
            Some(Limit::Dkim2SignatureCount)
        );
        let path = "rt=PGJAdm9pZC50ZXN0Pg==";
        let two_paths = signature("1", "1").replace(path, &format!("{path},PGNAdm9pZC50ZXN0Pg=="));
        let steps = "eyJiIjpbeyJjIjpbMSwxXX0seyJjIjpbMiwyXX0seyJjIjpbMywzXX1dfQ==";
        let cases = [
            (with_recipes("e30="), Limit::RecipeSize, 1),
            (with_recipes("eyJiIjpbW11dfQ=="), Limit::RecipeDepth, 2),
            (with_recipes(steps), Limit::RecipeStepCount, 2),
            (vec![instance("1"), two_paths], Limit::RtEntryCount, 1),
            (header(&["1"], &[("1", "1")]), Limit::AddressSize, 5),
        ];
        for (fields, limit, value) in cases {
            let limits = limited(limit, value);
            assert_eq!(limit_of(&fields, &limits), Some(limit), "{limit:?}");
        }
        let missing = header(&["1"], &[("1", "2")]);
        assert_eq!(limit_of(&missing, &Limits::default()), None);
    }

    /// DV2-081, SAF-002, DK2-013, ADR 0147: the signatures of all DKIM2-Signature fields count
    /// together, across the groups of each field. The limit comes after the checks of each field
    /// and before the numbering.
    #[test]
    fn dv2_081_the_limit_on_the_signatures_of_all_fields() {
        let sets = "one:rsa-sha256:AAAA,two:ed25519-sha256:AAAA|three:unknown:AAAA";
        let three = signature("2", "1").replace("one:rsa-sha256:AAAA", sets);
        let fields = [three.clone(), signature("1", "1"), instance("1")];
        let four = limited(Limit::Dkim2SigSetCount, 4);
        assert!(outcome(&fields, &four).0.is_ok());
        let limits = limited(Limit::Dkim2SigSetCount, 3);
        let limit = Err(Invalid::Limit(CountLimit::SigSets));
        assert_eq!(outcome(&fields, &limits), (limit.clone(), None));
        assert_eq!(limit_of(&fields, &limits), Some(Limit::Dkim2SigSetCount));
        let text = String::from("more than 3 signatures in the DKIM2-Signature fields");
        assert_eq!(texts(&fields, &limits), (text, None));
        let gap = [three.clone(), three.clone(), instance("1")];
        assert_eq!(outcome(&gap, &limits), (limit, None));
        let broken = [three, signature("1", "x"), instance("1")];
        let text = String::from("DKIM2-Signature i=1 syntax error");
        assert_eq!(texts(&broken, &limits).0, text);
    }

    /// DK2-003, draft-12 §9.1, RFC 5322 §3.6: fields out of order pass, and the fields say so.
    #[test]
    fn dv2_008_fields_out_of_order() {
        let fields = valid(&header(&["1", "3", "2"], &[("1", "3"), ("2", "3")]));
        assert!(!fields.instances_in_order && !fields.signatures_in_order);
        assert_eq!(fields.signature_order, [0, 1]);
        assert_eq!(fields.instance_order, [0, 2, 1]);
        let fields = valid(&header(&["1"], &[("2", "1"), ("3", "1"), ("1", "1")]));
        assert_eq!(fields.signature_order, [2, 0, 1]);
    }

    /// DV2-009, DK2-007, ADR 0120, draft-12 §13: no rule of the fields forbids a null body recipe.
    #[test]
    fn dv2_009_null_body_recipes() {
        valid(&[null_instance("2"), null_instance("1"), signature("1", "2")]);
    }

    /// SAF-002, DK2-013, ADR 0117, draft-12 §14.2: a count limit gives the value the caller set,
    /// a field with no digits is named by its place among the fields of its kind, and a fault
    /// with a draft string takes it as its text.
    #[test]
    fn dv2_050_the_text() {
        let two = Limits {
            message_instance_count: 2,
            dkim2_signature_count: 2,
            ..Limits::default()
        };
        let instances = header(&["3", "2", "1"], &[("1", "3")]);
        let text = String::from("more than 2 Message-Instance fields");
        assert_eq!(texts(&instances, &two), (text, None));
        let signatures = header(&["1"], &[("3", "1"), ("2", "1"), ("1", "1")]);
        let text = String::from("more than 2 DKIM2-Signature fields");
        assert_eq!(texts(&signatures, &two), (text, None));
        let mut fields = header(&["1"], &[("1", "1")]);
        fields.insert(1, instance("1").replace("m=1; ", ""));
        let text = String::from("Message-Instance field 2 from the top tag=m missing");
        assert_eq!(texts(&fields, &Limits::default()), (text, None));
        let mut fields = header(&["1"], &[("1", "1")]);
        fields.push(signature("1", "1").replace("i=1; ", ""));
        let text = String::from("DKIM2-Signature field 2 from the top tag=i missing");
        assert_eq!(texts(&fields, &Limits::default()), (text, None));
        let gap = header(&["1", "3", "5"], &[("1", "1")]);
        let (text, draft) = texts(&gap, &Limits::default());
        assert_eq!(text, "Message-Instance m=2 missing");
        assert_eq!(draft, Some(format!("PERMERROR: {text}")));
    }
}
