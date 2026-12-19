//! The `header.d` and `header.i` properties of a DKIM2 result (authres-02 §3.2, AR-004,
//! ADR 0099).
#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

use core::ops::Range;

use super::fields::set::{Invalid, SIGNATURE};
use super::fields::{number, size};
use crate::address::dkim::dkim2_domain;
use crate::header::section::{HeaderSection, LineKind};
use crate::tags::number::{Digits, Number, decimal};
use crate::tags::{Grammar, TagList};
use crate::{Data, Limits, Parties};

/// What the tag list of one DKIM2-Signature field gives, each value only where it keeps its
/// rule (ADR 0099).
struct Named<'a> {
    /// The field value, after the colon.
    field: &'a [u8],
    /// The `i=` digits, as a range of the field.
    sequence: Option<Range<usize>>,
    /// The value of `m=`.
    instance: Option<Number>,
    /// The `d=` name as written, as a range of the field.
    domain: Option<Range<usize>>,
}

/// `header.d`: the `d=` as written of the one DKIM2-Signature field of `section`, which splits
/// `raw`, whose `i=` has the value 1, read with `limits` as far as its tag list (ADR 0099).
pub(crate) fn header_d(raw: &[u8], section: &HeaderSection, limits: &Limits) -> Option<Data> {
    let mut first = None;
    for named in named(raw, section, limits) {
        if value(named.field, named.sequence.clone()) != Some(Number::Finite(1)) {
            continue;
        }
        // ADR 0099: of two fields whose `i=` is 1, neither gives `header.d`.
        if first.is_some() {
            return None;
        }
        first = Some(named);
    }
    let named = first?;
    Some(sender(named.field.get(named.domain?)?))
}

/// `header.i` for `invalid`, the failure of the DKIM2 fields of `section`, which splits `raw`,
/// read with `limits`: the `i=` of the one signature that the failure names, as the draft
/// string names it (ADR 0080, ADR 0099).
pub(crate) fn header_i(
    raw: &[u8],
    section: &HeaderSection,
    limits: &Limits,
    invalid: &Invalid,
) -> Option<Data> {
    let instance = match invalid {
        Invalid::Signature { value, invalid, .. } => {
            let field = raw.get(value.clone())?;
            return Some(sender(field.get(invalid.number.clone()?)?));
        }
        Invalid::SignatureDuplicated(sequence) => {
            return Some(sender(sequence.to_string().as_bytes()));
        }
        Invalid::Instance {
            value: range,
            invalid,
            ..
        } => value(raw.get(range.clone())?, invalid.number.clone())?,
        Invalid::InstanceMissing(instance)
        | Invalid::InstanceDuplicated(instance)
        | Invalid::NullRecipe(instance) => Number::Finite(*instance),
        Invalid::Limit(_) | Invalid::SignatureMissing(_) | Invalid::NotSigned(_) => return None,
    };
    // ADR 0099: two `m=` values too large to hold compare equal, so such a value names none.
    if instance == Number::Infinite {
        return None;
    }
    let mut naming = None;
    for named in named(raw, section, limits) {
        if named.instance != Some(instance) {
            continue;
        }
        // ADR 0099: an instance that two signatures name names neither.
        if naming.is_some() {
            return None;
        }
        naming = Some(named);
    }
    let named = naming?;
    Some(sender(named.field.get(named.sequence?)?))
}

/// The DKIM2-Signature fields of `section`, which splits `raw`, as `fields::set::read` picks
/// them, each read as far as its tag list. None past `dkim2_signature_count` (SAF-002).
fn named<'a>(raw: &'a [u8], section: &HeaderSection, limits: &Limits) -> Vec<Named<'a>> {
    let mut fields = Vec::new();
    for line in &section.lines {
        let LineKind::Field { value, .. } = &line.kind else {
            continue;
        };
        if !line.has_name(raw, SIGNATURE) {
            continue;
        }
        if let Some(field) = raw.get(value.clone()) {
            fields.push(field);
        }
    }
    let mut named = Vec::new();
    if fields.len() > size(limits.dkim2_signature_count) {
        return named;
    }
    for field in fields {
        // ADR 0099: a field whose tag list doesn't parse gives no value.
        let Ok(list) = TagList::parse(field, Grammar::Dkim2) else {
            continue;
        };
        named.push(Named {
            field,
            sequence: number(field, &list, b"i"),
            instance: value(field, number(field, &list, b"m")),
            domain: domain(field, &list),
        });
    }
    named
}

/// The value of the digits at `digits` in `field`.
fn value(field: &[u8], digits: Option<Range<usize>>) -> Option<Number> {
    decimal(field.get(digits?)?, Digits::Dkim2).ok()
}

/// The name that `d=` writes in `field`, as a range of the field, when it keeps its rule
/// (draft-09 §10.7).
fn domain(field: &[u8], list: &TagList) -> Option<Range<usize>> {
    for tag in list.tags() {
        if field.get(tag.name.clone()) != Some(b"d") {
            continue;
        }
        let name = dkim2_domain(field.get(tag.value.clone())?).ok()?;
        let start = tag.value.start;
        return Some(start + name.written.start..start + name.written.end);
    }
    None
}

/// `bytes`, from the message, as a data value.
fn sender(bytes: &[u8]) -> Data {
    Data {
        bytes: bytes.to_vec(),
        from: Parties {
            caller: false,
            dns: false,
            sender: true,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::{header_d, header_i};
    use crate::dkim2::fields::set::read;
    use crate::dkim2::fields::set::tests::{header, instance, null_instance, section, signature};
    use crate::header::section::split;
    use crate::{Data, Limits};

    /// The bytes of `data`, which the sender controls alone.
    fn sent(data: Option<Data>) -> Option<String> {
        let data = data?;
        assert!(data.from.sender && !data.from.caller && !data.from.dns);
        Some(String::from_utf8(data.bytes).unwrap())
    }

    /// `header.d` for a header section with `fields`, read with `limits`.
    fn d_of(fields: &[String], limits: &Limits) -> Option<String> {
        let raw = section(fields);
        sent(header_d(raw.as_bytes(), &split(raw.as_bytes()), limits))
    }

    /// `header.i` for a header section with `fields`, whose DKIM2 fields must be invalid with
    /// `limits`.
    fn i_of(fields: &[String], limits: &Limits) -> Option<String> {
        let raw = section(fields);
        let section = split(raw.as_bytes());
        let invalid = read(raw.as_bytes(), &section, limits).unwrap_err();
        sent(header_i(raw.as_bytes(), &section, limits, &invalid))
    }

    /// DV2-056, AR-004, ADR 0099, authres-02 §3.2.1: the `d=` of the one field with `i=1`, even
    /// when the field fails elsewhere.
    #[test]
    fn dv2_056_header_d() {
        let limits = Limits::default();
        let path = "rt=PGJAdm9pZC50ZXN0Pg==";
        let broken = signature("1", "1").replace(path, &format!("{path},!"));
        let cases = [
            (header(&["1"], &[("1", "1")]), Some("void.test")),
            (vec![instance("1"), broken], Some("void.test")),
            (header(&["1"], &[("01", "1")]), Some("void.test")),
            (header(&["1"], &[("2", "1")]), None),
            (header(&["1"], &[("1", "1"), ("1", "1")]), None),
        ];
        for (fields, expected) in cases {
            assert_eq!(d_of(&fields, &limits).as_deref(), expected, "{fields:?}");
        }
        let hyphen = signature("1", "1").replace("d=void.test", "d=-void.test");
        assert_eq!(d_of(&[instance("1"), hyphen], &limits), None);
        let one = Limits {
            dkim2_signature_count: 1,
            ..Limits::default()
        };
        let past = header(&["2", "1"], &[("2", "2"), ("1", "1")]);
        assert_eq!(d_of(&past, &one), None);
    }

    /// DV2-057, AR-004, ADR 0099, ADR 0080, authres-02 §3.2.2: the `i=` of the one signature
    /// that a failure names.
    #[test]
    fn dv2_057_header_i() {
        let limits = Limits::default();
        let path = "rt=PGJAdm9pZC50ZXN0Pg==";
        let broken = signature("2", "2").replace(path, &format!("{path},!"));
        let below = [instance("2"), instance("1"), signature("1", "1")];
        let mut fields = below.to_vec();
        fields.push(broken.clone());
        assert_eq!(i_of(&fields, &limits).as_deref(), Some("2"));
        let mut fields = below.to_vec();
        fields.push(broken.replace("i=2", "i=x"));
        assert_eq!(i_of(&fields, &limits), None);
        let twice = header(&["1"], &[("1", "2"), ("2", "2")]);
        assert_eq!(i_of(&twice, &limits), None);
        let once = header(&["1"], &[("1", "1"), ("2", "2")]);
        assert_eq!(i_of(&once, &limits).as_deref(), Some("2"));
        let signed = [signature("2", "2"), signature("1", "1")];
        let hashless = instance("2").replace("sha256:AAAA:BBBB", "x");
        let instances = [
            vec![hashless, instance("1")],
            vec![instance("2"), instance("2"), instance("1")],
            vec![null_instance("2"), instance("1")],
        ];
        for mut fields in instances {
            fields.extend_from_slice(&signed);
            assert_eq!(i_of(&fields, &limits).as_deref(), Some("2"), "{fields:?}");
        }
        let huge = instance("99999999999999999999").replace("sha256:AAAA:BBBB", "x");
        let other = signature("1", "88888888888888888888");
        assert_eq!(i_of(&[huge, other], &limits), None);
        let duplicated = header(&["1"], &[("1", "1"), ("1", "1")]);
        assert_eq!(i_of(&duplicated, &limits).as_deref(), Some("1"));
        let two = Limits {
            message_instance_count: 2,
            dkim2_signature_count: 2,
            ..Limits::default()
        };
        let instances = header(&["3", "2", "1"], &[("1", "3")]);
        assert_eq!(i_of(&instances, &two), None);
        let signatures = header(&["1"], &[("3", "1"), ("2", "1"), ("1", "1")]);
        assert_eq!(i_of(&signatures, &two), None);
    }
}
