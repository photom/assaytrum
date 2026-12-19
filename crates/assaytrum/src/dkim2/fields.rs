//! The Message-Instance and DKIM2-Signature fields (draft-09 §9, §10): their tag lists, the
//! tags each one defines, and what makes one field invalid, with the string that draft-09
//! §14.2 gives for it.

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the DKIM2 evaluation comes later")
)]

pub(crate) mod instance;
pub(crate) mod set;
pub(crate) mod signature;

use core::ops::Range;

use crate::tags::TagList;
use crate::tags::number::{Digits, Number, decimal};

/// A decimal value with the range of its digits in the field (HDR-013).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Decimal {
    /// The digits, as a range of the field.
    pub(crate) written: Range<usize>,
    /// The value.
    pub(crate) value: Number,
}

impl Decimal {
    /// The digits as `field`, the value of the field that holds them, writes them.
    pub(crate) fn digits<'a>(&self, field: &'a [u8]) -> Option<&'a str> {
        core::str::from_utf8(field.get(self.written.clone())?).ok()
    }
}

/// `value`, a limit, as a count of octets or fields, which a 16-bit platform may not hold whole.
pub(crate) fn size(value: u32) -> usize {
    match usize::try_from(value) {
        Ok(size) => size,
        Err(_) => usize::MAX,
    }
}

/// The first tag name of `list` that holds an ASCII uppercase letter, as its range in `field`.
/// draft-09 §9 and §10 require lowercase names (ADR 0079).
fn uppercase_name(field: &[u8], list: &TagList) -> Option<Range<usize>> {
    for tag in list.tags() {
        let Some(name) = field.get(tag.name.clone()) else {
            continue;
        };
        for octet in name {
            if octet.is_ascii_uppercase() {
                return Some(tag.name.clone());
            }
        }
    }
    None
}

/// The string of draft-09 §14.2, `PERMERROR: <label>=<digits> <problem>`, with the digits of
/// `number` in `field`, or `None` when the field has no digits to name it by (ADR 0080).
fn permerror(
    field: &[u8],
    label: &str,
    number: Option<Range<usize>>,
    problem: &str,
) -> Option<String> {
    let digits = field.get(number?)?;
    // The range holds digits alone, which are ASCII.
    let digits = core::str::from_utf8(digits).ok()?;
    Some(format!("PERMERROR: {label}={digits} {problem}"))
}

/// The text of a field that failed its checks, `PERMERROR: <field> <problem>` (ADR 0093): the
/// string of `permerror` for a field with digits, or, for a field with none, the field named
/// by `place`, its kind and its place among the fields of that kind from the top of the header
/// section.
fn own_text(
    field: &[u8],
    (label, number): (&str, Option<Range<usize>>),
    (kind, place): (&str, usize),
    problem: &str,
) -> Option<String> {
    match number {
        Some(_) => permerror(field, label, number, problem),
        None => Some(format!(
            "PERMERROR: {kind} field {place} from the top {problem}"
        )),
    }
}

/// The digits of the tag `name` in `list`, as their range in `field`, when its value is
/// `1*DIGIT`: the number that a string of draft-09 §14.2 names the field by (ADR 0080).
pub(crate) fn number(field: &[u8], list: &TagList, name: &[u8]) -> Option<Range<usize>> {
    for tag in list.tags() {
        if field.get(tag.name.clone()) != Some(name) {
            continue;
        }
        let value = field.get(tag.value.clone())?;
        return match decimal(value, Digits::Dkim2) {
            Ok(_) => Some(tag.value.clone()),
            Err(_) => None,
        };
    }
    None
}
