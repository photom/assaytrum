//! The raw header section that fields from a milter build, one field at a
//! time (HDR-005, STR-008,
//! [Header section](https://github.com/photom/assaytrum/blob/main/docs/reference/design/header-section.md#fields-from-a-milter)).

#![cfg_attr(
    not(test),
    expect(dead_code, reason = "the check takes fields from a milter next")
)]

use crate::{FieldForm, LeadingSpace, LineBreak};

/// The raw header section that the fields so far build, and how many of them
/// got one SP after the colon that the form says the receiving side removed.
#[derive(Debug)]
pub(crate) struct Rebuilt {
    raw: Vec<u8>,
    assumed: u64,
}

impl Rebuilt {
    /// No field yet.
    pub(crate) fn new() -> Rebuilt {
        Rebuilt {
            raw: Vec::new(),
            assumed: 0,
        }
    }

    /// Adds the field `name` with `value` in the form `form`. The raw bytes
    /// keep one octet more than `section_size`, the limit
    /// `header_section_size`, so the splitter stops at that limit and no cut
    /// field reads as a whole one (SAF-002). The value goes in as given in the
    /// CRLF form: the milter passes each field apart, so its value holds a
    /// CRLF only before WSP.
    pub(crate) fn add(&mut self, name: &[u8], value: &[u8], form: FieldForm, section_size: usize) {
        let room = section_size
            .saturating_add(1)
            .saturating_sub(self.raw.len());
        let mut field = Vec::with_capacity(name.len() + value.len() + 4);
        field.extend_from_slice(name);
        field.push(b':');
        if form.leading_space == LeadingSpace::Removed {
            field.push(b' ');
            // Only a field whose SP the raw bytes keep counts.
            if field.len() <= room {
                self.assumed += 1;
            }
        }
        match form.folds {
            LineBreak::Crlf => field.extend_from_slice(value),
            LineBreak::Lf => push_lf_value(value, &mut field),
        }
        field.extend_from_slice(b"\r\n");
        match field.get(..room) {
            Some(part) => self.raw.extend_from_slice(part),
            None => self.raw.extend_from_slice(&field),
        }
    }

    /// The raw header section.
    pub(crate) fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The raw header section, for the check to keep.
    pub(crate) fn into_raw(self) -> Vec<u8> {
        self.raw
    }

    /// The fields that got one SP after the colon.
    pub(crate) fn assumed(&self) -> u64 {
        self.assumed
    }
}

/// Appends `value`, whose folds are LF followed by WSP, to `out`, with CRLF
/// for each such LF. Any other CR or LF stays an octet (HDR-012).
fn push_lf_value(value: &[u8], out: &mut Vec<u8>) {
    let mut rest = value;
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'\n' && matches!(after.first(), Some(b' ' | b'\t')) {
            out.push(b'\r');
        }
        out.push(byte);
        rest = after;
    }
}

#[cfg(test)]
mod tests {
    use super::Rebuilt;
    use crate::header::section::split_within;
    use crate::{FieldForm, HeaderLimit, LeadingSpace, LineBreak};

    /// The raw bytes of one field rebuilt from `name` and `value` in `form`.
    fn rebuilt(name: &str, value: &[u8], form: FieldForm) -> Rebuilt {
        let mut rebuilt = Rebuilt::new();
        rebuilt.add(name.as_bytes(), value, form, usize::MAX);
        rebuilt
    }

    /// HDR-005, STR-008: in the LF form with the leading space removed, a fold
    /// becomes CRLF and one SP goes after the colon (FLD-060).
    #[test]
    fn fld_060_a_field_in_the_lf_form() {
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let field = rebuilt("Subject", b"This\n is a test", form);
        assert_eq!(field.raw(), b"Subject: This\r\n is a test\r\n");
        assert_eq!(field.assumed(), 1);
    }

    /// HDR-005, STR-008: a value that kept its leading space gets nothing
    /// added (FLD-061).
    #[test]
    fn fld_061_an_unmodified_value() {
        let field = rebuilt("From", b"x@void.test", FieldForm::default());
        assert_eq!(field.raw(), b"From:x@void.test\r\n");
        assert_eq!(field.assumed(), 0);
    }

    /// HDR-012, STR-008: a bare CR in the value stays an octet (FLD-062).
    #[test]
    fn fld_062_a_bare_cr_stays() {
        let field = rebuilt("Subject", b"A\rB", FieldForm::default());
        assert_eq!(field.raw(), b"Subject:A\rB\r\n");
        // An LF with no WSP after it is no fold in the LF form either.
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Kept,
        };
        assert_eq!(rebuilt("A", b"1\n2", form).raw(), b"A:1\n2\r\n");
    }

    /// SAF-002: the rebuild keeps one octet past `header_section_size`, so
    /// the splitter stops at that limit (FLD-063).
    #[test]
    fn fld_063_the_rebuild_keeps_one_octet_past_the_limit() {
        let mut rebuilt = Rebuilt::new();
        let form = FieldForm::default();
        rebuilt.add(b"A", b" 1", form, 7);
        rebuilt.add(b"B", b" 2", form, 7);
        assert_eq!(rebuilt.raw(), b"A: 1\r\nB:");
        let limits = crate::Limits {
            header_section_size: 7,
            ..crate::Limits::default()
        };
        let (_, stopped) = split_within(rebuilt.raw(), &limits);
        assert_eq!(stopped, Some(HeaderLimit::HeaderSectionSize));
        // A field whose SP the cut drops counts no assumption.
        let removed = FieldForm {
            folds: LineBreak::Crlf,
            leading_space: LeadingSpace::Removed,
        };
        let mut cut = Rebuilt::new();
        cut.add(b"Subject", b"Hi", removed, 3);
        assert_eq!((cut.raw(), cut.assumed()), (&b"Subj"[..], 0));
    }
}
