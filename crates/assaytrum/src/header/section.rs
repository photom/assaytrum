//! The header section splitter: the lines of a raw header section, each a
//! header field or a malformed line, as byte ranges into the raw bytes
//! (HDR-001, PAR-002).

use crate::limits::as_size;
use crate::{HeaderLimit, Limits};
use core::ops::Range;

/// A raw header section, split into lines (HDR-001). Only [`split`] and
/// [`split_within`] build one. Nothing changes or copies it afterwards: the
/// check keeps it once and lends it to each call that reads it (ADR 0101).
#[derive(Debug)]
pub(crate) struct HeaderSection {
    /// The header fields and malformed lines, in message order.
    lines: Vec<HeaderLine>,
}

impl HeaderSection {
    /// The header fields and malformed lines, in message order.
    pub(crate) fn lines(&self) -> &[HeaderLine] {
        &self.lines
    }
}

/// One line of a header section: a header field with its folded lines, or a
/// malformed line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeaderLine {
    /// What the line is.
    pub(crate) kind: LineKind,
    /// The raw bytes, from the first octet to the CRLF that ends the line,
    /// folds included (HDR-001).
    pub(crate) raw: Range<usize>,
    /// Whether a CRLF ends the line. Only a last line can end without one
    /// (HCN-008).
    pub(crate) line_ending: bool,
}

/// What a line of the header section is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LineKind {
    /// A header field: its name, and its value from the octet after the colon
    /// to the CRLF that ends the field (RFC 5322 §2.2).
    Field {
        name: Range<usize>,
        value: Range<usize>,
    },
    /// A line that isn't a header field, with the rule it breaks and the offset
    /// of the breaking octet, or of the line's end with no colon (PAR-001).
    Malformed(Malformed, usize),
}

/// The rule that a malformed line breaks (HDR-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Malformed {
    /// The line starts with no field name: an octet outside `ftext`, which is
    /// printable US-ASCII except the colon (RFC 5322 §3.6.8).
    FieldName,
    /// A field name with no colon after it (RFC 5322 §3.6.8, §4.5).
    Colon,
    /// A line that starts with WSP when no field is open to fold
    /// (RFC 5322 §2.2.3).
    NoField,
}

impl HeaderLine {
    /// Whether the line is a field named `name`, compared without regard to
    /// ASCII case (HDR-002).
    pub(crate) fn has_name(&self, input: &[u8], name: &str) -> bool {
        let LineKind::Field { name: range, .. } = &self.kind else {
            return false;
        };
        match input.get(range.clone()) {
            Some(bytes) => bytes.eq_ignore_ascii_case(name.as_bytes()),
            None => false,
        }
    }
}

/// Splits `input` as [`split`] does, and stops at the first header limit of
/// `limits` that it reaches, which it gives (SAF-002). The splitter reads no
/// more of a line than the limits leave, so a hostile line costs no more
/// than the limits allow. A stopped section holds the lines before the one
/// that went over the limit, so a caller reads the limit before it reads the
/// section.
pub(crate) fn split_within(input: &[u8], limits: &Limits) -> (HeaderSection, Option<HeaderLimit>) {
    let bounds = Bounds {
        count: as_size(limits.header_field_count),
        field: as_size(limits.header_field_size),
        section: as_size(limits.header_section_size),
    };
    run(input, Some(&bounds))
}

/// Whether the first line of the header section `input` starts with a space or a tab, so that it
/// would become part of a field put above it (RFC 5322 §2.2.3, SGN-007, AR-007).
pub(crate) fn first_line_folded(input: &[u8]) -> bool {
    matches!(input.first(), Some(b' ' | b'\t'))
}

/// The header limits as sizes (SAF-002).
struct Bounds {
    /// `header_field_count`.
    count: usize,
    /// `header_field_size`.
    field: usize,
    /// `header_section_size`.
    section: usize,
}

/// The first header limit that `section`, read up to `end`, goes over: more
/// lines than the count, a last line longer than one field may be, or more
/// octets than the section may hold.
fn over(section: &HeaderSection, end: usize, bounds: &Bounds) -> Option<HeaderLimit> {
    if section.lines.len() > bounds.count {
        return Some(HeaderLimit::HeaderFieldCount);
    }
    if let Some(last) = section.lines.last()
        && last.raw.len() > bounds.field
    {
        return Some(HeaderLimit::HeaderFieldSize);
    }
    if end > bounds.section {
        return Some(HeaderLimit::HeaderSectionSize);
    }
    None
}

/// The part of `rest`, which starts at `start` in the input, that the limits
/// let the splitter read for one line: one octet more than a field or the
/// rest of the section may hold, so a line that reaches the end of it goes
/// over a limit.
fn budget<'a>(rest: &'a [u8], start: usize, bounds: &Bounds) -> &'a [u8] {
    let room = bounds.section.saturating_sub(start).min(bounds.field);
    match rest.get(..room.saturating_add(1)) {
        Some(part) => part,
        None => rest,
    }
}

/// Drops the last line of `section`, which went over a limit.
fn cut(section: &mut HeaderSection) {
    section.lines.pop();
}

/// Splits `input` into header fields and malformed lines, up to the first
/// empty line or the end of the input (HDR-001). A line ends at CRLF and
/// nowhere else, so a bare CR or LF is an octet of its line (HDR-012).
pub(crate) fn split(input: &[u8]) -> HeaderSection {
    run(input, None).0
}

/// Splits `input`, and stops after the line that goes over a limit of
/// `bounds`, when it gets some.
fn run(input: &[u8], bounds: Option<&Bounds>) -> (HeaderSection, Option<HeaderLimit>) {
    let mut section = HeaderSection { lines: Vec::new() };
    let mut start = 0;
    let mut rest = input;
    while let Some(&first) = rest.first() {
        if rest.starts_with(b"\r\n") {
            break;
        }
        let mut scan = rest;
        if let Some(bounds) = bounds {
            scan = budget(rest, start, bounds);
        }
        let length = line_length(scan);
        let Some((bytes, after)) = rest.split_at_checked(length) else {
            break;
        };
        let (content, line_ending) = match bytes.strip_suffix(b"\r\n") {
            Some(content) => (content, true),
            None => (bytes, false),
        };
        let end = start + bytes.len();
        let content_end = start + content.len();
        let wsp = matches!(first, b' ' | b'\t');
        let folded = wsp && fold(&mut section.lines, content_end, end, line_ending);
        if !folded {
            let kind = classify(content, start);
            let line = HeaderLine {
                kind,
                raw: start..end,
                line_ending,
            };
            section.lines.push(line);
        }
        if let Some(bounds) = bounds
            && let Some(limit) = over(&section, end, bounds)
        {
            cut(&mut section);
            return (section, Some(limit));
        }
        start = end;
        rest = after;
    }
    (section, None)
}

/// The length of the line that starts `bytes`, its CRLF included, or of all
/// of `bytes` when no CRLF ends the line. A bare CR or LF is an octet of the
/// line (HDR-012).
fn line_length(bytes: &[u8]) -> usize {
    let mut cr = false;
    for (index, byte) in bytes.iter().enumerate() {
        if *byte == b'\n' && cr {
            return index + 1;
        }
        cr = *byte == b'\r';
    }
    bytes.len()
}

/// Adds a line that starts with WSP to the field before it, and gives whether
/// a field was there to fold (RFC 5322 §2.2.3). The line's content ends at
/// `content_end`, and the line, its CRLF included, at `end`.
fn fold(lines: &mut [HeaderLine], content_end: usize, end: usize, line_ending: bool) -> bool {
    let Some(last) = lines.last_mut() else {
        return false;
    };
    let LineKind::Field { value, .. } = &mut last.kind else {
        return false;
    };
    value.end = content_end;
    last.raw.end = end;
    last.line_ending = line_ending;
    true
}

/// What a line that folds no field is: a header field, or a malformed line
/// with the rule it breaks (RFC 5322 §2.2, §3.6.8, §4.5). `content` is the
/// line without its CRLF, and starts at `start`.
fn classify(content: &[u8], start: usize) -> LineKind {
    if let Some(b' ' | b'\t') = content.first() {
        return LineKind::Malformed(Malformed::NoField, start);
    }
    let mut name = 0;
    let mut before_colon = false;
    for (index, byte) in content.iter().enumerate() {
        match *byte {
            b':' if name > 0 => {
                let value = start + index + 1..start + content.len();
                return LineKind::Field {
                    name: start..start + name,
                    value,
                };
            }
            33..=57 | 59..=126 if !before_colon => name += 1,
            b' ' | b'\t' if name > 0 => before_colon = true,
            _ if before_colon => return LineKind::Malformed(Malformed::Colon, start + index),
            _ => return LineKind::Malformed(Malformed::FieldName, start + index),
        }
    }
    LineKind::Malformed(Malformed::Colon, start + content.len())
}

#[cfg(test)]
mod tests {
    use super::Malformed::{Colon, FieldName, NoField};
    use super::{HeaderLimit, HeaderLine, LineKind, Malformed, Range, split, split_within};

    /// The raw bytes of `line`.
    fn raw<'a>(input: &'a [u8], line: &HeaderLine) -> &'a [u8] {
        &input[line.raw.clone()]
    }

    /// The name of the field `line`.
    fn name<'a>(input: &'a [u8], line: &HeaderLine) -> &'a [u8] {
        match &line.kind {
            LineKind::Field { name, .. } => &input[name.clone()],
            LineKind::Malformed(rule, at) => panic!("a malformed line: {rule:?} at {at}"),
        }
    }

    /// The value of the field `line`, unfolded: without the CRLF of each fold
    /// (RFC 5322 §2.2.3, HDR-003).
    fn value(input: &[u8], line: &HeaderLine) -> Vec<u8> {
        let LineKind::Field { value, .. } = &line.kind else {
            panic!("a malformed line: {line:?}");
        };
        // A field goes on only over lines that start with WSP, so every CRLF
        // inside its value is a fold.
        let mut rest = &input[value.clone()];
        let mut unfolded = Vec::with_capacity(rest.len());
        while let Some((&byte, after)) = rest.split_first() {
            if byte == b'\r'
                && let Some(folded) = after.strip_prefix(b"\n")
            {
                rest = folded;
                continue;
            }
            unfolded.push(byte);
            rest = after;
        }
        unfolded
    }

    #[test]
    fn fld_001_a_folded_field_unfolds() {
        let input = b"Subject: This\r\n is a test\r\n\r\n";
        let section = split(input);
        assert_eq!(section.lines.len(), 1);
        let line = &section.lines[0];
        assert_eq!(name(input, line), b"Subject");
        assert_eq!(value(input, line), b" This is a test");
        assert_eq!(raw(input, line), b"Subject: This\r\n is a test\r\n");
    }

    #[test]
    fn fld_002_the_first_empty_line_ends_the_header_section() {
        let input = b"A: 1\r\n\r\nB: 2\r\n";
        let section = split(input);
        assert_eq!(section.lines.len(), 1);
        assert_eq!(name(input, &section.lines[0]), b"A");
        assert_eq!(raw(input, &section.lines[0]), b"A: 1\r\n");
    }

    #[test]
    fn fld_003_names_compare_without_regard_to_case() {
        let input = b"SUBJect: AbC\r\n\r\n";
        let line = &split(input).lines[0];
        assert!(line.has_name(input, "subject"));
        assert_eq!(name(input, line), b"SUBJect");
    }

    #[test]
    fn fld_004_fields_keep_their_order() {
        let input = b"Received: <A>\r\nReceived: <B>\r\nReceived: <C>\r\n\r\n";
        let section = split(input);
        let expected: [&[u8]; 3] = [b" <A>", b" <B>", b" <C>"];
        assert_eq!(section.lines.len(), 3);
        for (line, expected) in section.lines.iter().zip(expected) {
            assert!(line.has_name(input, "received"));
            assert_eq!(value(input, line), expected);
        }
    }

    #[test]
    fn fld_005_and_006_a_header_section_can_end_with_the_input() {
        let input = b"A: 1\r\nB: 2\r\n";
        let section = split(input);
        assert_eq!(section.lines.len(), 2);
        assert_eq!(name(input, &section.lines[0]), b"A");
        assert_eq!(name(input, &section.lines[1]), b"B");
        assert!(section.lines[0].line_ending);
        assert!(section.lines[1].line_ending);
        // FLD-006: the last line ends with no CRLF.
        let input = b"A: 1\r\nB: 2";
        let section = split(input);
        assert_eq!(section.lines.len(), 2);
        assert_eq!(name(input, &section.lines[0]), b"A");
        assert_eq!(name(input, &section.lines[1]), b"B");
        assert_eq!(raw(input, &section.lines[1]), b"B: 2");
        assert!(section.lines[0].line_ending);
        assert!(!section.lines[1].line_ending);
    }

    #[test]
    fn fld_020_white_space_may_come_before_the_colon() {
        let input = b"From  : a@void.test\r\n\r\n";
        let line = &split(input).lines[0];
        assert_eq!(name(input, line), b"From");
        assert_eq!(value(input, line), b" a@void.test");
        assert_eq!(raw(input, line), b"From  : a@void.test\r\n");
    }

    #[test]
    fn fld_021_a_line_of_white_space_folds_too() {
        let input = b"To: a@void.test,\r\n  \r\n b@void.test\r\n\r\n";
        let section = split(input);
        assert_eq!(section.lines.len(), 1);
        let expected = b" a@void.test,   b@void.test";
        assert_eq!(value(input, &section.lines[0]), expected);
    }

    #[test]
    fn fld_040_a_value_can_hold_utf_8() {
        let input = b"Subject: caf\xc3\xa9\r\n\r\n";
        let line = &split(input).lines[0];
        assert_eq!(value(input, line), b" caf\xc3\xa9");
    }

    #[test]
    fn fld_041_to_043_053_054_lines_that_hold_no_field_are_malformed() {
        // The input, the malformed line, its rule, the offset of the octet that
        // breaks it, and the range of its raw bytes. A malformed line folds into
        // nothing (FLD-042).
        type Case = (&'static [u8], usize, Malformed, usize, Range<usize>);
        let cases: [Case; 5] = [
            (b"Subj\xc3\xa9ct: x\r\n\r\n", 0, FieldName, 4, 0..13),
            (b"A: 1\r\nnot a field\r\nB: 2\r\n\r\n", 1, Colon, 10, 6..19),
            (b" A: 1\r\nB: 2\r\n\r\n", 0, NoField, 0, 0..7),
            (b"A: 1\r\n\nB: 2\r\n\r\n", 1, FieldName, 6, 6..13),
            (b"Fr\rom: a@void.test\r\n\r\n", 0, FieldName, 2, 0..20),
        ];
        for (input, index, rule, at, expected) in cases {
            let line = &split(input).lines[index];
            assert_eq!(line.kind, LineKind::Malformed(rule, at));
            assert_eq!(line.raw, expected);
        }
    }

    #[test]
    fn fld_052_to_054_a_bare_cr_or_lf_is_an_octet_of_its_line() {
        let input = b"A: 1\nB: 2\r\n\r\n";
        let section = split(input);
        assert_eq!(section.lines.len(), 1);
        assert_eq!(name(input, &section.lines[0]), b"A");
        assert_eq!(value(input, &section.lines[0]), b" 1\nB: 2");
        let cases: [(&[u8], usize); 3] = [
            (input, 4),
            (b"A: 1\r\n\nB: 2\r\n\r\n", 6),
            (b"Fr\rom: a@void.test\r\n\r\n", 2),
        ];
        for (input, offset) in cases {
            let section = split(input);
            assert_eq!(super::super::steps::bare_offsets(input, &section), [offset]);
        }
    }

    #[test]
    fn fld_080_the_raw_lines_join_to_the_header_section() {
        // A xorshift generator gives the same inputs on every run. Odd rounds
        // draw from every octet, even rounds from the octets that change how a
        // line splits.
        let alphabet = b"A: \t\r\n\xc3x";
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        for round in 0..2_000_usize {
            let long = round % 199 == 0;
            let length = if long { 65_536 } else { round % 300 };
            let every_octet = round % 2 == 1;
            let mut input = Vec::with_capacity(length);
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let octet = state.to_le_bytes()[0];
                let drawn = alphabet[usize::from(octet % 8)];
                input.push([drawn, octet][usize::from(every_octet)]);
            }
            let section = split(&input);
            let mut joined = Vec::with_capacity(input.len());
            for line in &section.lines {
                joined.extend_from_slice(raw(&input, line));
            }
            // The header section ends at the first empty line or at the end
            // of the input.
            assert!(input.starts_with(&joined));
            let rest = &input[joined.len()..];
            assert!(rest.is_empty() || rest.starts_with(b"\r\n"));
        }
    }

    /// SAF-004, TST-008: the splitter allocates the list of lines and nothing
    /// else, however many fields or folds the header section has (FLD-082).
    #[test]
    fn fld_082_the_splitter_allocates_only_the_list_of_lines() {
        let fields = "A: 1\r\n".repeat(10_000);
        let before = assaytrum_test_alloc::allocations();
        let section = split(fields.as_bytes());
        let made = assaytrum_test_alloc::allocations() - before;
        assert_eq!(section.lines().len(), 10_000);
        assert!(made <= 20, "{made} allocations");

        let folds = "A: 1\r\n".to_owned() + &" 2\r\n".repeat(10_000);
        let before = assaytrum_test_alloc::allocations();
        let section = split(folds.as_bytes());
        let made = assaytrum_test_alloc::allocations() - before;
        assert_eq!(section.lines().len(), 1);
        assert_eq!(made, 1);
    }

    /// SAF-002: each header limit stops the splitter, and the splitter names
    /// it (the splitter part of FLD-056).
    #[test]
    fn fld_056_each_header_limit_stops_the_splitter() {
        let from = "From: a@void.test\r\n";
        let count = format!("{from}A: 1\r\nB: 2\r\n\r\n");
        let long = format!("{from}Subject: {}\r\n\r\n", "a".repeat(89));
        let sixty = format!("X: {}\r\n", "a".repeat(55));
        let size = format!("{from}{sixty}{sixty}\r\n");
        let limits = crate::Limits {
            header_field_count: 2,
            ..crate::Limits::default()
        };
        let (_, stopped) = split_within(count.as_bytes(), &limits);
        assert_eq!(stopped, Some(HeaderLimit::HeaderFieldCount));
        let limits = crate::Limits {
            header_field_size: 64,
            ..crate::Limits::default()
        };
        let (_, stopped) = split_within(long.as_bytes(), &limits);
        assert_eq!(stopped, Some(HeaderLimit::HeaderFieldSize));
        let limits = crate::Limits {
            header_section_size: 128,
            header_field_size: 128,
            ..crate::Limits::default()
        };
        let (_, stopped) = split_within(size.as_bytes(), &limits);
        assert_eq!(stopped, Some(HeaderLimit::HeaderSectionSize));
        let (section, stopped) = split_within(count.as_bytes(), &crate::Limits::default());
        assert_eq!((section.lines.len(), stopped), (3, None));
    }

    /// SAF-002: a stopped section holds the lines before the one that went
    /// over the limit, and a section at a limit isn't over it.
    #[test]
    fn fld_056_the_splitter_stops_before_the_line_over_the_limit() {
        let input = "From: a@void.test\r\nA: 1\r\nB: 2\r\n\r\n";
        let at_count = crate::Limits {
            header_field_count: 3,
            ..crate::Limits::default()
        };
        assert_eq!(split_within(input.as_bytes(), &at_count).1, None);
        let over_count = crate::Limits {
            header_field_count: 2,
            ..crate::Limits::default()
        };
        let (section, _) = split_within(input.as_bytes(), &over_count);
        assert_eq!(section.lines.len(), 2);
        // The From field takes 19 octets, the next two 6 each.
        let at_size = crate::Limits {
            header_field_size: 19,
            header_section_size: 31,
            ..crate::Limits::default()
        };
        assert_eq!(split_within(input.as_bytes(), &at_size).1, None);
        let over_size = crate::Limits {
            header_field_size: 18,
            ..crate::Limits::default()
        };
        let (section, stopped) = split_within(input.as_bytes(), &over_size);
        assert_eq!(
            (section.lines.len(), stopped),
            (0, Some(HeaderLimit::HeaderFieldSize))
        );
        // A hostile line of bare LF: the splitter reads one octet past the
        // limit and keeps no offset of the line it drops.
        let hostile = format!("X: {}", "\n".repeat(100_000));
        let small = crate::Limits {
            header_field_size: 64,
            ..crate::Limits::default()
        };
        let (section, stopped) = split_within(hostile.as_bytes(), &small);
        assert_eq!(stopped, Some(HeaderLimit::HeaderFieldSize));
        assert!(section.lines.is_empty());
        // A kept line before the cut one: the bare LF of the cut line isn't
        // among the offsets.
        let input = format!("A: 1\r\nB: 2\n{}\r\n", "x".repeat(100));
        let (section, stopped) = split_within(input.as_bytes(), &small);
        assert_eq!(stopped, Some(HeaderLimit::HeaderFieldSize));
        assert_eq!(section.lines.len(), 1);
        let bare = super::super::steps::bare_offsets(input.as_bytes(), &section);
        assert!(bare.is_empty(), "{bare:?}");
    }
}
