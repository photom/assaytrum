//! The steps of the header section in its slot `[8]`
//! ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#header-section)).

use super::section::{HeaderSection, LineKind};
use crate::trace::codes::{CodeEntry, ParamType, Text};
use crate::trace::recorder::{Code, Recorder};
use crate::trace::writer::Step;
use crate::{
    Data, EventKind, FieldForm, HeaderLimit, LeadingSpace, LineBreak, Parties, Place, Value,
};

/// The slot of the header section under the root ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#slots-under-the-root)).
pub(crate) const SLOT: u64 = 8;

/// `header.bare_cr_lf`, child 1 of `header.section` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#header-section)).
const BARE_CR_LF: u64 = 1;

/// `header.no_line_ending`, child 2 of `header.section` ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#header-section)).
const NO_LINE_ENDING: u64 = 2;

/// `header.rebuilt`, child 3 of `header.section` when the fields came one at
/// a time ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#header-section)).
const REBUILT: u64 = 3;

/// The base of `header.malformed`, child 3 + j of `header.section` for the
/// j-th malformed line, counted from 1 ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#header-section)).
const MALFORMED_BASE: u64 = 3;

/// The cites of `header.section`, `header.no_line_ending` and
/// `header.malformed`.
const LINE_CITES: &[&str] = &["RFC 5322 §2.2"];

/// The cites of `header.bare_cr_lf` in a check.
const BARE_CITES: &[&str] = &["RFC 5322 §2.2", "RFC 5321 §2.3.8"];

/// The cites of `header.bare_cr_lf` in a call that runs DKIM signing, which signs the message as
/// the verifier will receive it (RFC 6376 §5.3).
const DKIM_BARE_CITES: &[&str] = &["RFC 5322 §2.2", "RFC 5321 §2.3.8", "RFC 6376 §5.3"];

/// The cites of `header.bare_cr_lf` in a call that runs DKIM2 signing, whose message has CRLF
/// between its lines (draft-12 §17).
const DKIM2_BARE_CITES: &[&str] = &[
    "RFC 5322 §2.2",
    "RFC 5321 §2.3.8",
    "draft-ietf-dkim-dkim2-spec-12 §17",
];

/// The cites of `header.bare_cr_lf` in a call that runs both kinds of signing.
const BOTH_BARE_CITES: &[&str] = &[
    "RFC 5322 §2.2",
    "RFC 5321 §2.3.8",
    "RFC 6376 §5.3",
    "draft-ietf-dkim-dkim2-spec-12 §17",
];

/// What reads the header section in the call, which picks the cites of `header.bare_cr_lf`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#headerbare_cr_lf)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reader {
    /// A check.
    Check,
    /// DKIM signing alone.
    DkimSigning,
    /// DKIM2 signing alone.
    Dkim2Signing,
    /// DKIM signing beside DKIM2 signing.
    BothSignings,
}

/// The parties of the header section: the sender (TRC-013).
const FROM_SENDER: Parties = Parties {
    caller: false,
    dns: false,
    sender: true,
};

/// A code of the header area
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#header-section)).
pub(crate) enum HeaderCode {
    /// `header.section`: the header section, split or stopped at a limit.
    Section,
    /// `header.bare_cr_lf`: bare CR and LF octets.
    BareCrLf,
    /// `header.no_line_ending`: the last line has no line ending.
    NoLineEnding,
    /// `header.malformed`: a line that isn't a header field.
    Malformed,
    /// `header.rebuilt`: the fields came from a milter, one at a time.
    Rebuilt,
}

/// The entries of the `header` codes, in the order of the page.
pub(crate) const HEADER_CODES: &[CodeEntry] = &[
    CodeEntry {
        code: "header.section",
        params: &[
            ("input", ParamType::Keyword),
            ("fields", ParamType::Count),
            ("malformed", ParamType::Count),
            ("limit", ParamType::Keyword),
        ],
    },
    CodeEntry {
        code: "header.bare_cr_lf",
        params: &[
            ("cr", ParamType::Count),
            ("lf", ParamType::Count),
            ("places", ParamType::List(&ParamType::Place)),
            ("cut_short", ParamType::Boolean),
        ],
    },
    CodeEntry {
        code: "header.no_line_ending",
        params: &[("line", ParamType::Count)],
    },
    CodeEntry {
        code: "header.rebuilt",
        params: &[
            ("folds", ParamType::Keyword),
            ("leading_space", ParamType::Keyword),
            ("assumed", ParamType::Count),
        ],
    },
    CodeEntry {
        code: "header.malformed",
        params: &[("raw", ParamType::Data), ("line", ParamType::Count)],
    },
];

/// The English texts of the `header` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const HEADER_TEXTS: &[Text] = &[
    Text("header.section", &[("outcome", "split")], "The header section was split. Header fields: {fields}, malformed lines: {malformed}."),
    Text("header.section", &[], "The header section reached the limit {limit}."),
    Text("header.bare_cr_lf", &[], "The header section holds bare CR and LF octets, which stay part of their lines. CR: {cr}, LF: {lf}."),
    Text("header.no_line_ending", &[], "Line {line}, the last of the header section, has no line ending. Canonicalization ends it with CRLF."),
    Text("header.rebuilt", &[], "The fields were rebuilt from their names and values. Fields that got one space after the colon: {assumed}."),
    Text("header.malformed", &[], "Line {line} isn't a header field: {raw}"),
];

impl Code for HeaderCode {
    fn text(&self) -> &'static str {
        match self {
            HeaderCode::Section => "header.section",
            HeaderCode::BareCrLf => "header.bare_cr_lf",
            HeaderCode::NoLineEnding => "header.no_line_ending",
            HeaderCode::Malformed => "header.malformed",
            HeaderCode::Rebuilt => "header.rebuilt",
        }
    }
}

/// The call that gave the header section.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Given {
    /// `whole_message`.
    WholeMessage,
    /// `header_section`.
    HeaderSection,
    /// `header_field`, one field at a time, in this form, with the fields that
    /// got one SP after the colon (STR-008).
    HeaderField { form: FieldForm, assumed: u64 },
}

/// Records the steps of the header section that `section` splits `input`
/// into, as `given` gave it to `reader`, with the limit that stopped the
/// splitter, if one did, and at most `place_count` places of bare CR and LF.
/// A line is a line of RFC 5322 §2.2, which a CRLF ends, counted from 1.
pub(crate) fn record(
    recorder: &mut Recorder,
    (input, section): (&[u8], &HeaderSection),
    (given, reader): (Given, Reader),
    limit: Option<HeaderLimit>,
    place_count: usize,
) {
    if !recorder.records() {
        return;
    }
    let mut fields = 0;
    let mut malformed = Vec::new();
    for line in section.lines() {
        match line.kind {
            LineKind::Field { .. } => fields += 1,
            LineKind::Malformed(..) => malformed.push(line),
        }
    }
    let input_keyword = match given {
        Given::WholeMessage => "whole_message",
        Given::HeaderSection => "header_section",
        Given::HeaderField { .. } => "header_field",
    };
    let mut params = vec![
        ("input", Value::Keyword(input_keyword.to_owned())),
        ("fields", Value::Count(fields)),
        (
            "malformed",
            Value::Count(crate::trace::wide(malformed.len())),
        ),
    ];
    let mut outcome = "split";
    if let Some(limit) = limit {
        params.push(("limit", Value::Keyword(limit.name().to_owned())));
        outcome = "permerror";
    }
    let step = fact(
        &[SLOT],
        &HeaderCode::Section,
        Some(outcome),
        &params,
        LINE_CITES,
    );
    recorder.record(&step);
    // How the fields came doesn't depend on the limit.
    if let Given::HeaderField { form, assumed } = given {
        record_rebuilt(recorder, form, assumed);
    }
    if limit.is_some() {
        return;
    }
    let lines = Lines::of(input);
    record_bare(recorder, (input, &lines, section), reader, place_count);
    if let Some(last) = section.lines().last()
        && !last.line_ending
    {
        let params = [("line", Value::Count(lines.at(last.raw.end)))];
        let position = [SLOT, NO_LINE_ENDING];
        recorder.record(&fact(
            &position,
            &HeaderCode::NoLineEnding,
            None,
            &params,
            LINE_CITES,
        ));
    }
    for (index, line) in malformed.iter().enumerate() {
        let j = crate::trace::wide(index) + 1;
        // The splitter gave the range for `input`, so it holds.
        let Some(raw) = input.get(line.raw.clone()) else {
            continue;
        };
        let data = Data {
            bytes: raw.to_vec(),
            from: FROM_SENDER,
        };
        let params = [
            ("raw", Value::Data(data)),
            ("line", Value::Count(lines.at(line.raw.start))),
        ];
        let position = [SLOT, MALFORMED_BASE + j];
        recorder.record(&fact(
            &position,
            &HeaderCode::Malformed,
            None,
            &params,
            LINE_CITES,
        ));
    }
}

/// Records `header.rebuilt` for fields that came one at a time in `form`, of
/// which `assumed` got one SP after the colon (STR-008).
fn record_rebuilt(recorder: &mut Recorder, form: FieldForm, assumed: u64) {
    let folds = match form.folds {
        LineBreak::Lf => "lf",
        LineBreak::Crlf => "crlf",
    };
    let leading_space = match form.leading_space {
        LeadingSpace::Removed => "removed",
        LeadingSpace::Kept => "kept",
    };
    let params = [
        ("folds", Value::Keyword(folds.to_owned())),
        ("leading_space", Value::Keyword(leading_space.to_owned())),
        ("assumed", Value::Count(assumed)),
    ];
    let position = [SLOT, REBUILT];
    recorder.record(&fact(&position, &HeaderCode::Rebuilt, None, &params, &[]));
}

/// The offsets of the CR and LF octets that no CRLF holds in the lines of
/// `section`, split from `input` (HDR-012). A line ends at CRLF and nowhere
/// else, so inside a field a CRLF is a fold. Only the trace reads them, so
/// they are found only when it records (TRC-004).
pub(super) fn bare_offsets(input: &[u8], section: &HeaderSection) -> Vec<usize> {
    let end = match section.lines().last() {
        Some(last) => last.raw.end,
        None => 0,
    };
    let Some(scanned) = input.get(..end) else {
        return Vec::new();
    };
    let mut bare = Vec::new();
    for (index, byte) in scanned.iter().enumerate() {
        let paired = match byte {
            b'\r' => scanned.get(index + 1) == Some(&b'\n'),
            b'\n' => match index.checked_sub(1) {
                Some(before) => scanned.get(before) == Some(&b'\r'),
                None => false,
            },
            _ => continue,
        };
        if !paired {
            bare.push(index);
        }
    }
    bare
}

/// Records `header.bare_cr_lf` for the bare CR and LF octets in the lines of
/// `section`, split from `input`, with the first `place_count` places
/// (HDR-012).
fn record_bare(
    recorder: &mut Recorder,
    (input, lines, section): (&[u8], &Lines, &HeaderSection),
    reader: Reader,
    place_count: usize,
) {
    let offsets = bare_offsets(input, section);
    if offsets.is_empty() {
        return;
    }
    let (mut cr, mut lf) = (0, 0);
    let mut places = Vec::new();
    for offset in &offsets {
        // `bare_offsets` gave the offsets of CR and LF octets in `input`.
        match input.get(*offset) {
            Some(b'\r') => cr += 1,
            Some(b'\n') => lf += 1,
            _ => continue,
        }
        if places.len() < place_count {
            places.push(Value::Place(Place {
                offset: crate::trace::wide(*offset),
                line: lines.at(*offset),
                canonical: None,
            }));
        }
    }
    let cut_short = crate::trace::wide(place_count) < cr + lf;
    let params = [
        ("cr", Value::Count(cr)),
        ("lf", Value::Count(lf)),
        ("places", Value::List(places)),
        ("cut_short", Value::Boolean(cut_short)),
    ];
    let cites = match reader {
        Reader::Check => BARE_CITES,
        Reader::DkimSigning => DKIM_BARE_CITES,
        Reader::Dkim2Signing => DKIM2_BARE_CITES,
        Reader::BothSignings => BOTH_BARE_CITES,
    };
    let step = Step {
        kind: EventKind::Caution,
        ..fact(
            &[SLOT, BARE_CR_LF],
            &HeaderCode::BareCrLf,
            None,
            &params,
            cites,
        )
    };
    recorder.record(&step);
}

/// Where the lines of a header section start: the offset after each CRLF, in
/// order, found in one pass (RFC 5322 §2.2). A folded field has several lines.
pub(crate) struct Lines {
    starts: Vec<usize>,
}

impl Lines {
    /// The lines of `input`.
    pub(crate) fn of(input: &[u8]) -> Lines {
        let mut starts = Vec::new();
        for (index, pair) in input.windows(2).enumerate() {
            if pair == b"\r\n" {
                starts.push(index + 2);
            }
        }
        Lines { starts }
    }

    /// The line that holds the octet at `offset`, from 1: one more than the
    /// lines that start at or before it.
    pub(crate) fn at(&self, offset: usize) -> u64 {
        let before = match self.starts.binary_search(&offset) {
            Ok(place) => place + 1,
            Err(place) => place,
        };
        crate::trace::wide(before) + 1
    }
}

/// A fact step at `position`, which doesn't decide its parent.
fn fact<'a>(
    position: &'a [u64],
    code: &'static HeaderCode,
    outcome: Option<&'static str>,
    params: &'a [(&'static str, Value)],
    cite: &'a [&'static str],
) -> Step<'a> {
    Step {
        position,
        kind: EventKind::Fact,
        code,
        outcome,
        params,
        cite,
        decided: false,
    }
}

#[cfg(test)]
mod tests {
    use super::{Given, Reader, record};
    use crate::header::rebuild::Rebuilt;
    use crate::header::section::split;
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};
    use crate::{FieldForm, HeaderLimit, LeadingSpace, Level, LineBreak};

    /// The events that `record` writes for `input` at the full level, each by
    /// its position.
    fn events(input: &str, given: Given, limit: Option<HeaderLimit>) -> Vec<(Vec<u64>, String)> {
        let mut recorder = Recorder::new(Level::Full, None, 1 << 20);
        let section = split(input.as_bytes());
        record(
            &mut recorder,
            (input.as_bytes(), &section),
            (given, Reader::Check),
            limit,
            16,
        );
        let mut buffer = vec![0_u8; 1 << 16];
        let length = recorder.read(&mut buffer);
        let mut found = Vec::new();
        for (offset, event) in split_records(&buffer[..length]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            found.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        found
    }

    /// The event at `position`.
    fn at<'a>(events: &'a [(Vec<u64>, String)], position: &[u64]) -> Option<&'a str> {
        for (found, text) in events {
            if found == position {
                return Some(text);
            }
        }
        None
    }

    /// HDR-004, RFC 5322 §2.2: the header section step counts the fields and
    /// the malformed lines, and each malformed line gets its step (STEP-120).
    #[test]
    fn step_120_the_header_section_and_a_malformed_line() {
        let input = "From: a@void.test\r\nbad line\r\nSubject: Hi\r\n";
        let found = events(input, Given::WholeMessage, None);
        let section = at(&found, &[8]).unwrap();
        let params = r#""outcome":"split","params":{"input":"whole_message","fields":2,"malformed":1},"cite":["RFC 5322 §2.2"]"#;
        assert!(section.contains(params), "{section}");
        let malformed = at(&found, &[8, 4]).unwrap();
        let raw = r#""params":{"raw":{"text":"bad line\r\n","from":["sender"]},"line":2}"#;
        assert!(malformed.contains(raw), "{malformed}");
        assert!(at(&found, &[8, 1]).is_none() && at(&found, &[8, 2]).is_none());
    }

    /// SAF-002: a header limit gives the header section step the outcome
    /// `permerror` and names the limit (STEP-121).
    #[test]
    fn step_121_a_header_limit() {
        let input = "A: 1\r\nB: 2\r\nC: 3\r\n";
        let limit = Some(HeaderLimit::HeaderFieldCount);
        let given = Given::HeaderField {
            form: FieldForm::default(),
            assumed: 0,
        };
        let found = events(input, given, limit);
        let section = at(&found, &[8]).unwrap();
        let expected = r#""outcome":"permerror","params":{"input":"header_field","#;
        assert!(section.contains(expected), "{section}");
        assert!(
            section.contains(r#""limit":"header_field_count"}"#),
            "{section}"
        );
        // How the fields came is recorded whatever the limit.
        assert!(at(&found, &[8, 3]).is_some());
    }

    /// HCN-008, RFC 5322 §2.2: a last line with no line ending gets its fact
    /// (FLD-006).
    #[test]
    fn fld_006_a_last_line_with_no_line_ending() {
        let found = events("A: 1\r\nB: 2", Given::HeaderSection, None);
        let ending = at(&found, &[8, 2]).unwrap();
        let expected = r#""params":{"line":2},"cite":["RFC 5322 §2.2"]"#;
        assert!(ending.contains(expected), "{ending}");
    }

    /// HDR-012, RFC 5322 §2.2, RFC 5321 §2.3.8: a bare LF gets a caution with
    /// its place (FLD-052).
    #[test]
    fn fld_052_a_bare_lf_gets_a_caution() {
        let found = events("A: 1\nB: 2\r\n\r\n", Given::HeaderSection, None);
        let bare = at(&found, &[8, 1]).unwrap();
        assert!(bare.contains(r#""kind":"caution""#), "{bare}");
        let places = r#""params":{"cr":0,"lf":1,"places":[{"offset":4,"line":1}],"cut_short":false},"cite":["RFC 5322 §2.2","RFC 5321 §2.3.8"]"#;
        assert!(bare.contains(places), "{bare}");
    }

    /// The events for the fields of `fields`, rebuilt in `form`.
    fn rebuilt_events(fields: &[(&str, &[u8])], form: FieldForm) -> Vec<(Vec<u64>, String)> {
        let mut rebuilt = Rebuilt::new();
        for (name, value) in fields {
            rebuilt.add(name.as_bytes(), value, form, usize::MAX);
        }
        let assumed = rebuilt.assumed();
        let input = String::from_utf8(rebuilt.into_raw()).unwrap();
        events(&input, Given::HeaderField { form, assumed }, None)
    }

    /// STR-008: the trace records the form of fields from a milter and the
    /// leading space it assumed (FLD-060).
    #[test]
    fn fld_060_the_rebuild_records_its_assumption() {
        let form = FieldForm {
            folds: LineBreak::Lf,
            leading_space: LeadingSpace::Removed,
        };
        let found = rebuilt_events(&[("Subject", b"This\n is a test")], form);
        let rebuilt = at(&found, &[8, 3]).unwrap();
        let params = r#""params":{"folds":"lf","leading_space":"removed","assumed":1}"#;
        assert!(rebuilt.contains(params), "{rebuilt}");
        assert!(
            at(&found, &[8])
                .unwrap()
                .contains(r#""fields":1,"malformed":0"#)
        );
    }

    /// STR-008: a value that kept its leading space records no assumption
    /// (FLD-061).
    #[test]
    fn fld_061_the_rebuild_records_no_assumption() {
        let found = rebuilt_events(&[("From", b"x@void.test")], FieldForm::default());
        let rebuilt = at(&found, &[8, 3]).unwrap();
        let params = r#""params":{"folds":"crlf","leading_space":"kept","assumed":0}"#;
        assert!(rebuilt.contains(params), "{rebuilt}");
    }

    /// HDR-012, STR-008: a bare CR in a field from a milter gets the caution
    /// with its place in the rebuilt bytes (FLD-062).
    #[test]
    fn fld_062_a_bare_cr_from_a_milter_gets_a_caution() {
        let found = rebuilt_events(&[("Subject", b"A\rB")], FieldForm::default());
        let bare = at(&found, &[8, 1]).unwrap();
        let places = r#""cr":1,"lf":0,"places":[{"offset":9,"line":1}]"#;
        assert!(bare.contains(places), "{bare}");
    }

    /// TRC-004: at the off level, the header steps build nothing, the bare CR
    /// and LF offsets included (part of STEP-003).
    #[test]
    fn step_003_the_header_steps_allocate_nothing_at_the_off_level() {
        let input = b"A: 1\nB: 2\r\nC\r\n";
        let section = split(input);
        let mut recorder = Recorder::new(Level::Off, None, 1 << 20);
        let before = assaytrum_test_alloc::allocations();
        record(
            &mut recorder,
            (input, &section),
            (Given::HeaderSection, Reader::Check),
            None,
            8,
        );
        assert_eq!(assaytrum_test_alloc::allocations() - before, 0);
    }
}
