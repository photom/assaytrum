//! The codes of the `body` area, and the steps that describe a body under a body hash step
//! (TRC-010, [ADR 0041](https://github.com/photom/assaytrum/blob/main/docs/adr/0041-the-trace-records-places-in-the-body-and-a-separate-api-streams-the-canonical-body.md),
//! [ADR 0112](https://github.com/photom/assaytrum/blob/main/docs/adr/0112-each-context-owns-its-trace-codes-and-a-table-of-their-english-texts-and-the-english-renderer-sits-in-the-application-layer.md)).
//! They hold places, counts and flags, never body content.

use super::places::{BodyFacts, Places};
use crate::trace::codes::{CodeEntry, ParamType, Text};
use crate::trace::recorder::{Code, Recorder};
use crate::trace::writer::Step;
use crate::{EventKind, Value};

/// The cites of `body.cut`.
const CUT_CITES: &[&str] = &["RFC 6376 §3.5"];

/// The cites of `body.empty_lines` and `body.crlf_added`.
const END_CITES: &[&str] = &["RFC 6376 §3.4.3", "RFC 6376 §3.4.4"];

/// The cites of `body.wsp_runs` and `body.wsp_trailing`.
const WSP_CITES: &[&str] = &["RFC 6376 §3.4.4"];

/// The cites of `body.bare_cr_lf`.
const BARE_CITES: &[&str] = &["RFC 5322 §2.3", "RFC 5321 §2.3.8"];

/// A code of the `body` area
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#body)).
pub(crate) enum BodyCode {
    /// `body.cut`: where the `l=` cut falls.
    Cut,
    /// `body.empty_lines`: the empty lines at the end, which aren't hashed.
    EmptyLines,
    /// `body.crlf_added`: canonicalization added a CRLF at the end.
    CrlfAdded,
    /// `body.wsp_runs`: runs of WSP that `relaxed` turned into one SP.
    WspRuns,
    /// `body.wsp_trailing`: WSP that `relaxed` removed at the end of a line.
    WspTrailing,
    /// `body.bare_cr_lf`: the bare CR and LF octets, a caution.
    BareCrLf,
}

/// The entries of the `body` codes, in the order of the page.
pub(crate) const BODY_CODES: &[CodeEntry] = &[
    CodeEntry {
        code: "body.cut",
        params: &[("place", ParamType::Place)],
    },
    CodeEntry {
        code: "body.empty_lines",
        params: &[("place", ParamType::Place), ("lines", ParamType::Count)],
    },
    CodeEntry {
        code: "body.crlf_added",
        params: &[],
    },
    CodeEntry {
        code: "body.wsp_runs",
        params: &[
            ("count", ParamType::Count),
            ("places", ParamType::List(&ParamType::Place)),
            ("cut_short", ParamType::Boolean),
        ],
    },
    CodeEntry {
        code: "body.wsp_trailing",
        params: &[
            ("count", ParamType::Count),
            ("places", ParamType::List(&ParamType::Place)),
            ("cut_short", ParamType::Boolean),
        ],
    },
    CodeEntry {
        code: "body.bare_cr_lf",
        params: &[
            ("cr", ParamType::Count),
            ("lf", ParamType::Count),
            ("places", ParamType::List(&ParamType::Place)),
            ("cut_short", ParamType::Boolean),
        ],
    },
];

/// The English texts of the `body` codes, in the order of the page.
#[rustfmt::skip]
pub(crate) const BODY_TEXTS: &[Text] = &[
    Text("body.cut", &[], "l= cuts the body at {place}."),
    Text("body.empty_lines", &[], "The empty lines at the end, from {place}, aren't hashed. Their number: {lines}."),
    Text("body.crlf_added", &[], "Canonicalization added a CRLF at the end of the body."),
    Text("body.wsp_runs", &[], "Relaxed canonicalization turned each run of white space into one space. Runs: {count}."),
    Text("body.wsp_trailing", &[], "Relaxed canonicalization removed the white space at the end of lines. Lines: {count}."),
    Text("body.bare_cr_lf", &[], "The body holds bare CR and LF octets, which canonicalization keeps as octets. CR: {cr}, LF: {lf}."),
];

impl Code for BodyCode {
    fn text(&self) -> &'static str {
        match self {
            BodyCode::Cut => "body.cut",
            BodyCode::EmptyLines => "body.empty_lines",
            BodyCode::CrlfAdded => "body.crlf_added",
            BodyCode::WspRuns => "body.wsp_runs",
            BodyCode::WspTrailing => "body.wsp_trailing",
            BodyCode::BareCrLf => "body.bare_cr_lf",
        }
    }
}

/// `body.cut`, child 1 of the body hash step, `dkim.body_hash` or `dkim.sign.body_hash`
/// ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const CUT: u64 = 1;

/// `body.empty_lines`, child 2 of the body hash step ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const EMPTY_LINES: u64 = 2;

/// `body.crlf_added`, child 3 of the body hash step ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const CRLF_ADDED: u64 = 3;

/// `body.wsp_runs`, child 4 of the body hash step ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const WSP_RUNS: u64 = 4;

/// `body.wsp_trailing`, child 5 of the body hash step ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const WSP_TRAILING: u64 = 5;

/// `body.bare_cr_lf`, child 6 of the body hash step ([Trace codes](https://github.com/photom/assaytrum/blob/main/docs/reference/trace-codes.md#the-dkim-tree)).
const BARE_CR_LF: u64 = 6;

/// Records the steps of `facts` under the body hash step at `parent`, at its children 1 to 6,
/// each citing `also` after its own sections, as the check of that step adds them, and
/// `body.bare_cr_lf` citing `bare_also` after those.
pub(crate) fn record_body_facts(
    recorder: &mut Recorder,
    (parent, also, bare_also): (&[u64], &[&'static str], &[&'static str]),
    facts: &BodyFacts,
) {
    if !recorder.records() {
        return;
    }
    if let Some(cut) = facts.cut {
        let params = [("place", Value::Place(cut))];
        let step = (EventKind::Fact, &BodyCode::Cut);
        let cited = (&params[..], &[CUT_CITES, also][..]);
        record_child(recorder, (parent, CUT), step, cited);
    }
    if let Some((start, lines)) = facts.empty_lines {
        let params = [
            ("place", Value::Place(start)),
            ("lines", Value::Count(lines)),
        ];
        let step = (EventKind::Fact, &BodyCode::EmptyLines);
        let cited = (&params[..], &[END_CITES, also][..]);
        record_child(recorder, (parent, EMPTY_LINES), step, cited);
    }
    if facts.crlf_added {
        let step = (EventKind::Fact, &BodyCode::CrlfAdded);
        let cited = (&[][..], &[END_CITES, also][..]);
        record_child(recorder, (parent, CRLF_ADDED), step, cited);
    }
    for (child, code, places) in [
        (WSP_RUNS, &BodyCode::WspRuns, &facts.wsp_runs),
        (WSP_TRAILING, &BodyCode::WspTrailing, &facts.wsp_trailing),
    ] {
        if places.count > 0 {
            let params = [
                ("count", Value::Count(places.count)),
                ("places", place_list(places)),
                ("cut_short", Value::Boolean(places.cut_short())),
            ];
            let step = (EventKind::Fact, code);
            let cited = (&params[..], &[WSP_CITES, also][..]);
            record_child(recorder, (parent, child), step, cited);
        }
    }
    if facts.bare.count > 0 {
        let params = [
            ("cr", Value::Count(facts.bare_cr)),
            ("lf", Value::Count(facts.bare_lf())),
            ("places", place_list(&facts.bare)),
            ("cut_short", Value::Boolean(facts.bare.cut_short())),
        ];
        let step = (EventKind::Caution, &BodyCode::BareCrLf);
        let cited = (&params[..], &[BARE_CITES, also, bare_also][..]);
        record_child(recorder, (parent, BARE_CR_LF), step, cited);
    }
}

/// Records the step `code` of `kind` at child `child` of the body hash step at `parent`, with
/// the cites of `cites` in order. No body step decides an outcome.
fn record_child(
    recorder: &mut Recorder,
    (parent, child): (&[u64], u64),
    (kind, code): (EventKind, &'static BodyCode),
    (params, cites): (&[(&'static str, Value)], &[&[&'static str]]),
) {
    let position = [parent, &[child]].concat();
    let cite = cites.concat();
    recorder.record(&Step {
        position: &position,
        kind,
        code,
        outcome: None,
        params,
        cite: &cite,
        decided: false,
    });
}

/// The first places of `places`, as a list.
fn place_list(places: &Places) -> Value {
    let mut list = Vec::with_capacity(places.first.len());
    for place in &places.first {
        list.push(Value::Place(*place));
    }
    Value::List(list)
}

#[cfg(test)]
mod tests {
    use super::record_body_facts;
    use crate::Level;
    use crate::canonical::body::BodyCanonicalizer;
    use crate::canonical::body::BodyMode::{self, Relaxed, Simple};
    use crate::trace::recorder::Recorder;
    use crate::trace::{event_position, split_records};

    /// The body steps of `body` under `[3,1,7]`, canonicalized with `mode`, `l=` and `limit`
    /// places, at the full level.
    fn steps(
        mode: BodyMode,
        options: (Option<u64>, usize),
        body: &[u8],
    ) -> Vec<(Vec<u64>, String)> {
        steps_at(Level::Full, mode, options, body)
    }

    /// The body steps of `body` under `[3,1,7]` at `level`.
    fn steps_at(
        level: Level,
        mode: BodyMode,
        (length, limit): (Option<u64>, usize),
        body: &[u8],
    ) -> Vec<(Vec<u64>, String)> {
        let mut canonicalizer = BodyCanonicalizer::with_place_count(mode, length, limit);
        let mut output = [0_u8; 4096];
        assert_eq!(canonicalizer.update(body, &mut output).read, body.len());
        let mut tail = canonicalizer.finish();
        while !tail.drain(&mut output).complete {}
        let mut recorder = Recorder::new(level, None, 1 << 20);
        record_body_facts(&mut recorder, (&[3, 1, 7], &[], &[]), tail.facts().unwrap());
        recorder.finish();
        let mut buffer = vec![0_u8; 1 << 16];
        let read = recorder.read(&mut buffer);
        let mut events = Vec::new();
        for (offset, event) in split_records(&buffer[..read]).unwrap() {
            let position = event_position(event, offset, 16).unwrap().path;
            events.push((position, String::from_utf8(event.to_vec()).unwrap()));
        }
        events
    }

    /// The event at `[3,1,7,child]`, if there is one.
    fn at(events: &[(Vec<u64>, String)], child: u64) -> Option<&str> {
        for (position, event) in events {
            if position == &[3, 1, 7, child] {
                return Some(event);
            }
        }
        None
    }

    /// TRC-010, RFC 6376 §3.4.3 and §3.5: `body.cut` at child 1 with the place of the cut and
    /// its canonical offset, and `body.empty_lines` at child 2 with the place of the first one
    /// and their count (the trace part of STEP-061).
    #[test]
    fn step_061_the_cut_and_the_empty_lines() {
        let events = steps(Simple, (Some(3), 16), b"A\r\nB\r\n\r\n\r\n");
        let cut = r#""code":"body.cut","params":{"place":{"offset":3,"line":2,"canonical":3}},"cite":["RFC 6376 §3.5"]"#;
        assert!(at(&events, 1).unwrap().contains(cut), "{events:?}");
        let empty = r#""code":"body.empty_lines","params":{"place":{"offset":6,"line":3},"lines":2},"cite":["RFC 6376 §3.4.3","RFC 6376 §3.4.4"]"#;
        assert!(at(&events, 2).unwrap().contains(empty), "{events:?}");
        assert_eq!(events.len(), 3, "{events:?}");
    }

    /// TRC-010, TRC-005, RFC 6376 §3.4.4: `body.wsp_trailing` at child 5 with the count, the
    /// first places and `cut_short` when the limit left some out, and `body.wsp_runs` at child
    /// 4 (the trace parts of STEP-062 and STEP-110).
    #[test]
    fn step_062_110_runs_of_wsp() {
        let events = steps(Relaxed, (None, 2), b"a \r\nb \r\nc \r\n");
        let trailing = r#""code":"body.wsp_trailing","params":{"count":3,"places":[{"offset":1,"line":1},{"offset":5,"line":2}],"cut_short":true},"cite":["RFC 6376 §3.4.4"]"#;
        assert!(at(&events, 5).unwrap().contains(trailing), "{events:?}");
        let events = steps(Relaxed, (None, 16), b"a  b\r\n");
        let runs = r#""code":"body.wsp_runs","params":{"count":1,"places":[{"offset":1,"line":1}],"cut_short":false}"#;
        assert!(at(&events, 4).unwrap().contains(runs), "{events:?}");
        assert!(at(&events, 5).is_none(), "{events:?}");
    }

    /// TRC-010, RFC 6376 §3.4.3: `body.crlf_added` at child 3 when canonicalization added a
    /// CRLF at the end (the trace part of STEP-064).
    #[test]
    fn step_064_a_crlf_added() {
        let events = steps(Simple, (None, 16), b"A");
        let added = r#""code":"body.crlf_added","cite":["RFC 6376 §3.4.3","RFC 6376 §3.4.4"]"#;
        assert!(at(&events, 3).unwrap().contains(added), "{events:?}");
    }

    /// STR-011, TRC-003, TRC-004: the caution `body.bare_cr_lf` at child 6 counts the bare CR
    /// and LF octets and gives their places, and the summary keeps it without the facts. A body
    /// whose only CR and LF octets are CRLF pairs gets none, and no body step at all (the trace
    /// parts of STEP-065 and STEP-067).
    #[test]
    fn step_065_067_bare_cr_and_lf() {
        let events = steps(Simple, (None, 16), b"A\nB\r\nC\rD\r\n");
        let caution = r#""kind":"caution","code":"body.bare_cr_lf","params":{"cr":1,"lf":1,"places":[{"offset":1,"line":1},{"offset":6,"line":2}],"cut_short":false},"cite":["RFC 5322 §2.3","RFC 5321 §2.3.8"]"#;
        assert!(at(&events, 6).unwrap().contains(caution), "{events:?}");
        let body = b"A\nB\r\nC\rD \r\n";
        let summary = steps_at(Level::Summary, Relaxed, (None, 16), body);
        assert!(at(&summary, 6).is_some(), "{summary:?}");
        assert!(at(&summary, 5).is_none(), "{summary:?}");
        let events = steps(Simple, (None, 16), b"A\r\nB\r\n");
        assert_eq!(events.len(), 1, "{events:?}");
    }
}
